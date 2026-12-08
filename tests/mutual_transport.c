/* 合成对端的宿主 HID 适配。仅测试二进制识别保留控制帧。 */
#include "../src/device/device.h"
#include "mutual_vector_test.h"
#include "storage.h"

#include <stdio.h>
#include <stdlib.h>

static bool fail_sign, fail_committed_read, expire_on_sign;
/* 只在测试用设备适配对象中替换摘要调用；持久记录认证独立运行。 */
static bool fail_identity_hash;

bool mt_test_identity_sha256(const uint8_t *data, size_t len, uint8_t digest[32])
{
    return !fail_identity_hash && mt_sha256(data, len, digest);
}

static uint8_t sign_calls;
static uint32_t now;

bool mt_platform_now(uint32_t *tick)
{
    *tick = now;
    return true;
}

bool mt_test_real_sign(void *device, const uint8_t digest[32], uint8_t signature[64]);
int mt_test_real_storage_read(struct epk_storage *store, enum epk_storage_item item,
                              uint8_t *data, size_t capacity, size_t *length);

/* 只在宿主夹具注入故障，成功路径继续运行生产 OpenSSL 签名。 */
bool mt_platform_sign(void *device, const uint8_t digest[32], uint8_t signature[64])
{
    ++sign_calls;
    if (expire_on_sign) {
        if (epk_device_mutual_session(device)->phase != MT_IDLE) abort();
        now += 60000u;
        expire_on_sign = false;
    }
    return !fail_sign && mt_test_real_sign(device, digest, signature);
}

int epk_storage_read(struct epk_storage *store, enum epk_storage_item item,
                     uint8_t *data, size_t capacity, size_t *length)
{
    int present = mt_test_real_storage_read(store, item, data, capacity, length);
    struct mt_record record;
    if (fail_committed_read && item == EPK_STORE_ESM_BINDING && present == 1 &&
        *length == MT_RECORD_SIZE && mt_record_decode(data, &record) == MT_BOUND) {
        fail_committed_read = false;
        return -1;
    }
    return present;
}

int main(int argc, char **argv)
{
    if (argc != 2 || !mt_test_vectors_ok()) return 2;
    struct epk_device *device = epk_device_open(argv[1], false);
    if (!device) return 2;
    struct epk_rx rx = {0};
    uint8_t frame[64], replies[EPK_RESPONSE_CAPACITY];
    while (fread(frame, 1, sizeof frame, stdin) == sizeof frame) {
        if (frame[0] == 0xff) {
            switch (frame[1]) {
            case 1:
                epk_device_lock(device);
                epk_reset_rx(&rx);
                break;
            case 2:
                now = epk_read_le32(frame + 2);
                epk_device_poll(device, now);
                break;
            case 3:
                epk_device_close(device);
                epk_reset_rx(&rx);
                device = epk_device_open(argv[1], false);
                if (!device) return 2;
                break;
            case 9:
                fail_sign = frame[2] != 0;
                break;
            case 10:
                fputc(0xff, stdout);
                fputc(sign_calls, stdout);
                fflush(stdout);
                continue;
            case 11:
                fail_committed_read = true;
                break;
            case 13:
                fail_identity_hash = frame[2] != 0;
                break;
            case 12:
                expire_on_sign = true;
                break;
            default:
                return 2;
            }
            fputc(0xff, stdout);
        } else {
            int count = epk_receive_device(device, &rx, frame, sizeof frame, now, replies);
            for (int i = 0; i < count; i++) {
                fputc(0, stdout);
                if (fwrite(replies + i * EPK_REPORT_SIZE, 1, EPK_REPORT_SIZE, stdout) != EPK_REPORT_SIZE)
                    return 2;
            }
        }
        fflush(stdout);
    }
    epk_device_close(device);
    return ferror(stdin) ? 2 : 0;
}
