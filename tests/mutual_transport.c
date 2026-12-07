/* 合成对端的宿主 HID 适配。仅测试二进制识别保留控制帧。 */
#include "epk.h"
#include "mutual_vector_test.h"

#include <stdio.h>

int main(int argc, char **argv)
{
    if (argc != 2 || !mt_test_vectors_ok()) return 2;
    struct epk_device *device = epk_device_open(argv[1], false);
    if (!device) return 2;
    struct epk_rx rx = {0};
    uint8_t frame[64], replies[EPK_RESPONSE_CAPACITY];
    uint32_t now = 0;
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
