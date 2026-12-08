#define _POSIX_C_SOURCE 200809L
#include "device.h"

#include "crypto.h"
#include "storage.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { BUSINESS_SERIAL_BYTES = 8, USB_SERIAL_BYTES = 5 };
struct epk_device {
    struct epk_storage *store;
    struct epk_pin *pin;
    bool factory;
    bool reset_latched;
    struct mt_session mutual;
    char serial[2 + 2 * BUSINESS_SERIAL_BYTES + 1];
    char usb_serial[2 + 2 * USB_SERIAL_BYTES + 1];
};

static void format_serial(char *out, const char prefix[2], const uint8_t *data, size_t length)
{
    const char digits[] = "0123456789ABCDEF";
    out[0] = prefix[0];
    out[1] = prefix[1];
    for (size_t i = 0; i < length; i++) {
        out[2 + 2 * i] = digits[data[i] >> 4];
        out[3 + 2 * i] = digits[data[i] & 15];
    }
    out[2 + 2 * length] = '\0';
}

/* 原子发布唯一记录并用相同的权限、长度和读回检查核对。 */
static bool publish_binding(struct epk_device *device, enum mt_load state, const struct mt_record *record)
{
    uint8_t data[MT_RECORD_SIZE], check[MT_RECORD_SIZE];
    size_t length;
    return mt_record_encode(data, state, record) &&
           epk_storage_write(device->store, EPK_STORE_ESM_BINDING, data, sizeof data) == 0 &&
           epk_storage_read(device->store, EPK_STORE_ESM_BINDING, check, sizeof check, &length) == 1 &&
           length == sizeof data && memcmp(data, check, sizeof data) == 0;
}

static enum mt_load read_binding(struct epk_device *device, struct mt_record *record)
{
    uint8_t data[MT_RECORD_SIZE];
    size_t length;
    int present = epk_storage_read(device->store, EPK_STORE_ESM_BINDING, data, sizeof data, &length);
    if (present == 0) return MT_EMPTY;
    return present == 1 && length == sizeof data ? mt_record_decode(data, record) : MT_CORRUPT;
}

bool epk_device_reset_pending(struct epk_device *device)
{
    struct mt_record record;
    return device->reset_latched || read_binding(device, &record) == MT_RESETTING;
}

/* RESETTING 原子地替换旧记录。在删除 PIN 和轮换 Slot 0 都成功之前保持该围栏。 */
static bool factory_reset(struct epk_device *device)
{
    struct mt_record record;
    epk_device_lock(device);
    device->reset_latched = true;
    if (read_binding(device, &record) != MT_RESETTING && !publish_binding(device, MT_RESETTING, NULL))
        return false;
    enum epk_pin_status status = epk_pin_delete(device->pin);
    if (status != EPK_PIN_OK && status != EPK_PIN_NOT_SET) return false;
    uint8_t pin_is_set;
    if (epk_pin_is_set(device->pin, &pin_is_set) != EPK_PIN_OK || pin_is_set != 0) return false;
    uint8_t generated[64], readback[64];
    if (!epk_storage_generate_slot(device->store, generated) ||
        !mt_platform_public(device, readback) || memcmp(generated, readback, sizeof generated) ||
        !publish_binding(device, MT_EMPTY, NULL)) return false;
    device->reset_latched = false;
    return true;
}

static bool initialize_identity(struct epk_device *device, uint8_t uid[EPK_DEVICE_UID_SIZE])
{
    size_t length;
    int present = epk_storage_read(device->store, EPK_STORE_UID, uid, EPK_DEVICE_UID_SIZE, &length);
    if (present < 0) {
        perror("read device UID");
        return false;
    }
    if (present == 1 && length != EPK_DEVICE_UID_SIZE) {
        fputs("invalid device UID length\n", stderr);
        return false;
    }

    int found;
    struct epk_crypto_key *key = epk_storage_read_slot(device->store, &found);
    bool slot_valid = key != NULL;
    epk_crypto_free_key(key);
    if (present == 1) {
        /* 持久复位围栏授权重新生成无法读取的旧槽。普通启动仍要求原身份。 */
        if (slot_valid || epk_device_reset_pending(device)) return true;
        fputs("initialized state requires its original slot 0 file\n", stderr);
        return false;
    }

    /* A first boot may have committed the slot before the UID marker. */
    uint8_t pin_byte;
    int pin_present = epk_storage_read(device->store, EPK_STORE_PIN, &pin_byte, 1, &length);
    struct mt_record record;
    if (pin_present != 0 || read_binding(device, &record) != MT_EMPTY ||
        found < 0 || (found == 1 && !slot_valid)) {
        fputs("cannot initialize identity with inconsistent persistent state\n", stderr);
        return false;
    }
    if (!slot_valid && !epk_storage_generate_slot(device->store, NULL)) return false;
    if (!epk_crypto_random(uid, EPK_DEVICE_UID_SIZE)) {
        fputs("OpenSSL device UID generation failed\n", stderr);
        return false;
    }
    if (epk_storage_write(device->store, EPK_STORE_UID, uid, EPK_DEVICE_UID_SIZE) != 0) {
        perror("commit device UID");
        return false;
    }
    return true;
}

struct epk_device *epk_device_open(const char *directory, bool factory)
{
    struct epk_device *device = calloc(1, sizeof *device);
    if (!device) {
        perror("allocate device state");
        return NULL;
    }
    device->factory = factory;
    device->store = epk_storage_open(directory);
    if (!device->store) {
        perror("open private state directory");
        epk_device_close(device);
        return NULL;
    }
    uint8_t uid[EPK_DEVICE_UID_SIZE];
    bool initialized = initialize_identity(device, uid);
    if (initialized) {
        format_serial(device->serial, "FF", uid, BUSINESS_SERIAL_BYTES);
        format_serial(device->usb_serial, "EF", uid + EPK_DEVICE_UID_SIZE - USB_SERIAL_BYTES, USB_SERIAL_BYTES);
        device->pin = epk_pin_create(device->store, uid);
        if (!device->pin) perror("allocate PIN state");
    }
    epk_crypto_clear(uid, sizeof uid);
    if (!device->pin) {
        epk_device_close(device);
        return NULL;
    }
    /* 上次复位若在跨文件步骤中断，优先恢复；失败时保留可查询的故障状态。 */
    if (epk_device_reset_pending(device) && !factory_reset(device))
        fputs("factory reset recovery incomplete\n", stderr);
    return device;
}

void epk_device_close(struct epk_device *device)
{
    if (!device) return;
    epk_pin_destroy(device->pin);
    epk_storage_close(device->store);
    free(device);
}

const char *epk_device_get_serial(const struct epk_device *device)
{
    return device->serial;
}

const char *epk_device_get_usb_serial(const struct epk_device *device)
{
    return device->usb_serial;
}

void epk_device_lock(struct epk_device *device)
{
    epk_pin_lock(device->pin);
    mt_cancel(&device->mutual);
}

void epk_device_poll(struct epk_device *device, uint32_t now)
{
    epk_pin_poll_wait(device->pin, now);
    mt_expire(&device->mutual, now);
}

bool epk_device_factory_mode(const struct epk_device *device)
{
    return device->factory;
}

enum epk_pin_status epk_device_pin_status(struct epk_device *device, uint8_t *out)
{
    return epk_pin_is_set(device->pin, out);
}

enum epk_pin_status epk_device_pin_parameters(struct epk_device *device, struct epk_pin_parameters *parameters)
{
    return epk_pin_parameters(device->pin, parameters);
}

enum epk_pin_status epk_device_pin_set(struct epk_device *device, const struct epk_pin_parameters *parameters,
                                       const uint8_t *derived, uint8_t *wrapped)
{
    return epk_pin_set(device->pin, parameters, derived, wrapped);
}

enum epk_pin_status epk_device_pin_verify(struct epk_device *device, const struct epk_pin_parameters *parameters,
                                          const uint8_t *derived, uint32_t now, struct epk_pin_attempt *attempt)
{
    enum epk_pin_status status = epk_pin_verify(device->pin, parameters, derived, now, attempt);
    if (status != EPK_PIN_RESET_REQUIRED) return status;
    if (!factory_reset(device)) return EPK_PIN_ERROR;
    attempt->result = EPK_VERIFY_RESET;
    attempt->failures = 0;
    return EPK_PIN_OK;
}

enum epk_pin_status epk_device_pin_modify(struct epk_device *device, const struct epk_pin_parameters *parameters,
                                          const uint8_t *old_derived, const uint8_t *new_derived, uint32_t now)
{
    struct epk_pin_attempt attempt;
    enum epk_pin_status status = epk_device_pin_verify(device, parameters, old_derived, now, &attempt);
    if (status != EPK_PIN_OK) return status;
    if (attempt.result != EPK_VERIFY_OK) return EPK_PIN_REJECTED;
    epk_device_lock(device);
    return epk_pin_replace(device->pin, parameters, new_derived);
}

enum epk_key_status epk_device_public_key(struct epk_device *device, bool regenerate, uint8_t *out)
{
    if (regenerate) {
        if (!device->factory) return EPK_KEY_DENIED;
        uint8_t gate = mt_legacy_gate(device);
        if (gate != MT_OK) return gate == MT_DISABLED ? EPK_KEY_DENIED : EPK_KEY_TRUST_STORAGE;
        return epk_storage_generate_slot(device->store, out) ? EPK_KEY_OK : EPK_KEY_ERROR;
    }
    uint8_t pin_is_set;
    if (epk_pin_is_set(device->pin, &pin_is_set) != EPK_PIN_OK) return EPK_KEY_ERROR;
    if (!pin_is_set) return EPK_KEY_NO_PIN;
    if (!epk_pin_unlocked(device->pin)) return EPK_KEY_LOCKED;
    return mt_platform_public(device, out) ? EPK_KEY_OK : EPK_KEY_ERROR;
}

/* 空记录也禁止用身份密钥签署主机摘要，避免绕过登记直接生成确认签名。 */
enum epk_key_status epk_device_legacy_sign_status(struct epk_device *device)
{
    if (!epk_pin_unlocked(device->pin)) return EPK_KEY_LOCKED;
    return mt_legacy_gate(device) == MT_STORAGE ? EPK_KEY_TRUST_STORAGE : EPK_KEY_DENIED;
}

/* 每个模拟设备拥有自己的唯一 RAM 槽。传输层锁定时同步清空。 */
struct mt_session *epk_device_mutual_session(struct epk_device *device)
{
    return &device->mutual;
}

enum mt_load mt_platform_load(void *context, struct mt_record *record)
{
    struct epk_device *device = context;
    return device->reset_latched ? MT_RESETTING : read_binding(device, record);
}

bool mt_platform_commit(void *context, const struct mt_record *record)
{
    struct epk_device *device = context;
    struct mt_record existing;
    return mt_platform_load(device, &existing) == MT_EMPTY && publish_binding(device, MT_BOUND, record);
}

uint8_t mt_platform_pin(void *context)
{
    struct epk_device *device = context;
    uint8_t set;
    if (epk_device_reset_pending(device)) return MT_STORAGE;
    if (epk_pin_is_set(device->pin, &set) != EPK_PIN_OK) return MT_INTERNAL;
    if (!set) return MT_PIN_UNSET;
    return mt_platform_live(device) ? MT_OK : MT_PIN_LOCKED;
}

bool mt_platform_now(uint32_t *now)
{
    struct timespec tick;
    if (clock_gettime(CLOCK_MONOTONIC, &tick) != 0) return false;
    *now = (uint32_t)((uint64_t)tick.tv_sec * 1000u + (uint64_t)tick.tv_nsec / 1000000u);
    return true;
}

bool mt_platform_live(void *context)
{
    struct epk_device *device = context;
    return epk_pin_unlocked(device->pin);
}

const char *mt_platform_serial(void *context)
{
    return epk_device_get_serial(context);
}

bool mt_platform_random(void *context, uint8_t nonce[32])
{
    (void)context;
    return epk_crypto_random(nonce, 32);
}

/* 复用现有 Slot 0 DER 读取和密码实现，受约束路径不经过任意摘要入口。 */
bool mt_platform_public(void *context, uint8_t out[64])
{
    struct epk_device *device = context;
    int found;
    struct epk_crypto_key *key = epk_storage_read_slot(device->store, &found);
    bool ok = key && epk_crypto_public_key(key, out);
    epk_crypto_free_key(key);
    return ok;
}

/* 仅在调用栈中保留 Slot 0 的原始 X || Y，两条退出路径都擦除公钥。 */
bool mt_platform_identity_fingerprint(void *device, uint8_t digest[32])
{
    uint8_t key[64];
    bool ok = mt_platform_public(device, key) && mt_sha256(key, sizeof key, digest);
    epk_crypto_clear(key, sizeof key);
    return ok;
}

bool mt_platform_sign(void *context, const uint8_t digest[32], uint8_t out[64])
{
    struct epk_device *device = context;
    int found;
    struct epk_crypto_key *key = epk_storage_read_slot(device->store, &found);
    bool ok = key && epk_crypto_sign(key, digest, device->factory, out);
    epk_crypto_free_key(key);
    if (!ok) fputs("slot 0 signing failed\n", stderr);
    return ok;
}
