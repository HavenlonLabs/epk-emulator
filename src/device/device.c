#include "device.h"

#include "crypto.h"
#include "storage.h"

#include <stdio.h>
#include <stdlib.h>

enum { BUSINESS_SERIAL_BYTES = 8, USB_SERIAL_BYTES = 5 };
struct epk_device {
    struct epk_storage *store;
    struct epk_pin *pin;
    bool factory;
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
        if (!slot_valid) fputs("initialized state requires its original slot 0 file\n", stderr);
        return slot_valid;
    }

    /* A first boot may have committed the slot before the UID marker. */
    uint8_t pin_byte;
    int pin_present = epk_storage_read(device->store, EPK_STORE_PIN, &pin_byte, 1, &length);
    if (pin_present != 0 || found < 0 || (found == 1 && !slot_valid)) {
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
}

void epk_device_poll(struct epk_device *device, uint32_t now)
{
    epk_pin_poll_wait(device->pin, now);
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
    /* Preserve the firmware's delete/clear-before-key-rotation order. */
    status = epk_pin_delete(device->pin);
    if (status != EPK_PIN_OK && status != EPK_PIN_NOT_SET) return EPK_PIN_ERROR;
    if (!epk_storage_generate_slot(device->store, NULL)) return EPK_PIN_ERROR;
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
        return epk_storage_generate_slot(device->store, out) ? EPK_KEY_OK : EPK_KEY_ERROR;
    }
    uint8_t pin_is_set;
    if (epk_pin_is_set(device->pin, &pin_is_set) != EPK_PIN_OK) return EPK_KEY_ERROR;
    if (!pin_is_set) return EPK_KEY_NO_PIN;
    if (!epk_pin_unlocked(device->pin)) return EPK_KEY_LOCKED;
    int found;
    struct epk_crypto_key *key = epk_storage_read_slot(device->store, &found);
    bool ok = key && epk_crypto_public_key(key, out);
    epk_crypto_free_key(key);
    return ok ? EPK_KEY_OK : EPK_KEY_ERROR;
}

enum epk_key_status epk_device_sign(struct epk_device *device, const uint8_t *digest, uint8_t *out)
{
    if (!epk_pin_unlocked(device->pin)) return EPK_KEY_LOCKED;
    int found;
    struct epk_crypto_key *key = epk_storage_read_slot(device->store, &found);
    bool ok = key && epk_crypto_sign(key, digest, device->factory, out);
    epk_crypto_free_key(key);
    if (!ok) fputs("slot 0 signing failed\n", stderr);
    return ok ? EPK_KEY_OK : EPK_KEY_ERROR;
}
