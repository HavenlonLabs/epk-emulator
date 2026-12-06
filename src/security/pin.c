#include "pin.h"

#include "crypto.h"
#include "storage.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    PIN_DELETED = 0, PIN_ACTIVE = 1, PIN_FORMAT = 1,
    STATE = 1, ITER = 2, SALT = ITER + sizeof(uint32_t),
    MIX = SALT + EPK_PIN_SALT_SIZE, IV = MIX + EPK_PIN_MIX_SIZE,
    WRAP = IV + EPK_GCM_IV_SIZE, RECORD_LENGTH = WRAP + EPK_GCM_WRAP_SIZE
};

struct epk_pin {
    struct epk_storage *store;
    uint8_t uid[EPK_DEVICE_UID_SIZE];
    struct epk_pin_parameters cached;
    bool cached_valid;
    bool set_done;
    bool unlocked;
    uint8_t failures;
    bool waiting;
    uint32_t failed_at;
};

struct epk_pin *epk_pin_create(struct epk_storage *store, const uint8_t uid[EPK_DEVICE_UID_SIZE])
{
    struct epk_pin *pin = calloc(1, sizeof *pin);
    if (pin) {
        pin->store = store;
        memcpy(pin->uid, uid, sizeof pin->uid);
    }
    return pin;
}

void epk_pin_destroy(struct epk_pin *pin)
{
    if (pin) epk_crypto_clear(pin, sizeof *pin);
    free(pin);
}

static uint32_t read_iteration(const uint8_t *bytes)
{
    return (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) |
           ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
}

static void write_iteration(uint8_t *bytes, uint32_t value)
{
    for (unsigned i = 0; i < sizeof value; i++) bytes[i] = (uint8_t)(value >> (8 * i));
}

static enum epk_pin_status read_record(struct epk_pin *pin, uint8_t record[RECORD_LENGTH])
{
    size_t length;
    int found = epk_storage_read(pin->store, EPK_STORE_PIN, record, RECORD_LENGTH, &length);
    if (found < 0) {
        perror("read PIN record");
        return EPK_PIN_ERROR;
    }
    if (found == 0) return EPK_PIN_NOT_SET;
    if (length == RECORD_LENGTH && record[0] == PIN_FORMAT && record[STATE] == PIN_DELETED) {
        return EPK_PIN_NOT_SET;
    }
    if (length != RECORD_LENGTH || record[0] != PIN_FORMAT || record[STATE] != PIN_ACTIVE) {
        fputs("invalid PIN record format\n", stderr);
        return EPK_PIN_ERROR;
    }
    return EPK_PIN_OK;
}

enum epk_pin_status epk_pin_is_set(struct epk_pin *pin, uint8_t *out)
{
    uint8_t record[RECORD_LENGTH];
    enum epk_pin_status status = read_record(pin, record);
    epk_crypto_clear(record, sizeof record);
    if (status == EPK_PIN_ERROR) return status;
    *out = status == EPK_PIN_OK;
    return EPK_PIN_OK;
}

enum epk_pin_status epk_pin_cached_status(struct epk_pin *pin)
{
    if (pin->set_done) return EPK_PIN_OK;
    uint8_t present;
    enum epk_pin_status status = epk_pin_is_set(pin, &present);
    if (status != EPK_PIN_OK) return status;
    if (!present) return EPK_PIN_NOT_SET;
    pin->set_done = true;
    return EPK_PIN_OK;
}

void epk_pin_poll_wait(struct epk_pin *pin, uint32_t now)
{
    if (pin->waiting && (uint32_t)(now - pin->failed_at) >= EPK_PIN_WAIT_MS) pin->waiting = false;
}

void epk_pin_lock(struct epk_pin *pin)
{
    pin->unlocked = false;
}

int epk_pin_unlocked(const struct epk_pin *pin)
{
    return pin->unlocked;
}

enum epk_pin_status epk_pin_parameters(struct epk_pin *pin, struct epk_pin_parameters *parameters)
{
    if (!pin->cached_valid) {
        uint8_t record[RECORD_LENGTH];
        enum epk_pin_status status = read_record(pin, record);
        if (status == EPK_PIN_OK) {
            pin->set_done = true;
            memcpy(pin->cached.salt, record + SALT, EPK_PIN_SALT_SIZE);
            pin->cached.iterations = read_iteration(record + ITER);
        }
        epk_crypto_clear(record, sizeof record);
        if (status == EPK_PIN_NOT_SET) {
            uint8_t random[EPK_PIN_SALT_SIZE + sizeof(uint32_t)];
            if (!epk_crypto_random(random, sizeof random)) {
                epk_crypto_clear(random, sizeof random);
                fputs("OpenSSL PIN salt generation failed\n", stderr);
                return EPK_PIN_ERROR;
            }
            memcpy(pin->cached.salt, random, EPK_PIN_SALT_SIZE);
            pin->cached.iterations = EPK_PIN_ITER_MIN +
                read_iteration(random + EPK_PIN_SALT_SIZE) % (EPK_PIN_ITER_MAX - EPK_PIN_ITER_MIN + 1);
            epk_crypto_clear(random, sizeof random);
        } else if (status != EPK_PIN_OK) {
            return status;
        }
        pin->cached_valid = true;
    }
    *parameters = pin->cached;
    return EPK_PIN_OK;
}

static bool derive_wrapping_key(const struct epk_pin *pin, const uint8_t *derived,
                                const uint8_t *mix, uint8_t *key)
{
    return epk_crypto_hkdf(mix, EPK_PIN_MIX_SIZE, derived, EPK_PIN_DERIVED_SIZE,
                           pin->uid, sizeof pin->uid, key, EPK_GCM_KEY_SIZE);
}

static enum epk_pin_status write_pin(struct epk_pin *pin, const struct epk_pin_parameters *parameters,
                                    const uint8_t *derived, uint8_t *wrapped)
{
    static const char materials[] = "PIN_SET_MATERIALS_V1";
    uint8_t seed[EPK_DIGEST_SIZE];
    uint8_t expanded[EPK_PIN_MIX_SIZE + EPK_GCM_IV_SIZE + EPK_GCM_KEY_SIZE];
    uint8_t key[EPK_GCM_KEY_SIZE];
    uint8_t record[RECORD_LENGTH] = {PIN_FORMAT, PIN_ACTIVE};
    enum epk_pin_status result = EPK_PIN_ERROR;

    if (!epk_crypto_random(seed, sizeof seed) ||
        !epk_crypto_hkdf(pin->uid, sizeof pin->uid, seed, sizeof seed,
                         materials, sizeof materials - 1, expanded, sizeof expanded) ||
        !derive_wrapping_key(pin, derived, expanded, key) ||
        !epk_crypto_wrap(key, expanded + EPK_PIN_MIX_SIZE,
                         expanded + EPK_PIN_MIX_SIZE + EPK_GCM_IV_SIZE, record + WRAP)) {
        fputs("OpenSSL PIN wrap failed\n", stderr);
        goto done;
    }
    write_iteration(record + ITER, parameters->iterations);
    memcpy(record + SALT, parameters->salt, EPK_PIN_SALT_SIZE);
    memcpy(record + MIX, expanded, EPK_PIN_MIX_SIZE);
    memcpy(record + IV, expanded + EPK_PIN_MIX_SIZE, EPK_GCM_IV_SIZE);
    if (epk_storage_write(pin->store, EPK_STORE_PIN, record, sizeof record) != 0) {
        perror("commit PIN record");
        goto done;
    }
    if (wrapped) memcpy(wrapped, record + WRAP, EPK_GCM_WRAP_SIZE);
    pin->set_done = true;
    pin->failures = 0;
    pin->unlocked = false;
    result = EPK_PIN_OK;

done:
    epk_crypto_clear(seed, sizeof seed);
    epk_crypto_clear(expanded, sizeof expanded);
    epk_crypto_clear(key, sizeof key);
    epk_crypto_clear(record, sizeof record);
    return result;
}

enum epk_pin_status epk_pin_set(struct epk_pin *pin, const struct epk_pin_parameters *parameters,
                                const uint8_t *derived, uint8_t *wrapped)
{
    enum epk_pin_status result = epk_pin_cached_status(pin);
    if (result == EPK_PIN_OK) return EPK_PIN_ALREADY_SET;
    if (result != EPK_PIN_NOT_SET) return result;
    if (!pin->cached_valid || pin->cached.iterations != parameters->iterations ||
        memcmp(pin->cached.salt, parameters->salt, EPK_PIN_SALT_SIZE) != 0) return EPK_PIN_BAD_PARAMETER;
    return write_pin(pin, parameters, derived, wrapped);
}

enum epk_pin_status epk_pin_verify(struct epk_pin *pin, const struct epk_pin_parameters *parameters,
                                   const uint8_t *derived, uint32_t now, struct epk_pin_attempt *attempt)
{
    *attempt = (struct epk_pin_attempt){0};
    epk_pin_poll_wait(pin, now);
    if (pin->waiting) return EPK_PIN_BUSY;
    pin->unlocked = false;

    uint8_t record[RECORD_LENGTH];
    uint8_t key[EPK_GCM_KEY_SIZE], master[EPK_GCM_KEY_SIZE];
    enum epk_pin_status result = read_record(pin, record);
    if (result != EPK_PIN_OK) goto done;
    pin->set_done = true;
    if (parameters->iterations != read_iteration(record + ITER) ||
        memcmp(parameters->salt, record + SALT, EPK_PIN_SALT_SIZE) != 0) {
        attempt->result = EPK_VERIFY_PARAMETERS;
        goto done;
    }
    int authenticated = derive_wrapping_key(pin, derived, record + MIX, key)
        ? epk_crypto_unwrap(key, record + IV, record + WRAP, master) : -1;
    if (authenticated < 0) {
        fputs("OpenSSL PIN unwrap failed\n", stderr);
        result = EPK_PIN_ERROR;
    } else if (authenticated == 0) {
        if (pin->failures < UINT8_MAX) pin->failures++;
        if (pin->failures >= EPK_PIN_FAILURE_LIMIT) {
            result = EPK_PIN_RESET_REQUIRED;
        } else {
            pin->waiting = true;
            pin->failed_at = now;
            attempt->result = EPK_VERIFY_AUTH;
            attempt->failures = pin->failures;
        }
    } else {
        pin->unlocked = true;
        pin->failures = 0;
    }

done:
    epk_crypto_clear(record, sizeof record);
    epk_crypto_clear(key, sizeof key);
    epk_crypto_clear(master, sizeof master);
    return result;
}

enum epk_pin_status epk_pin_delete(struct epk_pin *pin)
{
    uint8_t record[RECORD_LENGTH];
    enum epk_pin_status status = read_record(pin, record);
    if (status == EPK_PIN_ERROR) {
        epk_crypto_clear(record, sizeof record);
        return status;
    }
    if (status == EPK_PIN_OK) {
        record[STATE] = PIN_DELETED;
        if (epk_storage_write(pin->store, EPK_STORE_PIN, record, sizeof record) < 0) {
            perror("commit deleted PIN record");
            epk_crypto_clear(record, sizeof record);
            return EPK_PIN_ERROR;
        }
    }
    epk_crypto_clear(record, sizeof record);
    epk_crypto_clear(&pin->cached, sizeof pin->cached);
    pin->cached_valid = false;
    pin->set_done = false;
    pin->unlocked = false;
    pin->failures = 0;
    pin->waiting = false;
    pin->failed_at = 0;
    return status;
}

enum epk_pin_status epk_pin_replace(struct epk_pin *pin, const struct epk_pin_parameters *parameters,
                                    const uint8_t *new_derived)
{
    enum epk_pin_status result = epk_pin_delete(pin);
    if (result != EPK_PIN_OK) return result;
    pin->cached = *parameters;
    pin->cached_valid = true;
    return epk_pin_set(pin, parameters, new_derived, NULL);
}
