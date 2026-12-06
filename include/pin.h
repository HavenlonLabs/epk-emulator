#ifndef EPK_PIN_H
#define EPK_PIN_H

#include <stddef.h>
#include <stdint.h>

#define EPK_PIN_SALT_SIZE 16
#define EPK_PIN_DERIVED_SIZE 32
#define EPK_PIN_MIX_SIZE 16
#define EPK_PIN_ITER_MIN 150000u
#define EPK_PIN_ITER_MAX 200000u
#define EPK_PIN_FAILURE_LIMIT 10u
#define EPK_PIN_WAIT_MS 10000u
#define EPK_DEVICE_UID_SIZE 12

struct epk_pin;
struct epk_storage;
struct epk_pin_parameters {
    uint8_t salt[EPK_PIN_SALT_SIZE];
    uint32_t iterations;
};

enum epk_pin_status {
    EPK_PIN_OK, EPK_PIN_ERROR, EPK_PIN_BUSY, EPK_PIN_ALREADY_SET, EPK_PIN_BAD_PARAMETER,
    EPK_PIN_NOT_SET, EPK_PIN_REJECTED, EPK_PIN_RESET_REQUIRED
};
enum epk_verify_result {
    EPK_VERIFY_OK = 0, EPK_VERIFY_UNSET = 1, EPK_VERIFY_PARAMETERS = 2,
    EPK_VERIFY_AUTH = 3, EPK_VERIFY_RESET = 4
};
struct epk_pin_attempt {
    uint8_t result;
    uint8_t failures;
};

struct epk_pin *epk_pin_create(struct epk_storage *store, const uint8_t uid[EPK_DEVICE_UID_SIZE]);
void epk_pin_destroy(struct epk_pin *pin);
enum epk_pin_status epk_pin_is_set(struct epk_pin *pin, uint8_t *out);
enum epk_pin_status epk_pin_cached_status(struct epk_pin *pin);
void epk_pin_poll_wait(struct epk_pin *pin, uint32_t now);
void epk_pin_lock(struct epk_pin *pin);
int epk_pin_unlocked(const struct epk_pin *pin);
enum epk_pin_status epk_pin_parameters(struct epk_pin *pin, struct epk_pin_parameters *parameters);
enum epk_pin_status epk_pin_set(struct epk_pin *pin, const struct epk_pin_parameters *parameters,
                                const uint8_t *derived, uint8_t *wrapped);
enum epk_pin_status epk_pin_verify(struct epk_pin *pin, const struct epk_pin_parameters *parameters,
                                   const uint8_t *derived, uint32_t now, struct epk_pin_attempt *attempt);
enum epk_pin_status epk_pin_replace(struct epk_pin *pin, const struct epk_pin_parameters *parameters,
                                    const uint8_t *new_derived);
enum epk_pin_status epk_pin_delete(struct epk_pin *pin);

#endif
