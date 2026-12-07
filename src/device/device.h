#ifndef EPK_DEVICE_H
#define EPK_DEVICE_H

#include "epk.h"
#include "pin.h"
#include "epk_mutual.h"

struct mt_session *epk_device_mutual_session(struct epk_device *device);
bool epk_device_reset_pending(struct epk_device *device);
bool epk_device_factory_mode(const struct epk_device *device);
enum epk_pin_status epk_device_pin_status(struct epk_device *device, uint8_t *out);
enum epk_pin_status epk_device_pin_parameters(struct epk_device *device, struct epk_pin_parameters *parameters);
enum epk_pin_status epk_device_pin_set(struct epk_device *device, const struct epk_pin_parameters *parameters,
                                       const uint8_t *derived, uint8_t *wrapped);
enum epk_pin_status epk_device_pin_verify(struct epk_device *device, const struct epk_pin_parameters *parameters,
                                          const uint8_t *derived, uint32_t now, struct epk_pin_attempt *attempt);
enum epk_pin_status epk_device_pin_modify(struct epk_device *device, const struct epk_pin_parameters *parameters,
                                          const uint8_t *old_derived, const uint8_t *new_derived, uint32_t now);

enum epk_key_status { EPK_KEY_OK, EPK_KEY_ERROR, EPK_KEY_NO_PIN, EPK_KEY_LOCKED, EPK_KEY_DENIED, EPK_KEY_TRUST_STORAGE };
enum epk_key_status epk_device_public_key(struct epk_device *device, bool regenerate, uint8_t *out);
enum epk_key_status epk_device_sign(struct epk_device *device, const uint8_t *digest, uint8_t *out);

#endif
