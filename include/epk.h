#ifndef EPK_EMULATOR_H
#define EPK_EMULATOR_H

#include "protocol.h"

#define EPK_TEST_NAME "Havenlon EPK Emulator (TEST ONLY)"
#define EPK_FIRMWARE_VERSION "v1.0.3.610"

struct epk_device;
struct epk_device *epk_device_open(const char *directory, bool factory);
void epk_device_close(struct epk_device *device);
const char *epk_device_get_serial(const struct epk_device *device);
const char *epk_device_get_usb_serial(const struct epk_device *device);
/* USB session boundary. Keep PIN record and failure protection intact. */
void epk_device_lock(struct epk_device *device);
void epk_device_poll(struct epk_device *device, uint32_t now);

/* Handles one report using an open device and a caller-owned reassembly context. */
int epk_receive_device(struct epk_device *device, struct epk_rx *rx,
                       const uint8_t *report, size_t length, uint32_t now_ms,
                       uint8_t *responses);

#endif
