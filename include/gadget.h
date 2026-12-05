#ifndef EPK_GADGET_H
#define EPK_GADGET_H

#include <signal.h>

struct epk_device;
int epk_gadget_print_property(const char *name);
int epk_gadget_serve(struct epk_device *device, const char *hid_path, const char *state_path,
                     const volatile sig_atomic_t *stop_requested);

#endif
