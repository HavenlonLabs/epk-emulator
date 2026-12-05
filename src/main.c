#define _POSIX_C_SOURCE 200809L
#include "epk.h"
#include "gadget.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>

#ifndef EPK_FACTORY_MODE
#define EPK_FACTORY_MODE 0
#endif

static volatile sig_atomic_t stop_requested;

static void stop(int signum)
{
    (void)signum;
    stop_requested = 1;
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "--usb") == 0) return epk_gadget_print_property(argv[2]);
    bool identity = argc == 3 && strcmp(argv[1], "--serial") == 0;
    if (!identity && !(argc == 6 && strcmp(argv[1], "--serve") == 0)) {
        fprintf(stderr, "usage: %s --usb ATTRIBUTE | --serial STATE_DIR | --serve STATE_DIR HIDG UDC_STATE SUPERVISOR_PID\n", argv[0]);
        return 2;
    }
    struct rlimit no_core = {0, 0};
    if (setrlimit(RLIMIT_CORE, &no_core) < 0) {
        perror("disable process core dumps");
        return 1;
    }
    struct sigaction action = {.sa_handler = stop};
    if (sigemptyset(&action.sa_mask) != 0 || sigaction(SIGINT, &action, NULL) != 0 ||
        sigaction(SIGTERM, &action, NULL) != 0) {
        perror("install signal handlers");
        return 1;
    }
    if (!identity) {
        char *end = NULL;
        errno = 0;
        long parent = strtol(argv[5], &end, 10);
        if (errno || *end || parent <= 1) return 2;
        if (prctl(PR_SET_PDEATHSIG, (unsigned long)SIGTERM, 0UL, 0UL, 0UL) < 0) {
            perror("watch gadget supervisor");
            return 1;
        }
        if (getppid() != parent) {
            fputs("USB supervisor exited during startup\n", stderr);
            return 1;
        }
    }
    struct epk_device *device = epk_device_open(argv[2], EPK_FACTORY_MODE != 0);
    if (!device) return 1;
    int result;
    if (identity) {
        result = printf("%s\n", epk_device_get_usb_serial(device)) > 0 && fflush(stdout) == 0 ? 0 : 1;
    } else {
        fprintf(stderr, "TEST ONLY HID serial=%s usb_serial=%s factory=%d\n",
                epk_device_get_serial(device), epk_device_get_usb_serial(device), EPK_FACTORY_MODE);
        result = epk_gadget_serve(device, argv[3], argv[4], &stop_requested);
    }
    epk_device_close(device);
    return result;
}
