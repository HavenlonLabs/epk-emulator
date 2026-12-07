#define _POSIX_C_SOURCE 200809L
#include "../device/device.h"
#include "gadget.h"

#include "crypto.h"
#include "epk.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define EPK_VID 0x0483
#define EPK_PID 0x5750
#define EPK_RELEASE 0x0200
#define EPK_MANUFACTURER "STMicroelectronics"
#define EPK_PRODUCT "STM32 Custom Human interface"
#define EPK_USB_BCD 0x0200
#define EPK_USB_EP0 64
#define EPK_USB_ATTRIBUTES 0xC0
#define EPK_USB_POWER_MA 100
#define EPK_USB_INTERVAL 1

enum { STATE_POLL_MS = 50, TRANSMIT_DEADLINE_MS = 3000 };

int epk_gadget_print_property(const char *name)
{
    static const struct {
        const char *attribute;
        unsigned value;
    } numeric[] = {
        {"idVendor", EPK_VID}, {"idProduct", EPK_PID}, {"bcdDevice", EPK_RELEASE},
        {"bcdUSB", EPK_USB_BCD}, {"bMaxPacketSize0", EPK_USB_EP0},
        {"bDeviceClass", 0}, {"bDeviceSubClass", 0}, {"bDeviceProtocol", 0},
        {"bmAttributes", EPK_USB_ATTRIBUTES}, {"MaxPower", EPK_USB_POWER_MA},
        {"subclass", 0}, {"protocol", 0}, {"report_length", EPK_REPORT_SIZE},
        {"interval", EPK_USB_INTERVAL}
    };
    if (strcmp(name, "report_desc") == 0) {
        return fwrite(epk_descriptor, 1, EPK_DESCRIPTOR_SIZE, stdout) == EPK_DESCRIPTOR_SIZE &&
               fflush(stdout) == 0 ? 0 : 1;
    }
    const char *value = NULL;
    if (strcmp(name, "manufacturer") == 0) value = EPK_MANUFACTURER;
    if (strcmp(name, "product") == 0) value = EPK_PRODUCT;
    if (strcmp(name, "max_speed") == 0) value = "full-speed";
    if (value) return printf("%s\n", value) > 0 && fflush(stdout) == 0 ? 0 : 1;
    for (size_t i = 0; i < sizeof numeric / sizeof numeric[0]; i++) {
        if (strcmp(name, numeric[i].attribute) == 0) {
            /* ConfigFS HID attributes also accept decimal values. */
            return printf("%u\n", numeric[i].value) > 0 && fflush(stdout) == 0 ? 0 : 1;
        }
    }
    fprintf(stderr, "unknown USB property: %s\n", name);
    return 1;
}

static const char *timestamp(char *buffer, size_t size)
{
    time_t now = time(NULL);
    struct tm local;
    if (localtime_r(&now, &local) == NULL ||
        strftime(buffer, size, "%Y-%m-%dT%H:%M:%S%z", &local) == 0) {
        return "time-unavailable";
    }
    return buffer;
}

static void epk_log(const char *message)
{
    char ts[32];
    fprintf(stderr, "%s %s\n", timestamp(ts, sizeof ts), message);
}

static void epk_log_report_metadata(const char *direction, const uint8_t *report)
{
    char ts[32];
    fprintf(stderr, "%s %s len=%d id=0 msg=0x%02X seq=%u frag=%u/%u\n",
            timestamp(ts, sizeof ts), direction, EPK_REPORT_SIZE, report[EPK_TYPE_OFFSET],
            report[EPK_SEQ_OFFSET], report[EPK_INDEX_OFFSET], report[EPK_COUNT_OFFSET]);
}

static int configured(int state_fd)
{
    char state[40];
    ssize_t n;
    do n = pread(state_fd, state, sizeof state - 1, 0); while (n < 0 && errno == EINTR);
    if (n < 0) return -1;
    if (n == 0) {
        errno = EIO;
        return -1;
    }
    state[n] = '\0';
    return strcmp(state, "configured\n") == 0 || strcmp(state, "configured") == 0;
}

static bool disconnected_error(int code)
{
    return code == ESHUTDOWN || code == ENODEV || code == ENXIO || code == ECONNRESET || code == EPIPE;
}

static bool transient(int code)
{
    return code == EINTR || code == EAGAIN || code == EWOULDBLOCK;
}

static int close_hid(int fd)
{
    if (fd < 0 || close(fd) == 0) return 0;
    perror("close HID gadget");
    return -1;
}

static int open_hid(const char *path)
{
    int fd = open(path, O_RDWR | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) == 0) {
        if (S_ISCHR(st.st_mode)) return fd;
        errno = ENOTTY;
    }
    int saved = errno;
    close_hid(fd);
    errno = saved;
    return -1;
}

static int monotonic_ms(uint32_t *out)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
    *out = (uint32_t)((uint64_t)now.tv_sec * 1000u + (uint64_t)now.tv_nsec / 1000000u);
    return 0;
}

/* The watch and snapshot descriptors have distinct sysfs poll state. */
static int session_online(int watch_fd, int state_fd)
{
    int online = configured(state_fd);
    if (online <= 0) return online;
    struct pollfd watch = {.fd = watch_fd, .events = POLLPRI};
    int ready;
    do ready = poll(&watch, 1, 0); while (ready < 0 && errno == EINTR);
    return ready < 0 ? -1 : ready == 0;
}

static void reset_session(struct epk_device *device, struct epk_rx *rx,
                          uint8_t output[EPK_RESPONSE_CAPACITY], int *pending, int *index)
{
    epk_device_lock(device);
    epk_reset_rx(rx);
    epk_crypto_clear(output, EPK_RESPONSE_CAPACITY);
    *pending = *index = 0;
}

int epk_gadget_serve(struct epk_device *device, const char *hid_path, const char *state_path,
                     const volatile sig_atomic_t *stop_requested)
{
    epk_device_lock(device);
    int watch_fd = open(state_path, O_RDONLY | O_CLOEXEC);
    if (watch_fd < 0) {
        perror("open UDC state watch");
        return 1;
    }
    int state_fd = open(state_path, O_RDONLY | O_CLOEXEC);
    if (state_fd < 0) {
        perror("open UDC state");
        close(watch_fd);
        return 1;
    }
    int fd = -1, pending = 0, index = 0, status = 0;
    uint32_t sent_since = 0;
    uint8_t input[EPK_REPORT_SIZE + 1];
    uint8_t output[EPK_RESPONSE_CAPACITY];
    struct epk_rx rx = {0};

    if (configured(watch_fd) < 0) {
        perror("initialize UDC state watch");
        status = 1;
    }
    while (!status && !*stop_requested) {
        uint32_t now;
        if (monotonic_ms(&now) != 0) {
            perror("clock_gettime");
            status = 1;
            break;
        }
        epk_device_poll(device, now);
        int online = configured(state_fd);
        if (online < 0) {
            perror("read UDC state");
            status = 1;
            break;
        }
        if (!online && fd >= 0) {
            reset_session(device, &rx, output, &pending, &index);
            status = close_hid(fd) < 0;
            fd = -1;
            epk_log("USB deconfigured");
            if (status) break;
        }
        if (online && fd < 0) {
            fd = open_hid(hid_path);
            if (fd < 0) {
                if (errno == EINTR) continue;
                perror("open HID gadget");
                status = 1;
                break;
            }
            reset_session(device, &rx, output, &pending, &index);
            epk_log("USB configured");
        }
        if (pending > 0 && (uint32_t)(now - sent_since) >= TRANSMIT_DEADLINE_MS) {
            epk_log("HID IN deadline expired; discard pending response");
            /* 敏感响应无法送达时撤销该响应创建的事务。 */
            if (mt_is_message(output[index * EPK_REPORT_SIZE + EPK_TYPE_OFFSET]))
                mt_cancel(epk_device_mutual_session(device));
            epk_crypto_clear(output, sizeof output);
            epk_reset_rx(&rx);
            pending = index = 0;
        }

        struct pollfd events[] = {
            {.fd = watch_fd, .events = POLLPRI},
            {.fd = fd, .events = POLLIN | (pending > 0 ? POLLOUT : 0)}
        };
        int ready = poll(events, 2, STATE_POLL_MS);
        if (ready < 0) {
            if (errno == EINTR) continue;
            perror("poll HID gadget");
            status = 1;
            break;
        }
        if (!ready || *stop_requested) continue;
        /* UDC events take priority over HID readiness, even if state is configured again. */
        bool reconnect = events[0].revents || (events[1].revents & (POLLERR | POLLHUP));
        if (events[1].revents & POLLNVAL) {
            epk_log("HID descriptor invalid");
            status = 1;
            break;
        }
        if (!reconnect && (events[1].revents & POLLIN)) {
            ssize_t amount = read(fd, input, sizeof input);
            if (amount < 0 && !transient(errno)) {
                reconnect = disconnected_error(errno);
                if (!reconnect) {
                    perror("read HID report");
                    status = 1;
                    break;
                }
            } else if (amount == 0) {
                reconnect = true;
            } else if (amount > 0) {
                online = session_online(watch_fd, state_fd);
                if (online < 0) {
                    perror("check UDC state before processing report");
                    status = 1;
                    break;
                }
                reconnect = !online;
                if (!reconnect && amount == EPK_REPORT_SIZE) epk_log_report_metadata("OUT", input);
                if (!reconnect && pending > 0) {
                    if (amount == EPK_REPORT_SIZE && mt_is_message(input[EPK_TYPE_OFFSET]))
                        mt_cancel(epk_device_mutual_session(device));
                    epk_log("OUT rejected while IN response pending");
                } else if (!reconnect) {
                    if (monotonic_ms(&now) != 0) {
                        perror("clock_gettime for report");
                        status = 1;
                        break;
                    }
                    int count = epk_receive_device(device, &rx, input, (size_t)amount, now, output);
                    if (count < 0) epk_log("OUT dropped by EPK frame parser");
                    if (count > 0) {
                        pending = count;
                        index = 0;
                        sent_since = now;
                    }
                }
                epk_crypto_clear(input, sizeof input);
            }
        }
        bool send = !reconnect && (events[1].revents & POLLOUT) && pending > 0;
        if (send) {
            online = session_online(watch_fd, state_fd);
            if (online < 0) {
                perror("check UDC state before sending report");
                status = 1;
                break;
            }
            reconnect = !online;
        }
        if (send && !reconnect) {
            uint8_t *frame = output + index * EPK_REPORT_SIZE;
            ssize_t written = write(fd, frame, EPK_REPORT_SIZE);
            if (written == EPK_REPORT_SIZE) {
                epk_log_report_metadata("IN", frame);
                epk_crypto_clear(frame, EPK_REPORT_SIZE);
                if (++index == pending) pending = index = 0;
            } else if (written < 0) {
                if (!transient(errno)) {
                    reconnect = disconnected_error(errno);
                    if (!reconnect) {
                        perror("write HID report");
                        status = 1;
                        break;
                    }
                }
            } else {
                epk_log("short HID IN write");
                status = 1;
                break;
            }
        }
        if (reconnect) {
            reset_session(device, &rx, output, &pending, &index);
            status = close_hid(fd) < 0;
            fd = -1;
            epk_log("USB session changed");
            if (configured(watch_fd) < 0) {
                perror("read UDC state watch");
                status = 1;
            }
            if (!status && !events[0].revents) {
                struct pollfd watch = {.fd = watch_fd, .events = POLLPRI};
                if (poll(&watch, 1, STATE_POLL_MS) < 0 && errno != EINTR) {
                    perror("poll UDC reconnect");
                    status = 1;
                }
            }
        }
    }
    reset_session(device, &rx, output, &pending, &index);
    epk_crypto_clear(input, sizeof input);
    if (close_hid(fd) < 0) status = 1;
    if (close(state_fd) < 0) {
        perror("close UDC state");
        status = 1;
    }
    if (close(watch_fd) < 0) {
        perror("close UDC state watch");
        status = 1;
    }
    return status;
}
