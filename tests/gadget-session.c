/* Exercise the real Gadget loop and device with scripted UDC/HID syscalls. */
#define _DARWIN_C_SOURCE
#define open test_open
#define close test_close
#define poll test_poll
#define pread test_pread
#define read test_read
#define write test_write
#define fstat test_fstat
#define clock_gettime test_clock_gettime
#include "../src/transport/linux_gadget.c"
#undef open
#undef close
#undef poll
#undef pread
#undef read
#undef write
#undef fstat
#undef clock_gettime

#include "../src/device/device.h"

#undef NDEBUG
#include <assert.h>
#include <stdlib.h>

enum { WATCH = 10, STATE = 11, HID = 12 };
static const char hid_path[] = "fake-hid";
static const char state_path[] = "fake-state";
static volatile sig_atomic_t stop;
static unsigned next_step, hid_opens, hid_closes, writes;
static bool late_watch, deconfigured;
static uint8_t verify_frames[2 * EPK_REPORT_SIZE], read_frame[EPK_REPORT_SIZE];
static uint8_t sign_frames[2 * EPK_REPORT_SIZE], ping_frame[EPK_REPORT_SIZE];

struct step {
    short hid_event;
    short udc_event;
    const uint8_t *input;
    bool notify_before_write;
    bool deconfigured_on_event;
};

static const struct step steps[] = {
    {POLLIN, 0, verify_frames, false, false},
    {POLLIN, 0, verify_frames + EPK_REPORT_SIZE, false, false},
    {POLLOUT, 0, NULL, false, false},
    {POLLIN, 0, read_frame, false, false},
    {POLLOUT, 0, NULL, false, false}, /* Send only the first public key fragment. */
    {POLLOUT, POLLPRI | POLLERR, NULL, false, false}, /* Fast reset, already configured again. */
    {POLLIN, 0, read_frame, false, false},
    {POLLOUT, 0, NULL, false, false},
    {POLLIN, 0, verify_frames, false, false},
    {POLLIN, 0, verify_frames + EPK_REPORT_SIZE, false, false},
    {POLLOUT, 0, NULL, false, false},
    {POLLIN, 0, sign_frames, false, false},
    {POLLHUP, 0, NULL, false, false}, /* Endpoint disconnect between SIGN fragments. */
    {POLLIN, 0, sign_frames + EPK_REPORT_SIZE, false, false},
    {POLLIN, 0, read_frame, false, false},
    {POLLOUT, 0, NULL, false, false},
    {POLLIN, 0, verify_frames, false, false},
    {POLLIN, 0, verify_frames + EPK_REPORT_SIZE, false, false},
    {POLLOUT, 0, NULL, false, false},
    {POLLIN, 0, read_frame, false, false},
    {POLLOUT, 0, NULL, true, false}, /* Notification after HID readiness, before the write. */
    {POLLIN, 0, ping_frame, false, false},
    {POLLOUT, 0, NULL, false, false},
    {POLLIN, 0, read_frame, false, false},
    {POLLOUT, 0, NULL, false, false},
    {0, POLLPRI | POLLERR, NULL, false, true}, /* Remain deconfigured for a poll. */
    {0, POLLPRI | POLLERR, NULL, false, false},
    {POLLIN, 0, read_frame, false, false},
    {POLLOUT, 0, NULL, false, false}
};

int test_open(const char *path, int flags, ...)
{
    if (!strcmp(path, hid_path)) {
        assert((flags & (O_RDWR | O_NONBLOCK)) == (O_RDWR | O_NONBLOCK));
        hid_opens++;
        return HID;
    }
    assert(!strcmp(path, state_path));
    static bool opened_watch;
    if (opened_watch) return STATE;
    opened_watch = true;
    return WATCH;
}

int test_close(int fd)
{
    assert(fd == WATCH || fd == STATE || fd == HID);
    if (fd == HID) hid_closes++;
    return 0;
}

int test_fstat(int fd, struct stat *st)
{
    assert(fd == HID);
    st->st_mode = S_IFCHR;
    return 0;
}

ssize_t test_pread(int fd, void *out, size_t size, off_t off)
{
    const char *state = deconfigured ? "not attached\n" : "configured\n";
    size_t length = strlen(state);
    assert((fd == WATCH || fd == STATE) && size >= length && off == 0);
    memcpy(out, state, length);
    if (fd == WATCH) late_watch = false;
    return (ssize_t)length;
}

int test_clock_gettime(clockid_t clock_id, struct timespec *now)
{
    assert(clock_id == CLOCK_MONOTONIC);
    now->tv_sec = 1;
    now->tv_nsec = 0;
    return 0;
}

int test_poll(struct pollfd *fds, nfds_t count, int timeout)
{
    assert(fds[0].fd == WATCH && fds[0].events == POLLPRI);
    if (count == 1) {
        fds[0].revents = late_watch ? POLLPRI : 0;
        return late_watch;
    }
    assert(count == 2 && fds[1].fd == (deconfigured ? -1 : HID) && timeout > 0);
    if (next_step == sizeof steps / sizeof steps[0]) {
        stop = 1;
        return 0;
    }
    const struct step *step = &steps[next_step++];
    fds[0].revents = step->udc_event;
    fds[1].revents = step->hid_event;
    late_watch = step->notify_before_write;
    deconfigured = step->deconfigured_on_event;
    if (step->hid_event & POLLOUT) assert(fds[1].events & POLLOUT);
    return 1;
}

ssize_t test_read(int fd, void *out, size_t size)
{
    assert(fd == HID && size >= EPK_REPORT_SIZE);
    const struct step *step = &steps[next_step - 1];
    assert(step->input);
    memcpy(out, step->input, EPK_REPORT_SIZE);
    return EPK_REPORT_SIZE;
}

ssize_t test_write(int fd, const void *data, size_t size)
{
    static const uint8_t types[] = {
        EPK_PIN_VERIFY_RESP, EPK_READ_KEY_RESP, EPK_ERROR_RESP,
        EPK_PIN_VERIFY_RESP, EPK_ERROR_RESP, EPK_PIN_VERIFY_RESP, EPK_PONG_RESP, EPK_ERROR_RESP, EPK_ERROR_RESP
    };
    static const uint8_t sequences[] = {1, 2, 2, 1, 2, 1, 4, 2, 2};
    const uint8_t *frame = data;
    assert(fd == HID && size == EPK_REPORT_SIZE && writes < sizeof types);
    assert(frame[EPK_INDEX_OFFSET] == 0u && frame[EPK_TYPE_OFFSET] == types[writes] &&
           frame[EPK_SEQ_OFFSET] == sequences[writes]);
    if (types[writes] == EPK_ERROR_RESP) {
        const uint8_t locked[] = {0xF0, 1, 0, EPK_ERR_PIN_LOCKED, 0xF1, 1, 0, EPK_READ_KEY_REQ};
        assert(!memcmp(frame + 8, locked, sizeof locked));
    }
    writes++;
    return EPK_REPORT_SIZE;
}

int main(int argc, char **argv)
{
    assert(argc == 2);
    struct epk_device *device = epk_device_open(argv[1], false);
    assert(device);
    struct epk_pin_parameters params;
    uint8_t proof[EPK_PIN_DERIVED_SIZE] = {1};
    uint8_t wrapped[EPK_GCM_WRAP_SIZE];
    assert(epk_device_pin_parameters(device, &params) == EPK_PIN_OK);
    assert(epk_device_pin_set(device, &params, proof, wrapped) == EPK_PIN_OK);
    epk_crypto_clear(wrapped, sizeof wrapped);

    uint8_t payload[EPK_MESSAGE_SIZE], iter[4], slot[2] = {0}, digest[64];
    uint16_t length = 0;
    epk_write_le32(iter, params.iterations);
    assert(epk_tlv_append(payload, &length, EPK_TLV_PIN_SALT, params.salt, sizeof params.salt));
    assert(epk_tlv_append(payload, &length, EPK_TLV_PIN_ITER, iter, sizeof iter));
    assert(epk_tlv_append(payload, &length, EPK_TLV_PIN_WRAP, proof, sizeof proof));
    assert(epk_encode_reports(verify_frames, EPK_PIN_VERIFY_REQ, 0, 1, payload, length) == 2);

    length = 0;
    assert(epk_tlv_append(payload, &length, EPK_TLV_SLOT, slot, sizeof slot));
    assert(epk_encode_reports(read_frame, EPK_READ_KEY_REQ, 0, 2, payload, length) == 1);
    memset(digest, 'a', sizeof digest);
    assert(epk_tlv_append(payload, &length, EPK_TLV_DIGEST_HEX, digest, sizeof digest));
    assert(epk_encode_reports(sign_frames, EPK_SIGN_REQ, 0, 3, payload, length) == 2);

    length = 0;
    assert(epk_tlv_append(payload, &length, EPK_TLV_PING, slot, sizeof slot));
    assert(epk_encode_reports(ping_frame, EPK_PING_REQ, 0, 4, payload, length) == 1);

    assert(epk_gadget_serve(device, hid_path, state_path, &stop) == 0);
    assert(writes == 9 && hid_opens == 5 && hid_closes == 5);
    epk_device_close(device);
    puts("PASS USB session drops pending IN and incomplete OUT, prioritizes UDC notifications and requires PIN again");
    return 0;
}
