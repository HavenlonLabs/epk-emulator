#define _POSIX_C_SOURCE 200809L
#define _DARWIN_C_SOURCE
#include "epk.h"
#include "crypto.h"
#include "pin.h"

#include <assert.h>
#include <errno.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#undef assert
#define assert(expr) do { if (!(expr)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); exit(1); } } while (0)

static const uint8_t initial_derived[EPK_PIN_DERIVED_SIZE] = {0x10};
static const uint8_t changed_derived[EPK_PIN_DERIVED_SIZE] = {0x20};
static const uint8_t wrong_derived[EPK_PIN_DERIVED_SIZE] = {0x30};

struct packet {
    struct epk_rx frames;
    struct epk_message message;
    uint8_t flags;
};

struct fixture {
    struct epk_device *device;
    struct epk_rx rx;
    uint32_t now;
    uint8_t sequence;
};

struct payload {
    uint8_t data[EPK_MESSAGE_SIZE];
    uint16_t size;
};

static void append(struct payload *payload, uint8_t type, const void *value, uint16_t size)
{
    assert(epk_tlv_append(payload->data, &payload->size, type, value, size));
}

static void exchange(struct fixture *fixture, uint8_t command, const struct payload *payload, struct packet *reply)
{
    uint8_t input[EPK_RESPONSE_CAPACITY], output[EPK_RESPONSE_CAPACITY];
    uint8_t seq = ++fixture->sequence;
    int n = epk_encode_reports(input, command, 0, seq, payload ? payload->data : NULL,
                               payload ? payload->size : 0);
    assert(n > 0);
    int count = 0;
    for (int i = 0; i < n; i++) {
        count = epk_receive_device(fixture->device, &fixture->rx, input + i * EPK_REPORT_SIZE,
                                   EPK_REPORT_SIZE, fixture->now, output);
        if (i != n - 1) assert(count == 0);
    }
    assert(count > 0);
    *reply = (struct packet){0};
    for (int i = 0; i < count; i++) {
        uint8_t *frame = output + i * EPK_REPORT_SIZE;
        uint8_t flags = frame[3];
        assert((flags & EPK_RESPONSE) != 0);
        assert(((flags & EPK_START) != 0) == (i == 0));
        assert(((flags & EPK_END) != 0) == (i == count - 1));
        reply->flags = flags;
        enum epk_parse_result result = epk_decode_report(&reply->frames, frame, &reply->message);
        assert(result == (i == count - 1 ? EPK_FRAME_COMPLETE : EPK_FRAME_WAIT));
    }
    assert(reply->message.sequence == seq && epk_tlvs_valid(reply->message.data, reply->message.length));
    epk_crypto_clear(input, sizeof input);
    epk_crypto_clear(output, sizeof output);
}

static struct epk_tlv field(const struct packet *reply, uint8_t type, uint16_t length)
{
    struct epk_tlv result = epk_tlv_first(&reply->message, type);
    assert(result.value && result.length == length);
    return result;
}

static void expect_ok(const struct packet *reply, uint8_t type)
{
    assert(reply->message.type == type && !(reply->flags & EPK_ERROR));
}

static void expect_error(const struct packet *reply, uint8_t response, uint8_t request, uint8_t code)
{
    assert(reply->message.type == response && (reply->flags & EPK_ERROR));
    assert(reply->message.length == 8);
    assert(field(reply, EPK_TLV_ERROR, 1).value[0] == code);
    assert(field(reply, EPK_TLV_ERROR_REQUEST, 1).value[0] == request);
}

static void verify_status(struct fixture *fixture, uint8_t wanted)
{
    struct packet reply;
    exchange(fixture, EPK_PIN_STATUS_REQ, NULL, &reply);
    expect_ok(&reply, EPK_PIN_STATUS_RESP);
    assert(field(&reply, EPK_TLV_PIN_STATUS, 1).value[0] == wanted);
}

static struct epk_pin_parameters get_parameters(struct fixture *fixture)
{
    struct packet reply;
    struct epk_pin_parameters parameters;
    exchange(fixture, EPK_PIN_SALT_REQ, NULL, &reply);
    expect_ok(&reply, EPK_PIN_SALT_RESP);
    memcpy(parameters.salt, field(&reply, EPK_TLV_PIN_SALT, sizeof parameters.salt).value,
           sizeof parameters.salt);
    parameters.iterations = epk_read_le32(field(&reply, EPK_TLV_PIN_ITER, sizeof parameters.iterations).value);
    assert(parameters.iterations >= EPK_PIN_ITER_MIN && parameters.iterations <= EPK_PIN_ITER_MAX);
    epk_reset_rx(&reply.frames);
    return parameters;
}

static struct payload pin_payload(const struct epk_pin_parameters *params,
                                  const uint8_t *derived, const uint8_t *new_derived)
{
    struct payload payload = {0};
    uint8_t iter[sizeof params->iterations];
    epk_write_le32(iter, params->iterations);
    append(&payload, EPK_TLV_PIN_SALT, params->salt, sizeof params->salt);
    append(&payload, EPK_TLV_PIN_ITER, iter, sizeof iter);
    append(&payload, new_derived ? EPK_TLV_PIN_OLD : EPK_TLV_PIN_WRAP, derived, EPK_PIN_DERIVED_SIZE);
    if (new_derived) append(&payload, EPK_TLV_PIN_NEW, new_derived, EPK_PIN_DERIVED_SIZE);
    return payload;
}

static void pin_operation(struct fixture *fixture, uint8_t command,
                          const struct epk_pin_parameters *params, const uint8_t *derived,
                          const uint8_t *new_derived, struct packet *reply)
{
    struct payload payload = pin_payload(params, derived, new_derived);
    exchange(fixture, command, &payload, reply);
    epk_crypto_clear(&payload, sizeof payload);
}

static void expect_verify(const struct packet *reply, uint8_t result, uint8_t count)
{
    expect_ok(reply, EPK_PIN_VERIFY_RESP);
    assert(field(reply, EPK_TLV_PIN_VERIFY, 1).value[0] == result);
    assert(field(reply, EPK_TLV_PIN_FAILURES, 1).value[0] == count);
}

static void key_request(struct fixture *fixture, uint8_t command, struct packet *reply)
{
    struct payload payload = {0};
    uint8_t slot[2] = {0};
    append(&payload, EPK_TLV_SLOT, slot, sizeof slot);
    exchange(fixture, command, &payload, reply);
}

static void get_public(struct fixture *fixture, uint8_t out[EPK_PUBLIC_SIZE])
{
    struct packet reply;
    key_request(fixture, EPK_READ_KEY_REQ, &reply);
    expect_ok(&reply, EPK_READ_KEY_RESP);
    memcpy(out, field(&reply, EPK_TLV_PUBLIC_KEY, EPK_PUBLIC_SIZE).value, EPK_PUBLIC_SIZE);
}

static void sign_command(struct fixture *fixture, struct packet *reply)
{
    static const char digest[] = "BA7816BF8F01CFEA414140DE5DAE2223B00361a396177a9cb410ff61f20015ad";
    struct payload payload = {0};
    uint8_t slot[2] = {0};
    append(&payload, EPK_TLV_SLOT, slot, sizeof slot);
    append(&payload, EPK_TLV_DIGEST_HEX, digest, sizeof digest - 1);
    exchange(fixture, EPK_SIGN_REQ, &payload, reply);
}

static void expect_protected_locked(struct fixture *fixture)
{
    struct packet reply;
    key_request(fixture, EPK_READ_KEY_REQ, &reply);
    expect_error(&reply, EPK_ERROR_RESP, EPK_READ_KEY_REQ, EPK_ERR_PIN_LOCKED);
    sign_command(fixture, &reply);
    expect_error(&reply, EPK_ERROR_RESP, EPK_SIGN_REQ, EPK_ERR_PIN_LOCKED);
}

static void check_signature(const uint8_t *raw_key, const uint8_t *raw_signature)
{
    uint8_t digest[EPK_DIGEST_SIZE] = {
        0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE, 0x22, 0x23,
        0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C, 0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00, 0x15, 0xAD
    };
    uint8_t point[1 + EPK_PUBLIC_SIZE] = {4};
    memcpy(point + 1, raw_key, EPK_PUBLIC_SIZE);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, "prime256v1", 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, point, sizeof point),
        OSSL_PARAM_construct_end()
    };
    EVP_PKEY_CTX *builder = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    EVP_PKEY *pub = NULL;
    assert(builder && EVP_PKEY_fromdata_init(builder) == 1 &&
           EVP_PKEY_fromdata(builder, &pub, EVP_PKEY_PUBLIC_KEY, params) == 1);
    ECDSA_SIG *signature = ECDSA_SIG_new();
    BIGNUM *r = BN_bin2bn(raw_signature, EPK_SIGNATURE_SIZE / 2, NULL);
    BIGNUM *s = BN_bin2bn(raw_signature + EPK_SIGNATURE_SIZE / 2, EPK_SIGNATURE_SIZE / 2, NULL);
    assert(signature && r && s && ECDSA_SIG_set0(signature, r, s) == 1);
    uint8_t *der = NULL;
    int length = i2d_ECDSA_SIG(signature, &der);
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_from_pkey(NULL, pub, NULL);
    assert(length > 0 && der && context && EVP_PKEY_verify_init(context) == 1 &&
           EVP_PKEY_CTX_set_signature_md(context, EVP_sha256()) == 1);
    assert(EVP_PKEY_verify(context, der, (size_t)length, digest, sizeof digest) == 1);
    digest[0] ^= 1;
    assert(EVP_PKEY_verify(context, der, (size_t)length, digest, sizeof digest) == 0);
    EVP_PKEY_CTX_free(context);
    OPENSSL_free(der);
    ECDSA_SIG_free(signature);
    EVP_PKEY_free(pub);
    EVP_PKEY_CTX_free(builder);
}

static void check_crypto(void)
{
    const uint8_t expected[] = {
        0x3C, 0xB2, 0x5F, 0x25, 0xFA, 0xAC, 0xD5, 0x7A, 0x90, 0x43, 0x4F, 0x64, 0xD0, 0x36,
        0x2F, 0x2A, 0x2D, 0x2D, 0x0A, 0x90, 0xCF, 0x1A, 0x5A, 0x4C, 0x5D, 0xB0, 0x2D, 0x56,
        0xEC, 0xC4, 0xC5, 0xBF, 0x34, 0x00, 0x72, 0x08, 0xD5, 0xB8, 0x87, 0x18, 0x58, 0x65
    };
    uint8_t salt[13], seed[22], info[10], hkdf[sizeof expected];
    for (size_t i = 0; i < sizeof salt; i++) salt[i] = (uint8_t)i;
    memset(seed, 0x0B, sizeof seed);
    for (size_t i = 0; i < sizeof info; i++) info[i] = (uint8_t)(0xF0 + i);
    assert(epk_crypto_hkdf(salt, sizeof salt, seed, sizeof seed, info, sizeof info, hkdf, sizeof hkdf));
    assert(memcmp(hkdf, expected, sizeof expected) == 0);

    const uint8_t key[EPK_GCM_KEY_SIZE] = {0}, iv[EPK_GCM_IV_SIZE] = {0}, plain[EPK_GCM_KEY_SIZE] = {0};
    const uint8_t expected_wrap[] = {
        0xCE, 0xA7, 0x40, 0x3D, 0x4D, 0x60, 0x6B, 0x6E, 0x07, 0x4E, 0xC5, 0xD3, 0xBA, 0xF3, 0x9D, 0x18,
        0x72, 0x60, 0x03, 0xCA, 0x37, 0xA6, 0x2A, 0x74, 0xD1, 0xA2, 0xF5, 0x8E, 0x75, 0x06, 0x35, 0x8E,
        0xD1, 0xD3, 0x08, 0x4C, 0x99, 0xAA, 0x8A, 0x9F, 0xDA, 0xBB, 0x3E, 0x83, 0xEB, 0x28, 0xC1, 0x5D
    };
    uint8_t raw[EPK_GCM_WRAP_SIZE], decoded[EPK_GCM_KEY_SIZE];
    assert(epk_crypto_wrap(key, iv, plain, raw));
    assert(memcmp(raw, expected_wrap, sizeof expected_wrap) == 0);
    assert(epk_crypto_unwrap(key, iv, raw, decoded) == 1 && !memcmp(decoded, plain, sizeof decoded));
    raw[sizeof raw - 1] ^= 1;
    assert(epk_crypto_unwrap(key, iv, raw, decoded) == 0);
    puts("PASS OpenSSL HKDF RFC 5869 case 1, AES-256-GCM ciphertext and tag rejection");
}

static void check_frames(struct fixture *fixture)
{
    struct packet reply;
    struct payload payload = {0};
    uint8_t data[EPK_MESSAGE_SIZE - EPK_TLV_HEADER_SIZE];
    memset(data, 0xA1, sizeof data);
    append(&payload, EPK_TLV_PING, data, sizeof data);
    exchange(fixture, EPK_PING_REQ, &payload, &reply);
    expect_ok(&reply, EPK_PONG_RESP);
    assert(memcmp(data, field(&reply, EPK_TLV_PONG, sizeof data).value, sizeof data) == 0);

    uint8_t frames[EPK_RESPONSE_CAPACITY], output[EPK_RESPONSE_CAPACITY];
    assert(epk_encode_reports(frames, EPK_PING_REQ, 0, 3, payload.data, payload.size) == EPK_MAX_REPORTS);
    assert(epk_receive_device(fixture->device, &fixture->rx, frames, EPK_REPORT_SIZE, 0, output) == 0);
    frames[2 * EPK_REPORT_SIZE - 1] ^= 1;
    assert(epk_receive_device(fixture->device, &fixture->rx, frames + EPK_REPORT_SIZE,
                              EPK_REPORT_SIZE, 0, output) == -1);
    frames[2 * EPK_REPORT_SIZE - 1] ^= 1;
    assert(epk_receive_device(fixture->device, &fixture->rx, frames + EPK_REPORT_SIZE,
                              EPK_REPORT_SIZE, 0, output) == -1);
    assert(epk_receive_device(fixture->device, &fixture->rx, frames, EPK_REPORT_SIZE - 1, 0, output) == -1);
    assert(epk_receive_device(fixture->device, &fixture->rx, frames, EPK_REPORT_SIZE, 0, output) == 0);
    epk_reset_rx(&fixture->rx);
    assert(epk_receive_device(fixture->device, &fixture->rx, frames + EPK_REPORT_SIZE,
                              EPK_REPORT_SIZE, 0, output) == -1);

    /* CRC bytes are fixed independent fixtures (CRC-16/CCITT-FALSE). */
    const uint8_t invalid_reports[][EPK_REPORT_SIZE] = {
        {0xA5, 1, EPK_PING_REQ, EPK_START, 0xF0, 0, 20, 0, [60] = 1, 4, 0x08, 0x7E},
        {0xA5, 1, EPK_PING_REQ, EPK_START | EPK_END, 0xF1, 0, 1, 3, [60] = 2, 0, 0x45, 0xC3},
        {0xA5, 1, EPK_PING_REQ, EPK_START | EPK_END, 0xF2, 0, 2, 0, [62] = 0xEA, 0xA1}
    };
    for (size_t i = 0; i < 2; i++) {
        assert(epk_receive_device(fixture->device, &fixture->rx, invalid_reports[i],
                                  EPK_REPORT_SIZE, 0, output) == 1);
        reply = (struct packet){0};
        reply.flags = output[3];
        assert(epk_decode_report(&reply.frames, output, &reply.message) == EPK_FRAME_COMPLETE);
        expect_error(&reply, EPK_PONG_RESP, EPK_PING_REQ, EPK_ERR_OVERFLOW);
    }
    assert(epk_receive_device(fixture->device, &fixture->rx, invalid_reports[2],
                              EPK_REPORT_SIZE, 0, output) == -1);
    uint8_t other[EPK_RESPONSE_CAPACITY];
    assert(epk_encode_reports(other, EPK_PING_REQ, 0, 4, payload.data, payload.size) == EPK_MAX_REPORTS);
    assert(epk_receive_device(fixture->device, &fixture->rx, frames, EPK_REPORT_SIZE, 0, output) == 0);
    assert(epk_receive_device(fixture->device, &fixture->rx, other + EPK_REPORT_SIZE,
                              EPK_REPORT_SIZE, 0, output) == -1);
    assert(epk_receive_device(fixture->device, &fixture->rx, frames + EPK_REPORT_SIZE,
                              EPK_REPORT_SIZE, 0, output) == -1);
    payload.size = 0;
    append(&payload, EPK_TLV_PING, NULL, 0);
    append(&payload, EPK_TLV_PING, data, 1);
    exchange(fixture, EPK_PING_REQ, &payload, &reply);
    expect_ok(&reply, EPK_PONG_RESP);
    (void)field(&reply, EPK_TLV_PONG, 0);
    payload.size--;
    exchange(fixture, EPK_PING_REQ, &payload, &reply);
    expect_error(&reply, EPK_PONG_RESP, EPK_PING_REQ, EPK_ERR_PARAM);
    exchange(fixture, EPK_PIN_MODIFY_RESP, NULL, &reply);
    expect_error(&reply, EPK_ERROR_RESP, EPK_PIN_MODIFY_RESP, EPK_ERR_UNSUPPORTED);
    exchange(fixture, EPK_PIN_VERIFY_RESP, NULL, &reply);
    expect_error(&reply, EPK_ERROR_RESP, EPK_PIN_VERIFY_RESP, EPK_ERR_PARAM);
    exchange(fixture, 0x99, NULL, &reply);
    expect_error(&reply, EPK_ERROR_RESP, 0x99, EPK_ERR_UNSUPPORTED);
    puts("PASS 20-fragment round trip, CRC, overflow, sequence, premature END, TLV and error mapping");
}

static void check_info_random(struct fixture *fixture, uint8_t factory)
{
    struct packet reply;
    exchange(fixture, EPK_INFO_REQ, NULL, &reply);
    expect_ok(&reply, EPK_INFO_RESP);
    assert(memcmp(epk_device_get_serial(fixture->device), field(&reply, EPK_TLV_SERIAL, 18).value, 18) == 0);
    assert(strncmp(epk_device_get_serial(fixture->device), "FF", 2) == 0);
    assert(strlen(epk_device_get_usb_serial(fixture->device)) == 12 && strncmp(epk_device_get_usb_serial(fixture->device), "EF", 2) == 0);
    assert(memcmp(field(&reply, EPK_TLV_NAME, sizeof EPK_TEST_NAME - 1).value,
                  EPK_TEST_NAME, sizeof EPK_TEST_NAME - 1) == 0);
    assert(memcmp(field(&reply, EPK_TLV_VERSION, sizeof EPK_FIRMWARE_VERSION - 1).value,
                  EPK_FIRMWARE_VERSION, sizeof EPK_FIRMWARE_VERSION - 1) == 0);
    assert(field(&reply, EPK_TLV_FACTORY, 1).value[0] == factory);
    struct payload request = {0};
    const uint8_t size[] = {EPK_DIGEST_SIZE, 0};
    append(&request, EPK_TLV_RANDOM_LEN, size, sizeof size);
    exchange(fixture, EPK_RANDOM_REQ, &request, &reply);
    expect_ok(&reply, EPK_RANDOM_RESP);
    uint8_t first[EPK_DIGEST_SIZE];
    memcpy(first, field(&reply, EPK_TLV_RANDOM, sizeof first).value, sizeof first);
    exchange(fixture, EPK_RANDOM_REQ, &request, &reply);
    assert(memcmp(first, field(&reply, EPK_TLV_RANDOM, sizeof first).value, sizeof first) != 0);
    request.data[EPK_TLV_HEADER_SIZE] = EPK_DIGEST_SIZE + 1;
    exchange(fixture, EPK_RANDOM_REQ, &request, &reply);
    expect_error(&reply, EPK_ERROR_RESP, EPK_RANDOM_REQ, EPK_ERR_PARAM);
}

static void restart_check(const char *directory)
{
    struct fixture fixture = {.device = epk_device_open(directory, false)};
    assert(fixture.device);
    verify_status(&fixture, 1);
    struct packet reply;
    expect_protected_locked(&fixture);
    struct epk_pin_parameters parameters = get_parameters(&fixture);
    pin_operation(&fixture, EPK_PIN_VERIFY_REQ, &parameters, changed_derived, NULL, &reply);
    expect_verify(&reply, EPK_VERIFY_OK, 0);
    epk_device_close(fixture.device);
}

static size_t read_test_record(const char *path, uint8_t *bytes, size_t max)
{
    FILE *file = fopen(path, "rb");
    assert(file);
    size_t length = fread(bytes, 1, max, file);
    assert(!ferror(file) && feof(file));
    assert(fclose(file) == 0);
    return length;
}

static void cleanup_directory(const char *directory)
{
    static const char *const files[] = {".lock", "device-uid", "slot0.der", "pin-record", "esm-binding.v1", ".atomic-write"};
    for (size_t i = 0; i < sizeof files / sizeof files[0]; i++) {
        char path[512];
        int size = snprintf(path, sizeof path, "%s/%s", directory, files[i]);
        assert(size > 0 && (size_t)size < sizeof path);
        assert(unlink(path) == 0 || errno == ENOENT);
    }
    assert(rmdir(directory) == 0);
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "--restart-check") == 0) {
        restart_check(argv[2]);
        return 0;
    }
    assert(argc == 1);
    check_crypto();
    const uint8_t descriptor[] = {
        0x06, 0x00, 0xFF, 0x09, 0x01, 0xA1, 0x01, 0x09, 0x02, 0x15, 0x00, 0x26, 0xFF, 0x00,
        0x75, 0x08, 0x95, 0x40, 0x81, 0x02, 0x09, 0x03, 0x15, 0x00, 0x26, 0xFF, 0x00,
        0x75, 0x08, 0x95, 0x40, 0x91, 0x02, 0xC0
    };
    assert(sizeof descriptor == EPK_DESCRIPTOR_SIZE && !memcmp(descriptor, epk_descriptor, sizeof descriptor));
    puts("PASS frozen 34-byte report descriptor");

    char directory[] = "/tmp/epk-check-XXXXXXXX";
    assert(mkdtemp(directory));
    struct fixture fixture = {.device = epk_device_open(directory, false), .now = UINT32_MAX - 500u};
    assert(fixture.device);
    struct packet reply;
    uint8_t original[EPK_PUBLIC_SIZE], after[EPK_PUBLIC_SIZE];
    char serial[19], usb[13];
    memcpy(serial, epk_device_get_serial(fixture.device), sizeof serial);
    memcpy(usb, epk_device_get_usb_serial(fixture.device), sizeof usb);
    check_frames(&fixture);
    check_info_random(&fixture, 0);
    verify_status(&fixture, 0);
    key_request(&fixture, EPK_GEN_KEY_REQ, &reply);
    expect_error(&reply, EPK_ERROR_RESP, EPK_GEN_KEY_REQ, EPK_ERR_UNSUPPORTED);
    key_request(&fixture, EPK_READ_KEY_REQ, &reply);
    expect_error(&reply, EPK_ERROR_RESP, EPK_READ_KEY_REQ, EPK_ERR_PIN_UNSET);
    sign_command(&fixture, &reply);
    expect_error(&reply, EPK_ERROR_RESP, EPK_SIGN_REQ, EPK_ERR_PIN_LOCKED);

    struct epk_pin_parameters blank = {0};
    pin_operation(&fixture, EPK_PIN_SET_REQ, &blank, initial_derived, NULL, &reply);
    expect_error(&reply, EPK_PIN_SET_RESP, EPK_PIN_SET_REQ, EPK_ERR_PARAM);
    pin_operation(&fixture, EPK_PIN_VERIFY_REQ, &blank, initial_derived, NULL, &reply);
    expect_error(&reply, EPK_PIN_VERIFY_RESP, EPK_PIN_VERIFY_REQ, EPK_ERR_PIN_UNSET);
    pin_operation(&fixture, EPK_PIN_MODIFY_REQ, &blank, initial_derived, changed_derived, &reply);
    expect_error(&reply, EPK_ERROR_RESP, EPK_PIN_MODIFY_REQ, EPK_ERR_PIN_UNSET);

    struct epk_pin_parameters parameters = get_parameters(&fixture);
    struct epk_pin_parameters repeated = get_parameters(&fixture);
    assert(parameters.iterations == repeated.iterations && !memcmp(parameters.salt, repeated.salt, sizeof parameters.salt));
    pin_operation(&fixture, EPK_PIN_SET_REQ, &parameters, initial_derived, NULL, &reply);
    expect_ok(&reply, EPK_PIN_SET_RESP);
    (void)field(&reply, EPK_TLV_PIN_WRAP, EPK_GCM_WRAP_SIZE);
    epk_reset_rx(&reply.frames);
    pin_operation(&fixture, EPK_PIN_SET_REQ, &parameters, initial_derived, NULL, &reply);
    expect_error(&reply, EPK_PIN_SET_RESP, EPK_PIN_SET_REQ, EPK_ERR_PIN_SET);
    verify_status(&fixture, 1);
    expect_protected_locked(&fixture);
    pin_operation(&fixture, EPK_PIN_VERIFY_REQ, &parameters, initial_derived, NULL, &reply);
    expect_verify(&reply, EPK_VERIFY_OK, 0);
    get_public(&fixture, original);
    sign_command(&fixture, &reply);
    expect_ok(&reply, EPK_SIGN_RESP);
    check_signature(original, field(&reply, EPK_TLV_SIGNATURE, EPK_SIGNATURE_SIZE).value);
    epk_device_lock(fixture.device);
    expect_protected_locked(&fixture);
    pin_operation(&fixture, EPK_PIN_VERIFY_REQ, &parameters, initial_derived, NULL, &reply);
    expect_verify(&reply, EPK_VERIFY_OK, 0);
    puts("PASS production-mode GEN_KEY gate, READ_KEY gate, P-256 raw X/Y and raw R/S prehashed signature");

    pin_operation(&fixture, EPK_PIN_VERIFY_REQ, &blank, initial_derived, NULL, &reply);
    expect_verify(&reply, EPK_VERIFY_PARAMETERS, 0);
    expect_protected_locked(&fixture);
    pin_operation(&fixture, EPK_PIN_VERIFY_REQ, &parameters, wrong_derived, NULL, &reply);
    expect_verify(&reply, EPK_VERIFY_AUTH, 1);
    expect_protected_locked(&fixture);
    epk_reset_rx(&fixture.rx);
    epk_device_lock(fixture.device);
    fixture.now += EPK_PIN_WAIT_MS - 1;
    pin_operation(&fixture, EPK_PIN_VERIFY_REQ, &parameters, initial_derived, NULL, &reply);
    expect_error(&reply, EPK_PIN_VERIFY_RESP, EPK_PIN_VERIFY_REQ, EPK_ERR_BUSY);
    pin_operation(&fixture, EPK_PIN_MODIFY_REQ, &parameters, initial_derived, changed_derived, &reply);
    expect_error(&reply, EPK_ERROR_RESP, EPK_PIN_MODIFY_REQ, EPK_ERR_BUSY);
    fixture.now++;
    pin_operation(&fixture, EPK_PIN_MODIFY_REQ, &parameters, initial_derived, changed_derived, &reply);
    expect_ok(&reply, EPK_PIN_MODIFY_RESP);
    assert(reply.message.length == 0);
    repeated = get_parameters(&fixture);
    assert(parameters.iterations == repeated.iterations && !memcmp(parameters.salt, repeated.salt, sizeof parameters.salt));
    expect_protected_locked(&fixture);
    pin_operation(&fixture, EPK_PIN_VERIFY_REQ, &parameters, initial_derived, NULL, &reply);
    expect_verify(&reply, EPK_VERIFY_AUTH, 1);
    puts("PASS PIN set/modify/verify, 10 s BUSY across reconnect, 32-bit tick rollover");

    epk_device_close(fixture.device);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        execl(argv[0], argv[0], "--restart-check", directory, (char *)NULL);
        _exit(127);
    }
    int wait_status;
    assert(waitpid(pid, &wait_status, 0) == pid && WIFEXITED(wait_status) && WEXITSTATUS(wait_status) == 0);
    fixture.device = epk_device_open(directory, false);
    assert(fixture.device);
    assert(!strcmp(serial, epk_device_get_serial(fixture.device)) && !strcmp(usb, epk_device_get_usb_serial(fixture.device)));
    assert(!epk_device_open(directory, false));
    expect_protected_locked(&fixture);
    pin_operation(&fixture, EPK_PIN_VERIFY_REQ, &parameters, changed_derived, NULL, &reply);
    expect_verify(&reply, EPK_VERIFY_OK, 0);
    get_public(&fixture, after);
    assert(memcmp(original, after, sizeof original) == 0);
    puts("PASS separate-process restart, stable test identity and key, RAM counters and unlock cleared");

    char path[512];
    int path_len = snprintf(path, sizeof path, "%s/pin-record", directory);
    assert(path_len > 0 && (size_t)path_len < sizeof path);
    uint8_t record_before[128], record_after[128];
    size_t record_size = read_test_record(path, record_before, sizeof record_before);
    for (unsigned fail_count = 1; fail_count <= EPK_PIN_FAILURE_LIMIT; fail_count++) {
        pin_operation(&fixture, EPK_PIN_VERIFY_REQ, &parameters, wrong_derived, NULL, &reply);
        if (fail_count < EPK_PIN_FAILURE_LIMIT) expect_verify(&reply, EPK_VERIFY_AUTH, (uint8_t)fail_count);
        else expect_verify(&reply, EPK_VERIFY_RESET, 0);
        fixture.now += EPK_PIN_WAIT_MS;
    }
    assert(read_test_record(path, record_after, sizeof record_after) == record_size && record_size > 2);
    assert(record_before[0] == record_after[0] && record_before[1] != record_after[1]);
    assert(memcmp(record_before + 2, record_after + 2, record_size - 2) == 0);
    epk_crypto_clear(record_before, sizeof record_before);
    epk_crypto_clear(record_after, sizeof record_after);
    verify_status(&fixture, 0);
    key_request(&fixture, EPK_READ_KEY_REQ, &reply);
    expect_error(&reply, EPK_ERROR_RESP, EPK_READ_KEY_REQ, EPK_ERR_PIN_UNSET);
    epk_device_close(fixture.device);
    fixture.device = epk_device_open(directory, false);
    assert(fixture.device);
    verify_status(&fixture, 0);
    parameters = get_parameters(&fixture);
    pin_operation(&fixture, EPK_PIN_SET_REQ, &parameters, changed_derived, NULL, &reply);
    expect_ok(&reply, EPK_PIN_SET_RESP);
    expect_protected_locked(&fixture);
    pin_operation(&fixture, EPK_PIN_VERIFY_REQ, &parameters, changed_derived, NULL, &reply);
    expect_verify(&reply, EPK_VERIFY_OK, 0);
    get_public(&fixture, after);
    assert(memcmp(original, after, sizeof original) != 0);
    assert(!strcmp(serial, epk_device_get_serial(fixture.device)) && !strcmp(usb, epk_device_get_usb_serial(fixture.device)));
    epk_device_close(fixture.device);
    puts("PASS tenth authentication failure persists PIN deletion and rotates slot 0");

    fixture.device = epk_device_open(directory, true);
    assert(fixture.device);
    check_info_random(&fixture, 1);
    key_request(&fixture, EPK_GEN_KEY_REQ, &reply);
    expect_ok(&reply, EPK_GEN_KEY_RESP);
    memcpy(original, field(&reply, EPK_TLV_PUBLIC_KEY, EPK_PUBLIC_SIZE).value, sizeof original);
    assert(memcmp(original, after, sizeof original) != 0);
    expect_protected_locked(&fixture);
    pin_operation(&fixture, EPK_PIN_VERIFY_REQ, &parameters, changed_derived, NULL, &reply);
    expect_verify(&reply, EPK_VERIFY_OK, 0);
    get_public(&fixture, after);
    assert(memcmp(original, after, sizeof original) == 0);
    sign_command(&fixture, &reply);
    expect_ok(&reply, EPK_SIGN_RESP);
    check_signature(original, field(&reply, EPK_TLV_SIGNATURE, EPK_SIGNATURE_SIZE).value);
    struct stat st;
    assert(stat(path, &st) == 0 && (st.st_mode & 0777) == 0600);
    assert(chmod(path, 0644) == 0);
    exchange(&fixture, EPK_PIN_STATUS_REQ, NULL, &reply);
    expect_error(&reply, EPK_ERROR_RESP, EPK_PIN_STATUS_REQ, EPK_ERR_INTERNAL);
    key_request(&fixture, EPK_READ_KEY_REQ, &reply);
    expect_error(&reply, EPK_ERROR_RESP, EPK_READ_KEY_REQ, EPK_ERR_INTERNAL);
    assert(chmod(path, 0600) == 0);

    assert(snprintf(path, sizeof path, "%s/slot0.der", directory) > 0);
    assert(chmod(path, 0644) == 0);
    key_request(&fixture, EPK_READ_KEY_REQ, &reply);
    expect_error(&reply, EPK_ERROR_RESP, EPK_READ_KEY_REQ, EPK_ERR_INTERNAL);
    sign_command(&fixture, &reply);
    expect_error(&reply, EPK_ERROR_RESP, EPK_SIGN_REQ, EPK_ERR_INTERNAL);
    assert(chmod(path, 0600) == 0);
    epk_device_close(fixture.device);
    cleanup_directory(directory);
    puts("PASS factory GEN_KEY/sign and permission failure does not map to PIN unset");
    return 0;
}
