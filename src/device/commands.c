#include "epk.h"

#include "crypto.h"
#include "device.h"

#include <string.h>

static int error_response(const struct epk_message *message, uint8_t code, uint8_t *out)
{
    uint8_t type = EPK_ERROR_RESP;
    switch (message->type) {
    case EPK_PING_REQ: type = EPK_PONG_RESP; break;
    case EPK_INFO_REQ: type = EPK_INFO_RESP; break;
    case EPK_PIN_SALT_REQ: type = EPK_PIN_SALT_RESP; break;
    case EPK_PIN_SET_REQ: type = EPK_PIN_SET_RESP; break;
    case EPK_PIN_VERIFY_REQ: type = EPK_PIN_VERIFY_RESP; break;
    default: break;
    }
    uint8_t payload[2 * (EPK_TLV_HEADER_SIZE + 1)];
    uint16_t size = 0;
    if (!epk_tlv_append(payload, &size, EPK_TLV_ERROR, &code, 1) ||
        !epk_tlv_append(payload, &size, EPK_TLV_ERROR_REQUEST, &message->type, 1)) return -1;
    return epk_encode_reports(out, type, EPK_RESPONSE | EPK_ERROR, message->sequence, payload, size);
}

static enum epk_error info_response(const char *serial, const char *version, uint8_t factory,
                                    uint8_t *payload, uint16_t *size)
{
    bool ok = epk_tlv_append(payload, size, EPK_TLV_SERIAL, serial, (uint16_t)strlen(serial)) &&
              epk_tlv_append(payload, size, EPK_TLV_VERSION, version, (uint16_t)strlen(version)) &&
              epk_tlv_append(payload, size, EPK_TLV_NAME, EPK_TEST_NAME, sizeof EPK_TEST_NAME - 1) &&
              epk_tlv_append(payload, size, EPK_TLV_FACTORY, &factory, 1);
    return ok ? EPK_OK : EPK_ERR_OVERFLOW;
}

static const uint8_t *required_tlv(const struct epk_message *msg, uint8_t type, uint16_t length)
{
    struct epk_tlv field = epk_tlv_first(msg, type);
    return field.length == length ? field.value : NULL;
}

static enum epk_error pin_error(enum epk_pin_status status)
{
    switch (status) {
    case EPK_PIN_OK: return EPK_OK;
    case EPK_PIN_BUSY: return EPK_ERR_BUSY;
    case EPK_PIN_ALREADY_SET: return EPK_ERR_PIN_SET;
    case EPK_PIN_BAD_PARAMETER: case EPK_PIN_REJECTED: return EPK_ERR_PARAM;
    case EPK_PIN_NOT_SET: return EPK_ERR_PIN_UNSET;
    default: return EPK_ERR_INTERNAL;
    }
}

static enum epk_error key_error(enum epk_key_status status)
{
    switch (status) {
    case EPK_KEY_OK: return EPK_OK;
    case EPK_KEY_NO_PIN: return EPK_ERR_PIN_UNSET;
    case EPK_KEY_LOCKED: return EPK_ERR_PIN_LOCKED;
    case EPK_KEY_DENIED: return EPK_ERR_UNSUPPORTED;
    case EPK_KEY_TRUST_STORAGE: return EPK_ERR_TRUST_STORAGE;
    default: return EPK_ERR_INTERNAL;
    }
}

static int hex_nibble(uint8_t byte)
{
    if (byte >= '0' && byte <= '9') return byte - '0';
    if (byte >= 'A' && byte <= 'F') return byte - 'A' + 10;
    if (byte >= 'a' && byte <= 'f') return byte - 'a' + 10;
    return -1;
}

static bool digest_from_hex(const uint8_t *hex, uint8_t *digest)
{
    if (!hex) return false;
    for (size_t i = 0; i < EPK_DIGEST_SIZE; i++) {
        int high = hex_nibble(hex[2 * i]), low = hex_nibble(hex[2 * i + 1]);
        if (high < 0 || low < 0) return false;
        digest[i] = (uint8_t)(high * 16 + low);
    }
    return true;
}

static enum epk_error key_command(struct epk_device *device, const struct epk_message *msg,
                                  uint8_t *type, uint8_t *payload, uint16_t *size)
{
    const uint8_t *slot = required_tlv(msg, EPK_TLV_SLOT, sizeof(uint16_t));
    if (!slot || epk_read_le16(slot) != 0) return EPK_ERR_PARAM;
    if (msg->type == EPK_READ_KEY_REQ && msg->length != EPK_TLV_HEADER_SIZE + sizeof(uint16_t)) {
        return EPK_ERR_PARAM;
    }
    if (msg->type == EPK_SIGN_REQ) {
        if (msg->length != 2 * EPK_TLV_HEADER_SIZE + sizeof(uint16_t) + 2 * EPK_DIGEST_SIZE) {
            return EPK_ERR_PARAM;
        }
        uint8_t digest[EPK_DIGEST_SIZE];
        uint8_t signature[EPK_SIGNATURE_SIZE];
        const uint8_t *hex = required_tlv(msg, EPK_TLV_DIGEST_HEX, 2 * EPK_DIGEST_SIZE);
        if (!digest_from_hex(hex, digest)) return EPK_ERR_PARAM;
        enum epk_error result = key_error(epk_device_sign(device, digest, signature));
        epk_crypto_clear(digest, sizeof digest);
        if (result == EPK_OK) {
            *type = EPK_SIGN_RESP;
            if (!epk_tlv_append(payload, size, EPK_TLV_SIGNATURE, signature, sizeof signature)) {
                result = EPK_ERR_INTERNAL;
            }
        }
        epk_crypto_clear(signature, sizeof signature);
        return result;
    }

    uint8_t key[EPK_PUBLIC_SIZE];
    bool generate = msg->type == EPK_GEN_KEY_REQ;
    enum epk_error result = key_error(epk_device_public_key(device, generate, key));
    if (result == EPK_OK) {
        *type = generate ? EPK_GEN_KEY_RESP : EPK_READ_KEY_RESP;
        if (!epk_tlv_append(payload, size, EPK_TLV_PUBLIC_KEY, key, sizeof key)) {
            result = generate ? EPK_ERR_OVERFLOW : EPK_ERR_INTERNAL;
        }
    }
    epk_crypto_clear(key, sizeof key);
    return result;
}

static enum epk_error pin_command(struct epk_device *device, const struct epk_message *msg, uint32_t now,
                                  uint8_t *type, uint8_t *payload, uint16_t *size)
{
    struct epk_pin_parameters params;
    if (msg->type == EPK_PIN_SALT_REQ) {
        if (msg->length != 0) return EPK_ERR_PARAM;
        enum epk_error error = pin_error(epk_device_pin_parameters(device, &params));
        if (error != EPK_OK) return error;
        uint8_t iter[sizeof params.iterations];
        epk_write_le32(iter, params.iterations);
        *type = EPK_PIN_SALT_RESP;
        bool ok = epk_tlv_append(payload, size, EPK_TLV_PIN_SALT, params.salt, sizeof params.salt) &&
                  epk_tlv_append(payload, size, EPK_TLV_PIN_ITER, iter, sizeof iter);
        return ok ? EPK_OK : EPK_ERR_OVERFLOW;
    }
    const uint8_t *salt = required_tlv(msg, EPK_TLV_PIN_SALT, sizeof params.salt);
    const uint8_t *iter = required_tlv(msg, EPK_TLV_PIN_ITER, sizeof params.iterations);
    bool modify = msg->type == EPK_PIN_MODIFY_REQ;
    const uint8_t *derived = required_tlv(msg, modify ? EPK_TLV_PIN_OLD : EPK_TLV_PIN_WRAP, EPK_PIN_DERIVED_SIZE);
    if (!salt || !iter || !derived) return EPK_ERR_PARAM;
    memcpy(params.salt, salt, sizeof params.salt);
    params.iterations = epk_read_le32(iter);
    if (modify) {
        const uint8_t *new_derived = required_tlv(msg, EPK_TLV_PIN_NEW, EPK_PIN_DERIVED_SIZE);
        if (!new_derived) return EPK_ERR_PARAM;
        *type = EPK_PIN_MODIFY_RESP;
        return pin_error(epk_device_pin_modify(device, &params, derived, new_derived, now));
    }
    if (msg->type == EPK_PIN_SET_REQ) {
        uint8_t wrapped[EPK_GCM_WRAP_SIZE];
        enum epk_error error = pin_error(epk_device_pin_set(device, &params, derived, wrapped));
        *type = EPK_PIN_SET_RESP;
        if (error == EPK_OK && !epk_tlv_append(payload, size, EPK_TLV_PIN_WRAP, wrapped, sizeof wrapped)) {
            error = EPK_ERR_OVERFLOW;
        }
        epk_crypto_clear(wrapped, sizeof wrapped);
        return error;
    }
    struct epk_pin_attempt attempt;
    enum epk_error error = pin_error(epk_device_pin_verify(device, &params, derived, now, &attempt));
    if (error != EPK_OK) return error;
    *type = EPK_PIN_VERIFY_RESP;
    bool ok = epk_tlv_append(payload, size, EPK_TLV_PIN_VERIFY, &attempt.result, 1) &&
              epk_tlv_append(payload, size, EPK_TLV_PIN_FAILURES, &attempt.failures, 1);
    return ok ? EPK_OK : EPK_ERR_OVERFLOW;
}

static enum epk_error dispatch(struct epk_device *device, const struct epk_message *msg, uint32_t now,
                               uint8_t *type, uint8_t *payload, uint16_t *size)
{
    struct mt_session *mutual = epk_device_mutual_session(device);
    if (mt_is_message(msg->type)) {
        *type = msg->type + 1u;
        return (enum epk_error)mt_command(device, mutual, msg->type, msg->data, msg->length,
                                          now, payload, EPK_MESSAGE_SIZE, size);
    }
    /* PIN 换代和工厂换钥均撤销尚未提交的事务。 */
    if (msg->type == EPK_GEN_KEY_REQ || msg->type == EPK_PIN_SET_REQ ||
        msg->type == EPK_PIN_VERIFY_REQ || msg->type == EPK_PIN_MODIFY_REQ)
        mt_cancel(mutual);
    if (msg->type >= EPK_GEN_KEY_REQ && msg->type <= EPK_PIN_STATUS_REQ && (msg->type & 1u) &&
        epk_device_reset_pending(device)) return EPK_ERR_TRUST_STORAGE;
    if (!epk_tlvs_valid(msg->data, msg->length)) return EPK_ERR_PARAM;
    switch (msg->type) {
    case EPK_PING_REQ: {
        struct epk_tlv ping = epk_tlv_first(msg, EPK_TLV_PING);
        if (!ping.value) return EPK_ERR_PARAM;
        *type = EPK_PONG_RESP;
        return epk_tlv_append(payload, size, EPK_TLV_PONG, ping.value, ping.length)
            ? EPK_OK : EPK_ERR_OVERFLOW;
    }
    case EPK_INFO_REQ:
        *type = EPK_INFO_RESP;
        return info_response(epk_device_get_serial(device), EPK_FIRMWARE_VERSION,
                             epk_device_factory_mode(device), payload, size);
    case EPK_PIN_STATUS_REQ: {
        uint8_t set = 0;
        if (msg->length != 0) return EPK_ERR_PARAM;
        if (epk_device_pin_status(device, &set) != EPK_PIN_OK) return EPK_ERR_INTERNAL;
        *type = EPK_PIN_STATUS_RESP;
        return epk_tlv_append(payload, size, EPK_TLV_PIN_STATUS, &set, 1)
            ? EPK_OK : EPK_ERR_OVERFLOW;
    }
    case EPK_RANDOM_REQ: {
        const uint8_t *length = required_tlv(msg, EPK_TLV_RANDOM_LEN, sizeof(uint16_t));
        uint8_t random[EPK_DIGEST_SIZE];
        if (!length) return EPK_ERR_PARAM;
        uint16_t n = epk_read_le16(length);
        if (n == 0 || n > sizeof random) return EPK_ERR_PARAM;
        if (!epk_crypto_random(random, sizeof random)) return EPK_ERR_INTERNAL;
        *type = EPK_RANDOM_RESP;
        return epk_tlv_append(payload, size, EPK_TLV_RANDOM, random, n) ? EPK_OK : EPK_ERR_OVERFLOW;
    }
    case EPK_GEN_KEY_REQ: case EPK_READ_KEY_REQ: case EPK_SIGN_REQ:
        return key_command(device, msg, type, payload, size);
    case EPK_PIN_SALT_REQ: case EPK_PIN_SET_REQ: case EPK_PIN_VERIFY_REQ: case EPK_PIN_MODIFY_REQ:
        return pin_command(device, msg, now, type, payload, size);
    /* This list intentionally follows the firmware request parser (0x14 is unlisted there). */
    case EPK_PONG_RESP: case EPK_INFO_RESP: case EPK_RANDOM_RESP: case EPK_GEN_KEY_RESP:
    case EPK_READ_KEY_RESP: case EPK_SIGN_RESP: case EPK_PIN_SALT_RESP: case EPK_PIN_SET_RESP:
    case EPK_PIN_VERIFY_RESP: case EPK_PIN_STATUS_RESP: case EPK_ERROR_RESP:
        return EPK_ERR_PARAM;
    default: return EPK_ERR_UNSUPPORTED;
    }
}

int epk_receive_device(struct epk_device *device, struct epk_rx *rx,
                       const uint8_t *report, size_t length, uint32_t now_ms, uint8_t *responses)
{
    struct mt_session *mutual = epk_device_mutual_session(device);
    bool mutual_rx = rx->count != 0 && mt_is_message(rx->type);
    if (!report || length != EPK_REPORT_SIZE) {
        if (mutual_rx) mt_cancel(mutual);
        epk_reset_rx(rx);
        return -1;
    }
    bool mutual_frame = mt_is_message(report[EPK_TYPE_OFFSET]);
    /* 新命令只接受请求标志。被替换的未完成敏感消息同时撤销授权。 */
    uint8_t flags = report[3];
    if (mutual_rx && (flags & EPK_START)) mt_cancel(mutual);
    if (mutual_frame && (flags & ~(EPK_START | EPK_END | EPK_ACK_REQUIRED))) {
        mt_cancel(mutual);
        epk_reset_rx(rx);
        return -1;
    }
    struct epk_message message;
    enum epk_parse_result parsed = epk_decode_report(rx, report, &message);
    if (parsed == EPK_FRAME_DROP) {
        if (mutual_frame || mutual_rx) mt_cancel(mutual);
        return -1;
    }
    if (parsed == EPK_FRAME_WAIT) return 0;
    if (parsed == EPK_FRAME_OVERFLOW) {
        if (mt_is_message(message.type)) mt_cancel(epk_device_mutual_session(device));
        return error_response(&message, EPK_ERR_OVERFLOW, responses);
    }

    uint8_t payload[EPK_MESSAGE_SIZE], type = 0;
    uint16_t size = 0;
    enum epk_error error = dispatch(device, &message, now_ms, &type, payload, &size);
    int result = error == EPK_OK
        ? epk_encode_reports(responses, type, EPK_RESPONSE, message.sequence, payload, size)
        : error_response(&message, error, responses);
    /* A complete START already cleared any prior discard state. */
    epk_reset_rx(rx);
    epk_crypto_clear(payload, sizeof payload);
    return result;
}
