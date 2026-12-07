#ifndef EPK_PROTOCOL_H
#define EPK_PROTOCOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define EPK_REPORT_SIZE 64
#define EPK_PAYLOAD_SIZE 52
#define EPK_MESSAGE_SIZE 1024
#define EPK_MAX_REPORTS ((EPK_MESSAGE_SIZE + EPK_PAYLOAD_SIZE - 1) / EPK_PAYLOAD_SIZE)
#define EPK_RESPONSE_CAPACITY (EPK_MAX_REPORTS * EPK_REPORT_SIZE)
#define EPK_TLV_HEADER_SIZE 3

#define EPK_DESCRIPTOR_SIZE 34
extern const uint8_t epk_descriptor[EPK_DESCRIPTOR_SIZE];

enum epk_message_type {
    EPK_PING_REQ = 0x01, EPK_PONG_RESP = 0x02,
    EPK_INFO_REQ = 0x03, EPK_INFO_RESP = 0x04,
    EPK_RANDOM_REQ = 0x05, EPK_RANDOM_RESP = 0x06,
    EPK_GEN_KEY_REQ = 0x07, EPK_GEN_KEY_RESP = 0x08,
    EPK_READ_KEY_REQ = 0x09, EPK_READ_KEY_RESP = 0x0A,
    EPK_SIGN_REQ = 0x0B, EPK_SIGN_RESP = 0x0C,
    EPK_PIN_SALT_REQ = 0x0D, EPK_PIN_SALT_RESP = 0x0E,
    EPK_PIN_SET_REQ = 0x0F, EPK_PIN_SET_RESP = 0x10,
    EPK_PIN_VERIFY_REQ = 0x11, EPK_PIN_VERIFY_RESP = 0x12,
    EPK_PIN_MODIFY_REQ = 0x13, EPK_PIN_MODIFY_RESP = 0x14,
    EPK_PIN_STATUS_REQ = 0x15, EPK_PIN_STATUS_RESP = 0x16,
    EPK_ERROR_RESP = 0x7F
};

enum epk_tlv_type {
    EPK_TLV_PING = 0x01, EPK_TLV_PONG = 0x02,
    EPK_TLV_SERIAL = 0x11, EPK_TLV_VERSION = 0x12, EPK_TLV_NAME = 0x13, EPK_TLV_FACTORY = 0x14,
    EPK_TLV_RANDOM_LEN = 0x21, EPK_TLV_RANDOM = 0x22,
    EPK_TLV_SLOT = 0x31, EPK_TLV_PUBLIC_KEY = 0x32,
    EPK_TLV_DIGEST_HEX = 0x41, EPK_TLV_SIGNATURE = 0x42,
    EPK_TLV_PIN_SALT = 0x51, EPK_TLV_PIN_MIX = 0x52, EPK_TLV_PIN_ITER = 0x53,
    EPK_TLV_PIN_WRAP = 0x54, EPK_TLV_PIN_STATUS = 0x55, EPK_TLV_PIN_VERIFY = 0x56,
    EPK_TLV_PIN_FAILURES = 0x57, EPK_TLV_PIN_OLD = 0x58, EPK_TLV_PIN_NEW = 0x59,
    EPK_TLV_ERROR = 0xF0, EPK_TLV_ERROR_REQUEST = 0xF1
};

enum epk_error {
    EPK_OK = 0, EPK_ERR_CRC = 1, EPK_ERR_SEQ = 2, EPK_ERR_FRAG = 3,
    EPK_ERR_OVERFLOW = 4, EPK_ERR_TIMEOUT = 5, EPK_ERR_UNSUPPORTED = 6,
    EPK_ERR_PARAM = 7, EPK_ERR_INTERNAL = 8, EPK_ERR_BUSY = 9,
    EPK_ERR_PIN_SET = 0x0A, EPK_ERR_PIN_LOCKED = 0x0B, EPK_ERR_PIN_UNSET = 0x0C,
    EPK_ERR_TRUST_STORAGE = 0x11
};

enum epk_report_offset {
    EPK_TYPE_OFFSET = 2, EPK_SEQ_OFFSET = 4, EPK_INDEX_OFFSET = 5, EPK_COUNT_OFFSET = 6
};

enum epk_flags {
    EPK_START = 1, EPK_END = 2, EPK_ACK_REQUIRED = 4,
    EPK_RESPONSE = 8, EPK_ERROR = 16
};

struct epk_rx {
    uint8_t message[EPK_MESSAGE_SIZE];
    uint16_t total;
    uint16_t used;
    uint8_t type;
    uint8_t sequence;
    uint8_t count;
    uint8_t next;
    uint8_t discard_type;
    uint8_t discard_sequence;
    uint8_t discard_remaining;
};

struct epk_message {
    uint8_t type;
    uint8_t sequence;
    const uint8_t *data;
    uint16_t length;
};

struct epk_tlv {
    const uint8_t *value;
    uint16_t length;
};

/* Complete and overflow return a message header. Its data is valid until reset. */
enum epk_parse_result { EPK_FRAME_DROP = -1, EPK_FRAME_WAIT, EPK_FRAME_COMPLETE, EPK_FRAME_OVERFLOW };
enum epk_parse_result epk_decode_report(struct epk_rx *rx, const uint8_t *report,
                                       struct epk_message *message);
void epk_reset_rx(struct epk_rx *rx);
int epk_encode_reports(uint8_t *out, uint8_t type, uint8_t flags, uint8_t sequence,
                       const uint8_t *payload, uint16_t length);
uint16_t epk_read_le16(const uint8_t *p);
uint32_t epk_read_le32(const uint8_t *p);
void epk_write_le32(uint8_t *p, uint32_t value);
bool epk_tlvs_valid(const uint8_t *data, uint16_t size);
/* Call only after epk_tlvs_valid. Duplicates resolve to their first occurrence. */
struct epk_tlv epk_tlv_first(const struct epk_message *message, uint8_t type);
bool epk_tlv_append(uint8_t *out, uint16_t *used, uint8_t type, const void *value, uint16_t length);

#endif
