#include "protocol.h"

#include <string.h>

const uint8_t epk_descriptor[EPK_DESCRIPTOR_SIZE] = {
    0x06, 0x00, 0xFF, 0x09, 0x01, 0xA1, 0x01,
    0x09, 0x02, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x40, 0x81, 0x02,
    0x09, 0x03, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91, 0x02,
    0xC0
};

enum {
    SOF = 0xA5, VERSION = 0x01,
    TYPE = EPK_TYPE_OFFSET, FLAGS = 3, SEQ = EPK_SEQ_OFFSET,
    INDEX = EPK_INDEX_OFFSET, COUNT = EPK_COUNT_OFFSET, SIZE = 7,
    DATA = 8, TOTAL = DATA + EPK_PAYLOAD_SIZE, CRC = TOTAL + 2
};

uint16_t epk_read_le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

uint32_t epk_read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void write_le16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
}

void epk_write_le32(uint8_t *p, uint32_t value)
{
    write_le16(p, (uint16_t)value);
    write_le16(p + 2, (uint16_t)(value >> 16));
}

static uint16_t crc16(const uint8_t *data, size_t length)
{
    uint16_t crc = 0xFFFF;
    for (size_t i = 0; i < length; i++) {
        crc ^= (uint16_t)(data[i] << 8);
        for (int bit = 0; bit < 8; bit++) {
            crc = (uint16_t)((crc << 1) ^ ((crc & 0x8000) ? 0x1021 : 0));
        }
    }
    return crc;
}

int epk_encode_reports(uint8_t *out, uint8_t type, uint8_t flags, uint8_t sequence,
                       const uint8_t *payload, uint16_t length)
{
    if (length > EPK_MESSAGE_SIZE || (length > 0 && payload == NULL)) {
        return -1;
    }
    int count = length == 0 ? 1 : (length + EPK_PAYLOAD_SIZE - 1) / EPK_PAYLOAD_SIZE;
    uint16_t remaining = length;
    for (int index = 0; index < count; index++, out += EPK_REPORT_SIZE) {
        uint8_t size = remaining > EPK_PAYLOAD_SIZE ? EPK_PAYLOAD_SIZE : (uint8_t)remaining;
        memset(out, 0, EPK_REPORT_SIZE);
        out[0] = SOF;
        out[1] = VERSION;
        out[TYPE] = type;
        out[FLAGS] = flags | (index == 0 ? EPK_START : 0) | (index == count - 1 ? EPK_END : 0);
        out[SEQ] = sequence;
        out[INDEX] = (uint8_t)index;
        out[COUNT] = (uint8_t)count;
        out[SIZE] = size;
        if (size > 0) memcpy(out + DATA, payload + (length - remaining), size);
        remaining -= size;
        write_le16(out + TOTAL, length);
        write_le16(out + CRC, crc16(out, CRC));
    }
    return count;
}

static void clear_message(struct epk_rx *rx)
{
    /* Fragments can contain PIN derivatives. Clear even when the frame is rejected. */
    volatile uint8_t *bytes = rx->message;
    for (size_t i = 0; i < rx->used; i++) bytes[i] = 0;
    rx->used = 0;
    rx->count = 0;
}

void epk_reset_rx(struct epk_rx *rx)
{
    clear_message(rx);
    rx->discard_remaining = 0;
}

enum epk_parse_result epk_decode_report(struct epk_rx *rx, const uint8_t *report,
                                       struct epk_message *message)
{
    const uint8_t flags = report[FLAGS], index = report[INDEX];
    const uint8_t count = report[COUNT], size = report[SIZE];
    const uint8_t type = report[TYPE], sequence = report[SEQ];
    const uint16_t total = epk_read_le16(report + TOTAL);
    if (report[0] != SOF || report[1] != VERSION || size > EPK_PAYLOAD_SIZE ||
        count == 0 || index >= count || epk_read_le16(report + CRC) != crc16(report, CRC)) {
        clear_message(rx);
        return EPK_FRAME_DROP;
    }

    if (flags & EPK_START) {
        epk_reset_rx(rx);
        rx->type = type;
        rx->sequence = sequence;
        rx->count = count;
        rx->total = total;
        rx->next = 0;
    } else if (rx->discard_remaining && rx->discard_type == type && rx->discard_sequence == sequence) {
        rx->discard_remaining--;
        return EPK_FRAME_WAIT;
    }
    if (rx->count != count || rx->next != index || rx->total != total ||
        rx->type != type || rx->sequence != sequence) {
        clear_message(rx);
        return EPK_FRAME_DROP;
    }
    *message = (struct epk_message){type, sequence, rx->message, total};
    if (total > EPK_MESSAGE_SIZE || rx->used + size > total) {
        if (total > EPK_MESSAGE_SIZE) {
            rx->discard_type = type;
            rx->discard_sequence = sequence;
            rx->discard_remaining = count - 1;
        }
        clear_message(rx);
        return EPK_FRAME_OVERFLOW;
    }
    memcpy(rx->message + rx->used, report + DATA, size);
    rx->used += size;
    rx->next++;
    if (!(flags & EPK_END)) {
        /* Firmware waits for END. A new START can always replace this message. */
        return EPK_FRAME_WAIT;
    }
    if (index != count - 1 || rx->used != total) {
        clear_message(rx);
        return EPK_FRAME_DROP;
    }
    rx->count = 0;
    return EPK_FRAME_COMPLETE;
}

bool epk_tlvs_valid(const uint8_t *data, uint16_t size)
{
    while (size > 0) {
        if (size < EPK_TLV_HEADER_SIZE) return false;
        uint16_t length = epk_read_le16(data + 1);
        if (length > size - EPK_TLV_HEADER_SIZE) return false;
        size -= EPK_TLV_HEADER_SIZE + length;
        data += EPK_TLV_HEADER_SIZE + length;
    }
    return true;
}

struct epk_tlv epk_tlv_first(const struct epk_message *message, uint8_t type)
{
    for (uint16_t offset = 0; offset < message->length;) {
        const uint8_t *field = message->data + offset;
        uint16_t length = epk_read_le16(field + 1);
        if (field[0] == type) return (struct epk_tlv){field + EPK_TLV_HEADER_SIZE, length};
        offset += EPK_TLV_HEADER_SIZE + length;
    }
    return (struct epk_tlv){0};
}

bool epk_tlv_append(uint8_t *out, uint16_t *used, uint8_t type, const void *value, uint16_t length)
{
    if (*used > EPK_MESSAGE_SIZE - EPK_TLV_HEADER_SIZE ||
        length > EPK_MESSAGE_SIZE - EPK_TLV_HEADER_SIZE - *used) return false;
    out += *used;
    out[0] = type;
    write_le16(out + 1, length);
    if (length > 0) memcpy(out + EPK_TLV_HEADER_SIZE, value, length);
    *used += EPK_TLV_HEADER_SIZE + length;
    return true;
}
