/* HID 双向绑定、受约束导入和生命周期授权。实体 EPK 与模拟器共享此业务实现。 */
#include "epk_mutual.h"

#include <string.h>

/* 各命令共用 TLV 标签，固定用途和目标字段参与后续签名。 */
enum {
    MT_VERSION = 1,
    MT_WECHATPAY_V3 = 0x01,
    MT_HUB_SOURCE = 0x02,
    MT_CREDENTIAL_ENABLE = 0x11,
    MT_CREDENTIAL_DELETE = 0x13,
    MT_SOURCE_ENABLE = 0x14,
    MT_SOURCE_DELETE = 0x15,
    MT_TTL_MS = 60000,
    TAG_VERSION = 0x60,
    TAG_STATE,
    TAG_EXECUTOR,
    TAG_FPR,
    TAG_ID,
    TAG_KEY,
    TAG_PROOF,
    TAG_NONCE,
    TAG_TX,
    TAG_CHALLENGE,
    TAG_TIME,
    TAG_PURPOSE,
    TAG_ENVELOPE,
    TAG_KEY_FPR,
    TAG_EPK_FPR = 0x6E,
    TAG_CREDENTIAL_ID = 0x6F,
    TAG_TTL = 0x70,
    TAG_SIGNATURE = 0x42
};
enum { BIND_BEGIN_RESPONSE_SIZE = 106, BIND_RECEIPT_RESPONSE_SIZE = 110, QUERY_BOUND_RESPONSE_SIZE = 118 };

enum { REC_MAGIC = 0, REC_VERSION = 4, REC_STATE = 5, REC_GENERATION = 8,
       REC_EXECUTOR = 12, REC_ID = 30, REC_KEY = 46, REC_FPR = 110,
       REC_BINDING_DIGEST = 142, REC_HASH = 174 };
/* SHA-256 覆盖头、所有字段和保留字节。 */
_Static_assert(REC_HASH + 32 == MT_RECORD_SIZE, "record size");

/* TLV 游标按合同顺序消费恰好一个字段；未知、重复和截断均无法通过。 */
struct cursor { const uint8_t *bytes; uint16_t remaining; };

static const uint8_t *take(struct cursor *c, uint8_t tag, uint8_t length)
{
    if (c->remaining < 3u + length || c->bytes[0] != tag ||
        c->bytes[1] != length || c->bytes[2] != 0) return NULL;
    const uint8_t *value = c->bytes + 3;
    c->bytes += 3u + length;
    c->remaining -= 3u + length;
    return value;
}

/* 每个响应字段长度为常量，容量验证在命令执行前完成。 */
static void emit(uint8_t *out, uint16_t *size, uint8_t tag, const void *value, uint8_t length)
{
    out += *size;
    out[0] = tag;
    out[1] = length;
    out[2] = 0;
    memcpy(out + 3, value, length);
    *size += 3u + length;
}

/* 协议限制全零随机数、全零序列号及非规范 UUID。 */
static bool nonzero(const uint8_t *p, size_t length)
{
    for (size_t i = 0; i < length; i++) if (p[i] != 0) return true;
    return false;
}

static bool valid_serial(const uint8_t *p)
{
    bool nonzero_digit = false;
    for (size_t i = 0; i < MT_SERIAL_SIZE; i++) {
        if (!((p[i] >= '0' && p[i] <= '9') || (p[i] >= 'A' && p[i] <= 'F'))) return false;
        nonzero_digit |= p[i] != '0';
    }
    return nonzero_digit;
}

static bool valid_uuid(const uint8_t *p)
{
    return (p[6] & 0xF0) == 0x40 && (p[8] & 0xC0) == 0x80;
}

bool mt_record_encode(uint8_t out[MT_RECORD_SIZE], enum mt_load state, const struct mt_record *record)
{
    memset(out, 0, MT_RECORD_SIZE);
    memcpy(out + REC_MAGIC, "ESMB", 4);
    out[REC_VERSION] = MT_VERSION;
    out[REC_STATE] = (uint8_t)state;
    if (state == MT_BOUND) {
        memcpy(out + REC_GENERATION, record->generation, 4);
        memcpy(out + REC_EXECUTOR, record->executor, 18);
        memcpy(out + REC_ID, record->id, 16);
        memcpy(out + REC_KEY, record->key, 64);
        memcpy(out + REC_FPR, record->fingerprint, 32);
        memcpy(out + REC_BINDING_DIGEST, record->binding_digest, 32);
    }
    return mt_sha256(out, REC_HASH, out + REC_HASH);
}

enum mt_load mt_record_decode(const uint8_t in[MT_RECORD_SIZE], struct mt_record *record)
{
    uint8_t hash[32];
    if (memcmp(in + REC_MAGIC, "ESMB", 4) != 0 || in[REC_VERSION] != MT_VERSION ||
        nonzero(in + 6, 2) || !mt_sha256(in, REC_HASH, hash) ||
        memcmp(hash, in + REC_HASH, sizeof hash) != 0) return MT_CORRUPT;
    if (in[REC_STATE] == MT_EMPTY || in[REC_STATE] == MT_RESETTING) {
        return nonzero(in + REC_GENERATION, REC_HASH - REC_GENERATION)
            ? MT_CORRUPT : (enum mt_load)in[REC_STATE];
    }
    if (in[REC_STATE] != MT_BOUND || !nonzero(in + REC_GENERATION, 4) ||
        !valid_serial(in + REC_EXECUTOR) || !valid_uuid(in + REC_ID) ||
        !mt_sha256(in + REC_KEY, 64, hash) || memcmp(hash, in + REC_FPR, 32) != 0)
        return MT_CORRUPT;
    memcpy(record->generation, in + REC_GENERATION, 4);
    memcpy(record->executor, in + REC_EXECUTOR, 18);
    memcpy(record->id, in + REC_ID, 16);
    memcpy(record->key, in + REC_KEY, 64);
    memcpy(record->fingerprint, in + REC_FPR, 32);
    memcpy(record->binding_digest, in + REC_BINDING_DIGEST, 32);
    return MT_BOUND;
}

void mt_cancel(struct mt_session *session)
{
    memset(session, 0, sizeof *session);
}

void mt_expire(struct mt_session *session, uint32_t now)
{
    if (session->phase != MT_IDLE && now - session->issued >= MT_TTL_MS) mt_cancel(session);
}

/* 只有紧邻验 PIN 的发起命令能认领授权；其他命令撤销待办。 */
void mt_observe_request(struct mt_session *session, uint8_t type)
{
    if ((session->phase == MT_IMPORT_PIN && type != MT_IMPORT_BEGIN && type != MT_CREDENTIAL_BEGIN) ||
        (session->phase == MT_CREDENTIAL_PENDING && type != MT_CREDENTIAL_AUTHORIZE) ||
        (session->phase == MT_IMPORT_PENDING && type != MT_VERIFY) ||
        (session->phase == MT_VERIFIED && type != MT_AUTHORIZE))
        mt_cancel(session);
}

/* 仅识别已登记的双向绑定、导入和生命周期命令。 */
bool mt_is_message(uint8_t type) { return type >= MT_QUERY && type <= MT_CREDENTIAL_AUTHORIZE + 1; }

uint8_t mt_legacy_gate(void *device)
{
    struct mt_record record;
    enum mt_load state = mt_platform_load(device, &record);
    if (state == MT_EMPTY) return MT_OK;
    return state == MT_BOUND ? MT_DISABLED : MT_STORAGE;
}

static const char *binding_serial(void *device)
{
    const char *serial = mt_platform_serial(device);
    return serial && strlen(serial) == MT_SERIAL_SIZE && valid_serial((const uint8_t *)serial)
        ? serial : NULL;
}

/* 用同一编排重建首绑原文，供 Begin 签名及回执前的记录匹配。 */
static bool binding_legacy(const struct mt_bind_context *binding, const uint8_t executor[18],
                           const char *serial, const uint8_t key[64], uint8_t digest[32])
{
    uint8_t input[180] = "HAVENLON-EPK-BINDING";
    input[21] = input[22] = input[23] = MT_VERSION;
    memcpy(input + 24, executor, 18);
    memcpy(input + 42, serial, 18);
    memcpy(input + 60, key, 64);
    memcpy(input + 124, binding->tx, 16);
    memcpy(input + 140, binding->challenge, 32);
    memcpy(input + 172, binding->time, 8);
    return mt_sha256(input, sizeof input, digest);
}

/* 绑定 Begin 嵌入 S02-A 事务。仅空记录可生成原有 ESM Commit 的规范证明。
 * 已登记的重试只能获取新 nonce，并须证明完全相同的记录。 */
static uint8_t bind_begin(void *device, struct mt_session *session, struct cursor c,
                          uint32_t now, uint8_t *out, uint16_t *size)
{
    const uint8_t *executor = take(&c, TAG_EXECUTOR, 18);
    const uint8_t *tx = take(&c, TAG_TX, 16);
    const uint8_t *challenge = take(&c, TAG_CHALLENGE, 32);
    const uint8_t *time = take(&c, TAG_TIME, 8);
    if (!executor || !tx || !challenge || !time || c.remaining || !valid_serial(executor) ||
        !valid_uuid(tx) || !nonzero(challenge, 32)) return MT_PARAM;
    uint64_t seconds = 0;
    for (size_t i = 0; i < 8; i++) seconds = (seconds << 8) | time[i];
    if (seconds > UINT64_C(253402300799)) return MT_PARAM;

    uint8_t gate = mt_platform_pin(device);
    if (gate != MT_OK) return gate;
    struct mt_record record;
    enum mt_load state = mt_platform_load(device, &record);
    if (state != MT_EMPTY && state != MT_BOUND && state != MT_STAGED) return MT_STORAGE;
    if (state != MT_EMPTY && memcmp(record.executor, executor, 18) != 0) return MT_CONFLICT;

    struct mt_bind_context *binding = &session->context.binding;
    memcpy(binding->executor, executor, 18);
    memcpy(binding->tx, tx, 16);
    memcpy(binding->challenge, challenge, 32);
    memcpy(binding->time, time, 8);
    uint8_t key[64];
    const char *serial = binding_serial(device);
    if (!serial || !mt_platform_public(device, key) ||
        !binding_legacy(binding, executor, serial, key, binding->digest)) return MT_INTERNAL;
    if (state != MT_EMPTY && memcmp(record.binding_digest, binding->digest, 32) != 0) return MT_CONFLICT;

    if (!mt_platform_random(device, session->nonce) || !nonzero(session->nonce, 32)) return MT_INTERNAL;
    emit(out, size, TAG_NONCE, session->nonce, 32);
    if (state == MT_EMPTY) {
        uint8_t sig[64];
        if (!mt_platform_live(device)) return MT_PIN_LOCKED;
        if (!mt_platform_sign(device, binding->digest, sig)) return MT_INTERNAL;
        emit(out, size, TAG_SIGNATURE, sig, 64);
    }
    session->phase = MT_BIND_PENDING;
    session->issued = now;
    return MT_OK;
}

/* P-256 r/s 必须为 [1,n-1]。在进入两个密码后端前执行相同判定。 */
static bool valid_signature(const uint8_t sig[64])
{
    static const uint8_t order[32] = {
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51
    };
    return nonzero(sig, 32) && memcmp(sig, order, 32) < 0 &&
           nonzero(sig + 32, 32) && memcmp(sig + 32, order, 32) < 0;
}

/* 验证硬件返回状态及有效性，保持错误与模拟器一致。 */
static uint8_t proof_result(int result)
{
    return result == 1 ? MT_OK : (result == 0 ? MT_PROOF : MT_INTERNAL);
}

/* ESM 按自己已认证的记录重建 B。本端用已提交记录和通过 S02-A 摘要匹配的上下文重建同一原文。 */
static uint8_t bind_receipt(void *device, const struct mt_bind_context *binding,
                            const struct mt_record *record, uint8_t *out, uint16_t *size)
{
    static const char domain[] = "HAVENLON-EPK-BIND-CONFIRM";
    uint8_t input[sizeof domain + 205], key[64], digest[32], sig[64];
    const char *serial = binding_serial(device);
    if (!serial || !mt_platform_public(device, key) ||
        !binding_legacy(binding, record->executor, serial, key, digest)) return MT_INTERNAL;
    if (memcmp(record->binding_digest, digest, sizeof digest)) return MT_CONFLICT;

    memcpy(input, domain, sizeof domain);
    uint8_t *fields = input + sizeof domain;
    fields[0] = MT_VERSION;
    memcpy(fields + 1, record->executor, 18);
    memcpy(fields + 19, serial, 18);
    memcpy(fields + 37, record->id, 16);
    memcpy(fields + 53, binding->tx, 16);
    memcpy(fields + 69, binding->challenge, 32);
    memcpy(fields + 101, binding->time, 8);
    if (!mt_sha256(key, sizeof key, fields + 109)) return MT_INTERNAL;
    memcpy(fields + 141, record->key, 64);
    if (!mt_sha256(input, sizeof input, digest)) return MT_INTERNAL;

    if (!mt_platform_live(device)) return MT_PIN_LOCKED;
    if (!mt_platform_sign(device, digest, sig) || !valid_signature(sig)) return MT_INTERNAL;
    const uint8_t bound = MT_BOUND;
    emit(out, size, TAG_STATE, &bound, 1);
    emit(out, size, TAG_FPR, record->fingerprint, 32);
    emit(out, size, TAG_SIGNATURE, sig, 64);
    return MT_OK;
}

/* 登记须持有候选 ESM 私钥，签署经 EPK 重建的 S02-A 原文摘要及 ESM 提交结果。 */
static uint8_t bind_register(void *device, struct mt_session *session, struct cursor c,
                             uint8_t *out, uint16_t *size)
{
    const uint8_t *id = take(&c, TAG_ID, 16);
    const uint8_t *key = take(&c, TAG_KEY, 64);
    const uint8_t *nonce = take(&c, TAG_NONCE, 32);
    const uint8_t *proof = take(&c, TAG_PROOF, 64);
    if (!id || !key || !nonce || !proof || c.remaining || !valid_uuid(id)) return MT_PARAM;
    uint8_t gate = mt_platform_pin(device);
    if (gate != MT_OK) return gate;
    if (session->phase != MT_BIND_PENDING || memcmp(nonce, session->nonce, 32) != 0)
        return MT_TRANSACTION;

    struct mt_record record;
    enum mt_load state = mt_platform_load(device, &record);
    if (state != MT_EMPTY && state != MT_BOUND && state != MT_STAGED) return MT_STORAGE;
    const uint8_t *binding_digest = session->context.binding.digest;
    const uint8_t *executor = session->context.binding.executor;
    if (state != MT_EMPTY && (memcmp(record.id, id, 16) || memcmp(record.key, key, 64) ||
        memcmp(record.executor, executor, 18) || memcmp(record.binding_digest, binding_digest, 32)))
        return MT_CONFLICT;
    int point = mt_check_point(key);
    if (point != 1) return point == 0 ? MT_PARAM : MT_INTERNAL;
    if (!valid_signature(proof)) return MT_PROOF;
    static const char domain[] = "HAVENLON-EPK-MUTUAL-BIND";
    uint8_t preimage[sizeof domain + 1 + 32 + 16 + 64 + 32], digest[32];
    uint8_t *p = preimage;
    memcpy(p, domain, sizeof domain); p += sizeof domain;
    *p++ = MT_VERSION;
    memcpy(p, binding_digest, 32); p += 32;
    memcpy(p, id, 16); p += 16;
    memcpy(p, key, 64); p += 64;
    memcpy(p, nonce, 32);
    if (!mt_sha256(preimage, sizeof preimage, digest)) return MT_INTERNAL;
    uint8_t verified = proof_result(mt_verify_signature(key, digest, proof));
    if (verified != MT_OK) return verified;
    if (!mt_platform_live(device)) return MT_PIN_LOCKED;

    if (state == MT_EMPTY) {
        memset(&record, 0, sizeof record);
        record.generation[0] = 1;
        memcpy(record.executor, executor, 18);
        memcpy(record.id, id, 16);
        memcpy(record.key, key, 64);
        memcpy(record.binding_digest, binding_digest, 32);
        if (!mt_sha256(key, 64, record.fingerprint)) return MT_INTERNAL;
    }
    if (state != MT_BOUND && !mt_platform_commit(device, &record)) return MT_STORAGE;

    /* 即使提交函数已回读，也从存储边界取得用于签名的完整记录。重试不写介质。 */
    struct mt_record confirmed;
    if (mt_platform_load(device, &confirmed) != MT_BOUND || memcmp(&record, &confirmed, sizeof record))
        return MT_STORAGE;
    return bind_receipt(device, &session->context.binding, &confirmed, out, size);
}

/* 导入三步校验 Executor、Binding ID 和固定导入用途；零表示无效。 */
static uint8_t import_context(struct cursor *c, const uint8_t **executor, const uint8_t **id)
{
    const uint8_t *purpose = take(c, TAG_PURPOSE, 1);
    *executor = take(c, TAG_EXECUTOR, 18);
    *id = take(c, TAG_ID, 16);
    if (!purpose || (*purpose != MT_WECHATPAY_V3 && *purpose != MT_HUB_SOURCE) ||
        !*executor || !*id || !valid_serial(*executor) || !valid_uuid(*id)) return 0;
    return *purpose;
}

static uint8_t lookup_import(void *device, const uint8_t *executor, const uint8_t *id,
                             struct mt_record *record)
{
    uint8_t gate = mt_platform_pin(device);
    if (gate != MT_OK) return gate;
    enum mt_load state = mt_platform_load(device, record);
    if (state == MT_EMPTY) return MT_UNBOUND;
    if (state != MT_BOUND) return MT_STORAGE;
    if (memcmp(record->executor, executor, 18) || memcmp(record->id, id, 16)) return MT_CONFLICT;
    return MT_OK;
}

/* A successful wire PIN Verify may authorize the registered peer on this
 * device. PIN setup, modification and an unlocked session cannot mint it. */
void mt_pin_verified(void *device, struct mt_session *session)
{
    struct mt_record record;
    uint32_t now;
    mt_cancel(session);
    if (!mt_platform_live(device) || mt_platform_load(device, &record) != MT_BOUND ||
        !mt_platform_now(&now)) return;
    memcpy(session->context.import.generation, record.generation, 4);
    memcpy(session->context.import.executor, record.executor, 18);
    memcpy(session->context.import.id, record.id, 16);
    memcpy(session->context.import.record_fpr, record.fingerprint, 32);
    session->issued = now;
    session->phase = MT_IMPORT_PIN;
}

/* 签名之前重新比对持久记录，避免沿用重新绑定前的授权。 */
static bool same_binding(const struct mt_session *session, const struct mt_record *record)
{
    return !memcmp(session->context.import.generation, record->generation, 4) &&
           !memcmp(session->context.import.executor, record->executor, 18) &&
           !memcmp(session->context.import.id, record->id, 16) &&
           !memcmp(session->context.import.record_fpr, record->fingerprint, 32);
}

static uint8_t import_deadline(uint32_t issued)
{
    uint32_t now;
    if (!mt_platform_now(&now)) return MT_INTERNAL;
    return now - issued >= MT_TTL_MS ? MT_TRANSACTION : MT_OK;
}

/* EPK 先生成导入 nonce，它也必须受 ESM 签名保护。旧 ESM 响应在新会话无法重放。 */
static uint8_t import_begin(void *device, struct mt_session *session, struct cursor c,
                            uint32_t now, uint8_t *out, uint16_t *size)
{
    const uint8_t *executor, *id;
    uint8_t purpose = import_context(&c, &executor, &id);
    if (!purpose || c.remaining) return MT_PARAM;
    struct mt_record record;
    uint8_t gate = lookup_import(device, executor, id, &record);
    if (gate != MT_OK) return gate;
    if (session->phase != MT_IMPORT_PIN) return MT_PIN_LOCKED;
    if (!same_binding(session, &record)) return MT_TRANSACTION;
    gate = import_deadline(session->issued);
    if (gate != MT_OK) return gate;
    /* 消费 PIN 授权并锁定本笔用途，再生成随机数；失败时由 mt_command 清槽。 */
    session->phase = MT_IMPORT_PENDING;
    session->context.import.purpose = purpose;
    if (!mt_platform_random(device, session->nonce) || !nonzero(session->nonce, 32)) return MT_INTERNAL;
    session->issued = now;
    emit(out, size, TAG_NONCE, session->nonce, 32);
    return MT_OK;
}

/* 两个导入预映像拥有同一个上下文前缀。每个域带一个 NUL，字段均无 TLV 头。 */
static uint8_t *import_preimage(uint8_t *p, const char *domain, size_t domain_size,
                                uint8_t purpose, const struct mt_record *record, const uint8_t *nonce,
                                const uint8_t *tx, const uint8_t *challenge)
{
    memcpy(p, domain, domain_size); p += domain_size;
    *p++ = MT_VERSION;
    *p++ = purpose;
    memcpy(p, record->executor, 18); p += 18;
    memcpy(p, record->id, 16); p += 16;
    memcpy(p, nonce, 32); p += 32;
    memcpy(p, tx, 16); p += 16;
    memcpy(p, challenge, 32); p += 32;
    return p;
}

static uint8_t verify_import(void *device, struct mt_session *session, struct cursor c,
                             uint8_t *out, uint16_t *size)
{
    const uint8_t *executor, *id;
    uint8_t purpose = import_context(&c, &executor, &id);
    if (!purpose) return MT_PARAM;
    const uint8_t *nonce = take(&c, TAG_NONCE, 32);
    const uint8_t *tx = take(&c, TAG_TX, 16);
    const uint8_t *challenge = take(&c, TAG_CHALLENGE, 32);
    const uint8_t *key = take(&c, TAG_KEY, 64);
    const uint8_t *proof = take(&c, TAG_PROOF, 64);
    if (!nonce || !tx || !challenge || !key || !proof || c.remaining ||
        !valid_uuid(tx) || !nonzero(challenge, 32)) return MT_PARAM;
    struct mt_record record;
    uint8_t gate = lookup_import(device, executor, id, &record);
    if (gate != MT_OK) return gate;
    if (session->phase != MT_IMPORT_PENDING || !same_binding(session, &record) ||
        purpose != session->context.import.purpose ||
        memcmp(session->nonce, nonce, 32)) return MT_TRANSACTION;

    int point = mt_check_point(record.key);
    if (point != 1) return point == 0 ? MT_STORAGE : MT_INTERNAL;
    point = mt_check_point(key);
    if (point != 1) return point == 0 ? MT_PARAM : MT_INTERNAL;
    if (!valid_signature(proof)) return MT_PROOF;
    static const char domain[] = "HAVENLON-ESM-IMPORT-KEY";
    uint8_t preimage[sizeof domain + 2 + 18 + 16 + 32 + 16 + 32 + 64], digest[32];
    uint8_t *p = import_preimage(preimage, domain, sizeof domain, purpose, &record, nonce, tx, challenge);
    memcpy(p, key, 64);
    if (!mt_sha256(preimage, sizeof preimage, digest)) return MT_INTERNAL;
    uint8_t verified = proof_result(mt_verify_signature(record.key, digest, proof));
    if (verified != MT_OK) return verified;

    memcpy(session->context.import.tx, tx, 16);
    memcpy(session->context.import.challenge, challenge, 32);
    uint8_t *fpr = session->context.import.key_fpr;
    if (!mt_sha256(key, 64, fpr)) return MT_INTERNAL;
    gate = import_deadline(session->issued);
    if (gate != MT_OK) return gate;
    session->phase = MT_VERIFIED;
    emit(out, size, TAG_KEY_FPR, fpr, 32);
    return MT_OK;
}

/* 在任何签名调用之前消费 RAM 授权。丢回包、签名错误和错误参数均要求重开事务。 */
static uint8_t authorize_import(void *device, struct mt_session *session, struct cursor c,
                                uint8_t *out, uint16_t *size)
{
    const uint8_t *executor, *id;
    uint8_t purpose = import_context(&c, &executor, &id);
    if (!purpose) return MT_PARAM;
    const uint8_t *nonce = take(&c, TAG_NONCE, 32);
    const uint8_t *tx = take(&c, TAG_TX, 16);
    const uint8_t *challenge = take(&c, TAG_CHALLENGE, 32);
    const uint8_t *key_fpr = take(&c, TAG_KEY_FPR, 32);
    const uint8_t *envelope = take(&c, TAG_ENVELOPE, 32);
    if (!nonce || !tx || !challenge || !key_fpr || !envelope || c.remaining ||
        !valid_uuid(tx) || !nonzero(challenge, 32)) return MT_PARAM;
    struct mt_record record;
    uint8_t gate = lookup_import(device, executor, id, &record);
    if (gate != MT_OK) return gate;
    if (session->phase != MT_VERIFIED || !same_binding(session, &record) ||
        purpose != session->context.import.purpose ||
        memcmp(session->nonce, nonce, 32) ||
        memcmp(session->context.import.tx, tx, 16) ||
        memcmp(session->context.import.challenge, challenge, 32) ||
        memcmp(session->context.import.key_fpr, key_fpr, 32)) return MT_TRANSACTION;

    static const char domain[] = "HAVENLON-EPK-IMPORT-AUTH";
    uint8_t preimage[sizeof domain + 2 + 18 + 16 + 32 + 16 + 32 + 64], digest[32], sig[64];
    uint8_t *p = import_preimage(preimage, domain, sizeof domain, purpose, &record, nonce, tx, challenge);
    memcpy(p, session->context.import.key_fpr, 32);
    memcpy(p + 32, envelope, 32);
    uint32_t issued = session->issued;
    mt_cancel(session);
    if (!mt_sha256(preimage, sizeof preimage, digest)) return MT_INTERNAL;
    if (!mt_platform_live(device)) return MT_PIN_LOCKED;
    gate = import_deadline(issued);
    if (gate != MT_OK) return gate;
    if (!mt_platform_sign(device, digest, sig) || !valid_signature(sig)) return MT_INTERNAL;
    gate = import_deadline(issued);
    if (gate != MT_OK) return gate;
    emit(out, size, TAG_SIGNATURE, sig, 64);
    return MT_OK;
}

/* 设备从当次 PIN 认领易失槽，核对绑定代际。启用、删除只能签发其各自的固定用途。 */
static uint8_t credential_operation(void *device, struct mt_session *session, struct cursor c, bool begin,
                                    uint32_t now, uint8_t *out, uint16_t *size)
{
    const uint8_t *purpose = take(&c, TAG_PURPOSE, 1);
    const uint8_t *executor = take(&c, TAG_EXECUTOR, 18);
    const uint8_t *binding = take(&c, TAG_ID, 16);
    const uint8_t *target = take(&c, TAG_CREDENTIAL_ID, 16);
    if (!purpose || (*purpose != MT_CREDENTIAL_ENABLE && *purpose != MT_CREDENTIAL_DELETE &&
                     *purpose != MT_SOURCE_ENABLE && *purpose != MT_SOURCE_DELETE) ||
        !executor || !valid_serial(executor) ||
        !binding || !valid_uuid(binding) || !target || !valid_uuid(target))
        return MT_PARAM;
    /* 此快照只用于校验当前绑定，成功或失败都不修改持久记录。 */
    struct mt_record record;
    uint8_t gate = lookup_import(device, executor, binding, &record);
    if (gate != MT_OK)
        return gate;
    if (begin && session->phase != MT_IMPORT_PIN)
        return MT_PIN_LOCKED;
    if (!begin && session->phase != MT_CREDENTIAL_PENDING)
        return MT_TRANSACTION;
    if (!same_binding(session, &record))
        return MT_TRANSACTION;
    gate = import_deadline(session->issued);
    if (gate != MT_OK)
        return gate;
    if (begin) {
        if (c.remaining)
            return MT_PARAM;
        session->phase = MT_CREDENTIAL_PENDING;
        session->issued = now;
        session->context.import.purpose = *purpose;
        memcpy(session->context.import.credential_id, target, 16);
        if (!mt_platform_random(device, session->nonce) || !nonzero(session->nonce, 32))
            return MT_INTERNAL;
        emit(out, size, TAG_NONCE, session->nonce, 32);
        return MT_OK;
    }

    /* 只接受完整有序的授权字段。与本机保存的目标、用途和随机数逐一核对。 */
    const uint8_t *nonce = take(&c, TAG_NONCE, 32);
    const uint8_t *tx = take(&c, TAG_TX, 16);
    const uint8_t *challenge = take(&c, TAG_CHALLENGE, 32);
    const uint8_t *ttl = take(&c, TAG_TTL, 4);
    const uint8_t *proof = take(&c, TAG_PROOF, 64);
    static const uint8_t duration[] = {0, 0, 0xea, 0x60};
    if (!nonce || !tx || !valid_uuid(tx) || !challenge || !nonzero(challenge, 32) || !ttl ||
        memcmp(ttl, duration, 4) || !proof || c.remaining)
        return MT_PARAM;
    if (*purpose != session->context.import.purpose ||
        memcmp(target, session->context.import.credential_id, 16) || memcmp(nonce, session->nonce, 32))
        return MT_TRANSACTION;
    if (!valid_signature(proof))
        return MT_PROOF;

    /* 两个固定域各含终止零，先验登记的 ESM 公钥，再签完全相同的上下文。 */
    static const char offer[] = "HAVENLON-ESM-CREDENTIAL-OFFER";
    static const char auth[] = "HAVENLON-EPK-CREDENTIAL-AUTH";
    uint8_t bytes[sizeof offer + 136], digest[32], signature[64];
    uint8_t *context = bytes + sizeof offer;
    memcpy(bytes, offer, sizeof offer);
    context[0] = MT_VERSION;
    context[1] = *purpose;
    memcpy(context + 2, record.executor, 18);
    memcpy(context + 20, record.id, 16);
    memcpy(context + 36, target, 16);
    memcpy(context + 52, session->nonce, 32);
    memcpy(context + 84, tx, 16);
    memcpy(context + 100, challenge, 32);
    memcpy(context + 132, duration, 4);
    if (!mt_sha256(bytes, sizeof bytes, digest))
        return MT_INTERNAL;
    gate = proof_result(mt_verify_signature(record.key, digest, proof));
    if (gate != MT_OK)
        return gate;

    /* 消费先于签名；耗时验签和签名返回时分别复查单调期限。 */
    uint32_t issued = session->issued;
    mt_cancel(session);
    uint8_t *start = context - sizeof auth;
    memcpy(start, auth, sizeof auth);
    if (!mt_sha256(start, sizeof auth + 136, digest))
        return MT_INTERNAL;
    if (!mt_platform_live(device))
        return MT_PIN_LOCKED;
    gate = import_deadline(issued);
    if (gate != MT_OK)
        return gate;
    if (!mt_platform_sign(device, digest, signature) || !valid_signature(signature))
        return MT_INTERNAL;
    gate = import_deadline(issued);
    if (gate != MT_OK)
        return gate;
    emit(out, size, TAG_SIGNATURE, signature, 64);
    return MT_OK;
}

/* 查询采用无 PIN 的非敏感状态门禁。出错不回传任何记录字段。 */
static uint8_t query(void *device, uint8_t *out, uint16_t *size)
{
    struct mt_record record;
    enum mt_load state = mt_platform_load(device, &record);
    if (state != MT_EMPTY && state != MT_BOUND) return MT_STORAGE;
    /* 两种状态都从当前身份槽计算；所有可失败的读取均先于元数据编码。 */
    uint8_t self_fingerprint[32];
    if (!mt_platform_identity_fingerprint(device, self_fingerprint)) return MT_INTERNAL;
    const uint8_t wire_state = (uint8_t)state;
    emit(out, size, TAG_STATE, &wire_state, 1);
    if (state == MT_BOUND) {
        emit(out, size, TAG_EXECUTOR, record.executor, 18);
        emit(out, size, TAG_FPR, record.fingerprint, 32);
        emit(out, size, TAG_ID, record.id, 16);
    }
    emit(out, size, TAG_EPK_FPR, self_fingerprint, sizeof self_fingerprint);
    return MT_OK;
}

/* 统一分派固定命令，先检查消息长度和输出容量，再调用对应的受约束处理器。 */
uint8_t mt_command(void *device, struct mt_session *session, uint8_t type,
                   const uint8_t *in, uint16_t len, uint32_t now,
                   uint8_t *out, uint16_t capacity, uint16_t *size)
{
    struct cursor c = {in, len};
    uint8_t status = MT_PARAM;
    const uint8_t *version = take(&c, TAG_VERSION, 1);
    *size = 0;
    mt_expire(session, now);
    mt_observe_request(session, type);
    if (type == MT_BIND_BEGIN) mt_cancel(session);
    if (version && *version == MT_VERSION) {
        /* 查询按已绑定时最长载荷检查容量，供相同发送缓冲区分片。 */
        uint16_t required = type == MT_REGISTER ? BIND_RECEIPT_RESPONSE_SIZE : BIND_BEGIN_RESPONSE_SIZE;
        if (type == MT_QUERY) required = QUERY_BOUND_RESPONSE_SIZE;
        if (type == MT_CREDENTIAL_BEGIN)
            required = 39;
        if (type == MT_CREDENTIAL_AUTHORIZE)
            required = 71;
        if (capacity < required) status = MT_OVERFLOW;
        else {
            emit(out, size, TAG_VERSION, version, 1);
            switch (type) {
            case MT_QUERY: if (!c.remaining) status = query(device, out, size); break;
            case MT_BIND_BEGIN: status = bind_begin(device, session, c, now, out, size); break;
            case MT_REGISTER: status = bind_register(device, session, c, out, size); break;
            case MT_CREDENTIAL_BEGIN:
            case MT_CREDENTIAL_AUTHORIZE:
                status =
                    credential_operation(device, session, c, type == MT_CREDENTIAL_BEGIN, now, out, size);
                break;
            case MT_IMPORT_BEGIN: status = import_begin(device, session, c, now, out, size); break;
            case MT_VERIFY: status = verify_import(device, session, c, out, size); break;
            case MT_AUTHORIZE: status = authorize_import(device, session, c, out, size); break;
            default: break;
            }
        }
    }
    if (status == MT_OK && type != MT_QUERY && !mt_platform_live(device)) status = MT_PIN_LOCKED;
    if (status != MT_OK || type == MT_REGISTER || type == MT_AUTHORIZE) mt_cancel(session);
    if (status != MT_OK) *size = 0;
    return status;
}
