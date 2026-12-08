/* 双向绑定及逐笔授权共用的协议编号、会话与平台边界。 */
#ifndef EPK_MUTUAL_H
#define EPK_MUTUAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* 两端共享的 HID 编号。响应编号紧随请求编号。 */
enum {
    MT_QUERY = 0x17,
    MT_BIND_BEGIN = 0x19,
    MT_REGISTER = 0x1B,
    MT_VERIFY = 0x1D,
    MT_AUTHORIZE = 0x1F,
    MT_IMPORT_BEGIN = 0x21,
    /* 生命周期发起及签名命令，各自使用紧邻的偶数响应编号。 */
    MT_CREDENTIAL_BEGIN = 0x23,
    MT_CREDENTIAL_AUTHORIZE = 0x25
};
enum {
    MT_OK = 0, MT_OVERFLOW = 4, MT_DISABLED = 6, MT_PARAM = 7, MT_INTERNAL = 8,
    MT_PIN_LOCKED = 0x0B, MT_PIN_UNSET = 0x0C, MT_CONFLICT = 0x0D,
    MT_UNBOUND = 0x0E, MT_PROOF = 0x0F, MT_TRANSACTION = 0x10, MT_STORAGE = 0x11
};

/* 持久状态和值宽。STAGED 仅用于固件识别尚未写提交半字的完整候选。 */
enum mt_load { MT_CORRUPT = -1, MT_EMPTY, MT_BOUND, MT_RESETTING, MT_STAGED };
enum { MT_SERIAL_SIZE = 18, MT_RECORD_SIZE = 206 };
struct mt_record {
    uint8_t generation[4];       /* 生命周期内的提交代际，LE */
    uint8_t executor[18];        /* 完整 ASCII 序列号 */
    uint8_t id[16];              /* ESM 分配的 UUIDv4 */
    uint8_t key[64];             /* ESM 长期身份公钥 */
    uint8_t fingerprint[32];    /* 由 EPK 重算 */
    uint8_t binding_digest[32]; /* S02-A 首次绑定原文摘要 */
};

/* 首绑上下文只保存在当前会话，重试时须重新匹配持久记录的 S02-A 摘要。 */
struct mt_bind_context {
    uint8_t executor[18];
    uint8_t tx[16];
    uint8_t challenge[32];
    uint8_t time[8];
    uint8_t digest[32];
};

/* 单个槽位的阶段和 nonce 共同约束 USB/PIN 生命周期，由平台在锁定时清空。 */
enum mt_phase {
    MT_IDLE,
    MT_BIND_PENDING,
    MT_IMPORT_PIN,
    MT_IMPORT_PENDING,
    MT_VERIFIED,
    MT_CREDENTIAL_PENDING
};
/* 当前连接的易失授权。阶段、签发时刻和随机数共同限定一次签名。 */
struct mt_session {
    enum mt_phase phase;
    uint32_t issued;
    uint8_t nonce[32];
    /* 首绑和逐笔授权互斥，共用缓冲区以控制固件静态 RAM。 */
    union {
        struct mt_bind_context binding;
        /* 记录 PIN 授权时的绑定信息，签发前再次检查目标和用途。 */
        struct {
            uint8_t generation[4];
            uint8_t executor[18];
            uint8_t id[16];
            uint8_t record_fpr[32];
            uint8_t purpose;
            /* 导入事务号与生命周期目标只在各自阶段有效，共享易失空间。 */
            union {
                /* 导入操作使用的事务 UUID。 */
                uint8_t tx[16];
                /* 生命周期操作选择的权威凭证 UUID。 */
                uint8_t credential_id[16];
            };
            uint8_t challenge[32];
            uint8_t key_fpr[32];
        } import;
    } context;
};

/* 编解码独立于介质。非绑定状态以空指针传入，无身份数据。 */
bool mt_record_encode(uint8_t out[MT_RECORD_SIZE], enum mt_load state, const struct mt_record *record);
enum mt_load mt_record_decode(const uint8_t in[MT_RECORD_SIZE], struct mt_record *record);
void mt_cancel(struct mt_session *session);
void mt_expire(struct mt_session *session, uint32_t now);
void mt_pin_verified(void *device, struct mt_session *session);
void mt_observe_request(struct mt_session *session, uint8_t type);
bool mt_is_message(uint8_t type);
uint8_t mt_command(void *device, struct mt_session *session, uint8_t type,
                   const uint8_t *in, uint16_t len, uint32_t now,
                   uint8_t *out, uint16_t capacity, uint16_t *size);
uint8_t mt_legacy_gate(void *device);

/* 介质与密码边界由各产品实现。验证返回 1 接受、0 拒绝、-1 硬件或资源故障。 */
enum mt_load mt_platform_load(void *device, struct mt_record *record);
bool mt_platform_commit(void *device, const struct mt_record *record);
uint8_t mt_platform_pin(void *device);
bool mt_platform_now(uint32_t *now);
bool mt_platform_live(void *device);
const char *mt_platform_serial(void *device);
bool mt_platform_public(void *device, uint8_t key[64]);
/* 只输出当前 Slot 0 原始公钥的摘要，读取或计算失败返回假。 */
bool mt_platform_identity_fingerprint(void *device, uint8_t digest[32]);
bool mt_platform_random(void *device, uint8_t nonce[32]);
bool mt_platform_sign(void *device, const uint8_t digest[32], uint8_t sig[64]);
bool mt_sha256(const uint8_t *data, size_t len, uint8_t digest[32]);
int mt_check_point(const uint8_t key[64]);
int mt_verify_signature(const uint8_t key[64], const uint8_t digest[32], const uint8_t sig[64]);

#endif
