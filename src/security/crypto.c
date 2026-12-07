#include "crypto.h"
#include "epk_mutual.h"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <string.h>

#if OPENSSL_VERSION_MAJOR < 3
#error "OpenSSL 3.x development headers are required"
#endif

bool epk_crypto_random(void *out, size_t length)
{
    return RAND_bytes_ex(NULL, out, length, 0) == 1;
}

void epk_crypto_clear(void *buffer, size_t length)
{
    OPENSSL_cleanse(buffer, length);
}

struct epk_crypto_key *epk_crypto_generate_key(void)
{
    return (struct epk_crypto_key *)EVP_PKEY_Q_keygen(NULL, NULL, "EC", "prime256v1");
}

struct epk_crypto_key *epk_crypto_load_key(const uint8_t *der, size_t length)
{
    if (length == 0 || length > EPK_KEY_DER_CAPACITY) return NULL;
    const uint8_t *next = der;
    EVP_PKEY *key = d2i_AutoPrivateKey(NULL, &next, (long)length);
    char group[32];
    EVP_PKEY_CTX *check = key ? EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL) : NULL;
    bool valid = check && next == der + length && EVP_PKEY_is_a(key, "EC") == 1 &&
                 EVP_PKEY_get_group_name(key, group, sizeof group, NULL) == 1 &&
                 (strcmp(group, "prime256v1") == 0 || strcmp(group, "P-256") == 0) &&
                 EVP_PKEY_pairwise_check(check) == 1;
    EVP_PKEY_CTX_free(check);
    if (!valid) {
        EVP_PKEY_free(key);
        return NULL;
    }
    return (struct epk_crypto_key *)key;
}

void epk_crypto_free_key(struct epk_crypto_key *key)
{
    EVP_PKEY_free((EVP_PKEY *)key);
}

bool epk_crypto_export_key(struct epk_crypto_key *key, uint8_t der[EPK_KEY_DER_CAPACITY], size_t *length)
{
    int size = i2d_PrivateKey((EVP_PKEY *)key, NULL);
    if (size <= 0 || size > EPK_KEY_DER_CAPACITY) return false;
    uint8_t *next = der;
    int written = i2d_PrivateKey((EVP_PKEY *)key, &next);
    if (written != size || next != der + size) return false;
    *length = (size_t)size;
    return true;
}

bool epk_crypto_public_key(struct epk_crypto_key *key, uint8_t out[EPK_PUBLIC_SIZE])
{
    BIGNUM *x = NULL, *y = NULL;
    bool ok = EVP_PKEY_get_bn_param((EVP_PKEY *)key, OSSL_PKEY_PARAM_EC_PUB_X, &x) == 1 &&
              EVP_PKEY_get_bn_param((EVP_PKEY *)key, OSSL_PKEY_PARAM_EC_PUB_Y, &y) == 1 &&
              BN_bn2binpad(x, out, EPK_PUBLIC_SIZE / 2) == EPK_PUBLIC_SIZE / 2 &&
              BN_bn2binpad(y, out + EPK_PUBLIC_SIZE / 2, EPK_PUBLIC_SIZE / 2) == EPK_PUBLIC_SIZE / 2;
    BN_free(x);
    BN_free(y);
    return ok;
}

bool epk_crypto_sign(struct epk_crypto_key *key, const uint8_t digest[EPK_DIGEST_SIZE],
                     bool verify, uint8_t out[EPK_SIGNATURE_SIZE])
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, (EVP_PKEY *)key, NULL);
    uint8_t der[EPK_SIGNATURE_SIZE + 16];
    size_t length = sizeof der;
    ECDSA_SIG *sig = NULL;
    bool ok = ctx && EVP_PKEY_sign_init(ctx) == 1 &&
              EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()) == 1 &&
              EVP_PKEY_sign(ctx, der, &length, digest, EPK_DIGEST_SIZE) == 1;
    if (ok && verify) {
        ok = EVP_PKEY_verify_init(ctx) == 1 && EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()) == 1 &&
             EVP_PKEY_verify(ctx, der, length, digest, EPK_DIGEST_SIZE) == 1;
    }
    if (ok) {
        const uint8_t *next = der;
        sig = d2i_ECDSA_SIG(NULL, &next, (long)length);
        const BIGNUM *r = NULL, *s = NULL;
        if (sig) ECDSA_SIG_get0(sig, &r, &s);
        ok = r && s && next == der + length &&
             BN_bn2binpad(r, out, EPK_SIGNATURE_SIZE / 2) == EPK_SIGNATURE_SIZE / 2 &&
             BN_bn2binpad(s, out + EPK_SIGNATURE_SIZE / 2, EPK_SIGNATURE_SIZE / 2) == EPK_SIGNATURE_SIZE / 2;
    }
    ECDSA_SIG_free(sig);
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

bool epk_crypto_hkdf(const void *salt, size_t salt_length, const void *key, size_t key_length,
                     const void *info, size_t info_length, void *out, size_t length)
{
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *ctx = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE, "EXTRACT_AND_EXPAND", 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, salt_length),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)key, key_length),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, info_length),
        OSSL_PARAM_construct_end()
    };
    bool ok = ctx && EVP_KDF_derive(ctx, out, length, params) == 1;
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return ok;
}

bool epk_crypto_wrap(const uint8_t key[EPK_GCM_KEY_SIZE], const uint8_t iv[EPK_GCM_IV_SIZE],
                     const uint8_t plain[EPK_GCM_KEY_SIZE], uint8_t out[EPK_GCM_WRAP_SIZE])
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int n = 0, end = 0;
    bool ok = ctx && EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, EPK_GCM_IV_SIZE, NULL) == 1 &&
              EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) == 1 &&
              EVP_EncryptUpdate(ctx, out, &n, plain, EPK_GCM_KEY_SIZE) == 1 &&
              n == EPK_GCM_KEY_SIZE && EVP_EncryptFinal_ex(ctx, out + n, &end) == 1 && end == 0 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, EPK_GCM_TAG_SIZE, out + n) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

int epk_crypto_unwrap(const uint8_t key[EPK_GCM_KEY_SIZE], const uint8_t iv[EPK_GCM_IV_SIZE],
                      const uint8_t wrapped[EPK_GCM_WRAP_SIZE], uint8_t plain[EPK_GCM_KEY_SIZE])
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    uint8_t end_bytes[16];
    int n = 0, end = 0, result = -1;
    if (ctx && EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, EPK_GCM_IV_SIZE, NULL) == 1 &&
        EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) == 1 &&
        EVP_DecryptUpdate(ctx, plain, &n, wrapped, EPK_GCM_KEY_SIZE) == 1 && n == EPK_GCM_KEY_SIZE &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, EPK_GCM_TAG_SIZE, (void *)(wrapped + n)) == 1) {
        result = EVP_DecryptFinal_ex(ctx, end_bytes, &end) == 1 ? (end == 0 ? 1 : -1) : 0;
    }
    epk_crypto_clear(end_bytes, sizeof end_bytes);
    EVP_CIPHER_CTX_free(ctx);
    return result;
}

/* 计算线上规范摘要和存储完整性摘要，均使用 SHA-256。 */
bool mt_sha256(const uint8_t *data, size_t len, uint8_t digest[32])
{
    size_t length = 0;
    return EVP_Q_digest(NULL, "SHA256", NULL, data, len, digest, &length) == 1 && length == 32;
}

/* 只导入固定 P-256 公钥。OpenSSL 的公开参数校验负责有限点及曲线方程。 */
static int mutual_public(const uint8_t raw[64], EVP_PKEY **key)
{
    char group[] = "prime256v1";
    uint8_t sec1[65] = {4};
    memcpy(sec1 + 1, raw, 64);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, sec1, sizeof sec1),
        OSSL_PARAM_construct_end()
    };
    *key = NULL;
    int result = -1;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (ctx && EVP_PKEY_fromdata_init(ctx) == 1) {
        result = EVP_PKEY_fromdata(ctx, key, EVP_PKEY_PUBLIC_KEY, params);
        if (result == 1) {
            EVP_PKEY_CTX *check = EVP_PKEY_CTX_new_from_pkey(NULL, *key, NULL);
            result = check ? EVP_PKEY_public_check(check) : -1;
            EVP_PKEY_CTX_free(check);
        }
    }
    EVP_PKEY_CTX_free(ctx);
    return result;
}

int mt_check_point(const uint8_t raw[64])
{
    EVP_PKEY *key;
    int result = mutual_public(raw, &key);
    EVP_PKEY_free(key);
    return result;
}

/* 线上固定大端 r/s 仅在 EVP 边界转为 DER，摘要不再散列。 */
int mt_verify_signature(const uint8_t raw[64], const uint8_t digest[32], const uint8_t sig[64])
{
    EVP_PKEY *key;
    int result = mutual_public(raw, &key);
    if (result != 1) {
        EVP_PKEY_free(key);
        return result;
    }
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    BIGNUM *r = BN_bin2bn(sig, 32, NULL), *s = BN_bin2bn(sig + 32, 32, NULL);
    ECDSA_SIG *pair = ECDSA_SIG_new();
    result = -1;
    if (r && s && pair && ECDSA_SIG_set0(pair, r, s) == 1) {
        r = s = NULL;
        uint8_t der[80], *next = der;
        int length = i2d_ECDSA_SIG(pair, &next);
        if (length > 0 && ctx && EVP_PKEY_verify_init(ctx) == 1 &&
            EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()) == 1)
            result = EVP_PKEY_verify(ctx, der, (size_t)length, digest, 32);
    }
    BN_free(r);
    BN_free(s);
    ECDSA_SIG_free(pair);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(key);
    return result;
}
