#ifndef EPK_CRYPTO_H
#define EPK_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define EPK_DIGEST_SIZE 32
#define EPK_PUBLIC_SIZE 64
#define EPK_SIGNATURE_SIZE 64
#define EPK_KEY_DER_CAPACITY 256
#define EPK_GCM_KEY_SIZE 32
#define EPK_GCM_IV_SIZE 12
#define EPK_GCM_TAG_SIZE 16
#define EPK_GCM_WRAP_SIZE (EPK_GCM_KEY_SIZE + EPK_GCM_TAG_SIZE)

struct epk_crypto_key;
bool epk_crypto_random(void *out, size_t length);
void epk_crypto_clear(void *buffer, size_t length);
struct epk_crypto_key *epk_crypto_generate_key(void);
struct epk_crypto_key *epk_crypto_load_key(const uint8_t *der, size_t length);
void epk_crypto_free_key(struct epk_crypto_key *key);
bool epk_crypto_export_key(struct epk_crypto_key *key, uint8_t der[EPK_KEY_DER_CAPACITY], size_t *length);
bool epk_crypto_public_key(struct epk_crypto_key *key, uint8_t out[EPK_PUBLIC_SIZE]);
bool epk_crypto_sign(struct epk_crypto_key *key, const uint8_t digest[EPK_DIGEST_SIZE],
                     bool verify, uint8_t out[EPK_SIGNATURE_SIZE]);
bool epk_crypto_hkdf(const void *salt, size_t salt_length, const void *key, size_t key_length,
                     const void *info, size_t info_length, void *out, size_t length);
bool epk_crypto_wrap(const uint8_t key[EPK_GCM_KEY_SIZE], const uint8_t iv[EPK_GCM_IV_SIZE],
                     const uint8_t plain[EPK_GCM_KEY_SIZE], uint8_t out[EPK_GCM_WRAP_SIZE]);
/* Returns 1 on success, 0 on tag mismatch, and -1 on an internal error. */
int epk_crypto_unwrap(const uint8_t key[EPK_GCM_KEY_SIZE], const uint8_t iv[EPK_GCM_IV_SIZE],
                      const uint8_t wrapped[EPK_GCM_WRAP_SIZE], uint8_t plain[EPK_GCM_KEY_SIZE]);

#endif
