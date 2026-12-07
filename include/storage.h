#ifndef EPK_STORAGE_H
#define EPK_STORAGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct epk_storage;
enum epk_storage_item { EPK_STORE_UID, EPK_STORE_SLOT_ZERO, EPK_STORE_PIN, EPK_STORE_ESM_BINDING };

struct epk_storage *epk_storage_open(const char *directory);
void epk_storage_close(struct epk_storage *store);
/* Returns 1 for a complete record, 0 if absent, -1 on a storage error. */
int epk_storage_read(struct epk_storage *store, enum epk_storage_item item,
                     uint8_t *data, size_t capacity, size_t *length);
int epk_storage_write(struct epk_storage *store, enum epk_storage_item item,
                      const uint8_t *data, size_t length);

/* Slot 0 is stored as the same DER record used by existing state directories. */
struct epk_crypto_key;
bool epk_storage_generate_slot(struct epk_storage *store, uint8_t *public_key);
struct epk_crypto_key *epk_storage_read_slot(struct epk_storage *store, int *found);

#endif
