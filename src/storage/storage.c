#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#else
#define _DEFAULT_SOURCE
#endif
#include "storage.h"

#include "crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

struct epk_storage {
    int directory;
    int lock;
    bool degraded;
};

static const char *const files[] = {
    [EPK_STORE_UID] = "device-uid",
    [EPK_STORE_SLOT_ZERO] = "slot0.der",
    [EPK_STORE_PIN] = "pin-record",
    [EPK_STORE_ESM_BINDING] = "esm-binding.v1"
};
static const char temporary[] = ".atomic-write";

static int close_preserving_error(int fd, int result)
{
    int saved = errno;
    if (close(fd) < 0) {
        perror("close state file");
        if (result >= 0) return -1;
    }
    errno = saved;
    return result;
}

static int file_check(int fd, struct stat *st)
{
    if (fstat(fd, st) < 0) return -1;
    if (!S_ISREG(st->st_mode) || st->st_uid != geteuid() || st->st_nlink != 1 ||
        (st->st_mode & 0777) != 0600) {
        errno = EPERM;
        return -1;
    }
    return 0;
}

struct epk_storage *epk_storage_open(const char *directory)
{
    struct epk_storage *store = calloc(1, sizeof *store);
    if (!store) return NULL;
    store->directory = open(directory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    store->lock = -1;
    if (store->directory < 0) goto fail;
    struct stat st;
    if (fstat(store->directory, &st) < 0) goto fail;
    if (!S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0777) != 0700) {
        errno = EPERM;
        goto fail;
    }
    store->lock = openat(store->directory, ".lock",
                        O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    if (store->lock < 0 || file_check(store->lock, &st) < 0 ||
        flock(store->lock, LOCK_EX | LOCK_NB) < 0) goto fail;
    if (unlinkat(store->directory, temporary, 0) < 0 && errno != ENOENT) goto fail;
    return store;

fail:
    epk_storage_close(store);
    return NULL;
}

void epk_storage_close(struct epk_storage *store)
{
    if (!store) return;
    int saved = errno;
    if (store->lock >= 0) close_preserving_error(store->lock, 0);
    if (store->directory >= 0) close_preserving_error(store->directory, 0);
    free(store);
    errno = saved;
}

int epk_storage_read(struct epk_storage *store, enum epk_storage_item item,
                     uint8_t *data, size_t capacity, size_t *length)
{
    *length = 0;
    if (store->degraded) {
        errno = EIO;
        return -1;
    }
    int fd = openat(store->directory, files[item], O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? 0 : -1;
    struct stat st;
    int result = -1;
    if (file_check(fd, &st) < 0) goto done;
    if (st.st_size <= 0 || (uintmax_t)st.st_size > capacity) {
        errno = EINVAL;
        goto done;
    }
    while (*length < (size_t)st.st_size) {
        ssize_t n = read(fd, data + *length, (size_t)st.st_size - *length);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            if (n == 0) errno = EIO;
            goto done;
        }
        *length += (size_t)n;
    }
    uint8_t extra;
    ssize_t n;
    do n = read(fd, &extra, 1); while (n < 0 && errno == EINTR);
    if (n != 0) {
        if (n > 0) errno = EINVAL;
        goto done;
    }
    result = 1;

done:
    return close_preserving_error(fd, result);
}

int epk_storage_write(struct epk_storage *store, enum epk_storage_item item,
                      const uint8_t *data, size_t length)
{
    if (store->degraded) {
        errno = EIO;
        return -1;
    }
    int fd = openat(store->directory, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    int result = 0;
    for (size_t offset = 0; offset < length;) {
        ssize_t n = write(fd, data + offset, length - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            if (n == 0) errno = EIO;
            result = -1;
            break;
        }
        offset += (size_t)n;
    }
    if (result == 0 && fsync(fd) < 0) result = -1;
    result = close_preserving_error(fd, result);
    if (result == 0) result = renameat(store->directory, temporary, store->directory, files[item]);
    if (result < 0) {
        int saved = errno;
        if (unlinkat(store->directory, temporary, 0) < 0) perror("unlink incomplete state file");
        errno = saved;
        return -1;
    }
    if (fsync(store->directory) < 0) {
        /* Rename committed in this process but its durability is unknown. */
        store->degraded = true;
        return -1;
    }
    return 0;
}

bool epk_storage_generate_slot(struct epk_storage *store, uint8_t *public_key)
{
    uint8_t der[EPK_KEY_DER_CAPACITY];
    size_t length = 0;
    struct epk_crypto_key *key = epk_crypto_generate_key();
    bool ok = key && epk_crypto_export_key(key, der, &length);
    if (ok) {
        ok = epk_storage_write(store, EPK_STORE_SLOT_ZERO, der, length) == 0;
        if (!ok) perror("commit OpenSSL slot 0");
        if (ok && public_key) ok = epk_crypto_public_key(key, public_key);
    }
    epk_crypto_clear(der, sizeof der);
    epk_crypto_free_key(key);
    if (!ok) fputs("slot 0 generation failed\n", stderr);
    return ok;
}

struct epk_crypto_key *epk_storage_read_slot(struct epk_storage *store, int *found)
{
    uint8_t der[EPK_KEY_DER_CAPACITY];
    size_t length;
    *found = epk_storage_read(store, EPK_STORE_SLOT_ZERO, der, sizeof der, &length);
    struct epk_crypto_key *key = NULL;
    if (*found < 0) perror("read OpenSSL slot 0");
    if (*found == 1) {
        key = epk_crypto_load_key(der, length);
        if (!key) fputs("slot 0 contains an invalid P-256 key\n", stderr);
    }
    epk_crypto_clear(der, sizeof der);
    return key;
}
