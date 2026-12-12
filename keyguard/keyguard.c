#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "keyguard.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <sodium.h>

#define KG_DISK_MAGIC "KGDS"
#define KG_DISK_HEADER_BYTES 100U
#define KG_DISK_VERSION 1U
#define KG_DISK_ALGORITHM_XCHACHA 1U
#define KG_DISK_KID_OFFSET 8U
#define KG_DISK_NONCE_OFFSET 72U
#define KG_DISK_LENGTH_OFFSET 96U
#define KG_TEMP_PREFIX ".kg-tmp-"

struct KgKey {
    unsigned char bytes[KG_KEY_BYTES];
    _Atomic uint64_t expires_at_ns;
    _Atomic int revoked;
};

struct KgBoxKeypair {
    KgKey *secret;
    unsigned char public_key[crypto_box_PUBLICKEYBYTES];
};

struct KgNetEnvelope {
    unsigned char *data;
    size_t length;
};

const char *
kg_strerror(int status)
{
    switch (status) {
    case KG_OK:
        return "ok";
    case KG_ERR_ARG:
        return "invalid argument";
    case KG_ERR_INIT:
        return "crypto initialization failed";
    case KG_ERR_NOMEM:
        return "out of secure memory";
    case KG_ERR_CRYPTO:
        return "cryptographic operation failed";
    case KG_ERR_AUTH:
        return "authentication failed";
    case KG_ERR_IO:
        return "input/output failure";
    case KG_ERR_PATH:
        return "invalid path or key identifier";
    case KG_ERR_PERM:
        return "insecure file or directory permissions";
    case KG_ERR_FORMAT:
        return "unrecognized or truncated envelope";
    case KG_ERR_EXPIRED:
        return "key lifetime expired or key revoked";
    case KG_ERR_UNSUPPORTED:
        return "unsupported format or operation";
    default:
        return "unknown keyguard error";
    }
}

const char *
kg_version(void)
{
    return "keyguard-1.0";
}

int
kg_init(void)
{
    if (sodium_init() < 0) {
        return KG_ERR_INIT;
    }
    signal(SIGPIPE, SIG_IGN);
    return KG_OK;
}

int
kg_harden_process(void)
{
    struct rlimit core_limit;

    core_limit.rlim_cur = 0;
    core_limit.rlim_max = 0;
    if (setrlimit(RLIMIT_CORE, &core_limit) != 0) {
        return KG_ERR_IO;
    }
#ifdef PR_SET_DUMPABLE
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
        return KG_ERR_IO;
    }
#endif
    return KG_OK;
}

static uint64_t
monotonic_ns(void)
{
    struct timespec now;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return 0;
    }
    return (uint64_t) now.tv_sec * 1000000000ULL + (uint64_t) now.tv_nsec;
}

static KgKey *
key_allocate(void)
{
    KgKey *key;

    key = sodium_malloc(sizeof(*key));
    if (key == NULL) {
        return NULL;
    }
    atomic_init(&key->expires_at_ns, 0);
    atomic_init(&key->revoked, 0);
    return key;
}

int
kg_key_generate(KgKey **key_out)
{
    return kg_key_generate_lifetime_ns(0, key_out);
}

int
kg_key_generate_lifetime_ns(uint64_t lifetime_ns, KgKey **key_out)
{
    KgKey *key;
    uint64_t now;
    uint64_t expires_at_ns = 0;

    if (key_out == NULL) {
        return KG_ERR_ARG;
    }
    now = monotonic_ns();
    if (lifetime_ns != 0) {
        if (lifetime_ns > UINT64_MAX - now) {
            return KG_ERR_ARG;
        }
        expires_at_ns = now + lifetime_ns;
    }
    key = key_allocate();
    if (key == NULL) {
        return KG_ERR_NOMEM;
    }
    randombytes_buf(key->bytes, sizeof(key->bytes));
    atomic_store_explicit(&key->expires_at_ns, expires_at_ns,
                          memory_order_relaxed);
    atomic_store_explicit(&key->revoked, 0, memory_order_relaxed);
    *key_out = key;
    return KG_OK;
}

int
kg_key_import(const unsigned char *raw, size_t length, KgKey **key_out)
{
    KgKey *key;

    if (raw == NULL || key_out == NULL || length != KG_KEY_BYTES) {
        return KG_ERR_ARG;
    }
    key = key_allocate();
    if (key == NULL) {
        return KG_ERR_NOMEM;
    }
    memcpy(key->bytes, raw, length);
    *key_out = key;
    return KG_OK;
}

int
kg_key_import_zero(unsigned char *raw, size_t length, KgKey **key_out)
{
    int status;

    status = kg_key_import(raw, length, key_out);
    if (raw != NULL && length > 0) {
        sodium_memzero(raw, length);
    }
    return status;
}

static int
hex_nibble(char value)
{
    if (value >= '0' && value <= '9') {
        return value - '0';
    }
    if (value >= 'a' && value <= 'f') {
        return value - 'a' + 10;
    }
    if (value >= 'A' && value <= 'F') {
        return value - 'A' + 10;
    }
    return -1;
}

int
kg_key_from_hex(const char *hex, KgKey **key_out)
{
    unsigned char decoded[KG_KEY_BYTES];
    size_t index;
    int high;
    int low;
    int status;

    if (hex == NULL || key_out == NULL || strlen(hex) != KG_KEY_BYTES * 2U) {
        return KG_ERR_ARG;
    }
    for (index = 0; index < KG_KEY_BYTES; index += 1) {
        high = hex_nibble(hex[index * 2U]);
        low = hex_nibble(hex[index * 2U + 1U]);
        if (high < 0 || low < 0) {
            sodium_memzero(decoded, sizeof(decoded));
            return KG_ERR_ARG;
        }
        decoded[index] = (unsigned char) ((high << 4) | low);
    }
    status = kg_key_import(decoded, sizeof(decoded), key_out);
    sodium_memzero(decoded, sizeof(decoded));
    return status;
}

const unsigned char *
kg_key_bytes(const KgKey *key)
{
    if (key == NULL) {
        return NULL;
    }
    return key->bytes;
}

size_t
kg_key_length(void)
{
    return KG_KEY_BYTES;
}

int
kg_key_revoke(KgKey *key)
{
    if (key == NULL) {
        return KG_ERR_ARG;
    }
    atomic_store_explicit(&key->revoked, 1, memory_order_release);
    return KG_OK;
}

int
kg_key_is_usable(const KgKey *key)
{
    uint64_t expires_at_ns;

    if (key == NULL) {
        return 0;
    }
    if (atomic_load_explicit(&key->revoked, memory_order_acquire) != 0) {
        return 0;
    }
    expires_at_ns = atomic_load_explicit(&key->expires_at_ns,
                                          memory_order_acquire);
    if (expires_at_ns != 0 && monotonic_ns() >= expires_at_ns) {
        return 0;
    }
    return 1;
}

uint64_t
kg_key_remaining_ns(const KgKey *key)
{
    uint64_t expires_at_ns;
    uint64_t now;

    if (!kg_key_is_usable(key)) {
        return 0;
    }
    expires_at_ns = atomic_load_explicit(&key->expires_at_ns,
                                         memory_order_acquire);
    if (expires_at_ns == 0) {
        return UINT64_MAX;
    }
    now = monotonic_ns();
    return expires_at_ns > now ? expires_at_ns - now : 0;
}

int
kg_key_equal(const KgKey *left, const KgKey *right)
{
    if (left == NULL || right == NULL) {
        return 0;
    }
    return sodium_memcmp(left->bytes, right->bytes, KG_KEY_BYTES) == 0;
}

void
kg_key_destroy(KgKey **key)
{
    if (key == NULL || *key == NULL) {
        return;
    }
    sodium_free(*key);
    *key = NULL;
}

int
kg_aead_seal(const KgKey *key,
             const unsigned char *aad, size_t aad_length,
             const unsigned char *plaintext, size_t plaintext_length,
             unsigned char nonce[KG_AEAD_NONCE_BYTES],
             unsigned char *ciphertext, size_t ciphertext_capacity,
             size_t *ciphertext_length)
{
    unsigned long long output_length = 0;

    if (key == NULL || plaintext == NULL || nonce == NULL ||
        ciphertext == NULL || ciphertext_length == NULL) {
        return KG_ERR_ARG;
    }
    if (!kg_key_is_usable(key)) {
        return KG_ERR_EXPIRED;
    }
    if (plaintext_length > SIZE_MAX - KG_AEAD_TAG_BYTES ||
        ciphertext_capacity < plaintext_length + KG_AEAD_TAG_BYTES) {
        return KG_ERR_ARG;
    }
    randombytes_buf(nonce, KG_AEAD_NONCE_BYTES);
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
            ciphertext, &output_length,
            plaintext, (unsigned long long) plaintext_length,
            aad, (unsigned long long) aad_length,
            NULL, nonce, key->bytes) != 0) {
        return KG_ERR_CRYPTO;
    }
    *ciphertext_length = (size_t) output_length;
    return KG_OK;
}

int
kg_aead_open(const KgKey *key,
             const unsigned char *aad, size_t aad_length,
             const unsigned char *ciphertext, size_t ciphertext_length,
             const unsigned char nonce[KG_AEAD_NONCE_BYTES],
             unsigned char *plaintext, size_t plaintext_capacity,
             size_t *plaintext_length)
{
    unsigned long long output_length = 0;

    if (key == NULL || ciphertext == NULL || nonce == NULL ||
        plaintext == NULL || plaintext_length == NULL) {
        return KG_ERR_ARG;
    }
    if (!kg_key_is_usable(key)) {
        return KG_ERR_EXPIRED;
    }
    if (ciphertext_length < KG_AEAD_TAG_BYTES ||
        plaintext_capacity < ciphertext_length - KG_AEAD_TAG_BYTES) {
        return KG_ERR_ARG;
    }
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            plaintext, &output_length, NULL,
            ciphertext, (unsigned long long) ciphertext_length,
            aad, (unsigned long long) aad_length,
            nonce, key->bytes) != 0) {
        sodium_memzero(plaintext, plaintext_capacity);
        return KG_ERR_AUTH;
    }
    *plaintext_length = (size_t) output_length;
    return KG_OK;
}

static int
valid_kid(const char *kid)
{
    size_t length;
    size_t index;

    if (kid == NULL) {
        return 0;
    }
    length = strlen(kid);
    if (length == 0 || length > KG_KID_MAX) {
        return 0;
    }
    if (!isalnum((unsigned char) kid[0])) {
        return 0;
    }
    for (index = 0; index < length; index += 1) {
        char value = kid[index];
        if (isalnum((unsigned char) value) || value == '.' ||
            value == '-' || value == '_' || value == ':') {
            continue;
        }
        return 0;
    }
    return 1;
}

static int
build_key_path(const char *directory, const char *kid,
               char *path, size_t path_capacity)
{
    int written;

    written = snprintf(path, path_capacity, "%s/%s.kgkey", directory, kid);
    if (written < 0 || (size_t) written >= path_capacity) {
        return KG_ERR_PATH;
    }
    return KG_OK;
}

int
kg_disk_path(const char *directory, const char *kid,
             char *path, size_t path_capacity)
{
    if (directory == NULL || kid == NULL || path == NULL ||
        path_capacity == 0) {
        return KG_ERR_ARG;
    }
    return build_key_path(directory, kid, path, path_capacity);
}

static int
ensure_store_directory(const char *directory)
{
    struct stat status;

    if (mkdir(directory, 0700) == 0) {
        return KG_OK;
    }
    if (errno != EEXIST) {
        return KG_ERR_IO;
    }
    if (stat(directory, &status) != 0) {
        return KG_ERR_IO;
    }
    if (!S_ISDIR(status.st_mode)) {
        return KG_ERR_PATH;
    }
    if ((status.st_mode & 0077U) != 0 && chmod(directory, 0700) != 0) {
        return KG_ERR_PERM;
    }
    return KG_OK;
}

static int
write_all_fd(int fd, const void *buffer, size_t length)
{
    const unsigned char *pointer = buffer;

    while (length > 0) {
        ssize_t written = write(fd, pointer, length);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            return KG_ERR_IO;
        }
        if (written == 0) {
            return KG_ERR_IO;
        }
        pointer += (size_t) written;
        length -= (size_t) written;
    }
    return KG_OK;
}

static int
read_all_fd(int fd, void *buffer, size_t length)
{
    unsigned char *pointer = buffer;

    while (length > 0) {
        ssize_t read_count = read(fd, pointer, length);
        if (read_count < 0) {
            if (errno == EINTR) {
                continue;
            }
            return KG_ERR_IO;
        }
        if (read_count == 0) {
            return KG_ERR_FORMAT;
        }
        pointer += (size_t) read_count;
        length -= (size_t) read_count;
    }
    return KG_OK;
}

static void
put_be32(unsigned char *output, uint32_t value)
{
    output[0] = (unsigned char) (value >> 24);
    output[1] = (unsigned char) (value >> 16);
    output[2] = (unsigned char) (value >> 8);
    output[3] = (unsigned char) value;
}

static uint32_t
get_be32(const unsigned char *input)
{
    return ((uint32_t) input[0] << 24) |
           ((uint32_t) input[1] << 16) |
           ((uint32_t) input[2] << 8) |
           (uint32_t) input[3];
}

int
kg_disk_save_key(const char *directory,
                 const KgKey *kek, const KgKey *dek, const char *kid)
{
    char final_path[PATH_MAX];
    char temporary_path[PATH_MAX];
    unsigned char header[KG_DISK_HEADER_BYTES];
    unsigned char *sealed = NULL;
    unsigned long long sealed_length = 0;
    uint32_t encoded_length;
    int fd = -1;
    int status;
    int directory_fd;
    int written;

    if (directory == NULL || kek == NULL || dek == NULL || kid == NULL) {
        return KG_ERR_ARG;
    }
    if (!valid_kid(kid)) {
        return KG_ERR_PATH;
    }
    if (!kg_key_is_usable(kek) || !kg_key_is_usable(dek)) {
        return KG_ERR_EXPIRED;
    }
    status = ensure_store_directory(directory);
    if (status != KG_OK) {
        return status;
    }
    status = build_key_path(directory, kid, final_path, sizeof(final_path));
    if (status != KG_OK) {
        return status;
    }
    written = snprintf(temporary_path, sizeof(temporary_path),
                       "%s/%sXXXXXX", directory, KG_TEMP_PREFIX);
    if (written < 0 || (size_t) written >= sizeof(temporary_path)) {
        return KG_ERR_PATH;
    }
    fd = mkstemp(temporary_path);
    if (fd < 0) {
        return KG_ERR_IO;
    }
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 || fchmod(fd, 0600) != 0) {
        status = KG_ERR_PERM;
        goto cleanup;
    }
    memset(header, 0, sizeof(header));
    memcpy(header, KG_DISK_MAGIC, 4);
    header[4] = KG_DISK_VERSION;
    header[5] = KG_DISK_ALGORITHM_XCHACHA;
    header[6] = (unsigned char) strlen(kid);
    header[7] = 0;
    memcpy(header + KG_DISK_KID_OFFSET, kid, strlen(kid));
    randombytes_buf(header + KG_DISK_NONCE_OFFSET, KG_AEAD_NONCE_BYTES);
    encoded_length = KG_KEY_BYTES + KG_AEAD_TAG_BYTES;
    put_be32(header + KG_DISK_LENGTH_OFFSET, encoded_length);
    sealed = sodium_malloc(encoded_length);
    if (sealed == NULL) {
        status = KG_ERR_NOMEM;
        goto cleanup;
    }
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
            sealed, &sealed_length,
            kg_key_bytes(dek), KG_KEY_BYTES,
            header, sizeof(header), NULL,
            header + KG_DISK_NONCE_OFFSET, kg_key_bytes(kek)) != 0 ||
        sealed_length != encoded_length) {
        status = KG_ERR_CRYPTO;
        goto cleanup;
    }
    if (write_all_fd(fd, header, sizeof(header)) != KG_OK ||
        write_all_fd(fd, sealed, (size_t) sealed_length) != KG_OK ||
        fsync(fd) != 0) {
        status = KG_ERR_IO;
        goto cleanup;
    }
    if (close(fd) != 0) {
        fd = -1;
        status = KG_ERR_IO;
        goto cleanup;
    }
    fd = -1;
    sodium_free(sealed);
    sealed = NULL;
    if (rename(temporary_path, final_path) != 0) {
        status = KG_ERR_IO;
        unlink(temporary_path);
        return status;
    }
    directory_fd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (directory_fd >= 0) {
        (void) fsync(directory_fd);
        close(directory_fd);
    }
    return KG_OK;

cleanup:
    if (sealed != NULL) {
        sodium_free(sealed);
    }
    if (fd >= 0) {
        close(fd);
    }
    unlink(temporary_path);
    return status;
}

int
kg_disk_load_key(const char *directory,
                 const KgKey *kek, const char *kid, KgKey **dek_out)
{
    char path[PATH_MAX];
    unsigned char header[KG_DISK_HEADER_BYTES];
    unsigned char *sealed = NULL;
    KgKey *dek = NULL;
    struct stat file_status;
    unsigned long long plaintext_length = 0;
    size_t kid_length;
    int fd = -1;
    int status;

    if (directory == NULL || kek == NULL || kid == NULL || dek_out == NULL) {
        return KG_ERR_ARG;
    }
    if (!valid_kid(kid)) {
        return KG_ERR_PATH;
    }
    if (!kg_key_is_usable(kek)) {
        return KG_ERR_EXPIRED;
    }
    status = build_key_path(directory, kid, path, sizeof(path));
    if (status != KG_OK) {
        return status;
    }
    fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        return errno == ENOENT ? KG_ERR_IO : KG_ERR_PATH;
    }
    if (fstat(fd, &file_status) != 0 || !S_ISREG(file_status.st_mode)) {
        status = KG_ERR_FORMAT;
        goto close_and_return;
    }
    if ((file_status.st_mode & 0077U) != 0) {
        status = KG_ERR_PERM;
        goto close_and_return;
    }
    status = read_all_fd(fd, header, sizeof(header));
    if (status != KG_OK) {
        status = KG_ERR_FORMAT;
        goto close_and_return;
    }
    kid_length = strlen(kid);
    if (memcmp(header, KG_DISK_MAGIC, 4) != 0 ||
        header[4] != KG_DISK_VERSION ||
        header[5] != KG_DISK_ALGORITHM_XCHACHA ||
        header[6] != (unsigned char) kid_length ||
        memcmp(header + KG_DISK_KID_OFFSET, kid, kid_length) != 0) {
        status = KG_ERR_FORMAT;
        goto close_and_return;
    }
    uint32_t sealed_length = get_be32(header + KG_DISK_LENGTH_OFFSET);
    if (sealed_length != KG_KEY_BYTES + KG_AEAD_TAG_BYTES ||
        (uintmax_t) file_status.st_size !=
            (uintmax_t) KG_DISK_HEADER_BYTES + sealed_length) {
        status = KG_ERR_FORMAT;
        goto close_and_return;
    }
    sealed = sodium_malloc(sealed_length);
    if (sealed == NULL) {
        status = KG_ERR_NOMEM;
        goto close_and_return;
    }
    status = read_all_fd(fd, sealed, sealed_length);
    if (status != KG_OK) {
        status = KG_ERR_FORMAT;
        goto close_and_return;
    }
    dek = key_allocate();
    if (dek == NULL) {
        status = KG_ERR_NOMEM;
        goto close_and_return;
    }
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            dek->bytes, &plaintext_length, NULL,
            sealed, sealed_length,
            header, sizeof(header),
            header + KG_DISK_NONCE_OFFSET, kg_key_bytes(kek)) != 0 ||
        plaintext_length != KG_KEY_BYTES) {
        status = KG_ERR_AUTH;
        sodium_free(dek);
        dek = NULL;
        goto close_and_return;
    }
    sodium_free(sealed);
    sealed = NULL;
    close(fd);
    fd = -1;
    *dek_out = dek;
    return KG_OK;

close_and_return:
    if (sealed != NULL) {
        sodium_free(sealed);
    }
    if (dek != NULL) {
        sodium_free(dek);
    }
    if (fd >= 0) {
        close(fd);
    }
    return status;
}

int
kg_disk_erase_key(const char *directory, const char *kid)
{
    char path[PATH_MAX];
    unsigned char zeros[4096];
    struct stat file_status;
    off_t remaining;
    int fd = -1;
    int status;
    int directory_fd;

    if (directory == NULL || kid == NULL) {
        return KG_ERR_ARG;
    }
    if (!valid_kid(kid)) {
        return KG_ERR_PATH;
    }
    status = build_key_path(directory, kid, path, sizeof(path));
    if (status != KG_OK) {
        return status;
    }
    fd = open(path, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        return errno == ENOENT ? KG_OK : KG_ERR_PATH;
    }
    if (fstat(fd, &file_status) != 0 || !S_ISREG(file_status.st_mode)) {
        close(fd);
        return KG_ERR_FORMAT;
    }
    memset(zeros, 0, sizeof(zeros));
    remaining = file_status.st_size;
    while (remaining > 0) {
        size_t chunk = remaining > (off_t) sizeof(zeros)
                           ? sizeof(zeros)
                           : (size_t) remaining;
        status = write_all_fd(fd, zeros, chunk);
        if (status != KG_OK) {
            close(fd);
            return status;
        }
        remaining -= (off_t) chunk;
    }
    if (fsync(fd) != 0 || close(fd) != 0) {
        return KG_ERR_IO;
    }
    fd = -1;
    if (unlink(path) != 0 && errno != ENOENT) {
        return KG_ERR_IO;
    }
    directory_fd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (directory_fd >= 0) {
        (void) fsync(directory_fd);
        close(directory_fd);
    }
    return KG_OK;
}

int
kg_disk_cleanup_temp_files(const char *directory, size_t *removed)
{
    DIR *directory_stream;
    struct dirent *entry;
    int directory_fd;

    if (directory == NULL) {
        return KG_ERR_ARG;
    }
    directory_stream = opendir(directory);
    if (directory_stream == NULL) {
        return KG_ERR_IO;
    }
    directory_fd = dirfd(directory_stream);
    if (removed != NULL) {
        *removed = 0;
    }
    while ((entry = readdir(directory_stream)) != NULL) {
        if (strncmp(entry->d_name, KG_TEMP_PREFIX,
                    strlen(KG_TEMP_PREFIX)) != 0) {
            continue;
        }
        if (unlinkat(directory_fd, entry->d_name, 0) != 0 &&
            errno != ENOENT) {
            closedir(directory_stream);
            return KG_ERR_IO;
        }
        if (removed != NULL) {
            *removed += 1;
        }
    }
    if (closedir(directory_stream) != 0) {
        return KG_ERR_IO;
    }
    return KG_OK;
}

int
kg_disk_recover(const char *directory)
{
    if (directory == NULL) {
        return KG_ERR_ARG;
    }
    if (access(directory, F_OK) != 0) {
        return KG_OK;
    }
    return kg_disk_cleanup_temp_files(directory, NULL);
}

int
kg_box_keypair_generate(KgBoxKeypair **keypair_out)
{
    KgBoxKeypair *keypair;

    if (keypair_out == NULL) {
        return KG_ERR_ARG;
    }
    keypair = sodium_malloc(sizeof(*keypair));
    if (keypair == NULL) {
        return KG_ERR_NOMEM;
    }
    keypair->secret = key_allocate();
    if (keypair->secret == NULL) {
        sodium_free(keypair);
        return KG_ERR_NOMEM;
    }
    if (crypto_box_keypair(keypair->public_key,
                           keypair->secret->bytes) != 0) {
        kg_box_keypair_destroy(&keypair);
        return KG_ERR_CRYPTO;
    }
    *keypair_out = keypair;
    return KG_OK;
}

const unsigned char *
kg_box_public_key(const KgBoxKeypair *keypair)
{
    if (keypair == NULL) {
        return NULL;
    }
    return keypair->public_key;
}

void
kg_box_keypair_destroy(KgBoxKeypair **keypair)
{
    if (keypair == NULL || *keypair == NULL) {
        return;
    }
    kg_key_destroy(&(*keypair)->secret);
    sodium_free(*keypair);
    *keypair = NULL;
}

int
kg_net_wrap_key(const KgKey *dek,
                const unsigned char recipient_public_key[32],
                KgNetEnvelope **envelope_out)
{
    KgNetEnvelope *envelope;
    size_t envelope_length;

    if (dek == NULL || recipient_public_key == NULL || envelope_out == NULL) {
        return KG_ERR_ARG;
    }
    if (!kg_key_is_usable(dek)) {
        return KG_ERR_EXPIRED;
    }
    envelope_length = KG_KEY_BYTES + crypto_box_SEALBYTES;
    envelope = sodium_malloc(sizeof(*envelope));
    if (envelope == NULL) {
        return KG_ERR_NOMEM;
    }
    envelope->data = sodium_malloc(envelope_length);
    if (envelope->data == NULL) {
        sodium_free(envelope);
        return KG_ERR_NOMEM;
    }
    envelope->length = envelope_length;
    if (crypto_box_seal(envelope->data, kg_key_bytes(dek), KG_KEY_BYTES,
                        recipient_public_key) != 0) {
        kg_net_envelope_destroy(&envelope);
        return KG_ERR_CRYPTO;
    }
    *envelope_out = envelope;
    return KG_OK;
}

typedef struct KgUnwrapJob {
    const KgBoxKeypair *recipient;
    const KgNetEnvelope *envelope;
    KgKey **dek_out;
    int status;
} KgUnwrapJob;

static void *
kg_unwrap_worker(void *argument)
{
    KgUnwrapJob *job = argument;
    KgKey *dek;

    if (job->recipient == NULL || job->recipient->secret == NULL ||
        job->envelope == NULL || job->envelope->data == NULL ||
        job->dek_out == NULL) {
        job->status = KG_ERR_ARG;
        return NULL;
    }
    if (!kg_key_is_usable(job->recipient->secret)) {
        job->status = KG_ERR_EXPIRED;
        return NULL;
    }
    if (job->envelope->length != KG_KEY_BYTES + crypto_box_SEALBYTES) {
        job->status = KG_ERR_FORMAT;
        return NULL;
    }
    dek = key_allocate();
    if (dek == NULL) {
        job->status = KG_ERR_NOMEM;
        return NULL;
    }
    if (crypto_box_seal_open(dek->bytes, job->envelope->data,
                             (unsigned long long) job->envelope->length,
                             job->recipient->public_key,
                             kg_key_bytes(job->recipient->secret)) != 0) {
        kg_key_destroy(&dek);
        job->status = KG_ERR_AUTH;
        return NULL;
    }
    *job->dek_out = dek;
    job->status = KG_OK;
    return NULL;
}

int
kg_net_unwrap_key(const KgBoxKeypair *recipient,
                  const KgNetEnvelope *envelope,
                  KgKey **dek_out)
{
    pthread_t worker;
    KgUnwrapJob job;

    job.recipient = recipient;
    job.envelope = envelope;
    job.dek_out = dek_out;
    job.status = KG_OK;
    if (pthread_create(&worker, NULL, kg_unwrap_worker, &job) != 0) {
        return KG_ERR_IO;
    }
    pthread_join(worker, NULL);
    return job.status;
}

const unsigned char *
kg_net_envelope_bytes(const KgNetEnvelope *envelope)
{
    if (envelope == NULL) {
        return NULL;
    }
    return envelope->data;
}

size_t
kg_net_envelope_length(const KgNetEnvelope *envelope)
{
    if (envelope == NULL) {
        return 0;
    }
    return envelope->length;
}

void
kg_net_envelope_destroy(KgNetEnvelope **envelope)
{
    if (envelope == NULL || *envelope == NULL) {
        return;
    }
    if ((*envelope)->data != NULL) {
        sodium_free((*envelope)->data);
    }
    sodium_free(*envelope);
    *envelope = NULL;
}

static int
send_all_fd(int fd, const void *buffer, size_t length)
{
    const unsigned char *pointer = buffer;

    while (length > 0) {
        ssize_t sent = send(fd, pointer, length, MSG_NOSIGNAL);
        if (sent < 0) {
            if (errno == EINTR) {
                continue;
            }
            return KG_ERR_IO;
        }
        if (sent == 0) {
            return KG_ERR_IO;
        }
        pointer += (size_t) sent;
        length -= (size_t) sent;
    }
    return KG_OK;
}

int
kg_net_frame_send(int fd, const KgNetEnvelope *envelope)
{
    unsigned char prefix[4];

    if (fd < 0 || envelope == NULL || envelope->data == NULL) {
        return KG_ERR_ARG;
    }
    if (envelope->length > KG_NET_MAX_FRAME_BYTES) {
        return KG_ERR_ARG;
    }
    put_be32(prefix, (uint32_t) envelope->length);
    if (send_all_fd(fd, prefix, sizeof(prefix)) != KG_OK) {
        return KG_ERR_IO;
    }
    return send_all_fd(fd, envelope->data, envelope->length);
}

int
kg_net_frame_recv(int fd, KgNetEnvelope **envelope_out)
{
    unsigned char prefix[4];
    uint32_t length;
    KgNetEnvelope *envelope;

    if (fd < 0 || envelope_out == NULL) {
        return KG_ERR_ARG;
    }
    if (read_all_fd(fd, prefix, sizeof(prefix)) != KG_OK) {
        return KG_ERR_IO;
    }
    length = get_be32(prefix);
    if (length == 0 || length > KG_NET_MAX_FRAME_BYTES) {
        return KG_ERR_FORMAT;
    }
    envelope = sodium_malloc(sizeof(*envelope));
    if (envelope == NULL) {
        return KG_ERR_NOMEM;
    }
    envelope->data = sodium_malloc(length);
    if (envelope->data == NULL) {
        sodium_free(envelope);
        return KG_ERR_NOMEM;
    }
    envelope->length = length;
    if (read_all_fd(fd, envelope->data, length) != KG_OK) {
        kg_net_envelope_destroy(&envelope);
        return KG_ERR_IO;
    }
    *envelope_out = envelope;
    return KG_OK;
}
