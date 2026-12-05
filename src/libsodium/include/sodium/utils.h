
#ifndef sodium_utils_H
#define sodium_utils_H

#include <limits.h>
#include <stddef.h>
#include <stdint.h>

#include "export.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef SODIUM_C99
# if defined(__cplusplus) || !defined(__STDC_VERSION__) || __STDC_VERSION__ < 199901L
#  define SODIUM_C99(X)
# else
#  define SODIUM_C99(X) X
# endif
#endif

SODIUM_EXPORT
void sodium_memzero(void *const pnt, const size_t len);

SODIUM_EXPORT
void sodium_stackzero(const size_t len);

/*
 * WARNING: sodium_memcmp() must be used to verify if two secret keys
 * are equal, in constant time.
 * It returns 0 if the keys are equal, and -1 if they differ.
 * This function is not designed for lexicographical comparisons.
 */
SODIUM_EXPORT
int sodium_memcmp(const void *const b1_, const void *const b2_, size_t len)
    __attribute__((warn_unused_result));

/*
 * sodium_compare() returns -1 if b1_ < b2_, 1 if b1_ > b2_ and 0 if b1_ == b2_
 * It is suitable for lexicographical comparisons, or to compare nonces
 * and counters stored in little-endian format.
 * However, it is slower than sodium_memcmp().
 */
SODIUM_EXPORT
int sodium_compare(const unsigned char *b1_, const unsigned char *b2_, size_t len)
    __attribute__((warn_unused_result));

SODIUM_EXPORT
int sodium_is_zero(const unsigned char *n, const size_t nlen);

SODIUM_EXPORT
void sodium_increment(unsigned char *n, const size_t nlen);

SODIUM_EXPORT
void sodium_add(unsigned char *a, const unsigned char *b, const size_t len);

SODIUM_EXPORT
void sodium_sub(unsigned char *a, const unsigned char *b, const size_t len);

SODIUM_EXPORT
char *sodium_bin2hex(char *const hex, const size_t hex_maxlen, const unsigned char *const bin,
                     const size_t bin_len) __attribute__((nonnull(1)));

SODIUM_EXPORT
int sodium_hex2bin(unsigned char *const bin, const size_t bin_maxlen, const char *const hex,
                   const size_t hex_len, const char *const ignore, size_t *const bin_len,
                   const char **const hex_end) __attribute__((nonnull(1)));

#define sodium_base64_VARIANT_ORIGINAL            1
#define sodium_base64_VARIANT_ORIGINAL_NO_PADDING 3
#define sodium_base64_VARIANT_URLSAFE             5
#define sodium_base64_VARIANT_URLSAFE_NO_PADDING  7

/*
 * Computes the required length to encode BIN_LEN bytes as a base64 string
 * using the given variant. The computed length includes a trailing \0.
 */
#define sodium_base64_ENCODED_LEN(BIN_LEN, VARIANT)                            \
  ((BIN_LEN) / 3U > (SIZE_MAX - 5) / 4U                                        \
       ? (size_t)SIZE_MAX                                                      \
       : (((BIN_LEN) / 3U) * 4U +                                              \
          ((((BIN_LEN) - ((BIN_LEN) / 3U) * 3U) |                              \
            (((BIN_LEN) - ((BIN_LEN) / 3U) * 3U) >> 1)) &                      \
           1U) *                                                               \
              (4U - ((0U - (((VARIANT) & 2U) >> 1)) &                          \
                     (3U - ((BIN_LEN) - ((BIN_LEN) / 3U) * 3U)))) +            \
          1U))

SODIUM_EXPORT
size_t sodium_base64_encoded_len(const size_t bin_len, const int variant);

SODIUM_EXPORT
char *sodium_bin2base64(char *const b64, const size_t b64_maxlen, const unsigned char *const bin,
                        const size_t bin_len, const int variant) __attribute__((nonnull(1)));

SODIUM_EXPORT
int sodium_base642bin(unsigned char *const bin, const size_t bin_maxlen, const char *const b64,
                      const size_t b64_len, const char *const ignore, size_t *const bin_len,
                      const char **const b64_end, const int variant) __attribute__((nonnull(1)));

SODIUM_EXPORT
int sodium_ip2bin(unsigned char bin[16], const char *ip, size_t ip_len_)
    __attribute__((warn_unused_result)) __attribute__((nonnull));

SODIUM_EXPORT
char *sodium_bin2ip(char *ip, size_t ip_maxlen, const unsigned char bin[16])
    __attribute__((nonnull));

SODIUM_EXPORT
int sodium_mlock(void *const addr, const size_t len) __attribute__((nonnull));

SODIUM_EXPORT
int sodium_munlock(void *const addr, const size_t len) __attribute__((nonnull));

/* WARNING: sodium_malloc() and sodium_allocarray() are not general-purpose
 * allocation functions.
 *
 * They return a pointer to a region filled with 0xd0 bytes, immediately
 * followed by a guard page. As a result, accessing a single byte after the
 * requested allocation size will intentionally trigger a segmentation fault.
 *
 * A canary and an additional guard page placed before the beginning of the
 * region may also kill the process if a buffer underflow is detected.
 *
 * The memory layout is:
 * [unprotected region size (read only)][guard page (no access)][unprotected pages
 * (read/write)][guard page (no access)]
 *
 * The layout of the unprotected pages is:
 * [optional padding][16-bytes canary][user region]
 *
 * Important limitations:
 * - These functions are significantly slower than standard allocation functions.
 * - Each allocation requires 3 or 4 additional pages.
 * - The returned address will not be aligned if the allocation size is not
 *   a multiple of the required alignment. For this reason, these functions
 *   are designed to store data such as secret keys and messages.
 *
 * sodium_malloc() can be used to allocate any libsodium data structure.
 *
 * The crypto_generichash_state structure is packed and its length is
 * either 357 or 361 bytes. When using sodium_malloc() to allocate a
 * crypto_generichash_state structure, padding must be added to ensure
 * proper alignment. Use crypto_generichash_statebytes() rather than sizeof():
 *
 *     state = sodium_malloc(crypto_generichash_statebytes());
 */

SODIUM_EXPORT
void *sodium_malloc(const size_t size) __attribute__((malloc));

SODIUM_EXPORT
void *sodium_allocarray(size_t count, size_t size) __attribute__((malloc));

SODIUM_EXPORT
void sodium_free(void *ptr);

/*
 * Sensitivity levels used when tracking secret-bearing buffers.
 * Higher levels describe more valuable material; they are recorded in the
 * sensitive-buffer registry and reported if a zeroization ever fails.
 */
#define SODIUM_SENSITIVITY_TRANSIENT 0
#define SODIUM_SENSITIVITY_SESSION   1
#define SODIUM_SENSITIVITY_KEY       2
#define SODIUM_SENSITIVITY_MASTER    3
#define SODIUM_SENSITIVITY_ROOT      4

typedef enum sodium_wipe_state {
    SODIUM_WIPE_PENDING = 0,
    SODIUM_WIPE_VERIFIED = 1,
    SODIUM_WIPE_FAILED = 2
} sodium_wipe_state;

typedef struct sodium_sensitive_info {
    void                *pnt;
    size_t               len;
    int                  sensitivity;
    sodium_wipe_state    state;
} sodium_sensitive_info;

/*
 * Record [pnt, pnt + len) as a sensitive buffer. Registered buffers are
 * deterministically zeroized, with the result verified, when sodium_free()
 * releases them. Existing records can be updated by registering the same
 * pointer again. Returns 0 on success, -1 on error.
 */
SODIUM_EXPORT
int sodium_sensitive_register(void *const pnt, const size_t len,
                              const int sensitivity);

/*
 * Remove a buffer from the sensitive-buffer registry without zeroizing it.
 * Returns 0 on success, -1 if the pointer was not registered.
 */
SODIUM_EXPORT
int sodium_sensitive_unregister(void *const pnt);

/*
 * Deterministically zeroize [pnt, pnt + len), verify that every byte was
 * cleared and update the registry state of the buffer. The zeroization uses
 * volatile stores and a compiler memory barrier, so it cannot be optimized
 * away. Returns 0 when the zeroized buffer was verified, -1 otherwise.
 */
SODIUM_EXPORT
int sodium_wipe_sensitive(void *const pnt, const size_t len);

/*
 * Fill info with the registry entry associated with pnt.
 * Returns 0 on success, -1 if the pointer was not registered.
 */
SODIUM_EXPORT
int sodium_sensitive_state(const void *const pnt,
                           sodium_sensitive_info *const info);

/*
 * Install a handler invoked every time a verified zeroization fails, after
 * the failure counter has been incremented. The handler must not call back
 * into the sensitive-buffer registry. Pass NULL to restore the default.
 */
SODIUM_EXPORT
int sodium_set_wipe_failure_handler(void (*handler)(
    const sodium_sensitive_info *info));

/* Store the total number of failed verified zeroizations in *count. */
SODIUM_EXPORT
int sodium_wipe_failures(unsigned long long *const count);

SODIUM_EXPORT
int sodium_mprotect_noaccess(void *ptr) __attribute__((nonnull));

SODIUM_EXPORT
int sodium_mprotect_readonly(void *ptr) __attribute__((nonnull));

SODIUM_EXPORT
int sodium_mprotect_readwrite(void *ptr) __attribute__((nonnull));

SODIUM_EXPORT
int sodium_pad(size_t *padded_buflen_p, unsigned char *buf, size_t unpadded_buflen,
               size_t blocksize, size_t max_buflen) __attribute__((nonnull(2)));

SODIUM_EXPORT
int sodium_unpad(size_t *unpadded_buflen_p, const unsigned char *buf, size_t padded_buflen,
                 size_t blocksize) __attribute__((nonnull(2)));

/* -------- */

int _sodium_alloc_init(void);

#ifdef __cplusplus
}
#endif

#endif
