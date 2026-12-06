
#ifndef crypto_nonce_H
#define crypto_nonce_H

#include <stddef.h>
#include <stdint.h>

#include "export.h"

#ifdef __cplusplus
extern "C" {
#endif

#define crypto_nonce_NONCEBYTES 12U
#define crypto_nonce_KEYBYTES 32U
#define crypto_nonce_TABLESIZE 256U

/*
 * One entry of the per-key nonce partition table.
 *
 * counter is the number of nonces already handed out for key and is the
 * only field touched on the allocation path: it is incremented atomically
 * so that two threads can never observe the same value. limit is the
 * maximum value counter is allowed to reach; tag is regenerated every time
 * the partition is (re)registered and is mixed into every nonce.
 */
typedef struct crypto_nonce_partition {
    unsigned char key[crypto_nonce_KEYBYTES];
    uint64_t      counter;
    uint64_t      limit;
    unsigned char tag[4];
    volatile int  in_use;
} crypto_nonce_partition;

SODIUM_EXPORT
size_t crypto_nonce_noncebytes(void);

SODIUM_EXPORT
size_t crypto_nonce_keybytes(void);

SODIUM_EXPORT
size_t crypto_nonce_tablesize(void);

SODIUM_EXPORT
void crypto_nonce_keygen(unsigned char k[crypto_nonce_KEYBYTES]);

/*
 * Register (or rotate) the partition bound to key. At most limit nonces can
 * later be allocated for that key; limit must be non-zero. Re-registering a
 * key that is already present resets its counter to zero and regenerates the
 * tag, which is what a key rotation has to do before reusing a key.
 *
 * Returns 0 on success, -1 if limit is zero or the table is full, with
 * errno set to EINVAL or ENOSPC respectively.
 */
SODIUM_EXPORT
int crypto_nonce_register(const unsigned char key[crypto_nonce_KEYBYTES],
                          uint64_t limit)
            __attribute__ ((nonnull(1)));

/*
 * Remove the partition bound to key. Allocating a nonce for a key that is no
 * longer registered fails with ENOENT. The partition must not be rotated or
 * forgotten while other threads may still be allocating nonces for that key.
 *
 * Returns 0 on success, -1 if the key is not registered, with errno set
 * to ENOENT.
 */
SODIUM_EXPORT
int crypto_nonce_forget(const unsigned char key[crypto_nonce_KEYBYTES])
            __attribute__ ((nonnull(1)));

/*
 * Atomically allocate the next nonce for key and write it to nonce.
 *
 * Allocations for a given key are unique across every thread: the partition
 * counter is incremented with an atomic compare-and-swap loop and the new
 * value becomes the nonce, so a nonce can never be handed out twice and the
 * counter can never wrap past its limit.
 *
 * Returns 0 on success, -1 if the key is not registered (ENOENT) or its
 * limit has been reached (ENOSPC), with errno set accordingly.
 */
SODIUM_EXPORT
int crypto_nonce_next(const unsigned char key[crypto_nonce_KEYBYTES],
                      unsigned char nonce[crypto_nonce_NONCEBYTES])
            __attribute__ ((nonnull(1, 2)));

#ifdef __cplusplus
}
#endif

#endif
