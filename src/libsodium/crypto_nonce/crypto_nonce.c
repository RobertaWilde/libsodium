
#include <errno.h>
#include <stddef.h>

#include "crypto_nonce.h"
#include "crypto_verify_32.h"
#include "private/common.h"
#include "private/mutex.h"
#include "randombytes.h"

/*
 * The partition table. Every registered key owns one entry holding the key,
 * the number of nonces already allocated, the upper bound and a random tag
 * mixed into each nonce. Entries are located by open addressing over a hash
 * of the key so that the allocation path stays lock-free.
 */
typedef struct CRYPTO_ALIGN(8) nonce_partition {
    unsigned char key[crypto_nonce_KEYBYTES];
    uint64_t      counter;
    uint64_t      limit;
    unsigned char tag[4];
    volatile int  in_use;
} nonce_partition;

#define NONCE_TABLE_MASK (crypto_nonce_TABLESIZE - 1U)

static nonce_partition nonce_table[crypto_nonce_TABLESIZE];

/*
 * 64-bit compare-and-swap on the partition counter. Three back ends are
 * supported, in order of preference: the C11 atomics, the GCC/Clang
 * __sync builtins (also provided by Emscripten) and the MSVC interlocked
 * helpers. Platforms without any of them fall back to a global lock.
 */
#if defined(HAVE_STDATOMIC_H)
# include <stdatomic.h>
# define NONCE_HAVE_C11_ATOMICS 1
#elif defined(HAVE_ATOMIC_OPS) || defined(__GNUC__) || defined(__clang__)
# define NONCE_HAVE_SYNC_ATOMICS 1
#elif defined(_MSC_VER)
# include <intrin.h>
# define NONCE_HAVE_MSVC_ATOMICS 1
#endif

#if !defined(NONCE_HAVE_C11_ATOMICS) && !defined(NONCE_HAVE_SYNC_ATOMICS) && \
    !defined(NONCE_HAVE_MSVC_ATOMICS)
# define NONCE_LOCKED_FALLBACK 1
#endif

static int
nonce_cas64(volatile uint64_t *target, uint64_t expected, uint64_t desired)
{
#if defined(NONCE_HAVE_C11_ATOMICS)
    return atomic_compare_exchange_strong((_Atomic uint64_t *) target,
                                          &expected, desired);
#elif defined(NONCE_HAVE_SYNC_ATOMICS)
    return __sync_bool_compare_and_swap(target, expected, desired);
#elif defined(NONCE_HAVE_MSVC_ATOMICS)
    return InterlockedCompareExchange64((volatile LONG64 *) target,
                                        (LONG64) desired,
                                        (LONG64) expected) ==
           (LONG64) expected;
#else
    int ret;

    if (sodium_crit_enter() != 0) {
        return 0;
    }
    if ((ret = (*target == expected)) != 0) {
        *target = desired;
    }
    (void) sodium_crit_leave();

    return ret;
#endif
}

static uint64_t
nonce_load64(volatile uint64_t *target)
{
#if defined(NONCE_HAVE_C11_ATOMICS)
    return atomic_load_explicit((_Atomic uint64_t *) target,
                                memory_order_acquire);
#elif defined(NONCE_HAVE_SYNC_ATOMICS)
# if defined(__GNUC__) || defined(__clang__)
    return __atomic_load_n(target, __ATOMIC_ACQUIRE);
# else
    return __sync_val_compare_and_swap(target, 0U, 0U);
# endif
#elif defined(NONCE_HAVE_MSVC_ATOMICS)
    return (uint64_t) InterlockedCompareExchange64(
        (volatile LONG64 *) target, (LONG64) 0, (LONG64) 0);
#else
    uint64_t value;

    if (sodium_crit_enter() != 0) {
        return 0U; /* LCOV_EXCL_LINE */
    }
    value = *target;
    (void) sodium_crit_leave();

    return value;
#endif
}

static void
nonce_flag_set(volatile int *flag)
{
#if defined(NONCE_HAVE_C11_ATOMICS)
    atomic_store_explicit((_Atomic int *) flag, 1, memory_order_release);
#elif defined(__GNUC__) || defined(__clang__)
    __atomic_store_n(flag, 1, __ATOMIC_RELEASE);
#elif defined(NONCE_HAVE_MSVC_ATOMICS)
    InterlockedExchange((volatile LONG *) flag, 1L);
#else
    (void) sodium_crit_enter();
    *flag = 1;
    (void) sodium_crit_leave();
#endif
}

static int
nonce_flag_is_set(volatile int *flag)
{
#if defined(NONCE_HAVE_C11_ATOMICS)
    int value = atomic_load_explicit((_Atomic int *) flag,
                                     memory_order_acquire);

    return value;
#elif defined(__GNUC__) || defined(__clang__)
    return __atomic_load_n(flag, __ATOMIC_ACQUIRE);
#elif defined(NONCE_HAVE_MSVC_ATOMICS)
    return InterlockedCompareExchange((volatile LONG *) flag, 0L, 0L);
#else
    int value;

    (void) sodium_crit_enter();
    value = *flag;
    (void) sodium_crit_leave();

    return value;
#endif
}

/*
 * Table index of a key. Keys are expected to be random (as produced by
 * crypto_nonce_keygen), so two independent 64-bit words of the key are folded
 * with the splitmix64 finalizer instead of pulling in a keyed hash. This is
 * only used to spread partitions across the table, never for security.
 */
static uint64_t
nonce_mix64(uint64_t x)
{
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;

    return x ^ (x >> 31);
}

static size_t
nonce_index(const unsigned char key[crypto_nonce_KEYBYTES])
{
    uint64_t h;

    h = nonce_mix64(LOAD64_LE(&key[0])) ^
        nonce_mix64(LOAD64_LE(&key[crypto_nonce_KEYBYTES - 8]));

    return (size_t) (h & NONCE_TABLE_MASK);
}

static nonce_partition *
nonce_find(const unsigned char key[crypto_nonce_KEYBYTES])
{
    size_t index = nonce_index(key);
    size_t probe;

    for (probe = 0; probe < crypto_nonce_TABLESIZE; probe++) {
        nonce_partition *partition = &nonce_table[(index + probe) &
                                                  NONCE_TABLE_MASK];

        if (nonce_flag_is_set(&partition->in_use) == 0) {
            return NULL;
        }
        if (crypto_verify_32(partition->key, key) == 0) {
            return partition;
        }
    }
    return NULL;
}

static nonce_partition *
nonce_free_slot(const unsigned char key[crypto_nonce_KEYBYTES])
{
    size_t index = nonce_index(key);
    size_t probe;

    for (probe = 0; probe < crypto_nonce_TABLESIZE; probe++) {
        nonce_partition *partition = &nonce_table[(index + probe) &
                                                  NONCE_TABLE_MASK];

        if (nonce_flag_is_set(&partition->in_use) == 0) {
            return partition;
        }
    }
    return NULL;
}

size_t
crypto_nonce_noncebytes(void)
{
    return crypto_nonce_NONCEBYTES;
}

size_t
crypto_nonce_keybytes(void)
{
    return crypto_nonce_KEYBYTES;
}

size_t
crypto_nonce_tablesize(void)
{
    return crypto_nonce_TABLESIZE;
}

void
crypto_nonce_keygen(unsigned char k[crypto_nonce_KEYBYTES])
{
    randombytes_buf(k, crypto_nonce_KEYBYTES);
}

int
crypto_nonce_register(const unsigned char key[crypto_nonce_KEYBYTES],
                      uint64_t limit)
{
    nonce_partition *partition;

    if (limit == 0U) {
        errno = EINVAL;
        return -1;
    }
    if (sodium_crit_enter() != 0) {
        return -1; /* LCOV_EXCL_LINE */
    }
    partition = nonce_find(key);
    if (partition == NULL) {
        partition = nonce_free_slot(key);
        if (partition == NULL) {
            (void) sodium_crit_leave();
            errno = ENOSPC;
            return -1;
        }
        memcpy(partition->key, key, crypto_nonce_KEYBYTES);
    }
    partition->counter = 0U;
    partition->limit = limit;
    randombytes_buf(partition->tag, sizeof partition->tag);
    nonce_flag_set(&partition->in_use);
    if (sodium_crit_leave() != 0) {
        return -1; /* LCOV_EXCL_LINE */
    }
    return 0;
}

int
crypto_nonce_forget(const unsigned char key[crypto_nonce_KEYBYTES])
{
    nonce_partition *partition;
    size_t           gap;
    size_t           probe;

    if (sodium_crit_enter() != 0) {
        return -1; /* LCOV_EXCL_LINE */
    }
    partition = nonce_find(key);
    if (partition == NULL) {
        (void) sodium_crit_leave();
        errno = ENOENT;
        return -1;
    }
    gap = (size_t) (partition - nonce_table);

    /*
     * Fill the gap by walking the probe chain forward. Whenever an entry can
     * legally occupy the gap - meaning the gap is on the path from its home
     * slot to its current slot - move it there; its old slot becomes the new
     * gap. Every entry remains reachable from its home slot, and the walk
     * stops at the first empty slot, where the remaining gap is cleared.
     */
    for (probe = 1; probe < crypto_nonce_TABLESIZE; probe++) {
        size_t           slot = (gap + probe) & NONCE_TABLE_MASK;
        nonce_partition *next = &nonce_table[slot];
        size_t           home;
        size_t           gap_distance;
        size_t           entry_distance;

        if (nonce_flag_is_set(&next->in_use) == 0) {
            break;
        }
        home = nonce_index(next->key);
        gap_distance = (slot - gap) & NONCE_TABLE_MASK;
        entry_distance = (slot - home) & NONCE_TABLE_MASK;
        if (entry_distance >= gap_distance) {
            nonce_table[gap] = *next;
            gap = slot;
            probe = 0;
        }
    }
    memset(&nonce_table[gap], 0, sizeof *partition);
    if (sodium_crit_leave() != 0) {
        return -1; /* LCOV_EXCL_LINE */
    }
    return 0;
}

int
crypto_nonce_next(const unsigned char key[crypto_nonce_KEYBYTES],
                  unsigned char nonce[crypto_nonce_NONCEBYTES])
{
    nonce_partition *partition = nonce_find(key);
    uint64_t         current;

    if (partition == NULL) {
        errno = ENOENT;
        return -1;
    }

    /*
     * Reserve the next value atomically. The limit check happens inside the
     * loop, so the counter stops at the limit instead of wrapping: a value is
     * only committed while current < limit, and every successful swap hands
     * out a value no other thread can observe again.
     */
    do {
        current = nonce_load64(&partition->counter);
        if (current >= partition->limit) {
            errno = ENOSPC;
            return -1;
        }
    } while (nonce_cas64(&partition->counter, current, current + 1U) == 0);

    memcpy(nonce, partition->tag, sizeof partition->tag);
    STORE64_BE(&nonce[sizeof partition->tag], current + 1U);

    return 0;
}
