
#define TEST_NAME "nonce"
#include "cmptest.h"

#ifdef HAVE_PTHREAD
# include <pthread.h>
#endif

#include <errno.h>
#include <time.h>
#if !defined(HAVE_CLOCK_GETTIME) || !defined(CLOCK_MONOTONIC)
# include <sys/time.h>
#endif

#define NONCE_ALLOCATIONS 1000000U

static void
make_key(unsigned char key[crypto_nonce_KEYBYTES], unsigned char byte)
{
    memset(key, byte, crypto_nonce_KEYBYTES);
}

static uint64_t
nonce_counter(const unsigned char nonce[crypto_nonce_NONCEBYTES])
{
    uint64_t value = 0U;
    unsigned int i;

    for (i = 0U; i < 8U; i++) {
        value = (value << 8) | nonce[4U + i];
    }
    return value;
}

static long long
milliseconds_now(void)
{
#if defined(HAVE_CLOCK_GETTIME) && defined(CLOCK_MONOTONIC)
    struct timespec tp;

    if (clock_gettime(CLOCK_MONOTONIC, &tp) != 0) {
        abort();
    }
    return (long long) tp.tv_sec * 1000LL + tp.tv_nsec / 1000000LL;
#else
    struct timeval tp;

    if (gettimeofday(&tp, NULL) != 0) {
        abort();
    }
    return (long long) tp.tv_sec * 1000LL + tp.tv_usec / 1000LL;
#endif
}

static void
test_sequential(void)
{
    unsigned char key[crypto_nonce_KEYBYTES];
    unsigned char previous[crypto_nonce_NONCEBYTES];
    unsigned char nonce[crypto_nonce_NONCEBYTES];
    unsigned int  i;

    make_key(key, 0x11);
    assert(crypto_nonce_register(key, 1000U) == 0);

    memset(previous, 0, sizeof previous);
    for (i = 0U; i < 10U; i++) {
        assert(crypto_nonce_next(key, nonce) == 0);
        assert(nonce_counter(nonce) == (uint64_t) i + 1U);
        assert(memcmp(nonce, previous, sizeof nonce) != 0);
        memcpy(previous, nonce, sizeof nonce);
    }
    assert(crypto_nonce_forget(key) == 0);
    printf("sequential nonces unique and contiguous\n");
}

static void
test_exhaustion(void)
{
    unsigned char key[crypto_nonce_KEYBYTES];
    unsigned char nonce[crypto_nonce_NONCEBYTES];
    unsigned int  i;

    make_key(key, 0x22);
    assert(crypto_nonce_register(key, 3U) == 0);
    for (i = 0U; i < 3U; i++) {
        assert(crypto_nonce_next(key, nonce) == 0);
    }
    assert(nonce_counter(nonce) == 3U);

    errno = 0;
    assert(crypto_nonce_next(key, nonce) == -1);
    assert(errno == ENOSPC);
    errno = 0;
    assert(crypto_nonce_next(key, nonce) == -1);
    assert(errno == ENOSPC);

    /* Counters stop at the limit instead of wrapping back to zero. */
    assert(nonce_counter(nonce) == 3U);
    assert(crypto_nonce_forget(key) == 0);
    printf("exhaustion returns ENOSPC without wrapping\n");
}

static void
test_rotation(void)
{
    unsigned char key[crypto_nonce_KEYBYTES];
    unsigned char before[crypto_nonce_NONCEBYTES];
    unsigned char after[crypto_nonce_NONCEBYTES];

    make_key(key, 0x33);
    assert(crypto_nonce_register(key, 100U) == 0);
    assert(crypto_nonce_next(key, before) == 0);

    /* Rotating the key re-registers the same partition from counter zero. */
    assert(crypto_nonce_register(key, 100U) == 0);
    assert(crypto_nonce_next(key, after) == 0);
    assert(nonce_counter(after) == 1U);

    /* The new tag keeps the post-rotation nonce distinct from the old one. */
    assert(memcmp(before, after, crypto_nonce_NONCEBYTES) != 0);

    assert(crypto_nonce_forget(key) == 0);
    errno = 0;
    assert(crypto_nonce_next(key, after) == -1);
    assert(errno == ENOENT);
    errno = 0;
    assert(crypto_nonce_forget(key) == -1);
    assert(errno == ENOENT);

    /* A fresh registration after rotation is usable again. */
    assert(crypto_nonce_register(key, 1U) == 0);
    assert(crypto_nonce_next(key, after) == 0);
    assert(crypto_nonce_next(key, after) == -1 && errno == ENOSPC);
    assert(crypto_nonce_forget(key) == 0);
    printf("rotation resets the counter and tag, forget returns ENOENT\n");
}

static void
test_unknown_key(void)
{
    unsigned char key[crypto_nonce_KEYBYTES];
    unsigned char nonce[crypto_nonce_NONCEBYTES];

    make_key(key, 0x44);
    errno = 0;
    assert(crypto_nonce_next(key, nonce) == -1);
    assert(errno == ENOENT);

    assert(crypto_nonce_register(key, 0U) == -1);
    assert(errno == EINVAL);
    printf("unknown key returns ENOENT, zero limit returns EINVAL\n");
}

static void
test_table_full(void)
{
    unsigned char key[crypto_nonce_KEYBYTES];
    unsigned char nonce[crypto_nonce_NONCEBYTES];
    unsigned int  i;

    /* crypto_nonce_TABLESIZE distinct keys fill every partition. */
    for (i = 0U; i < crypto_nonce_TABLESIZE; i++) {
        make_key(key, 0U);
        key[0] = (unsigned char) i;
        assert(crypto_nonce_register(key, 1U) == 0);
    }
    make_key(key, 0x7f);
    errno = 0;
    assert(crypto_nonce_register(key, 1U) == -1);
    assert(errno == ENOSPC);

    /* Forgetting one entry frees a reachable slot again. */
    make_key(key, 0U);
    key[0] = 0U;
    assert(crypto_nonce_forget(key) == 0);
    make_key(key, 0x7f);
    assert(crypto_nonce_register(key, 1U) == 0);
    assert(crypto_nonce_next(key, nonce) == 0);

    for (i = 0U; i < crypto_nonce_TABLESIZE; i++) {
        make_key(key, 0U);
        key[0] = (unsigned char) i;
        (void) crypto_nonce_forget(key);
    }
    make_key(key, 0x7f);
    (void) crypto_nonce_forget(key);
    printf("table full returns ENOSPC and slots are reclaimed\n");
}

#ifdef HAVE_PTHREAD

#define NONCE_THREADS 8U
#define NONCE_PER_THREAD (NONCE_ALLOCATIONS / NONCE_THREADS)

typedef struct worker_arg {
    const unsigned char *key;
    uint64_t             counters[NONCE_PER_THREAD];
} worker_arg;

static void *
worker_main(void *arg)
{
    worker_arg   *worker = (worker_arg *) arg;
    unsigned char nonce[crypto_nonce_NONCEBYTES];
    unsigned int  i;

    for (i = 0U; i < NONCE_PER_THREAD; i++) {
        if (crypto_nonce_next(worker->key, nonce) != 0) {
            return (void *) 1;
        }
        worker->counters[i] = nonce_counter(nonce);
    }
    return NULL;
}

static int
counter_compare(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *) a;
    uint64_t y = *(const uint64_t *) b;

    return x < y ? -1 : (x > y);
}

static void
test_concurrent(void)
{
    static worker_arg workers[NONCE_THREADS];
    pthread_t         threads[NONCE_THREADS];
    unsigned char     key[crypto_nonce_KEYBYTES];
    unsigned char     nonce[crypto_nonce_NONCEBYTES];
    uint64_t          all[NONCE_THREADS * NONCE_PER_THREAD];
    unsigned int      i;
    unsigned int      j;

    make_key(key, 0x55);
    assert(crypto_nonce_register(key, NONCE_ALLOCATIONS) == 0);
    for (i = 0U; i < NONCE_THREADS; i++) {
        workers[i].key = key;
        assert(pthread_create(&threads[i], NULL, worker_main,
                              &workers[i]) == 0);
    }
    for (i = 0U; i < NONCE_THREADS; i++) {
        void *status;
        assert(pthread_join(threads[i], &status) == 0);
        assert(status == NULL);
    }

    for (i = 0U; i < NONCE_THREADS; i++) {
        memcpy(&all[(size_t) i * NONCE_PER_THREAD], workers[i].counters,
               NONCE_PER_THREAD * sizeof(uint64_t));
    }
    qsort(all, sizeof all / sizeof all[0], sizeof all[0], counter_compare);
    for (j = 0U; j < sizeof all / sizeof all[0]; j++) {
        assert(all[j] == (uint64_t) j + 1U);
    }
    assert(crypto_nonce_next(key, nonce) == -1 && errno == ENOSPC);
    assert(crypto_nonce_forget(key) == 0);
    printf("concurrent allocations are unique and cover 1..%u\n",
           NONCE_ALLOCATIONS);
}

#else

static void
test_concurrent(void)
{
    printf("concurrent test skipped (no pthread support)\n");
}

#endif

static void
test_performance(void)
{
    unsigned char key[crypto_nonce_KEYBYTES];
    unsigned char nonce[crypto_nonce_NONCEBYTES];
    unsigned int  i;
    long long     start;
    long long     elapsed_ms;

    make_key(key, 0x66);
    assert(crypto_nonce_register(key, NONCE_ALLOCATIONS) == 0);

    start = milliseconds_now();
    for (i = 0U; i < NONCE_ALLOCATIONS; i++) {
        assert(crypto_nonce_next(key, nonce) == 0);
    }
    elapsed_ms = milliseconds_now() - start;

    assert(nonce_counter(nonce) == NONCE_ALLOCATIONS);
    assert(elapsed_ms < 200);
    printf("%u allocations stay under the 200 ms performance limit\n",
           NONCE_ALLOCATIONS);
    assert(crypto_nonce_forget(key) == 0);
}

int
xmain(void)
{
    assert(crypto_nonce_noncebytes() == crypto_nonce_NONCEBYTES);
    assert(crypto_nonce_keybytes() == crypto_nonce_KEYBYTES);
    assert(crypto_nonce_tablesize() == crypto_nonce_TABLESIZE);

    test_sequential();
    test_exhaustion();
    test_rotation();
    test_unknown_key();
    test_table_full();
    test_concurrent();
    test_performance();

    printf("--- SUCCESS ---\n");

    return 0;
}
