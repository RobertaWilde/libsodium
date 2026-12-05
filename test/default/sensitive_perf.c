
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "sodium.h"

#define ITERATIONS 100000U
#define BUFLEN     64U
#define BUDGET_US  50000ULL

#if defined(HAVE_CLOCK_GETTIME) && defined(CLOCK_MONOTONIC)
static unsigned long long
now_us(void)
{
    struct timespec tp;

    if (clock_gettime(CLOCK_MONOTONIC, &tp) != 0) {
        abort();
    }
    return (unsigned long long) tp.tv_sec * 1000000ULL +
           (unsigned long long) tp.tv_nsec / 1000ULL;
}
#else
# include <sys/time.h>

static unsigned long long
now_us(void)
{
    struct timeval tp;

    if (gettimeofday(&tp, NULL) != 0) {
        abort();
    }
    return (unsigned long long) tp.tv_sec * 1000000ULL +
           (unsigned long long) tp.tv_usec;
}
#endif

/*
 * The buffer and the sink escape the function through the volatile pointer,
 * but the zeroization itself is a plain sodium_wipe_sensitive() call. If the
 * compiler ever optimized the stores away, the post-wipe check below would
 * catch the residual bytes even at -O3 / under LTO.
 */
static volatile unsigned char *escape;

static int
dead_store_check(void)
{
    unsigned char buf[BUFLEN];
    size_t        i;

    memset(buf, 0xa5, sizeof buf);
    escape = buf;
    if (sodium_wipe_sensitive(buf, sizeof buf) != 0) {
        return -1;
    }
    escape = NULL;
    for (i = 0U; i < sizeof buf; i++) {
        if (buf[i] != 0U) {
            return -1;
        }
    }
    return 0;
}

int
main(void)
{
    unsigned char       *buf;
    unsigned long long   start;
    unsigned long long   elapsed;
    unsigned long long   failures;
    unsigned int         i;

    if (sodium_init() != 0) {
        return 99;
    }
    assert(dead_store_check() == 0);

    buf = (unsigned char *) sodium_malloc(BUFLEN);
    assert(buf != NULL);
    assert(sodium_sensitive_register(buf, BUFLEN,
                                     SODIUM_SENSITIVITY_KEY) == 0);
    memset(buf, 0x6d, BUFLEN);

    start = now_us();
    for (i = 0U; i < ITERATIONS; i++) {
        if (sodium_wipe_sensitive(buf, BUFLEN) != 0) {
            printf("wipe failure at iteration %u\n", i);
            return 1;
        }
    }
    elapsed = now_us() - start;

    assert(sodium_sensitive_unregister(buf) == 0);
    sodium_free(buf);
    assert(sodium_wipe_failures(&failures) == 0);
    assert(failures == 0ULL);

    if (elapsed > BUDGET_US) {
        printf("perf-budget: exceeded %llu us with %llu us\n",
               BUDGET_US, elapsed);
        return 1;
    }
    printf("perf-budget: ok (%u wipes in %llu us, limit %llu us)\n",
           ITERATIONS, elapsed, BUDGET_US);
    printf("dead-store-elimination: ok\n");

    return 0;
}
