
#include <errno.h>
#include <stddef.h>
#include <stdint.h>

#include "export.h"
#include "private/mutex.h"
#include "utils.h"

#include "sensitive.h"

#define SENSITIVE_REGISTRY_SIZE 256U

typedef struct SensitiveEntry {
    unsigned char       *pnt;
    size_t               len;
    int                  sensitivity;
    sodium_wipe_state    state;
} SensitiveEntry;

static SensitiveEntry sensitive_registry[SENSITIVE_REGISTRY_SIZE];
static unsigned long long sensitive_wipe_failures;
static void (*sensitive_wipe_handler)(const sodium_sensitive_info *info);

/*
 * Test-only interposition point. The default implementation never fires.
 * A test program can override it with a strong definition to simulate a
 * zero that did not stick, exercising the verification and reporting path.
 */
#if defined(HAVE_WEAK_SYMBOLS)
SODIUM_EXPORT __attribute__((weak)) int
_sodium_wipe_failure_injection(void *const pnt, const size_t len);
SODIUM_EXPORT __attribute__((weak)) int
_sodium_wipe_failure_injection(void *const pnt, const size_t len)
{
    (void) pnt;
    (void) len;

    return 0;
}
#else
static int
_sodium_wipe_failure_injection(void *const pnt, const size_t len)
{
    (void) pnt;
    (void) len;

    return 0;
}
#endif

/*
 * Volatile byte-wise zero followed by a compiler memory barrier. Every store
 * is observable through a volatile-qualified pointer and the barrier forbids
 * the compiler from reordering or deleting the loop, even at -O3 or under
 * LTO. This deliberately does not rely on platform-specific memset variants.
 */
static void
force_zero(void *const pnt, const size_t len)
{
    volatile unsigned char *volatile dst =
        (volatile unsigned char *volatile) pnt;
    size_t i = (size_t) 0U;

    while (i < len) {
        dst[i++] = 0U;
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__ ("" : : "r"(pnt) : "memory");
#else
    {
        volatile unsigned char touch;
        touch = ((volatile unsigned char *) pnt)[0];
        (void) touch;
    }
#endif
}

static int
is_all_zero(const void *const pnt, const size_t len)
{
    const volatile unsigned char *volatile src =
        (const volatile unsigned char *volatile) pnt;
    size_t i = (size_t) 0U;

    while (i < len) {
        if (src[i] != 0U) {
            return 0;
        }
        i++;
    }
    return 1;
}

int
_sodium_deterministic_zero(void *const pnt, const size_t len)
{
    if (len == 0U) {
        return 0;
    }
    if (pnt == NULL) {
        errno = EINVAL;
        return -1;
    }
    force_zero(pnt, len);
    (void) _sodium_wipe_failure_injection(pnt, len);
    if (is_all_zero(pnt, len) == 0) {
        /*
         * A residual byte survived: attempt a second deterministic pass
         * before declaring the zeroization a failure.
         */
        force_zero(pnt, len);
        (void) _sodium_wipe_failure_injection(pnt, len);
    }
    if (is_all_zero(pnt, len) == 0) {
        return -1;
    }
    return 0;
}

static SensitiveEntry *
registry_find_locked(const void *const pnt)
{
    unsigned int i;

    for (i = 0U; i < SENSITIVE_REGISTRY_SIZE; i++) {
        if (sensitive_registry[i].pnt == pnt) {
            return &sensitive_registry[i];
        }
    }
    return NULL;
}

static SensitiveEntry *
registry_free_slot_locked(void)
{
    unsigned int i;

    for (i = 0U; i < SENSITIVE_REGISTRY_SIZE; i++) {
        if (sensitive_registry[i].pnt == NULL) {
            return &sensitive_registry[i];
        }
    }
    return NULL;
}

static sodium_sensitive_info
record_failure_locked(const SensitiveEntry *const entry)
{
    sodium_sensitive_info info;

    sensitive_wipe_failures++;
    info.pnt = entry->pnt;
    info.len = entry->len;
    info.sensitivity = entry->sensitivity;
    info.state = entry->state;

    return info;
}

static void
dispatch_failure(const sodium_sensitive_info *const info)
{
    void (*handler)(const sodium_sensitive_info *info);

    handler = sensitive_wipe_handler;
    if (handler != NULL) {
        handler(info);
    }
}

int
sodium_sensitive_register(void *const pnt, const size_t len,
                          const int sensitivity)
{
    SensitiveEntry *entry;

    if (pnt == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (sodium_crit_enter() != 0) {
        return -1; /* LCOV_EXCL_LINE */
    }
    entry = registry_find_locked(pnt);
    if (entry == NULL) {
        entry = registry_free_slot_locked();
        if (entry == NULL) {
            (void) sodium_crit_leave();
            errno = ENOMEM;
            return -1;
        }
        entry->pnt = (unsigned char *) pnt;
    }
    entry->len = len;
    entry->sensitivity = sensitivity;
    entry->state = SODIUM_WIPE_PENDING;
    (void) sodium_crit_leave();

    return 0;
}

int
sodium_sensitive_unregister(void *const pnt)
{
    SensitiveEntry *entry;
    int             ret = 0;

    if (pnt == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (sodium_crit_enter() != 0) {
        return -1; /* LCOV_EXCL_LINE */
    }
    entry = registry_find_locked(pnt);
    if (entry == NULL) {
        errno = ENOENT;
        ret = -1;
    } else {
        entry->pnt = NULL;
        entry->len = 0U;
        entry->sensitivity = 0;
        entry->state = SODIUM_WIPE_PENDING;
    }
    (void) sodium_crit_leave();

    return ret;
}

int
sodium_wipe_sensitive(void *const pnt, const size_t len)
{
    SensitiveEntry *entry;
    int             ret;

    if (pnt == NULL) {
        errno = EINVAL;
        return -1;
    }
    ret = _sodium_deterministic_zero(pnt, len);
    if (sodium_crit_enter() != 0) {
        return -1; /* LCOV_EXCL_LINE */
    }
    entry = registry_find_locked(pnt);
    if (entry != NULL) {
        entry->state = (ret == 0) ? SODIUM_WIPE_VERIFIED :
                                    SODIUM_WIPE_FAILED;
        if (ret != 0) {
            sodium_sensitive_info info = record_failure_locked(entry);
            (void) sodium_crit_leave();
            dispatch_failure(&info);
            errno = EIO;
            return -1;
        }
    }
    (void) sodium_crit_leave();

    if (ret != 0) {
        errno = EIO;
    }
    return ret;
}

int
sodium_sensitive_state(const void *const pnt, sodium_sensitive_info *const info)
{
    const SensitiveEntry *entry;
    int                   ret = 0;

    if (pnt == NULL || info == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (sodium_crit_enter() != 0) {
        return -1; /* LCOV_EXCL_LINE */
    }
    entry = registry_find_locked(pnt);
    if (entry == NULL) {
        errno = ENOENT;
        ret = -1;
    } else {
        info->pnt = entry->pnt;
        info->len = entry->len;
        info->sensitivity = entry->sensitivity;
        info->state = entry->state;
    }
    (void) sodium_crit_leave();

    return ret;
}

int
sodium_wipe_failures(unsigned long long *const count)
{
    if (count == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (sodium_crit_enter() != 0) {
        return -1; /* LCOV_EXCL_LINE */
    }
    *count = sensitive_wipe_failures;
    (void) sodium_crit_leave();

    return 0;
}

int
sodium_set_wipe_failure_handler(void (*handler)(const sodium_sensitive_info *info))
{
    if (sodium_crit_enter() != 0) {
        return -1; /* LCOV_EXCL_LINE */
    }
    sensitive_wipe_handler = handler;
    (void) sodium_crit_leave();

    return 0;
}

void
_sodium_sensitive_purge(void *const pnt)
{
    SensitiveEntry  entry_copy;
    SensitiveEntry *entry;
    int             ret;

    if (pnt == NULL) {
        return;
    }
    if (sodium_crit_enter() != 0) {
        return; /* LCOV_EXCL_LINE */
    }
    entry = registry_find_locked(pnt);
    if (entry == NULL) {
        (void) sodium_crit_leave();
        return;
    }
    entry_copy = *entry;
    (void) sodium_crit_leave();

    ret = _sodium_deterministic_zero(entry_copy.pnt, entry_copy.len);

    if (sodium_crit_enter() != 0) {
        return; /* LCOV_EXCL_LINE */
    }
    entry = registry_find_locked(pnt);
    if (entry != NULL) {
        entry->state = (ret == 0) ? SODIUM_WIPE_VERIFIED :
                                    SODIUM_WIPE_FAILED;
        if (ret != 0) {
            sodium_sensitive_info info = record_failure_locked(entry);
            entry->pnt = NULL;
            entry->len = 0U;
            entry->sensitivity = 0;
            entry->state = SODIUM_WIPE_PENDING;
            (void) sodium_crit_leave();
            dispatch_failure(&info);
            return;
        }
        entry->pnt = NULL;
        entry->len = 0U;
        entry->sensitivity = 0;
        entry->state = SODIUM_WIPE_PENDING;
    }
    (void) sodium_crit_leave();
}
