
#define TEST_NAME "sensitive"
#include "cmptest.h"

#if defined(HAVE_WEAK_SYMBOLS)
static int wipe_failure_armed;

/*
 * Strong override of the library's weak interposition point: when armed, the
 * first byte of the "zeroized" buffer is put back on every deterministic
 * pass, so the verification step detects a residual byte and reports the
 * wipe failure instead of being saved by the retry pass.
 */
int
__attribute__((visibility("default")))
_sodium_wipe_failure_injection(void *const pnt, const size_t len)
{
    if (wipe_failure_armed && len > 0U) {
        ((unsigned char *) pnt)[0] = 0x01;
        return 1;
    }
    return 0;
}
#define INJECTION_AVAILABLE 1
#else
#define INJECTION_AVAILABLE 0
#endif

static int handler_invocations;
static sodium_sensitive_info last_info;

static void
wipe_failure_handler(const sodium_sensitive_info *info)
{
    handler_invocations++;
    last_info = *info;
}

static void
check_zero(const unsigned char *pnt, size_t len, const char *label)
{
    size_t i;

    for (i = 0U; i < len; i++) {
        if (pnt[i] != 0U) {
            printf("%s: byte %u was not zeroized\n", label,
                   (unsigned int) i);
            return;
        }
    }
    printf("%s: zeroized\n", label);
}

int
xmain(void)
{
    unsigned char       *buf;
    unsigned char       *copy;
    sodium_sensitive_info info;
    unsigned long long   failures_before;
    unsigned long long   failures_after;
    const size_t         len = 64U;
    size_t               i;

    sodium_set_wipe_failure_handler(wipe_failure_handler);

    /* 1. Zero-length buffer: registration, state query and wiping are valid. */
    buf = (unsigned char *) sodium_malloc(0U);
    assert(buf != NULL);
    assert(sodium_sensitive_register(buf, 0U,
                                     SODIUM_SENSITIVITY_KEY) == 0);
    assert(sodium_sensitive_state(buf, &info) == 0);
    assert(info.state == SODIUM_WIPE_PENDING);
    assert(info.len == 0U);
    assert(sodium_wipe_sensitive(buf, 0U) == 0);
    assert(sodium_sensitive_state(buf, &info) == 0);
    assert(info.state == SODIUM_WIPE_VERIFIED);
    printf("zero-length: ok\n");
    sodium_free(buf);
    assert(sodium_sensitive_state(buf, &info) == -1);

    /* 2. Registry lifecycle: pending -> verified after an explicit wipe. */
    buf = (unsigned char *) sodium_malloc(len);
    assert(buf != NULL);
    memset(buf, 0x42, len);
    assert(sodium_sensitive_register(buf, len,
                                     SODIUM_SENSITIVITY_MASTER) == 0);
    assert(sodium_sensitive_state(buf, &info) == 0);
    assert(info.pnt == buf && info.len == len);
    assert(info.sensitivity == SODIUM_SENSITIVITY_MASTER);
    assert(info.state == SODIUM_WIPE_PENDING);
    assert(sodium_wipe_sensitive(buf, len) == 0);
    check_zero(buf, len, "registry");
    assert(sodium_sensitive_state(buf, &info) == 0);
    assert(info.state == SODIUM_WIPE_VERIFIED);

    /* 3. Wiping an already-zeroized buffer again is idempotent. */
    assert(sodium_wipe_sensitive(buf, len) == 0);
    check_zero(buf, len, "rewipe");
    assert(sodium_sensitive_state(buf, &info) == 0);
    assert(info.state == SODIUM_WIPE_VERIFIED);

    /* 4. Copied buffer: only the registered range is partially zeroized. */
    memset(buf, 0x7f, len);
    copy = (unsigned char *) sodium_malloc(len);
    assert(copy != NULL);
    memcpy(copy, buf, len);
    assert(sodium_wipe_sensitive(buf, len / 2U) == 0);
    for (i = 0U; i < len / 2U; i++) {
        assert(buf[i] == 0U);
    }
    for (i = len / 2U; i < len; i++) {
        assert(buf[i] == 0x7f);
    }
    /* The independent copy must retain the full original secret. */
    for (i = 0U; i < len; i++) {
        assert(copy[i] == 0x7f);
    }
    printf("partial-wipe: ok\n");
    assert(sodium_wipe_sensitive(buf, len) == 0);
    check_zero(buf, len, "full-after-partial");
    sodium_free(copy);

    /* 5. The release path zeroizes and deregisters tracked allocations. */
    memset(buf, 0x55, len);
    assert(sodium_sensitive_state(buf, &info) == 0);
    sodium_free(buf);
    /* Deregistration happened as part of the release path. */
    assert(sodium_sensitive_state(buf, &info) == -1);
    printf("release-path: ok\n");

    /* 6. Failed verification is reported through the handler and counter. */
    if (INJECTION_AVAILABLE) {
        buf = (unsigned char *) sodium_malloc(len);
        assert(buf != NULL);
        memset(buf, 0x9d, len);
        assert(sodium_sensitive_register(buf, len,
                                         SODIUM_SENSITIVITY_ROOT) == 0);
        assert(sodium_wipe_failures(&failures_before) == 0);
        wipe_failure_armed = 1;
        assert(sodium_wipe_sensitive(buf, len) == -1);
        assert(sodium_wipe_failures(&failures_after) == 0);
        assert(failures_after == failures_before + 1U);
        assert(handler_invocations == 1);
        assert(last_info.pnt == buf && last_info.len == len);
        assert(last_info.sensitivity == SODIUM_SENSITIVITY_ROOT);
        assert(last_info.state == SODIUM_WIPE_FAILED);
        /* The buffer stayed contaminated while the injection was armed. */
        assert(buf[0] == 0x01);
        assert(sodium_sensitive_state(buf, &info) == 0);
        assert(info.state == SODIUM_WIPE_FAILED);
        wipe_failure_armed = 0;
        assert(sodium_wipe_sensitive(buf, len) == 0);
        check_zero(buf, len, "recovered");

        /* A failure on the release path is reported before the memory goes. */
        memset(buf, 0x2b, len);
        wipe_failure_armed = 1;
        sodium_free(buf);
        wipe_failure_armed = 0;
        assert(handler_invocations == 2);
        assert(sodium_wipe_failures(&failures_after) == 0);
        assert(failures_after == failures_before + 2U);
        printf("failure-reporting: ok\n");
    } else {
        printf("failure-reporting: skipped\n");
    }

    /* 7. Unregistered pointers keep the classic allocation behavior. */
    buf = (unsigned char *) sodium_malloc(len);
    assert(buf != NULL);
    memset(buf, 0x3c, len);
    assert(sodium_sensitive_state(buf, &info) == -1);
    sodium_free(buf);
    assert(sodium_sensitive_unregister(buf) == -1);
    printf("unregistered: ok\n");

    /* 8. Registry capacity and error handling. */
    {
        unsigned char *slots[300];
        int            registered = 0;

        for (i = 0U; i < 300U; i++) {
            slots[i] = (unsigned char *) sodium_malloc(8U);
            assert(slots[i] != NULL);
            if (sodium_sensitive_register(slots[i], 8U,
                                          SODIUM_SENSITIVITY_KEY) == 0) {
                registered++;
            }
        }
        assert(registered == 256);
        for (i = 0U; i < 300U; i++) {
            sodium_free(slots[i]);
        }
        assert(sodium_sensitive_register(NULL, len, 0) == -1);
        assert(sodium_wipe_sensitive(NULL, len) == -1);
        assert(sodium_wipe_failures(NULL) == -1);
        printf("registry-limits: ok\n");
    }

    printf("ok\n");

    return 0;
}
