
#ifndef sensitive_H
#define sensitive_H 1

#include <stddef.h>

/*
 * Deterministic, non-optimizable zero of [pnt, pnt + len).
 * The write loop is marked volatile and is always followed by a compiler
 * memory barrier, so dead-store elimination cannot remove it regardless of
 * the optimization level or LTO settings used to build the library.
 * Returns 0 on success, -1 if the buffer could not be fully verified.
 */
int _sodium_deterministic_zero(void *const pnt, const size_t len);

/*
 * Registry hook called by sodium_free(). If the allocation was registered as
 * sensitive, it is deterministically zeroed, the wipe state is verified and
 * the entry is removed before the underlying allocation is released.
 * Allocations that were never registered are left untouched.
 */
void _sodium_sensitive_purge(void *const pnt);

#endif
