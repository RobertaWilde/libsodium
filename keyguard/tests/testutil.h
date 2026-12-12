#ifndef KEYGUARD_TESTUTIL_H
#define KEYGUARD_TESTUTIL_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "keyguard.h"

#include <sodium.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define KG_CHECK(condition)                                                  \
    do {                                                                     \
        if (!(condition)) {                                                 \
            fprintf(stderr, "CHECK failed: %s:%d: %s\n", __FILE__,          \
                    __LINE__, #condition);                                  \
            return 1;                                                        \
        }                                                                    \
    } while (0)

#define KG_CHECK_RC(call, expected)                                         \
    do {                                                                     \
        int kg_check_rc = (call);                                           \
        if (kg_check_rc != (expected)) {                                    \
            fprintf(stderr, "CHECK_RC failed: %s:%d: %s returned %d (%s), " \
                    "expected %d (%s)\n", __FILE__, __LINE__, #call,         \
                    kg_check_rc, kg_strerror(kg_check_rc), (expected),       \
                    kg_strerror((expected)));                                \
            return 1;                                                        \
        }                                                                    \
    } while (0)

#define KG_AAD_TEXT(text) ((const unsigned char *) (text))

static inline int
kg_test_make_temp_dir(char *directory, size_t capacity)
{
    char template_path[PATH_MAX];
    char *created;

    if (snprintf(template_path, sizeof(template_path),
                 "/tmp/keyguard-test-XXXXXX") >= (int) sizeof(template_path)) {
        return -1;
    }
    created = mkdtemp(template_path);
    if (created == NULL) {
        return -1;
    }
    if (strlen(created) + 1U > capacity) {
        rmdir(created);
        return -1;
    }
    snprintf(directory, capacity, "%s", created);
    return 0;
}

static inline int
kg_test_remove_tree(const char *path)
{
    DIR *directory;
    struct dirent *entry;

    directory = opendir(path);
    if (directory == NULL) {
        return -1;
    }
    while ((entry = readdir(directory)) != NULL) {
        char child_path[PATH_MAX];
        struct stat status;

        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        if (snprintf(child_path, sizeof(child_path), "%s/%s", path,
                     entry->d_name) >= (int) sizeof(child_path)) {
            closedir(directory);
            return -1;
        }
        if (lstat(child_path, &status) != 0) {
            continue;
        }
        if (S_ISDIR(status.st_mode)) {
            if (kg_test_remove_tree(child_path) != 0) {
                closedir(directory);
                return -1;
            }
        } else if (unlink(child_path) != 0) {
            closedir(directory);
            return -1;
        }
    }
    if (closedir(directory) != 0) {
        return -1;
    }
    return rmdir(path);
}

static inline int
kg_test_file_contains(const char *path,
                      const unsigned char *needle, size_t needle_length)
{
    FILE *file;
    unsigned char buffer[65536];
    size_t carry = 0;
    int found = 0;

    file = fopen(path, "rb");
    if (file == NULL) {
        return 0;
    }
    for (;;) {
        size_t read_count = fread(buffer + carry, 1,
                                 sizeof(buffer) - carry, file);
        size_t total = carry + read_count;
        size_t keep;

        if (read_count == 0) {
            break;
        }
        if (total >= needle_length &&
            memmem(buffer, total, needle, needle_length) != NULL) {
            found = 1;
            break;
        }
        keep = needle_length - 1U;
        if (keep > total) {
            keep = total;
        }
        memmove(buffer, buffer + total - keep, keep);
        carry = keep;
    }
    fclose(file);
    return found;
}

static inline int
kg_test_directory_contains(const char *directory,
                           const unsigned char *needle, size_t needle_length,
                           char *hit_path, size_t hit_capacity)
{
    DIR *stream;
    struct dirent *entry;

    stream = opendir(directory);
    if (stream == NULL) {
        return -1;
    }
    while ((entry = readdir(stream)) != NULL) {
        char child_path[PATH_MAX];
        struct stat status;
        int result;

        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        if (snprintf(child_path, sizeof(child_path), "%s/%s", directory,
                     entry->d_name) >= (int) sizeof(child_path)) {
            closedir(stream);
            return -1;
        }
        if (lstat(child_path, &status) != 0) {
            continue;
        }
        if (S_ISDIR(status.st_mode)) {
            result = kg_test_directory_contains(child_path, needle,
                                                 needle_length,
                                                 hit_path, hit_capacity);
            if (result < 0) {
                closedir(stream);
                return -1;
            }
            if (result == 1) {
                closedir(stream);
                return 1;
            }
        } else if (S_ISREG(status.st_mode) &&
                   kg_test_file_contains(child_path, needle, needle_length)) {
            if (hit_path != NULL && hit_capacity > 0) {
                snprintf(hit_path, hit_capacity, "%s", child_path);
            }
            closedir(stream);
            return 1;
        }
    }
    closedir(stream);
    return 0;
}

static inline int
kg_test_region_contains(int memory_fd, unsigned long long start,
                        unsigned long long end,
                        const unsigned char *needle, size_t needle_length)
{
    const size_t chunk_size = 1U << 20;
    unsigned char *buffer;
    unsigned long long address = start;
    size_t carry = 0;
    int found = 0;

    if (end <= start) {
        return 0;
    }
    buffer = malloc(chunk_size + needle_length);
    if (buffer == NULL) {
        return -1;
    }
    while (address < end) {
        size_t wanted = chunk_size - carry;
        ssize_t read_count;
        size_t total;
        size_t keep;

        if ((unsigned long long) wanted > end - address) {
            wanted = (size_t) (end - address);
        }
        read_count = pread(memory_fd, buffer + carry, wanted,
                           (off_t) address);
        if (read_count < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (read_count == 0) {
            break;
        }
        total = carry + (size_t) read_count;
        if (total >= needle_length) {
            void *match = memmem(buffer, total, needle, needle_length);
            if (match != NULL) {
                if (getenv("KG_SCAN_DEBUG") != NULL) {
                    unsigned long long hit_address =
                        address - (unsigned long long) carry +
                        (unsigned long long) ((unsigned char *) match - buffer);
                    fprintf(stderr, "SCAN_HIT address=%llx region=%llx-%llx "
                            "carry=%zu\n", hit_address, start, end, carry);
                }
            found = 1;
            break;
            }
        }
        keep = needle_length - 1U;
        if (keep > total) {
            keep = total;
        }
        memmove(buffer, buffer + total - keep, keep);
        carry = keep;
        address += (unsigned long long) read_count;
    }
    free(buffer);
    return found;
}

static inline int
kg_test_process_contains(pid_t pid,
                         const unsigned char *needle, size_t needle_length,
                         int writable_anonymous_only,
                         char *description, size_t description_capacity)
{
    char memory_path[64];
    char maps_path[64];
    int memory_fd;
    FILE *maps;
    char line[1024];
    int found = 0;

    snprintf(memory_path, sizeof(memory_path), "/proc/%d/mem", (int) pid);
    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", (int) pid);
    memory_fd = open(memory_path, O_RDONLY | O_CLOEXEC);
    if (memory_fd < 0) {
        return -1;
    }
    maps = fopen(maps_path, "r");
    if (maps == NULL) {
        close(memory_fd);
        return -1;
    }
    while (fgets(line, sizeof(line), maps) != NULL) {
        unsigned long long start;
        unsigned long long end;
        char permissions[8] = {0};
        char path[256] = {0};
        int region_result;

        if (sscanf(line, "%llx-%llx %7s %*x %*s %*u %255[^\n]",
                   &start, &end, permissions, path) < 3) {
            continue;
        }
        if (permissions[0] != 'r') {
            continue;
        }
        if (writable_anonymous_only &&
            (strchr(permissions, 'w') == NULL ||
             (path[0] != '\0' && path[0] != '['))) {
            continue;
        }
        region_result = kg_test_region_contains(memory_fd, start, end,
                                                needle, needle_length);
        if (region_result < 0) {
            fclose(maps);
            close(memory_fd);
            return -1;
        }
        if (region_result == 1) {
            if (description != NULL && description_capacity > 0) {
                snprintf(description, description_capacity,
                          "pid=%d mapping=%llx-%llx permissions=%s path=%s",
                          (int) pid, start, end, permissions,
                          path[0] != '\0' ? path : "[anonymous]");
            }
            found = 1;
            break;
        }
    }
    fclose(maps);
    close(memory_fd);
    return found;
}

typedef struct KgTestNeedle {
    const unsigned char *data;
    size_t length;
} KgTestNeedle;

static inline int
kg_test_buffer_contains_any(const unsigned char *buffer, size_t length,
                             const KgTestNeedle *needles, size_t needle_count,
                             size_t *hit_index)
{
    for (size_t index = 0; index < needle_count; index += 1) {
        if (needles[index].length == 0 ||
            length < needles[index].length) {
            continue;
        }
        if (memmem(buffer, length, needles[index].data,
                   needles[index].length) != NULL) {
            if (hit_index != NULL) {
                *hit_index = index;
            }
            return 1;
        }
    }
    return 0;
}

static inline int
kg_test_file_contains_any(const char *path,
                          const KgTestNeedle *needles, size_t needle_count,
                          size_t *hit_index)
{
    FILE *file;
    unsigned char buffer[65536];
    size_t carry = 0;
    size_t max_needle = 0;

    for (size_t index = 0; index < needle_count; index += 1) {
        if (needles[index].length > max_needle) {
            max_needle = needles[index].length;
        }
    }
    if (max_needle == 0) {
        return 0;
    }
    file = fopen(path, "rb");
    if (file == NULL) {
        return 0;
    }
    for (;;) {
        size_t read_count = fread(buffer + carry, 1,
                                 sizeof(buffer) - carry, file);
        size_t total = carry + read_count;
        size_t keep;

        if (read_count == 0) {
            break;
        }
        if (kg_test_buffer_contains_any(buffer, total, needles, needle_count,
                                        hit_index)) {
            fclose(file);
            return 1;
        }
        keep = max_needle - 1U;
        if (keep > total) {
            keep = total;
        }
        memmove(buffer, buffer + total - keep, keep);
        carry = keep;
    }
    fclose(file);
    return 0;
}

static inline int
kg_test_directory_contains_any(const char *directory,
                               const KgTestNeedle *needles,
                               size_t needle_count,
                               char *hit_path, size_t hit_capacity,
                               size_t *hit_index)
{
    DIR *stream;
    struct dirent *entry;

    stream = opendir(directory);
    if (stream == NULL) {
        return -1;
    }
    while ((entry = readdir(stream)) != NULL) {
        char child_path[PATH_MAX];
        struct stat status;
        int result;

        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        if (snprintf(child_path, sizeof(child_path), "%s/%s", directory,
                     entry->d_name) >= (int) sizeof(child_path)) {
            closedir(stream);
            return -1;
        }
        if (lstat(child_path, &status) != 0) {
            continue;
        }
        if (S_ISDIR(status.st_mode)) {
            result = kg_test_directory_contains_any(
                child_path, needles, needle_count, hit_path,
                hit_capacity, hit_index);
            if (result < 0) {
                closedir(stream);
                return -1;
            }
            if (result == 1) {
                closedir(stream);
                return 1;
            }
        } else if (S_ISREG(status.st_mode) &&
                   kg_test_file_contains_any(child_path, needles,
                                              needle_count, hit_index)) {
            if (hit_path != NULL && hit_capacity > 0) {
                snprintf(hit_path, hit_capacity, "%s", child_path);
            }
            closedir(stream);
            return 1;
        }
    }
    closedir(stream);
    return 0;
}

static inline int
kg_test_region_contains_any(int memory_fd, unsigned long long start,
                             unsigned long long end,
                             const KgTestNeedle *needles,
                             size_t needle_count)
{
    const size_t chunk_size = 1U << 20;
    size_t max_needle = 0;
    unsigned char *buffer;
    unsigned long long address = start;
    size_t carry = 0;

    for (size_t index = 0; index < needle_count; index += 1) {
        if (needles[index].length > max_needle) {
            max_needle = needles[index].length;
        }
    }
    if (end <= start || max_needle == 0) {
        return 0;
    }
    buffer = malloc(chunk_size + max_needle);
    if (buffer == NULL) {
        return -1;
    }
    while (address < end) {
        size_t wanted = chunk_size - carry;
        ssize_t read_count;
        size_t total;
        size_t keep;
        size_t hit_index;

        if ((unsigned long long) wanted > end - address) {
            wanted = (size_t) (end - address);
        }
        read_count = pread(memory_fd, buffer + carry, wanted,
                           (off_t) address);
        if (read_count < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (read_count == 0) {
            break;
        }
        total = carry + (size_t) read_count;
        if (kg_test_buffer_contains_any(buffer, total, needles,
                                       needle_count, &hit_index)) {
            if (getenv("KG_SCAN_DEBUG") != NULL) {
                fprintf(stderr, "ANY_SCAN_HIT needle_index=%zu "
                        "region=%llx-%llx carry=%zu\n", hit_index,
                        start, end, carry);
            }
            free(buffer);
            return 1;
        }
        keep = max_needle - 1U;
        if (keep > total) {
            keep = total;
        }
        memmove(buffer, buffer + total - keep, keep);
        carry = keep;
        address += (unsigned long long) read_count;
    }
    free(buffer);
    return 0;
}

static inline int
kg_test_process_contains_any(pid_t pid,
                              const KgTestNeedle *needles,
                              size_t needle_count,
                              int writable_anonymous_only,
                              char *description, size_t description_capacity)
{
    char memory_path[64];
    char maps_path[64];
    int memory_fd;
    FILE *maps;
    char line[1024];

    snprintf(memory_path, sizeof(memory_path), "/proc/%d/mem", (int) pid);
    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", (int) pid);
    memory_fd = open(memory_path, O_RDONLY | O_CLOEXEC);
    if (memory_fd < 0) {
        return -1;
    }
    maps = fopen(maps_path, "r");
    if (maps == NULL) {
        close(memory_fd);
        return -1;
    }
    while (fgets(line, sizeof(line), maps) != NULL) {
        unsigned long long start;
        unsigned long long end;
        char permissions[8] = {0};
        char path[256] = {0};
        int region_result;

        if (sscanf(line, "%llx-%llx %7s %*x %*s %*u %255[^\n]",
                   &start, &end, permissions, path) < 3) {
            continue;
        }
        if (permissions[0] != 'r') {
            continue;
        }
        if (writable_anonymous_only &&
            (strchr(permissions, 'w') == NULL ||
             (path[0] != '\0' && path[0] != '['))) {
            continue;
        }
        region_result = kg_test_region_contains_any(memory_fd, start, end,
                                                    needles, needle_count);
        if (region_result < 0) {
            fclose(maps);
            close(memory_fd);
            return -1;
        }
        if (region_result == 1) {
            if (description != NULL && description_capacity > 0) {
                snprintf(description, description_capacity,
                          "pid=%d mapping=%llx-%llx permissions=%s path=%s",
                          (int) pid, start, end, permissions,
                          path[0] != '\0' ? path : "[anonymous]");
            }
            fclose(maps);
            close(memory_fd);
            return 1;
        }
    }
    fclose(maps);
    close(memory_fd);
    return 0;
}

#endif
