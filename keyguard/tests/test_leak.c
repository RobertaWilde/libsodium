#include "testutil.h"

#include <sys/wait.h>

#define WEEK_HOURS 168U
#define LEAK_NEEDLE_COUNT (WEEK_HOURS + 1U)

static void
derive_hour_key(unsigned hour, unsigned char output[KG_KEY_BYTES])
{
    for (size_t index = 0; index < KG_KEY_BYTES; index += 1) {
        output[index] = (unsigned char)
            ((hour * 131U + (unsigned) index * 17U + 0x5aU) & 0xffU);
    }
    output[0] ^= (unsigned char) (hour >> 8);
    output[1] ^= (unsigned char) hour;
}

static int
read_full_pipe(int fd, void *buffer, size_t length)
{
    unsigned char *pointer = buffer;
    size_t offset = 0;

    while (offset < length) {
        ssize_t count = read(fd, pointer + offset, length - offset);
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (count == 0) {
            return -1;
        }
        offset += (size_t) count;
    }
    return 0;
}

int
main(void)
{
    char directory[PATH_MAX];
    unsigned char needle_storage[LEAK_NEEDLE_COUNT][KG_KEY_BYTES];
    KgTestNeedle needles[LEAK_NEEDLE_COUNT];
    KgKey *master = NULL;
    int status_pipe[2];
    int ready_pipe[2];
    int continue_pipe[2];
    pid_t child;
    int child_status;
    int child_rc = 0;
    char ready_byte;
    char continue_byte = 1;
    char description[512];
    char hit_path[PATH_MAX];
    size_t hit_index = 0;
    int scan_result;
    int disk_result;
    int result = 0;

    KG_CHECK_RC(kg_init(), KG_OK);
    KG_CHECK(kg_test_make_temp_dir(directory, sizeof(directory)) == 0);
    KG_CHECK_RC(kg_key_generate(&master), KG_OK);

    KG_CHECK(pipe2(status_pipe, O_CLOEXEC) == 0);
    KG_CHECK(pipe2(ready_pipe, O_CLOEXEC) == 0);
    KG_CHECK(pipe2(continue_pipe, O_CLOEXEC) == 0);

    child = fork();
    KG_CHECK(child >= 0);
    if (child == 0) {
        KgBoxKeypair *peer = NULL;
        int workload_rc = 0;
        ssize_t sync_count;

        close(status_pipe[0]);
        close(ready_pipe[0]);
        close(continue_pipe[1]);

        if (kg_box_keypair_generate(&peer) != KG_OK) {
            workload_rc = 1;
        }
        for (unsigned hour = 0; hour < WEEK_HOURS && workload_rc == 0;
             hour += 1) {
            unsigned char raw_key[KG_KEY_BYTES];
            unsigned char payload[256];
            unsigned char opened[sizeof(payload)];
            unsigned char nonce[KG_AEAD_NONCE_BYTES];
            unsigned char ciphertext[sizeof(payload) + KG_AEAD_TAG_BYTES];
            size_t ciphertext_length = 0;
            size_t plaintext_length = 0;
            char kid[16];
            KgKey *dek = NULL;
            KgKey *loaded = NULL;
            KgKey *restored = NULL;
            KgNetEnvelope *envelope = NULL;

            derive_hour_key(hour, raw_key);
            for (size_t index = 0; index < sizeof(payload); index += 1) {
                payload[index] = (unsigned char) (hour ^ (int) index);
            }
            snprintf(kid, sizeof(kid), "hour-%03u", hour);

            if (kg_key_import_zero(raw_key, sizeof(raw_key), &dek) != KG_OK ||
                kg_aead_seal(dek, KG_AAD_TEXT("week-soak"), 9,
                             payload, sizeof(payload),
                             nonce, ciphertext, sizeof(ciphertext),
                             &ciphertext_length) != KG_OK ||
                kg_aead_open(dek, KG_AAD_TEXT("week-soak"), 9, ciphertext,
                             ciphertext_length, nonce, opened,
                             sizeof(opened), &plaintext_length) != KG_OK ||
                plaintext_length != sizeof(payload) ||
                memcmp(payload, opened, sizeof(payload)) != 0 ||
                kg_disk_save_key(directory, master, dek, kid) != KG_OK ||
                kg_disk_load_key(directory, master, kid, &loaded) != KG_OK ||
                !kg_key_equal(dek, loaded) ||
                kg_net_wrap_key(dek, kg_box_public_key(peer),
                                &envelope) != KG_OK ||
                kg_net_unwrap_key(peer, envelope, &restored) != KG_OK ||
                !kg_key_equal(dek, restored)) {
                workload_rc = 1;
            }

            kg_net_envelope_destroy(&envelope);
            kg_key_destroy(&restored);
            kg_key_destroy(&loaded);
            kg_key_destroy(&dek);
            if (hour % 24U == 23U) {
                (void) kg_disk_cleanup_temp_files(directory, NULL);
            }
        }

        kg_box_keypair_destroy(&peer);
        kg_key_destroy(&master);
        if (write(status_pipe[1], &workload_rc, sizeof(workload_rc)) !=
            (ssize_t) sizeof(workload_rc)) {
            workload_rc = 2;
        }
        ready_byte = 1;
        sync_count = write(ready_pipe[1], &ready_byte, 1);
        (void) sync_count;
        sync_count = read(continue_pipe[0], &ready_byte, 1);
        (void) sync_count;
        _exit(workload_rc);
    }

    close(status_pipe[1]);
    close(ready_pipe[1]);
    close(continue_pipe[0]);

    for (unsigned hour = 0; hour < WEEK_HOURS; hour += 1) {
        derive_hour_key(hour, needle_storage[hour]);
        needles[hour].data = needle_storage[hour];
        needles[hour].length = KG_KEY_BYTES;
    }
    memcpy(needle_storage[WEEK_HOURS], kg_key_bytes(master), KG_KEY_BYTES);
    needles[WEEK_HOURS].data = needle_storage[WEEK_HOURS];
    needles[WEEK_HOURS].length = KG_KEY_BYTES;

    if (read_full_pipe(status_pipe[0], &child_rc, sizeof(child_rc)) != 0 ||
        read(ready_pipe[0], &ready_byte, 1) != 1) {
        fprintf(stderr, "week soak child synchronization failed\n");
        result = 1;
    }
    if (child_rc != 0) {
        fprintf(stderr, "week soak workload failed in child rc=%d\n",
                child_rc);
        result = 1;
    }

    if (result == 0 && getenv("KG_SKIP_MEMORY_SCAN") == NULL) {
        scan_result = kg_test_process_contains_any(
            child, needles, LEAK_NEEDLE_COUNT, 1,
            description, sizeof(description));
        if (scan_result < 0) {
            fprintf(stderr, "week memory scanner failed\n");
            result = 1;
        } else if (scan_result == 1) {
            fprintf(stderr, "leaked key material in child memory: %s\n",
                    description);
            result = 1;
        }
    }

    disk_result = kg_test_directory_contains_any(
        directory, needles, LEAK_NEEDLE_COUNT,
        hit_path, sizeof(hit_path), &hit_index);
    if (disk_result < 0) {
        fprintf(stderr, "week disk scanner failed\n");
        result = 1;
    } else if (disk_result == 1) {
        fprintf(stderr, "leaked key material on disk index=%zu path=%s\n",
                hit_index, hit_path);
        result = 1;
    }

    if (write(continue_pipe[1], &continue_byte, 1) != 1) {
        fprintf(stderr, "failed to resume week soak child\n");
        result = 1;
    }
    if (waitpid(child, &child_status, 0) < 0) {
        fprintf(stderr, "waitpid failed: %s\n", strerror(errno));
        result = 1;
    } else if (!WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0) {
        fprintf(stderr, "week soak child exit status=%d\n", child_status);
        result = 1;
    }

    if (result == 0) {
        for (unsigned hour = 0; hour < WEEK_HOURS; hour += 1) {
            char kid[16];
            KgKey *expected = NULL;
            KgKey *loaded = NULL;

            snprintf(kid, sizeof(kid), "hour-%03u", hour);
            if (kg_key_import(needle_storage[hour], KG_KEY_BYTES,
                              &expected) != KG_OK ||
                kg_disk_load_key(directory, master, kid, &loaded) != KG_OK ||
                !kg_key_equal(expected, loaded)) {
                fprintf(stderr, "week key %s failed recovery\n", kid);
                result = 1;
            }
            kg_key_destroy(&loaded);
            kg_key_destroy(&expected);
            if (result != 0) {
                break;
            }
        }
    }

    close(status_pipe[0]);
    close(ready_pipe[0]);
    close(continue_pipe[1]);
    kg_key_destroy(&master);
    kg_test_remove_tree(directory);

    if (result != 0) {
        return 1;
    }
    printf("test_leak OK: 168 hourly rotations over 7 compressed days, "
           "no memory or disk leakage\n");
    return 0;
}
