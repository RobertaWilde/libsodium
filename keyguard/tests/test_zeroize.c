#include "testutil.h"

#include <sys/wait.h>

static int
read_exact(int fd, unsigned char *buffer, size_t length)
{
    size_t offset = 0;

    while (offset < length) {
        ssize_t count = read(fd, buffer + offset, length - offset);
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
    int key_pipe[2];
    int ready_pipe[2];
    int continue_pipe[2];
    pid_t child;
    unsigned char needle[KG_KEY_BYTES];
    char description[512];
    char hit_path[PATH_MAX];
    int child_status;
    int memory_hits;
    int disk_hit;
    int result = 0;
    char ready_byte;
    char continue_byte = 1;

    KG_CHECK(kg_init() == KG_OK);
    KG_CHECK(kg_test_make_temp_dir(directory, sizeof(directory)) == 0);
    KG_CHECK(pipe2(key_pipe, O_CLOEXEC) == 0);
    KG_CHECK(pipe2(ready_pipe, O_CLOEXEC) == 0);
    KG_CHECK(pipe2(continue_pipe, O_CLOEXEC) == 0);

    child = fork();
    KG_CHECK(child >= 0);
    if (child == 0) {
        KgKey *key = NULL;
        KgKey *kek = NULL;
        KgKey *loaded = NULL;
        KgKey *restored = NULL;
        KgBoxKeypair *peer = NULL;
        KgNetEnvelope *envelope = NULL;

        close(key_pipe[0]);
        close(ready_pipe[0]);
        close(continue_pipe[1]);

        if (kg_key_generate(&key) != KG_OK ||
            write(key_pipe[1], kg_key_bytes(key), KG_KEY_BYTES) !=
                (ssize_t) KG_KEY_BYTES ||
            kg_key_generate(&kek) != KG_OK ||
            kg_box_keypair_generate(&peer) != KG_OK ||
            kg_disk_save_key(directory, kek, key, "zero") != KG_OK ||
            kg_net_wrap_key(key, kg_box_public_key(peer), &envelope) !=
                KG_OK ||
            kg_net_unwrap_key(peer, envelope, &restored) != KG_OK ||
            !kg_key_equal(key, restored) ||
            kg_disk_load_key(directory, kek, "zero", &loaded) != KG_OK ||
            !kg_key_equal(key, loaded)) {
            _exit(20);
        }

        kg_key_destroy(&restored);
        kg_key_destroy(&loaded);
        kg_net_envelope_destroy(&envelope);
        kg_box_keypair_destroy(&peer);
        kg_key_destroy(&kek);
        kg_key_destroy(&key);

        ready_byte = 1;
        if (write(ready_pipe[1], &ready_byte, 1) != 1) {
            _exit(21);
        }
        if (read(continue_pipe[0], &ready_byte, 1) != 1) {
            _exit(22);
        }
        _exit(0);
    }

    close(key_pipe[1]);
    close(ready_pipe[1]);
    close(continue_pipe[0]);

    if (read_exact(key_pipe[0], needle, sizeof(needle)) != 0) {
        fprintf(stderr, "parent failed to receive test key\n");
        result = 1;
    }
    if (result == 0 && read(ready_pipe[0], &ready_byte, 1) != 1) {
        fprintf(stderr, "parent failed to receive ready signal\n");
        result = 1;
    }

    if (result == 0) {
        if (getenv("KG_SKIP_MEMORY_SCAN") == NULL) {
            memory_hits = kg_test_process_contains(child, needle,
                                                  sizeof(needle), 0,
                                                  description,
                                                  sizeof(description));
            if (memory_hits < 0) {
                fprintf(stderr, "memory scanner failed for pid %d\n",
                        (int) child);
                result = 1;
            } else if (memory_hits != 0) {
                fprintf(stderr, "raw key remains in child memory: %s\n",
                        description);
                result = 1;
            }
        }

        disk_hit = kg_test_directory_contains(directory, needle,
                                              sizeof(needle),
                                              hit_path, sizeof(hit_path));
        if (disk_hit < 0) {
            fprintf(stderr, "disk scanner failed for %s\n", directory);
            result = 1;
        } else if (disk_hit == 1) {
            fprintf(stderr, "raw key remains on disk in %s\n", hit_path);
            result = 1;
        }
    }

    if (write(continue_pipe[1], &continue_byte, 1) != 1) {
        fprintf(stderr, "failed to resume zeroize child\n");
        result = 1;
    }
    if (waitpid(child, &child_status, 0) < 0) {
        fprintf(stderr, "waitpid failed: %s\n", strerror(errno));
        result = 1;
    } else if (!WIFEXITED(child_status) || WEXITSTATUS(child_status) != 0) {
        fprintf(stderr, "zeroize child exited abnormally status=%d\n",
                child_status);
        result = 1;
    }

    close(key_pipe[0]);
    close(ready_pipe[0]);
    close(continue_pipe[1]);
    kg_test_remove_tree(directory);

    if (result != 0) {
        return 1;
    }
    printf("test_zeroize OK: no raw key in live process memory or disk\n");
    return 0;
}
