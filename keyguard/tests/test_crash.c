#include "testutil.h"

#include <signal.h>
#include <sys/wait.h>

static int
write_bytes_file(const char *path, const unsigned char *data, size_t length)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    size_t offset = 0;

    if (fd < 0) {
        return -1;
    }
    while (offset < length) {
        ssize_t written = write(fd, data + offset, length - offset);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        offset += (size_t) written;
    }
    if (close(fd) != 0) {
        return -1;
    }
    return 0;
}

int
main(void)
{
    char directory[PATH_MAX];
    char key_path[PATH_MAX];
    char frame_path[PATH_MAX];
    char stale_path[PATH_MAX];
    char hit_path[PATH_MAX];
    unsigned char crash_dek[KG_KEY_BYTES];
    unsigned char crash_kek[KG_KEY_BYTES];
    KgKey *kek = NULL;
    KgKey *expected_dek = NULL;
    KgKey *loaded_dek = NULL;
    pid_t child;
    int status;
    struct stat directory_status;
    struct stat key_status;
    size_t removed_temp = 999;
    int dek_hit;
    int kek_hit;
    int result = 0;

    for (size_t index = 0; index < KG_KEY_BYTES; index += 1) {
        crash_dek[index] = (unsigned char) (0x4aU ^ (index * 7U));
        crash_kek[index] = (unsigned char) (0x71U ^ (index * 11U));
    }

    KG_CHECK_RC(kg_init(), KG_OK);
    KG_CHECK(kg_test_make_temp_dir(directory, sizeof(directory)) == 0);

    child = fork();
    KG_CHECK(child >= 0);
    if (child == 0) {
        KgKey *dek = NULL;
        KgKey *child_kek = NULL;
        KgBoxKeypair *peer = NULL;
        KgNetEnvelope *envelope = NULL;

        if (kg_harden_process() != KG_OK ||
            kg_key_import(crash_dek, sizeof(crash_dek), &dek) != KG_OK ||
            kg_key_import(crash_kek, sizeof(crash_kek), &child_kek) != KG_OK ||
            kg_box_keypair_generate(&peer) != KG_OK ||
            kg_net_wrap_key(dek, kg_box_public_key(peer), &envelope) != KG_OK) {
            _exit(30);
        }
        if (snprintf(frame_path, sizeof(frame_path), "%s/net.frame",
                     directory) >= (int) sizeof(frame_path) ||
            write_bytes_file(frame_path, kg_net_envelope_bytes(envelope),
                             kg_net_envelope_length(envelope)) != 0) {
            _exit(31);
        }
        if (kg_disk_save_key(directory, child_kek, dek,
                             "crash-dek") != KG_OK) {
            _exit(32);
        }
        kill(getpid(), SIGKILL);
        _exit(33);
    }

    if (waitpid(child, &status, 0) < 0) {
        fprintf(stderr, "waitpid failed: %s\n", strerror(errno));
        result = 1;
    } else if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
        fprintf(stderr, "crash child did not die from SIGKILL: %d\n", status);
        result = 1;
    }
    if (kill(child, 0) != -1 || errno != ESRCH) {
        fprintf(stderr, "crashed child still exists\n");
        result = 1;
    }

    if (stat(directory, &directory_status) != 0 ||
        !S_ISDIR(directory_status.st_mode) ||
        (directory_status.st_mode & 0777U) != 0700U) {
        fprintf(stderr, "store directory has unsafe mode\n");
        result = 1;
    }
    KG_CHECK_RC(kg_disk_path(directory, "crash-dek", key_path,
                             sizeof(key_path)), KG_OK);
    if (stat(key_path, &key_status) != 0 ||
        !S_ISREG(key_status.st_mode) ||
        (key_status.st_mode & 0077U) != 0) {
        fprintf(stderr, "key envelope has unsafe or missing mode\n");
        result = 1;
    }

    dek_hit = kg_test_directory_contains(directory, crash_dek,
                                         sizeof(crash_dek),
                                         hit_path, sizeof(hit_path));
    kek_hit = kg_test_directory_contains(directory, crash_kek,
                                         sizeof(crash_kek),
                                         hit_path, sizeof(hit_path));
    if (dek_hit == 1 || kek_hit == 1) {
        fprintf(stderr, "raw key material survived crash on disk: %s\n",
                hit_path);
        result = 1;
    }

    if (kg_disk_cleanup_temp_files(directory, &removed_temp) != KG_OK ||
        removed_temp != 0) {
        fprintf(stderr, "completed save left %zu temporary files\n",
                removed_temp);
        result = 1;
    }

    if (snprintf(stale_path, sizeof(stale_path), "%s/.kg-tmp-stale-crash",
                 directory) >= (int) sizeof(stale_path) ||
        write_bytes_file(stale_path, crash_dek, sizeof(crash_dek)) != 0) {
        fprintf(stderr, "failed to create stale temporary fixture\n");
        result = 1;
    } else {
        removed_temp = 0;
        if (kg_disk_cleanup_temp_files(directory, &removed_temp) != KG_OK ||
            removed_temp < 1) {
            fprintf(stderr, "stale crash temporary was not removed\n");
            result = 1;
        }
        dek_hit = kg_test_directory_contains(directory, crash_dek,
                                             sizeof(crash_dek),
                                             hit_path, sizeof(hit_path));
        if (dek_hit == 1) {
            fprintf(stderr, "stale temporary key residue remains: %s\n",
                    hit_path);
            result = 1;
        }
    }

    if (result == 0) {
        KG_CHECK_RC(kg_key_import(crash_kek, sizeof(crash_kek), &kek),
                    KG_OK);
        KG_CHECK_RC(kg_key_import(crash_dek, sizeof(crash_dek),
                                  &expected_dek), KG_OK);
        KG_CHECK_RC(kg_disk_load_key(directory, kek, "crash-dek",
                                      &loaded_dek), KG_OK);
        KG_CHECK(kg_key_equal(expected_dek, loaded_dek));
        kg_key_destroy(&loaded_dek);
        kg_key_destroy(&expected_dek);
        kg_key_destroy(&kek);
    }

    kg_test_remove_tree(directory);
    if (result != 0) {
        return 1;
    }
    printf("test_crash OK: SIGKILL leaves encrypted store, modes and recovery\n");
    return 0;
}
