#include "testutil.h"

#include <time.h>

static uint64_t
soak_now_ns(void)
{
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t) now.tv_sec * 1000000000ULL + (uint64_t) now.tv_nsec;
}

int
main(int argc, char **argv)
{
    char directory[PATH_MAX];
    long max_cycles = 1024;
    int cycles_specified = 0;
    double duration_seconds = 0.0;
    const char *environment_duration = getenv("KG_SOAK_SECONDS");
    uint64_t deadline = 0;
    long cycle = 0;
    KgKey *master = NULL;
    KgBoxKeypair *peer = NULL;

    if (environment_duration != NULL) {
        duration_seconds = strtod(environment_duration, NULL);
    }
    for (int argument = 1; argument < argc; argument += 1) {
        if (strncmp(argv[argument], "--cycles=", 9) == 0) {
            max_cycles = strtol(argv[argument] + 9, NULL, 10);
            cycles_specified = 1;
        } else if (strncmp(argv[argument], "--seconds=", 10) == 0) {
            duration_seconds = strtod(argv[argument] + 10, NULL);
        } else {
            fprintf(stderr, "unknown argument: %s\n", argv[argument]);
            return 2;
        }
    }
    if (duration_seconds > 0.0) {
        deadline = soak_now_ns() + (uint64_t) (duration_seconds * 1.0e9);
    }
    if (duration_seconds > 0.0 && !cycles_specified) {
        max_cycles = 0;
    }

    KG_CHECK_RC(kg_init(), KG_OK);
    KG_CHECK(kg_test_make_temp_dir(directory, sizeof(directory)) == 0);
    KG_CHECK_RC(kg_key_generate(&master), KG_OK);
    KG_CHECK_RC(kg_box_keypair_generate(&peer), KG_OK);

    while (max_cycles == 0 || cycle < max_cycles) {
        unsigned char payload[4096];
        unsigned char opened[sizeof(payload)];
        unsigned char nonce[KG_AEAD_NONCE_BYTES];
        unsigned char ciphertext[sizeof(payload) + KG_AEAD_TAG_BYTES];
        size_t ciphertext_length = 0;
        size_t plaintext_length = 0;
        char kid[64];
        KgKey *dek = NULL;
        KgKey *loaded = NULL;
        KgKey *restored = NULL;
        KgNetEnvelope *envelope = NULL;

        for (size_t index = 0; index < sizeof(payload); index += 1) {
            payload[index] = (unsigned char) (cycle + (long) index);
        }
        snprintf(kid, sizeof(kid), "soak-%08ld", cycle);

        KG_CHECK_RC(kg_key_generate(&dek), KG_OK);
        KG_CHECK_RC(kg_aead_seal(dek, KG_AAD_TEXT("soak-aad"), 8,
                                 payload, sizeof(payload), nonce,
                                 ciphertext, sizeof(ciphertext),
                                 &ciphertext_length), KG_OK);
        KG_CHECK_RC(kg_aead_open(dek, KG_AAD_TEXT("soak-aad"), 8,
                                 ciphertext, ciphertext_length, nonce,
                                 opened, sizeof(opened),
                                 &plaintext_length), KG_OK);
        KG_CHECK(plaintext_length == sizeof(payload));
        KG_CHECK(memcmp(payload, opened, sizeof(payload)) == 0);
        KG_CHECK_RC(kg_disk_save_key(directory, master, dek, kid), KG_OK);
        KG_CHECK_RC(kg_disk_load_key(directory, master, kid, &loaded), KG_OK);
        KG_CHECK(kg_key_equal(dek, loaded));
        KG_CHECK_RC(kg_net_wrap_key(dek, kg_box_public_key(peer),
                                    &envelope), KG_OK);
        KG_CHECK_RC(kg_net_unwrap_key(peer, envelope, &restored), KG_OK);
        KG_CHECK(kg_key_equal(dek, restored));

        kg_net_envelope_destroy(&envelope);
        kg_key_destroy(&restored);
        kg_key_destroy(&loaded);
        kg_key_destroy(&dek);
        cycle += 1;
        if (cycle % 256 == 0) {
            size_t removed = 0;
            KG_CHECK_RC(kg_disk_cleanup_temp_files(directory, &removed),
                        KG_OK);
        }
        if (deadline != 0 && soak_now_ns() >= deadline) {
            break;
        }
    }

    KG_CHECK_RC(kg_disk_recover(directory), KG_OK);
    kg_box_keypair_destroy(&peer);
    kg_key_destroy(&master);
    KG_CHECK(kg_test_remove_tree(directory) == 0);
    printf("soak OK: cycles=%ld duration_limit=%.2fs\n", cycle,
           duration_seconds);
    return 0;
}
