#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "keyguard.h"

#include <sodium.h>

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct BenchCase {
    const char *label;
    size_t size;
    int iterations;
    int quick_iterations;
} BenchCase;

static uint64_t
bench_now_ns(void)
{
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t) now.tv_sec * 1000000000ULL + (uint64_t) now.tv_nsec;
}

static int
compare_double(const void *left, const void *right)
{
    double first = *(const double *) left;
    double second = *(const double *) right;

    if (first < second) {
        return -1;
    }
    if (first > second) {
        return 1;
    }
    return 0;
}

static double
median_ms(double *values, int count)
{
    qsort(values, (size_t) count, sizeof(values[0]), compare_double);
    if (count % 2 == 1) {
        return values[count / 2];
    }
    return (values[count / 2 - 1] + values[count / 2]) / 2.0;
}

static int
run_baseline(const unsigned char *key, size_t size, int iterations,
             unsigned char *plaintext, unsigned char *ciphertext,
             unsigned char *opened, unsigned char *nonce)
{
    for (int iteration = 0; iteration < iterations; iteration += 1) {
        unsigned long long length = 0;

        randombytes_buf(nonce, KG_AEAD_NONCE_BYTES);
        if (crypto_aead_xchacha20poly1305_ietf_encrypt(
                ciphertext, &length, plaintext, (unsigned long long) size,
                NULL, 0, NULL, nonce, key) != 0 ||
            length != size + KG_AEAD_TAG_BYTES) {
            return -1;
        }
        if (crypto_aead_xchacha20poly1305_ietf_decrypt(
                opened, &length, NULL, ciphertext,
                (unsigned long long) (size + KG_AEAD_TAG_BYTES),
                NULL, 0, nonce, key) != 0 ||
            length != size || sodium_memcmp(opened, plaintext, size) != 0) {
            return -1;
        }
    }
    return 0;
}

static int
run_component(const KgKey *key, size_t size, int iterations,
               unsigned char *plaintext, unsigned char *ciphertext,
               unsigned char *opened, unsigned char *nonce)
{
    for (int iteration = 0; iteration < iterations; iteration += 1) {
        size_t ciphertext_length = 0;
        size_t plaintext_length = 0;

        if (kg_aead_seal(key, NULL, 0, plaintext, size, nonce,
                         ciphertext, size + KG_AEAD_TAG_BYTES,
                         &ciphertext_length) != KG_OK ||
            ciphertext_length != size + KG_AEAD_TAG_BYTES ||
            kg_aead_open(key, NULL, 0, ciphertext, ciphertext_length,
                         nonce, opened, size, &plaintext_length) != KG_OK ||
            plaintext_length != size ||
            sodium_memcmp(opened, plaintext, size) != 0) {
            return -1;
        }
    }
    return 0;
}

int
main(int argc, char **argv)
{
    static const BenchCase cases[] = {
        { "64B", 64, 4000, 500 },
        { "1KiB", 1024, 1000, 200 },
        { "64KiB", 65536, 128, 16 },
        { "1MiB", 1048576, 16, 4 },
    };
    int rounds = 5;
    int quick = 0;
    double budget = 0.0;
    double worst_ratio = 0.0;
    int failures = 0;

    for (int argument = 1; argument < argc; argument += 1) {
        if (strcmp(argv[argument], "--quick") == 0) {
            quick = 1;
            rounds = 2;
        } else if (strncmp(argv[argument], "--rounds=", 9) == 0) {
            rounds = atoi(argv[argument] + 9);
        } else if (strncmp(argv[argument], "--budget=", 9) == 0) {
            budget = strtod(argv[argument] + 9, NULL);
        } else {
            fprintf(stderr, "unknown argument: %s\n", argv[argument]);
            return 2;
        }
    }
    if (rounds < 1) {
        rounds = 1;
    }
    if (rounds > 16) {
        rounds = 16;
    }
    if (kg_init() != KG_OK) {
        fprintf(stderr, "kg_init failed\n");
        return 1;
    }

    printf("keyguard overhead benchmark\n");
    printf("libsodium=%s rounds=%d quick=%d budget=%.2f\n",
           sodium_version_string(), rounds, quick, budget);
    printf("%-8s %14s %14s %10s\n", "case", "baseline_ms",
           "keyguard_ms", "ratio");

    for (size_t case_index = 0; case_index < sizeof(cases) / sizeof(cases[0]);
         case_index += 1) {
        const BenchCase *bench_case = &cases[case_index];
        int iterations = quick ? bench_case->quick_iterations
                              : bench_case->iterations;
        size_t buffer_size = bench_case->size + KG_AEAD_TAG_BYTES;
        unsigned char raw_key[KG_KEY_BYTES];
        unsigned char *plaintext;
        unsigned char *ciphertext;
        unsigned char *opened;
        unsigned char nonce[KG_AEAD_NONCE_BYTES];
        KgKey *guarded_key = NULL;
        double baseline_samples[16];
        double component_samples[16];
        double baseline_median;
        double component_median;
        double ratio;
        uint64_t started;
        uint64_t elapsed;

        plaintext = malloc(bench_case->size);
        ciphertext = malloc(buffer_size);
        opened = malloc(bench_case->size);
        if (plaintext == NULL || ciphertext == NULL || opened == NULL) {
            fprintf(stderr, "allocation failed\n");
            return 1;
        }
        for (size_t index = 0; index < bench_case->size; index += 1) {
            plaintext[index] = (unsigned char) (index * 31U + 7U);
        }
        randombytes_buf(raw_key, sizeof(raw_key));
        if (kg_key_import(raw_key, sizeof(raw_key), &guarded_key) != KG_OK) {
            fprintf(stderr, "key import failed\n");
            return 1;
        }

        if (run_baseline(raw_key, bench_case->size, iterations > 64 ? 64 : iterations,
                        plaintext, ciphertext, opened, nonce) != 0 ||
            run_component(guarded_key, bench_case->size,
                          iterations > 64 ? 64 : iterations,
                          plaintext, ciphertext, opened, nonce) != 0) {
            fprintf(stderr, "warmup failed for %s\n", bench_case->label);
            return 1;
        }

        for (int round = 0; round < rounds; round += 1) {
            if (round % 2 == 0) {
                started = bench_now_ns();
                if (run_baseline(raw_key, bench_case->size, iterations,
                                 plaintext, ciphertext, opened, nonce) != 0) {
                    fprintf(stderr, "baseline run failed\n");
                    return 1;
                }
                elapsed = bench_now_ns() - started;
                baseline_samples[round] = (double) elapsed / 1.0e6;

                started = bench_now_ns();
                if (run_component(guarded_key, bench_case->size, iterations,
                                  plaintext, ciphertext, opened, nonce) != 0) {
                    fprintf(stderr, "component run failed\n");
                    return 1;
                }
                elapsed = bench_now_ns() - started;
                component_samples[round] = (double) elapsed / 1.0e6;
            } else {
                started = bench_now_ns();
                if (run_component(guarded_key, bench_case->size, iterations,
                                  plaintext, ciphertext, opened, nonce) != 0) {
                    fprintf(stderr, "component run failed\n");
                    return 1;
                }
                elapsed = bench_now_ns() - started;
                component_samples[round] = (double) elapsed / 1.0e6;

                started = bench_now_ns();
                if (run_baseline(raw_key, bench_case->size, iterations,
                                 plaintext, ciphertext, opened, nonce) != 0) {
                    fprintf(stderr, "baseline run failed\n");
                    return 1;
                }
                elapsed = bench_now_ns() - started;
                baseline_samples[round] = (double) elapsed / 1.0e6;
            }
        }

        baseline_median = median_ms(baseline_samples, rounds);
        component_median = median_ms(component_samples, rounds);
        ratio = component_median / baseline_median;
        if (ratio > worst_ratio) {
            worst_ratio = ratio;
        }
        printf("%-8s %14.3f %14.3f %10.3f\n", bench_case->label,
               baseline_median, component_median, ratio);
        fflush(stdout);

        if (budget > 0.0 && ratio > budget) {
            fprintf(stderr, "BUDGET_FAIL %s ratio=%.3f > %.2f\n",
                    bench_case->label, ratio, budget);
            failures = 1;
        }

        kg_key_destroy(&guarded_key);
        sodium_memzero(raw_key, sizeof(raw_key));
        free(plaintext);
        free(ciphertext);
        free(opened);
    }

    printf("worst_ratio=%.3f budget=%.2f %s\n", worst_ratio, budget,
           budget > 0.0 ? (failures ? "FAIL" : "PASS") : "MEASURED");
    return failures;
}
