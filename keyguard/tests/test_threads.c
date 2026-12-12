#include "testutil.h"

#include <pthread.h>
#include <stdatomic.h>
#include <sys/socket.h>

#define THREAD_COUNT 12
#define ITERATIONS 24

typedef struct {
    int id;
    const char *directory;
    const KgKey *key;
    const KgKey *kek;
    const KgBoxKeypair *peer;
    pthread_barrier_t *barrier;
    _Atomic int failures;
} WorkerContext;

static void *
worker_main(void *argument)
{
    WorkerContext *worker = argument;
    unsigned char payload[256];
    unsigned char opened[sizeof(payload)];
    unsigned char nonce[KG_AEAD_NONCE_BYTES];
    unsigned char ciphertext[sizeof(payload) + KG_AEAD_TAG_BYTES];
    size_t ciphertext_length = 0;
    size_t plaintext_length = 0;
    KgKey *loaded = NULL;
    KgKey *restored = NULL;
    KgKey *local_key = NULL;
    KgNetEnvelope *envelope = NULL;
    char kid[32];

    for (size_t index = 0; index < sizeof(payload); index += 1) {
        payload[index] = (unsigned char) (worker->id * 17 + (int) index);
    }
    pthread_barrier_wait(worker->barrier);

    for (int iteration = 0; iteration < ITERATIONS; iteration += 1) {
        if (kg_aead_seal(worker->key, KG_AAD_TEXT("thread-aad"), 10,
                         payload, sizeof(payload), nonce,
                         ciphertext, sizeof(ciphertext),
                         &ciphertext_length) != KG_OK ||
            kg_aead_open(worker->key, KG_AAD_TEXT("thread-aad"), 10,
                         ciphertext, ciphertext_length, nonce,
                         opened, sizeof(opened),
                         &plaintext_length) != KG_OK ||
            plaintext_length != sizeof(payload) ||
            memcmp(payload, opened, sizeof(payload)) != 0) {
            atomic_fetch_add_explicit(&worker->failures, 1,
                                     memory_order_relaxed);
            return NULL;
        }

        snprintf(kid, sizeof(kid), "t%02d-%03d", worker->id, iteration);
        if (kg_disk_save_key(worker->directory, worker->kek,
                             worker->key, kid) != KG_OK ||
            kg_disk_load_key(worker->directory, worker->kek, kid,
                             &loaded) != KG_OK ||
            !kg_key_equal(worker->key, loaded)) {
            atomic_fetch_add_explicit(&worker->failures, 1,
                                     memory_order_relaxed);
            kg_key_destroy(&loaded);
            return NULL;
        }
        kg_key_destroy(&loaded);

        if (kg_disk_load_key(worker->directory, worker->kek, "shared",
                             &loaded) != KG_OK ||
            !kg_key_equal(worker->key, loaded)) {
            atomic_fetch_add_explicit(&worker->failures, 1,
                                     memory_order_relaxed);
            kg_key_destroy(&loaded);
            return NULL;
        }
        kg_key_destroy(&loaded);

        if (kg_net_wrap_key(worker->key,
                            kg_box_public_key(worker->peer),
                            &envelope) != KG_OK ||
            kg_net_unwrap_key(worker->peer, envelope, &restored) != KG_OK ||
            !kg_key_equal(worker->key, restored)) {
            atomic_fetch_add_explicit(&worker->failures, 1,
                                     memory_order_relaxed);
            kg_net_envelope_destroy(&envelope);
            kg_key_destroy(&restored);
            return NULL;
        }
        kg_net_envelope_destroy(&envelope);
        kg_key_destroy(&restored);

        if (kg_key_generate(&local_key) != KG_OK) {
            atomic_fetch_add_explicit(&worker->failures, 1,
                                     memory_order_relaxed);
            return NULL;
        }
        kg_key_destroy(&local_key);
    }
    return NULL;
}

int
main(void)
{
    char directory[PATH_MAX];
    pthread_t threads[THREAD_COUNT];
    WorkerContext workers[THREAD_COUNT];
    pthread_barrier_t barrier;
    _Atomic int failures = 0;
    KgKey *key = NULL;
    KgKey *kek = NULL;
    KgBoxKeypair *peer = NULL;
    KgNetEnvelope *envelope = NULL;
    KgNetEnvelope *received = NULL;
    int sockets[2];

    KG_CHECK_RC(kg_init(), KG_OK);
    KG_CHECK(kg_test_make_temp_dir(directory, sizeof(directory)) == 0);
    KG_CHECK_RC(kg_key_generate(&key), KG_OK);
    KG_CHECK_RC(kg_key_generate(&kek), KG_OK);
    KG_CHECK_RC(kg_box_keypair_generate(&peer), KG_OK);
    KG_CHECK_RC(kg_disk_save_key(directory, kek, key, "shared"), KG_OK);

    KG_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    KG_CHECK_RC(kg_net_wrap_key(key, kg_box_public_key(peer),
                                &envelope), KG_OK);
    KG_CHECK_RC(kg_net_frame_send(sockets[0], envelope), KG_OK);
    KG_CHECK_RC(kg_net_frame_recv(sockets[1], &received), KG_OK);
    KG_CHECK(received != NULL);
    KG_CHECK(kg_net_envelope_length(received) ==
             kg_net_envelope_length(envelope));
    KG_CHECK(memcmp(kg_net_envelope_bytes(received),
                    kg_net_envelope_bytes(envelope),
                    kg_net_envelope_length(envelope)) == 0);
    kg_net_envelope_destroy(&received);
    kg_net_envelope_destroy(&envelope);
    close(sockets[0]);
    close(sockets[1]);

    KG_CHECK(pthread_barrier_init(&barrier, NULL, THREAD_COUNT) == 0);
    for (int index = 0; index < THREAD_COUNT; index += 1) {
        workers[index].id = index;
        workers[index].directory = directory;
        workers[index].key = key;
        workers[index].kek = kek;
        workers[index].peer = peer;
        workers[index].barrier = &barrier;
        atomic_init(&workers[index].failures, 0);
        KG_CHECK(pthread_create(&threads[index], NULL, worker_main,
                                &workers[index]) == 0);
    }
    for (int index = 0; index < THREAD_COUNT; index += 1) {
        KG_CHECK(pthread_join(threads[index], NULL) == 0);
        failures += atomic_load_explicit(&workers[index].failures,
                                        memory_order_relaxed);
    }
    pthread_barrier_destroy(&barrier);

    KG_CHECK(failures == 0);
    kg_box_keypair_destroy(&peer);
    kg_key_destroy(&kek);
    kg_key_destroy(&key);
    kg_test_remove_tree(directory);
    printf("test_threads OK: %d threads x %d iterations, race-free\n",
           THREAD_COUNT, ITERATIONS);
    return 0;
}
