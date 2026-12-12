#ifndef KEYGUARD_H
#define KEYGUARD_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KG_KEY_BYTES 32U
#define KG_AEAD_NONCE_BYTES 24U
#define KG_AEAD_TAG_BYTES 16U
#define KG_KID_MAX 64U
#define KG_NET_MAX_FRAME_BYTES (1U << 20)

typedef enum kg_status {
    KG_OK = 0,
    KG_ERR_ARG = 1,
    KG_ERR_INIT = 2,
    KG_ERR_NOMEM = 3,
    KG_ERR_CRYPTO = 4,
    KG_ERR_AUTH = 5,
    KG_ERR_IO = 6,
    KG_ERR_PATH = 7,
    KG_ERR_PERM = 8,
    KG_ERR_FORMAT = 9,
    KG_ERR_EXPIRED = 10,
    KG_ERR_UNSUPPORTED = 11
} kg_status;

typedef struct KgKey KgKey;
typedef struct KgBoxKeypair KgBoxKeypair;
typedef struct KgNetEnvelope KgNetEnvelope;

const char *kg_strerror(int status);
const char *kg_version(void);
int kg_init(void);
int kg_harden_process(void);

int kg_key_generate(KgKey **key_out);
int kg_key_generate_lifetime_ns(uint64_t lifetime_ns, KgKey **key_out);
int kg_key_import(const unsigned char *raw, size_t length, KgKey **key_out);
int kg_key_import_zero(unsigned char *raw, size_t length, KgKey **key_out);
int kg_key_from_hex(const char *hex, KgKey **key_out);
const unsigned char *kg_key_bytes(const KgKey *key);
size_t kg_key_length(void);
int kg_key_revoke(KgKey *key);
int kg_key_is_usable(const KgKey *key);
uint64_t kg_key_remaining_ns(const KgKey *key);
int kg_key_equal(const KgKey *left, const KgKey *right);
void kg_key_destroy(KgKey **key);

int kg_aead_seal(const KgKey *key,
                 const unsigned char *aad, size_t aad_length,
                 const unsigned char *plaintext, size_t plaintext_length,
                 unsigned char nonce[KG_AEAD_NONCE_BYTES],
                 unsigned char *ciphertext, size_t ciphertext_capacity,
                 size_t *ciphertext_length);

int kg_aead_open(const KgKey *key,
                 const unsigned char *aad, size_t aad_length,
                 const unsigned char *ciphertext, size_t ciphertext_length,
                 const unsigned char nonce[KG_AEAD_NONCE_BYTES],
                 unsigned char *plaintext, size_t plaintext_capacity,
                 size_t *plaintext_length);

int kg_disk_path(const char *directory, const char *kid,
                 char *path, size_t path_capacity);
int kg_disk_save_key(const char *directory,
                     const KgKey *kek, const KgKey *dek, const char *kid);
int kg_disk_load_key(const char *directory,
                     const KgKey *kek, const char *kid, KgKey **dek_out);
int kg_disk_erase_key(const char *directory, const char *kid);
int kg_disk_cleanup_temp_files(const char *directory, size_t *removed);
int kg_disk_recover(const char *directory);

int kg_box_keypair_generate(KgBoxKeypair **keypair_out);
const unsigned char *kg_box_public_key(const KgBoxKeypair *keypair);
void kg_box_keypair_destroy(KgBoxKeypair **keypair);

int kg_net_wrap_key(const KgKey *dek,
                    const unsigned char recipient_public_key[32],
                    KgNetEnvelope **envelope_out);
int kg_net_unwrap_key(const KgBoxKeypair *recipient,
                      const KgNetEnvelope *envelope,
                      KgKey **dek_out);
const unsigned char *kg_net_envelope_bytes(const KgNetEnvelope *envelope);
size_t kg_net_envelope_length(const KgNetEnvelope *envelope);
void kg_net_envelope_destroy(KgNetEnvelope **envelope);

int kg_net_frame_send(int fd, const KgNetEnvelope *envelope);
int kg_net_frame_recv(int fd, KgNetEnvelope **envelope_out);

#ifdef __cplusplus
}
#endif

#endif
