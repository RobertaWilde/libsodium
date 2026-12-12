#include "testutil.h"

#include <sys/prctl.h>
#include <sys/resource.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static int
read_dumpable(void)
{
    return prctl(PR_GET_DUMPABLE);
}

static int
read_core_limit(void)
{
    struct rlimit limit;

    if (getrlimit(RLIMIT_CORE, &limit) != 0) {
        return -1;
    }
    return (int) limit.rlim_cur;
}

int
main(void)
{
    KgKey *first = NULL;
    KgKey *second = NULL;
    KgKey *temporary = NULL;
    KgKey *revoked = NULL;
    KgKey *hex_key = NULL;
    unsigned char plaintext[256];
    unsigned char opened[sizeof(plaintext)];
    unsigned char nonce[KG_AEAD_NONCE_BYTES];
    unsigned char ciphertext[sizeof(plaintext) + KG_AEAD_TAG_BYTES];
    size_t ciphertext_length = 0;
    size_t plaintext_length = 0;
    int dumpable;

    KG_CHECK_RC(kg_init(), KG_OK);
    KG_CHECK_RC(kg_key_generate(&first), KG_OK);
    KG_CHECK_RC(kg_key_generate(&second), KG_OK);
    KG_CHECK(first != NULL && second != NULL);
    KG_CHECK(kg_key_bytes(first) != NULL);
    KG_CHECK(kg_key_length() == KG_KEY_BYTES);
    KG_CHECK(!kg_key_equal(first, second));
    KG_CHECK(kg_key_equal(first, first));

    randombytes_buf(plaintext, sizeof(plaintext));
    KG_CHECK_RC(kg_aead_seal(first, KG_AAD_TEXT("keyguard-aad"), 12,
                              plaintext, sizeof(plaintext),
                              nonce, ciphertext, sizeof(ciphertext),
                              &ciphertext_length), KG_OK);
    KG_CHECK(ciphertext_length == sizeof(plaintext) + KG_AEAD_TAG_BYTES);
    KG_CHECK_RC(kg_aead_open(first, KG_AAD_TEXT("keyguard-aad"), 12,
                              ciphertext, ciphertext_length, nonce,
                              opened, sizeof(opened), &plaintext_length),
                KG_OK);
    KG_CHECK(plaintext_length == sizeof(plaintext));
    KG_CHECK(memcmp(plaintext, opened, sizeof(plaintext)) == 0);

    ciphertext[0] ^= 0x01;
    KG_CHECK_RC(kg_aead_open(first, KG_AAD_TEXT("keyguard-aad"), 12,
                              ciphertext, ciphertext_length, nonce,
                              opened, sizeof(opened), &plaintext_length),
                KG_ERR_AUTH);
    ciphertext[0] ^= 0x01;
    KG_CHECK_RC(kg_aead_open(first, KG_AAD_TEXT("different-aad"), 13,
                              ciphertext, ciphertext_length, nonce,
                              opened, sizeof(opened), &plaintext_length),
                KG_ERR_AUTH);

    KG_CHECK_RC(kg_key_generate_lifetime_ns(2U * 1000U * 1000U,
                                             &temporary), KG_OK);
    usleep(5000);
    KG_CHECK(!kg_key_is_usable(temporary));
    KG_CHECK_RC(kg_aead_seal(temporary, NULL, 0, plaintext, 16,
                              nonce, ciphertext, sizeof(ciphertext),
                              &ciphertext_length), KG_ERR_EXPIRED);
    kg_key_destroy(&temporary);
    KG_CHECK(temporary == NULL);

    KG_CHECK_RC(kg_key_generate(&revoked), KG_OK);
    KG_CHECK_RC(kg_key_revoke(revoked), KG_OK);
    KG_CHECK(!kg_key_is_usable(revoked));
    KG_CHECK_RC(kg_aead_seal(revoked, NULL, 0, plaintext, 16,
                              nonce, ciphertext, sizeof(ciphertext),
                              &ciphertext_length), KG_ERR_EXPIRED);

    KG_CHECK_RC(kg_key_from_hex(
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        &hex_key), KG_OK);
    KG_CHECK(kg_key_bytes(hex_key)[0] == 0x00);
    KG_CHECK(kg_key_bytes(hex_key)[31] == 0xff);
    KG_CHECK_RC(kg_key_from_hex("not-hex", &hex_key), KG_ERR_ARG);

    KG_CHECK_RC(kg_harden_process(), KG_OK);
    dumpable = read_dumpable();
    KG_CHECK(dumpable == 0);
    KG_CHECK(read_core_limit() == 0);

    KG_CHECK_RC(kg_key_generate(NULL), KG_ERR_ARG);
    KG_CHECK_RC(kg_key_import(plaintext, 31, &temporary), KG_ERR_ARG);
    KG_CHECK_RC(kg_aead_seal(NULL, NULL, 0, plaintext, 16,
                              nonce, ciphertext, sizeof(ciphertext),
                              &ciphertext_length), KG_ERR_ARG);

    kg_key_destroy(&first);
    kg_key_destroy(&second);
    kg_key_destroy(&revoked);
    kg_key_destroy(&hex_key);
    printf("test_basic OK: roundtrip, authentication, lifetime, hardening\n");
    return 0;
}
