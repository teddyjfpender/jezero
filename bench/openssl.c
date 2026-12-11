#define _POSIX_C_SOURCE 200809L

#include <inttypes.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef JEZERO_BENCH_P256
#define SIGN_SCENARIO "p256_sign_checked"
#define VERIFY_SCENARIO "p256_verify"
#define SIGNATURE_MD EVP_sha256()
enum { scalar_bytes = 32, key_bytes = 0, case_count = 1 };
#else
#define SIGN_SCENARIO "p384_sign_checked"
#define VERIFY_SCENARIO "p384_verify"
#define SIGNATURE_MD EVP_sha384()
enum { scalar_bytes = 48, key_bytes = 97, case_count = 2 };
#endif
enum { raw_signature_bytes = 2 * scalar_bytes, der_capacity = raw_signature_bytes + 8 };

struct transcript {
    const unsigned char *digest;
    unsigned char signature[der_capacity];
    size_t signature_len;
};

static void require(int ok, const char *message)
{
    if (ok) return;
    fprintf(stderr, "%s\n", message);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static uint64_t now(void)
{
    struct timespec value;
    require(clock_gettime(CLOCK_MONOTONIC, &value) == 0, "clock_gettime failed");
    return (uint64_t)value.tv_sec * 1000000000 + (uint64_t)value.tv_nsec;
}

static EVP_PKEY *private_key(const unsigned char *secret)
{
#ifdef JEZERO_BENCH_P256
    /* SEC1 ECPrivateKey with the prime256v1 named-curve OID. */
    unsigned char der[51] = {
        0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20,
        [39] = 0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    };
#else
    /* SEC1 ECPrivateKey with the secp384r1 named-curve OID. */
    unsigned char der[64] = {
        0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30,
        [55] = 0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22,
    };
#endif
    memcpy(der + 7, secret, scalar_bytes);
    const unsigned char *read = der;
    EVP_PKEY *key = d2i_AutoPrivateKey(NULL, &read, sizeof(der));
    require(key != NULL && read == der + sizeof(der), "cannot import EC key");
    return key;
}

static struct transcript load_transcript(const unsigned char *bytes)
{
    struct transcript result = { .digest = bytes };
    BIGNUM *r = BN_bin2bn(bytes + scalar_bytes, scalar_bytes, NULL);
    BIGNUM *s = BN_bin2bn(bytes + 2 * scalar_bytes, scalar_bytes, NULL);
    ECDSA_SIG *sig = ECDSA_SIG_new();
    require(r && s && sig && ECDSA_SIG_set0(sig, r, s), "cannot construct ECDSA signature");
    int len = i2d_ECDSA_SIG(sig, NULL);
    require(len > 0 && len <= der_capacity, "invalid ECDSA DER size");
    unsigned char *write = result.signature;
    require(i2d_ECDSA_SIG(sig, &write) == len, "cannot serialize ECDSA signature");
    result.signature_len = (size_t)len;
    ECDSA_SIG_free(sig);
    return result;
}

static void run(EVP_PKEY_CTX *signer, EVP_PKEY_CTX *verifier,
                const struct transcript cases[case_count], uint64_t count, int sign)
{
    for (uint64_t i = 0; i < count; i++) {
        const struct transcript *item = &cases[i % case_count];
        unsigned char generated[der_capacity];
        size_t len = sizeof(generated);
        const unsigned char *signature = item->signature;
        if (sign) {
            require(EVP_PKEY_sign(signer, generated, &len, item->digest, scalar_bytes) == 1,
                    "OpenSSL signing failed");
            signature = generated;
        } else {
            len = item->signature_len;
        }
        require(EVP_PKEY_verify(verifier, signature, len, item->digest, scalar_bytes) == 1,
                "OpenSSL verification failed");
    }
}

int main(int argc, char **argv)
{
    require(argc == 5, "expected scenario, workload, iterations, and samples");
    int sign = strcmp(argv[1], SIGN_SCENARIO) == 0;
    require(sign || strcmp(argv[1], VERIFY_SCENARIO) == 0, "unknown scenario");
    uint64_t iterations = strtoull(argv[3], NULL, 10);
    unsigned samples = (unsigned)strtoul(argv[4], NULL, 10);
    require(iterations > 0 && iterations % 128 == 0 && samples > 0, "invalid counts");

    unsigned char workload[scalar_bytes + key_bytes + case_count * (scalar_bytes + raw_signature_bytes)];
    FILE *input = fopen(argv[2], "rb");
    require(input && fread(workload, 1, sizeof(workload), input) == sizeof(workload) &&
            fgetc(input) == EOF, "invalid ECDSA workload");
    require(fclose(input) == 0, "cannot close workload");
    EVP_PKEY *key = private_key(workload);
    EVP_PKEY_CTX *signer = EVP_PKEY_CTX_new(key, NULL);
    EVP_PKEY_CTX *verifier = EVP_PKEY_CTX_new(key, NULL);
    require(signer && verifier &&
            EVP_PKEY_sign_init(signer) == 1 &&
            EVP_PKEY_CTX_set_signature_md(signer, SIGNATURE_MD) == 1 &&
            EVP_PKEY_verify_init(verifier) == 1 &&
            EVP_PKEY_CTX_set_signature_md(verifier, SIGNATURE_MD) == 1,
            "cannot initialize OpenSSL EVP contexts");
    const unsigned char *first = workload + scalar_bytes + key_bytes;
    struct transcript cases[case_count];
    for (unsigned i = 0; i < case_count; i++)
        cases[i] = load_transcript(first + i * (scalar_bytes + raw_signature_bytes));
    run(signer, verifier, cases, case_count, 0);
#ifdef JEZERO_BENCH_P256
    unsigned char altered_digest[scalar_bytes];
    memcpy(altered_digest, cases[0].digest, scalar_bytes);
    altered_digest[0] ^= 1;
    require(EVP_PKEY_verify(verifier, cases[0].signature, cases[0].signature_len,
                            altered_digest, scalar_bytes) == 0,
            "OpenSSL accepted the altered P-256 digest");
#endif
    run(signer, verifier, cases, 128, sign);
    for (unsigned i = 0; i < samples; i++) {
        uint64_t start = now();
        run(signer, verifier, cases, iterations, sign);
        printf("%" PRIu64 " %016" PRIx64 "\n", now() - start, iterations);
    }
    EVP_PKEY_CTX_free(verifier);
    EVP_PKEY_CTX_free(signer);
    EVP_PKEY_free(key);
}
