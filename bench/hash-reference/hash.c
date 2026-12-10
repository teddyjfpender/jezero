#define _POSIX_C_SOURCE 200809L

#include <blake2.h>
#include <blake3.h>
#include <inttypes.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Public XKCP compact C entry point. */
extern void Keccak(unsigned int rate, unsigned int capacity, const unsigned char *input,
                   unsigned long long input_len, unsigned char suffix, unsigned char *output,
                   unsigned long long output_len);

enum { corpus_size = 128, max_file = 1024 * 1024 };
enum Implementation { openssl, libb2, blake3_c, xkcp };

struct hash {
    enum Implementation method;
    unsigned int digest_len;
    EVP_MD *evp;
    EVP_MD_CTX *ctx;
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

static uint64_t read_be(const unsigned char *bytes, size_t n)
{
    uint64_t value = 0;
    for (size_t i = 0; i < n; i++) value = (value << 8) | bytes[i];
    return value;
}

static struct hash configure(const char *scenario)
{
    if (!strcmp(scenario, "blake2s:libb2"))
        return (struct hash){ .method = libb2, .digest_len = 32 };
    if (!strcmp(scenario, "blake3:blake3-c"))
        return (struct hash){ .method = blake3_c, .digest_len = 32 };
    if (!strcmp(scenario, "keccak256:xkcp"))
        return (struct hash){ .method = xkcp, .digest_len = 32 };
    if (!strcmp(scenario, "sha3_384:xkcp"))
        return (struct hash){ .method = xkcp, .digest_len = 48 };

    const char *name = NULL;
    if (!strcmp(scenario, "sha384:openssl")) name = "SHA384";
    if (!strcmp(scenario, "keccak256:openssl")) name = "KECCAK-256";
    if (!strcmp(scenario, "sha3_384:openssl")) name = "SHA3-384";
    require(name != NULL, "unknown reference scenario");
    EVP_MD *evp = EVP_MD_fetch(NULL, name, NULL);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    require(evp != NULL && ctx != NULL, "OpenSSL cannot supply this digest");
    return (struct hash){
        .method = openssl, .digest_len = (unsigned int)EVP_MD_get_size(evp), .evp = evp, .ctx = ctx,
    };
}

static void digest(const struct hash *hash, const unsigned char *input, size_t len, unsigned char *out)
{
    unsigned int actual = 0;
    switch (hash->method) {
    case libb2:
        require(blake2s(out, input, NULL, hash->digest_len, len, 0) == 0, "libb2 digest failed");
        break;
    case blake3_c: {
        blake3_hasher hasher;
        blake3_hasher_init(&hasher);
        blake3_hasher_update(&hasher, input, len);
        blake3_hasher_finalize(&hasher, out, hash->digest_len);
        break;
    }
    case xkcp:
        Keccak(1600 - 16 * hash->digest_len, 16 * hash->digest_len, input, len,
               hash->digest_len == 32 ? 0x01 : 0x06, out, hash->digest_len);
        break;
    case openssl:
        require(EVP_DigestInit_ex(hash->ctx, hash->evp, NULL) == 1 &&
                EVP_DigestUpdate(hash->ctx, input, len) == 1 &&
                EVP_DigestFinal_ex(hash->ctx, out, &actual) == 1 &&
                actual == hash->digest_len, "OpenSSL digest failed");
        break;
    }
}

static uint64_t run(const struct hash *hash, const unsigned char *corpus, size_t size, uint64_t count)
{
    uint64_t fingerprint = 0;
    for (uint64_t i = 0; i < count; i++) {
        unsigned char output[48];
        digest(hash, corpus + (i % corpus_size) * size, size, output);
        fingerprint += read_be(output, 8);
    }
    return fingerprint;
}

int main(int argc, char **argv)
{
    require(argc == 5, "expected scenario, workload, iterations, and samples");
    uint64_t iterations = strtoull(argv[3], NULL, 10);
    unsigned long samples = strtoul(argv[4], NULL, 10);
    require(iterations > 0 && iterations % corpus_size == 0 && samples > 0, "invalid counts");
    unsigned char *file = malloc(max_file);
    FILE *input = fopen(argv[2], "rb");
    require(file != NULL && input != NULL, "cannot open workload");
    const size_t length = fread(file, 1, max_file, input);
    require(length >= 12 && length < max_file && fclose(input) == 0, "invalid workload");
    size_t known_len = read_be(file, 4);
    size_t digest_len = read_be(file + 4, 4);
    size_t size = read_be(file + 8, 4);
    size_t prefix = 12 + known_len + digest_len;
    struct hash reference = configure(argv[1]);
    require(digest_len == reference.digest_len && (size == 64 || size == 4096) &&
            prefix + corpus_size * size == length, "invalid workload shape");
    unsigned char known[48];
    digest(&reference, file + 12, known_len, known);
    require(memcmp(known, file + 12 + known_len, digest_len) == 0, "known answer mismatch");
    const unsigned char *corpus = file + prefix;
    volatile uint64_t warmup = run(&reference, corpus, size, corpus_size);
    (void)warmup;
    for (unsigned long i = 0; i < samples; i++) {
        const uint64_t start = now();
        const uint64_t fingerprint = run(&reference, corpus, size, iterations);
        const uint64_t elapsed = now() - start;
        printf("%" PRIu64 " %016" PRIx64 "\n", elapsed, fingerprint);
    }
    EVP_MD_CTX_free(reference.ctx);
    EVP_MD_free(reference.evp);
    free(file);
}
