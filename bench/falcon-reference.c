#define _POSIX_C_SOURCE 200809L

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "api.h"
#include "inner.h"

enum { degree = 512, log_degree = 9, q = 12289, salt_bytes = 40, digest_bytes = 32 };
enum { packed_key_bytes = 29 * 32, packed_signature_bytes = 60 * 32 };

struct transcript {
    unsigned char key[PQCLEAN_FALCON512_CLEAN_CRYPTO_PUBLICKEYBYTES];
    unsigned char signature[PQCLEAN_FALCON512_CLEAN_CRYPTO_BYTES];
    size_t signature_len;
    unsigned char message[digest_bytes];
};

static void require(int ok, const char *message)
{
    if (ok) return;
    fprintf(stderr, "%s\n", message);
    exit(1);
}

static uint64_t now(void)
{
    struct timespec value;
    require(clock_gettime(CLOCK_MONOTONIC, &value) == 0, "clock_gettime failed");
    return (uint64_t)value.tv_sec * 1000000000 + (uint64_t)value.tv_nsec;
}

static uint16_t coefficient(const unsigned char *bytes)
{
    const unsigned int value = ((unsigned int)bytes[0] << 8) | bytes[1];
    require(value < q, "invalid Falcon coefficient");
    return (uint16_t)value;
}

static struct transcript load(const unsigned char *input)
{
    struct transcript item;
    uint16_t h[degree];
    int16_t s[degree];
    for (size_t i = 0; i < digest_bytes; i++) item.message[i] = input[digest_bytes - 1 - i];
    for (size_t i = 0, offset = digest_bytes + salt_bytes; i < degree; i++) {
        h[i] = coefficient(input + offset + 2 * i);
        const int encoded = coefficient(input + offset + 2 * (degree + i));
        s[i] = (int16_t)(encoded > q / 2 ? encoded - q : encoded);
    }
    item.key[0] = log_degree;
    const size_t key_len = PQCLEAN_FALCON512_CLEAN_modq_encode(item.key + 1, sizeof(item.key) - 1, h, log_degree);
    require(key_len == sizeof(item.key) - 1, "Falcon public key encoding failed");
    item.signature[0] = 0x30 + log_degree;
    memcpy(item.signature + 1, input + digest_bytes, salt_bytes);
    const size_t prefix = 1 + salt_bytes;
    const size_t sig_len = PQCLEAN_FALCON512_CLEAN_comp_encode(item.signature + prefix,
                               sizeof(item.signature) - prefix, s, log_degree);
    require(sig_len > 0, "Falcon signature encoding failed");
    item.signature_len = prefix + sig_len;
    return item;
}

static int accepts(const struct transcript *item)
{
    return PQCLEAN_FALCON512_CLEAN_crypto_sign_verify(item->signature, item->signature_len,
               item->message, sizeof(item->message), item->key) == 0;
}

static uint64_t run(const struct transcript *item, uint64_t count)
{
    for (uint64_t i = 0; i < count; i++) {
        require(accepts(item), "PQClean rejected the Falcon SHAKE transcript");
    }
    return count;
}

int main(int argc, char **argv)
{
    require(argc == 5 && strcmp(argv[1], "falcon_shake_verify") == 0, "invalid scenario");
    uint64_t count = strtoull(argv[3], NULL, 10);
    unsigned long samples = strtoul(argv[4], NULL, 10);
    require(count > 0 && samples > 0, "invalid counts");
    unsigned char bytes[digest_bytes + salt_bytes + 4 * degree + packed_key_bytes + packed_signature_bytes];
    FILE *file = fopen(argv[2], "rb");
    require(file && fread(bytes, 1, sizeof(bytes), file) == sizeof(bytes) &&
            fgetc(file) == EOF && fclose(file) == 0, "invalid Falcon fixture");
    struct transcript item = load(bytes);
    require(accepts(&item), "Falcon SHAKE known answer mismatch");
    item.message[0] ^= 1;
    require(!accepts(&item), "Falcon accepted a tampered message");
    item.message[0] ^= 1;
    run(&item, 128);
    for (unsigned long i = 0; i < samples; i++) {
        const uint64_t start = now();
        const uint64_t fingerprint = run(&item, count);
        const uint64_t elapsed = now() - start;
        printf("%" PRIu64 " %016" PRIx64 "\n", elapsed, fingerprint);
    }
}
