#define _POSIX_C_SOURCE 200809L

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "params.h"
#include "xmss_core.h"

enum { seed_bytes = 96, public_bytes = 64, signature_bytes = 2500, secret_bytes = 132 };
enum { max_message_bytes = 256, cases_count = 4 };

struct transcript {
    unsigned char signed_message[signature_bytes + max_message_bytes];
    size_t message_len;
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

static uint64_t read_be(const unsigned char *bytes, size_t count)
{
    uint64_t value = 0;
    for (size_t i = 0; i < count; i++) value = (value << 8) | bytes[i];
    return value;
}

static void parse(struct transcript cases[cases_count], const unsigned char *input, size_t len)
{
    for (size_t i = 0; i < cases_count; i++) {
        require(len >= 6, "truncated XMSS record");
        const size_t bytes = read_be(input + 4, 2);
        const size_t record = 6 + bytes + signature_bytes;
        require(bytes <= max_message_bytes && len >= record, "invalid XMSS message length");
        require(memcmp(input, input + 6 + bytes, 4) == 0, "invalid XMSS index");
        cases[i].message_len = bytes;
        memcpy(cases[i].signed_message, input + 6 + bytes, signature_bytes);
        memcpy(cases[i].signed_message + signature_bytes, input + 6, bytes);
        input += record;
        len -= record;
    }
    require(len == 0, "trailing XMSS data");
}

static int accepts(const xmss_params *params, const unsigned char *public,
                   const struct transcript *record)
{
    unsigned char recovered[sizeof(record->signed_message)];
    unsigned long long length;
    int ok = xmss_core_sign_open(params, recovered, &length, record->signed_message,
                                 signature_bytes + record->message_len, public);
    return ok == 0 && length == record->message_len;
}

static uint64_t generate(const xmss_params *params, unsigned char *seeds, uint64_t count)
{
    uint64_t fingerprint = 0;
    for (uint64_t i = 0; i < count; i++) {
        unsigned char public[public_bytes], secret[secret_bytes];
        require(xmssmt_core_seed_keypair(params, public, secret, seeds) == 0, "XMSS key generation failed");
        fingerprint += read_be(public, 8);
    }
    return fingerprint;
}

static uint64_t verify(const xmss_params *params, const unsigned char *public,
                       const struct transcript cases[cases_count], uint64_t count)
{
    for (uint64_t i = 0; i < count; i++) {
        require(accepts(params, public, &cases[i % cases_count]), "XMSS known signature mismatch");
    }
    return count;
}

int main(int argc, char **argv)
{
    require(argc == 5, "expected scenario, workload, iterations and samples");
    const int keygen = strcmp(argv[1], "xmss_keygen") == 0;
    require(keygen || strcmp(argv[1], "xmss_verify") == 0, "unknown XMSS scenario");
    const uint64_t count = strtoull(argv[3], NULL, 10);
    const unsigned long samples = strtoul(argv[4], NULL, 10);
    require(count > 0 && samples > 0 && (keygen || count % cases_count == 0), "invalid counts");

    unsigned char input[16384];
    FILE *file = fopen(argv[2], "rb");
    require(file != NULL, "cannot open XMSS fixture");
    const size_t amount = fread(input, 1, sizeof(input), file);
    const size_t header = seed_bytes + 4 + public_bytes;
    require(amount >= header && amount < sizeof(input) && fclose(file) == 0, "invalid XMSS fixture");
    const uint32_t oid = (uint32_t)read_be(input + seed_bytes, 4);
    const unsigned char *frozen_key = input + seed_bytes + 4;
    struct transcript cases[cases_count];
    parse(cases, input + header, amount - header);

    xmss_params params;
    unsigned char public[public_bytes], secret[secret_bytes];
    require(oid == 1 && xmss_parse_oid(&params, oid) == 0 &&
            params.pk_bytes == public_bytes && params.sk_bytes == secret_bytes &&
            params.sig_bytes == signature_bytes, "invalid XMSS parameter set");
    require(xmssmt_core_seed_keypair(&params, public, secret, input) == 0 &&
            memcmp(public, frozen_key, public_bytes) == 0, "XMSS known key mismatch");
    for (size_t i = 0; i < cases_count; i++) {
        require(accepts(&params, public, &cases[i]), "XMSS known signature mismatch");
    }
    struct transcript altered = cases[0];
    altered.signed_message[100] ^= 1;
    require(!accepts(&params, public, &altered), "XMSS accepted a tampered signature");
    if (!keygen) verify(&params, public, cases, 128);

    for (unsigned long i = 0; i < samples; i++) {
        const uint64_t start = now();
        const uint64_t fingerprint = keygen ? generate(&params, input, count)
                                           : verify(&params, public, cases, count);
        const uint64_t elapsed = now() - start;
        printf("%" PRIu64 " %016" PRIx64 "\n", elapsed, fingerprint);
    }
}
