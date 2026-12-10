/* Generates public conformance vectors with the frozen RFC 8391 C reference. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "params.h"
#include "utils.h"
#include "xmss_core.h"

static void write_bytes(const unsigned char *bytes, size_t count)
{
    if (fwrite(bytes, 1, count, stdout) != count) {
        perror("writing vectors");
        exit(1);
    }
}

int main(void)
{
    const uint32_t indices[] = {0, 1, 511, 1022};
    const unsigned char first[] = "RFC 8391 XMSS-SHA2_10_256";
    const unsigned char last[] = {0, 255, 1, 2, 3};
    unsigned char multi_block[137];
    for (size_t i = 0; i < sizeof(multi_block); i++) {
        multi_block[i] = (unsigned char)(3 * i + 5);
    }
    const unsigned char *messages[] = {first, first, multi_block, last};
    const size_t message_lengths[] = {sizeof(first) - 1, 0, sizeof(multi_block), sizeof(last)};

    xmss_params params;
    if (xmss_parse_oid(&params, 1) || params.sk_bytes != 132 || params.sig_bytes != 2500) {
        return 1;
    }

    unsigned char seed[96];
    for (size_t i = 0; i < sizeof(seed); i++) {
        seed[i] = (unsigned char)i;
    }
    unsigned char pk[68] = {0, 0, 0, 1};
    unsigned char sk[132];
    if (xmssmt_core_seed_keypair(&params, pk + 4, sk, seed)) {
        return 1;
    }
    write_bytes(seed, sizeof(seed));
    write_bytes(pk, sizeof(pk));

    for (size_t i = 0; i < sizeof(indices) / sizeof(indices[0]); i++) {
        unsigned char signed_message[2500 + sizeof(multi_block)];
        unsigned char recovered[2500 + sizeof(multi_block)];
        unsigned char meta[6];
        unsigned long long signed_len;
        unsigned long long recovered_len;
        ull_to_bytes(sk, params.index_bytes, indices[i]);
        if (xmss_core_sign(&params, sk, signed_message, &signed_len, messages[i], message_lengths[i]) ||
            xmss_core_sign_open(&params, recovered, &recovered_len, signed_message, signed_len, pk + 4) ||
            recovered_len != message_lengths[i] ||
            memcmp(recovered, messages[i], message_lengths[i])) {
            return 1;
        }
        ull_to_bytes(meta, 4, indices[i]);
        ull_to_bytes(meta + 4, 2, message_lengths[i]);
        write_bytes(meta, sizeof(meta));
        write_bytes(messages[i], message_lengths[i]);
        write_bytes(signed_message, params.sig_bytes);
    }
    return fflush(stdout) == EOF;
}
