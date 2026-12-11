#ifndef STARKNET_ZIG_H
#define STARKNET_ZIG_H
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Fixed arrays and concatenated field words use big-endian encoding.
   BLAKE3 and BLAKE2s use suite IDs 1 and 2, respectively. Slice lengths
   are byte counts. Pass NULL only for a zero-length slice or a sizing pass. */
typedef uint32_t sz_status;
enum {
    SZ_OK = 0, SZ_INVALID_INPUT = 1, SZ_BUFFER_TOO_SMALL = 2,
    SZ_OUT_OF_MEMORY = 3, SZ_UNSUPPORTED = 4, SZ_INVALID_WITNESS = 5
};

uint32_t sz_version(void);
uint8_t *sz_alloc(uint32_t size);
void sz_free(uint8_t *pointer, uint32_t size);

sz_status sz_descriptor(uint32_t suite, uint8_t out[14]);
sz_status sz_selector(const uint8_t *name, uint32_t name_len, uint8_t out[32]);
/* Artifact role 1 is Sierra source, role 2 is executable CASM. */
sz_status sz_artifact(uint32_t suite, uint32_t role, const uint8_t *data, uint32_t size, uint8_t out[32]);
sz_status sz_slot(uint32_t suite, const uint8_t *name, uint32_t name_len, const uint8_t *keys, uint32_t keys_len, uint8_t out[32]);
sz_status sz_address(uint32_t suite, const uint8_t deployer[32], const uint8_t source[32], const uint8_t salt[32],
                     const uint8_t *constructor, uint32_t constructor_len, uint8_t out[32]);

/* Variable output functions set written when successful or when the buffer is
   too small. A sizing pass uses NULL and capacity zero. Each packed call is
   target[32], selector[32], word_count_be[4], then its field words. */
sz_status sz_calls(uint32_t suite, const uint8_t *packed_calls, uint32_t size,
                   uint8_t *out, uint32_t capacity, uint32_t *written);
sz_status sz_deploy_calldata(uint32_t suite, const uint8_t source[32], const uint8_t salt[32],
                              uint32_t unique, const uint8_t *constructor, uint32_t constructor_len,
                              uint8_t *out, uint32_t capacity, uint32_t *written);
sz_status sz_upgrade_calldata(uint32_t suite, const uint8_t source[32], uint8_t out[128]);

/* Fields contain sender[32], nonce[32], three amount[8]/price[16] pairs in L1
   gas, L1 data gas, L2 gas order, and tip[8]. For role 5, data is call
   words. For role 6, data is Sierra and extra is exact CASM. For role 7,
   data is class ID[32], salt[32], and constructor words. */
sz_status sz_prepare(uint32_t suite, const uint8_t genesis[48], const uint8_t fields[144], uint32_t kind,
                     const uint8_t *data, uint32_t data_len, const uint8_t *extra, uint32_t extra_len,
                     uint8_t digest[32], uint8_t *out, uint32_t capacity, uint32_t *written);
sz_status sz_finish(uint32_t suite, const uint8_t genesis[48], const uint8_t *frame, uint32_t frame_len,
                    const uint8_t *signature, uint32_t signature_len, const uint8_t *sierra, uint32_t sierra_len,
                    uint8_t *out, uint32_t capacity, uint32_t *written);
sz_status sz_inspect(uint32_t suite, const uint8_t genesis[48], const uint8_t *record, uint32_t size, uint8_t out[32]);

/* Obtain fresh secret entropy from the host CSPRNG for every signature. */
sz_status sz_p256_constructor(const uint8_t secret[32], uint8_t out[128]);
sz_status sz_p256_sign(const uint8_t secret[32], const uint8_t digest[32], const uint8_t entropy[32], uint8_t out[70]);

/* Standalone ECDSA P-384 over a SHA-384 digest. Keys use SEC1 and signatures use raw r || s.
   Obtain fresh secret entropy from the host CSPRNG for every call to sz_p384_sign. */
sz_status sz_p384_public_key(const uint8_t secret[48], uint8_t out[97]);
sz_status sz_p384_sign(const uint8_t secret[48], const uint8_t digest[48], const uint8_t entropy[48], uint8_t out[96]);
sz_status sz_p384_verify(const uint8_t *public_key, uint32_t size, const uint8_t digest[48], const uint8_t signature[96]);

/* Import a 897-byte Falcon-512 key or its 928-byte packed account representation.
   Verify the native PVS1 scheme 2 envelope using BLAKE2s hash-to-point. */
sz_status sz_falcon_constructor(const uint8_t *public_key, uint32_t size, uint8_t out[960]);
sz_status sz_falcon_verify(const uint8_t *public_key, uint32_t key_size, const uint8_t digest[32],
                           const uint8_t *signature, uint32_t signature_size);

/* Encode named or ordered JSON arguments using a Sierra artifact or ABI array. */
sz_status sz_encode_calldata(const uint8_t *abi, uint32_t abi_size, const uint8_t *name, uint32_t name_len,
                             const uint8_t *args_json, uint32_t args_len,
                             uint8_t *out, uint32_t capacity, uint32_t *written);

/* Kind 0 reads function returndata with empty keys. Kind 1 reads an
   event using its fully qualified root ABI name. Output is UTF-8 JSON. */
sz_status sz_decode_calldata(const uint8_t *abi, uint32_t abi_size, const uint8_t *name, uint32_t name_len,
                             uint32_t kind, const uint8_t *keys, uint32_t keys_len,
                             const uint8_t *data, uint32_t data_len,
                             uint8_t *out, uint32_t capacity, uint32_t *written);

enum {
    SZ_EXECUTABLE_ELIGIBLE = 0,
    SZ_EXECUTABLE_CASM_TEXT_BOUND = 1, SZ_EXECUTABLE_BYTECODE_WORD_BOUND = 2,
    SZ_EXECUTABLE_SEGMENT_TABLE_BOUND = 3, SZ_EXECUTABLE_HINT_TABLE_BOUND = 4,
    SZ_EXECUTABLE_ENTRYPOINT_TABLE_BOUND = 5, SZ_EXECUTABLE_INVALID_CASM = 6,
    SZ_EXECUTABLE_NONCANONICAL_CASM = 7, SZ_EXECUTABLE_UNSUPPORTED_COMPILER = 8,
    SZ_EXECUTABLE_INVALID_BYTECODE_WORD = 9, SZ_EXECUTABLE_INVALID_SEGMENT_TABLE = 10,
    SZ_EXECUTABLE_INVALID_HINT_TABLE = 11, SZ_EXECUTABLE_UNSUPPORTED_HINT = 12,
    SZ_EXECUTABLE_UNSUPPORTED_HINT_OPERAND = 13, SZ_EXECUTABLE_HINT_MIRROR_MISMATCH = 14,
    SZ_EXECUTABLE_INVALID_ENTRYPOINT = 15, SZ_EXECUTABLE_UNSUPPORTED_ENTRYPOINT = 16,
    SZ_EXECUTABLE_UNSUPPORTED_BUILTIN = 17, SZ_EXECUTABLE_MISSING_ENTRYPOINT = 18
};

/* Check structural eligibility under the pinned strict declared-call verifier.
   SZ_OK writes reason[1], has_syscall_hints[1], entry_offset_be[2], bytecode_words_be[2].
   For a rejection only reason is nonzero. */
sz_status sz_check_executable(const uint8_t *casm, uint32_t casm_size, const uint8_t selector[32], uint8_t out[6]);

/* The caller authenticates height and root independently. Output starts
   with a presence mask (bit 0 nonce, bit 1 value), then nonce[32], value[32]. */
sz_status sz_verify_storage(uint32_t suite, const uint8_t genesis[48], const uint8_t height_be[8],
                            const uint8_t root[32], const uint8_t owner[32], const uint8_t slot[32],
                            const uint8_t *witness, uint32_t size, uint8_t out[65]);

/* Verify 1 to 64 concatenated 32-byte slots under one checkpoint.
   Output needs 33 * (1 + slots_size / 32) bytes. Each row is a presence byte
   followed by 32 bytes (all zero when absent). The first row is the owner
   source ID, followed by storage values in slot order. */
sz_status sz_verify_storage_values(uint32_t suite, const uint8_t genesis[48], const uint8_t height_be[8],
                                   const uint8_t root[32], const uint8_t owner[32],
                                   const uint8_t *slots, uint32_t slots_size,
                                   const uint8_t *witness, uint32_t witness_size,
                                   uint8_t *out, uint32_t capacity);

/* Verify a storage witness for the zero slot. Output is a presence byte and the native source ID. */
sz_status sz_verify_owner(uint32_t suite, const uint8_t genesis[48], const uint8_t height_be[8], const uint8_t root[32],
                          const uint8_t owner[32], const uint8_t *witness, uint32_t size, uint8_t out[33]);

/* Verify a class witness and the exact artifact bytes. Output is the native compiled ID. */
sz_status sz_verify_class(uint32_t suite, const uint8_t genesis[48], const uint8_t height_be[8], const uint8_t root[32],
                          const uint8_t source[32], const uint8_t *witness, uint32_t witness_size,
                          const uint8_t *sierra, uint32_t sierra_size, const uint8_t *casm, uint32_t casm_size,
                          uint8_t out[32]);

/* Authenticate a decided native checkpoint with independently pinned genesis and authority IDs.
   Output is height_be[8], decision[48], root[32]. */
sz_status sz_verify_checkpoint(uint32_t suite, const uint8_t genesis[48], const uint8_t authority[48],
                               const uint8_t *native_genesis, uint32_t native_size,
                               const uint8_t *consensus_genesis, uint32_t consensus_size,
                               const uint8_t *package, uint32_t package_size,
                               const uint8_t *certificate, uint32_t certificate_size, uint8_t out[88]);

#ifdef __cplusplus
}
#endif
#endif
