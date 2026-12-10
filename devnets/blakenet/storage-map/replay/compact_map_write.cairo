%builtins output range_check

from starkware.cairo.common.alloc import alloc
from starkware.cairo.common.math import unsigned_div_rem
from pstc.bounds import assert_nn_le
from pstc.byte_ops import equal, read_be, validate, words_bytes
from pstc.node_hash import copy
from pstc.word_ops import words
from pq_os.blake2s import hash_words

const WORD_BYTES = 32;
const ARTIFACT_BYTES = 19664;
const PUBLIC_BYTES = 10 * WORD_BYTES;
const PVID_BODY = 21;
// floor(STARK_PRIME / 2**128). At this high limb the only canonical low limb is zero.
const PRIME_HIGH = 2 ** 123 + 17 * 2 ** 64;

func role_prefix{range_check_ptr}(role: felt, out: felt*) {
    tempvar p: felt* = new (80, 86, 73, 68, 0, 1, 80, 83, 84, 67, 0, 1, 0, 2, 0, 32, 1, 0, 0, 1);
    copy(p, out, PVID_BODY - 1);
    assert out[PVID_BODY - 1] = role;
    return ();
}

func blake2s{range_check_ptr}(bytes: felt*, size: felt) -> (digest: felt*) {
    alloc_locals;
    let (local packed) = alloc();
    words(bytes, size, packed);
    let (digest_words) = hash_words(packed, size);
    let (local digest) = alloc();
    words_bytes(digest_words, digest, 8);
    return (digest=digest);
}

func exact_class{range_check_ptr}(
    statement: felt*, casm: felt*
) {
    alloc_locals;
    // The surrounding validator must independently authenticate the declaration opening.
    let (local source_high) = read_be(statement, 16, 0);
    let (local source_low) = read_be(statement + 16, 16, 0);
    assert source_high = 0x1f2444da5ec728c6d657d7fcbd49942b;
    assert source_low = 0x4f90380320319bbda15310b53363870f;
    let (local selector_high) = read_be(statement + 64, 16, 0);
    let (selector_low) = read_be(statement + 80, 16, 0);
    assert selector_high = 0x02f67e6aeaad1ab7487a680eb9d3363a;
    assert selector_low = 0x597afa7a3de33fa9bf3ae6edcb88435d;
    let (local frame) = alloc();
    role_prefix(2, frame);
    tempvar length: felt* = new (0, 0, 0, 0, 0, 0, 76, 208);
    copy(length, frame + PVID_BODY, 8);
    copy(casm, frame + PVID_BODY + 8, ARTIFACT_BYTES);
    let (local id) = blake2s(frame, PVID_BODY + 8 + ARTIFACT_BYTES);
    let (local high) = read_be(id, 16, 0);
    let (low) = read_be(id + 16, 16, 0);
    assert high = 0xaaf48f74d8078fa3d9ed57088fe81f7c;
    assert low = 0x037cffc96198508aba9d8e6629a56e19;
    equal(id, statement + WORD_BYTES, WORD_BYTES);
    return ();
}

func slot{range_check_ptr}(
    key: felt*, claimed: felt*
) {
    alloc_locals;
    let (local frame) = alloc();
    role_prefix(4, frame);
    // The u64 byte length of KeyedMap.values, the member name, and the u64 key count.
    tempvar body: felt* = new (
        0, 0, 0, 0, 0, 0, 0, 15, 75, 101, 121, 101, 100, 77, 97, 112, 46, 118, 97, 108, 117, 101, 115,
        0, 0, 0, 0, 0, 0, 0, 1,
    );
    copy(body, frame + PVID_BODY, 31);
    // The compact ABI accepts a u32. Its PVID Felt encoding is exactly 32 bytes.
    let (local top) = read_be(key, 16, 0);
    let (upper) = read_be(key + 16, 12, 0);
    assert top = 0;
    assert upper = 0;
    copy(key, frame + PVID_BODY + 31, WORD_BYTES);
    let (local digest) = blake2s(frame, 84);
    let (_, masked) = unsigned_div_rem(digest[0], 4);
    assert claimed[0] = masked;
    equal(claimed + 1, digest + 1, WORD_BYTES - 1);
    return ();
}

func felt_word{range_check_ptr}(word: felt*) {
    alloc_locals;
    let (local high) = read_be(word, 16, 0);
    let (low) = read_be(word + 16, 16, 0);
    assert_nn_le(high, PRIME_HIGH);
    if (high == PRIME_HIGH) {
        assert low = 0;
    }
    return ();
}

// Public input and output: source, compiled ID, selector, target, owner, runtime key,
// derived slot, parent value, call value, proposed storage value. The exact CASM bytes are
// private input; their PVID role-2 digest is public. State, signature and fee joins
// belong to the surrounding strict validator and are not asserted by this component.
func main{output_ptr: felt*, range_check_ptr}() {
    alloc_locals;
    local input: felt*;
    local input_size;
    %{
        ids.input_size = len(program_input["profiled_state_v1"])
        ids.input = segments.gen_arg(program_input["profiled_state_v1"])
    %}
    assert input_size = PUBLIC_BYTES + ARTIFACT_BYTES;
    validate(input, PUBLIC_BYTES);
    exact_class(input, input + PUBLIC_BYTES);
    assert_nn_le(input[96], 3);
    equal(input + 96, input + 128, WORD_BYTES);
    slot(input + 160, input + 192);
    felt_word(input + 224);
    felt_word(input + 256);
    equal(input + 256, input + 288, WORD_BYTES);
    copy(input, output_ptr, PUBLIC_BYTES);
    let output_ptr = output_ptr + PUBLIC_BYTES;
    return ();
}
