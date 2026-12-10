//! Test-only independent vectors through pinned starknet-rs and Starknet types implementations.
use serde_json::{json, Value};
use starknet_core::types::contract::CompiledClass;
use starknet_core::types::FlattenedSierraClass;
use starknet_core::utils::{
    cairo_short_string_to_felt, get_contract_address, get_storage_var_address,
};
use starknet_crypto::{
    get_public_key, pedersen_hash, poseidon_hash, poseidon_hash_many, poseidon_hash_single,
    rfc6979_generate_k, sign, Felt,
};
use starknet_types_core::hash::{Blake2Felt252, StarkHash};
use std::{fs, path::PathBuf};

fn hex(value: Felt) -> String {
    format!("{value:#x}")
}

fn felt(value: &Value) -> Felt {
    Felt::from_hex(value.as_str().expect("hex felt string")).unwrap()
}

fn array(values: &[Felt]) -> Vec<String> {
    values.iter().copied().map(hex).collect()
}

fn cell(state: &mut u64) -> Felt {
    let mut bytes = [0u8; 32];
    for chunk in bytes.chunks_exact_mut(8) {
        // Fixed pseudorandom transcript over public values for reproducible regression vectors.
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        chunk.copy_from_slice(&state.to_be_bytes());
    }
    Felt::from_bytes_be(&bytes)
}

fn bytecode_v2(code: &[Felt], segments: &Value, first: &mut usize) -> Felt {
    if let Some(len) = segments.as_u64() {
        let end = *first + len as usize;
        let digest = Blake2Felt252::hash_array(&code[*first..end]);
        *first = end;
        return digest;
    }
    let mut children = Vec::new();
    for child in segments.as_array().unwrap() {
        let before = *first;
        let digest = bytecode_v2(code, child, first);
        children.extend([Felt::from(*first - before), digest]);
    }
    Blake2Felt252::hash_array(&children) + Felt::ONE
}

fn casm_v2(artifact: &Value) -> Felt {
    let code: Vec<Felt> = artifact["bytecode"]
        .as_array()
        .unwrap()
        .iter()
        .map(felt)
        .collect();
    let entrypoints = &artifact["entry_points_by_type"];
    let entry_hash = |entry: &Value| {
        let mut flattened = Vec::new();
        for point in entry.as_array().unwrap() {
            let builtins = point["builtins"]
                .as_array()
                .unwrap()
                .iter()
                .map(|name| cairo_short_string_to_felt(name.as_str().unwrap()).unwrap())
                .collect::<Vec<_>>();
            flattened.extend([
                felt(&point["selector"]),
                Felt::from(point["offset"].as_u64().unwrap()),
                Blake2Felt252::hash_array(&builtins),
            ]);
        }
        Blake2Felt252::hash_array(&flattened)
    };
    let mut offset = 0;
    let default_segments = json!(code.len());
    let segments = artifact
        .get("bytecode_segment_lengths")
        .unwrap_or(&default_segments);
    let bytecode = bytecode_v2(&code, segments, &mut offset);
    assert_eq!(offset, code.len());
    Blake2Felt252::hash_array(&[
        cairo_short_string_to_felt("COMPILED_CLASS_V1").unwrap(),
        entry_hash(&entrypoints["EXTERNAL"]),
        entry_hash(&entrypoints["L1_HANDLER"]),
        entry_hash(&entrypoints["CONSTRUCTOR"]),
        bytecode,
    ])
}

fn main() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let mut state = 0x28f5_03cf_e518_d4a9;
    let mut pairs = vec![[Felt::ZERO, Felt::ZERO], [Felt::ONE, Felt::MAX]];
    pairs.extend((0..32).map(|_| [cell(&mut state), cell(&mut state)]));
    let kernels: Vec<_> = pairs
        .iter()
        .map(|[left, right]| {
            json!({
                "inputs": [hex(*left), hex(*right)],
                "pedersen": hex(pedersen_hash(left, right)),
                "poseidon": hex(poseidon_hash(*left, *right)),
                "poseidon_single": hex(poseidon_hash_single(*left)),
            })
        })
        .collect();

    let mut lists = vec![
        vec![],
        vec![
            Felt::from((1u64 << 63) - 1),
            Felt::from(1u64 << 63),
            Felt::MAX,
        ],
    ];
    lists.extend((1..8).map(|len| (0..len).map(|_| cell(&mut state)).collect()));
    let arrays: Vec<_> = lists
        .iter()
        .map(|list| {
            json!({
                "inputs": array(list),
                "poseidon": hex(poseidon_hash_many(list)),
                "blake2_felt": hex(Blake2Felt252::hash_array(list)),
            })
        })
        .collect();

    let salt =
        Felt::from_hex("0x18a7a329d1d85b621350f2b5fc9c64b2e57dfe708525f0aff2c90de1e5b9c8").unwrap();
    let class = Felt::from_hex("0x750cd490a7cd1572411169eaa8be292325990d33c5d4733655fe6b926985062")
        .unwrap();
    let storage_keys = [1234u64.into()];
    let storage = get_storage_var_address("balanceOf", &storage_keys).unwrap();
    let address = get_contract_address(salt, class, &[Felt::ONE], Felt::ZERO);

    let sierra: FlattenedSierraClass = serde_json::from_slice(
        &fs::read(root.join("contracts/artifacts/counter-starknet.json")).unwrap(),
    )
    .unwrap();
    let casm_bytes = fs::read(root.join("contracts/artifacts/counter-blake2s.casm")).unwrap();
    let casm: CompiledClass = serde_json::from_slice(&casm_bytes).unwrap();
    let compiled_v2 = casm_v2(&serde_json::from_slice(&casm_bytes).unwrap());

    let ecdsa: Vec<_> = (0..6u64)
        .map(|index| {
            let private = Felt::from(92_566_999 + index * 1567);
            let message = Felt::from(index * 889_123_459);
            let public = get_public_key(&private);
            let nonce = rfc6979_generate_k(&message, &private, None);
            let signature = sign(&private, &message, &nonce).unwrap();
            json!({
                "public": hex(public), "fixture_private_key": hex(private), "message": hex(message), "r": hex(signature.r),
                "s": hex(signature.s), "v": hex(signature.v),
            })
        })
        .collect();
    let result = json!({
        "ecdsa": ecdsa,
        "pairs": kernels,
        "arrays": arrays,
        "address": {"salt": hex(salt), "class": hex(class), "value": hex(address)},
        "storage": {"name": "balanceOf", "keys": array(&storage_keys), "value": hex(storage)},
        "class": {
            "sierra": hex(sierra.class_hash()),
            "poseidon_v1": hex(casm.class_hash().unwrap()),
            "blake2s_v2": hex(compiled_v2),
        },
    });
    println!("{}", serde_json::to_string_pretty(&result).unwrap());
}
