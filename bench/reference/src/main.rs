use starknet_crypto::{pedersen_hash, poseidon_hash, poseidon_hash_many, Felt, PedersenHasher};
use std::{env, fs, hint::black_box, time::Instant};

type Record = [Felt; 8];

fn pedersen_many8(inputs: &Record) -> Felt {
    let mut hasher = PedersenHasher::new();
    for input in inputs {
        hasher.update(*input);
    }
    hasher.finalize()
}

fn run(corpus: &[Record], iterations: usize, hash: fn(&Record) -> Felt) -> u64 {
    let mut fingerprint = 0u64;
    for i in 0..iterations {
        let bytes = hash(black_box(&corpus[i % corpus.len()])).to_bytes_be();
        fingerprint =
            fingerprint.wrapping_add(u64::from_be_bytes(bytes[24..32].try_into().unwrap()));
    }
    fingerprint
}

fn main() {
    let args: Vec<_> = env::args().collect();
    assert_eq!(args.len(), 5);
    let hash: fn(&Record) -> Felt = match args[1].as_str() {
        "pedersen" => |input| pedersen_hash(&input[0], &input[1]),
        "pedersen_many8" => pedersen_many8,
        "poseidon" => |input| poseidon_hash(input[0], input[1]),
        "poseidon_many8" => |input| poseidon_hash_many(input),
        _ => panic!("unknown scenario"),
    };
    let bytes = fs::read(&args[2]).unwrap();
    let iterations: usize = args[3].parse().unwrap();
    let samples: usize = args[4].parse().unwrap();
    assert_eq!(bytes.len(), 128 * 8 * 32);
    assert!(iterations > 0 && iterations % 128 == 0 && samples > 0);
    let corpus: Vec<Record> = bytes
        .chunks_exact(8 * 32)
        .map(|record| {
            std::array::from_fn(|i| Felt::from_bytes_be(record[i * 32..][..32].try_into().unwrap()))
        })
        .collect();
    black_box(run(&corpus, corpus.len(), hash));
    for _ in 0..samples {
        let start = Instant::now();
        let fingerprint = run(&corpus, iterations, hash);
        let elapsed = start.elapsed().as_nanos();
        println!("{elapsed} {fingerprint:016x}");
    }
}
