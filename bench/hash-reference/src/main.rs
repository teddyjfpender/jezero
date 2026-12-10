use blake2::{Blake2s256, Digest};
use std::{env, fs, hint::black_box, time::Instant};

fn hash_blake2s(input: &[u8]) -> [u8; 32] {
    Blake2s256::digest(input).into()
}

fn hash_blake3(input: &[u8]) -> [u8; 32] {
    *blake3::hash(input).as_bytes()
}

fn run(corpus: &[u8], size: usize, iterations: usize, hash: fn(&[u8]) -> [u8; 32]) -> u64 {
    let mut fingerprint = 0u64;
    for index in 0..iterations {
        let offset = index % 128 * size;
        let digest = hash(black_box(&corpus[offset..offset + size]));
        fingerprint = fingerprint.wrapping_add(u64::from_be_bytes(digest[..8].try_into().unwrap()));
    }
    fingerprint
}

fn main() {
    let args: Vec<_> = env::args().collect();
    assert_eq!(args.len(), 5);
    let hash = match args[1].split_once(':').unwrap().0 {
        "blake2s" => hash_blake2s,
        "blake3" => hash_blake3,
        _ => panic!("unknown scenario"),
    };
    let input = fs::read(&args[2]).unwrap();
    let number =
        |index: usize| u32::from_be_bytes(input[index..index + 4].try_into().unwrap()) as usize;
    let known_len = number(0);
    let digest_len = number(4);
    let size = number(8);
    let known_end = 12 + known_len;
    let corpus_start = known_end + digest_len;
    let corpus = &input[corpus_start..];
    let iterations: usize = args[3].parse().unwrap();
    let samples: usize = args[4].parse().unwrap();
    assert!(size == 64 || size == 4096);
    assert_eq!(corpus.len(), 128 * size);
    assert_eq!(hash(&input[12..known_end]), &input[known_end..corpus_start]);
    black_box(run(corpus, size, 128, hash));
    for _ in 0..samples {
        let start = Instant::now();
        let fingerprint = run(corpus, size, iterations, hash);
        let elapsed = start.elapsed().as_nanos();
        println!("{elapsed} {fingerprint:016x}");
    }
}
