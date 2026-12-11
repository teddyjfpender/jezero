use starknet_crypto::{get_public_key, rfc6979_generate_k, sign, verify, ExtendedSignature, Felt};
use std::{env, fs, hint::black_box, time::Instant};

const FIXTURE_COUNT: usize = 6;
const RECORD_SIZE: usize = 5 * 32 + 1;

struct Row {
    key: Felt,
    message: Felt,
    public_x: Felt,
    signature: ExtendedSignature,
}

impl Row {
    fn parse(bytes: &[u8]) -> Self {
        let felt = |range: std::ops::Range<usize>| {
            let encoded = bytes[range].try_into().unwrap();
            let felt = Felt::from_bytes_be(encoded);
            assert_eq!(&felt.to_bytes_be(), encoded);
            felt
        };
        assert!(bytes[160] < 2);
        Self {
            key: felt(0..32),
            message: felt(32..64),
            public_x: felt(64..96),
            signature: ExtendedSignature {
                r: felt(96..128),
                s: felt(128..160),
                v: Felt::from(bytes[160]),
            },
        }
    }

    fn verify(&self, message: &Felt, signature: &ExtendedSignature) -> bool {
        verify(&self.public_x, message, &signature.r, &signature.s).unwrap()
    }

    fn sign_checked(&self) -> ExtendedSignature {
        let nonce = rfc6979_generate_k(&self.message, &self.key, None);
        let signature = sign(&self.key, &self.message, &nonce).unwrap();
        assert!(self.verify(&self.message, &signature));
        signature
    }

    fn check(&self) {
        assert_eq!(get_public_key(&self.key), self.public_x);
        let actual = self.sign_checked();
        assert_eq!(actual.r, self.signature.r);
        assert_eq!(actual.s, self.signature.s);
        assert_eq!(actual.v, self.signature.v);
        assert!(self.verify(&self.message, &self.signature));
        let mut altered = self.message.to_bytes_be();
        altered[31] ^= 1;
        assert!(!self.verify(&Felt::from_bytes_be(&altered), &self.signature));
    }
}

fn low(word: &Felt) -> u64 {
    u64::from_be_bytes(word.to_bytes_be()[24..].try_into().unwrap())
}

#[inline(never)]
fn run(rows: &[Row], count: usize, signing: bool) -> u64 {
    let mut checksum = 0u64;
    for _ in 0..count / FIXTURE_COUNT {
        for row in rows {
            let row = black_box(row);
            let value = if signing {
                let signature = row.sign_checked();
                low(&signature.r) ^ low(&signature.s) ^ low(&signature.v)
            } else {
                assert!(row.verify(&row.message, &row.signature));
                low(&row.signature.r)
            };
            checksum = checksum.wrapping_add(value);
        }
    }
    checksum
}

fn main() {
    let args: Vec<_> = env::args().collect();
    assert_eq!(
        args.len(),
        5,
        "expected scenario, workload, iterations and samples"
    );
    let signing = match args[1].as_str() {
        "sign_checked" => true,
        "verify_compressed_x" => false,
        _ => panic!("unknown scenario"),
    };
    let iterations: usize = args[3].parse().unwrap();
    let samples: usize = args[4].parse().unwrap();
    assert!(iterations > 0 && iterations % FIXTURE_COUNT == 0 && samples > 0);
    let bytes = fs::read(&args[2]).unwrap();
    assert_eq!(bytes.len(), FIXTURE_COUNT * RECORD_SIZE);
    let rows: Vec<_> = bytes.chunks_exact(RECORD_SIZE).map(Row::parse).collect();
    rows.iter().for_each(Row::check);
    black_box(run(&rows, 24, signing));
    for _ in 0..samples {
        let start = Instant::now();
        let checksum = run(&rows, iterations, signing);
        let elapsed = start.elapsed().as_nanos();
        println!("{elapsed} {checksum:016x}");
    }
}
