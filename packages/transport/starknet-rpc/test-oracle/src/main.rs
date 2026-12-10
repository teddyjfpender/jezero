//! Test-only oracle for the disposable stock devnet account.
use starknet_crypto::{rfc6979_generate_k, sign, Felt};
use std::io::{self, Read};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let hash = std::env::args().nth(1).ok_or("expected digest")?;
    let digest = Felt::from_hex(&hash)?;
    let mut secret = String::new();
    io::stdin().read_to_string(&mut secret)?;
    let key = Felt::from_hex(secret.trim())?;
    for seed in 0..32_u64 {
        let retry = if seed == 0 {
            None
        } else {
            Some(Felt::from(seed))
        };
        let nonce = rfc6979_generate_k(&digest, &key, retry.as_ref());
        if let Ok(signature) = sign(&key, &digest, &nonce) {
            println!("{:#x} {:#x}", signature.r, signature.s);
            return Ok(());
        }
    }
    Err("could not sign fixture digest".into())
}
