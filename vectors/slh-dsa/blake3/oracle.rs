//! Installed into the pinned Suite B checkout in scratch by generate.py.

use serde_json::{Value, json};
use slh_dsa::{
    Blake3_128f, Blake3_128s, Blake3_192f, Blake3_192s, Blake3_256f, Blake3_256s, ParameterSet,
    SigningKey,
};
use std::{env, fs};

fn pure<P: ParameterSet>(sk: &str, hedged: bool) -> Value {
    let secret = hex::decode(sk).unwrap();
    let key = SigningKey::<P>::try_from(secret.as_slice()).unwrap();
    let context = b"Jezero SLH-DSA-B fixture";
    let message: Vec<_> = (0..311).map(|i| (71 * i + 11) as u8).collect();
    let randomness: Vec<_> = if hedged {
        (0..secret.len() / 4).map(|i| (i ^ 0xa5) as u8).collect()
    } else {
        Vec::new()
    };
    let signature = key
        .try_sign_with_context(&message, context, hedged.then_some(randomness.as_slice()))
        .unwrap();
    json!({
        "parameterSet": P::NAME,
        "sk": sk,
        "context": hex::encode(context),
        "message": hex::encode(message),
        "additionalRandomness": hex::encode(randomness),
        "signature": hex::encode(signature.to_vec()),
    })
}

#[test]
fn write_pure_vectors() {
    let cases: Value = serde_json::from_str(include_str!("blake3_keygen.json")).unwrap();
    let mut output = Vec::new();
    for group in cases["testGroups"].as_array().unwrap() {
        let sk = group["tests"][0]["sk"].as_str().unwrap();
        let vector = match group["parameterSet"].as_str().unwrap() {
            "SLH-DSA-BLAKE3-128f" => pure::<Blake3_128f>(sk, true),
            "SLH-DSA-BLAKE3-128s" => pure::<Blake3_128s>(sk, false),
            "SLH-DSA-BLAKE3-192f" => pure::<Blake3_192f>(sk, true),
            "SLH-DSA-BLAKE3-192s" => pure::<Blake3_192s>(sk, false),
            "SLH-DSA-BLAKE3-256f" => pure::<Blake3_256f>(sk, true),
            "SLH-DSA-BLAKE3-256s" => pure::<Blake3_256s>(sk, false),
            _ => panic!("unexpected parameter set"),
        };
        output.push(vector);
    }
    fs::write(
        env::var_os("JEZERO_SLH_BLAKE3_VECTORS").unwrap(),
        serde_json::to_vec(&output).unwrap(),
    )
    .unwrap();
}
