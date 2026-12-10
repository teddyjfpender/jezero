//! External SLH-DSA signer and verification-checkpoint adapter for the mixed devnet.
use repo_dev_signers::{
    Error, Felt, hex_bytes,
    keyfile::DevKey,
    slh::{
        message::TxTerms,
        parts::{DEFAULT_BUDGET, Last, Split, split_with},
        verify::{Checkpoint, verify},
    },
};
use serde_json::json;

fn checkpoint(value: Checkpoint) -> serde_json::Value {
    json!({"layer": value.layer, "tree": value.tree, "leaf": value.leaf, "node": hex_bytes(&value.node)})
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let digest = Felt::from_hex(&args.next().ok_or("expected approval digest")?)?;
    let expected_key = args.next().ok_or("expected on-chain SLH public key")?;
    let key_path = args.next().ok_or("expected the disposable SLH key path")?;
    let split = match args.next().as_deref() {
        Some("auto") => Split::Auto,
        Some("three") => Split::Three,
        _ => return Err("expected a cut selection".into()),
    };
    let DevKey::Slh(key) = DevKey::parse(&std::fs::read_to_string(&key_path)?)? else {
        return Err("expected an SLH-DSA-SHA2-128s key".into());
    };
    let public_key = key.public_key();
    if hex_bytes(&public_key) != expected_key {
        return Err("SLH key differs from the account key".into());
    }
    let signature = key.sign(digest);
    if verify(&public_key, &digest.to_bytes_be(), &signature).is_none() {
        return Err("SLH-DSA signature failed local verification".into());
    }
    // Only the cut and checkpoint data are returned. Jezero owns the final call's terms.
    let placeholder = Last::Tx(TxTerms {
        chain_id: Felt::ZERO,
        account: Felt::ZERO,
        tx_hash: Felt::ZERO,
        caller: Felt::ZERO,
        execute_before: 0,
        refund: 0,
    });
    let parts = match split_with(
        &public_key,
        digest,
        &signature,
        &placeholder,
        DEFAULT_BUDGET,
        split,
    ) {
        Ok(parts) => parts,
        Err(Error::NoSplitFits { .. }) => {
            println!("null");
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    };
    let mut counts = [0; 3];
    for (count, part) in counts.iter_mut().zip(&parts) {
        *count = part.sha256_blocks;
    }
    println!(
        "{}",
        json!({
            "signature": hex_bytes(&signature),
            "first_cut": checkpoint(parts[1].from.ok_or("missing first checkpoint")?),
            "second_cut": parts.get(2).and_then(|part| part.from).map(checkpoint),
            "sha256_blocks": counts,
        })
    );
    Ok(())
}
