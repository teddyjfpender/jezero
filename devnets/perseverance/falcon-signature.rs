//! External signer for the mixed devnet fixture's disposable Falcon SHAKE key.
use repo_dev_signers::{Felt, Scheme, falcon::backend::Backend, keyfile::DevKey};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let request = args
        .next()
        .ok_or("expected constructor or transaction digest")?;
    let key_path = args.next().ok_or("expected the disposable key file path")?;
    let key_file = std::fs::read_to_string(key_path)?;
    let DevKey::Falcon {
        scheme: Scheme::Falcon512Shake,
        key,
        ..
    } = DevKey::parse(&key_file)?
    else {
        return Err("expected the Falcon SHAKE hint layout key".into());
    };
    let words = if request == "constructor" {
        key.constructor_calldata()
    } else {
        key.sign(
            Felt::from_hex(&request)?,
            Scheme::Falcon512Shake,
            Backend::Rust,
        )?
    };
    for word in words {
        println!("{word:#x}");
    }
    Ok(())
}
