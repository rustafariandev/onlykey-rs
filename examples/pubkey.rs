//! Print the authorized_keys line for an identity, derived or from a stored
//! slot.
//!
//! ```sh
//! cargo run --example pubkey -- ferris@example.com [ed25519|nistp256] [ECC3|RSA1|v2]
//! ```
//!
//! `v2` in place of a slot derives with the HKDF scheme of firmware v3.1.0.

use onlykey_agent::{Curve, Derivation, KeyKind, KeySpec, OnlyKey, Slot};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let identity = args
        .next()
        .ok_or("usage: pubkey <[user@]host> [curve] [ECCn|RSAn|v2]")?
        .parse()?;
    let curve: Curve = args.next().as_deref().unwrap_or("ed25519").parse()?;
    let kind = match args.next() {
        None => KeyKind::Derived(curve, Derivation::V1),
        Some(arg) if arg.eq_ignore_ascii_case("v2") => KeyKind::Derived(curve, Derivation::V2),
        Some(arg) => match arg.parse::<Slot>()? {
            Slot::Ecc(slot) => KeyKind::StoredEcc { slot, curve },
            Slot::Rsa(slot) => KeyKind::StoredRsa(slot),
        },
    };
    let spec = KeySpec { identity, kind };

    let mut device = OnlyKey::open()?;
    eprintln!(
        "firmware {}",
        device.firmware_version().unwrap_or("(locked)")
    );
    let key = device.ssh_public_key(&spec)?;
    println!("{}", key.to_openssh()?);
    Ok(())
}
