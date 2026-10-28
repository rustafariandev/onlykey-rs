//! List the labels of the button slots and the key slots. Read-only.
//!
//! ```sh
//! cargo run --example labels
//! ```

use onlykey_agent::OnlyKey;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut device = OnlyKey::open()?;
    eprintln!(
        "firmware {}",
        device.firmware_version().unwrap_or("(locked)")
    );
    for entry in device.slot_labels()? {
        let label = entry.label.as_deref().unwrap_or("<empty>");
        println!("{:>5}  {label}", entry.slot.to_string());
    }
    for entry in device.key_labels()? {
        let label = entry.label.as_deref().unwrap_or("<empty>");
        println!("{:>5}  {label}", entry.slot.to_string());
    }
    Ok(())
}
