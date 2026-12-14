//! Wallet input from other people: addresses, key cards, amounts and
//! hand-typed seed backups.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mozaga_wallet::{Address, KeyCard, format_amount, parse_amount, seed_from_backup};

fuzz_target!(|input: &[u8]| {
    let Some((&kind, data)) = input.split_first() else {
        return;
    };
    let text = String::from_utf8_lossy(data);
    match kind % 5 {
        0 => {
            if let Ok(a) = Address::decode(&text) {
                assert_eq!(Address::decode(&a.encode()).ok(), Some(a));
            }
        }
        1 => {
            if let Ok(a) = Address::from_bytes(data) {
                assert_eq!(a.to_bytes(), data);
            }
        }
        2 => {
            if let Ok(c) = KeyCard::decode(data) {
                let encoded = c.encode();
                if !data.starts_with(b"MZGCARD1") {
                    assert_eq!(encoded, data);
                }
                assert_eq!(KeyCard::decode(&encoded).ok(), Some(c));
            }
        }
        3 => {
            if let Ok(v) = parse_amount(&text) {
                assert_eq!(parse_amount(&format_amount(v)).ok(), Some(v));
            }
        }
        _ => {
            let _ = seed_from_backup(&text);
        }
    }
});
