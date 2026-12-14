//! What an unauthenticated peer controls during the handshake: the KEM key in
//! its hello, and the identity key and signature in its auth message.

#![no_main]

use libfuzzer_sys::fuzz_target;
use mozaga_crypto::kem::KemPublicKey;
use mozaga_crypto::sig::{CompositeSignature, IdentityPublicKey};

fuzz_target!(|input: &[u8]| {
    let Some((&kind, data)) = input.split_first() else {
        return;
    };
    match kind % 3 {
        0 => {
            if let Ok(k) = KemPublicKey::from_bytes(data) {
                assert_eq!(k.to_bytes(), data);
                let _ = k.encapsulate_seeded([7; 32], b"fuzz");
            }
        }
        1 => {
            if let Ok(k) = IdentityPublicKey::from_bytes(data) {
                assert_eq!(k.to_bytes(), data);
            }
        }
        _ => {
            if data.len() < IdentityPublicKey::BYTES {
                return;
            }
            let (pk, sig) = data.split_at(IdentityPublicKey::BYTES);
            if let (Ok(pk), Ok(sig)) = (
                IdentityPublicKey::from_bytes(pk),
                CompositeSignature::from_bytes(sig),
            ) {
                let _ = pk.verify(b"transcript", b"MZ2-P2P-AUTH-I", &sig);
            }
        }
    }
});
