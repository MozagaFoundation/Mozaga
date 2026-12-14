//! Shared data types and wire encodings for Mozaga v2.

pub mod codec;
pub mod compact;
pub mod constants;
pub mod evidence;
pub mod header;
pub mod note;
pub mod tx;

pub use codec::{CodecError, Reader};
pub use compact::{CompactBlock, CompactTx};
pub use evidence::InvalidBlockEvidence;
pub use header::Header;
pub use note::TransferStatement;
pub use tx::{
    Block, Coinbase, NoteKem, Output, Transaction, merkle_path, merkle_root, merkle_verify,
};

/// 48-byte digest (SHA-384 or `H48`).
pub type Hash48 = [u8; 48];

pub const ZERO_HASH: Hash48 = [0u8; 48];

/// Public tag of a spent note; also seeds the spending tx's outputs. First 24
/// bytes of `H48`, so 96-bit collision resistance.
pub type Nullifier = [u8; 24];

/// Lowercase hex for display and JSON.
pub fn to_hex(h: &[u8]) -> String {
    hex::encode(h)
}

pub fn hash_from_hex(s: &str) -> Option<Hash48> {
    let v = hex::decode(s).ok()?;
    v.try_into().ok()
}
