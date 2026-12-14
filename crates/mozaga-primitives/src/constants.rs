//! Protocol constants (see docs/PROTOCOL_V2.md).

/// Atomic units per EXO.
pub const COIN: u64 = 100_000_000;
/// Exclusive cap on any note value or fee.
pub const MAX_NOTE_VALUE: u64 = 1 << 60;

pub const TX_VERSION: u16 = 5;
pub const HEADER_VERSION: u16 = 3;

pub const MAX_INPUTS: usize = 4;
pub const MAX_OUTPUTS: usize = 2;

pub const MLKEM_CT_BYTES: usize = mozaga_crypto::kem::MLKEM_CT_BYTES;
pub const MCE_CT_BYTES: usize = mozaga_crypto::note_kem::MCE_CT_BYTES;
/// `version(1) || LE64(v) || r(32)`.
pub const NOTE_PLAINTEXT_BYTES: usize = 1 + 8 + 32;
pub const NOTE_AEAD_BYTES: usize = NOTE_PLAINTEXT_BYTES + mozaga_crypto::aead::TAG_BYTES;

/// Max encoded STARK proof (largest spend shape is ~0.55 MB; 1 MiB leaves
/// headroom for block and recursive proofs).
pub const MAX_PROOF_BYTES: usize = 1 << 20;
/// Max transfers per block, coinbase excluded: 1 TPS at 60 s blocks. Also a
/// decode guard.
pub const MAX_BLOCK_TXS: usize = 60;
/// Max difficulty encoding (512 bits).
pub const MAX_DIFFICULTY_BYTES: usize = 64;
/// Max total-work encoding (4096 bits).
pub const MAX_TOTAL_WORK_BYTES: usize = 512;

/// Domain prefix of the Zaga mining input.
pub const MINING_DOMAIN: &[u8] = b"ZAGA-BLOCK-V2";
