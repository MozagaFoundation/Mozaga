//! Post-quantum ZK spend proofs over Armored Poseidon.
//!
//! One hash-based STARK per tx over Goldilocks (`p = 2^64 - 2^32 + 1`). Per input:
//! spend key of a note leaf under the anchor, and its nullifier. Also: output
//! commitments seeded by the first nullifier, strict 60-bit value range, and exact
//! balance conservation. Coinbases need no proof.

pub mod air;
pub mod codec;
pub mod config;
pub mod measure;
pub mod schedule;
pub mod security;
#[cfg(any(test, feature = "soundness"))]
pub mod soundness;
mod trace;

use mozaga_ledger::ProofVerifier;
use mozaga_primitives::constants::{MAX_NOTE_VALUE, MAX_PROOF_BYTES};
use mozaga_primitives::note::{self, TransferStatement, hash48_to_fields, nullifier_to_fields};
use mozaga_primitives::{Hash48, Nullifier};
use p3_field::PrimeCharacteristicRing;

pub use crate::air::SpendAir;
pub use crate::config::FriSettings;
pub use crate::schedule::Shape;
pub use crate::trace::{InputWitness, OutputWitness};

use crate::config::{Config, Val};

pub type Proof = p3_uni_stark::Proof<Config>;

#[derive(Debug, thiserror::Error)]
pub enum ZkError {
    #[error("invalid witness: {0}")]
    Witness(&'static str),
    #[error("entropy: {0}")]
    Entropy(String),
    #[error("prover: {0}")]
    Prover(String),
    #[error("proof encoding")]
    Encoding,
    #[error("proof is {0} bytes, above the consensus limit")]
    TooLarge(usize),
}

pub fn encode_proof(proof: &Proof) -> Result<Vec<u8>, ZkError> {
    let bytes = codec::to_vec(proof).map_err(|_| ZkError::Encoding)?;
    if bytes.len() > MAX_PROOF_BYTES {
        return Err(ZkError::TooLarge(bytes.len()));
    }
    Ok(bytes)
}

/// Decodes a proof, rejecting trailing bytes (`codec::from_slice`) and any
/// non-canonical encoding.
pub fn decode_proof(bytes: &[u8]) -> Option<Proof> {
    let proof: Proof = codec::from_slice(bytes, MAX_PROOF_BYTES).ok()?;
    (encode_proof(&proof).ok()?.as_slice() == bytes).then_some(proof)
}

/// Public values of a transfer statement in native Goldilocks limbs, or `None`
/// if the statement has an invalid shape, out-of-range fee, or any non-canonical
/// (`>= p`) hash/nullifier limb.
pub fn transfer_public_values(st: &TransferStatement) -> Option<(Shape, Vec<Val>)> {
    let shape = Shape::transfer(st.nullifiers.len(), st.commitments.len())?;
    if st.fee >= MAX_NOTE_VALUE {
        return None;
    }
    let mut pv = Vec::with_capacity(shape.num_public_values());
    pv.extend(hash48_to_fields(&st.anchor)?);
    for n in &st.nullifiers {
        pv.extend(nullifier_to_fields(n)?);
    }
    for c in &st.commitments {
        pv.extend(hash48_to_fields(c)?);
    }
    pv.push(Val::from_u64(st.fee));
    pv.extend(hash48_to_fields(&st.binding)?);
    Some((shape, pv))
}

pub(crate) fn prover_config(settings: &FriSettings) -> Result<Config, ZkError> {
    use rand_chacha::rand_core::Rng;
    let mut rng = mozaga_crypto::rng::os_seeded().map_err(|e| ZkError::Entropy(e.to_string()))?;
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    Ok(config::config_with(seed, settings))
}

fn prove(
    shape: Shape,
    inputs: &[InputWitness],
    outputs: &[OutputWitness],
    pv: &[Val],
    settings: &FriSettings,
) -> Result<Vec<u8>, ZkError> {
    if shape.height() < schedule::hiding_budget(settings.num_queries) {
        return Err(ZkError::Prover(
            "trace too short to hide this many queries".into(),
        ));
    }
    let built = trace::build(shape, inputs, outputs)?;
    let air = SpendAir::new(shape);
    let config = prover_config(settings)?;
    let proof = p3_uni_stark::prove(&config, &air, built.trace, pv)
        .map_err(|e| ZkError::Prover(format!("{e:?}")))?;
    encode_proof(&proof)
}

/// Output commitments, seeded by the first nullifier.
pub fn output_commitments(first_nullifier: &Nullifier, outputs: &[OutputWitness]) -> Vec<Hash48> {
    outputs
        .iter()
        .enumerate()
        .map(|(j, o)| {
            note::note_commitment(
                &note::note_inner(&o.pk, &o.r),
                o.value,
                first_nullifier,
                j as u64,
            )
        })
        .collect()
}

/// Statement a transfer witness proves, with the given binding.
pub fn transfer_statement(
    inputs: &[InputWitness],
    outputs: &[OutputWitness],
    binding: Hash48,
) -> Result<TransferStatement, ZkError> {
    let first = inputs.first().ok_or(ZkError::Witness("no inputs"))?;
    let anchor = first.anchor();
    if inputs.iter().any(|i| i.anchor() != anchor) {
        return Err(ZkError::Witness("inputs under different anchors"));
    }
    let nullifiers: Vec<Nullifier> = inputs.iter().map(InputWitness::nullifier).collect();
    if (1..nullifiers.len()).any(|i| nullifiers[..i].contains(&nullifiers[i])) {
        return Err(ZkError::Witness("duplicate input"));
    }
    let total_in: u128 = inputs.iter().map(|i| u128::from(i.value)).sum();
    let total_out: u128 = outputs.iter().map(|o| u128::from(o.value)).sum();
    let fee = total_in
        .checked_sub(total_out)
        .ok_or(ZkError::Witness("outputs exceed inputs"))?;
    let fee = u64::try_from(fee)
        .ok()
        .filter(|f| *f < MAX_NOTE_VALUE)
        .ok_or(ZkError::Witness("fee out of range"))?;
    Ok(TransferStatement {
        anchor,
        commitments: output_commitments(&nullifiers[0], outputs),
        nullifiers,
        fee,
        binding,
    })
}

/// `binding` must be `note::binding` over the unproven tx encoding, which
/// depends only on the returned statement fields.
pub fn prove_transfer(
    inputs: &[InputWitness],
    outputs: &[OutputWitness],
    binding: Hash48,
) -> Result<(TransferStatement, Vec<u8>), ZkError> {
    prove_transfer_with(inputs, outputs, binding, &FriSettings::CONSENSUS)
}

/// [`prove_transfer`] under non-consensus FRI settings, for measurement.
pub fn prove_transfer_with(
    inputs: &[InputWitness],
    outputs: &[OutputWitness],
    binding: Hash48,
    settings: &FriSettings,
) -> Result<(TransferStatement, Vec<u8>), ZkError> {
    let st = transfer_statement(inputs, outputs, binding)?;
    let (shape, pv) = transfer_public_values(&st).ok_or(ZkError::Witness("shape"))?;
    let proof = prove(shape, inputs, outputs, &pv, settings)?;
    Ok((st, proof))
}

/// Consensus proof verifier. Holds one AIR per shape.
pub struct StarkVerifier {
    config: Config,
    airs: Vec<SpendAir>,
}

impl core::fmt::Debug for StarkVerifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StarkVerifier")
            .field("shapes", &self.airs.len())
            .finish_non_exhaustive()
    }
}

impl Default for StarkVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl StarkVerifier {
    pub fn new() -> Self {
        Self::with_settings(&FriSettings::CONSENSUS)
    }

    /// For non-consensus FRI settings (measurement only).
    pub fn with_settings(settings: &FriSettings) -> Self {
        Self {
            config: config::config_with([0; 32], settings),
            airs: Shape::all().into_iter().map(SpendAir::new).collect(),
        }
    }

    fn air(&self, shape: Shape) -> Option<&SpendAir> {
        self.airs.iter().find(|a| a.shape == shape)
    }

    fn verify(&self, shape: Shape, pv: &[Val], proof: &[u8]) -> bool {
        let (Some(air), Some(proof)) = (self.air(shape), decode_proof(proof)) else {
            return false;
        };
        if proof.degree_bits != shape.log_height() + 1 {
            return false;
        }
        p3_uni_stark::verify(&self.config, air, &proof, pv).is_ok()
    }
}

impl ProofVerifier for StarkVerifier {
    fn verify_transfer(&self, statement: &TransferStatement, proof: &[u8]) -> bool {
        transfer_public_values(statement).is_some_and(|(shape, pv)| self.verify(shape, &pv, proof))
    }
}

#[cfg(test)]
mod tests;
