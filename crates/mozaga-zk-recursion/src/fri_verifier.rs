//! Armored Poseidon Merkle and `F_{p^5}` FRI/OOD primitives retained as verified
//! building blocks for future `p3-recursion` backends.

use armored_poseidon::sponge::{ArmoredPoseidonSponge, DomainTag, MODE_FIXED_FIELDS};
use armored_poseidon::{DIGEST_WORDS, WIDTH as AP_WIDTH};
use p3_field::PrimeCharacteristicRing;
use p3_goldilocks::Goldilocks;

use crate::config::{Challenge, Val};
use crate::ext5::{
    EXT_DEGREE, challenge_to_limbs, ext5_mul_val, fri_fold2_val, limbs_to_challenge,
};

/// Single Merkle path authentication step over Armored Poseidon (`MMCS_NODE`, 12 elements).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleStepWitness {
    pub cur: [Val; DIGEST_WORDS],
    pub sibling: [Val; DIGEST_WORDS],
    /// `false` => `cur` is left child; `true` => `cur` is right child.
    pub is_right: bool,
    pub parent: [Val; DIGEST_WORDS],
}

/// Complete Merkle opening witness over Armored Poseidon (`MMCS_NODE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerklePathWitness {
    pub leaf_digest: [Val; DIGEST_WORDS],
    pub steps: Vec<MerkleStepWitness>,
    pub root: [Val; DIGEST_WORDS],
}

impl MerklePathWitness {
    /// Compute parent digest using exact Armored Poseidon `MMCS_NODE` compression.
    pub fn compress_pair(
        left: &[Val; DIGEST_WORDS],
        right: &[Val; DIGEST_WORDS],
    ) -> [Val; DIGEST_WORDS] {
        let mut input = [Val::ZERO; 2 * DIGEST_WORDS];
        input[..DIGEST_WORDS].copy_from_slice(left);
        input[DIGEST_WORDS..].copy_from_slice(right);
        ArmoredPoseidonSponge::new(DomainTag::MMCS_NODE).hash_fixed_fields(&input)
    }

    /// Build a verified `MerklePathWitness` from `leaf_digest` and `(sibling, is_right)` pairs.
    #[must_use]
    pub fn build(leaf_digest: [Val; DIGEST_WORDS], path: &[([Val; DIGEST_WORDS], bool)]) -> Self {
        let mut cur = leaf_digest;
        let mut steps = Vec::with_capacity(path.len());
        for &(sibling, is_right) in path {
            let parent = if is_right {
                Self::compress_pair(&sibling, &cur)
            } else {
                Self::compress_pair(&cur, &sibling)
            };
            steps.push(MerkleStepWitness {
                cur,
                sibling,
                is_right,
                parent,
            });
            cur = parent;
        }
        Self {
            leaf_digest,
            steps,
            root: cur,
        }
    }

    /// Verify every level of the Merkle path out-of-circuit.
    #[must_use]
    pub fn verify(&self) -> bool {
        let mut cur = self.leaf_digest;
        for step in &self.steps {
            if step.cur != cur {
                return false;
            }
            let expected = if step.is_right {
                Self::compress_pair(&step.sibling, &step.cur)
            } else {
                Self::compress_pair(&step.cur, &step.sibling)
            };
            if expected != step.parent {
                return false;
            }
            cur = step.parent;
        }
        cur == self.root
    }
}

/// One FRI arity-2 folding check in `F_{p^5}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriFoldStepWitness {
    pub y0: [Val; EXT_DEGREE],
    pub y1: [Val; EXT_DEGREE],
    pub beta_inv_x: [Val; EXT_DEGREE],
    pub folded: [Val; EXT_DEGREE],
}

impl FriFoldStepWitness {
    #[must_use]
    pub fn new(y0: Challenge, y1: Challenge, beta_inv_x: Challenge) -> Self {
        let folded = fri_fold2_val(y0, y1, beta_inv_x);
        Self {
            y0: challenge_to_limbs(y0),
            y1: challenge_to_limbs(y1),
            beta_inv_x: challenge_to_limbs(beta_inv_x),
            folded: challenge_to_limbs(folded),
        }
    }

    #[must_use]
    pub fn verify(&self) -> bool {
        let expected = fri_fold2_val(
            limbs_to_challenge(self.y0),
            limbs_to_challenge(self.y1),
            limbs_to_challenge(self.beta_inv_x),
        );
        challenge_to_limbs(expected) == self.folded
    }
}

/// OOD quotient identity check: `eval_constraints == vanishing * eval_quotient` in `F_{p^5}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OodQuotientWitness {
    pub vanishing: [Val; EXT_DEGREE],
    pub eval_quotient: [Val; EXT_DEGREE],
    pub eval_constraints: [Val; EXT_DEGREE],
}

impl OodQuotientWitness {
    #[must_use]
    pub fn new(vanishing: Challenge, eval_quotient: Challenge) -> Self {
        let eval_constraints = vanishing * eval_quotient;
        Self {
            vanishing: challenge_to_limbs(vanishing),
            eval_quotient: challenge_to_limbs(eval_quotient),
            eval_constraints: challenge_to_limbs(eval_constraints),
        }
    }

    #[must_use]
    pub fn verify(&self) -> bool {
        ext5_mul_val(self.vanishing, self.eval_quotient) == self.eval_constraints
    }
}

/// Exact SAFE capacity IV for `MMCS_NODE` 12-element fixed sponge.
pub fn mmcs_node_iv() -> [Val; AP_WIDTH] {
    armored_poseidon::sponge::initial_state::<Goldilocks>(
        DomainTag::MMCS_NODE,
        MODE_FIXED_FIELDS,
        12,
    )
}
