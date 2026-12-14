//! Proof wire-size helpers.

use serde::Serialize;

use crate::Proof;

pub fn size<T: Serialize + ?Sized>(t: &T) -> usize {
    crate::codec::to_vec(t).map_or(0, |v| v.len())
}

/// Wire size of a proof without the consensus size limit.
pub fn encoded_len(proof: &Proof) -> usize {
    size(proof)
}
