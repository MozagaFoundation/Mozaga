//! Witness types and Armored Poseidon trace generation.

use armored_poseidon::air::perm_air;
use armored_poseidon::sponge::{MODE_FIXED_FIELDS, initial_state};
use armored_poseidon::{RATE, WIDTH as AP_WIDTH};
use mozaga_ledger::tree::MerklePath;
use mozaga_primitives::constants::MAX_NOTE_VALUE;
use mozaga_primitives::note::{self, bytes32_to_fields, hash48_to_fields, nullifier_to_fields};
use mozaga_primitives::{Hash48, Nullifier};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;

use crate::ZkError;
use crate::air::{WIDTH, reg};
use crate::config::Val;
use crate::schedule::{HASH_LIMBS, KEY_LIMBS, NF_LIMBS, Op, Shape, TREE_DEPTH, VALUE_BITS};

/// A note being spent, with its spend keys and Merkle path.
#[derive(Clone)]
pub struct InputWitness {
    pub ask: [u8; 32],
    pub nk: [u8; 32],
    pub value: u64,
    /// Seed and index, as in `note::note_commitment`.
    pub seed: Nullifier,
    pub index: u64,
    pub r: [u8; 32],
    pub path: MerklePath,
}

impl core::fmt::Debug for InputWitness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InputWitness")
            .field("value", &self.value)
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for OutputWitness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OutputWitness")
            .field("value", &self.value)
            .finish_non_exhaustive()
    }
}

impl InputWitness {
    pub fn pk(&self) -> Hash48 {
        note::derive_pk(&note::derive_ak(&self.ask), &self.nk)
    }

    pub fn commitment(&self) -> Hash48 {
        note::note_commitment(
            &note::note_inner(&self.pk(), &self.r),
            self.value,
            &self.seed,
            self.index,
        )
    }

    pub fn nullifier(&self) -> Nullifier {
        note::nullifier(&self.nk, &self.seed, self.index)
    }

    pub fn anchor(&self) -> Hash48 {
        self.path.root(&self.commitment())
    }
}

/// A note being created. The circuit fixes its seed (first nullifier) and index.
#[derive(Clone)]
pub struct OutputWitness {
    pub pk: Hash48,
    pub value: u64,
    pub r: [u8; 32],
}

/// Registers during one opcode.
#[derive(Clone)]
pub(crate) struct Regs {
    pub(crate) ask: [Val; KEY_LIMBS],
    pub(crate) nk: [Val; KEY_LIMBS],
    pub(crate) ak: [Val; HASH_LIMBS],
    pub(crate) pk: [Val; HASH_LIMBS],
    pub(crate) v: u64,
    pub(crate) seed: [Val; NF_LIMBS],
    pub(crate) j: u16,
    pub(crate) r: [Val; KEY_LIMBS],
    pub(crate) cur: [Val; HASH_LIMBS],
    pub(crate) sib: [Val; HASH_LIMBS],
    pub(crate) dir: bool,
    pub(crate) nf0: [Val; NF_LIMBS],
    pub(crate) bal: Val,
}

impl Regs {
    fn new() -> Self {
        Self {
            ask: [Val::ZERO; KEY_LIMBS],
            nk: [Val::ZERO; KEY_LIMBS],
            ak: [Val::ZERO; HASH_LIMBS],
            pk: [Val::ZERO; HASH_LIMBS],
            v: 0,
            seed: [Val::ZERO; NF_LIMBS],
            j: 0,
            r: [Val::ZERO; KEY_LIMBS],
            cur: [Val::ZERO; HASH_LIMBS],
            sib: [Val::ZERO; HASH_LIMBS],
            dir: false,
            nf0: [Val::ZERO; NF_LIMBS],
            bal: Val::ZERO,
        }
    }

    fn write_row(&self, row: &mut [Val]) {
        row[reg::ASK..reg::ASK + KEY_LIMBS].copy_from_slice(&self.ask);
        row[reg::NK..reg::NK + KEY_LIMBS].copy_from_slice(&self.nk);
        row[reg::AK..reg::AK + HASH_LIMBS].copy_from_slice(&self.ak);
        row[reg::PK..reg::PK + HASH_LIMBS].copy_from_slice(&self.pk);
        row[reg::V] = Val::from_u64(self.v);
        for i in 0..VALUE_BITS {
            row[reg::VBITS + i] = Val::from_u64((self.v >> i) & 1);
        }
        row[reg::SEED..reg::SEED + NF_LIMBS].copy_from_slice(&self.seed);
        row[reg::J] = Val::from_u64(u64::from(self.j));
        row[reg::R..reg::R + KEY_LIMBS].copy_from_slice(&self.r);
        row[reg::CUR..reg::CUR + HASH_LIMBS].copy_from_slice(&self.cur);
        row[reg::SIB..reg::SIB + HASH_LIMBS].copy_from_slice(&self.sib);
        row[reg::DIR] = Val::from_bool(self.dir);
        row[reg::NF0..reg::NF0 + NF_LIMBS].copy_from_slice(&self.nf0);
        row[reg::BAL] = self.bal;
    }
}

pub(crate) struct Built {
    pub trace: RowMajorMatrix<Val>,
}

/// One permutation row in the schedule.
#[derive(Clone)]
pub(crate) struct RowStep {
    pub(crate) regs: Regs,
    pub(crate) perm_input: [Val; AP_WIDTH],
}

pub(crate) fn build(
    shape: Shape,
    inputs: &[InputWitness],
    outputs: &[OutputWitness],
) -> Result<Built, ZkError> {
    if inputs.len() != shape.n_in || outputs.len() != shape.n_out {
        return Err(ZkError::Witness("shape mismatch"));
    }
    let Ok(in_index) = inputs
        .iter()
        .map(|i| u16::try_from(i.index))
        .collect::<Result<Vec<u16>, _>>()
    else {
        return Err(ZkError::Witness("note index above 16 bits"));
    };
    if inputs
        .iter()
        .map(|i| i.value)
        .chain(outputs.iter().map(|o| o.value))
        .any(|v| v >= MAX_NOTE_VALUE)
    {
        return Err(ZkError::Witness("note value out of range"));
    }
    if inputs.iter().any(|i| i.path.position >> TREE_DEPTH != 0) {
        return Err(ZkError::Witness("path position"));
    }

    // Validate canonical field limbs for all hash / nullifier witness fields.
    let in_seeds: Vec<[Val; NF_LIMBS]> = inputs
        .iter()
        .map(|i| nullifier_to_fields(&i.seed).ok_or(ZkError::Witness("non-canonical input seed")))
        .collect::<Result<_, _>>()?;
    let in_sibs: Vec<[[Val; HASH_LIMBS]; TREE_DEPTH]> = inputs
        .iter()
        .map(|i| {
            let mut arr = [[Val::ZERO; HASH_LIMBS]; TREE_DEPTH];
            for (l, slot) in arr.iter_mut().enumerate() {
                *slot = hash48_to_fields(&i.path.siblings[l])
                    .ok_or(ZkError::Witness("non-canonical Merkle sibling"))?;
            }
            Ok(arr)
        })
        .collect::<Result<_, _>>()?;
    let out_pks: Vec<[Val; HASH_LIMBS]> = outputs
        .iter()
        .map(|o| hash48_to_fields(&o.pk).ok_or(ZkError::Witness("non-canonical output pk")))
        .collect::<Result<_, _>>()?;

    let ops = shape.ops();
    let mut st = Regs::new();
    let mut rows: Vec<RowStep> = Vec::with_capacity(shape.perm_rows());
    let mut scratch = vec![Val::ZERO; WIDTH];

    for &op in &ops {
        match op {
            Op::Ak(i) => {
                st.ask = bytes32_to_fields(&inputs[i].ask);
                st.nk = bytes32_to_fields(&inputs[i].nk);
            }
            Op::NiIn(i) => {
                st.v = inputs[i].value;
                st.seed = in_seeds[i];
                st.j = in_index[i];
                st.r = bytes32_to_fields(&inputs[i].r);
            }
            Op::Node(i, level) => {
                st.sib = in_sibs[i][level];
                st.dir = (inputs[i].path.position >> level) & 1 == 1;
            }
            Op::NiOut(j) => {
                st.pk = out_pks[j];
                st.v = outputs[j].value;
                st.r = bytes32_to_fields(&outputs[j].r);
            }
            Op::Pk(_) | Op::CmIn(_) | Op::Nf(_) | Op::CmOut(_) => {}
        }

        let (tag, len) = op.domain_and_len();
        let (b0, b1_opt) = op_rate_blocks(op, &st);

        // Block 0 permutation.
        let mut s0 = initial_state::<Val>(tag, MODE_FIXED_FIELDS, len);
        for k in 0..RATE {
            s0[k] += b0[k];
        }
        let regs_row0 = st.clone();
        let out0 = perm_air::fill_row(&mut scratch, s0);
        rows.push(RowStep {
            regs: regs_row0,
            perm_input: s0,
        });

        // Balance updates on transition out of block 0 of CmIn / CmOut.
        match op {
            Op::CmIn(_) => st.bal += Val::from_u64(st.v),
            Op::CmOut(_) => st.bal -= Val::from_u64(st.v),
            _ => {}
        }

        let final_out = if let Some(b1) = b1_opt {
            let mut s1 = out0;
            for k in 0..RATE {
                s1[k] += b1[k];
            }
            let regs_row1 = st.clone();
            let out1 = perm_air::fill_row(&mut scratch, s1);
            rows.push(RowStep {
                regs: regs_row1,
                perm_input: s1,
            });
            out1
        } else {
            out0
        };

        let digest: [Val; HASH_LIMBS] = core::array::from_fn(|k| final_out[k]);
        match op {
            Op::Ak(_) => st.ak = digest,
            Op::Pk(_) => st.pk = digest,
            Op::NiIn(_) | Op::NiOut(_) | Op::CmIn(_) | Op::Node(..) => st.cur = digest,
            Op::Nf(0) => st.nf0 = [digest[0], digest[1], digest[2]],
            Op::Nf(_) | Op::CmOut(_) => {}
        }
    }

    let height = shape.height();
    let mut values = Val::zero_vec(height * WIDTH);
    let dummy_in = [Val::ZERO; AP_WIDTH];

    for (r, row) in values.chunks_exact_mut(WIDTH).enumerate() {
        if let Some(step) = rows.get(r) {
            let _ = perm_air::fill_row(row, step.perm_input);
            step.regs.write_row(row);
        } else {
            let _ = perm_air::fill_row(row, dummy_in);
            st.write_row(row);
        }
    }

    Ok(Built {
        trace: RowMajorMatrix::new(values, WIDTH),
    })
}

fn op_rate_blocks(op: Op, st: &Regs) -> ([Val; RATE], Option<[Val; RATE]>) {
    match op {
        Op::Ak(_) => (
            [
                st.ask[0],
                st.ask[1],
                st.ask[2],
                st.ask[3],
                st.ask[4],
                Val::ONE,
            ],
            None,
        ),
        Op::Pk(_) => (
            st.ak,
            Some([st.nk[0], st.nk[1], st.nk[2], st.nk[3], st.nk[4], Val::ONE]),
        ),
        Op::NiIn(_) | Op::NiOut(_) => (
            st.pk,
            Some([st.r[0], st.r[1], st.r[2], st.r[3], st.r[4], Val::ONE]),
        ),
        Op::CmIn(_) => (
            st.cur,
            Some([
                Val::from_u64(st.v),
                st.seed[0],
                st.seed[1],
                st.seed[2],
                Val::from_u64(u64::from(st.j)),
                Val::ONE,
            ]),
        ),
        Op::CmOut(j) => (
            st.cur,
            Some([
                Val::from_u64(st.v),
                st.nf0[0],
                st.nf0[1],
                st.nf0[2],
                Val::from_u64(j as u64),
                Val::ONE,
            ]),
        ),
        Op::Nf(_) => (
            [st.nk[0], st.nk[1], st.nk[2], st.nk[3], st.nk[4], st.seed[0]],
            Some([
                st.seed[1],
                st.seed[2],
                Val::from_u64(u64::from(st.j)),
                Val::ONE,
                Val::ZERO,
                Val::ZERO,
            ]),
        ),
        Op::Node(_, _) => {
            let (l, r) = if st.dir {
                (st.sib, st.cur)
            } else {
                (st.cur, st.sib)
            };
            (l, Some(r))
        }
    }
}
