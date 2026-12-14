//! Note selection and transfer construction.
//!
//! Always two outputs (payee and change, change may be zero) in random order,
//! so output count and position reveal nothing.

use mozaga_crypto::rng::random_array;
use mozaga_primitives::constants::{MAX_INPUTS, MAX_NOTE_VALUE, MAX_PROOF_BYTES};
use mozaga_primitives::note::binding;
use mozaga_primitives::{NoteKem, Output, Transaction};
use mozaga_zk::{InputWitness, OutputWitness};

use crate::keys::KeyCard;
use crate::note::{change_key, commit, encapsulate, seal_note};
use crate::{OwnedNote, Wallet, WalletError};

const OUTPUTS: usize = 2;

#[derive(Debug, Clone)]
pub struct TransferRequest {
    pub to: KeyCard,
    pub amount: u64,
    pub fee_per_kib: u64,
}

#[derive(Debug, Clone)]
pub struct PreparedTransfer {
    pub tx: Transaction,
    pub amount: u64,
    pub fee: u64,
    pub change: u64,
    pub to_fingerprint: String,
}

/// Next step of a payment (`Wallet::prepare_send`).
#[derive(Debug, Clone)]
pub enum SendStep {
    Pay(Box<PreparedTransfer>),
    /// Merges with disjoint inputs, for one block. Send again once their
    /// outputs are spendable.
    Merge(Vec<PreparedTransfer>),
}

/// Fragmentation is a selection result, not a batch of prepared transactions.
enum Payment<'a> {
    Ready(Box<PreparedTransfer>),
    Fragmented {
        notes: Vec<&'a OwnedNote>,
        values: Vec<u64>,
    },
}

/// Max transfer weight. Proof counted at its shape's max size, so the fee
/// never falls below the pool floor.
pub fn estimate_weight(n_in: usize) -> u64 {
    let proof =
        mozaga_zk::Shape::transfer(n_in, OUTPUTS).map_or(MAX_PROOF_BYTES, |s| s.max_proof_bytes());
    (2 + 48
        + 1
        + 24 * n_in
        + NoteKem::ENCODED_BYTES
        + 1
        + OUTPUTS * Output::ENCODED_BYTES
        + 8
        + 4
        + proof) as u64
}

pub fn estimate_fee(n_in: usize, fee_per_kib: u64) -> u64 {
    let f = u128::from(estimate_weight(n_in)) * u128::from(fee_per_kib);
    u64::try_from(f.div_ceil(1024)).unwrap_or(u64::MAX)
}

/// Fee added by spending one more note on top of `n_in` (at least one).
pub(crate) fn input_fee(n_in: usize, fee_per_kib: u64) -> u64 {
    let n = n_in.max(1);
    estimate_fee(n + 1, fee_per_kib).saturating_sub(estimate_fee(n, fee_per_kib))
}

/// Inputs (indexes into the candidate list), fee and change of a payment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Selection {
    pub inputs: Vec<usize>,
    pub fee: u64,
    pub change: u64,
}

fn sum(v: &[u64]) -> u64 {
    v.iter().fold(0u64, |a, x| a.saturating_add(*x))
}

/// Picks inputs from `values` (sorted largest first): the fewest leading notes
/// that cover `amount` and the fee, then, if more than `sweep_threshold` notes
/// are spendable (0 disables this), the smallest others while inputs remain,
/// skipping notes worth no more than the fee they add. Swept value goes to
/// change, so dust leaves the wallet without a transaction of its own. Change
/// worth no more than the fee to spend it goes to the fee. `None` if the
/// funds suffice but need more than `MAX_INPUTS` notes (`merge_groups`).
pub(crate) fn select_inputs(
    values: &[u64],
    amount: u64,
    fee_per_kib: u64,
    sweep_threshold: usize,
) -> Result<Option<Selection>, WalletError> {
    let max = values.len().min(MAX_INPUTS);
    let covering = (1..=max).find_map(|n_in| {
        sum(&values[..n_in])
            .checked_sub(amount)
            .and_then(|x| x.checked_sub(estimate_fee(n_in, fee_per_kib)))
            .map(|change| (n_in, change))
    });
    let Some((k, mut change)) = covering else {
        let needed = amount.saturating_add(estimate_fee(MAX_INPUTS, fee_per_kib));
        let spendable = sum(values);
        if spendable >= needed {
            return Ok(None);
        }
        return Err(WalletError::InsufficientFunds { spendable, needed });
    };
    let mut inputs: Vec<usize> = (0..k).collect();
    if sweep_threshold > 0 && values.len() > sweep_threshold {
        for i in (k..values.len()).rev() {
            if inputs.len() == MAX_INPUTS {
                break;
            }
            let extra = input_fee(inputs.len(), fee_per_kib);
            let Some(gain) = values[i].checked_sub(extra).filter(|g| *g > 0) else {
                continue;
            };
            if change.saturating_add(gain) >= MAX_NOTE_VALUE {
                continue;
            }
            change += gain;
            inputs.push(i);
        }
    }
    let mut fee = estimate_fee(inputs.len(), fee_per_kib);
    if change <= input_fee(1, fee_per_kib) {
        fee += change;
        change = 0;
    }
    Ok(Some(Selection {
        fee,
        change,
        inputs,
    }))
}

/// Merges for this round of a payment too fragmented for `MAX_INPUTS`
/// notes: groups of at most `MAX_INPUTS` indexes into `values` (sorted
/// largest first), from the fewest leading notes that cover the amount and
/// every fee. If one round can bring those down to `MAX_INPUTS` notes, only
/// the smallest needed are merged; otherwise all of them, four by four. Each
/// group becomes one note. E.g. 100 notes of 1 EXO paying 50: 13 merges,
/// then 3, then the payment.
pub(crate) fn merge_groups(
    values: &[u64],
    amount: u64,
    fee_per_kib: u64,
) -> Result<Vec<Vec<usize>>, WalletError> {
    let fee = estimate_fee(MAX_INPUTS, fee_per_kib);
    let merges = |n: usize| n.saturating_sub(MAX_INPUTS).div_ceil(MAX_INPUTS - 1) as u64;
    let needed = |n: usize| {
        amount
            .saturating_add(fee)
            .saturating_add(fee.saturating_mul(merges(n)))
    };
    let Some(n) = (MAX_INPUTS + 1..=values.len()).find(|&n| sum(&values[..n]) >= needed(n)) else {
        return Err(WalletError::InsufficientFunds {
            spendable: sum(values),
            needed: needed(values.len()),
        });
    };
    let (start, end) = if n <= MAX_INPUTS * MAX_INPUTS {
        let groups = merges(n) as usize;
        (MAX_INPUTS - groups, n)
    } else {
        (0, n.next_multiple_of(MAX_INPUTS).min(values.len()))
    };
    Ok((start..end)
        .collect::<Vec<_>>()
        .chunks(MAX_INPUTS)
        .filter(|g| g.len() > 1)
        .map(<[usize]>::to_vec)
        .collect())
}

/// Notes to consolidate, as indexes into `values` (sorted smallest first): up
/// to `MAX_INPUTS` of the smallest notes each worth more than the fee it adds,
/// moving toward larger notes until the merged note, after the whole fee, is
/// worth more than the fee to spend it. `None` if no two notes get there.
pub(crate) fn consolidation_window(values: &[u64], fee_per_kib: u64) -> Option<Vec<usize>> {
    let first = values.partition_point(|&v| v <= input_fee(0, fee_per_kib));
    (first..values.len()).find_map(|start| {
        let mut inputs = Vec::with_capacity(MAX_INPUTS);
        let mut total = 0u64;
        for (i, &v) in values.iter().enumerate().skip(start) {
            if inputs.len() == MAX_INPUTS {
                break;
            }
            if v <= input_fee(inputs.len(), fee_per_kib)
                || total.saturating_add(v) >= MAX_NOTE_VALUE
            {
                continue;
            }
            total += v;
            inputs.push(i);
        }
        let amount = total.checked_sub(estimate_fee(inputs.len(), fee_per_kib))?;
        (inputs.len() >= 2 && amount > input_fee(1, fee_per_kib)).then_some(inputs)
    })
}

impl Wallet {
    /// Picks notes (`select_inputs`), builds and proves the transfer.
    /// Four inputs take seconds and gigabytes to prove. `NeedsMerge` if the
    /// payment needs more than four notes.
    pub fn prepare_transfer(
        &self,
        req: &TransferRequest,
        now: u64,
    ) -> Result<PreparedTransfer, WalletError> {
        match self.prepare_payment(req, now)? {
            Payment::Ready(p) => Ok(*p),
            Payment::Fragmented { .. } => Err(WalletError::NeedsMerge),
        }
    }

    /// Like `prepare_transfer`, but a payment needing more than four notes
    /// returns this round's merges (`merge_groups`) to submit first. Refused
    /// while our own txs are settling (`own_txs_settling`), since they may
    /// already be the merges.
    pub fn prepare_send(&self, req: &TransferRequest, now: u64) -> Result<SendStep, WalletError> {
        let (notes, values) = match self.prepare_payment(req, now)? {
            Payment::Ready(p) => return Ok(SendStep::Pay(p)),
            Payment::Fragmented { notes, values } => (notes, values),
        };
        if self.own_txs_settling(now) {
            return Err(WalletError::MergesPending);
        }
        merge_groups(&values, req.amount, req.fee_per_kib)?
            .iter()
            .map(|g| {
                let inputs: Vec<&OwnedNote> = g.iter().map(|&i| notes[i]).collect();
                let fee = estimate_fee(inputs.len(), req.fee_per_kib);
                let total = inputs.iter().fold(0u64, |a, n| a.saturating_add(n.value));
                self.build_transfer(&inputs, self.card(), total.saturating_sub(fee), fee, 0)
            })
            .collect::<Result<_, _>>()
            .map(SendStep::Merge)
    }

    fn prepare_payment(&self, req: &TransferRequest, now: u64) -> Result<Payment<'_>, WalletError> {
        if req.amount == 0 || req.amount >= MAX_NOTE_VALUE {
            return Err(WalletError::Amount(
                "amount must be positive and below 2^60",
            ));
        }
        let notes = self.spendable_notes(now);
        let values: Vec<u64> = notes.iter().map(|n| n.value).collect();
        if let Some(s) = select_inputs(
            &values,
            req.amount,
            req.fee_per_kib,
            self.cfg.sweep_threshold,
        )? {
            let inputs: Vec<&OwnedNote> = s.inputs.iter().map(|&i| notes[i]).collect();
            return self
                .build_transfer(&inputs, &req.to, req.amount, s.fee, s.change)
                .map(|p| Payment::Ready(Box::new(p)));
        }
        Ok(Payment::Fragmented { notes, values })
    }

    /// Spendable notes a consolidation would merge (`consolidation_window`).
    pub(crate) fn consolidation_inputs(
        &self,
        fee_per_kib: u64,
        now: u64,
    ) -> Option<Vec<&OwnedNote>> {
        let mut notes = self.spendable_notes(now);
        notes.reverse();
        let values: Vec<u64> = notes.iter().map(|n| n.value).collect();
        consolidation_window(&values, fee_per_kib)
            .map(|w| w.into_iter().map(|i| notes[i]).collect())
    }

    /// Merges up to `MAX_INPUTS` small spendable notes
    /// (`consolidation_inputs`) into one note paid to ourselves, with zero
    /// change. On chain it is an ordinary two-output transfer.
    pub fn prepare_consolidation(
        &self,
        fee_per_kib: u64,
        now: u64,
    ) -> Result<PreparedTransfer, WalletError> {
        let inputs = self
            .consolidation_inputs(fee_per_kib, now)
            .ok_or(WalletError::NothingToConsolidate)?;
        let total = inputs.iter().fold(0u64, |a, n| a.saturating_add(n.value));
        let fee = estimate_fee(inputs.len(), fee_per_kib);
        self.build_transfer(&inputs, self.card(), total.saturating_sub(fee), fee, 0)
    }

    fn build_transfer(
        &self,
        notes: &[&OwnedNote],
        to: &KeyCard,
        amount: u64,
        fee: u64,
        change: u64,
    ) -> Result<PreparedTransfer, WalletError> {
        let keys = self.keys();
        let anchor = self.state.tree.root();
        let mut inputs = Vec::with_capacity(notes.len());
        for n in notes {
            let w = n
                .witness
                .as_ref()
                .ok_or(WalletError::State("note without witness"))?;
            if w.root() != anchor {
                return Err(WalletError::State("witness out of date"));
            }
            let card = keys
                .card_keys(usize::from(n.card))
                .ok_or(WalletError::State("note of an unknown key card"))?;
            inputs.push(InputWitness {
                ask: *card.ask,
                nk: *card.nk,
                value: n.value,
                seed: n.seed,
                index: n.index,
                r: n.r,
                path: w.path(),
            });
        }
        let nullifiers: Vec<_> = inputs.iter().map(InputWitness::nullifier).collect();

        let rand = || random_array::<32>().map_err(|e| WalletError::Crypto(e.to_string()));
        let swap = random_array::<1>().map_err(|e| WalletError::Crypto(e.to_string()))?[0] & 1 == 1;
        let mut plan = [
            (to.address().pk, amount, false),
            (keys.address().pk, change, true),
        ];
        if swap {
            plan.swap(0, 1);
        }
        let mut witnesses = Vec::with_capacity(OUTPUTS);
        let mut cms = Vec::with_capacity(OUTPUTS);
        for (j, (pk, value, _)) in plan.iter().enumerate() {
            let r = rand()?;
            cms.push(commit(pk, *value, &nullifiers[0], j as u64, &r)?);
            witnesses.push(OutputWitness {
                pk: *pk,
                value: *value,
                r,
            });
        }
        let (kem, kem_key) = encapsulate(to, &cms)?;
        let outputs = plan
            .iter()
            .zip(&witnesses)
            .zip(&cms)
            .map(|(((_, value, is_change), w), cm)| {
                let key = if *is_change {
                    change_key(keys, &nullifiers[0], cm)
                } else {
                    kem_key.clone()
                };
                seal_note(&key, *cm, *value, &w.r)
            })
            .collect();

        let n_in = notes.len();
        let mut tx = Transaction {
            anchor,
            nullifiers,
            kem,
            outputs,
            fee,
            proof: Vec::new(),
        };
        let bind = binding(self.chain_id(), &tx.encode_unproven());
        let (statement, proof) = mozaga_zk::prove_transfer(&inputs, &witnesses, bind)
            .map_err(|e| WalletError::Prover(e.to_string()))?;
        if statement != tx.statement(self.chain_id()) {
            return Err(WalletError::Prover(
                "statement does not match the transaction".into(),
            ));
        }
        tx.proof = proof;
        if tx.weight() > estimate_weight(n_in) {
            return Err(WalletError::Prover(
                "proof larger than the fee estimate".into(),
            ));
        }
        tx.check_shape()
            .map_err(|_| WalletError::Prover("malformed transaction".into()))?;
        Ok(PreparedTransfer {
            tx,
            amount,
            fee,
            change,
            to_fingerprint: to.address().fingerprint_hex(),
        })
    }
}
