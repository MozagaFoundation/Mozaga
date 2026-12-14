//! Wallet JSON-RPC. Served with `mozaga_rpc::serve`, so it gets the node RPC's
//! bearer token, rate limit and CORS rules.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use mozaga_rpc::api::Submitted;
use mozaga_rpc::{Health, RpcClient, RpcError, RpcHandler, params};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::sync::{submit, sync};
use crate::{
    Address, KeyCard, PreparedTransfer, SendStep, TransferRecord, TransferRequest, Wallet,
    WalletError,
};

/// Address of card `label` (card 0 by default).
pub const WALLET_ADDRESS: &str = "wallet_address";
/// Key card `label` (card 0 by default), base64url (about 700 KB of text).
pub const WALLET_CARD: &str = "wallet_card";
/// Our issued key cards: index, label, address, fingerprint, balance.
pub const WALLET_CARDS: &str = "wallet_cards";
/// Issues a key card under a new label (up to `MAX_CARDS`).
pub const WALLET_NEW_CARD: &str = "wallet_new_card";
pub const WALLET_RENAME_CARD: &str = "wallet_rename_card";
pub const WALLET_IMPORT_CARD: &str = "wallet_import_card";
pub const WALLET_CONTACTS: &str = "wallet_contacts";
pub const WALLET_BALANCE: &str = "wallet_balance";
pub const WALLET_HISTORY: &str = "wallet_history";
pub const WALLET_SYNC: &str = "wallet_sync";
pub const WALLET_TRANSFER: &str = "wallet_transfer";
/// Merges the smallest spendable notes into one note paid to ourselves.
pub const WALLET_CONSOLIDATE: &str = "wallet_consolidate";
pub const WALLET_FORGET_PENDING: &str = "wallet_forget_pending";
/// Fee rates per KiB suggested by recent blocks (`FeeSuggestion`).
pub const WALLET_FEE_SUGGESTION: &str = "wallet_fee_suggestion";

/// In-flight and completed RPC requests in memory. A cache miss also checks
/// the wallet's independently ordered, persisted transfer records.
pub const MAX_REMEMBERED_TRANSFERS: usize = crate::MAX_TRANSFER_RECORDS;
pub const MAX_REQUEST_ID_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferParams {
    /// Address whose card was imported with `wallet_import_card`.
    pub to: String,
    pub amount: u64,
    #[serde(default)]
    pub fee_per_kib: Option<u64>,
    /// Idempotency key: a repeated id returns the first result instead of
    /// paying again (e.g. after an RPC timeout).
    #[serde(default)]
    pub request_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsolidateParams {
    #[serde(default)]
    pub fee_per_kib: Option<u64>,
    /// Idempotency key, as for `wallet_transfer`.
    #[serde(default)]
    pub request_id: Option<String>,
}

/// Params of a call that spends notes, run at most once per request id.
pub(crate) trait SpendParams: Serialize {
    fn request_id(&self) -> Option<&str>;
}

impl SpendParams for TransferParams {
    fn request_id(&self) -> Option<&str> {
        self.request_id.as_deref()
    }
}

impl SpendParams for ConsolidateParams {
    fn request_id(&self) -> Option<&str> {
        self.request_id.as_deref()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportCardParams {
    /// Key card, base64url without padding.
    pub card: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CardParams {
    /// One of our card labels; card 0 if absent.
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewCardParams {
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenameCardParams {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferResult {
    pub txid: String,
    pub fee: u64,
    pub change: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

const UNCONFIRMED_SUBMIT: &str = "the transfer may not have reached the node; its notes stay locked until confirmation, lock expiry or manual release (wallet_forget_pending or forget-pending)";

/// Params as saved with a request id. Transfer and consolidation params have
/// different fields, so one id can't be replayed as the other.
fn params_json(p: &impl Serialize) -> String {
    serde_json::to_string(p).unwrap_or_default()
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Requests by their params JSON.
#[derive(Debug)]
enum Request {
    Running(String),
    Done(String, TransferResult),
}

#[derive(Debug, PartialEq, Eq)]
enum Begin {
    Run,
    Done(TransferResult),
}

/// Recent transfers by request id, oldest first. Failed ones are forgotten,
/// so a retry sends again.
#[derive(Debug, Default)]
struct RequestLog {
    requests: HashMap<String, Request>,
    order: VecDeque<String>,
}

impl RequestLog {
    fn begin(&mut self, id: &str, p: &str) -> Result<Begin, RpcError> {
        match self.requests.get(id) {
            Some(Request::Running(q) | Request::Done(q, _)) if q != p => Err(
                RpcError::invalid_params("request_id was used for a different transfer"),
            ),
            Some(Request::Running(_)) => Err(RpcError::server(
                "a transfer with this request_id is in progress",
            )),
            Some(Request::Done(_, r)) => Ok(Begin::Done(r.clone())),
            None => {
                if self.order.len() >= MAX_REMEMBERED_TRANSFERS {
                    let done = self
                        .order
                        .iter()
                        .position(|x| matches!(self.requests.get(x), Some(Request::Done(..))));
                    let Some(old) = done.and_then(|i| self.order.remove(i)) else {
                        return Err(RpcError::server("too many transfers in progress"));
                    };
                    self.requests.remove(&old);
                }
                self.requests
                    .insert(id.to_string(), Request::Running(p.to_string()));
                self.order.push_back(id.to_string());
                Ok(Begin::Run)
            }
        }
    }

    fn finish(&mut self, id: &str, outcome: Option<&TransferResult>) {
        match outcome {
            Some(r) => {
                if let Some(e) = self.requests.get_mut(id)
                    && let Request::Running(p) = e
                {
                    *e = Request::Done(p.clone(), r.clone());
                }
            }
            None => {
                self.requests.remove(id);
                self.order.retain(|x| x != id);
            }
        }
    }
}

pub struct WalletService {
    wallet: Arc<Mutex<Wallet>>,
    node: RpcClient,
    runtime: tokio::runtime::Handle,
    /// `None`: the wallet's suggestion (normal for payments, economy for merges).
    default_fee_per_kib: Option<u64>,
    requests: Mutex<RequestLog>,
}

impl core::fmt::Debug for WalletService {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WalletService").finish_non_exhaustive()
    }
}

/// `T::default()` for a call without params.
fn optional_params<T: serde::de::DeserializeOwned + Default>(p: Value) -> Result<T, RpcError> {
    if p.is_null() {
        Ok(T::default())
    } else {
        params::<T>(p)
    }
}

fn rpc_err(e: WalletError) -> RpcError {
    match e {
        WalletError::Address(_)
        | WalletError::Card(_)
        | WalletError::Cards(_)
        | WalletError::UnknownRecipient(_)
        | WalletError::Amount(_) => RpcError::invalid_params(e.to_string()),
        _ => RpcError::server(e.to_string()),
    }
}

impl Wallet {
    /// Submits a CLI spend or an intermediate merge without claiming the
    /// payment's request ID. Only the final payment can complete that request.
    pub async fn submit_prepared(
        &mut self,
        node: &RpcClient,
        prepared: &PreparedTransfer,
        now: u64,
    ) -> Result<String, WalletError> {
        self.submit_with(prepared, now, None, submit(node, &prepared.tx))
            .await
            .map(|r| r.txid)
    }

    /// Poll the submission only after persisting the locks and any request ID.
    /// A lost reply (including cancellation) leaves that checkpoint intact.
    pub(crate) async fn submit_with(
        &mut self,
        prepared: &PreparedTransfer,
        now: u64,
        request: Option<(&str, String)>,
        submission: impl Future<Output = Result<Submitted, WalletError>>,
    ) -> Result<TransferResult, WalletError> {
        let request_id = request.as_ref().map(|(id, _)| *id);
        let record = request.map(|(id, params)| TransferRecord {
            request_id: id.to_string(),
            params,
            txid: hex::encode(prepared.tx.txid()),
            fee: prepared.fee,
            change: prepared.change,
            submitted: false,
        });
        let undo = self.stage_spend(prepared, now, record);
        if let Err(e) = self.save() {
            let _ = self.undo_spend(undo);
            return Err(e);
        }
        let submitted = match submission.await {
            Ok(s) => s,
            Err(refusal @ WalletError::Refused(_)) => {
                let record = self.undo_spend(undo);
                if let Err(save) = self.save() {
                    // The pre-submit checkpoint is still on disk. Keep the
                    // same locks and idempotency result here as after restart.
                    self.stage_spend(prepared, now, record);
                    return Err(WalletError::RollbackFailed {
                        refusal: Box::new(refusal),
                        save: Box::new(save),
                    });
                }
                return Err(refusal);
            }
            Err(e) => {
                let reason = match e {
                    WalletError::Node(reason) => reason,
                    other => other.to_string(),
                };
                return Err(WalletError::Node(format!("{reason}; {UNCONFIRMED_SUBMIT}")));
            }
        };
        // Only a keyed spend has a new fact to persist after acceptance.
        let warning = if let Some(id) = request_id {
            self.mark_submitted(id);
            self.save()
                .err()
                .map(|e| format!("sent, but saving the wallet failed: {e}"))
        } else {
            None
        };
        Ok(TransferResult {
            txid: submitted.txid,
            fee: prepared.fee,
            change: prepared.change,
            warning,
        })
    }
}

impl WalletService {
    pub fn new(
        wallet: Arc<Mutex<Wallet>>,
        node: RpcClient,
        runtime: tokio::runtime::Handle,
        default_fee_per_kib: Option<u64>,
    ) -> Self {
        Self {
            wallet,
            node,
            runtime,
            default_fee_per_kib,
            requests: Mutex::new(RequestLog::default()),
        }
    }

    /// `send(p)` at most once per `p.request_id()`.
    pub(crate) fn transfer_once<P: SpendParams>(
        &self,
        p: P,
        send: impl FnOnce(&P) -> Result<TransferResult, WalletError>,
    ) -> Result<TransferResult, RpcError> {
        let Some(id) = p.request_id().map(str::to_string) else {
            return send(&p).map_err(rpc_err);
        };
        if id.is_empty() || id.len() > MAX_REQUEST_ID_BYTES {
            return Err(RpcError::invalid_params(format!(
                "request_id must have 1 to {MAX_REQUEST_ID_BYTES} bytes"
            )));
        }
        let json = params_json(&p);
        if let Begin::Done(r) = self.requests.lock().begin(&id, &json)? {
            return Ok(r);
        }
        let out = match self.saved_result(&id, &json) {
            Ok(Some(r)) => Ok(r),
            Ok(None) => send(&p).map_err(rpc_err),
            Err(e) => Err(e),
        };
        self.requests.lock().finish(&id, out.as_ref().ok());
        out
    }

    /// Saved result of an earlier transfer with this id (from before a
    /// restart, or with an unanswered submit).
    fn saved_result(&self, id: &str, json: &str) -> Result<Option<TransferResult>, RpcError> {
        let w = self.wallet.lock();
        let Some(rec) = w.transfer_record(id) else {
            return Ok(None);
        };
        if rec.params != json {
            return Err(RpcError::invalid_params(
                "request_id was used for a different transfer",
            ));
        }
        Ok(Some(TransferResult {
            txid: rec.txid.clone(),
            fee: rec.fee,
            change: rec.change,
            warning: (!rec.submitted).then(|| UNCONFIRMED_SUBMIT.to_string()),
        }))
    }

    /// Spends are saved before submit and undone only if the node refuses.
    /// A tx that may have gone out keeps its notes locked (until it confirms
    /// or `wallet_forget_pending`), so a retry can't pay twice with other notes.
    /// A payment needing more than four notes submits this round's merges
    /// (`Wallet::prepare_send`) and fails with `MergesSubmitted`; the caller
    /// sends again once they are spendable.
    fn transfer(&self, p: &TransferParams) -> Result<TransferResult, WalletError> {
        let address = Address::decode(&p.to)?;
        let mut w = self.wallet.lock();
        let req = TransferRequest {
            to: w.card_for(&address)?,
            amount: p.amount,
            fee_per_kib: p
                .fee_per_kib
                .or(self.default_fee_per_kib)
                .unwrap_or_else(|| w.fee_suggestion().normal),
        };
        let now = unix_now();
        match w.prepare_send(&req, now)? {
            SendStep::Pay(prepared) => self.submit_prepared(&mut w, &prepared, now, p),
            SendStep::Merge(merges) => {
                for m in &merges {
                    self.runtime
                        .block_on(w.submit_prepared(&self.node, m, now))?;
                }
                Err(WalletError::MergesSubmitted(merges.len()))
            }
        }
    }

    /// Merges small notes (`Wallet::prepare_consolidation`); saved and
    /// submitted like a transfer.
    pub fn consolidate(&self, p: &ConsolidateParams) -> Result<TransferResult, WalletError> {
        let mut w = self.wallet.lock();
        let now = unix_now();
        let fee_per_kib = self.consolidation_fee(&w, p);
        let prepared = w.prepare_consolidation(fee_per_kib, now)?;
        self.submit_prepared(&mut w, &prepared, now, p)
    }

    /// For `serve --auto-consolidate`: `consolidate` if
    /// `Wallet::consolidation_due`, checked under the same lock so no spend
    /// starts in between. `None` if not due.
    pub fn consolidate_if_due(&self) -> Option<Result<TransferResult, WalletError>> {
        let mut w = self.wallet.lock();
        let now = unix_now();
        let p = ConsolidateParams::default();
        let fee_per_kib = self.consolidation_fee(&w, &p);
        if !w.consolidation_due(fee_per_kib, now) {
            return None;
        }
        Some(
            w.prepare_consolidation(fee_per_kib, now)
                .and_then(|prepared| self.submit_prepared(&mut w, &prepared, now, &p)),
        )
    }

    fn consolidation_fee(&self, w: &Wallet, p: &ConsolidateParams) -> u64 {
        p.fee_per_kib
            .or(self.default_fee_per_kib)
            .unwrap_or_else(|| w.fee_suggestion().economy)
    }

    fn submit_prepared(
        &self,
        w: &mut Wallet,
        prepared: &PreparedTransfer,
        now: u64,
        p: &impl SpendParams,
    ) -> Result<TransferResult, WalletError> {
        let request = p.request_id().map(|id| (id, params_json(p)));
        self.runtime.block_on(w.submit_with(
            prepared,
            now,
            request,
            submit(&self.node, &prepared.tx),
        ))
    }
}

impl RpcHandler for WalletService {
    fn call(&self, method: &str, p: Value) -> Result<Value, RpcError> {
        match method {
            WALLET_ADDRESS => {
                let p = optional_params::<CardParams>(p)?;
                let w = self.wallet.lock();
                let a = w
                    .card_by_label(p.label.as_deref())
                    .map_err(rpc_err)?
                    .address();
                Ok(json!({ "address": a.encode(), "fingerprint": a.fingerprint_hex() }))
            }
            WALLET_CARD => {
                let p = optional_params::<CardParams>(p)?;
                let w = self.wallet.lock();
                let card = w.card_by_label(p.label.as_deref()).map_err(rpc_err)?;
                Ok(json!({
                    "card": URL_SAFE_NO_PAD.encode(card.encode()),
                    "fingerprint": card.address().fingerprint_hex(),
                }))
            }
            WALLET_CARDS => {
                let w = self.wallet.lock();
                Ok(json!({ "cards": w.cards() }))
            }
            WALLET_NEW_CARD => {
                let p = params::<NewCardParams>(p)?;
                let mut w = self.wallet.lock();
                let address = w.new_card(&p.label).map_err(rpc_err)?.address().clone();
                w.save().map_err(rpc_err)?;
                Ok(json!({ "address": address.encode(), "fingerprint": address.fingerprint_hex() }))
            }
            WALLET_RENAME_CARD => {
                let p = params::<RenameCardParams>(p)?;
                let mut w = self.wallet.lock();
                w.rename_card(&p.from, &p.to).map_err(rpc_err)?;
                w.save().map_err(rpc_err)?;
                Ok(json!({ "ok": true }))
            }
            WALLET_IMPORT_CARD => {
                let p = params::<ImportCardParams>(p)?;
                let bytes = URL_SAFE_NO_PAD
                    .decode(p.card.trim())
                    .map_err(|_| RpcError::invalid_params("card is not base64url"))?;
                let card = KeyCard::decode(&bytes).map_err(rpc_err)?;
                let mut w = self.wallet.lock();
                let fingerprint = w.import_card(card);
                w.save().map_err(rpc_err)?;
                Ok(json!({ "fingerprint": fingerprint }))
            }
            WALLET_CONTACTS => {
                let w = self.wallet.lock();
                let contacts: Vec<Value> = w
                    .contacts()
                    .map(|c| json!({ "address": c.address().encode(), "fingerprint": c.address().fingerprint_hex() }))
                    .collect();
                Ok(json!({ "contacts": contacts }))
            }
            WALLET_BALANCE => {
                let w = self.wallet.lock();
                let b = w.balance(unix_now());
                Ok(json!({ "balance": b, "height": w.next_height().saturating_sub(1) }))
            }
            WALLET_HISTORY => {
                let w = self.wallet.lock();
                Ok(json!({ "history": w.history(), "sent": w.sent() }))
            }
            WALLET_SYNC => {
                let mut w = self.wallet.lock();
                let r = self
                    .runtime
                    .block_on(sync(&mut w, &self.node))
                    .map_err(rpc_err)?;
                serde_json::to_value(r).map_err(|e| RpcError::server(e.to_string()))
            }
            WALLET_TRANSFER => {
                let r = self.transfer_once(params::<TransferParams>(p)?, |p| self.transfer(p))?;
                serde_json::to_value(r).map_err(|e| RpcError::server(e.to_string()))
            }
            WALLET_CONSOLIDATE => {
                let p = optional_params::<ConsolidateParams>(p)?;
                let r = self.transfer_once(p, |p| self.consolidate(p))?;
                serde_json::to_value(r).map_err(|e| RpcError::server(e.to_string()))
            }
            WALLET_FEE_SUGGESTION => {
                let s = self.wallet.lock().fee_suggestion();
                serde_json::to_value(s).map_err(|e| RpcError::server(e.to_string()))
            }
            WALLET_FORGET_PENDING => {
                let mut w = self.wallet.lock();
                w.forget_pending();
                w.save().map_err(rpc_err)?;
                Ok(json!({ "ok": true }))
            }
            _ => Err(RpcError::not_found(method)),
        }
    }

    fn health(&self) -> Health {
        let w = self.wallet.lock();
        Health {
            ready: w.tip().is_some(),
            height: w.next_height().saturating_sub(1),
        }
    }
}
