# Pre-production reverts

Temporary changes made to speed up testing. Every item MUST be reverted, and checked off,
before a production release or a public testnet launch. Search the code for `TEMPORARY`
to find them.

## Open

- [ ] **Mainnet treasury seed offline custody verification.** Before mainnet launch,
  verify that the mainnet treasury seed backup is stored exclusively on geographically
  separated offline media (at least two independent copies), confirm restoration on an
  air-gapped machine produces the matching `MAINNET_TREASURY_INNER` digest
  (`281825ae…`), and verify no copy of the seed, wallet state, or password remains on
  any networked development host. `MAINNET_TREASURY_INNER` is public consensus data and
  stays in `crates/mozaga-consensus/src/params.rs`.
- [ ] **Testnet upgrade to automatic treasury payouts (P2P protocol 9).** Since
  2026-12-09 every block `CLAIM_INTERVAL = 7200` after the last claim must pay out the
  treasury, and the claim request message and RPC are gone.
  - A testnet below height 1,440 (about a day after genesis `1_796_792_400`) has no
    claim yet, so its history is valid under both rules: upgrade every node, no reset.
    Protocol 8 and 9 nodes do not connect to each other.
  - If any testnet block already claimed under the old 1,440-block rule, the new
    nodes reject that history: restart the testnet from a new genesis timestamp and
    archive the old `chain.redb` and `wallet.state` files.

## Every release (not a revert)

- [ ] **`min_chain_work` and `checkpoints` for mainnet and the public testnet.**
  - Where: `min_chain_work` in `crates/mozaga-consensus/src/params.rs`
    (`ChainParams::mainnet()`; testnet inherits it, give it its own value once public);
    checkpoints in `crates/mozaga-consensus/checkpoints/mainnet.txt` and `testnet.txt`.
  - Today: `min_chain_work = 0` and no checkpoints, which is correct only before launch.
    With 0, a new node syncs history below the window without proofs from any chain an
    eclipsing peer serves, however little work it has.
  - Set: `min_chain_work` to the `total_work` of a main-chain block a few weeks below the
    tip at release time. Checkpoints every 2,000 blocks down to at least that depth, so
    that header sync skips proof of work for all of it (assume-valid). Get both from
    three or more independently operated nodes (remote ones through SSH tunnels):
    `scripts/release-checkpoints.sh --node 127.0.0.1:8545 --key-file <key> --node … --key-file …`
    reads every node at the lowest tip among them
    (`mozaga-wallet checkpoints --tip <h> --below-tip 20000 --min-chain-work`), refuses
    if any output differs, and edits no files. Append only the new checkpoint lines to
    `checkpoints/mainnet.txt`, put the `min_chain_work:` line in `ChainParams::mainnet()`,
    and have reviewers check both against their own nodes.
  - Check: `make release-check` (the `release-check` CI job on `v*` tags) runs the
    ignored test `release_values_set` and fails while mainnet `min_chain_work` is 0 or
    it has no checkpoints. Expected to fail until the first release.
  - Never lower either value or change an existing checkpoint in a later release.
- [ ] **cargo-vet exemptions do not grow, and the cryptographic ones get an external audit.**
  - Where: `supply-chain/config.toml` (exemptions), `supply-chain/audits.toml` (our audits),
    imports from bytecode-alliance, google, mozilla, zcash, isrg, embark-studios, ariel-os,
    fermyon and actix.
  - Today (2026-12-09): 67 crates fully audited, 173 exempted. The 19 audits in
    `audits.toml` are small deltas read in full.
  - Exempt until an external audit covers them, because they are large or carry the
    cryptography and proof system: `p3-*`, `ml-kem`, `ml-dsa`, `slh-dsa`, `lms-signature`,
    `frodo-kem`, `classic-mceliece-rust`, `kem`, `module-lattice`, `aes`, `aes-gcm`,
    `ghash`, `polyval`, `ctr`, `cipher`, `argon2`, `blake2`, `hkdf`, `hmac`, `sha2`,
    `sha3`, `shake`, `keccak`, `tiny-keccak`, `x25519-dalek`, `curve25519-dalek`,
    `zeroize`, `redb`, `tokio`, `hyper`, `axum`, `syn`, `libc`. Do not certify these from
    a skim.
  - Set: on each dependency update run `cargo vet`; prefer an imported audit or a delta
    you actually read (`cargo vet diff --mode local`, then `cargo vet certify`) over a new
    exemption, and run `cargo vet prune` afterwards.
- [ ] **Spend AIR unchanged since the audit tag, or each change listed here.**
  - Where: `armored-poseidon/src/`, `crates/mozaga-zk/src/{air,schedule,trace,config}.rs`,
    and `crates/mozaga-zk-recursion/src/{smt_air,merge_air,chain_air,config}.rs` (freeze
    rule, `docs/AUDIT_SCOPE.md` §4.1).
  - Today: no audit tag yet, so the rule is not in force.
  - Set: `git diff <audit-tag> -- armored-poseidon/src/ crates/mozaga-zk/src/{air,schedule,trace,config}.rs crates/mozaga-zk-recursion/src/{smt_air,merge_air,chain_air,config}.rs`
    must be empty, or every change in it must be listed under Open, each with a green
    `zk-soundness` job, a regenerated `crates/mozaga-zk/formal/` (`make zk-export`),
    and a note on whether the auditors re-reviewed it.

## Done

- [x] **Regenerate `MAINNET_TREASURY_INNER` and `TESTNET_TREASURY_INNER` under Armored Poseidon.**
  Regenerated 2026-12-14 via `mozaga-keygen treasury-inner` from the existing mainnet and
  testnet treasury seed backups (`MAINNET_TREASURY_INNER` `281825ae…`,
  `TESTNET_TREASURY_INNER` `bc790963…`, alongside `DEVNET_TREASURY_INNER` `0404d8d4…`)
  in `crates/mozaga-consensus/src/params.rs`. Verified by `treasury_keys_are_distinct_and_set`
  and the legacy-prefix guards in `release_values_set`.

- [x] **Testnet maturity 5, window 20, ramp 10 and claim interval 10 (production: 60,
  20,000, 20,160 and 7,200).** Added 2026-12-09 for the automatic payout and key card
  live check on a throwaway testnet (genesis `1_796_839_000`); reverted the same day,
  restoring genesis `1_796_792_400`.

- [x] **Testnet maturity 5, window 20, ramp 10 and claim interval 10 (production: 60,
  20,000, 20,160 and 1,440).** Added 2026-12-09 for the pre-mainnet live check on a
  throwaway testnet (genesis `1_796_795_400`), keeping the testnet treasury key; reverted
  the same day, restoring genesis `1_796_792_400`.

- [x] **Treasury `inner` for mainnet and testnet: placeholder `[0x54; 48]`.** Added
  2026-12-08 with the treasury (PROTOCOL_V2 §7.6); replaced 2026-12-09 by
  `MAINNET_TREASURY_INNER` and `TESTNET_TREASURY_INNER` in
  `crates/mozaga-consensus/src/params.rs`, from two separate seeds made with
  `mozaga-keygen wallet` (subsequently regenerated under Armored Poseidon on
  2026-12-14). The test `treasury_keys_are_distinct_and_set` keeps the three networks'
  keys apart and the placeholder out. Changing either after launch is a hard fork.
- [x] **Testnet reset for the testnet treasury key.** The treasury `inner` is consensus,
  so the testnet restarts from genesis timestamp `1_796_792_400` (2026-12-09 05:00 UTC);
  old `chain.redb` and `wallet.state` files are archived as `*.pre-treasury-20261209`.
  The proof codec change of the same day keeps the bincode bytes and needs no reset.
- [x] **Testnet maturity 5, window 20, ramp 10, claim interval 10 and the public devnet
  treasury key (production: 60, 20,000, 20,160, 1,440 and the placeholder).** Added
  2026-12-09 for the economics test campaign on a throwaway testnet (genesis
  `1_796_785_800`); reverted the same day, restoring genesis `1_796_774_400`.
- [x] **Testnet reset for the economics changes.** Fixed 1 TPS block limits, the new
  emission curve with its ramp, the 10% treasury with on-demand claims (a new coinbase
  field) and the 600 s difficulty half-life are consensus-breaking, and the P2P
  protocol is version 8 (fee filter, claim requests). The testnet restarts from
  genesis timestamp `1_796_774_400` (2026-12-09 00:00 UTC); old `chain.redb` files are
  archived, and wallets rescan (wallet state version 6).

- [x] **Testnet coinbase maturity: 5 blocks (production value: 60).** Added 2026-12-05
  for end-to-end spend tests; reverted 2026-12-05 (testnet inherits mainnet's 60). The
  change is consensus-breaking, so the testnet was reset: new genesis timestamp
  `1_796_508_000` (2026-12-05 22:00 UTC), old `chain.redb` files archived, wallets
  rescanned.
- [x] **Testnet reset for the audit 1-4 consensus and protocol changes.** Transfer
  txids now commit to the proof length and the P2P protocol is version 7, so the
  testnet restarted from genesis timestamp `1_796_531_400` (2026-12-06 04:30 UTC).
- [x] **Testnet coinbase maturity 5 and history window 20 (production: 60 and 20,000).**
  Added 2026-12-06 for the audit 1-4 test campaign on a throwaway testnet (genesis
  `1_796_534_100`); reverted the same day, restoring genesis `1_796_531_400` and its
  archived chain.
- [x] **Testnet history window: 20 blocks (production value: 20,000).** Added
  2026-12-05 to exercise compact sync, pruning and the deep-reorg refusal within
  minutes; reverted 2026-12-05 (testnet inherits `HISTORY_WINDOW`).

The test `production_maturity_and_window` pins both values on mainnet and testnet.
