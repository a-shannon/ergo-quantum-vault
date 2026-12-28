# Maintainer Decision Guide: Ergo Post-Quantum Migration, Decisions P1 to P6

**Audience:** Ergo core maintainers and reviewers (`ergo`, `sigmastate-interpreter`, `sigma-rust`)
**Date:** 2026-12-20 (revised 2026-12-28)
**Status:** Unaudited pre-production reference research. No consensus change is active on mainnet or testnet. No upstream PR for `0xBA`, `0xBB` or Layer 1 has been opened ahead of these decisions.
**Reference pins:** unmodified `ergo-6.0.8.jar` (`ergo@c1a69f65`, `sigma-state 6.0.7`, mainnet epoch `#1,934,336`; recheck on `ergo-6.0.9.jar` of 2026-12-28: `docs/EVIDENCE-LOG.md`, Section 0); upstream `sigma-rust@e8689340`; local Layer 2 prototypes `sigmastate-interpreter@40212134` and `sigma-rust@13233575` (read-only deep audit, 2026-12-18); reference repository `a-shannon/ergo-quantum-vault` Waves 1-5 baseline `8abce8cdf10d` (`8abce8cdf10df52f8a4b43f1589aae29ff8853c1`; consolidated squash of PR `#16` at `d90159aa3555` plus Windows CRLF test fix `8abce8cdf10d`; `5,000` block cost fix live; fresh clone passes `node scripts/evaluate-all.mjs --quick` `6/6`; `180/180` Scala tests / `28` suites; 2026-12-20 update adds P6 Option C3 Lane 2 gate/test parity, classical P-521/`decaf448` boundary, and wallet/HSM/relay release-gate clarifications); Lean `4.24.0` (`194` named theorems + `8` projections = `202` audited entries on `main`, standard axioms only; Wave 6 adds `48`, see the Section 4 addendum).

---

## 1. The One-Screen Answer

Six decisions unblock the roadmap. One costs nothing at consensus level and can start today (P1). Four are soft-fork choices that are one-way once activated (P2, P3, P4, P6). One is a scoping decision that keeps research off the critical path (P5).

| ID | Decision | Recommendation | Fork Class | One-Way? | Gates |
| :---: | :--- | :--- | :--- | :---: | :--- |
| **P1** | Zero-fork wallet standard | EIP-0055 Rule B `"ergo-pq/v1"` (`64 B` stateless Scheme `2` Pure SLH-DSA default today) + optional Wave 5 Zero-Copy SHRINCS / `W_v2-C` once assigned an EIP-0055 scheme ID, with mandatory Leaf 1 FIPS 205 fallback (Mode J3 per P5) | Zero fork | No | External audit, Ledger smoke test, EIP-0055 scheme assignment for stateful fast-leaf vaults, and live testnet replay before production custody |
| **P2** | `ergo#2251` rent overflow fix | v4-only `var(126)` 64-bit soft fork; PR `#2438`'s block-version-gated widening stays a hard-fork item | Soft fork | Yes | Bundled with P3 activation |
| **P3** | Native Layer 2 opcodes | Option C `0xBA` + `0xBB` (`0xBB` specification-only today), SLH-DSA-SHA2-128s, cumulative `#1002`, default off with activation from a consensus-visible signal (not a node-local flag), `50,008` JIT units per one-chunk call | Soft fork | Yes | Upstream PR blockers (activation gating, Rust cost limit) closed; slow-tail hardware calibration before cost lock |
| **P4** | Layer 1 dormant break-glass registry | Rev 5 `reg01`/`regPin`/`regMiner`, planned at `46` writes/blk, jointly with or after Layer 2 | Soft fork (dormant) | Yes | P6 fixed first |
| **P5** | Layer 3 STARK scope | Privacy and amortization only, never standalone custody; Mode J3 now | None now | No | EIP-0045 Part II ZK + QROM audit |
| **P6** | Emergency arm/disarm governance | Option C3 (3 leases, 30-epoch cooldown, `<= 48.98%` duty, `75%` override; Lane 2 pin and sweep ops gated to `Permanent`) | Soft fork (inside P4) | Yes | Explicitly confirm `Permanent`-only Lane 2 gate (during provisional enforcement at `615..767/1,024`, eligible unenrolled plain P2PK holders stay on Lane 4) |

**Six-line reply (paste and edit):**

```text
P1: Approve. Rule B "ergo-pq/v1", Scheme 2 stub default; Zero-Copy SHRINCS / W_v2-C optional once assigned a scheme ID, Leaf 1 SLH-DSA mandatory (Mode J3 per P5).
P2: Approve. ergo#2251 as v4-only var(126) soft fork; PR #2438's version-gated widening only in a scheduled hard fork.
P3: Approve. Option C 0xBA+0xBB, 128s, cumulative #1002, default off via consensus-visible activation, 50,008 JIT, FIPS 205 fallback kept.
P4: Approve. Rev 5 registry at 46 writes/blk planning, joint with or after L2; Lane 3 off; pathTag=2 admitted.
P5: Approve. Layer 3 privacy/amortization only; Mode J3 for zero-fork PQ privacy today.
P6: Approve. Option C3 (615/1024 arm, 3 x 10,240-block leases, 30,720-block cooldown, 768/1024 override; Lane 2 Permanent-only).
```

### 1.1 Crosswalk to the Earlier Decision Card Numbering

An earlier decision card asked six questions under a different numbering: card P1 = parameter set, card P2 = opcode surface, card P3 = activation order (including the `ergo#2251` sub-question), card P4 = Layer 3 boundary (including Lane 3), card P5 = `pathTag = 2`, card P6 = emergency governance. This guide regroups them by fork class so each sign-off maps to one activation unit; the table below is the complete mapping and needs no other document.

| This Guide | Covers Decision Card Item(s) | Why Regrouped |
| :---: | :--- | :--- |
| P1 | (new) | The zero-fork wallet track needs its own sign-off; it has no consensus dependency |
| P2 | Card P3 (`ergo#2251` sub-question) | Separate one-way consensus rule with its own failure mode |
| P3 | Card P1 (parameter set) + Card P2 (opcode surface) | One activation unit: one soft fork admits both opcodes at one parameter set |
| P4 | Card P3 (activation order) + Card P4 (Lane 3 off) + Card P5 (`pathTag = 2`) | All are Layer 1 Rev 5 content |
| P5 | Card P4 (Layer 3 boundary) | Scope decision, no activation |
| P6 | Card P6 | Unchanged |

### 1.2 Evidence and Unit Discipline

- **Block cost units** are consensus costs returned by `CandidateGenerator` and `statefulValidity`. **JIT units** are opcode-internal charges. `1` block cost unit `= 10` JIT units (`JitCost.toBlockCost = floor(value / 10)`). The only JIT figure in this guide is the `0xBA` charge: `50,000 + 8` per `64`-byte message chunk (`50,008` JIT units `= 5,000` block cost units under `JitCost.toBlockCost` integer division `value / 10`).
- **Real block capacity** uses the full `ergo-6.0.8.jar` assembly law: `collectFees = 10,298 + 2,496 * N`, emission `14,059`, reserve `500,000`, `maxBlockCost = 8,001,091`, `maxBlockSize = 1,271,009 B`. Plain 1-in/2-out P2PK assembles at **`470` tx/blk**, not the naive `559` or `596`.
- **Evidence classes:** "assembled" = executed on the unmodified jar; "modeled" = closed-form from measured constants; "Lean" = machine-checked arithmetic (never EUF-CMA, QROM, or fork direction). Wave 4 and Wave 5 zero-fork contracts are **offline-tested and unaudited**; only the two Layer 0 micro-PoCs at `#1,935,300` and `#1,937,559` are live on mainnet.
- **Exposure baseline:** at `#1,931,740`, plain P2PK holds `77.81M ERG` (`93.02%` of non-protocol ERG) across `145,091` addresses; the top `9,922` hold `96.69%` of it.

---

## 2. P1: Zero-Fork Wallet Standard (EIP-0055 Rule B + Wave 5)

### 2.1 The Decision Question

Should Ergo standardize EIP-0055 Rule B (`"ergo-pq/v1"`) with the stateless Scheme `2` stub as the default wallet migration path, and endorse the zero-fork Wave 5 track (Zero-Copy SHRINCS, `W_v2-C` consolidation; Mode J3 privacy governed by P5) as an opt-in once it has an EIP-0055 scheme ID, with the FIPS 205 SLH-DSA Leaf 1 fallback mandatory?

### 2.2 Recommended Choice

**Approve.** Advance EIP-0055 Rule B (`ergoplatform/eips#112`, SLIP-0010 hardened, Scheme `2` = SLH-DSA-SHA2-128s at `pq/429'/account'/2'/0'/index'`), keeping the `64 B` stateless Scheme `2` Pure SLH-DSA stub as the seed-recoverable EIP-0055 default today, and endorse the Wave 5 `138 B` P2MR vault (Zero-Copy `W_1shot-C` or `W_Kshot-C` fast leaf plus **mandatory** stateless Leaf 1 SLH-DSA fallback, `W_v2-C` for consolidation, and Mode J3 for privacy governed by P5) as the high-throughput opt-in track once its fast-key derivation and descriptor receive an explicit EIP-0055 scheme ID (today those stateful fast leaves are pre-standard and not yet seed-recoverable through EIP-0055 alone). Wallet integration, testnet replay and the external audit start the day this is signed. Mainnet production custody ships once audit closure, hardware smoke testing and live testnet replay complete. Inline one-shot vaults without Leaf 1 ship only on firmware that commits atomically (Theorem 5).

### 2.3 Why This Wins

**Throughput on unmodified `ergo-6.0.8.jar` (real `CandidateGenerator`, 500k reserve):**

| Construction | Wire | Block Cost Units | tx/blk | vs. P2PK |
| :--- | ---: | ---: | ---: | ---: |
| Classical P2PK 1-in/2-out (baseline) | `253 B` | `13,406` | **`470`** | `100.0%` |
| Zero-Copy `W_1shot-C`, inline | `729 B` | `16,237` | **`399`** | `84.9%` |
| Zero-Copy `W_1shot-C`, `138 B` P2MR | `1,304 B` | `17,856` | **`367`** | `78.1%` |
| Zero-Copy `W_Kshot-C`, `h = 10` (`1,024` spends) | `1,674 B` | `18,823` | **`350`** | `74.5%` |
| Leaf 1 SLH-DSA fallback (Variant C) | `9,499 B` | `81,070` median | `89` to `90` | `18.9%` |
| Layer 0 Pure SLH-DSA (frozen template) | `9,724 B` | `103,482` median | `70` | `14.9%` |

- **Zero-Copy fixes a real SigmaState `6.0.7` defect:** `TreeBuilding` hoisting recomputed the message hash `16` times and copied vectors quadratically. The rewrite cuts `2,010` block cost units on P2MR (`19,866` to `17,856`) and the fast-reject DoS cost by `45.6%` (`3,355` to `1,824`), with **existing `528 B` keys and signatures unchanged**.
- **`W_v2-C` beats classical consolidation:** `2,520` to `2,808` PQ UTXOs/blk vs. `2,360` for classical 40-in P2PK at the 500k reserve (`3,000` vs. `2,520` at zero reserve). In the `W_v2` family one SLH-DSA signature sweeps `260` HD addresses under `1M` cost.
- **Mode J3 is `O(k)` CoinJoin with no explicit per-input permutation metadata** (unlinkability also assumes equal-denomination outputs and no linking change outputs). The affine models `wire(k) = 152 + 782k` B and `cost(k) = 10,300 + 7,151k` block cost units (`Wave5Theorems.lean` lines 237-249) give `467,964` at `k = 64` and `904,175` at `k = 125`; the measured examples are `467,957` and `904,168`. The wire model is exact at `k = 125` and `126` in the sample; at `k = 683` the measured `534,261 B` exceeds it by `3 B`. Lean `j3LinearLimits` proves the model satisfies `wire(k) <= 98,304` iff `k <= 125`. At `k = 64` J3 measures `467,957` vs. `1,166,288` for Mode J1 (`-59.9%`); `960` to `1,000` participants/blk at the 500k reserve, `1,056` at zero reserve, across separate joins.
- **Hardware signing under `4 KB` RAM (Split-R\*):** `321` device hashes vs. `7,666.86` expected grind trials (`23.88x`; `353` to `354` with PRF derivations), one-round failure `< 2^-24`.
- **Fallback cost is bounded and measured:** one Leaf 1 fallback lowers the baseline P2MR block maximum from `334` to `331`.
- **Cross-runtime parity:** `278/278` JVM vs. `sigma-rust` replays across waves (Wave 5: `103/103` + `186/186` jar gates, `57/57` + `53/53` `sigma-rust`), supplying the `3`-byte `var(7) = d10100` (`Coll[Byte]`-encoded `0e03d10100`) filler only on inputs whose script contains an unused `DeserializeContext(7)` branch (for `sigma-rust`'s eager `DeserializeContext` substitution; each J3 input in the retained pair carries only its `596`-byte `var(0)` witness).
- **Storage-rent safety is designed in:** followers enforce `(HEIGHT - c0) < 1,051,200` (Lean `j3RentBoundary`), closing the expired-leader `var(127)` bypass. Durable boxes must reserve the two actual rent charges plus the final dust floor, `F*s0 + F*s1 + m*s2` with `F = 2,500,000` and `m = minValuePerByte`, where `s0`, `s1`, `s2` are the serialized sizes at creation, after the first claim and after the second; each intermediate output must also meet its own floor. The node accepts equality at the dust floor, so this is an inclusive minimum and any extra nanoERG is wallet margin. A box created below height `2^21 = 2,097,152` has `s1 = s2 = s0 + 1` (one more VLQ height byte), giving `(2F + m) * s0 + (F + m)` (`5,902,925,160` nanoERG for a `1,180 B` box at `m = 360`). A box created at or above `2^21` has `s0 = s1 = s2` while value and index widths are unchanged, giving `(2F + m) * s0`; the same template is one byte larger there (for example a fresh `108 B` stub needs `540,038,880`). See the Appendix for re-serialization caveats.
- **Explicit wallet trade-offs:** Rule B uses SLIP-0010 hardened derivation, so classical account xpubs cannot derive PQ watch-only addresses (watch-only discovery requires authenticated descriptors and pre-provisioned public material); compact fast leaves (`W_1shot-C`, `W_Kshot-C`) are stateful while Leaf 1 stays stateless; and group-based Sigma protocols (`ProveDHTuple`) remain separate from ERG custody (see Turnstile Appendix B).

### 2.4 Rejected Alternatives and Exact Failure Modes

| Alternative | Exact Failure Mode |
| :--- | :--- |
| Stateless-only Layer 0 Pure SLH-DSA, without the Wave 5 track | `70` tx/blk, `14.9%` of P2PK; Zero-Copy P2MR carries `5.2x` more (`367 / 70`) |
| Inline one-shot vault without Leaf 1 on ordinary firmware | Theorem 5: power loss between the consumed-bit commit and signature delivery burns the only leaf; funds are unrecoverable |
| Stateful multi-device signing without a single synchronized authority | Two unsynchronized authorities collide at leaf `0` immediately (one-time key reuse); one serialized authority showed `0` double allocations over `128` concurrent pairs |
| Mode J1 for privacy | Quadratic hashing; `k_max = 58`; `k = 64` costs `1,166,288`, above the `1M` `application.conf` cost limit |
| Mode J2 for privacy | Publishes each participant's `(outputIndex, propHash)`: the full permutation is public; it is a batching benchmark, not privacy |
| Plain `M = 40` `W_v2` without the Zero-Copy anchor | Ties classical at `2,360` UTXOs/blk instead of `2,520` |
| Wait for native opcodes before any wallet action | Soft-fork activation needs `32,768` voting blocks plus `32,768` activation blocks (`65,536` blocks, about `91.0` expected days) after release, while `93.02%` of non-protocol ERG stays exposed |
| Intermediate classical curve (P-521 or `decaf448`) for ERG custody | Not post-quantum (Shor breaks both in polynomial time; Roetteler 2017 formulas give `~2.0x` qubits / `~8.9x` Toffoli for P-521 vs. `secp256k1`); requires a soft fork, new costing and a second migration on `93.02%` key-exposed ERG; shipping HSMs expose ECDSA rather than Schnorr-style Sigma proofs, and RFC 9591 specifies no FROST suite for either curve (evaluate separately for classical group protocols only; see Turnstile Appendix B) |
| Per-scheme seeds or ad hoc derivation | Every new primitive forces a seed migration; Rule B adds a `schemeId` under one BIP39 seed |

### 2.5 Reversibility, Blast Radius, and Cost of Deferral

- **Reversibility:** zero consensus change. Fully reversible per wallet: move funds via Leaf 1 or a new Rule B `schemeId`.
- **Blast radius:** only wallets that adopt before the audit closes. No node, miner or contract outside the wallet is affected.
- **If deferred:** nothing breaks at protocol level, but the proactive window goes unused (top `9,922` addresses migrate in `7.07` to `33.10` h at `10%` block share), and wallets invent incompatible derivations.

### 2.6 Sign-Off Box and Day-1 Execution Sequence

| P1 | `[ ]` Approve | `[ ]` Approve with Modification: __________ | `[ ]` Defer |
| :--- | :---: | :---: | :---: |

1. Advance EIP-0055 Rule B (`eips#112`) to merge with `"ergo-pq/v1"` (stateless Scheme `2` `64 B` stub as the seed-recoverable default) and allocate an EIP-0055 scheme ID for Wave 5 stateful fast-leaf vaults before wallet rollout.
2. Commission the external audit: FIPS 205 to ErgoScript mapping (Scheme `2` stub and Leaf 1 Variant C), Zero-Copy `WOTS+C`, `W_Kshot-C` counter discipline, `W_v2-C`, Mode J3 liveness (if endorsed under P5), Split-R\* and crash atomicity.
3. Run the physical Ledger Bolos smoke test: `os_derive_bip32_with_seed_no_throw(HDW_ED25519_SLIP10, "ergo-pq/v1", 429'/...)`.
4. Publish the wallet operational rules: supply the `var(7) = d10100` (`0e03d10100`) filler only when an input script contains an unused `DeserializeContext(7)` branch (J3 inputs carry only `var(0)`); never chain unconfirmed non-Schnorr `tx.id`s (and note Hybrid Mode 0 remains `M1`-malleable if `classicalPk` is compromised); enforce the rent floor above; keep `W_v2` Mode 10 salt `s_C` strictly inside the signing boundary with fresh-root rollover after any spend; deliver multi-method signatures atomically (preserving Mode 0 PQ-before-classical order); persist `(leafIdx, spendDigest, R_dev, ctr)` atomically on inline one-shot firmware and fail over to Leaf 1 on two-leaf wrappers whenever restore or snapshot state is ambiguous (`Split-R*` assumes an honest signer against an untrusted host).
5. Replay the Wave 5 contracts live on testnet (today they are offline-only), optionally followed by a small mainnet micro-PoC.
6. Release production custody in wallets once the external audit (Step 2), hardware smoke test (Step 3), and live testnet replay (Step 5) close. Wave 5 vaults also need their EIP-0055 scheme ID (Step 1).

---

## 3. P2: `ergo#2251` as a v4-Only `var(126)` Soft Fork

### 3.1 The Decision Question

Do we fix the signed 32-bit storage-rent overflow through the block-version-gated 64-bit widening in draft PR `#2438` (a hard fork at the gated version), or by enforcing a 64-bit check on a new `var(126)` path for `ErgoTree v4` only (a soft fork)?

### 3.2 Recommended Choice

**Ship the v4-only `var(126)` 64-bit rent check as a soft fork in the same activation as the cumulative Layer 2 `#1002` change (P3).** `var(126)` is a context-extension index, not an entry in the `#1002` opcode list. Gate `sigma-rust`'s `u64` path by version so it matches the jar. Draft PR `#2438` already keeps the historical wrapped arithmetic below block version 5 and handles EIP-27 re-emission debt and token preservation; it is a hard-fork item. EIP-0048 (proposal `eips#105` at `74d03abf`) separately calls for a fixed-height hard fork, so the open question for the PR is how its block-version gate aligns with that height and how entries skipped before activation are handled. Its rebase onto `v6.0.8` must also cover fee selection at `StorageRentClaimBuilder.scala:141` and the `onPermanentlySkipped` eviction at `CandidateGenerator.scala:719-732`.

### 3.3 Why This Wins

- **Theorem A:** `ErgoInterpreter.checkExpiredBox` computes `storageFeeFactor * box.bytes.length` in signed 32-bit `Int`. At `f = 1,250,000` the last exact product is `1,717 B`; `1,718 B` wraps to `-2,147,467,296`. At the `2,500,000` ceiling the cliff is `858 / 859 B`.
- **Widening relaxes acceptance, so it is a hard fork:** `200,000` seeded predicate comparisons give **`0` old-only valid and `45,209` new-only valid**. Rule `119` (`txScriptValidation`) has `mayBeDisabled = false`, so no rule switch can hide the relaxation. The monotonicity argument covers the isolated fee change with the rest of the predicate held fixed. PR `#2438`'s block-version-5 gate is the right shape for this; only its activation source remains to align.
- **The `var(126)` path restricts acceptance, so it is a soft fork:** `41/41` checks on one `104 B` v4 script, with `var(126)` and `var(127)` exercised separately. A `2,071 B` v4 box claimed via `var(126)` at `blockVersion = 5` under `#1002 ChangedRule([0xBA])` is accepted unchecked by unmodified `6.0.8` (`13,008` block cost units) and rejected without the rule change; a `var(126)` claim underpaid by `1 ERG` is also accepted unchecked, so adding the check only removes acceptances. The upgraded interpreter itself was not executed.
- **A JVM vs. Rust disagreement exists in source today:** `sigma-rust` `storage_rent.rs:52-53` multiplies in ungated `u64`. The `200,000` comparisons ran on the JVM only; no wallet was observed broadcasting a rejected claim.
- **The VLQ floor makes the "pack small" alternative brittle:** an `858 B` box created below `2^21 = 2,097,152` becomes `859 B` on recreation at or above it and crosses the ceiling cliff. Height `2,097,152` is `156,952` blocks (about `218` expected days) after `#1,940,200`.
- **Scope limit:** the probe certifies carriage on the tested v4 tree only. It cannot repair existing `v0..v3` boxes.

### 3.4 Rejected Alternatives and Exact Failure Modes

| Alternative | Exact Failure Mode |
| :--- | :--- |
| Version-gated 64-bit widening (PR `#2438` as drafted, block version 5 gate) | Hard fork at the gated version: `45,209` of `200,000` predicate comparisons widen acceptance. Its block-version gate and EIP-0048's fixed height are different activation mechanisms that must be aligned, and the draft predates the `6.0.8` claim-builder fee selection and `onPermanentlySkipped` eviction sites |
| Pack every Layer 1 destination `<= 858 B` | Holds at the ceiling only for boxes created at or after `2^21`; pre-`2^21` boxes need `<= 857 B`; caps chunk design; leaves the Rust divergence |
| Do nothing | Boxes above `1,717 B` already carry wrapped fees (a `2,071 B` box needs an exact `1,706,217,296` nanoERG top-up); `sigma-rust` wallets can build rent claims the node rejects |
| Gate on numeric tree version alone | A version bump alone would admit the rule; it must be gated by a deployment flag |

### 3.5 Reversibility, Blast Radius, and Cost of Deferral

- **Reversibility:** one-way. Relaxing a soft-fork rule later is itself a hard fork.
- **Blast radius:** v4 boxes only. Legacy boxes and existing rent claims are unchanged.
- **If deferred:** Layer 1 and any large v4 design must pack `<= 858 B` (`<= 857 B` pre-`2^21`), and `sigma-rust`'s ungated `u64` path remains capable of building rent claims that `ergo-6.0.8` rejects (as noted in Section 3.3, the `200,000` comparisons were JVM predicate tests rather than observed Rust wallet rejections).

### 3.6 Sign-Off Box and Day-1 Execution Sequence

| P2 | `[ ]` Approve | `[ ]` Approve with Modification: __________ | `[ ]` Defer |
| :--- | :---: | :---: | :---: |

1. Post the Theorem A evidence on `ergo#2251`; credit PR `#2438`'s existing block-version-5 gate and EIP-0048's hard-fork analysis, and ask how the gate will align with the fixed height.
2. Add the normative `var(126)` clause to the Layer 2 EIP so it activates with P3.
3. `sigma-rust` PR: gate the `u64` path by activation; add fixtures for `1,717 / 1,718`, `858 / 859`, and the `2,071 B` exact top-up.
4. If the hard-fork track is kept, rebase PR `#2438` onto `v6.0.8` covering fee selection at `StorageRentClaimBuilder.scala:141`, the `onPermanentlySkipped` eviction at `CandidateGenerator.scala:719-732` (keeping the re-emission-token skip as a separate policy), align its gate with the scheduled hard-fork height, and place it in that hard fork.
5. Update `StorageRentClaimBuilder.scala:111` so miner rent claims can target a PQ destination.

---

## 4. P3: Native Layer 2 Option C (`0xBA` + `0xBB`)

### 4.1 The Decision Question

Should Ergo adopt Option C, `0xBA` `verifySlhDsaSha2_128s` plus expression-only `0xBB` `ProveSlhDsa(pk)`, at SLH-DSA-SHA2-128s, through a cumulative `#1002` soft fork that is disabled by default, activated by a consensus-visible signal, and priced at `50,008` JIT units per one-chunk call?

### 4.2 Recommended Choice

**Approve Option C at SLH-DSA-SHA2-128s** (FIPS 205 Category 1, `32 B` public key, `7,856 B` signature; `8,106 B` 1-in/2-out projected in the Layer 2 draft). Disabled by default, with parse and evaluation gating derived from one consensus-visible activation signal (a dedicated activated version, or a voted `SigmaValidationSettings` rule read from the validation context), never from a node-local flag; the prototypes' `layer2SlhDsaEnabled` must default to `false` until that plumbing replaces it. `0xBA` charge `50,000 + 8` JIT units per `64`-byte chunk (`50,008` JIT `= 5,000` block cost units; `18,036` block cost units whole-transaction, projected in the Layer 2 draft). `0xBB` lives in expression position only and still has to be implemented. Keep the finalized FIPS 205 `8,106 B` fallback; do not wait for a smaller pre-standard scheme.

### 4.3 Why This Wins

- **Theorem 2 (fallback-size invariance):** with every fallback costing `18,036` block cost units and the native `0xBA` fallback, shrinking the fallback from `8,106 B` to a hypothetical `3,020 B` or `3,004 B` adds **zero** tx/blk up to these exact cutoffs (Lean `zeroCopyFallbackParity`, `zeroForkFallbackParity`, `nativeFallbackParity`):

| Fast-Path Regime | Cutoff `f*`, `N*` | Fallback Share | First Loss |
| :--- | :--- | ---: | :--- |
| Zero-Copy P2MR (`1,304 B`, `17,856`) | `116`, `366` | `58/183 = 31.69%` | `f = 117`: `364` vs `366` |
| Baseline P2MR (`1,365 B`, `19,866`) | `118`, `344` | `59/172 = 34.30%` | `f = 119`: `343` vs `344` |
| Modeled native UXMSS (`814 B`, `16,636`) | `131`, `381` | `131/381 = 34.38%` | `f = 132`: `378` vs `381` |

  Fallbacks are rare recovery events, so a compact scheme buys nothing across the realistic operating range.
- **Cross-implementation agreement:** `11,130` paired Scala/Rust cases across `7` categories on the existing `0xBA` prototype surfaces, **`0` classified discrepancies** (Category 6 pins the cost function across `1,008` triples). `0xBB` is not implemented and not covered.
- **Capacity (projected in the Layer 2 draft):** `156` tx/blk (size-bound) vs. `89` to `90` for the zero-fork Leaf 1 and `70` for Layer 0 Pure.
- **Batch custody fixes the relay wall:** only `12` single `104 B` inputs fit under `98,304 B` (the `13`th exceeds it, so `40` single-witness inputs need at least `4` transactions). The `277 B` batch template carries `40` inputs in a measured `9,643 B` transaction built with a placeholder fee output (`-96.95%` vs. `315,890 B`, `7,722` script block cost units). With a canonical fee output the modeled baseline is `9,745 B`; the specification-only `74 B` `0xBB` batch is modeled at `9,419 B`, which is `326 B` below that canonical-fee baseline (not below the `9,643 B` measurement).
- **`0xBB` is specified to close `M1` for new spends:** the `28/28` checks reproduce the three context-extension `tx.id` malleability vectors plus junk `proofBytes` on existing `6.0.8` behavior. They demonstrate the problem, not its closure. The specified closure (sign `blake2b256(messageToSign)` under a non-empty FIPS 205 context, exact canonical proof length, empty proof on v4+ `TrueProp`) needs its own acceptance test once `0xBB` is implemented. Existing non-Schnorr outputs would not inherit it.
- **Soft-fork carriage is verified, and so is the trap:** of the `118/118` checks, `12` are the expected parse failures. They show that an unknown `0xBB` opcode byte in a sized v4 expression is carried under `#1002`, while in any `SigmaProp` data constant it is rejected at parse time on `6.0.8` with an untyped `MatchError: -69` (harness-observed; node-crash and peer-penalty behaviour not tested).
- **Deep audit of the local prototypes (read-only source review of `sigmastate-interpreter@40212134` and `sigma-rust@13233575`, 2026-12-18):**
  - **`0xBB` (`ProveSlhDsa`) is specification-only.** It does not exist yet in either local prototype: no `SigmaBoolean` variant, opcode definition or serializer, and `0xBB` parses as an unknown opcode. Every `0xBB` figure in this guide (`37 B` / `74 B` scripts, `M1` closure, carriage) is a specification or unknown-opcode carriage result, not an implementation result.
  - **`0xBA` is sound and matched.** FIPS 205 `SLH-DSA-SHA2-128s` parameters, pure encoding, `H_msg`, FORS, WOTS+ and hypertree traversal are byte-for-byte identical between Scala and Rust on every point checked (no input found on which they return different booleans; `11,130`-case parity, `0` discrepancies). The `50,000 + 8 * ceil(max(len, 1) / 64)` JIT formula (`50,008` for one chunk) is identical and charged before any length check or hashing in both.
  - **Tracked upstream PR blockers.** (C1) `layer2SlhDsaEnabled` defaults to `true` on every default constructor, the Scala thread default and the Rust reader and `make_context` paths, so activating v4 for Layer 1 or EIP-0045 would silently enable `0xBA`. (C2) The gate is a local boolean, not on-chain consensus state: toggling evaluation on after v4 activation can widen acceptance where the old validation settings reject the opcode (a hard fork against nodes left at `false`), whereas where rule `#1002` already accepts the unknown opcode unchecked, enabling evaluation can narrow acceptance instead; v0..v3 rejection must also precede any flag-dependent unknown-opcode path. (I1) The Rust interpreter accumulates but never enforces a cost limit, and it re-evaluates the whole script after an error (double evaluation). Also before review: `MaxSupportedScriptVersion = 4` tied to the full v4 feature set, Rust soft-fork handling of future tree versions, Scala/Rust memo-key equivalence, a fixed JVM SHA-256 engine instead of timing-based selection, and `pub(crate)` for Rust internal verifier APIs.

### 4.4 Rejected Alternatives and Exact Failure Modes

| Alternative | Exact Failure Mode |
| :--- | :--- |
| `0xBA` only | `104 B` / `277 B` scripts work but keep all `3` `M1` `tx.id` malleability vectors for every PQ spend |
| `SGlobal.11` method | Blocked as a drop-in soft fork on `6.0.8`: missing `#1016` and the `(1,1)` / `(4,4)` parser split |
| `192s` / `256s` parameter sets | `16,224 B` (`~77` tx/blk) / `29,792 B` (`~42` tx/blk): `2.1x` to `3.8x` wire, `~2x` to `3x` cost, new `schemeId` and recalibration |
| Custom unstandardized compact fallback (`2,754 B`) | Zero capacity gain below `31.69%` to `34.38%` fallback share (Theorem 2); not FIPS-finalized; separate audit burden |
| `0xBB` serialized as `SigmaProp` data | Parse-time rejection (untyped `MatchError: -69`) on unupgraded `6.0.8` nodes: a block containing it splits the chain; no `#1002` rule can soften a parse-time exception |
| Default-on, or gated by tree version | Wallets could emit `0xBA` trees for undeployed networks; activating v4 for Layer 1 or EIP-0045 would silently enable `0xBA` (audit finding C1) |
| Gate on a node-local flag (the prototype design) | Turning evaluation on after activation splits uncoordinated nodes: where the old settings reject the opcode it widens acceptance (a hard fork against `false` nodes), whereas where `#1002` already accepts the unknown opcode unchecked it narrows acceptance instead (audit finding C2) |
| Lock costs before slow-tail calibration | An over-priced constant cannot be corrected by soft fork: decreasing the charge can relax the cost constraint. An under-priced constant can be corrected by soft fork, because increasing the charge tightens the constraint, but it leaves a DoS window until that fork activates |

### 4.5 Reversibility, Blast Radius, and Cost of Deferral

- **Reversibility:** one-way soft fork. Cost constants lock at activation; a later increase is soft-fork safe, a later decrease is not. That asymmetry is why slow-hardware calibration precedes the cost lock.
- **Blast radius:** new v4 outputs only. Legacy scripts are untouched.
- **If deferred:** the default zero-fork stateless path stays the Layer 0 Pure Scheme `2` stub (`9,724 B`, `103,482` median block cost units, `70` tx/blk; the Leaf 1 fallback of the optional Wave 5 track reaches `89` to `90` tx/blk at `9,499 B` and `81,070` median block cost units, and the staged Wave 6 unrolled path `100` to `101` tx/blk), and `M1` malleability persists for every non-Schnorr spend.

### 4.6 Sign-Off Box and Day-1 Execution Sequence

| P3 | `[ ]` Approve | `[ ]` Approve with Modification: __________ | `[ ]` Defer |
| :--- | :---: | :---: | :---: |

1. Close the audit blockers on the `sigmastate-interpreter` branch (`40212134`): flip every `layer2SlhDsaEnabled` default from `true` to `false`, derive parse and eval gating from the consensus-visible activation signal carried in `ErgoLikeContext` / `validationSettings`, drop the thread-local carrier, and split the work into small PRs before opening the draft.
2. Mirror the fixes on `sigma-rust` (`13233575`): `false` on every reader constructor, trait default and `make_context`; activation from `ErgoStateContext`; cost-limit enforcement before verification (or `0xBA` disabled until JIT costing exists); no double evaluation on error.
3. Build the normative `0xBB` interpreter from the specification (digest, non-empty context, exact proof length, empty-proof rule), enforce the compiler/wallet ban on `0xBB` in `SigmaProp` constants, and confirm PKCS#11 v3.2 (`CKM_SLH_DSA` with optional `CK_SIGN_ADDITIONAL_CONTEXT`) non-empty context support on target custody HSMs before freezing `0xBB`.
4. Run full upstream CI on both branches.
5. Hardware calibration before locking cost constants: run `sbt benchSlhDsa` (forked JVM) on Raspberry Pi 4 (Cortex-A72, no ARMv8 SHA2) and an x86-64 CPU without SHA-NI, plus separate Scala.js and ARM64 `sigma-rust` verification benchmarks. Lock the cost constants only after these.
6. Multi-node DevNet under cumulative `#1002 ChangedRule([0xBA, 0xBB])` plus the P2 `var(126)` rule.
7. External consensus audit, EIP finalization, release, then the soft-fork vote.

> **Wave 6 Addendum (offline-tested, unaudited; isolated post-Wave-5 research beyond Waves 1-5 baseline `8abce8cdf10d`; staged for a later PR once `main` has been reviewed).** All figures on unmodified `ergo-6.0.8.jar` (real `CandidateGenerator`, epoch `#1,934,336`, `500k` reserve unless noted) with upstream `sigma-rust@e8689340` parity. None changes a P1 to P6 recommendation; they strengthen P1 and lower the cost of deferring P3.
> - **Zero-fork few-time stateless `FORS+C` vaults:** `316` to `382` tx/blk (`316` in the `135 B` 3-leaf P2MR SHRINCS-v2 vault, size-bound; `322` behind a `64 B` stub; `382` inline P2S) for unsynchronized devices with no counter coordination. Modeled forgery exponents: `133` bits at `q = 4` signatures (`MultiDev-4x`, `k = 13`, `2,512 B` signature; `> 128` bits through `q <= 5`) and `128` bits at `q = 8` (`Heavy-8x`, `k = 14`, Lean checked). Practical security stays capped by the `128`-bit `n = 16 B` hash ceiling; these exponents are not a NIST Category 1 proof. The `135 B` 3-leaf P2MR (`178 B` resting box, `3 B` below the `138 B` 2-leaf stub) carries Zero-Copy `W_1shot-C` (`367` tx/blk at `500k` / `392` at zero reserve), `FORS+C` (`316`) and FIPS 205 SLH-DSA (`100`) leaves on one UTXO. `135/135` jar checks (`+ 112/112` live NIST ACVP), `59/59` `sigma-rust` matches.
> - **Zero-copy unrolled FIPS 205 `SLH-DSA-SHA2-128s`:** breaks `100` tx/blk (`100` bySize / `101` byExecutionCost at `500k` reserve, `107` at zero reserve; Wave 4 Leaf 1 was `89` to `90`) by cutting mean 2-leaf P2MR cost `11.80%` versus Wave 4 (`80,955` to `71,402` block cost units; `71,993` `CandidateGenerator` pool median / `72,006` packed `bySize` mean on the `11,137 B` 3-leaf Leaf 2 path), while verifying the same unmodified `32 B` public keys and `7,856 B` signatures byte-for-byte (agreement on every tested FIPS 205 case). This narrows the zero-fork gap to native `0xBA` (`156` tx/blk, projected) but closes neither `M1` nor the relay wall, so P3 stands.
> - **`PQ-Singleton-C` DeFi singletons:** a `151 B` constant-free P2MR router gives a `310 B` AMM resting box (`44.4%` and `56.6%` smaller than hardened classical `1-of-1` `558 B` and `3-of-5` `714 B` EC-admin singletons; `0 B` EC material at rest), a `+5.38%` / `+5.35%` swap cost (`17,799` vs `16,890` / `16,895` block cost units; `368` vs `385` tx/blk aggregate across `412` independent PQ pools vs `430` pools per classical profile at `500k` reserve, `393` vs `411` at zero reserve), a permissionless storage-rent keep-alive path (`age >= 100,000` blocks, zero ERG drain; a funded singleton survives two statutory rent cycles on the jar), and `3-of-5` / `6-of-10` Zero-Copy SHRINCS (XMSS) governance with a `3-of-5` FIPS 205 recovery leaf. `110/110` jar checks, `59/59` `sigma-rust` matches.
> - **Lean `4.24.0`:** `48` new machine-checked theorems (grinding dominance, exact `FORS+C` intervals, two-cycle rent funding, singleton invariants, Merkle multiproof bounds), for `250` audited entries total across Waves 2/4/5/6 (`202` on Waves 1-5 baseline `8abce8cdf10d`).

---

## 5. P4: Layer 1 Dormant Break-Glass Registry (Rev 5)

### 5.1 The Decision Question

Should Ergo pre-position the Rev 5 dormant registry (`reg01`, `regPin`, `regMiner`), sized to measured AVL+ proof limits and activated jointly with or after Layer 2?

### 5.2 Recommended Choice

**Approve, with these parameters:** plan enrollment at the measured **`46` writes/blk** full-census ceiling (`11` writes/blk at a `25%` registry share), never the nominal `64`; block producers measure exact proof bytes per candidate set; activate **jointly with or after** Layer 2; keep Lane 3 (STARK seed turnstile) disabled until EIP-0045 Part II; admit `pathTag = 2` (2019 pre-EIP-3 wallets) for that future Lane 3; protect `720`-block miner rewards by `0x04` pre-binding in `regMiner`; pre-allocate disjoint opcodes `0xB9` (Layer 3), `0xBA` and `0xBB` (Layer 2) with cumulative `#1002` preserving prior admissions; governance per P6.

### 5.3 Why This Wins

| Measurement (`ergo-6.0.8.jar` `BatchAVLProver`, `13,872/13,872` proofs) | Value |
| :--- | :--- |
| First `64`-write batch breaching the `24,576 B` Layer 1 cap | `13,520` entries |
| Framed bytes for `64` writes at `145,091` entries | `32,916 B`, above even the `32,768 B` total Extension cap |
| `W_max` at `145,091` entries | `46` (`45..48`) with `0` rent markers; `31` at `1,000` markers; `24` at `26,560` markers |
| Enroll all `145,091` at `25%` share (`11`/blk) | `13,191` blocks = **`18.32` expected days** |
| Same at the nominal `16`/blk (rejected basis) | `9,069` blocks = `12.60` days (optimistic, unattainable at depth) |
| Worst case at `24` with markers (`6`/blk at `25%`) | `24,182` blocks = about `33.6` days (derived) |
| Top `9,922` addresses at `11`/blk | `902` blocks, about `1.25` days |

- **Why dormant pre-positioning matters:** one `18`-input transaction sweeps `14.06M ERG` in one block. Parameter voting cannot add emergency capacity: doubling `maxBlockCost` needs `70` approved increases, at least `71,680` blocks (`99.56` days) (Proposition 1).
- **Miner rewards are protected without a hard fork:** replacing `rewardOutputScript(720, pk)` (`54 B`, embedded in `feeProposition`, `emissionBoxProp`, re-emission) is a hard fork, but `0x04 || H(pk)` binding plus closed Section 4.1 enforcement is a soft fork, and miners can already rotate `minerPk` per block because Autolykos v2 does not hash it into the hit.
- **Order matters:** Layer 2 supplies the `37 B` / `104 B` PQ destination for tokens. Layer 1 first would require auditing a new `TokenVaultDepositBox` or adopting an audited `ergo-slhdsa-pure-v1` destination (Rev 5 Section 2.1).
- **Unenrolled boxes have a slow last resort:** the Lane 4 drip releases up to `100 ERG` per eligible plain P2PK box per `725`-block age predicate (about `28.2` years for a single `1M ERG` box, `10,230` periods under the model's `725`-block interval; `W = 5` freshness can allow `720` actual blocks between successive drips), with tokens frozen (exact first-period allowances require fixed-block per-box eligibility, age, token, and rent-floor inventory rather than address-level census totals). Pre-migration beats any reactive path.

### 5.4 Rejected Alternatives and Exact Failure Modes

| Alternative | Exact Failure Mode |
| :--- | :--- |
| Plan on the nominal `W_block = 64` | Breaches `24,576 B` at `13,520` entries; at full census needs `32,916 B` (over the `32,768 B` Extension cap) |
| Layer 1 before Layer 2 | Token destination gap; requires auditing a new `TokenVaultDepositBox` or an audited `ergo-slhdsa-pure-v1` destination, plus the same `ergo#2251` gate |
| Raise `maxBlockCost` by voting during a crisis | `70` epochs, `>= 71,680` blocks (`99.56` days) to double |
| Enable Lane 3 on the current public-integrity STARK | Unblinded proofs (`~244` to `293 KiB`) risk BIP39 seed leakage; no QROM audit |
| Omit `pathTag = 2` | 2019 `usePreEip3Derivation = true` wallets depend on peacetime enrollment or the Lane 4 drip |
| No Layer 1 at all | `145,091` exposed P2PK addresses (`77.81M ERG`) leave only a reactive hard fork or loss after Q-Day |
| Replace the miner-reward template | Hard fork: every block's fee and emission spends fail on `6.0.8` |

### 5.5 Reversibility, Blast Radius, and Cost of Deferral

- **Reversibility:** one-way soft fork, but dormant: zero effect on any spend until armed under P6.
- **Blast radius when armed:** legacy EC spends of unenrolled outputs are restricted to the break-glass lanes.
- **If deferred:** after a decision, activation still needs `65,536` blocks (about `91.0` expected days) plus `18.32` days of enrollment at `25%`. A late start compresses that into the threat window.

### 5.6 Sign-Off Box and Day-1 Execution Sequence

| P4 | `[ ]` Approve | `[ ]` Approve with Modification: __________ | `[ ]` Defer |
| :--- | :---: | :---: | :---: |

1. Amend Rev 5: planning ceiling `46` (not `64`), five-step proof-byte measurement, joint-or-after activation, P6 Option C3 (`Permanent`-only Lane 2 gate).
2. Reserve `0xB9`, `0xBA`, `0xBB` in the EIP registry with cumulative `#1002` semantics.
3. Implement the registry in the full node, including P2P relay retaining full `(tx.id, witnessHash)` keys for negative caching alongside first-valid-wins per `tx.id` and per-peer rate limits on distinct witness variants offered per `tx.id`.
4. Pin `pathTag = 2` vectors (`sigmastate@baa61031`, `ergo@c1a69f65`) for future Lane 3.
5. Verify `0x01` sentinel P2S address display on Ledger before enabling hardware enrollment.
6. DevNet with a `145,091`-entry `reg01`, then the consensus audit.

---

## 6. P5: Layer 3 STARK Strictly Decoupled; Mode J3 for Privacy Now

### 6.1 The Decision Question

Should Layer 3 (EIP-0045, `0xB9`) stay strictly a privacy and amortization layer, never standalone custody and never a dependency of Layers 0 to 2, with Mode J3 as the immediate zero-fork PQ privacy tool?

### 6.2 Recommended Choice

**Approve.** Layer 3 never blocks Layers 0, 1 or 2. It activates as its own cumulative `#1002` soft fork with an empty Gen-1 profile registry, and Lane 3 unlocks only after a Private-Witness ZK and QROM-audited EIP-0045 Part II profile. Custody stays on FIPS 205 SLH-DSA. Wallets offer Mode J3 `O(k)` ZeroJoin for PQ privacy today.

### 6.3 Why This Wins

- Mode J3 runs on unmodified `6.0.8`: `k_max = 125` (`97,902 B`, `904,168` block cost units), `-59.9%` vs. J1 at `k = 64`, `960` to `1,000` participants/blk at the 500k reserve, with no per-input permutation metadata.
- The current STARK baseline is public-integrity and unblinded (`~244` to `293 KiB`): it proves integrity, not secrecy, so it cannot carry seed-derived custody.
- Examined non-interactive PQ stealth constructions fail on unmodified Sigma v6 (Observation C): sender-spend flaw on shared-secret hash-locks and failure of the naive `t' = t + A*r` trapdoor. The surviving options are pre-published one-time keys, Mode J3, or EIP-0045 Part II.
- Decoupling keeps research risk off the custody path. Layers 0 to 2 activate on their own evidence.

### 6.4 Rejected Alternatives and Exact Failure Modes

| Alternative | Exact Failure Mode |
| :--- | :--- |
| STARK as standalone custody | No QROM audit; unblinded witness risks seed leakage; soundness unaudited |
| Couple `0xB9` activation to Layer 1 or 2 | The least mature component dictates the custody timeline |
| ML-KEM-768 stealth on Sigma v6 | Sender can spend shared-secret hash-locks; naive key tweak trapdoor fails |
| Mode J1 / J2 as the privacy tool | J1: quadratic, `k_max = 58`; J2: permutation published |

### 6.5 Reversibility, Blast Radius, and Cost of Deferral

- **Reversibility:** fully reversible now (Mode J3 is zero-fork; `0xB9` is a later, separate decision).
- **Blast radius:** none at consensus today.
- **If deferred:** no harm; ambiguity about Layer 3's role invites coupling proposals that would delay P3 and P4.

### 6.6 Sign-Off Box and Day-1 Execution Sequence

| P5 | `[ ]` Approve | `[ ]` Approve with Modification: __________ | `[ ]` Defer |
| :--- | :---: | :---: | :---: |

1. Freeze the Layer 3 boundary text: privacy and amortization only.
2. Add Mode J3 to the P1 audit scope (or commission a standalone Mode J3 audit if P1 is deferred); wallets expose it as an opt-in privacy action once audited (observing the `M1` non-Schnorr `tx.id` malleability rule for zero-fork Mode J3 and other non-`0xBB` spends even after P3 `0xBB` activates).
3. Define the EIP-0045 Part II gate: Private-Witness ZK profile plus QROM audit before any Lane 3 enablement.

---

## 7. P6: Emergency Governance Option C3

### 7.1 The Decision Question

Which arm/disarm policy governs Layer 1 break-glass, given that the top two block producers held `60.84%` and `65.14%` of two consecutive `1,024`-block windows near `#1,939,760`?

### 7.2 Recommended Choice

**Adopt Option C3.** Arm or renew at `615/1,024` (`60.06%`). Provisional leases of `L = 10,240` blocks (`14.22` d), at most `B = 3` per episode (`42.67` d). Unconfirmed expiry triggers a `C = 30,720`-block (30-epoch, `42.67` d) cooldown, which then resets `leasesUsed` and `H_cutoff`. `768/1,024` (`75%`) confirms permanently from Dormant, Provisional, or Cooldown. Under C3, Lane 2 pin and sweep operations (`Pin`, `Pin-Replace`, `Pin-Clear`, and secret sweeps, where `Pin` and secret sweeps disclose `m/44'/429'` branch material) remain prohibited during `Dormant`, `Settling`, `Provisional`, and `Cooldown` and open only in `Permanent` (`768/1,024`), while blinded `Commit` and `Revoke` stay available in every phase. This prevents an arming coalition (`615` to `767` of `1,024`) from inducing `m/44'/429'` seed-branch disclosure during a reversible lease and letting Cooldown expire and reset `H_cutoff`. Trade-off: during provisional enforcement while miner support sits between `615/1,024` (`60.06%`) and `767/1,024` (`74.90%`), eligible unenrolled plain P2PK holders remain on Lane 4 (throttled ERG, tokens frozen) and ineligible unenrolled boxes remain frozen. Reject Options A, B, C1 and C2.

### 7.3 Why This Wins

- **Theorem B:** under a per-epoch confirmation tally `<= 767`, provisional duty over a full episode cycle is at most **`239/488 = 48.9754%`** (integer ratio `30,592 / 62,464`), strictly below half. Lean `p6OptionC3DutyCycle` checks this full-cycle arithmetic with a `128`-block settlement delay and one `1,024`-block grid interval. The long-run bound rests on a separate state-transition argument (the C3 machine only moves Provisional, at most `3` leases, then a full Cooldown, then Dormant or re-arm, so any long run is a concatenation of such cycles); that argument keeps the same per-epoch premise and is not part of the Lean theorem. No coalition short of `75%` can keep the chain provisionally armed most of the time.
- **Observed concentration sits exactly in the band C3 was designed for:** `615 < 623 < 625 < 665 < 666 < 667 < 768`. The observed top-two totals (`623`, `667`) can arm under C3 but cannot confirm.
- **No permanent bricking:** cooldown completion resets the lease count and `H_cutoff`, so false alarms cost time, not future capability.
- **A real Q-Day still locks in fast:** `75%` confirms permanently even during cooldown.
- **Model coverage:** `Layer1GovernanceAndHistorySpec.scala`, `15/15` tests: exhaustive `0..1,024` arm tallies for A, B, C1 and C2 plus targeted C3 boundary tests (`614/615`, `767/768`, cooldown reset and override), including `P6-6` verifying the `Permanent`-only Lane 2 operation gate (and blinded `Commit`/`Revoke` availability) across every reachable phase of `C1`, `C2` and `C3` (`Dormant`, `Settling`, `Provisional`, `Cooldown` for `C2`/`C3`, and `Permanent`).
- **Honest caveat:** the bound is per epoch, not on average. The sequence `(768, 640, 640, 640, 640)` averages exactly `65%` yet confirms in epoch one. That is intended: `768` in an epoch is the permanent-override threshold.

### 7.4 Rejected Alternatives and Exact Failure Modes

| Option | Exact Failure Mode |
| :--- | :--- |
| **A** (Rev 5 baseline: `513/1,024` arm, `> 90%` disarm, `91.0` d) | A `>= 513` coalition arms alone; withholding `>= 3,277` votes in a `32,768`-block round vetoes disarm; observed top-two concentration covers both roles |
| **B** (`768/1,024` arm, `12,288/16,384` disarm, `22.76` d) | Cannot arm without `75%`: crisis latency; once armed by others, withholding `>= 4,097` votes still vetoes disarm |
| **C1** (`615/1,024`, uncapped renewals) | Renewals never stop: provisional arming can run indefinitely (duty up to `100%`) |
| **C2** (`615/1,024`, `3`-lease cap, `leasesUsed` never resets) | Three false alarms permanently disable re-arming and freeze `H_cutoff` at the first episode |

### 7.5 Reversibility, Blast Radius, and Cost of Deferral

- **Reversibility:** one-way; the parameters ship inside the P4 soft fork.
- **Blast radius:** governs when legacy EC spends of unenrolled outputs are restricted.
- **If deferred:** P4 cannot freeze, and Rev 5 keeps Option A's arm/disarm asymmetry as written.

### 7.6 Sign-Off Box and Day-1 Execution Sequence

| P6 | `[ ]` Approve | `[ ]` Approve with Modification: __________ | `[ ]` Defer |
| :--- | :---: | :---: | :---: |

1. Replace the Rev 5 governance section with Option C3 parameters (`615`, `10,240`, `3`, `30,720`, `768`) and explicitly encode the `Permanent`-only Lane 2 operation gate (blinded `Commit`/`Revoke` always available).
2. Port the `Layer1GovernanceAndHistorySpec` state machine into the node implementation with the `15/15` boundary tests as consensus fixtures.
3. Publish the thresholds and Theorem B (including the per-epoch caveat) with the Layer 1 EIP.

---

## 8. Consolidated Day-1 Execution Sequence

Order constraints: P6 precedes the P4 freeze. P2 ships inside the P3 activation. P3 activates before or with P4. The prototype audit blockers close before the upstream draft PRs. Slow-tail calibration precedes the cost lock. External audit precedes every release.

| Step | Track | Action | Depends On | Output |
| :---: | :--- | :--- | :--- | :--- |
| 1 | P1 | Advance EIP-0055 Rule B (`eips#112`); allocate an EIP-0055 scheme ID for Wave 5 stateful fast-leaf vaults | Sign-off | Merged derivation standard and scheme ID |
| 2 | P1, P5 | Commission and close external audit of zero-fork contracts and Mode J3 (if endorsed under P5) | Sign-off | Completed audit report |
| 3 | P1 | Ledger Bolos `"ergo-pq/v1"` smoke test; live testnet replay of Wave 5 (optional small mainnet micro-PoC) | Step 1 | Hardware and live-network evidence |
| 4 | P3, P2 | Close the prototype audit blockers, then upstream draft PRs: `sigmastate-interpreter` (`40212134`, default off, consensus-visible activation) and `sigma-rust` (`13233575`, cost limit enforced, version-gated `u64`) | Sign-off | Public upstream PRs |
| 5 | P3 | JVM calibration (`sbt benchSlhDsa` on Pi 4, non-SHA-NI x86-64) plus separate Scala.js and ARM64 `sigma-rust` benchmarks | Step 4 | Locked `0xBA` cost constants |
| 6 | P6, P4 | Amend Rev 5 (Option C3 + `Permanent`-only Lane 2 gate, `46`-write planning, opcode reservation) | Sign-off | Frozen Layer 1 spec |
| 7 | P4 | Full-node registry and `(tx.id, witnessHash)` relay (full-key negative cache, first-valid-wins per `tx.id`, per-peer variant rate limits) | Step 6 | Node implementation |
| 8 | P2, P3, P4 | Multi-node DevNet: cumulative `#1002` (`0xBA`, `0xBB`) plus the P2 `var(126)` context-extension rule, `145,091`-entry `reg01` | Steps 5, 7 | Integration evidence |
| 9 | All consensus | External consensus audit | Step 8 | Audit report |
| 10 | All consensus | Release, soft-fork vote (`32,768` blocks at `> 90%`), activation (`32,768` blocks) | Step 9 | Activated Layers 1 and 2 |
| 11 | P1 | Production custody release in wallets | Steps 2 and 3 close; for Wave 5 vaults also the scheme ID of Step 1 | Mainnet PQ wallets |

**Reproduce the headline numbers locally (fresh clone of `a-shannon/ergo-quantum-vault` `main`; Waves 1-5 baseline `8abce8cdf10d` + 2026-12-20 parity update):** `node scripts/evaluate-all.mjs --quick` (`6/6`, about `40` to `70` s, prints a pasteable `REPLICATION_LINE`), `sbt test` (`180` tests across `28` suites), and `sbt benchSlhDsa` (Layer 2 `0xBA` hardware calibration).

---

## 9. Consolidated Sign-Off Sheet

| ID | Decision | Approve | Approve with Modification | Defer |
| :---: | :--- | :---: | :---: | :---: |
| P1 | Rule B `"ergo-pq/v1"` (Scheme `2` stub default) + optional Zero-Copy SHRINCS / `W_v2-C` once assigned a scheme ID, Leaf 1 mandatory (Mode J3 per P5) | `[ ]` | `[ ]` ______ | `[ ]` |
| P2 | `ergo#2251` as v4-only `var(126)` soft fork | `[ ]` | `[ ]` ______ | `[ ]` |
| P3 | Option C `0xBA` + `0xBB`, 128s, default off via consensus-visible activation, `50,008` JIT | `[ ]` | `[ ]` ______ | `[ ]` |
| P4 | Rev 5 dormant registry at `46` writes/blk, joint with or after Layer 2 | `[ ]` | `[ ]` ______ | `[ ]` |
| P5 | Layer 3 privacy/amortization only; Mode J3 now | `[ ]` | `[ ]` ______ | `[ ]` |
| P6 | Option C3 governance (`Permanent`-only Lane 2 gate) | `[ ]` | `[ ]` ______ | `[ ]` |

---

## Appendix. Storage-Rent Floor (Two-Period Preservation)

For a box at the governance ceiling `F = 2,500,000` nanoERG/B with `m = minValuePerByte`, let `s0`, `s1`, `s2` be its serialized sizes at creation, after the first rent claim and after the second (sizes include the transaction id and VLQ output index). Staying self-funding across two ceiling rent cycles requires reserving both actual charges plus the final dust floor, with each intermediate output also meeting its own floor:

```text
value0 >= F*s0 + F*s1 + m*s2                                      (inclusive minimum)
value0 - F*s0 >= m*s1                                             (intermediate output)
created below height 2^21 = 2,097,152:  s1 = s2 = s0 + 1  ->  value0 >= (2F + m) * s0 + (F + m)
created at or above 2^21:               s0 = s1 = s2      ->  value0 >= (2F + m) * s0
```

The node accepts an output value equal to `m * size`, so both lines are inclusive; a strict inequality is sufficient but not necessary, and any extra nanoERG is wallet margin. Worked values at `m = 360`: a `1,180 B` box created below `2^21` needs `5,902,925,160` nanoERG; a `107 B` stub created below `2^21` needs `537,538,880`, while the same template created at or above `2^21` is `108 B` and needs `540,038,880`.

`creationHeight` uses `3` VLQ bytes from `16,384` through `2,097,151` and `4` bytes from `2,097,152` through `268,435,455`, which is why recreation at or above `2^21` adds one byte. The value field is VLQ too: `3 B` from `16,384` through `2,097,151` nanoERG, `4 B` from `2,097,152` through `268,435,455`, `5 B` from `268,435,456` through `34,359,738,367`. A claim without top-up never widens the value; a top-up changes the width only if it crosses one of these boundaries. The output index adds a byte when it moves from `127` to `128`. Re-serialize each successor with its actual value, height and output index; the fixed-size formulas are a model.

The same one-byte growth matters at the ceiling cliff (`859 * 2,500,000 > 2^31 - 1`). A fresh `858 B` box created at or above `2^21` keeps `858 B` and both ceiling-rate claims stay exact. A pre-`2^21` `858 B` box recreated at `859 B` fails the second ceiling-rate claim on unfixed `6.0.8`, which is why the P2 "pack small" alternative needs `<= 857 B` for pre-`2^21` boxes, valid only when net growth is exactly one byte. On unfixed `6.0.8`, boxes of `859..1,717 B` and `2,577..3,435 B` compute a negative wrapped fee at the `2.5M` ceiling. A `1,180 B` v3 J3 input stays outside the ceiling-rate exact range even under the proposed v4-only change; its figure describes exact (Long) arithmetic.
