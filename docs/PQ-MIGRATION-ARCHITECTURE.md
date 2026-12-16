# Ergo Post-Quantum Migration Architecture: Evaluation Dossier for Protocol and Wallet Developers

- **Status:** Evaluation-Ready Architecture & Reference Suite (pre-audit; no consensus change activated on Ergo Mainnet or Testnet)
- **Target Audience:** Ergo core protocol / SigmaState / `sigma-rust` developers, wallet / SDK maintainers (Nautilus, Satergo, Minotaur, SAFEW, Fleet SDK, Ledger), and independent security auditors
- **Primary Companion Specs:** [Wallet Integration Spec (`SLH-DSA` + EIP-0055)](WALLET-INTEGRATION-SLHDSA.md) | [Layer 1 Dormant Break-Glass (Rev 5)](DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md) | [Layer 2 Native `0xBA` Draft](DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md) | [Layer 3 Privacy Boundary](LAYER3-COMPOSABLE-PRIVACY-BOUNDARY.md) | [EIP-0055 Rule B Draft](DRAFT-EIP-RULE-B-KEY-DERIVATION.md) | [Formal Lean 4 Review](../formal/REVIEW.md)
- **Scope Honesty:** None of the contracts, SDKs, or consensus prototypes in this repository have undergone an independent external human cryptographic or consensus audit. Live Mainnet transactions cited below are micro-value technical proofs of concept (`0.0031-0.02 ERG`), not production custody endorsements.

---

## 1. Executive Summary and Layered Design

Ergo's eUTXO ledger has an acute, measurable post-quantum exposure profile: at Mainnet block `#1,931,740`, **`93.02%` of non-protocol circulating ERG (`77,810,269.12 ERG` across `145,091` addresses)** rests in plain P2PK outputs (`0008cd<33B>`) that expose raw 33-byte `secp256k1` public keys on chain even before their first spend ([2026 Mainnet Exposure Census](MAINNET-PQ-EXPOSURE-CENSUS-2026.md)).

Rather than coupling immediate custody, emergency legacy recovery, native signature opcodes, and zero-knowledge privacy into a single monolithic fork, this architecture separates Ergo's migration into **four decoupled layers** anchored by one unified seed hierarchy (**EIP-0055 Rule B**, open PR [`ergoplatform/eips#112`](https://github.com/ergoplatform/eips/pull/112)):

```text
+-----------------------------------------------------------------------------+
| Unified Seed Layer: EIP-0055 Rule B (ergo-pq/v1, SLIP-0010 Hardened)        |
| Path: pq / 429' / account' / scheme' / use' / index'                        |
| Same 64-byte BIP39 seed S -> isolated from EIP-3 secp256k1 depth-3/4 xpubs  |
+-----------------------------------------------------------------------------+
      |                          |                         |
      v                          v                         v
+-------------------+   +--------------------+   +----------------------+
| Layer 0 (Today)   |   | Layer 1 (Emergency)|   | Layer 2 (Native v4)  |
| Zero-Fork Sigma v6|   | Dormant Break-Glass|   | Native Opcode 0xBA   |
| - Stateless Pure  |   |   (Rev 5 Soft Fork)|   | - verifySlhDsaSha2_  |
|   SLH-DSA (Sch 2) |   | - 3-tree AVL+      |   |   128s(pk,msg,sig)   |
| - Stateless Hybrid|   |   PQ_REGISTRY      |   | - 104 B custody tree |
|   SLH-DSA (Sch101)|   | - Ratchet 513/1024 |   | - ~5.8x lower cost   |
| - 64 B stub, 0 NFT|   | - Lanes 1,2,(3),4  |   |   than Layer 0 stub  |
+-------------------+   +--------------------+   +----------------------+
                                                           |
                                                           v (independent)
                                                 +----------------------+
                                                 | Layer 3 (Optional)   |
                                                 | EIP-0045 (0xB9)      |
                                                 | - Privacy & Aggreg.  |
                                                 | - Private-Witness ZK |
                                                 +----------------------+
```

### Layer Independence Rules
1. **Layer 0 requires zero forks.** Pure (`Scheme 2`) and Hybrid (`Scheme 101`) stateless FIPS 205 `SLH-DSA-SHA2-128s` vaults already run on Ergo Sigma v6 (`treeVersion = 3`) today; both have confirmed micro-value Mainnet executions (Blocks `#1,935,300` and `#1,937,559`).
2. **Layer 1 and Layer 2 can activate in any order (or jointly),** subject to one explicit prerequisite: activating Layer 1 before Layer 2 requires an admitted, independently audited, concurrent-safe, token-preserving PQ receiving policy (Section 5).
3. **Layer 2 (`0xBA`) does not depend on Layer 1 or Layer 3 (`0xB9`).** Wallet users deriving EIP-0055 Scheme `2` keys (`pq/429'/account'/2'/0'/index'`) use the exact same 32-byte `SLH-DSA-SHA2-128s` public key on both Layer 0 (`64 B` v3 stub) and Layer 2 (`104 B` v4 native `0xBA`) with zero seed migration (explicit template disambiguation is specified in [WALLET-INTEGRATION-SLHDSA.md](WALLET-INTEGRATION-SLHDSA.md#2-template-registry-and-scheme-2-dual-address-disambiguation)).
4. **Layer 3 (`EIP-0045`, `0xB9`) never blocks Layers 0, 1, or 2.** Layer 1 Lane 3 (STARK proof-of-seed turnstile) remains disabled in Rev 5 until a Private-Witness ZK + QROM-audited `EIP-0045` Part II profile freezes ([LAYER3-COMPOSABLE-PRIVACY-BOUNDARY.md](LAYER3-COMPOSABLE-PRIVACY-BOUNDARY.md)).

---

## 2. Recommended Evaluation Track vs. Optional Research Track

This repository contains both the streamlined core migration architecture and exploratory stateful/compact prototypes. Reviewers should evaluate the **Recommended Core Track** first:

| Track | Components | Primary Role | Where to Start |
| :--- | :--- | :--- | :--- |
| **Recommended Core Track (Evaluate First)** | **1. EIP-0055 Rule B (`ergo-pq/v1`)** | Unified PQ HD derivation, Scheme `2` (`SLH-DSA-SHA2-128s`), experimental Scheme `101`, authenticated `ergo-pq-descriptor/v1` | [WALLET-INTEGRATION-SLHDSA.md](WALLET-INTEGRATION-SLHDSA.md), [DRAFT-EIP-RULE-B-KEY-DERIVATION.md](DRAFT-EIP-RULE-B-KEY-DERIVATION.md) |
| **Recommended Core Track (Evaluate First)** | **2. Layer 0 Stateless `SLH-DSA-SHA2-128s` Vaults** (`Pure Scheme 2` + `Hybrid Scheme 101`, `64 B` stub) | Zero-fork stateless PQ custody today (`0` NFT, `0` registers, `0` leaf counter), Lean 4 model proofs, Pure-JS wallet SDK | [StatelessSlhDsaVaults.scala](../src/main/scala/ergo/quantum/StatelessSlhDsaVaults.scala), [formal/REVIEW.md](../formal/REVIEW.md), [ergo-pq-slhdsa-wallet.mjs](../scripts/ergo-pq-slhdsa-wallet.mjs) |
| **Recommended Core Track (Evaluate First)** | **3. Layer 1 Dormant Break-Glass (Rev 5)** | Emergency soft fork protecting legacy exposed `secp256k1` UTXOs (`93.02%` P2PK + miner locks + `k <= 7` Sigma multisigs) | [DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md](DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md), [Layer1BreakGlassModel.scala](../src/main/scala/ergo/quantum/Layer1BreakGlassModel.scala) |
| **Recommended Core Track (Evaluate First)** | **4. Layer 2 Native Opcode `0xBA` (`ErgoTree v4`)** | Native `verifySlhDsaSha2_128s`, `104 B` inline custody, `~5.8x` lower node cost than Layer 0 Pure stub, `~156` tx/blk | [DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md](DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md) |
| **Optional / Research Track** | **Stateful Zero-Fork WOTS+/XMSS Suite (10 families + `VaultDepositBox`)** | Bespoke unaudited Blake2b-256 `L5-256` custody, Multi-Device AVL, Eltoo, Inheritance, Dynamic DAO, 3-of-5 Bridge Guard + FROST companion | [DESIGN.md](../DESIGN.md), [DRAFT-EIP-PQ-VAULT-STANDARD.md](DRAFT-EIP-PQ-VAULT-STANDARD.md), [EVIDENCE-LOG.md](EVIDENCE-LOG.md) |
| **Optional / Research Track** | **`SHRINCS-SHA256` (`SHRINCS/shrincs-bip@aba7b302`)** | Pre-standard compact stateful-first (`548-693 B`) + stateless fallback (`5,777 B`) scheme; zero-fork stub + optional native `0xBB` analysis | [SHRINCS-ERGO-FEASIBILITY-AND-BENCHMARK.md](SHRINCS-ERGO-FEASIBILITY-AND-BENCHMARK.md) |
| **Optional / Research Track** | **Layer 1 Lane 3 STARK Turnstile & Layer 3 `EIP-0045` (`0xB9`)** | Zero-disclosure seed recovery (`~244-293 KiB` public-integrity unblinded baseline, direct miner inclusion) and post-quantum privacy/aggregation once Part II Profile v1 audits close | [TURNSTILE-PROOF-OF-SEED-STARK-DESIGN.md](TURNSTILE-PROOF-OF-SEED-STARK-DESIGN.md), [LAYER3-COMPOSABLE-PRIVACY-BOUNDARY.md](LAYER3-COMPOSABLE-PRIVACY-BOUNDARY.md) |
| **Separate Classical Track** | **`decaf448` Classical ECDLP Hardening** | Mitigates hypothetical classical `2^{n/3}` curve speedup only (`56 B` points); **broken by Shor** and not a post-quantum control | [TURNSTILE-PROOF-OF-SEED-STARK-DESIGN.md Appendix B](TURNSTILE-PROOF-OF-SEED-STARK-DESIGN.md#appendix-b-separate-classical-plan-b-note-decaf448-impact-on-sigmastate) |

---

## 3. Unified Threat Model (Threats A through E)

| Threat ID | Adversary Capability & Target | Quantified Mainnet Exposure (`h = 1,931,740`) | Architectural Mitigation & Residual Boundary |
| :--- | :--- | :--- | :--- |
| **Threat A: At-Rest Key Exposure** | CRQC runs Shor's algorithm offline against raw compressed `secp256k1` keys embedded in unspent P2PK boxes (`0008cd<33B>`). | **`77,810,269.12 ERG` (`93.02%`)** across `145,091` P2PK addresses; top `9,922` (`>= 363.7 ERG`) hold **`96.69%`** (`75.24M ERG`). Unlike Bitcoin P2PKH, never-spent boxes are already exposed at rest. | Proactive migration to Layer 0 / Layer 2 `SLH-DSA-SHA2-128s`; emergency Layer 1 Rev 5 shadowing (Lanes 1, 2, optional 3, 4) for unmigrated legacy boxes. |
| **Threat B: Spend-Time & Mempool Malleability (`M1`)** | (1) Fast-Shor adversary steals from exposed spend-time `secp256k1` keys or unbound `47 B` `SELF.id`-only scripts. (2) Classical relayer/miner mutates unused `ContextExtension` vars on non-Schnorr spends to alter `tx.id` without changing outputs (`M1`). | Applies to every unauthenticated output script and every non-Schnorr spend (Pure Mode 0, Hybrid Mode 1, Mode 3, non-Schnorr Mode 2 batches). | Output-binding digest (`txDigest` on Layer 0, `SELF.id ++ outputsDigest` on `104 B` Layer 2; `47 B` bare `SELF.id` explicitly excluded). Wallets MUST NOT chain unconfirmed child transactions off non-Schnorr `tx.id`s and MUST track outputs by content until confirmed. |
| **Threat C: Classical vs. Quantum `secp256k1` Break & Detection** | Unannounced classical or quantum break of `secp256k1` ECDLP. | Every `ProveDlog` and `ProveDHTuple` script on Ergo. | `decaf448` addresses only classical speedups, never Shor. Live Mainnet NUMS Canary `#0` (`9fveNG...`, `creationHeight = 1,931,673`, rent-free window through **`#2,982,872`**, first storage-rent-eligible height **`#2,982,873`**) provides a public positive-only signal upon a non-rent Schnorr spend; **silence is never a safety signal** (Layer 1 Rev 5 Section 1). |
| **Threat D: Non-P2PK Custody, Bridges, Mixers & CEX HSMs** | Shor against P2S contracts with `ProveDlog`/`ProveDHTuple` or non-BIP39 exchange omnibus keys. | Non-protocol P2S (`5.84M ERG`, `6.98%`): **Rosen Bridge `2.90M ERG` (`49.7%`)**, 720-block miner reward locks (`63,335 ERG`), **ErgoMixer `31,880 ERG`** (`CDS`/`DHTuple`). Tracked CEX P2PK omnibus: **`>= 9.50M ERG` (`>= 12.21%` of P2PK)** (`Gate.io` `5.32M`, `KuCoin` `3.96M`). | Algorithmic AMM/stablecoin pools without `proveDlog` are not directly broken by Shor. Miner locks use Layer 1 `0x04` forward-only binding. **ErgoMixer (`ProveDHTuple`)** evaluates `false` under armed Layer 1 shadowing and MUST exit before Q-Day. **Rosen Bridge quorums `k > 7`** exceed Rev 5's `k <= 7` envelope and must migrate to Layer 0 PQ Guards or Layer 2. **CEX HSMs** are outside BIP39 Lane 2/3 seed recovery and require peacetime `0x01` enrollment or proactive PQ migration. |
| **Threat E: Symmetric Security Margins & Seed Entropy** | Grover preimage search against `n = 16` (`128`-bit) vs `n = 32` (`256`-bit), low-entropy 12-word mnemonics, or cross-network stateful leaf reuse. | Any wallet reusing a 12-word legacy mnemonic (`128`-bit entropy, idealized `~2^64` single-target Grover) or testing Mainnet seeds on Testnet. | `SLH-DSA-SHA2-128s` is finalized **NIST Category 1** (`n = 16`, FIPS 205), distinct from the optional bespoke `L5-256` (`n = 32`) WOTS+/XMSS tier. High-value migrations SHOULD generate a fresh, independent **24-word (256-bit) mnemonic** (`~2^128` Grover). Never reuse a Mainnet mnemonic on Testnet for any stateful/one-time Rule B scheme (`Schemes 1, 3, 100`). |

---

## 4. Layer 1 Reduced-`SigmaBoolean` Shadowing Matrix (Executable Reference)

When Layer 1 enters `ARMED_ENFORCING` (state `2`), legacy validation runs first and classifies every regular input by its actual statutory outcome, exact script bytes, and **reduced `SigmaBoolean`** (Layer 1 Rev 5 Section 4.1). Structural feasibility classification (`classifyReducedSigmaBoolean`: counting minimum satisfiable `ProveDlog` leaves, distinct from full transaction-level lane authorization, occurrence-path validation, and carrier capacity) is implemented and integrated against real compiled `StatelessSlhDsaVaults` reductions (`fullReduction`) in [`Layer1BreakGlassModel.scala`](../src/main/scala/ergo/quantum/Layer1BreakGlassModel.scala) and [`Layer1BreakGlassModelSpec.scala`](../src/test/scala/ergo/quantum/Layer1BreakGlassModelSpec.scala).

| Input Script / Spending Path | Reduced `SigmaBoolean` | Layer 1 Armed Behavior | Practical Consequence for Users and Wallets |
| :--- | :--- | :--- | :--- |
| **Plain P2PK (`0008cd<33B>`)** | `ProveDlog(pk)` | **Shadowed.** Timely `0x01` requires Lane 1 PQ sig; late/absent permits Lane 2, enabled Lane 3, or Lane 4 drip (`D(v) = min(v, 100 ERG, max(10 ERG, floor(v/100)))` per `725` blocks). | Unenrolled whales face severe slowdown under Rev 5 Lane 4 (`Gate.io` single `5,266,624.3073 ERG` box: `52,896` declining periods = `~145.8 years`; `KuCoin` Rank `#2` address `2,473,150 ERG` with `1,835` reported boxes: convex ceiling `<= 40,608.35 ERG` = `1.64%`, loose `100 ERG/box` ceiling `<= 183,500 ERG` = `7.42%`). |
| **Layer 0 Pure SLH-DSA (`ergo-slhdsa-pure-v1`, Modes 0/2/3)** | `TrivialProp.TrueProp` | **NOT shadowed** (`L_sigma = 0`, empty proof, `Role 0`). | Spends normally through arming, enforcing, and disarm without DLog shadowing (universal armed-state P2PK output freshness still applies to any newly created plain P2PK outputs). |
| **Layer 0 Hybrid SLH-DSA (`ergo-slhdsa-hybrid-v1`, Mode 0 Ordinary)** | **`ProveDlog(classicalPk)`** | **TRIGGERED BY ARMED SHADOWING.** Mode 0 evaluates `proveDlog(classicalPk) && SLH-DSA(...)`, leaving `ProveDlog(classicalPk)` as the reduced tree (verified via Sigma `fullReduction` in `Layer1BreakGlassModelSpec` Test 4). | **Critical cross-layer rule:** Unless `classicalPk` was timely enrolled in `0x01` (or satisfies Lane 2 for a qualifying branch), Hybrid **Mode 0** cannot spend under armed Layer 1 (and note the proposed Lane 3 Turnstile accepts exact P2PK inputs only, not Hybrid P2S). Holders switch directly to **Mode 1 Cold Escape** (`TrueProp`, `0 B` Schnorr, zero DLog shadowing), or enroll `classicalPk` in peacetime if Mode 0 continuity is desired. |
| **Layer 0 Hybrid SLH-DSA (`ergo-slhdsa-hybrid-v1`, Mode 1 Cold Escape, Modes 2/3)** | `TrivialProp.TrueProp` | **NOT shadowed** (`L_sigma = 0`, empty proof). | Immediate `0 B` Schnorr Q-Day escape unaffected by DLog shadowing (universal armed-state P2PK output freshness still applies if paying to plain P2PK). |
| **Layer 2 Native `0xBA` Custody (`104 B`)** | `TrivialProp.TrueProp` | **NOT shadowed.** | Native stateless spends remain unaffected by DLog shadowing (universal armed-state P2PK output freshness still applies if paying to plain P2PK). |
| **Multi-sig `CAND` / `COR` / `CTHRESHOLD(k)` (`k <= 7`)** | Compound `SigmaBoolean` | **Shadowed per leaf path.** Rev 5 supports up to `k <= 7` selected `ProveDlog` occurrences per covered input (`65,535 B` per-input proof cap). | Supported via eligible Lane 1 (`0x01`) or Lane 2 (`0x02`/`0x03`, subject to sweep compatibility; the proposed Lane 3 Turnstile accepts exact P2PK inputs only); `COR` declaration makes its satisfying branch public. |
| **Large Quorum `CTHRESHOLD(k > 7)` (e.g., large bridge guard)** | Compound `SigmaBoolean` | **Unsupported in Rev 5 Lane 1** (exceeds `k <= 7` / `65,535 B` input-proof envelope). | MUST migrate to a Layer 0 PQ Guard or Layer 2 policy prior to arming. |
| **`ProveDHTuple` (ErgoMixer, stealth DHTuple)** | `ProveDHTuple` | **Evaluates `false` under armed shadowing.** | Cannot be rescued by Layer 1; users MUST exit before Q-Day. |
| **Miner Reward Lock (`720`-block delay)** | `ProveDlog(minerPk)` | **Shadowed.** Qualifying `0x04` forward-only binding (effective at checkpoint, `creationHeight >= bindHeight`, absent `0x05` rent marker) authorizes Lane 1. | Protects post-arming mining rewards without granting authority over plain P2PK or rent-recreated rewards. |
| **Statutory Storage Rent (`var(127)`, age `>= 1,051,200`)** | Exempt (`Role 4`) | **Exempt from shadowing.** Retains empty proof; mandatory `0x05` marker recorded if recreating a reward-template box. | Preserves legacy storage-rent liveness and prevents rent-recreated reward spoofing of `0x04`. |

---

## 5. Layer 1 Token Destination Prerequisite and `ergo#2251` Bounds

Layer 1 Rev 5 Section 2.1 requires an admitted, **concurrent-safe, token-preserving, output-binding** PQ receiving policy before activating Layer 1 (the existing `473 B` `VaultDepositBox` is ERG-only and cannot receive token-bearing Lane 2/3 sweeps). Core developers evaluating activation order have **three explicit candidates**:

| Candidate Policy | Concurrent-Safe & Token-Preserving? | Resting Box Base Size | `ergo#2251` Multi-Token Limit on Unpatched `ergo-6.0.8` | Key Engineering Trade-Off & Prerequisites |
| :--- | :---: | :---: | :--- | :--- |
| **1. Layer 2 Native `0xBA` (`104 B` custody)** *(Recommended if L2 activates with or before L1)* | Yes (stateless, zero singleton) | `144 B` (fixture) | Same `ergo#2251` rent ceiling (`1,717 B` at `1.25M`, `858 B` at `2.5M`) until `ergo#2251` is patched (fixture headroom `~1,573 B` / `~714 B`; wallets MUST measure actual serialized box bytes). | Best long-term choice: `18,036` projected node cost, zero off-chain AST backup, clean token splitting under Section 4.2. Requires Layer 2 soft fork (`0xBA`). |
| **2. Future Audited Layer 0 `TokenVaultDepositBox`** | Yes (once specified & audited) | `~520+ B` | Tighter multi-token headroom than a `64 B` stub until `ergo#2251` is patched. | Required for a stateful XMSS-backed Layer 1-first activation; not yet implemented or audited. |
| **3. Layer 0 `ergo-slhdsa-pure-v1` (`64 B` stub)** *(Zero-fork stateless alternative for L1-first)* | Yes (stateless, zero singleton; multi-token Mode 2 & Mode 3 verified in `StatelessSlhDsaVaultSpec` Test 5) | **`107 B`** (fixture) | **Exact ceilings (`1,717 B` at `1.25M`, `858 B` at `2.5M`); fixture-specific examples (`10 ERG`, `h=2,000,000`, `index=0`, `StatelessSlhDsaVaultSpec` Test 5):**<br>- At `1,250,000` (`1,717 B` cap): `<= 48` 1-byte-VLQ NFTs (`1,691 B`, `49` = `1,724 B`) or `<= 47` 2-byte-VLQ tokens (`1,705 B`, `48` = `1,739 B`).<br>- At governance max `2,500,000` (`858 B` cap): `<= 22` 2-byte-VLQ tokens (`855 B`, `23` = `889 B`). Larger VLQ values, heights, or output indices can shrink these counts, so wallets MUST enforce the actual serialized box byte ceiling (`<= 858 B`), not a raw token count. | Works without Layer 2 (`0xBA`), but requires: (a) independent external audit of `StatelessSlhDsaVaults.scala`, (b) explicit AST-backup/template admission in `destSpecBytes`, and (c) reconciling Rev 5 Section 4.2's current `4,096 B` chunk packing down to `<= 858 B` (or fixing `ergo#2251` via a separate consensus compatibility decision). |

**Why `ergo#2251` matters directly for Layer 1:** On `ergo-6.0.8.jar`, `ErgoInterpreter.checkExpiredBox` multiplies `storageFeeFactor: Int` by `box.bytes.length: Int` before widening to `Long`, overflowing signed 32-bit `Int` above `floor(2,147,483,647 / storageFeeFactor)` (`1,717 B` exact at default `1,250,000`, `858 B` exact at governance ceiling `2,500,000`). Because Rev 5 Section 4.2 currently mandates deterministic chunk packing against `4,096 B`, any Layer 1 activation MUST either reconcile Section 4.2's packing ceiling down to `<= 858 B` using actual serialized full-box bytes or take a separate consensus compatibility decision to widen legacy rent arithmetic (`toLong`).

---

## 6. Combined Independent Activation Matrix and Prototype Gate Gap

Per Layer 1 Rev 5 Section 2.1, every soft-fork feature MUST be gated by its **deployment-identified feature flag** on the parent chain, NOT by numeric `BlockVersion` / `activatedScriptVersion` alone:

| Approved Deployment Sequence | `BlockVersion` / `activatedScriptVersion` | `#1002` Treatment of `0xBA` | Layer 1 (`PQ_REGISTRY`) | Layer 2 (`0xBA`) | Layer 3 (`EIP-0045` `0xB9`) |
| :--- | :---: | :--- | :---: | :---: | :---: |
| **Baseline (`ergo-6.0.8`)** | `4 / 3` | Legacy settings | Off | Off | Off (Layer 0 vaults work today) |
| **Layer 1 Only** *(requires audited token destination)* | `5 / 4` | Preserve legacy settings | **On (Dormant)** | **Off** | Independent |
| **Layer 2 Only (`0xBA`)** | `5 / 4` | `ChangedRule` admitting `0xBA` | Off | **On** | Independent |
| **Layer 1 then Layer 2** | `5 / 4` -> `6 / 5` | Preserve, then admit `0xBA` | **On (Dormant)** | Off -> **On** | Independent |
| **Layer 2 then Layer 1** | `5 / 4` -> `6 / 5` | Admit `0xBA`, then preserve | Off -> **On (Dormant)** | **On** | Independent |
| **Joint Layer 1 + Layer 2** *(avoids token-destination gap)* | `5 / 4` | Admit `0xBA` at joint activation | **On (Dormant)** | **On** | Independent |
| **Layer 3 (`EIP-0045` `0xB9`)** | Orthogonal soft fork (+1 when separate) | **Cumulative `#1002`** admitting `0xB9` while preserving any already-admitted `0xBA` | Unchanged (Gen 1 activates empty profile registry; Lane 3 unlocks only after separate Part II Profile v1 + ZK/QROM audit) | Unchanged | **On** (`0xB9` opcode; empty Gen-1 profile registry until Part II) |

> **Explicit Prototype Conformance Gap (Action Required Before Upstream PR):**
> The current local `sigmastate-interpreter` (`pq-slhdsa-v4-proto`, head `232ce5f5`) and `sigma-rust` (`pq-slhdsa-v4-proto`, head `8f38782e`) Layer 2 prototypes still gate `0xBA` evaluation and serialization on numeric `activatedVersion >= 4` / `MaxSupportedScriptVersion = 4` (`isV7PqActivated`). Before proposing any upstream mainnet activation alongside Layer 1 or `EIP-0045` (`0xB9`), both interpreters MUST replace that numeric version shortcut with a deployment-identified feature flag checked at both `ErgoTreeSerializer` soft-fork dispatch and `VerifySlhDsaSha2_128s.eval`.

---

## 7. Honest Maturity and Evidence Matrix

Every component below is separated strictly by what has been **measured and reproduced** versus what remains **prototype-only or open**:

| Component | Executable Artifacts in This Repo | Strongest Verified Evidence | Explicit Limitations & Open Gates |
| :--- | :--- | :--- | :--- |
| **EIP-0055 Rule B Derivation & Descriptor SDK** | `RuleBKeyDerivation.scala`, `scripts/ergo-pq-rule-b.mjs` (+ `.d.ts`), `docs/ergo-pq-rule-b-hd.js`, `docs/rule-b-test-vectors.json` | Open PR `ergoplatform/eips#112` (PR head `e92f4e3`); bit-exact JS/Scala/Browser parity across Schemes `1, 2, 3, 100, 101`, `6/6` pinned stub vectors, `76` automated negative import/guard cases (incl. header-version `>= 4` & label-independent pre-activation `0xBA` refusal, same-`(account, index)` hot-seed Hybrid collision heuristic, and zero secret fields in browser HD outputs). | Physical Ledger Bolos `os_seed.h` custom seed-key (`"ergo-pq/v1"`) on-device smoke test remains open; Scheme `101` is experimental (`100..255`). |
| **Layer 0 Stateless `SLH-DSA-SHA2-128s` Vaults & Pure-JS Wallet SDK** | `StatelessSlhDsaVaults.scala`, `SlhDsaSpendVectors.scala`, `docs/slhdsa-spend-vectors-v1.json`, `scripts/ergo-pq-slhdsa-wallet.mjs` (+ `.d.ts`), `formal/` | **Live Mainnet micro-PoCs:** Pure Scheme `2` 2-UTXO batch (`#1,935,300`, `0 B` Schnorr on both inputs); Hybrid Scheme `101` Mode `0` + Mode `1` (`#1,937,559` & Testnet `#695,866`/`#695,868`, [formal/NETWORK.md](../formal/NETWORK.md)). **Offline:** `51/51` `ergo-6.0.8.jar` wire gate (incl. `17/17` ACVP, `18/18` BouncyCastle, `var(127)` rent, `R4` lock); **Lean 4** (`93` named theorems, `5,121` synthetic + `16` ACVP core replays, `28` wrapper checks, [formal/REVIEW.md](../formal/REVIEW.md)); **JS->Scala `SigmaPropVerifier`** (`6/6` expected verdicts: `5` accept + `1` reject; `8/8` positive spend vectors with `6/6` signature-bearing + `2/2` Mode 3; `4/4` ACVP `sigVer`; optional OpenSSL 3.5+ differential executed on Node 26+ / OpenSSL 3.5+, skipped on Node 22 CI / OpenSSL 3.0; `15` fail-closed builder guards); multi-token & `ergo#2251` bounds in `StatelessSlhDsaVaultSpec` Test 5. | **No independent external human audit.** Mainnet Hybrid PoC generated keys on one machine (does not demonstrate hardware cold-seed isolation). Hybrid Mode `0` co-signing is verified against Scala `SigmaPropVerifier` only (third-party `sigma-rust`/Fleet/Nautilus signing unverified). Non-Schnorr spends are `tx.id`-malleable (`M1`). |
| **Layer 1 Dormant Break-Glass (Rev 5)** | `docs/DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md`, `Layer1BreakGlassModel.scala`, `Layer1BreakGlassModelSpec.scala` | Offline executable Scala reference model verifying canonical `Manifest M[h]`, `513/1024` ratchet + legacy-coupled disarm (`1,024`-block aligned start requiring header vote `120`, Ergo `v6.0.8` `VotingData.scala:9` epoch-first-block vote eligibility, `Parameters.scala` `1,024`-block cleanup epochs `5,120 -> 38,912`/`71,680`, joint `120` + `03 01 -> 01`, `29,491`/`29,492` threshold, derived legacy approval & activation checks) preserving tombstones; six live `BatchAVLProver` trees (`reg01`/`regPin`/`regMiner` working + checkpointed effective views) verifying minimal ordered effective/working parent `Lookup` proofs (including absence) and Rev 5 transition-ordered mutations (mandatory `0x05` rent first, within-transition physical-key sort) via `BatchAVLVerifier`, with atomic late-tree failure recovery, defensive copying, strict parent-state isolation (`<= 64` writes/block), 16-block checkpoints, transition-ordered AVL rollback, doubly-linked `0x02` candidate index (`head02` + `prev/next`), real FIPS 205 `0x01`/`0x04` PoP & rotations, integrated Sigma `fullReduction` shadowing classification, exact `185 B` Lane 3 auth record, and exact declining Lane 4 `D(v)` + convex KuCoin bounds. Plus `ergo-6.0.8.jar` Carrier A mock carriage tests (Rev 5 Section 5). | **No Ergo node implementation yet.** Offline model trusts caller-supplied elliptic-curve point validity (`pk33`) and per-block ballot booleans, and omits full node-level enrollment sentinel / classical spend auth, inline miner Schnorr auth, exact reward-template recognition, statutory event derivation, destination admission, COR/TrueProp trailing-byte legacy replay, P2P `(tx.id, witnessHash)` relay & DeliveryTracker, physical Ledger sentinel display, and external audit. |
| **Layer 2 Native Opcode `0xBA` (`ErgoTree v4`)** | `docs/DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md`, `SlhDsaNodeBenchmark.scala` (`sbt benchSlhDsa`) | **Local-only companion prototypes (not yet public upstream PRs):** `sigmastate-interpreter` `pq-slhdsa-v4-proto` (head `232ce5f5`, convergence-gated calibrator; earlier x86-64 benchmark baseline `a3a74de6`, `ergo-6.0.8.jar` replay `06dfd0b9`, Option 2 `SGlobal.11` comparison `f7a5cc3d`) and `sigma-rust` `pq-slhdsa-v4-proto` (head `8f38782e`, release benchmark baseline `a3ec4cad`). Byte-identical `104 B` tree / `144 B` box / `158 B` tx; `10,314`-case Scala/Rust differential suite (`0` unexplained discrepancies); `75,000`-row `6.0.8` fuzz parity; physical **Raspberry Pi 5** (`aarch64`, Cortex-A76) community JVM calibration (`55d2be8`, ErgoForum `#5447` post `#12`: `629.96 us` default / `1,672.47 us` no-intrinsics). | **Open gates:** (1) Migrate numeric `activatedVersion >= 4` check to deployment-identified feature gate; (2) physical non-SHA2 ARM64 (Pi 4 / Cortex-A72), non-SHA-NI x86-64, and ARM64 `sigma-rust` calibration; (3) full upstream `sigmastate-interpreter` + `sigma-rust` CI and live multi-node DevNet/Testnet activation; (4) matched-output node benchmarking & external audit. |
| **Layer 1 Lane 3 STARK Turnstile (Optional / Disabled)** | `TurnstileSeedWitness.scala`, `TurnstileSeedWitnessSpec.scala`, `docs/TURNSTILE-PROOF-OF-SEED-STARK-DESIGN.md` | Executable Scala witness oracle pinning `#1627` dual profiles, source-pinned proposed 2019 `pathTag = 2` (`m`, `m/k`), non-circular stripped `recoveryDigest` over real `UnsignedErgoLikeTransaction` + Rev 5 `InputAuthRecord`/`DestSpec`, `1-to-1` authority-leaf binding, and illustrative scenario wire-size estimates (`600 B + 6 B/chunk + 280 B/key` -> `9,921` non-omnibus whales at `M=16`: `4` txs/blk / `156` blks / `5.2 h`; `127,375` illustrative seed-eligible addrs at `M=32`: `4` txs/blk / `996` blks / `33.2 h` and at `M=64` `AtMost`: `3` txs/blk / `664` blks / `22.1 h`). | **No deployed STARK prover/verifier.** Blocked on frozen `EIP-0045` Part II Profile v1 (`>= 128`-bit classical `soundcalc` + Private-Witness ZK + QROM audit), `W = 5` (`6` inclusive heights) freshness re-proving economics, and direct miner inclusion pools. |
| **Optional Stateful WOTS+/XMSS & Zero-Fork `SHRINCS`** | `QuantumVaultContracts.scala`, `ZeroForkShrincsVault.scala`, `docs/EVIDENCE-LOG.md` | Live Mainnet micro-PoCs (`#1,931,687` Stub64 + DepositBox; `#1,935,168..#1,935,179` `15/15` Track B); offline `47/47` `ergo-6.0.8.jar` zero-fork SHRINCS gate (`aba7b302`, no live tx broadcast). | Bespoke Blake2b-256 WOTS+ has no formal security proof; SHRINCS is pre-standard; stateful leaf-reuse hazard requires authenticated single-writer journals. |

---

## 8. Fifteen-Minute Evaluation Tracks

### Track A: Protocol and Consensus Developers (`~15 minutes`)

1. **Run the complete Scala verification suite (including `Layer1BreakGlassModelSpec`, `StatelessSlhDsaVaultSpec`, `TurnstileSeedWitnessSpec`, and Lean vector generation):**
   ```bash
   sbt test
   ```
2. **Run hardware calibration for Layer 2 `0xBA` (`SLH-DSA-SHA2-128s`) on your own node host (clean forked JVM, prints Discourse-ready report):**
   ```bash
   sbt benchSlhDsa
   # Optional software-fallback check:
   sbt -J-XX:+UnlockDiagnosticVMOptions -J-XX:-UseSHA256Intrinsics benchSlhDsa
   ```
3. **Inspect the Lean 4 model proofs and trust boundary for Layer 0 Pure/Hybrid SLH-DSA:**
   - Read [formal/REVIEW.md](../formal/REVIEW.md) and [formal/NETWORK.md](../formal/NETWORK.md).
4. **Review the five open protocol crossroads below** alongside [DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md](DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md) and [DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md](DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md).

#### Open Protocol Crossroads (Decisions Needed from Core Maintainers)

| # | Decision Point | Default Recommendation in This Dossier | Alternative & Key Consequence |
| :---: | :--- | :--- | :--- |
| **P1** | **Parameter set for native Layer 2 opcode (`0xBA`)** | **FIPS 205 `SLH-DSA-SHA2-128s`** (`32 B` PK, `7,856 B` sig, NIST Category 1, `~156` tx/blk, matches EIP-0055 Scheme `2` & Layer 0). | `192s` (`16,224 B`, `~77` tx/blk) or `256s` (`29,792 B`, `~42` tx/blk) raise symmetric margin at `2.1x-3.8x` wire-size and `~2x-3x` hash cost; requires a new EIP-0055 `schemeId` and new opcode/cost calibration. |
| **P2** | **Layer 2 opcode surface (`0xBA` vs. `SGlobal.11`)** | **Option 1: Top-level opcode `0xBA`** (`#1002 ChangedRule`, verified drop-in soft fork on tested `ergo-6.0.8.jar` paths, `104 B` custody tree). | Option 2 (`SGlobal.11`, `108 B`) requires a preparatory pre-v7 node release registering `#1016` and aligning `(1,1)`/`(4,4)` method validation first. |
| **P3** | **Activation order (`Layer 1` vs. `Layer 2`) & Token Destination** | **Joint `L1 + L2` or `L2` before `L1`** (eliminates the Layer 1 token-destination gap cleanly via `104 B` `0xBA` + fixes `ergo#2251` in the same node release). | `L1` before `L2` is viable only after independently auditing either a new `TokenVaultDepositBox` or `ergo-slhdsa-pure-v1` (with `<= 858 B` / `<= 1,717 B` token-chunk limits unless `ergo#2251` is patched). |
| **P4** | **Layer 1 Lane 3 STARK Turnstile (`EIP-0045` Profile v1, carrier, `W = 5`)** | Keep **disabled** in Rev 5 until `EIP-0045` Part II freezes a Private-Witness ZK + QROM-audited profile; reuse `65,535 B` `proofChunks` + direct miner inclusion (`POST /mining/candidateWithTxs`). | Enabling early on an unaudited or non-ZK STARK breaks witness secrecy or soundness; `W = 5` freshness (`6` inclusive heights `[creationHeight, creationHeight + 5]`, `~12 min`) also requires benchmarking consumer proving latency + retry behavior before admission. |
| **P5** | **2019 pre-EIP-3 `pathTag = 2` (`m`, `m/k`) admission in Layer 1 Rev 5** | **Admit `pathTag = 2`** via formal Rev 5 update using the source-pinned `sigmastate-interpreter@baa61031` / `ergo@c1a69f65` vectors verified in `TurnstileSeedWitnessSpec` Test 2. | Omitting `pathTag = 2` leaves surviving 2019 `usePreEip3Derivation = true` wallets reliant solely on peacetime `0x01` enrollment or Lane 4 drip. |

### Track B: Wallet and SDK Developers (`~15 minutes`)

1. **Read the self-contained wallet specification:** [WALLET-INTEGRATION-SLHDSA.md](WALLET-INTEGRATION-SLHDSA.md).
2. **Verify EIP-0055 Rule B vectors, authenticated descriptor import (`76` negative checks), and 10-address HD determinism** *(on Windows, run in Git Bash or PowerShell 7+ because Windows PowerShell 5.1 `>` writes UTF-16)*:
   ```bash
   mkdir -p target
   sbt --error "run export-rule-b-vectors" > target/rule-b-live.json
   node scripts/verify-rule-b-vectors.mjs docs/rule-b-test-vectors.json target/rule-b-live.json
   node scripts/test-rule-b-sdk.mjs
   node scripts/demo-rule-b-hd-slhdsa.mjs
   ```
3. **Verify Pure-JS `SLH-DSA-SHA2-128s` signing, `8/8` Scala-exported spend vectors (`6/6` signature-bearing + `2/2` Mode 3), and end-to-end JS->Scala `SigmaPropVerifier` consensus validation (`6/6` expected verdicts: `5` accept, `1` reject):**
   ```bash
   mkdir -p target
   node scripts/verify-slhdsa-wallet-sdk.mjs --emit-bundle target/js-slhdsa-bundle.json
   sbt --error "run verify-js-slhdsa-tx target/js-slhdsa-bundle.json"
   ```
4. **Check your wallet's readiness against the [Wallet Conformance Checklist (`C-DER` through `C-HW`)](WALLET-INTEGRATION-SLHDSA.md#9-wallet-conformance-checklist) and the five wallet decisions below:**
   - **W1 (Scheme 2 dual-address scanning & pre-activation gate):** Track explicit `templateId` (`ergo-slhdsa-pure-v1` v3 `64 B` stub vs future `ergo-slhdsa-native-v1` v4 `104 B` `0xBA`) so one Scheme `2` key never causes missed funds during L0->L2 transition, and refuse to display or fund `v4` `0xBA` addresses before Layer 2 activates.
   - **W2 (Hybrid Scheme 101 cold-seed separation):** Never derive `escapeColdPk` (`use=1`) from the same hot seed as `primaryPqPk` (`use=0`) and `classicalPk`; keep `coldSeed64` strictly on the cold/air-gapped device and pin `expectedEscapePqPkHashHex` on the hot wallet.
   - **W3 (`M1` non-Schnorr `tx.id` malleability):** Do not build unconfirmed child transactions referencing a pending Pure Mode `0`, Hybrid Mode `1`, Mode `3`, or non-Schnorr Mode `2` `tx.id`; reconcile by output script/assets/value until mined.
   - **W4 (Multi-token `ergo#2251` box splitting):** Measure actual serialized output box bytes and split outputs to `ergo-slhdsa-pure-v1` stubs so every full serialized box stays safely at or below `858 B` (governance max; `<= 22` 2-byte-VLQ tokens on our reference `10 ERG` fixture) until `ergo#2251` is patched.
   - **W5 (Hardware signers):** Run the open physical Ledger Bolos smoke test for `os_derive_bip32_with_seed_no_throw(HDW_ED25519_SLIP10, "ergo-pq/v1", 429'/...)` and plan Layer 1 `0x01` sentinel P2S address display verification before enabling hardware enrollment.

---

## 9. Document Map

- **[WALLET-INTEGRATION-SLHDSA.md](WALLET-INTEGRATION-SLHDSA.md)** - Complete wallet/SDK integration spec (`ergo-pq-slhdsa-wallet.mjs`, EIP-0055, Mode 0/1/2/3 ABI, Hybrid co-signing, `slhdsa-spend-vectors-v1.json`, conformance checklist).
- **[DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md](DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md)** - Normative Layer 1 Rev 5 specification; executable offline reference in [`Layer1BreakGlassModel.scala`](../src/main/scala/ergo/quantum/Layer1BreakGlassModel.scala).
- **[DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md](DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md)** - Layer 2 `0xBA` vs `SGlobal.11` specification, `ergo-6.0.8.jar` soft-fork replay, Scala/Rust conformance, x86-64 & Pi 5 calibration.
- **[LAYER3-COMPOSABLE-PRIVACY-BOUNDARY.md](LAYER3-COMPOSABLE-PRIVACY-BOUNDARY.md)** - Scope boundary for `EIP-0045` (`0xB9`) privacy, signature aggregation, Private-Witness ZK/QROM gates, and ErgoMixer migration.
- **[DRAFT-EIP-RULE-B-KEY-DERIVATION.md](DRAFT-EIP-RULE-B-KEY-DERIVATION.md)** & **[EIP-DRAFT-ERGO-PQ-RULE-B-SUBMISSION.md](EIP-DRAFT-ERGO-PQ-RULE-B-SUBMISSION.md)** - EIP-0055 (`ergoplatform/eips#112`) Rule B key hierarchy & descriptor envelope.
- **[MAINNET-PQ-EXPOSURE-CENSUS-2026.md](MAINNET-PQ-EXPOSURE-CENSUS-2026.md)** - Reproducible Block `#1,931,740` Mainnet exposure census with Rev 5 Lane 4 reconciliation.
- **[TURNSTILE-PROOF-OF-SEED-STARK-DESIGN.md](TURNSTILE-PROOF-OF-SEED-STARK-DESIGN.md)** - Lane 3 STARK turnstile workload, itemized Rev 5 wire sizing, and separate classical `decaf448` note.
- **[formal/REVIEW.md](../formal/REVIEW.md)** & **[formal/NETWORK.md](../formal/NETWORK.md)** - Lean 4 Pure/Hybrid SLH-DSA formal model proofs and live Mainnet/Testnet Hybrid trace.
- **[SECURITY_AUDIT_PACK.md](../SECURITY_AUDIT_PACK.md)** & **[EVIDENCE-LOG.md](EVIDENCE-LOG.md)** - Full audit pack, `ergo-6.0.8.jar` receipts, historical Testnet/Mainnet proof ledgers, and optional 11-family stateful benchmarks.
