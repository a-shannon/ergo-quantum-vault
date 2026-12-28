# Ergo Post-Quantum Migration Architecture & Zero-Fork Quantum Vaults

**Evaluation-ready post-quantum migration architecture, formal models, wallet SDKs, and zero-fork Ergo Sigma v6 (`treeVersion = 3`) reference implementations for Ergo core protocol and wallet developers. Unaudited pre-production reference code.**

[Maintainer 3-Min Brief](docs/MAINTAINER-DECISION-BRIEF.md) | [Ecosystem Fallout Matrix](docs/ECOSYSTEM-DEFI-FALLOUT-MATRIX.md) | [Master Architecture Dossier](docs/PQ-MIGRATION-ARCHITECTURE.md) | [Wallet 1-Page Quickstart](docs/WALLET-QUICKSTART-CHECKLIST.md) | [Wallet & SDK Spec](docs/WALLET-INTEGRATION-SLHDSA.md) | [Migration Simulator](https://a-shannon.github.io/ergo-quantum-vault/migration-simulator.html) ([source](docs/migration-simulator.html)) | [P2S Census v2](docs/MAINNET-PQ-P2S-CENSUS-V2-SNAPSHOT.json) | [Claims Ledger](docs/claims.json) | [Lean 4 Formal Review](formal/REVIEW.md) | [Security Audit Pack](SECURITY_AUDIT_PACK.md) | [CI](.github/workflows/ci.yml) | [MIT License](LICENSE)

---

## Start Here (15-Minute Evaluation Entry Points)

- **Maintainers (3-Minute Decision Pack):** Start with **[docs/MAINTAINER-DECISION-BRIEF.md](docs/MAINTAINER-DECISION-BRIEF.md)** (`P1-P6` Decision Card, real `CandidateGenerator` block limits, `145k` `reg01` saturation), **[docs/ECOSYSTEM-DEFI-FALLOUT-MATRIX.md](docs/ECOSYSTEM-DEFI-FALLOUT-MATRIX.md)** (Q-Day clock, arm/disarm asymmetry, sanitized [P2S Census v2](docs/MAINNET-PQ-P2S-CENSUS-V2-SNAPSHOT.json)), and the **[Mainnet Migration Simulator](https://a-shannon.github.io/ergo-quantum-vault/migration-simulator.html)** ([HTML](docs/migration-simulator.html), [CLI](scripts/ergo-pq-migration-simulator.mjs)). Full protocol depth: **[docs/PQ-MIGRATION-ARCHITECTURE.md](docs/PQ-MIGRATION-ARCHITECTURE.md)**.
- **Maintainer `P1-P6` Decision Aids:** Open the interactive **[Maintainer Decision Dashboard](https://a-shannon.github.io/ergo-quantum-vault/ergo-pq-maintainer-decision-dashboard.html)** ([source](docs/ergo-pq-maintainer-decision-dashboard.html)) and read the **[Public Maintainer Decision Guide (`P1-P6`)](docs/PUBLIC-MAINTAINER-DECISION-GUIDE-P1-P6.md)** ([12-page PDF](docs/PUBLIC-MAINTAINER-DECISION-GUIDE-P1-P6.pdf)).
- **Wallet & SDK Developers (Nautilus, Satergo, Minotaur, SAFEW, Fleet SDK, Ledger):** Start with **[docs/WALLET-QUICKSTART-CHECKLIST.md](docs/WALLET-QUICKSTART-CHECKLIST.md)** (`@fleet-sdk/core@0.6.4` + upstream `sigma-rust@e8689340` co-signing, `ergo-lib-wasm@0.28.0` floor warning, `var(7) = d10100` `sigmaProp(false)` cross-runtime rule, Ledger Bolos C smoke test), **[docs/WALLET-INTEGRATION-SLHDSA.md](docs/WALLET-INTEGRATION-SLHDSA.md)**, and the wallet-mode **[PQ Readiness Scorecard CLI](scripts/ergo-pq-readiness-scorecard.mjs)**.
- **Independent Formal Reviewers:** Check **[formal/REVIEW.md](formal/REVIEW.md)** (`194` named Lean 4 theorems + `8` projections = `202` audited entries incl. `19` Wave 2 + `43` Wave 4 + `39` Wave 5 theorems in `Wave2Theorems.lean` / `Wave4Theorems.lean` / `Wave5Theorems.lean`, `5,121` synthetic + `16` ACVP replays), **[formal/NETWORK.md](formal/NETWORK.md)** (Mainnet `#1,937,559` Hybrid spends), and **[docs/claims.json](docs/claims.json)** (`33` mechanically checked evidence-tier claims).
- **Interactive Browser Lab:** Open **[https://a-shannon.github.io/ergo-quantum-vault/](https://a-shannon.github.io/ergo-quantum-vault/)** ([source](docs/index.html)).

---

## Four-Layer Migration Summary

| Layer | Core Mechanism | Fork Required? | Key Specifications & Reference Code |
| :--- | :--- | :---: | :--- |
| **Seed Layer (EIP-0055)** | Rule B (`ergo-pq/v1`) hardened SLIP-0010 (`pq/429'/account'/scheme'/use'/index'`) + authenticated `ergo-pq-descriptor/v1` | **None** | [EIP-0055 PR #112](https://github.com/ergoplatform/eips/pull/112) \| [Rule B Draft](docs/DRAFT-EIP-RULE-B-KEY-DERIVATION.md) \| [Rule B SDK](scripts/ergo-pq-rule-b.mjs) \| [Vectors](docs/rule-b-test-vectors.json) |
| **Layer 0 (Zero-Fork)** | **Stateless FIPS 205 `SLH-DSA-SHA2-128s`** (`64 B` stub, `107 B` box, `0` NFT, `0` registers; Mainnet micro-PoCs Pure `#1,935,300` & Hybrid `#1,937,559`); plus deployable-without-fork, **offline-tested, unaudited** **`ZeroForkPqShortcuts`** (`W_v2` cross-address batching `783`/`260` addrs, Variant B hoisted `-20,864` / Variant C folded `1,711 B` `-21,922` cost, `Quantum Airlock` `635 B`, `630 B` `Arm-Then-Finalize` with `21,600`-block finalize window) and **`DirectValueWotsOracle`** (`48-bit` `448 B` sig `2,514 B` / `17,180`, `64-bit` `576 B` sig `2,633 B` / `17,902`); Wave 4 **`ZeroForkShrincsVaults`** (`138 B` P2MR `W_1shot-C` / `W_Kshot-C` / `6-of-10` Per-Guard) and **`ZeroForkBurnAndZeroJoin`** (`Burn-On-Expire` + `PQ-ZeroJoin`), also offline-tested, unaudited. Wave 5 **`ZeroForkWave5Breakthroughs`** (offline-tested, unaudited): drop-in Zero-Copy `WOTS+C` (`367` P2MR / `399` Inline tx/blk), `W_v2-C` HD consolidation, Mode J3 joins and `Split-R*`. Optional research: WOTS+/XMSS + `SHRINCS`. | **None** (`treeVersion = 3`) | [StatelessSlhDsaVaults.scala](src/main/scala/ergo/quantum/StatelessSlhDsaVaults.scala) \| [ZeroForkPqShortcuts.scala](src/main/scala/ergo/quantum/ZeroForkPqShortcuts.scala) \| [DirectValueWotsOracle.scala](src/main/scala/ergo/quantum/DirectValueWotsOracle.scala) \| [ZeroForkShrincsVaults.scala](src/main/scala/ergo/quantum/ZeroForkShrincsVaults.scala) \| [ZeroForkBurnAndZeroJoin.scala](src/main/scala/ergo/quantum/ZeroForkBurnAndZeroJoin.scala) \| [ZeroForkWave5Breakthroughs.scala](src/main/scala/ergo/quantum/ZeroForkWave5Breakthroughs.scala) \| [Wallet SDK](scripts/ergo-pq-slhdsa-wallet.mjs) \| [Scorecard CLI](scripts/ergo-pq-readiness-scorecard.mjs) \| [Lean 4](formal/REVIEW.md) |
| **Layer 1 (Emergency)** | **Dormant Ratchet-Armed Break-Glass (Rev 5):** 3-tree AVL+ `PQ_REGISTRY`, `Manifest M[h]`, `513/1024` arm ratchet (`91.0 d` min disarm), Sigma-leaf shadowing (Lanes 1, 2, disabled Lane 3 Turnstile, Lane 4 drip `D(v)`), Two-History Product FSM + modeled `P6` Options A/B/C1/C2/C3 (`48.9754%` cooldown lease). | Peacetime soft fork | [Layer 1 Rev 5 Draft](docs/DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md) \| [Executable Model](src/main/scala/ergo/quantum/Layer1BreakGlassModel.scala) \| [Governance/History Spec](src/test/scala/ergo/quantum/Layer1GovernanceAndHistorySpec.scala) \| [2026 Census](docs/MAINNET-PQ-EXPOSURE-CENSUS-2026.md) |
| **Layer 2 (Native PQ)** | **Option C Complementary Pair (`ErgoTree v4`):** native `verifySlhDsaSha2_128s` (`0xBA`, `104 B` payment / `277 B` 40-in batch `9,643 B`, `-96.95%`, `~156` tx/blk) PLUS proposed expression-only `ProveSlhDsa(pk)` leaf (`0xBB` in `spendingProof.proof`, `37 B` single / `74 B` 40-in batch, designed to close `M1` for spends adopting its proposed digest, context and canonical-proof rules; the `6.0.8` replay shows only legacy carriage and the `SigmaProp`-constant `MatchError` constraint); optional decoupled `SHRINCS` deferred to `0xBC+`. | Soft fork (`ErgoTree v4`) | [Layer 2 `0xBA`/`0xBB` Draft](docs/DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md) \| [Node Benchmark (`sbt benchSlhDsa`)](src/main/scala/ergo/quantum/SlhDsaNodeBenchmark.scala) \| [SHRINCS Dossier](docs/SHRINCS-ERGO-FEASIBILITY-AND-BENCHMARK.md) |
| **Layer 3 (Optional)** | **Composable Privacy & Aggregation (`EIP-0045`, `0xB9`):** Independent soft fork requiring Private-Witness ZK + QROM audit; never blocks Layers 0-2. | Independent soft fork | [Layer 3 Privacy Boundary](docs/LAYER3-COMPOSABLE-PRIVACY-BOUNDARY.md) |

---

## Quick Verification Commands

Requires **JDK 17+**, **sbt**, and **Node.js 22+** (CI runs Node `22` for SDK/evaluator and Node `24` for `utxo-recovery-compat`; on Windows use Git Bash or PowerShell 7+ because PowerShell 5.1 `>` writes UTF-16; Lean `4.24.0` optional locally, verified in CI).

```bash
# 0. One-command cross-platform evaluator (prints pasteable REPLICATION_LINE; --quick ~40-70s, --wallet, or --full ~3-4 min)
node scripts/evaluate-all.mjs --quick

# 1. Run all 180 Scala tests across 28 suites (Layer 0, ZeroForkPqShortcuts, DirectValueWotsOracle, Wave 4 + Wave 5 zero-fork, Layer 1 FSM & P6, Turnstile, SHRINCS, Rule B, Lean)
sbt test

# 2. Verify Rule B vectors, descriptor import (691 negative cases), 9/9 classical Ergo derivation vectors, Scheme 101 recovery & 10-addr HD demo
mkdir -p target
sbt --error "run export-rule-b-vectors" > target/rule-b-live.json
node scripts/verify-rule-b-vectors.mjs docs/rule-b-test-vectors.json target/rule-b-live.json
node scripts/test-rule-b-sdk.mjs
node scripts/demo-rule-b-hd-slhdsa.mjs

# 3. Verify Pure-JS SLH-DSA SDK (4/4 ACVP, 8/8 spend vectors, 34 guards, FIPS 205 mod-15 oracle) & JS -> Scala verifier (6/6)
mkdir -p target
node scripts/verify-slhdsa-wallet-sdk.mjs --emit-bundle target/js-slhdsa.json
sbt --error "run verify-js-slhdsa-tx target/js-slhdsa.json"

# 4. Run Wallet-Mode PQ Readiness Scorecard tests, Migration Simulator tests (1,440 HTML combos) & docs/claims guard
node scripts/test-pq-readiness-scorecard.mjs
node scripts/test-migration-simulator.mjs
node scripts/check-docs-consistency.mjs

# 5. Run Layer 2 hardware calibration in a clean forked JVM (prints anonymous Discourse report for ErgoForum #5447)
sbt benchSlhDsa
```

---

## Verified Highlights & Honest Scope Boundaries

- **Live Ergo Mainnet micro-PoCs (NOT an audit substitute):**
  - **Stateless Pure `SLH-DSA-SHA2-128s` (`Scheme 2`):** 2-UTXO Mode `0 + 2` batch in Block `#1,935,300` (`0.0031 ERG`, `0 B` Schnorr on both inputs).
  - **Stateless Hybrid `SLH-DSA-SHA2-128s` (`Scheme 101`):** Mode `0` + Mode `1` (`0 B` Schnorr recovery) in Block `#1,937,559` and Testnet `#695,866`/`#695,868` ([formal/NETWORK.md](formal/NETWORK.md); single-machine keygen, not hardware isolation).
  - **Optional Stateful Track B, Stub64 + `VaultDepositBox` & NUMS Canary `#0`:** Blocks `#1,931,687` (`3/3`), `#1,935,168..#1,935,179` (`15/15`), and Canary `#0` (`9fveNG...`, `#1,931,675` + `#1,931,687`, `0.012 ERG`, rent-free through `#2,982,872`, first rent-eligible `#2,982,873`; positive-only signal). Full ledger: [docs/EVIDENCE-LOG.md](docs/EVIDENCE-LOG.md).
- **Offline Reference-Node, Cross-Runtime & Formal Verification:** `180/180` Scala tests across `28` suites; Lean 4 proofs (`194` named theorems + `8` projections = `202` audited entries in [formal/REVIEW.md](formal/REVIEW.md)); unmodified upstream `sigma-rust` (`develop@e8689340`, `ergo-lib 0.29.0`) -> Scala `SigmaPropVerifier` Hybrid Mode `0` co-signing ([`docs/upstream-sigma-rust-hybrid-cosign-bundle-v1.json`](docs/upstream-sigma-rust-hybrid-cosign-bundle-v1.json)); deployable-without-fork, offline-tested `ZeroForkPqShortcuts.scala` + `DirectValueWotsOracle.scala` (`ergo-6.0.8.jar` wire gate `150/150` [`c47b41a5...`] + `sigma-rust@e8689340` `21/21` parity: Variant C `82,478` = `-21,922` vs frozen, `630 B` `Arm-Then-Finalize`, WOTS+ oracle `48-bit` `2,514 B` / `17,180` and `64-bit` `2,633 B` / `17,902` cost, no live Mainnet tx yet); Wave 2 `ergo-6.0.8.jar` protocol replays (`187/187` checks [`6a982657...`]: `ergo#2251` `200,000`-claim hard-fork proof + v4-only `var(126)` unchecked soft-fork carriage, `M1` 3-vector `tx.id` + `witnessSerializedId` malleability [`28/28`], and proposed `0xBB` `ProveSlhDsa(pk)` `37 B` / `74 B` unchecked soft-fork carriage & `MatchError` guard [`118/118`]); real `ergo-6.0.8.jar` `CandidateGenerator` block assembly (`470` P2PK tx/blk, `107` 20-in, `59` 40-in, `70` L0 Pure assembled [`68..73` by ordering, `103,482` median; `69` formula-modeled at `104,400`]) and `145,091`-entry `reg01` AVL+ curve (`W_max = 46` selected batch, `45..48` empty `regMiner`, `24..31` with `regMiner`); Rev 5 Section 5 Carrier A (`30/30` pass to `65,535 B` across P2PK, 2-way `COR`, `2-of-3` `CTHRESHOLD`, `TrueProp`) and Layer 2 `277 B` 2-input soft-fork carriage `ergo-6.0.8.jar` replays; sanitized Mainnet P2S Census v2 (`#1,940,080..#1,940,090`, `75/75` contracts = `99.609%`, [`MAINNET-PQ-P2S-CENSUS-V2-SNAPSHOT.json`](docs/MAINNET-PQ-P2S-CENSUS-V2-SNAPSHOT.json)); local-only `sigmastate` (`40212134`, incl. production `compileForDeployment`) vs `sigma-rust` (`13233575`) `0xBA` differential (**`11,130` 7-category cases, `0` discrepancies, `816` Cat 7, `observation_sha256 b5c25eb2...`, `receipt.json 9de70215...`**), `75,000`-row `6.0.8` fuzz (`06dfd0b9`), and Pi 5 (`55d2be8`) calibration. Most `ergo-6.0.8.jar` results were repeated on `ergo-6.0.9.jar` (released 2026-12-28) with unchanged vault verdicts, sizes and costs; the [recheck note](docs/EVIDENCE-LOG.md#0-recheck-on-ergo-node-609-2026-12-28) gives the exact scope.
- **Wave 4 Zero-Fork Contracts (offline-tested, unaudited, no live Mainnet tx yet):** [`ZeroForkShrincsVaults.scala`](src/main/scala/ergo/quantum/ZeroForkShrincsVaults.scala) (`303/303` `ergo-6.0.8.jar` [`fe928868...`] + `45/45` `sigma-rust@e8689340`): `138 B` P2MR `528 B` `W_1shot-C` `1,365 B` / `334` tx/blk, `W_Kshot-C` `h=10` `321` tx/blk, `6-of-10` Per-Guard `R4` `7,062 B` / `149` tx/blk + `50,070 B` Leaf 1 `SLH-DSA` recovery. [`ZeroForkBurnAndZeroJoin.scala`](src/main/scala/ergo/quantum/ZeroForkBurnAndZeroJoin.scala) (`136/136` `ergo-6.0.8.jar` [`be27b3b6...`] + `102/102` `sigma-rust@e8689340`): `Burn-On-Expire` `32 B` witness `883 B` / `434` tx/blk reveal, `PQ-ZeroJoin` J1 `k_max = 58/125` gives equal-denomination input-output unlinkability; J2 (`110/117`) publishes the input-to-output permutation and is only a non-anonymous batching benchmark requiring exact-denomination, token-free inputs.
- **Wave 5 Zero-Fork Breakthroughs (offline-tested, unaudited, no live Mainnet tx yet; external human audit required):** [`ZeroForkWave5Breakthroughs.scala`](src/main/scala/ergo/quantum/ZeroForkWave5Breakthroughs.scala) (`103/103` `ergo-6.0.8.jar` [`ecb1c303...`] + `57/57` `sigma-rust@e8689340`; `186/186` [`6512481a...`] + `53/53`): drop-in Zero-Copy `WOTS+C` (same `528 B` keys/sigs, `1,304 B` P2MR) `367` P2MR / `399` Inline tx/blk (`407` Inline at `w=16 S=352`; `432 B` sig at `w=32 S=570`); `W_v2-C` hardened HD consolidation `2,520-2,808` PQ UTXOs/blk vs classical 40-in P2PK `2,360` at `500k` reserve (`M=40` reaches `2,520` only with the Zero-Copy anchor, plain `M=40` ties at `2,360`; `M=200` `2,800` is `+7.7%` vs modeled classical 200-in `2,600`; `2,808` at `M=1,404`) and `2,720-3,000` vs `2,520` at `0` reserve; `PQ-ZeroJoin` Mode J3 true `O(k)` unlinkable joins (size-capped `k_max = 125`, `138/125` on the J1/J2 cost/size convention, `467,957` block cost at `k=64`, `960-1,056` anonymous participants/blk across separate joins of `k <= 125`, `1,056` at `k=32` and `0` reserve); hardware `Split-R*` (`23.9x` fewer device hashes, `< 4 KB` RAM; `321` = `1` sum check + `320` chain steps, `353` with `32` secret PRFs (`21.7x`), `354` with `R_dev` PRF; no physical Bolos timing yet).
- **Remaining Open Gates Before Mainnet Custody or Soft-Fork Activation:** Independent external human audit of contracts and prototypes; Ergo node-level wiring of `layer2SlhDsaEnabled` and upstream PRs after maintainer alignment on `P1-P6`; physical non-SHA2 ARM64 (Pi 4), non-SHA-NI x86-64, and ARM64 `sigma-rust` calibration; full upstream CI & multi-node DevNet/Testnet activation; live Nautilus/Satergo UI check & physical Ledger `os_seed.h` smoke test; and `ergo#2251` fix or multi-token box splitting (`<= 858 B`).

## Additional Reference Documents

- **[docs/EVIDENCE-LOG.md](docs/EVIDENCE-LOG.md)** - Node `6.0.9` recheck, historical Testnet/Mainnet proof ledgers, `v2-hardened` changelog, and 11-family stateful benchmarks.
- **[DESIGN.md](DESIGN.md)** & **[docs/DRAFT-EIP-PQ-VAULT-STANDARD.md](docs/DRAFT-EIP-PQ-VAULT-STANDARD.md)** - Stateful WOTS+/XMSS vaults, DAOs, Eltoo, Inheritance, and `VaultDepositBox`.
- **[docs/BRIDGE-FACTORING-HARDENING.md](docs/BRIDGE-FACTORING-HARDENING.md)** - Factoring risks in bridge TSS schemes and zero-Paillier BIP-340 FROST companion.
- **[docs/RELEASE-NOTES-v2.0.0-hardened.md](docs/RELEASE-NOTES-v2.0.0-hardened.md)** - Historical `v2.0.0-hardened` release snapshot.

## License

MIT - Copyright (c) 2026 A. Shannon.
