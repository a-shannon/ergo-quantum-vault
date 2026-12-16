# Ergo Post-Quantum Migration Architecture & Zero-Fork Quantum Vaults

**Evaluation-ready post-quantum migration architecture, formal models, wallet SDKs, and zero-fork Ergo Sigma v6 (`treeVersion = 3`) reference implementations for Ergo core protocol and wallet developers. Unaudited pre-production reference code.**

[Master Architecture Dossier](docs/PQ-MIGRATION-ARCHITECTURE.md) | [Wallet & SDK Spec (`SLH-DSA` + EIP-0055)](docs/WALLET-INTEGRATION-SLHDSA.md) | [Lean 4 Formal Review](formal/REVIEW.md) | [Security Audit Pack](SECURITY_AUDIT_PACK.md) | [CI Workflow](.github/workflows/ci.yml) | [MIT License](LICENSE)

---

## Start Here (15-Minute Evaluation Entry Points)

- **Protocol & Consensus Developers:** Read **[docs/PQ-MIGRATION-ARCHITECTURE.md](docs/PQ-MIGRATION-ARCHITECTURE.md)** for the four-layer architecture (Layer 0 zero-fork stateless `SLH-DSA`, Layer 1 dormant break-glass Rev 5 + executable Scala model, Layer 2 native `0xBA` `ErgoTree v4`, Layer 3 `EIP-0045` `0xB9` privacy boundary), the unified threat model, Layer 1 reduced-`SigmaBoolean` shadowing matrix, token-destination & `ergo#2251` analysis, activation matrix, honest maturity table, and open protocol crossroads.
- **Wallet & SDK Developers (Nautilus, Satergo, Minotaur, SAFEW, Fleet SDK, Ledger):** Read **[docs/WALLET-INTEGRATION-SLHDSA.md](docs/WALLET-INTEGRATION-SLHDSA.md)** for EIP-0055 Rule B derivation, Scheme `2` v3-stub vs v4-`0xBA` address disambiguation, authenticated `ergo-pq-descriptor/v1` import, Mode `0/1/2/3` wire ABI, Hybrid Mode `0` classical co-signing, `M1` non-Schnorr `tx.id` malleability, `ergo#2251` multi-token box splitting, machine-readable spend vectors (`docs/slhdsa-spend-vectors-v1.json`), and the `C-DER..C-HW` conformance checklist.
- **Independent Formal Reviewers:** Check **[formal/REVIEW.md](formal/REVIEW.md)** (Lean 4 Pure & Hybrid `SLH-DSA` proofs, `93` theorems, `5,121` synthetic + `16` ACVP replays) and **[formal/NETWORK.md](formal/NETWORK.md)** (live Ergo Mainnet Block `#1,937,559` and Testnet `#695,866`/`#695,868` Hybrid spends).
- **Interactive Browser Lab:** Open the hosted zero-dependency Pure-JS WOTS+/XMSS/Rule-B playground at **[https://a-shannon.github.io/ergo-quantum-vault/](https://a-shannon.github.io/ergo-quantum-vault/)** (source: [docs/index.html](docs/index.html)).

---

## Four-Layer Migration Summary

| Layer | Core Mechanism | Fork Required? | Key Specifications & Reference Code |
| :--- | :--- | :---: | :--- |
| **Seed Layer (EIP-0055)** | Rule B (`ergo-pq/v1`) hardened SLIP-0010 hierarchy (`pq/429'/account'/scheme'/use'/index'`) + authenticated `ergo-pq-descriptor/v1` | **None** | [EIP-0055 PR #112](https://github.com/ergoplatform/eips/pull/112) \| [Rule B Draft](docs/DRAFT-EIP-RULE-B-KEY-DERIVATION.md) \| [Rule B SDK](scripts/ergo-pq-rule-b.mjs) \| [Vectors](docs/rule-b-test-vectors.json) |
| **Layer 0 (Live Today)** | **Stateless NIST FIPS 205 `SLH-DSA-SHA2-128s`** (`64 B` stub, `107 B` resting box, `0` NFT, `0` registers, `0` leaf state): Pure Scheme `2` (`ergo-slhdsa-pure-v1`) + Separate-Cold-Escape Hybrid Scheme `101` (`ergo-slhdsa-hybrid-v1`). Optional research: 10 stateful WOTS+/XMSS families + zero-fork `SHRINCS`. | **None** (`treeVersion = 3`) | [StatelessSlhDsaVaults.scala](src/main/scala/ergo/quantum/StatelessSlhDsaVaults.scala) \| [Pure-JS Wallet SDK](scripts/ergo-pq-slhdsa-wallet.mjs) \| [Spend Vectors](docs/slhdsa-spend-vectors-v1.json) \| [Lean 4](formal/REVIEW.md) |
| **Layer 1 (Emergency)** | **Dormant Ratchet-Armed Break-Glass (Rev 5):** 3-tree AVL+ `PQ_REGISTRY`, `Manifest M[h]`, `513/1024` arm ratchet, Sigma-leaf shadowing (Lane 1 `0x01`/`0x04`, Lane 2 commit-reveal, optional disabled Lane 3 STARK Turnstile, Lane 4 drip `D(v)`). | Peacetime soft fork | [Layer 1 Rev 5 Draft](docs/DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md) \| [Executable Model](src/main/scala/ergo/quantum/Layer1BreakGlassModel.scala) \| [Turnstile Analysis](docs/TURNSTILE-PROOF-OF-SEED-STARK-DESIGN.md) \| [2026 Census](docs/MAINNET-PQ-EXPOSURE-CENSUS-2026.md) |
| **Layer 2 (Native PQ)** | **Native `verifySlhDsaSha2_128s` Opcode (`0xBA`, `ErgoTree v4`):** `104 B` output-binding custody tree, `18,036` projected `1in/2out` Mainnet node cost (`~5.8x` lower than Layer 0 Pure stub `104,400`), `~156` tx/blk; optional decoupled `SHRINCS` (`0xBB`). | Soft fork (`ErgoTree v4`) | [Layer 2 `0xBA` Draft](docs/DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md) \| [Node Benchmark (`sbt benchSlhDsa`)](src/main/scala/ergo/quantum/SlhDsaNodeBenchmark.scala) \| [SHRINCS Dossier](docs/SHRINCS-ERGO-FEASIBILITY-AND-BENCHMARK.md) |
| **Layer 3 (Optional)** | **Composable Privacy & Signature Aggregation (`EIP-0045`, `0xB9`):** Decoupled soft fork requiring Private-Witness ZK + QROM audit; never blocks Layers 0-2. | Independent soft fork | [Layer 3 Privacy Boundary](docs/LAYER3-COMPOSABLE-PRIVACY-BOUNDARY.md) |

---

## Quick Verification Commands

Requires **JDK 17+**, **sbt**, and **Node.js 22+** (tested in CI on Node `22` and `24`; on Windows use Git Bash or PowerShell 7+ since Windows PowerShell 5.1 `>` writes UTF-16; Lean `4.24.0` optional for local formal replay, verified in CI).

```bash
# 1. Run all 107 Scala tests across 22 suites (Layer 0, Layer 1 model, Turnstile, SHRINCS, Rule B, Lean vectors)
sbt test

# 2. Verify EIP-0055 Rule B vectors, authenticated descriptor import (76 negative cases) & 10-address HD demo
mkdir -p target
sbt --error "run export-rule-b-vectors" > target/rule-b-live.json
node scripts/verify-rule-b-vectors.mjs docs/rule-b-test-vectors.json target/rule-b-live.json
node scripts/test-rule-b-sdk.mjs
node scripts/demo-rule-b-hd-slhdsa.mjs

# 3. Verify Pure-JS SLH-DSA-SHA2-128s wallet SDK (4/4 ACVP sigVer, 8/8 spend vectors: 6 sig-bearing + 2 Mode 3) & JS -> Scala SigmaPropVerifier (6/6 expected verdicts: 5 accept, 1 reject)
mkdir -p target
node scripts/verify-slhdsa-wallet-sdk.mjs --emit-bundle target/js-slhdsa.json
sbt --error "run verify-js-slhdsa-tx target/js-slhdsa.json"

# 4. Run Layer 2 hardware calibration in a clean forked JVM (prints anonymous Discourse report for ErgoForum #5447)
sbt benchSlhDsa

# 5. Run live Sigma v6 demo, stateful Pure-JS browser SDK cross-check, and docs/count consistency guard
sbt "run demo"
mkdir -p target
sbt --error "run export-js-tx-fixture L5-256" > target/fix.json
node scripts/verify-js-tx-sdk.mjs target/fix.json target/js-tx.json
sbt --error "run verify-js-tx target/fix.json target/js-tx.json"
node scripts/check-docs-consistency.mjs
```

---

## Verified Highlights & Honest Scope Boundaries

- **Live Ergo Mainnet micro-PoCs (NOT an audit substitute):**
  - **Stateless Pure `SLH-DSA-SHA2-128s` (`Scheme 2`):** 2-UTXO Mode `0` + Mode `2` batch confirmed in Block `#1,935,300` (`0.0031 ERG`, `0 B` Schnorr on both inputs).
  - **Stateless Hybrid `SLH-DSA-SHA2-128s` (`Scheme 101`):** Mode `0` (SLH-DSA + Schnorr) and Mode `1` (separate-key `0 B` Schnorr recovery) confirmed in Block `#1,937,559` and Testnet `#695,866`/`#695,868` ([formal/NETWORK.md](formal/NETWORK.md); single-machine key generation, does not demonstrate hardware isolation).
  - **Optional Stateful Track B & Stub64 + `VaultDepositBox`:** Confirmed in Blocks `#1,931,687` (`3/3`) and `#1,935,168..#1,935,179` (`15/15`), plus **NUMS Canary `#0`** (`9fveNG...`, Block `#1,931,675` + `#1,931,687`, `0.012 ERG`, rent-free window through `#2,982,872`, first rent-eligible `#2,982,873`; positive-only signal, silence is not a safety signal). Full ledger in [docs/EVIDENCE-LOG.md](docs/EVIDENCE-LOG.md).
- **Offline Reference-Node & Formal Verification:** `107/107` Scala tests across `22` suites; Lean 4 model proofs ([formal/REVIEW.md](formal/REVIEW.md)); offline `ergo-6.0.8.jar` wire gates for stateless `SLH-DSA` (`51/51`), Track B (`39/39`), and zero-fork `SHRINCS` (`47/47`, offline only, no live tx broadcast yet); local-only `sigmastate` (`232ce5f5`) and `sigma-rust` (`8f38782e`) Layer 2 `0xBA` prototypes (`10,314`-case cross-impl conformance + Raspberry Pi 5 `55d2be8` calibration).
- **Remaining Open Gates Before Mainnet Custody or Soft-Fork Activation:** Independent external human audit of contracts and prototypes; deployment-identified feature gating in `sigmastate`/`sigma-rust` (replacing numeric `activatedVersion >= 4`); physical non-SHA2 ARM64 (Pi 4), non-SHA-NI x86-64, and ARM64 `sigma-rust` calibration; full upstream CI & multi-node DevNet/Testnet activation; physical Ledger `os_seed.h` smoke test; and `ergo#2251` fix or multi-token box splitting (`<= 858 B`).

## Additional Reference Documents

- **[docs/EVIDENCE-LOG.md](docs/EVIDENCE-LOG.md)** - Historical Testnet/Mainnet proof ledgers, `v2-hardened` changelog, and full 11-family stateful WOTS+/XMSS benchmark tables.
- **[DESIGN.md](DESIGN.md)** & **[docs/DRAFT-EIP-PQ-VAULT-STANDARD.md](docs/DRAFT-EIP-PQ-VAULT-STANDARD.md)** - Register ABIs and cryptographic equations for stateful WOTS+/XMSS vaults, DAOs, Eltoo, Inheritance, and `VaultDepositBox`.
- **[docs/BRIDGE-FACTORING-HARDENING.md](docs/BRIDGE-FACTORING-HARDENING.md)** - Factoring risks in bridge TSS schemes and the local zero-Paillier BIP-340 FROST companion.
- **[docs/RELEASE-NOTES-v2.0.0-hardened.md](docs/RELEASE-NOTES-v2.0.0-hardened.md)** - Historical `v2.0.0-hardened` release snapshot.

## License

MIT - Copyright (c) 2026 A. Shannon.
