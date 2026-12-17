# Ergo Post-Quantum Migration Architecture & Zero-Fork Quantum Vaults

**Evaluation-ready post-quantum migration architecture, formal models, wallet SDKs, and zero-fork Ergo Sigma v6 (`treeVersion = 3`) reference implementations for Ergo core protocol and wallet developers. Unaudited pre-production reference code.**

[Maintainer 3-Min Brief](docs/MAINTAINER-DECISION-BRIEF.md) | [Ecosystem Fallout Matrix](docs/ECOSYSTEM-DEFI-FALLOUT-MATRIX.md) | [Master Architecture Dossier](docs/PQ-MIGRATION-ARCHITECTURE.md) | [Wallet 1-Page Quickstart](docs/WALLET-QUICKSTART-CHECKLIST.md) | [Wallet & SDK Spec](docs/WALLET-INTEGRATION-SLHDSA.md) | [Migration Simulator](https://a-shannon.github.io/ergo-quantum-vault/migration-simulator.html) ([source](docs/migration-simulator.html)) | [Lean 4 Formal Review](formal/REVIEW.md) | [Security Audit Pack](SECURITY_AUDIT_PACK.md) | [CI](.github/workflows/ci.yml) | [MIT License](LICENSE)

---

## Start Here (15-Minute Evaluation Entry Points)

- **Maintainers (3-Minute Decision Pack):** Start with **[docs/MAINTAINER-DECISION-BRIEF.md](docs/MAINTAINER-DECISION-BRIEF.md)** (5-bullet TL;DR, `P1-P6` Decision Card, global migration scenarios), **[docs/ECOSYSTEM-DEFI-FALLOUT-MATRIX.md](docs/ECOSYSTEM-DEFI-FALLOUT-MATRIX.md)** (Q-Day clock, arm/disarm asymmetry, live-decoded Rosen/SigmaUSD/Dexy/ErgoMixer/CEX crisis playbook), and the interactive **[Mainnet Migration Simulator](https://a-shannon.github.io/ergo-quantum-vault/migration-simulator.html)** ([HTML source](docs/migration-simulator.html), [CLI](scripts/ergo-pq-migration-simulator.mjs)). For full protocol depth, read **[docs/PQ-MIGRATION-ARCHITECTURE.md](docs/PQ-MIGRATION-ARCHITECTURE.md)**.
- **Wallet & SDK Developers (Nautilus, Satergo, Minotaur, SAFEW, Fleet SDK, Ledger):** Start with the 1-page **[docs/WALLET-QUICKSTART-CHECKLIST.md](docs/WALLET-QUICKSTART-CHECKLIST.md)** (`@fleet-sdk/core@0.6.4` + unmodified upstream `sigma-rust@e8689340` verified co-signing, `ergo-lib-wasm-nodejs@0.28.0` version-floor warning, copy-paste Ledger Bolos C smoke test), then **[docs/WALLET-INTEGRATION-SLHDSA.md](docs/WALLET-INTEGRATION-SLHDSA.md)** (`C-DER..C-HW`, `docs/slhdsa-spend-vectors-v1.json`).
- **Independent Formal Reviewers:** Check **[formal/REVIEW.md](formal/REVIEW.md)** (Lean 4 Pure & Hybrid `SLH-DSA` proofs, `93` theorems, `5,121` synthetic + `16` ACVP replays) and **[formal/NETWORK.md](formal/NETWORK.md)** (live Ergo Mainnet Block `#1,937,559` and Testnet `#695,866`/`#695,868` Hybrid spends).
- **Interactive Browser Lab:** Open the hosted zero-dependency Pure-JS WOTS+/XMSS/Rule-B playground at **[https://a-shannon.github.io/ergo-quantum-vault/](https://a-shannon.github.io/ergo-quantum-vault/)** (source: [docs/index.html](docs/index.html)).

---

## Four-Layer Migration Summary

| Layer | Core Mechanism | Fork Required? | Key Specifications & Reference Code |
| :--- | :--- | :---: | :--- |
| **Seed Layer (EIP-0055)** | Rule B (`ergo-pq/v1`) hardened SLIP-0010 hierarchy (`pq/429'/account'/scheme'/use'/index'`) + authenticated `ergo-pq-descriptor/v1` | **None** | [EIP-0055 PR #112](https://github.com/ergoplatform/eips/pull/112) \| [Rule B Draft](docs/DRAFT-EIP-RULE-B-KEY-DERIVATION.md) \| [Rule B SDK](scripts/ergo-pq-rule-b.mjs) \| [Vectors](docs/rule-b-test-vectors.json) |
| **Layer 0 (Live Today)** | **Stateless NIST FIPS 205 `SLH-DSA-SHA2-128s`** (`64 B` stub, `107 B` resting box, `0` NFT, `0` registers, `0` leaf state): Pure Scheme `2` (`ergo-slhdsa-pure-v1`) + Separate-Cold-Escape Hybrid Scheme `101` (`ergo-slhdsa-hybrid-v1`). Optional research: 10 stateful WOTS+/XMSS families + zero-fork `SHRINCS`. | **None** (`treeVersion = 3`) | [StatelessSlhDsaVaults.scala](src/main/scala/ergo/quantum/StatelessSlhDsaVaults.scala) \| [Pure-JS Wallet SDK](scripts/ergo-pq-slhdsa-wallet.mjs) \| [Spend Vectors](docs/slhdsa-spend-vectors-v1.json) \| [Lean 4](formal/REVIEW.md) |
| **Layer 1 (Emergency)** | **Dormant Ratchet-Armed Break-Glass (Rev 5):** 3-tree AVL+ `PQ_REGISTRY`, `Manifest M[h]`, `513/1024` arm ratchet, Sigma-leaf shadowing (Lane 1 `0x01`/`0x04`, Lane 2 commit-reveal, optional disabled Lane 3 STARK Turnstile, Lane 4 drip `D(v)`). | Peacetime soft fork | [Layer 1 Rev 5 Draft](docs/DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md) \| [Executable Model](src/main/scala/ergo/quantum/Layer1BreakGlassModel.scala) \| [Turnstile Analysis](docs/TURNSTILE-PROOF-OF-SEED-STARK-DESIGN.md) \| [2026 Census](docs/MAINNET-PQ-EXPOSURE-CENSUS-2026.md) |
| **Layer 2 (Native PQ)** | **Native `verifySlhDsaSha2_128s` Opcode (`0xBA`, `ErgoTree v4`):** `104 B` payment + `277 B` batch custody (`40`-in `9,643 B`, `-96.95%`), `18,036` projected `1in/2out` Mainnet node cost (`~5.8x` lower than Layer 0 Pure stub `104,400`), `~156` tx/blk; optional decoupled `SHRINCS` (`0xBB`). | Soft fork (`ErgoTree v4`) | [Layer 2 `0xBA` Draft](docs/DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md) \| [Node Benchmark (`sbt benchSlhDsa`)](src/main/scala/ergo/quantum/SlhDsaNodeBenchmark.scala) \| [SHRINCS Dossier](docs/SHRINCS-ERGO-FEASIBILITY-AND-BENCHMARK.md) |
| **Layer 3 (Optional)** | **Composable Privacy & Signature Aggregation (`EIP-0045`, `0xB9`):** Decoupled soft fork requiring Private-Witness ZK + QROM audit; never blocks Layers 0-2. | Independent soft fork | [Layer 3 Privacy Boundary](docs/LAYER3-COMPOSABLE-PRIVACY-BOUNDARY.md) |

---

## Quick Verification Commands

Requires **JDK 17+**, **sbt**, and **Node.js 22+** (tested in CI on Node `22` for the SDK/evaluator and Node `24` for `utxo-recovery-compat`; on Windows use Git Bash or PowerShell 7+ since Windows PowerShell 5.1 `>` writes UTF-16; Lean `4.24.0` optional for local formal replay, verified in CI).

```bash
# 0. One-command cross-platform evaluator (--quick ~35-45s Node-only, --wallet, or --full ~3-4 min incl. sbt test)
node scripts/evaluate-all.mjs --quick

# 1. Run all 110 Scala tests across 22 suites (Layer 0, Layer 1 saturation & cadence, Turnstile, SHRINCS, Rule B, Lean vectors)
sbt test

# 2. Verify EIP-0055 Rule B vectors, authenticated descriptor import (111 negative cases), 9/9 classical dialects, Scheme 101 recovery & 10-address HD demo
mkdir -p target
sbt --error "run export-rule-b-vectors" > target/rule-b-live.json
node scripts/verify-rule-b-vectors.mjs docs/rule-b-test-vectors.json target/rule-b-live.json
node scripts/test-rule-b-sdk.mjs
node scripts/demo-rule-b-hd-slhdsa.mjs

# 3. Verify Pure-JS SLH-DSA-SHA2-128s wallet SDK (4/4 ACVP sigVer, 8/8 spend vectors, 27 builder guards) & JS -> Scala SigmaPropVerifier (6/6 expected verdicts: 5 accept, 1 reject)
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
- **Offline Reference-Node & Formal Verification:** `110/110` Scala tests across `22` suites; Lean 4 model proofs ([formal/REVIEW.md](formal/REVIEW.md)); unmodified upstream `sigma-rust` (`develop@e8689340`, `ergo-lib` `0.29.0` pre-release) -> Scala `SigmaPropVerifier` Hybrid Mode `0` co-signing committed in [`docs/upstream-sigma-rust-hybrid-cosign-bundle-v1.json`](docs/upstream-sigma-rust-hybrid-cosign-bundle-v1.json) (`mode=external-proof`, zero re-signing; local `@fleet-sdk/core@0.6.4` extension-parity probe; legacy `ergo-lib-wasm-nodejs@0.28.0` incompatible with `NonConsumedBytes`); Global Mainnet PQ Migration Simulator (`scripts/ergo-pq-migration-simulator.mjs`, `1,440`-case HTML parity test); offline `ergo-6.0.8.jar` wire gates for stateless `SLH-DSA` (`51/51`), Track B (`39/39`), and zero-fork `SHRINCS` (`47/47`, offline only, no live tx broadcast yet); local-only `sigmastate` (`1d584fb9`) and `sigma-rust` (`13233575`) Layer 2 `0xBA` prototypes verified across **`10,794` 7-category cross-impl cases (`0` discrepancies, `480` Category 7 parse/carrier/subst/adapter-compile cases, `receipt.json` `257b2434...`; `substitute_deserialize` & `eval` verified in native gate suites)**, proposed `277 B` batch custody (Scala JVM `1..40`-in `9,643 B` / `7,722` block cost; Rust `2`-in `8,236 B` real-signed parity), `75,000`-row `6.0.8` fuzz (`06dfd0b9`), and Raspberry Pi 5 (`55d2be8`) calibration.
- **Remaining Open Gates Before Mainnet Custody or Soft-Fork Activation:** Independent external human audit of contracts and prototypes; node-level wiring of `layer2SlhDsaEnabled` from Ergo deployment settings, a production Scala compiler deployment entrypoint, and upstream PR submission after maintainer alignment on `P1-P6`; physical non-SHA2 ARM64 (Pi 4), non-SHA-NI x86-64, and ARM64 `sigma-rust` calibration; full upstream CI & multi-node DevNet/Testnet activation; live Nautilus/Satergo UI check & physical Ledger `os_seed.h` smoke test; and `ergo#2251` fix or multi-token box splitting (`<= 858 B`).

## Additional Reference Documents

- **[docs/EVIDENCE-LOG.md](docs/EVIDENCE-LOG.md)** - Historical Testnet/Mainnet proof ledgers, `v2-hardened` changelog, and full 11-family stateful WOTS+/XMSS benchmark tables.
- **[DESIGN.md](DESIGN.md)** & **[docs/DRAFT-EIP-PQ-VAULT-STANDARD.md](docs/DRAFT-EIP-PQ-VAULT-STANDARD.md)** - Register ABIs and cryptographic equations for stateful WOTS+/XMSS vaults, DAOs, Eltoo, Inheritance, and `VaultDepositBox`.
- **[docs/BRIDGE-FACTORING-HARDENING.md](docs/BRIDGE-FACTORING-HARDENING.md)** - Factoring risks in bridge TSS schemes and the local zero-Paillier BIP-340 FROST companion.
- **[docs/RELEASE-NOTES-v2.0.0-hardened.md](docs/RELEASE-NOTES-v2.0.0-hardened.md)** - Historical `v2.0.0-hardened` release snapshot.

## License

MIT - Copyright (c) 2026 A. Shannon.
