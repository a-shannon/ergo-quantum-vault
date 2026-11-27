# Ergo Zero-Fork Quantum Vaults

**Complete zero-fork post-quantum custody, protocol, L2 channel, bridge & browser-SDK toolkit for Ergo Sigma v6 (`treeVersion = 3`): ten hash-only & hybrid architectures (Vaults A–J) — including Unlimited-Committee Dynamic PQ DAOs (`AvlTree 0x07`), Post-Quantum Eltoo Bidirectional Payment Channels, Sovereign PQ Inheritance / Dead-Man's Switch, AVL+ Out-of-Order Multi-Device XMSS, Pure-Hash PQ-HTLC Atomic Swaps, 3-of-5 PQ Bridge Guard Quorums, a Factoring-Free Bitcoin Taproot FROST (BIP-340) Companion, a zero-dependency Pure-JS Browser Tx SDK proven end-to-end against Scala `SigmaPropVerifier`, and 16/16 byte-for-byte parity verified against `ergo-6.0.3.jar`.**

[![CI](https://github.com/a-shannon/ergo-quantum-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-quantum-vault/actions/workflows/ci.yml)
[![Interactive Playground](https://img.shields.io/badge/Interactive%20Playground-GitHub%20Pages-ff6b35)](https://a-shannon.github.io/ergo-quantum-vault/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Interactive Browser Lab (Real RFC 7693 Blake2b-256 + Live Ergo Node v6 Tx Builder):** Build & sign real Ergo Node v6 Vault B JSON transactions right in your browser, generate bit-exact Ergo XMSS keys, simulate *"The Day `secp256k1` Broke"*, test **Sovereign PQ Inheritance (Vault J)**, manage an **Unlimited AVL+ PQ DAO (Vault H)**, and battle-test a **Post-Quantum Eltoo Payment Channel (Vault I)** live at **[a-shannon.github.io/ergo-quantum-vault](https://a-shannon.github.io/ergo-quantum-vault/)**.

---

## Why This Matters

Most UTXO and account-based blockchains cannot give users, DAOs, payment channels, atomic swaps, or cross-chain bridges post-quantum spend authorization without a contentious soft/hard fork. Even worse, stateful hash-based signature schemes (XMSS / WOTS+) normally suffer from three operational bottlenecks: **accidental one-time leaf reuse**, **strictly sequential single-device signing**, and **fixed committees that cannot add/revoke/rotate guardians without redeployment**.

Ergo's **eUTXO model + Sigma v6 (`blake2b256`, native consensus `AvlTree`, typed registers, `Box.bytesWithoutRef` output introspection, and singleton NFTs)** solves **all three** today with **zero protocol changes**:

1. **Three native stateful PQ patterns enforced by consensus:**
   - **Vault B** enforces strictly monotonic `R4 = leafIndex + 1` plus a last-leaf anti-bricking guard (`leafIndex + 1 < maxLeaves`).
   - **Vault F** stores an `InsertOnly` (`0x01`) **native `AvlTree` nullifier set** in `R5` (constant 33-byte digest!), letting **multiple independent devices** spend **any leaf in any order (`#777 -> #3 -> #512`) with zero off-chain sync** at just **1.18%–1.20%** of a 1M block!
   - **Vault H** stores an **unlimited, dynamically mutable committee of PQ guardians** inside ONE 33-byte `AvlTree` (`AllOperationsAllowed 0x07`, `guardianKey -> root || leafIndex`), supporting consensus-verified **Treasury Spend**, **Add Guardian**, **Revoke Compromised Guardian**, and **Infinite Root Rotation** at **2.35%–2.51%** of a block!
2. **Post-Quantum Eltoo Channels (Vault I) & Sovereign PQ Inheritance (Vault J) Today:**
   - **Vault I (PQ Eltoo Payment Channel):** 1,023 instant off-chain WOTS+ updates (`0 L1 fee`, zero `secp256k1`, zero toxic revocation state, `O(1)` watchtower storage), 1-block Cooperative Close (**2.23%**), Watchtower Supersede (**2.29%**), and permissionless **0-signature Timeout Finalize (`243` cost = `0.02%`)**!
   - **Vault J (Sovereign PQ Inheritance / Dead-Man's Switch):** Owner checks in, rotates their on-chain will (`heirRoot`), or vetoes premature heir claims in 1 block (**1.16%–1.24%**); permissionless 3-year rent refresh **never** resets `lastCheckInHeight`; after 1 year of silence + 30-day grace window, anyone finalizes inheritance with **0 signatures (`190` cost = `0.02%`)**!
3. **End-to-End Factoring-Free Cross-Chain Bridge Custody (Vault E + `FactoringFreeFrost`):**
   - `FactoringFreeFrost.scala` provides a **zero-Paillier / zero-RSA 3-of-5 Pedersen DKG + 2-round BIP-340 Bitcoin Taproot Schnorr** signer (verified against official Bitcoin BIP-340 Test Vectors #0 & #1) paired directly with **Ergo Vault E (3-of-5 PQ Guard Sign)** over an untouched `NftGatedTreasuryLockScript`!
4. **Zero-Dependency Pure-JS Browser Transaction SDK Proven Against Real Scala `SigmaPropVerifier`:**
   - `docs/ergo-pq-blake2b.js` + `docs/ergo-pq-tx-sdk.js` implement RFC 7693 `Blake2b-256`, Sigma VLQ/ZigZag `ValueSerializer`, canonical `ErgoBoxCandidate.bytesWithoutRef`, and full Ergo Node v6 `/transactions` JSON construction & WOTS+ signing in pure JavaScript — **proven end-to-end in CI by feeding JS-built transactions directly into Scala `SigmaPropVerifier` (`sigma-state 6.0.3`, `ok = true`, `0 B` Schnorr proof!)**.

---

## Ten Zero-Fork Vault Families + Bridge & Browser SDK Toolkit

| Component | Core Mechanism | Security Assumptions | Role |
| --- | --- | --- | --- |
| **Vault A** (`CommitRevealVaultScript`) | Two-stage `Idle -> Armed -> Reveal` ("Guy Fawkes") anchored to consensus `HEIGHT + minDelay` + anti-grief bond | Pure `blake2b256` (+ no `minDelay`-block 51% censorship) | Ultra-tiny cold storage (**0.04%** block cost, `39 B` witness) |
| **Vault B** (`statefulWotsVaultScript`) | 1-tx atomic randomized WOTS+ ($w=16$) + tweakable Merkle tree (1,024 keys), monotonic `R4 = leafIndex + 1`, last-leaf guard | Pure `blake2b256` second-preimage (L1/L3/L5) | Pure hash-only single-device quantum shelter |
| **Vault C** (`hybridTimelockVetoVaultScript`) | Everyday `proveDlog` enters a `720`-block (~24h) staging box; offline WOTS+ key can **instantly veto & sweep** (`0 B` Schnorr) | `secp256k1` normal UX + pure `blake2b256` emergency override | Practical cold wallets & high-value vaults today |
| **Vault D** (`thresholdDaoVaultScript`) | **2-of-3 PQ DAO Treasury**: 3 guardian XMSS roots (`R4`) + independent counters (`R5`), distinct signers | Pure `blake2b256`, **zero ECC**, **zero Paillier/RSA** | Fixed-committee DAO treasuries & cold reserves |
| **Vault E** (`bridgeGuardQuorum3of5Script` + `NftGatedTreasuryLockScript`) | **3-of-5 PQ Bridge Guard Sign + Untouched Lock Box**: 2-input settlement where Lock Box checks only `guardNftId` | Pure `blake2b256`, **zero ECC**, **zero Paillier/RSA** | Zero-downtime PQ upgrade for Rosen-style bridges |
| **Vault F** (`avlNullifierWotsVaultScript` + `AvlNullifierProver`) | **AVL+ Out-of-Order Multi-Device XMSS**: `R5: AvlTree` (`InsertOnly 0x01`) tracks spent leaves so disjoint devices spend in **any order** | Pure `blake2b256` + native Ergo AVL+ consensus | Multi-device / hardware + watchtower parallel custody |
| **Vault G** (`pqHtlcSwapScript`) | **Pure-Hash PQ-HTLC Atomic Swap**: single-use 16B/32B WOTS+ leaf keys for Claim & Refund, `SELF.id`-bound | Pure `blake2b256`, **zero ECC**, **zero Merkle tree** | Quantum-resistant cross-chain & P2P atomic swaps |
| **Vault H** (`dynamicAvlDaoVaultScript` + `AvlCommitteeProver`) | **Unlimited-Committee Dynamic PQ DAO**: `R4: AvlTree` (`0x07`) maps `guardianKey -> root \|\| leafIdx` with Spend, Add, Revoke & Rotate | Pure `blake2b256` + native Ergo AVL+ (`0x07`) | Unlimited scalable PQ DAOs with infinite root rotation |
| **Vault I** (`pqEltooChannelScript`) | **Post-Quantum Eltoo Payment Channel**: 1,023 off-chain WOTS+ updates, leaf `#1023` Coop Close, Watchtower Supersede & 0-sig Finalize | Pure `blake2b256`, **zero ECC**, zero toxic state | High-frequency post-quantum L2 micropayments on Ergo |
| **Vault J** (`pqInheritanceVaultScript`) | **Sovereign PQ Inheritance / Dead-Man's Switch**: owner heartbeat + will rotation + instant veto, non-resetting rent refresh, 0-sig heir finalize | Pure `blake2b256`, **zero ECC**, zero trusted third party | Lawyer-free sovereign post-quantum estate planning |
| **FROST Companion** (`FactoringFreeFrost.scala`) | 3-of-5 Pedersen DKG + 2-round **BIP-340 Bitcoin Taproot Schnorr** (`64 B` sig, attributable fault detection) | Pure `secp256k1` DLOG (**0 Paillier / 0 RSA**) | Factoring-free Bitcoin custody paired with Ergo Vault E |
| **Browser Tx SDK & Custody CLI** | `docs/ergo-pq-blake2b.js`, `docs/ergo-pq-tx-sdk.js`, `EncryptedXmssKeystore`, `EscapeWatchtower`, `NodeRestSerializer` | End-to-end JS → Scala `SigmaPropVerifier` proven in CI | Zero-dependency web wallet signing + offline custody CLI |

---

## Real Measured Sigma v6 Benchmarks (`sigma-state 6.0.3`, `treeVersion = 3`)

Measured directly via `SigmaPropProver` + `SigmaPropVerifier` against Ergo's default `1,000,000` `maxBlockCost` reference (ErgoTree ceiling: `4,096 B`; node default `maxTransactionSize`: `98,304 B`; Merkle depth `10` = `1,024` keys):

| Vault | Operation | ErgoTree | Witness (`Ext`) | Schnorr Proof | Block Cost | % of 1M Block |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| **Vault A** (Commit-Reveal) | Tx1 Arm / Tx2 Reveal / Tx3 Slash | 887 B | 0 / 39 / 0 B | 0 B | **255 / 364 / 295** | 0.03–0.04% |
| **Vault B (L1-128)** | 1-Tx Partial Spend (`leaf 0 -> 1`) | 1,388 B | 748 B | 0 B | **11,053–12,510** | 1.11–1.25% |
| **Vault B (L3-192)** | 1-Tx Partial Spend (`leaf 0 -> 1`) | 1,420 B | 1,500 B | 0 B | **15,624–17,078** | 1.56–1.71% |
| **Vault B (L5-256)** | Zero-Key Storage-Rent Refresh | 1,372 B | 0 B | 0 B | **169** | 0.02% |
| **Vault B (L5-256)** | 1-Tx Partial Spend (`leaf 0 -> 1`) | 1,372 B | 2,508 B | 0 B | **19,626–21,514** | 1.96–2.15% |
| **Vault C (Hybrid L5-256)** | Normal Day: `proveDlog` Arm / Execute | 1,810 B | 0 B | 56 B | **868 / 902** | 0.09% |
| **Vault C (Hybrid L5-256)** | **EMERGENCY: Instant PQ Veto -> Vault B** | 1,810 B | 2,508 B | **0 B** | **20,001** | 2.00% |
| **Vault D 2-of-3 (L1-128)** | 2-of-3 DAO Spend (`G0 + G2`) | 1,729 B | 1,487 B | 0 B | **23,846** | 2.38% |
| **Vault D 2-of-3 (L3-192)** | 2-of-3 DAO Spend (`G0 + G2`) | 1,769 B | 2,991 B | 0 B | **33,489** | 3.35% |
| **Vault E 3-of-5 (L1-128)** | 2-In Bridge Release (`Lock = 26`) | 1,802 B | 2,228 B | 0 B | **35,442** | 3.54% |
| **Vault E 3-of-5 (L3-192)** | 2-In Bridge Release (`Lock = 26`) | 1,842 B | 4,484 B | 0 B | **51,013** | 5.10% |
| **Vault F AVL+ (L1-128)** | Out-of-Order Spend (`#777 -> #3 -> #512`) | 1,524 B | 819–854 B | 0 B | **11,789–11,996** | 1.18–1.20% |
| **Vault F AVL+ (L5-256)** | Out-of-Order Spend (`#777 -> #3 -> #512`) | 1,508 B | 2,579–2,614 B | 0 B | **20,328–20,884** | 2.03–2.09% |
| **Vault G PQ-HTLC (L1-128)** | Atomic Swap Claim / Refund | 890 B | 616 / 584 B | 0 B | **10,747 / 10,548** | 1.05–1.07% |
| **Vault G PQ-HTLC (L5-256)** | Atomic Swap Claim / Refund | 892 B | 2,216 / 2,184 B | 0 B | **20,548 / 19,993** | 2.00–2.05% |
| **Vault H Dynamic DAO (L1-128)** | Spend / Add / Revoke / Rotate / Rent | 2,666 B | 2,016 B | 0 B | **25,138 / 24,058 / 23,458 / 23,894 / 189** | 2.35–2.51% (0.02% rent) |
| **Vault H Dynamic DAO (L5-256)** | Spend / Add / Revoke / Rotate / Rent | 2,648 B | 5,468 B | 0 B | **42,172 / 40,311 / 41,466 / 40,924 / 189** | 4.03–4.22% (0.02% rent) |
| **Vault I PQ Eltoo (L1-128)** | CoopClose / Unilat / Supersede / **Finalize** | 2,312 B | 1,499 B (**0 B** fin) | 0 B | **22,322 / 22,906 / 22,915 / 243** | 2.23–2.29% (**0.02%** fin) |
| **Vault I PQ Eltoo (L5-256)** | CoopClose / Unilat / Supersede / **Finalize** | 2,294 B | 5,019 B (**0 B** fin) | 0 B | **39,886 / 41,863 / 40,740 / 243** | 3.99–4.19% (**0.02%** fin) |
| **Vault J Inheritance (L1-128)** | Heartbeat / Claim / Veto / **Finalize** / Rent | 2,113 B | 750 B (**0 B** fin) | 0 B | **11,626 / 11,873 / 12,435 / 190 / 296** | 1.16–1.24% (**0.02%** fin) |
| **Vault J Inheritance (L5-256)** | Heartbeat / Claim / Veto / **Finalize** / Rent | 2,095 B | 2,510 B (**0 B** fin) | 0 B | **21,424 / 19,398 / 21,220 / 190 / 296** | 1.94–2.14% (**0.02%** fin) |

### Official Ergo Reference Node `ergo-6.0.3.jar` Byte-for-Byte Parity (16/16)

Verified via `sbt "run node-parity http://127.0.0.1:19054"` against an isolated `ergo-testnet-6.0.3` (`appVersion=6.0.2-17-247cfeb4-SNAPSHOT`) REST API (`/script/p2sAddress` with `treeVersion = 3` + `/script/addressToTree`):

- **16/16 contracts** (`NftGatedTreasuryLock`, `Vault A`, `Vault B L1/L3/L5`, `Vault C Hybrid`, `Vault D 2-of-3`, `Vault E 3-of-5`, `Vault F AVL+`, `Vault G PQ-HTLC`, `Vault H Dynamic AVL DAO L1/L5`, `Vault I PQ Eltoo Channel L1/L5`, and `Vault J Sovereign Inheritance L1/L5`) achieved **`exactByteMatch = true`**.

---

## Quick Start & CLI Commands

Requires **JDK 17+**, **sbt**, and (optionally) **Node.js 18+** for browser SDK parity & cross-verification.

```bash
# Run all 16 Scala tests across 6 suites (Vaults A-J, FROST BIP-340, encrypted keystore, Watchtower, live bridge rotation)
sbt test

# Run live interactive Sigma v6 demo
sbt "run demo"

# Generate an AES-256-GCM encrypted offline XMSS keystore + public watch-only Vault Descriptor JSON
sbt "run keygen ./my-vault L5-256 your-strong-passphrase"

# Verify your encrypted keystore backup against its derived XMSS Merkle root
sbt "run verify-backup ./my-vault your-strong-passphrase"

# Verify 16/16 contracts byte-for-byte against your own running Ergo v6 reference node
sbt "run node-parity http://127.0.0.1:9052"

# Prove 100% Pure-JS Browser Tx SDK builds & signs real Ergo Node v6 txs verified by Scala SigmaPropVerifier!
sbt --error "run export-js-tx-fixture L1-128" > fix.json
node scripts/verify-js-tx-sdk.mjs fix.json js-tx.json
sbt --error "run verify-js-tx fix.json js-tx.json"
```

---

## Security & Scope Boundaries

This repository is a complete, reproducible **reference implementation and specification**, not an externally audited production wallet or bridge:

1. **Verification scope:** All 16 Scala tests pass on `sigma-state 6.0.3` (`treeVersion = 3`), 16/16 contracts match official `ergo-6.0.3.jar` byte-for-byte, `FactoringFreeFrost` passes official Bitcoin BIP-340 Test Vectors #0 & #1, and transactions constructed & signed 100% by `docs/ergo-pq-tx-sdk.js` pass Scala `SigmaPropVerifier` in CI. Live mainnet custody requires an independent external security audit first.
2. **Stateful signing discipline:** Consensus permanently blocks reusing any *confirmed* leaf (sequentially in Vaults B–E/J, via `AvlTree.insert` in Vault F, via `AvlTree.update` in Vault H, or per monotonic `seq` in Vault I), and `EncryptedXmssKeystore.signWithReuseGuard` blocks conflicting local re-signing before confirmation.
3. **Vault A censorship trade-off:** Commit-reveal (Vault A) is ultra-cheap (`0.04%`), but relies on absence of sustained `minDelay`-block 51% miner censorship; Vaults B–J eliminate this via 1-tx atomic WOTS+.

---

## Documentation & Specifications

- **[Interactive Visual Playground](https://a-shannon.github.io/ergo-quantum-vault/)** (`docs/index.html`, `docs/ergo-pq-blake2b.js`, `docs/ergo-pq-tx-sdk.js`) — Live benchmarks (A–J), real browser Blake2b-256 XMSS keygen, Watchtower & Inheritance simulators, Dynamic AVL+ DAO, PQ Eltoo Channel & **Live Ergo Node v6 Tx JSON Builder**.
- **[DESIGN.md](DESIGN.md)** — Exact cryptographic formulas, register ABIs (Vaults A–J), context-extension layouts, and storage-rent anti-backdating proofs.
- **[docs/DRAFT-EIP-PQ-VAULT-STANDARD.md](docs/DRAFT-EIP-PQ-VAULT-STANDARD.md)** — Interoperable wallet/explorer ABI specification + 3-horizon Ergo PQ roadmap.
- **[docs/BRIDGE-FACTORING-HARDENING.md](docs/BRIDGE-FACTORING-HARDENING.md)** — Eliminating Paillier/RSA moduli from cross-chain bridge custody (`FactoringFreeFrost.scala`, `DKLs23`, and Vault E PQ Guard Sign Boxes).

## License

MIT — Copyright (c) 2026 A. Shannon.
