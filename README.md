# Ergo Zero-Fork Quantum Vaults

**Complete zero-fork post-quantum custody, DAO, L2 payment channel, bridge & browser-SDK toolkit for Ergo Sigma v6 (`treeVersion = 3`): ten plain-purpose hash-only & hybrid architectures organized into three clear families — Personal Custody, DAOs & Bridges, and Payments & Swaps — plus a Factoring-Free Bitcoin Taproot FROST (BIP-340) Companion, a zero-dependency Pure-JS Browser Tx SDK proven end-to-end against Scala `SigmaPropVerifier`, and 16/16 byte-for-byte parity verified against `ergo-6.0.3.jar`.**

[![CI](https://github.com/a-shannon/ergo-quantum-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-quantum-vault/actions/workflows/ci.yml)
[![Interactive Playground](https://img.shields.io/badge/Interactive%20Playground-GitHub%20Pages-ff6b35)](https://a-shannon.github.io/ergo-quantum-vault/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Interactive Browser Lab (Real RFC 7693 Blake2b-256 + Live Ergo Testnet / Nautilus Bridge + Node v6 Tx Builder):** Sync live Ergo Testnet block height & connect **Nautilus (Testnet Only)** to target your real Testnet address inside the Scala-proven WOTS+ Tx Builder, generate bit-exact Ergo XMSS keys, simulate *"The Day `secp256k1` Broke"* on the **Hybrid Escape Vault**, test the **Inheritance Vault**, manage a **Dynamic Unlimited DAO**, and battle-test an **Eltoo Payment Channel** live at **[a-shannon.github.io/ergo-quantum-vault](https://a-shannon.github.io/ergo-quantum-vault/)**.

---

## Mined & Confirmed On-Chain Post-Quantum Proofs (Ergo Testnet Blocks `#670,037` & `#670,787` — `0 B` Schnorr!)

A live **Single-Device Hash Vault (`L1-128`, `1,380 B` Sigma v6 `treeVersion = 3` ErgoTree)** was deployed with a freshly minted singleton NFT (`7cff9d475366163021e9995512c834e69a96f5fa33f48107906d8ed842e2e82f`, XMSS Merkle root `eadd930618a1e74c384927895eefe544`), spent **twice consecutively with ZERO `secp256k1` / `0 B` Schnorr proof (`proofBytes = ""`)**, and **refreshed & topped up permissionlessly (`+0.10 tERG`, `0 B` proof, `0 B` ext, `R4 = 2` unchanged — ZERO WOTS+ leaf burned!)** on the real public Ergo Testnet:

| Step | Real On-Chain Action | Mined Block | Schnorr Proof | Measured Cost | Ergo Testnet Explorer |
| :---: | :--- | :---: | :---: | :---: | :--- |
| **PQ-1** | Mint Singleton NFT & Lock `0.20 tERG` (`R4 = 0`) | **`#670,037`** | `56 B` (funding) | `403` | [`ab2dba21…`](https://testnet.ergoplatform.com/en/transactions/ab2dba212b174aefcc46fc51fdfe2bf2b844fad8fd8c8504af374b2d30943351) |
| **PQ-2** | **Pure Blake2b-256 WOTS+ Partial Spend (Leaf `#0`, `R4: 0 → 1`)** | **`#670,037`** | **`0 B` (`""`)** | **`11,537` (`1.15%`)** | [`bb4162a3…`](https://testnet.ergoplatform.com/en/transactions/bb4162a3dee977eb3f9f9b6f4d5a9e11e8d8d342cc8b9e5fd878c2f98cf55675) |
| **PQ-3** | **2nd Consecutive WOTS+ Spend (Leaf `#1`, `R4: 1 → 2`)** | **`#670,037`** | **`0 B` (`""`)** | **`11,742` (`1.17%`)** | [`ef77a683…`](https://testnet.ergoplatform.com/en/transactions/ef77a6837eb867e6a2692314fcdd728799137c14b4b6dd6681aae3fe566c241b) |
| **PQ-4** | **Permissionless Storage-Rent Refresh & `+0.10 tERG` Top-Up (`R4 = 2` unchanged — 0 leaves burned!)** | **`#670,787`** | **`0 B` (`""`) + `0 B` ext** | **`169` (`0.02%`)** | [`c1d1c327…`](https://testnet.ergoplatform.com/en/transactions/c1d1c327192caa488a52b85906c7832cec7a53b7baba8805b9557063a1ba2c04) |

> **Audit-Readiness Dossier:** See **[`SECURITY_AUDIT_PACK.md`](SECURITY_AUDIT_PACK.md)** for the full `ergo-redteam-lab v0.5.0` compiled AST self-audit (`0 ERROR` across all 10 architectures & 4 browser templates), 6-gate adversarial hardening pass (`AdversarialSixGateAuditSpec` — cross-contract Lock Box isolation, two-sided height bounds, worst-case `<= 4,096 B` serialized box sizes, and AVL+ depth scaling up to 10,000 DAO guardians), WebCrypto `AES-256-GCM` keystore spec, and pre-mainnet human audit checklist.

---

## Why This Matters

Most UTXO and account-based blockchains cannot give users, DAOs, payment channels, atomic swaps, or cross-chain bridges post-quantum spend authorization without a contentious soft/hard fork. Even worse, stateful hash-based signature schemes (WOTS+ / XMSS) normally suffer from three operational bottlenecks: **accidental one-time leaf reuse**, **strictly sequential single-device signing**, and **fixed committees that cannot add/revoke/rotate guardians without redeployment**.

Ergo's **eUTXO model + Sigma v6 (`blake2b256`, native consensus `AvlTree`, typed registers, `Box.bytesWithoutRef` output introspection, and singleton NFTs)** solves **all three** today with **zero protocol changes**:

1. **Personal Custody without forks or device sync headaches:**
   - **Single-Device Hash Vault** enforces strictly monotonic `R4 = leafIndex + 1` + a last-leaf anti-bricking guard (`1.11%–2.15%` of a block).
   - **Multi-Device Hash Vault** stores an `InsertOnly` (`0x01`) **native `AvlTree` nullifier set** in `R5` (constant 33-byte digest!), letting **multiple independent devices** (laptop, hardware safe, watchtower) spend **any leaf in any order (`#777 -> #3 -> #512`) with zero off-chain sync** at just **1.16%–1.20%** of a 1M block!
   - **Hybrid Escape Vault** keeps normal everyday spends at **0.09%** (`proveDlog` into a 24h timelock, zero WOTS+ overhead) while an autonomous `EscapeWatchtower` rescues 100% of funds into a pure hash vault with `0 B` Schnorr if `secp256k1` ever breaks silently.
   - **Inheritance Vault** gives sovereign, lawyer-free dead-man's-switch estate planning: owner heartbeat & on-chain will updates (**1.16%**), non-resetting 3-year rent refresh, 1-block owner veto (**1.24%**), and **0-signature heir finalization (`190` cost = `0.02%`)**.
2. **Dynamic Post-Quantum DAOs & Factoring-Free Bridges:**
   - **Dynamic Unlimited DAO** stores an **unlimited, dynamically rotatable committee of PQ guardians** inside ONE 33-byte `AvlTree` (`AllOperationsAllowed 0x07`, `guardianKey -> root || leafIndex`), supporting consensus-verified **Treasury Spend**, **Add Guardian**, **Revoke Compromised Guardian**, and **Infinite Root Rotation** at **2.35%–2.41%** of a block!
   - **3-of-5 Bridge Guard + Factoring-Free FROST Companion:** Pure classical integer factoring does not break Ergo or Bitcoin L1, but **does** break **GG18/GG20 ECDSA TSS** (Paillier & safe-prime RSA moduli). `FactoringFreeFrost.scala` ships a **zero-Paillier / zero-RSA 3-of-5 Pedersen DKG + 2-round BIP-340 Bitcoin Taproot Schnorr** signer (verified against official Bitcoin BIP-340 Test Vectors #0 & #1) paired live with Ergo's **3-of-5 Bridge Guard** over an untouched `NftGatedTreasuryLockScript` (**3.54%** combined)!
3. **Pure-Hash Payments & Swaps Today:**
   - **Atomic Swap Escrow** runs pure-hash HTLC swaps with zero `secp256k1` and zero Merkle tree (**1.05%–1.10%** of a block).
   - **Eltoo Payment Channel** delivers 1,023 instant off-chain WOTS+ micropayments (`0 L1 fee`, zero `secp256k1`, zero toxic revocation state, `O(1)` watchtower storage), 1-block Cooperative Close (**2.38%**), Watchtower Supersede (**2.29%**), and permissionless **0-signature Timeout Finalize (`243` cost = `0.02%`)**!
4. **Zero-Dependency Pure-JS Browser Transaction SDK Proven Against Real Scala `SigmaPropVerifier`:**
   - `docs/ergo-pq-blake2b.js` + `docs/ergo-pq-tx-sdk.js` implement RFC 7693 `Blake2b-256`, Sigma VLQ/ZigZag `ValueSerializer`, canonical `ErgoBoxCandidate.bytesWithoutRef`, and full Ergo Node v6 `/transactions` JSON construction & WOTS+ signing in pure JavaScript — **proven end-to-end in CI by feeding JS-built transactions directly into Scala `SigmaPropVerifier` (`sigma-state 6.0.3`, `ok = true`, `0 B` Schnorr proof!)**.

---

## Ten Zero-Fork Architectures (3 Clear Families) + Bridge & Browser SDK

### 1. Personal Custody
| Architecture | Core Mechanism | Best For |
| --- | --- | --- |
| **Commit-Reveal Vault** (`CommitRevealVaultScript`) | Two-stage `Idle -> Armed -> Reveal` ("Guy Fawkes") anchored to consensus `HEIGHT + minDelay` + refundable anti-grief bond | Ultra-cheap cold storage (**0.04%** block cost, `39 B` witness) |
| **Single-Device Hash Vault** (`statefulWotsVaultScript`) | 1-tx atomic randomized WOTS+ ($w=16$) + tweakable Merkle tree (1,024 keys), monotonic `R4 = leafIndex + 1`, last-leaf guard | Pure hash-only single-device quantum shelter |
| **Hybrid Escape Vault** (`hybridTimelockVetoVaultScript`) | Everyday `proveDlog` enters a `720`-block (~24h) staging box; offline WOTS+ key can **instantly veto & sweep** (`0 B` Schnorr) | Practical everyday wallets & high-value vaults today (**0.09%** normal day) |
| **Multi-Device Hash Vault** (`avlNullifierWotsVaultScript` + `AvlNullifierProver`) | `R5: AvlTree` (`InsertOnly 0x01`) tracks every spent leaf at consensus so disjoint devices spend in **any order** with zero sync | Laptop + hardware safe + watchtower parallel PQ custody |
| **Inheritance Vault** (`pqInheritanceVaultScript`) | Owner heartbeat + on-chain will rotation + 1-block veto, non-resetting 3-yr rent refresh, 1-yr inactivity claim + 30-day grace + 0-sig heir finalize | Lawyer-free sovereign post-quantum estate planning |

### 2. DAOs & Cross-Chain Bridges
| Architecture | Core Mechanism | Best For |
| --- | --- | --- |
| **Fixed 2-of-3 DAO Vault** (`thresholdDaoVaultScript`) | 3 guardian XMSS roots (`R4`) + independent leaf counters (`R5`), pairwise-distinct signers, zero ECC / Paillier | Compact fixed-committee DAO treasuries & cold reserves |
| **Dynamic Unlimited DAO** (`dynamicAvlDaoVaultScript` + `AvlCommitteeProver`) | Constant 33-byte `R4: AvlTree` (`0x07`) mapping `guardianKey -> root \|\| leafIdx` with Spend, Add, Revoke & Infinite Root Rotation | Scalable DAOs with unlimited, dynamically rotatable members |
| **3-of-5 Bridge Guard** (`bridgeGuardQuorum3of5Script` + `NftGatedTreasuryLockScript`) | 2-input settlement where an untouched Lock Box checks only `guardNftId` while 3-of-5 pure-hash guardians sign all outputs | Zero-downtime PQ upgrade for Rosen-style bridge treasuries |
| **FROST Taproot Companion** (`FactoringFreeFrost.scala`) | 3-of-5 Pedersen DKG + 2-round **BIP-340 Bitcoin Taproot Schnorr** (`64 B` sig, **0 Paillier / 0 RSA**, attributable fault detection) | Factoring-free Bitcoin lock custody paired with Ergo's 3-of-5 Bridge Guard |

### 3. Payments, Swaps & Developer SDK
| Architecture / Module | Core Mechanism | Best For |
| --- | --- | --- |
| **Atomic Swap Escrow** (`pqHtlcSwapScript`) | Single-use 16B/32B WOTS+ leaf keys for Claim (`preimage`) & Refund (`HEIGHT >= deadline`), `SELF.id`-bound, zero Merkle tree | Pure-hash cross-chain & P2P atomic swaps |
| **Eltoo Payment Channel** (`pqEltooChannelScript`) | 1,023 off-chain WOTS+ state updates, leaf `#1023` 1-block Coop Close, Watchtower Supersede & 0-sig Timeout Finalize | High-frequency post-quantum L2 micropayments with zero toxic state |
| **Browser Tx SDK & Custody CLI** (`docs/ergo-pq-blake2b.js`, `docs/ergo-pq-tx-sdk.js`, `EncryptedXmssKeystore`, `EscapeWatchtower`, `NodeRestSerializer`) | Pure-JS Ergo Node v6 JSON builder proven against Scala `SigmaPropVerifier` + AES-256-GCM encrypted keystore CLI + autonomous Watchtower | Zero-dependency web wallet integration & offline operations |

---

## Real Measured Sigma v6 Benchmarks (`sigma-state 6.0.3`, `treeVersion = 3`)

Measured directly via `SigmaPropProver` + `SigmaPropVerifier` against Ergo's default `1,000,000` `maxBlockCost` reference (ErgoTree ceiling: `4,096 B`; node default `maxTransactionSize`: `98,304 B`; Merkle depth `10` = `1,024` keys):

| Architecture | Operation | ErgoTree | Witness (`Ext`) | Schnorr Proof | Block Cost | % of 1M Block |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| **Commit-Reveal Vault** | Tx1 Arm / Tx2 Reveal / Tx3 Slash | 906 B | 0 / 39 / 0 B | 0 B | **272 / 367 / 297** | 0.03–0.04% |
| **Single-Device Hash (L1-128)** | 1-Tx Partial Spend (`leaf 0 -> 1`) | 1,388 B | 748 B | 0 B | **11,050–12,720** | 1.11–1.27% |
| **Single-Device Hash (L3-192)** | 1-Tx Partial Spend (`leaf 0 -> 1`) | 1,420 B | 1,500 B | 0 B | **15,621–17,293** | 1.56–1.73% |
| **Single-Device Hash (L5-256)** | Zero-Key Storage-Rent Refresh | 1,372 B | 0 B | 0 B | **169** | 0.02% |
| **Single-Device Hash (L5-256)** | 1-Tx Partial Spend (`leaf 0 -> 1`) | 1,372 B | 2,508 B | 0 B | **19,251–21,136** | 1.93–2.11% |
| **Hybrid Escape Vault (L5-256)** | Normal Day: `proveDlog` Arm / Execute | 1,832 B | 0 B | 56 B | **885 / 904** | 0.09% |
| **Hybrid Escape Vault (L5-256)** | **EMERGENCY: Instant PQ Escape** | 1,832 B | 2,508 B | **0 B** | **20,003** | 2.00% |
| **Multi-Device Hash (L1-128)** | Out-of-Order Spend (`1..1,000` leaves) | 1,516 B | 818–1,162 B | 0 B | **11,783–12,413** | 1.18–1.24% |
| **Multi-Device Hash (L5-256)** | Out-of-Order Spend (`#777 -> #3 -> #512`) | 1,500 B | 2,579–2,614 B | 0 B | **20,131–20,321** | 2.01–2.03% |
| **Inheritance Vault (L1-128)** | Heartbeat / Claim / Veto / **Finalize** / Rent | 2,136 B | 750 B (**0 B** fin) | 0 B | **11,639 / 11,875 / 11,401 / 190 / 296** | 1.14–1.19% (**0.02%** fin) |
| **Inheritance Vault (L5-256)** | Heartbeat / Claim / Veto / **Finalize** / Rent | 2,118 B | 2,510 B (**0 B** fin) | 0 B | **20,685 / 20,551 / 20,476 / 190 / 296** | 2.05–2.07% (**0.02%** fin) |
| **Fixed 2-of-3 DAO (L1-128)** | 2-of-3 DAO Spend (`G0 + G2`) | 1,729 B | 1,487 B | 0 B | **24,261** | 2.43% |
| **Fixed 2-of-3 DAO (L3-192)** | 2-of-3 DAO Spend (`G0 + G2`) | 1,769 B | 2,991 B | 0 B | **33,075** | 3.31% |
| **Dynamic Unlimited DAO (L1-128)** | Spend (`3..10,000` members) / Add / Revoke / Rotate / Rent | 2,674 B | 1,692–3,190 B | 0 B | **23,153–24,472 / 189** | 2.32–2.45% (0.02% rent) |
| **Dynamic Unlimited DAO (L5-256)** | Spend / Add / Revoke / Rotate / Rent | 2,656 B | 5,468 B | 0 B | **41,425 / 39,752 / 42,038 / 40,931 / 189** | 3.98–4.20% (0.02% rent) |
| **3-of-5 Bridge Guard (L1-128)** | 2-In Bridge Release (`Lock = 26`) / Solo Rent | 1,820 B | 2,228 B (**0 B** rent) | 0 B | **36,232 / 214** | 3.62% (**0.02%** rent) |
| **3-of-5 Bridge Guard (L3-192)** | 2-In Bridge Release (`Lock = 26`) | 1,860 B | 4,484 B | 0 B | **51,408** | 5.14% |
| **Atomic Swap Escrow (L1-128)** | Atomic Swap Claim / Refund | 890 B | 616 / 584 B | 0 B | **10,542 / 10,967** | 1.05–1.10% |
| **Atomic Swap Escrow (L5-256)** | Atomic Swap Claim / Refund | 892 B | 2,216 / 2,184 B | 0 B | **19,982 / 19,237** | 1.92–2.00% |
| **Eltoo Payment Channel (L1-128)** | CoopClose / Unilat / Supersede / **Finalize** | 2,318 B | 1,499 B (**0 B** fin) | 0 B | **23,574 / 22,912 / 22,921 / 243** | 2.29–2.36% (**0.02%** fin) |
| **Eltoo Payment Channel (L5-256)** | CoopClose / Unilat / Supersede / **Finalize** | 2,300 B | 5,019 B (**0 B** fin) | 0 B | **39,510 / 41,870 / 40,747 / 243** | 3.95–4.19% (**0.02%** fin) |

### Official Ergo Reference Node `ergo-6.0.3.jar` Byte-for-Byte Parity (16/16)

Verified via `sbt "run node-parity http://127.0.0.1:19054"` against an isolated `ergo-testnet-6.0.3` (`appVersion=6.0.2-17-247cfeb4-SNAPSHOT`) REST API (`/script/p2sAddress` with `treeVersion = 3` + `/script/addressToTree`):

- **16/16 contracts** (`NftGatedTreasuryLock`, `Commit-Reveal Vault`, `Single-Device Hash Vault L1/L3/L5`, `Hybrid Escape Vault`, `Fixed 2-of-3 DAO`, `3-of-5 Bridge Guard`, `Multi-Device Hash Vault`, `Atomic Swap Escrow`, `Dynamic Unlimited DAO L1/L5`, `Eltoo Payment Channel L1/L5`, and `Inheritance Vault L1/L5`) achieved **`exactByteMatch = true`**.

---

## Quick Start & CLI Commands

Requires **JDK 17+**, **sbt**, and (optionally) **Node.js 18+** for browser SDK parity & cross-verification.

```bash
# Run all 27 Scala tests across 8 suites (all 10 architectures, FROST BIP-340, Watchtower, 64-leaf/Hybrid/Rent/WebCrypto JS<->Scala parity & 6-gate AVL+ scaling)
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

1. **Verification scope:** All 27 Scala tests across 8 suites pass on `sigma-state 6.0.3` (`treeVersion = 3`), all 11 compiled contracts pass `ergo-redteam-lab v0.5.0` with `0 ERROR` and stay `<= 2,775 B / 4,096 B` worst-case serialized box size, `AdversarialSixGateAuditSpec` proves cross-contract Lock Box isolation, two-sided height bounds, and O(log N) AVL+ scaling (`Multi-Device` 1..1,000 leaves & `Dynamic DAO` 3..10,000 guardians), 4/4 live Ergo Testnet proofs are confirmed in Blocks `#670,037` & `#670,787`, `FactoringFreeFrost` passes official Bitcoin BIP-340 Test Vectors #0 & #1, and transactions constructed & signed 100% by `docs/ergo-pq-tx-sdk.js` (16-leaf, 64-leaf, Hybrid Escape PQ Veto, Storage-Rent Refresh/Top-Up, and L5-256) pass Scala `SigmaPropVerifier` in CI. Live mainnet custody requires an independent external security audit first (see [`SECURITY_AUDIT_PACK.md`](SECURITY_AUDIT_PACK.md)).
2. **Stateful signing discipline:** Consensus permanently blocks reusing any *confirmed* leaf (sequentially in Single-Device, Hybrid Escape, Fixed DAO, Bridge Guard, and Inheritance vaults; via `AvlTree.insert` in Multi-Device Hash Vault; via `AvlTree.update` in Dynamic Unlimited DAO; or per monotonic `seq` in Eltoo Payment Channel), and `EncryptedXmssKeystore.signWithReuseGuard` blocks conflicting local re-signing before confirmation.
3. **Commit-Reveal censorship trade-off:** The **Commit-Reveal Vault** is ultra-cheap (`0.04%`), but relies on absence of sustained `minDelay`-block 51% miner censorship; all nine WOTS+-based architectures eliminate this via 1-tx atomic signatures.

---

## Documentation & Specifications

- **[SECURITY_AUDIT_PACK.md](SECURITY_AUDIT_PACK.md)** — Formal pre-audit evidence pack (`ergo-redteam-lab v0.5.0` `0 ERROR` bytecode audit, 6-gate hardening findings & AVL+ scaling, `creationHeight` freshness proof, OTS statefulness rules, live `#670,037`/`#670,787` proofs, and pre-mainnet audit checklist).
- **[Interactive Visual Playground](https://a-shannon.github.io/ergo-quantum-vault/)** (`docs/index.html`, `docs/ergo-pq-blake2b.js`, `docs/ergo-pq-tx-sdk.js`) — Live benchmarks, real browser Blake2b-256 XMSS keygen, Watchtower & Inheritance simulators, Dynamic Unlimited DAO, Eltoo Payment Channel, **16/64-leaf & Hybrid Escape Nautilus Vault**, **Storage-Rent 0 B Top-Up**, and **WebCrypto AES-256-GCM Keystore**.
- **[DESIGN.md](DESIGN.md)** — Exact cryptographic formulas, register ABIs across all 10 architectures, context-extension layouts, and storage-rent anti-backdating proofs.
- **[docs/DRAFT-EIP-PQ-VAULT-STANDARD.md](docs/DRAFT-EIP-PQ-VAULT-STANDARD.md)** — Interoperable wallet/explorer ABI specification + 3-horizon Ergo PQ roadmap.
- **[docs/BRIDGE-FACTORING-HARDENING.md](docs/BRIDGE-FACTORING-HARDENING.md)** — Eliminating Paillier/RSA moduli from cross-chain bridge custody (`FactoringFreeFrost.scala`, `DKLs23`, and Ergo's 3-of-5 Bridge Guard).

## License

MIT — Copyright (c) 2026 A. Shannon.
