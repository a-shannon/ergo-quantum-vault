# Ergo Zero-Fork Quantum Vaults

**Complete zero-fork post-quantum custody & protocol toolkit for Ergo Sigma v6 (`treeVersion = 3`): seven hash-only & hybrid architectures — including AVL+ Out-of-Order Multi-Device XMSS, Pure-Hash PQ-HTLC Atomic Swaps, 3-of-5 PQ Bridge Guard Quorums, AES-256-GCM Encrypted XMSS Keystore, Autonomous Escape Watchtower, and 10/10 byte-for-byte parity verified against `ergo-6.0.3.jar`.**

[![CI](https://github.com/a-shannon/ergo-quantum-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-quantum-vault/actions/workflows/ci.yml)
[![Interactive Playground](https://img.shields.io/badge/Interactive%20Playground-GitHub%20Pages-ff6b35)](https://a-shannon.github.io/ergo-quantum-vault/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Interactive Browser Lab:** Explore all measured Sigma v6 benchmarks, test why WOTS+ checksums defeat 1-nanoERG forgeries, simulate *"The Day `secp256k1` Broke"* with the Watchtower, and play with AVL+ Out-of-Order Multi-Device XMSS live at **[a-shannon.github.io/ergo-quantum-vault](https://a-shannon.github.io/ergo-quantum-vault/)**.

---

## Why This Matters

Most UTXO and account-based blockchains cannot give users, DAOs, atomic swaps, or cross-chain bridges post-quantum spend authorization without a contentious soft/hard fork. Even worse, stateful hash-based signature schemes (XMSS / WOTS+) normally suffer from two operational bottlenecks: **accidental one-time leaf reuse** and **strictly sequential single-device signing (`0 -> 1 -> 2`)**.

Ergo's **eUTXO model + Sigma v6 (`blake2b256`, native consensus `AvlTree`, typed registers, `Box.bytesWithoutRef` output introspection, and singleton NFTs)** solves **both** today with **zero protocol changes**:

1. **Sequential OR Out-of-Order Multi-Device XMSS enforced by consensus:**
   - **Vault B** enforces strictly monotonic `R4 = leafIndex + 1` plus a last-leaf anti-bricking guard (`leafIndex + 1 < maxLeaves`).
   - **Vault F** stores an `InsertOnly` (`0x01`) **native `AvlTree` nullifier set** in `R5` (constant 33-byte digest!), letting **multiple independent devices** (e.g., Laptop: `0..255`, Hardware Safe: `256..511`, Watchtower: `512..1023`) spend **any leaf in any order (`#777 -> #3 -> #512`) with zero off-chain sync** — while consensus `AvlTree.insert` permanently blocks any leaf replay at just **1.18%–1.20%** of a 1M block!
2. **Real measured efficiency on Sigma v6 (`sigma-state 6.0.3`) & 10/10 byte-for-byte parity on `ergo-6.0.3.jar`:**
   - **Vault B (1-tx Stateful WOTS+ / XMSS, 1,024 keys):** **1.13%–1.27%** (L1-128, **560-byte signature** — smaller than Falcon-512) to **2.08%–2.13%** (L5-256).
   - **Vault F (AVL+ Out-of-Order Multi-Device XMSS):** **1.18%–1.20%** (L1-128) or **2.05%–2.07%** (L5-256) — adding full consensus AVL+ multi-device nullifiers adds virtually zero block cost!
   - **Vault G (Pure-Hash PQ-HTLC Atomic Swap):** **1.16%** (L1-128, `616 B` witness) or **1.94%** (L5-256) — zero `secp256k1`, zero Merkle tree!
   - **Vault C (Hybrid Timelocked `proveDlog` + Instant PQ Veto + Autonomous `EscapeWatchtower`):** **0.09%** cost (zero WOTS+ overhead) on normal days, with an automated pure-hash escape pod (**2.00%**, `0 B` Schnorr proof) if `secp256k1` ever breaks silently.
   - **Vault D (2-of-3 PQ DAO Treasury) & Vault E (3-of-5 PQ Bridge Guard + Untouched Lock Box):** **2.36%** and **3.56%** of a default `1,000,000` block (L1-128), zero `secp256k1`, zero Paillier/RSA — with an executable **zero-downtime migration proof** from legacy `2-of-3 secp256k1` into Vault E over an untouched 50,000 ERG Lock Box (`Lock cost = 26`).

---

## Seven Zero-Fork Vault Families + Operational Toolkit

| Component | Core Mechanism | Security Assumptions | Role |
| --- | --- | --- | --- |
| **Vault A** (`CommitRevealVaultScript`) | Two-stage `Idle -> Armed -> Reveal` ("Guy Fawkes") anchored to consensus `HEIGHT + minDelay` + refundable anti-grief bond slashed on timeout | Pure `blake2b256` (+ no sustained `minDelay`-block 51% censorship) | Ultra-tiny cold storage (**0.04%** block cost, `39 B` witness) |
| **Vault B** (`statefulWotsVaultScript`) | 1-tx atomic randomized WOTS+ ($w=16$) + tweakable binary Merkle tree (1,024 keys), monotonic `R4 = leafIndex + 1`, last-leaf guard, rent refresh | Pure `blake2b256` second-preimage resistance (L1/L3/L5) | Pure hash-only single-device quantum shelter |
| **Vault C** (`hybridTimelockVetoVaultScript`) | Everyday `proveDlog` enters a `720`-block (~24h) staging box; offline WOTS+ key can **instantly veto & sweep** with `0 B` Schnorr | `secp256k1` normal UX + pure `blake2b256` emergency override | Practical cold wallets & high-value vaults today |
| **Vault D** (`thresholdDaoVaultScript`) | **2-of-3 PQ DAO Treasury**: 3 guardian XMSS roots (`R4`) + independent counters (`R5 = [idx_0..idx_2]`), distinct signers (`gA != gB`) | Pure `blake2b256`, **zero ECC**, **zero Paillier/RSA** | DAO treasuries & multi-party cold reserves |
| **Vault E** (`bridgeGuardQuorum3of5Script` + `NftGatedTreasuryLockScript`) | **3-of-5 PQ Bridge Guard Sign + Untouched NFT-Gated Lock Box**: 2-input settlement where the Lock Box checks only `guardNftId` | Pure `blake2b256`, **zero ECC**, **zero Paillier/RSA** | Zero-downtime PQ upgrade for Rosen-style bridge treasuries |
| **Vault F** (`avlNullifierWotsVaultScript` + `AvlNullifierProver`) | **AVL+ Out-of-Order Multi-Device XMSS**: `R5: AvlTree` (`InsertOnly 0x01`) tracks every spent leaf at consensus so disjoint devices spend in **any order** with zero sync | Pure `blake2b256` + native Ergo AVL+ consensus | Multi-device / hardware + watchtower parallel PQ custody |
| **Vault G** (`pqHtlcSwapScript`) | **Pure-Hash PQ-HTLC Atomic Swap**: single-use 16B/32B WOTS+ leaf keys for Claim (`preimage + receiver WOTS+`) & Refund (`HEIGHT >= deadline + sender WOTS+`), `SELF.id`-bound | Pure `blake2b256`, **zero ECC**, **zero Merkle tree** | Quantum-resistant cross-chain & P2P atomic swaps |
| **Keystore, Watchtower & Node REST** | `EncryptedXmssKeystore` (AES-256-GCM + PBKDF2-SHA256 310k + AAD + same-leaf lock), `EscapeWatchtower`, `NodeRestSerializer`, multi-command CLI | Authenticated encryption + local leaf state lock + Sigma v6 verification | Complete offline custody, monitoring & Ergo v6 node integration |

---

## Real Measured Sigma v6 Benchmarks (`sigma-state 6.0.3`, `treeVersion = 3`)

Measured directly via `SigmaPropProver` + `SigmaPropVerifier` against Ergo's default `1,000,000` `maxBlockCost` reference (ErgoTree ceiling: `4,096 B`; node default `maxTransactionSize`: `98,304 B`; Merkle depth `10` = `1,024` keys):

| Vault | Operation | ErgoTree | Witness (`Ext`) | Schnorr Proof | Block Cost | % of 1M Block |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| **Vault A** (Commit-Reveal) | Tx1 Arm / Tx2 Reveal / Tx3 Slash | 887 B | 0 / 39 / 0 B | 0 B | **255 / 364 / 295** | 0.03–0.04% |
| **Vault B (L1-128)** | 1-Tx Partial Spend (`leaf 0 -> 1`) | 1,388 B | 748 B | 0 B | **11,258–12,720** | 1.13–1.27% |
| **Vault B (L3-192)** | 1-Tx Partial Spend (`leaf 0 -> 1`) | 1,420 B | 1,500 B | 0 B | **15,625–17,087** | 1.56–1.71% |
| **Vault B (L5-256)** | Zero-Key Storage-Rent Refresh | 1,372 B | 0 B | 0 B | **169** | 0.02% |
| **Vault B (L5-256)** | 1-Tx Partial Spend (`leaf 0 -> 1`) | 1,372 B | 2,508 B | 0 B | **19,442–21,325** | 1.94–2.13% |
| **Vault C (Hybrid L5-256)** | Normal Day: `proveDlog` Arm / Execute | 1,810 B | 0 B | 56 B | **868 / 902** | 0.09% |
| **Vault C (Hybrid L5-256)** | **EMERGENCY: Instant PQ Veto -> Vault B** | 1,810 B | 2,508 B | **0 B** | **20,001** | 2.00% |
| **Vault D 2-of-3 (L1-128)** | 2-of-3 DAO Spend (`G0 + G2`) | 1,729 B | 1,487 B | 0 B | **23,638** | 2.36% |
| **Vault D 2-of-3 (L3-192)** | 2-of-3 DAO Spend (`G0 + G2`) | 1,769 B | 2,991 B | 0 B | **34,116** | 3.41% |
| **Vault E 3-of-5 (L1-128)** | 2-In Bridge Release (`Lock = 26`) | 1,802 B | 2,228 B | 0 B | **35,642** | 3.56% |
| **Vault E 3-of-5 (L3-192)** | 2-In Bridge Release (`Lock = 26`) | 1,842 B | 4,484 B | 0 B | **51,853** | 5.19% |
| **Vault F AVL+ (L1-128)** | Out-of-Order Spend (`#777 -> #3 -> #512`) | 1,524 B | 819–854 B | 0 B | **11,786–11,998** | 1.18–1.20% |
| **Vault F AVL+ (L5-256)** | Out-of-Order Spend (`#777 -> #3 -> #512`) | 1,508 B | 2,579–2,614 B | 0 B | **20,511–20,706** | 2.05–2.07% |
| **Vault G PQ-HTLC (L1-128)** | Atomic Swap Claim / Refund | 890 B | 616 / 584 B | 0 B | **11,584 / 11,598** | 1.16% |
| **Vault G PQ-HTLC (L5-256)** | Atomic Swap Claim / Refund | 892 B | 2,216 / 2,184 B | 0 B | **19,415 / 20,371** | 1.94–2.04% |

### Official Ergo Reference Node `ergo-6.0.3.jar` Byte-for-Byte Parity (10/10)

Verified via `sbt "run node-parity http://127.0.0.1:19052"` against an isolated `ergo-testnet-6.0.3` (`appVersion=6.0.2-17-247cfeb4-SNAPSHOT`) REST API (`/script/p2sAddress` with `treeVersion = 3` + `/script/addressToTree`):

- **10/10 contracts** (`NftGatedTreasuryLock`, `Vault A`, `Vault B L1/L3/L5`, `Vault C Hybrid`, `Vault D 2-of-3`, `Vault E 3-of-5`, `Vault F AVL+`, and `Vault G PQ-HTLC`) achieved **`exactByteMatch = true`**.

---

## Quick Start & CLI Commands

Requires **JDK 17+** and **sbt**.

```bash
# Run all 11 test suites (Vaults A-G, multi-tier WOTS+, AVL+ out-of-order nullifiers, encrypted keystore, Watchtower, live bridge rotation)
sbt test

# Run live interactive Sigma v6 demo
sbt "run demo"

# Generate an AES-256-GCM encrypted offline XMSS keystore + public watch-only Vault Descriptor JSON
sbt "run keygen ./my-vault L5-256 your-strong-passphrase"

# Verify your encrypted keystore backup against its derived XMSS Merkle root
sbt "run verify-backup ./my-vault your-strong-passphrase"

# Verify 10/10 contracts byte-for-byte against your own running Ergo v6 reference node
sbt "run node-parity http://127.0.0.1:9052"
```

---

## Security & Scope Boundaries

This repository is a complete, reproducible **reference implementation and specification**, not an externally audited production wallet:

1. **Verification scope:** All 11 test suites pass on standalone `sigma-state 6.0.3` JVM (`treeVersion = 3`), and 10/10 contracts match official `ergo-6.0.3.jar` `/script/p2sAddress` + `/script/addressToTree` byte-for-byte. Live mainnet fund locking requires an independent external security audit first.
2. **Stateful signing discipline:** Consensus permanently prevents reusing any *confirmed* leaf (sequentially in Vaults B–E, or out-of-order via `AvlTree.insert` in Vault F), and `EncryptedXmssKeystore.signWithReuseGuard` prevents conflicting local re-signing on the same leaf before confirmation; multi-device operators on Vault F should assign disjoint leaf ranges per device (e.g., `0..255`, `256..511`, `512..1023`).
3. **Vault A censorship trade-off:** Commit-reveal (Vault A) is ultra-cheap, but vulnerable to sustained `minDelay`-block 51% miner censorship; Vaults B–G eliminate this via 1-tx atomic WOTS+.

---

## Documentation & Specifications

- **[Interactive Visual Playground](https://a-shannon.github.io/ergo-quantum-vault/)** (`docs/index.html`) — Live charts, WOTS+ forgery lab, Watchtower simulator & AVL+ multi-device playground.
- **[DESIGN.md](DESIGN.md)** — Exact cryptographic formulas, register ABIs (Vaults A–G), context-extension layouts, and storage-rent anti-backdating proofs.
- **[docs/DRAFT-EIP-PQ-VAULT-STANDARD.md](docs/DRAFT-EIP-PQ-VAULT-STANDARD.md)** — Interoperable wallet/explorer ABI specification + 3-horizon Ergo PQ roadmap.
- **[docs/BRIDGE-FACTORING-HARDENING.md](docs/BRIDGE-FACTORING-HARDENING.md)** — Eliminating Paillier/RSA moduli from cross-chain ECDSA bridge custody (`MuSig2/FROST`, `DKLs23`, and Vault E PQ Guard Sign Boxes).

## License

MIT — Copyright (c) 2026 A. Shannon.
