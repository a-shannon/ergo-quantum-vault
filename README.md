# Ergo Zero-Fork Quantum Vaults

**Complete zero-fork post-quantum custody toolkit for Ergo Sigma v6 (`treeVersion = 3`): five hash-only & hybrid vault architectures, AES-256-GCM encrypted XMSS keystore with same-leaf reuse lock, autonomous Hybrid Vault Watchtower, Ergo Node v6 REST serializer, live zero-downtime bridge rotation proof, and 8/8 byte-for-byte parity verified against `ergo-6.0.3.jar`.**

[![CI](https://github.com/a-shannon/ergo-quantum-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-quantum-vault/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

---

## Why This Matters

Most UTXO and account-based blockchains cannot give users, DAOs, or cross-chain bridges post-quantum spend authorization without a contentious soft/hard fork. Even worse, stateful hash-based signature schemes (XMSS / WOTS+) normally carry an operational hazard: **accidentally reusing a one-time key index breaks the key.**

Ergo's **eUTXO model + Sigma v6 (`blake2b256`, typed registers, `Box.bytesWithoutRef` output introspection, and singleton NFTs)** solves both problems today with **zero protocol changes**:

1. **Consensus-enforced stateful hash signatures (WOTS+ / XMSS):** Each vault box stores its monotonic one-time key counter (`R4 = leafIndex`, or per-guardian vector `R5 = [idx_0..idx_{n-1}]`) on-chain. Consensus enforces `nextIdx == prevIdx + 1` plus a last-leaf anti-bricking guard (`leafIndex + 1 < maxLeaves`). Off-chain, `EncryptedXmssKeystore` adds a persistent local same-leaf reuse lock so conflicting unconfirmed transactions can never reuse a leaf either.
2. **Real measured efficiency on Sigma v6 (`org.scorexfoundation:sigma-state:6.0.3`) & byte-for-byte parity on `ergo-6.0.3.jar`:**
   - **Vault B (1-tx Stateful WOTS+ / XMSS, 1,024 keys):** **1.17%–1.25%** (L1-128, **560-byte signature** — smaller than Falcon-512) to **2.00%–2.15%** (L5-256, full 256-bit Blake2b-256) of a default `1,000,000` Ergo block cost budget.
   - **Vault C (Hybrid Timelocked `proveDlog` + Instant PQ Veto + Autonomous Watchtower):** **0.09%** cost (zero WOTS+ overhead) on normal days, with an automated pure-hash escape pod (**2.00%**, 0 B Schnorr proof) if `secp256k1` ever breaks silently.
   - **Vault D (2-of-3 PQ Threshold DAO Treasury):** **2.30%–2.43%** (L1-128) or **3.29%–3.35%** (L3-192) of a default `1,000,000` block — zero `secp256k1`, zero Paillier/RSA.
   - **Vault E (3-of-5 PQ Bridge Guard Sign + Untouched NFT-Gated Treasury Lock Box):** **3.67%–3.71%** (L1-128) or **5.06%–5.08%** (L3-192) combined 2-input block cost — including an executable **zero-downtime migration proof** rotating a legacy `2-of-3 secp256k1` Guard Sign Box into Vault E without touching or moving funds from a 50,000 ERG Lock Box (`Lock Box cost = 26`).

---

## Architecture Overview

```mermaid
flowchart LR
  subgraph Normal["Normal Everyday Custody (Vault C)"]
    R["Vault C: Resting\nR4=hotPk, R5=0, R6=leafIdx, R7=pqRoot"]
    T["Vault C: Timelocked\nR5=1, R8>=HEIGHT+720\nR9=lockedOutputsDigest"]
    P["Authorized Payout"]
    R -- "proveDlog(hotPk)\n(cost: 868 / 0.09%)" --> T
    T -- "HEIGHT >= R8 +\nproveDlog(hotPk)\n(cost: 902 / 0.09%)" --> P
  end

  subgraph Emergency["Silent secp256k1 Break -> EscapeWatchtower"]
    B["Vault B: Pure Hash-Only Shelter\nStateful WOTS+/XMSS\nR4=0, R5=newRoot (Zero ECC)"]
    T -- "Watchtower fires Branch 3 WOTS+ Veto\n(0B Schnorr, ignores timelock,\ncost: 20,001 / 2.00%)" --> B
    B -- "1-Tx Atomic WOTS+ Spend\nR4: 0 -> 1 -> 2..." --> P2["Post-Break Payout"]
  end
```

### Five Zero-Fork Vault Families + Operational Toolkit

| Component | Core Mechanism | Security Assumptions | Role |
| --- | --- | --- | --- |
| **Vault A** (`CommitRevealVaultScript`) | Two-stage `Idle -> Armed -> Reveal` ("Guy Fawkes") anchored to consensus `HEIGHT + minDelay` (defeats `creationHeight` backdating) + refundable anti-griefing bond slashed on unrevealed timeout | Pure `blake2b256` (+ assumption against sustained `minDelay`-block 51% miner censorship) | Ultra-tiny cold storage (**0.04%** block cost, 39 B witness) |
| **Vault B** (`statefulWotsVaultScript`) | 1-tx atomic randomized WOTS+ ($w=16$) + tweakable binary Merkle tree (depth 10 = 1,024 keys), consensus monotonic `R4 = leafIndex + 1`, last-leaf anti-bricking guard, permissionless storage-rent refresh | Pure `blake2b256` second-preimage resistance (L1-128 / L3-192 / L5-256), zero censorship window | Pure hash-only single-owner quantum shelter |
| **Vault C** (`hybridTimelockVetoVaultScript`) | Everyday `proveDlog` enters a `720`-block (~24h) staging box locking 100% of ERG & tokens; offline WOTS+ key can **instantly veto & sweep** from any state with zero `secp256k1` signing | `secp256k1` for normal UX + pure `blake2b256` emergency override | Practical cold wallets & high-value vaults today |
| **Vault D** (`thresholdDaoVaultScript`) | **2-of-3 PQ Threshold DAO Treasury**: 3 independent guardian XMSS roots (`R4`) + per-guardian leaf counters (`R5 = [idx_0..idx_2]`), strictly distinct signers (`gA != gB`), single-copy `forall` verifier | Pure `blake2b256`, **zero `secp256k1`**, **zero Paillier / RSA** | DAO treasuries & multi-party cold reserves |
| **Vault E** (`bridgeGuardQuorum3of5Script` + `NftGatedTreasuryLockScript`) | **3-of-5 PQ Bridge Guard Sign + NFT-Gated Lock Box**: 2-input composed settlement where the untouched Lock Box delegates authority solely to `guardNftId` held by the 3-of-5 WOTS+ Guard Sign Box | Pure `blake2b256`, **zero `secp256k1`**, **zero Paillier / RSA** | Zero-downtime PQ upgrade for Rosen-style NFT-gated bridge treasuries |
| **Keystore & Watchtower** | `EncryptedXmssKeystore` (AES-256-GCM + PBKDF2-SHA256 310k + AAD + same-leaf double-sign lock), `EscapeWatchtower`, and `NodeRestSerializer` (Ergo v6 REST JSON + `/script/p2sAddress` parity client) | Authenticated encryption + local leaf state lock + Sigma v6 self-verification | Complete offline custody, monitoring & node integration |

### Built-In Ergo Storage-Rent Immunity

All five vault families expose a **permissionless, zero-key Refresh / Top-Up branch** so cold vaults survive past Ergo's 4-year storage-rent threshold without touching offline PQ keys or burning a WOTS+ leaf:
- Preserves exact `propositionBytes`, `tokens`, and state registers (`R4..R9`),
- Enforces `OUTPUTS(0).creationInfo._1 >= HEIGHT - 5` (prevents creation-height backdating loops while avoiding 1-block mempool expiration),
- Admitted only when caller adds `>= 0.1 ERG` (`minTopUp`) **or** the box is at least ~3 years old (`storageRentRefreshAge = 788,400` blocks).

---

## Real Measured Sigma v6 Benchmarks & Reference Node Parity

Measured directly on `org.scorexfoundation:sigma-state:6.0.3` (`treeVersion = 3`, `SigmaPropProver` + `SigmaPropVerifier`, default `maxBlockCost = 1,000,000`, ErgoTree limit `4,096 B`, Merkle depth `10` = `1,024` keys):

| Vault | Operation | ErgoTree | Witness (`Ext`) | Schnorr Proof | Block Cost | % of 1M Block |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| **Vault A** (Commit-Reveal) | Tx1: Arm (`Idle -> Armed`) | 887 B | 0 B | 0 B | **255** | 0.03% |
| **Vault A** (Commit-Reveal) | Tx2: Reveal & Partial Spend | 887 B | 39 B | 0 B | **364** | 0.04% |
| **Vault A** (Commit-Reveal) | Tx3: Timeout Slash Griefer Bond | 887 B | 0 B | 0 B | **295** | 0.03% |
| **Vault B (L1-128)** | 1-Tx Partial Spend (`leaf 0 -> 1`) | 1,388 B | 748 B | 0 B | **11,677–12,512** | 1.17–1.25% |
| **Vault B (L3-192)** | 1-Tx Partial Spend (`leaf 0 -> 1`) | 1,420 B | 1,500 B | 0 B | **16,243–17,498** | 1.62–1.75% |
| **Vault B (L5-256)** | Zero-Key Top-Up / Rent Refresh | 1,372 B | 0 B | 0 B | **169** | 0.02% |
| **Vault B (L5-256)** | 1-Tx Partial Spend (`leaf 0 -> 1`) | 1,372 B | 2,508 B | 0 B | **20,012–21,503** | 2.00–2.15% |
| **Vault C (Hybrid L5-256)** | Normal Day: `proveDlog` Arm / Execute | 1,810 B | 0 B | 56 B | **868 / 902** | 0.09% |
| **Vault C (Hybrid L5-256)** | **EMERGENCY: Instant PQ Veto -> Vault B** | 1,810 B | 2,508 B | **0 B** | **20,001** | 2.00% |
| **Vault D 2-of-3 (L1-128)** | 2-of-3 DAO Spend (`G0 + G2`) | 1,729 B | 1,487 B | 0 B | **23,009–24,264** | 2.30–2.43% |
| **Vault D 2-of-3 (L3-192)** | 2-of-3 DAO Spend (`G0 + G2`) | 1,769 B | 2,991 B | 0 B | **32,865–33,487** | 3.29–3.35% |
| **Vault E 3-of-5 (L1-128)** | 2-In Bridge Release (`Lock = 26`) | 1,802 B | 2,228 B | 0 B | **36,687–37,112** | 3.67–3.71% |
| **Vault E 3-of-5 (L3-192)** | 2-In Bridge Release (`Lock = 26`) | 1,842 B | 4,484 B | 0 B | **50,596–50,808** | 5.06–5.08% |

### Official Ergo Reference Node `ergo-6.0.3.jar` Byte-for-Byte Parity

Verified directly via `sbt "run node-parity http://127.0.0.1:19052"` against an isolated offline `ergo-testnet-6.0.3` (`appVersion=6.0.2-17-247cfeb4-SNAPSHOT`) REST API (`/script/p2sAddress` with `treeVersion = 3` + `/script/addressToTree`):

- **8/8 contracts** (`NftGatedTreasuryLock`, `Vault A`, `Vault B L1-128 / L3-192 / L5-256`, `Vault C Hybrid L5-256`, `Vault D 2-of-3 L1-128`, `Vault E 3-of-5 L1-128`) achieved **`exactByteMatch = true`** (100% identical serialized `ErgoTree` bytes and testnet P2S addresses).

---

## Quick Start & CLI Commands

Requires **JDK 17+** and **sbt**.

```bash
# Run all 9 test suites (Vaults A-E, multi-tier WOTS+, encrypted keystore, EscapeWatchtower, live bridge rotation)
sbt test

# Run live interactive Sigma v6 demo (mainnet P2S addresses, Watchtower secp256k1-break rescue, 2-of-3 DAO spend)
sbt "run demo"

# Generate an AES-256-GCM encrypted offline XMSS keystore + public watch-only Vault Descriptor JSON
sbt "run keygen ./my-vault L5-256 your-strong-passphrase"

# Verify your encrypted keystore backup against its derived XMSS Merkle root
sbt "run verify-backup ./my-vault your-strong-passphrase"

# Verify 8/8 contracts byte-for-byte against your own running Ergo v6 reference node
sbt "run node-parity http://127.0.0.1:9052"
```

---

## Security & Scope Boundaries

This repository is a complete, reproducible **reference implementation and specification**, not an externally audited production wallet:

1. **Verification scope:** All 9 test suites pass on standalone `sigma-state 6.0.3` JVM (`treeVersion = 3`), and all 8 contracts match official `ergo-6.0.3.jar` `/script/p2sAddress` + `/script/addressToTree` byte-for-byte. Live mainnet/testnet fund locking has not been performed and requires an independent external audit first.
2. **Stateful signing discipline:** Consensus permanently prevents reusing any *confirmed* `leafIndex`, and `EncryptedXmssKeystore.signWithReuseGuard` refuses conflicting signs on the same `leafIndex` locally; operators must still never copy an active keystore onto two concurrent signing machines simultaneously.
3. **Vault A censorship trade-off:** Commit-reveal (Vault A) is ultra-cheap, but a sustained 51% miner censoring Tx 2 for `minDelay` blocks could attack it; Vaults B–E eliminate this completely via 1-tx atomic WOTS+.

---

## Documentation & Specifications

- [DESIGN.md](DESIGN.md) — Exact cryptographic formulas, register ABIs, context-extension layouts, and storage-rent anti-backdating proofs.
- [docs/DRAFT-EIP-PQ-VAULT-STANDARD.md](docs/DRAFT-EIP-PQ-VAULT-STANDARD.md) — Interoperable wallet/explorer ABI specification + 3-horizon Ergo PQ roadmap (Zero-Fork today, proposed EIP-0045 STARK crypto-agility, future native L1 PQ opcode).
- [docs/BRIDGE-FACTORING-HARDENING.md](docs/BRIDGE-FACTORING-HARDENING.md) — Why classical integer factoring threatens Paillier-based ECDSA bridge TSS before L1 curves, and concrete migration paths (`MuSig2/FROST`, `DKLs23`, and Vault E PQ Guard Sign Boxes).

## Repository Structure

```text
src/
  main/scala/ergo/quantum/
    WotsPlus.scala                   # Multi-tier randomized WOTS+ (w=16) + tweakable XMSS Merkle tree
    QuantumVaultContracts.scala      # ErgoScript v6 Vaults A-E + compiler & P2S encoder
    EncryptedXmssKeystore.scala      # AES-256-GCM + PBKDF2-SHA256 keystore + same-leaf double-sign lock
    EscapeWatchtower.scala           # Autonomous Hybrid Vault C monitor, rent refresher & PQ rescue engine
    NodeRestSerializer.scala         # Ergo Node v6 REST JSON serializer & /script/p2sAddress parity client
    VaultDemoApp.scala               # Multi-command CLI (demo, keygen, verify-backup, node-parity)
  test/scala/ergo/quantum/
    QuantumVaultBenchmarkSpec.scala  # Full benchmark matrix + adversarial & multi-input battery (Vaults A-E)
    EndToEndHardeningSpec.scala      # Keystore, Watchtower, Node JSON & live secp256k1->PQ bridge rotation
docs/
  BRIDGE-FACTORING-HARDENING.md      # Bridge factoring/Paillier & post-quantum migration guide
  DRAFT-EIP-PQ-VAULT-STANDARD.md     # Draft EIP register ABI & 3-horizon PQ roadmap
DESIGN.md                            # Full technical specification
```

## License

MIT — Copyright (c) 2026 A. Shannon.
