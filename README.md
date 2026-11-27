# Ergo Zero-Fork Quantum Vaults

**Hash-only post-quantum vaults, hybrid timelocked escape pods, 2-of-3 DAO treasuries, and 3-of-5 NFT-gated bridge guard quorums running on Ergo Sigma v6 (`treeVersion = 3`) today — with zero consensus fork.**

[![CI](https://github.com/a-shannon/ergo-quantum-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/a-shannon/ergo-quantum-vault/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

---

## Why This Matters

Most UTXO and account-based blockchains cannot give users, DAOs, or cross-chain bridges post-quantum spend authorization without a contentious soft/hard fork. Even worse, stateful hash-based signature schemes (XMSS / WOTS+) normally suffer from a notorious operational hazard: **accidentally reusing a one-time key index (e.g., from a stale backup) breaks the key.**

Ergo's **eUTXO model + Sigma v6 (`blake2b256`, typed registers, full output introspection via `bytesWithoutRef`, and singleton NFTs)** solves both problems simultaneously with **zero protocol changes**:

1. **Consensus-enforced stateful hash signatures (WOTS+ / XMSS):** Each vault box stores its monotonic one-time key counter (`R4 = leafIndex`, or per-guardian vector `R5 = [idx_0..idx_{n-1}]`) on-chain. Consensus strictly enforces `nextIdx == prevIdx + 1` plus a last-leaf anti-bricking guard (`leafIndex + 1 < maxLeaves`). Once confirmed, a one-time leaf can never be reused.
2. **Real measured efficiency on Sigma v6 (`org.scorexfoundation:sigma-state:6.0.3`):**
   - **Vault B (1-tx Stateful WOTS+ / XMSS, 1,024 keys):** **1.25%** (L1-128, **560-byte signature** — smaller than Falcon-512) to **2.11%** (L5-256, full 256-bit Blake2b-256) of a default `1,000,000` Ergo block cost budget.
   - **Vault C (Hybrid Timelocked `proveDlog` + Instant PQ Veto):** **0.09%** cost (zero WOTS+ overhead) on normal days, with an instant pure-hash escape pod (**2.00%**, 0 B Schnorr proof) if `secp256k1` ever breaks silently.
   - **Vault D (2-of-3 PQ Threshold DAO Treasury):** **2.30%** (L1-128) or **3.29%** (L3-192) of a default `1,000,000` block — zero `secp256k1`, zero Paillier/RSA.
   - **Vault E (3-of-5 PQ Bridge Guard Sign + NFT-Gated Treasury Lock Box):** **3.67%** (L1-128) or **5.08%** (L3-192) combined 2-input block cost — upgrading a Rosen-style NFT-gated bridge treasury to a 3-of-5 post-quantum guard quorum **without modifying or redeploying the Lock Box**.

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

  subgraph Emergency["Silent secp256k1 Break -> Escape Pod"]
    B["Vault B: Pure Hash-Only Shelter\nStateful WOTS+/XMSS\nR4=0, R5=newRoot (Zero ECC)"]
    T -- "Branch 3: Instant WOTS+ PQ Veto\n(0B Schnorr, ignores timelock,\ncost: 20,001 / 2.00%)" --> B
    B -- "1-Tx Atomic WOTS+ Spend\nR4: 0 -> 1 -> 2..." --> P2["Post-Break Payout"]
  end
```

### Five Zero-Fork Vault Families Included

| Vault | Core Mechanism | Security Assumptions | Best Use Case |
| --- | --- | --- | --- |
| **Vault A** (`CommitRevealVaultScript`) | Two-stage `Idle -> Armed -> Reveal` ("Guy Fawkes") using consensus `HEIGHT + minDelay` (defeats `creationHeight` backdating) + refundable anti-griefing bond slashed on unrevealed timeout | Pure `blake2b256` (+ assumption against sustained `minDelay`-block 51% miner censorship) | Ultra-tiny cold storage (**0.04%** block cost, 39 B witness) |
| **Vault B** (`statefulWotsVaultScript`) | 1-tx atomic randomized WOTS+ ($w=16$) + tweakable binary Merkle tree (depth 10 = 1,024 keys), consensus monotonic `R4 = leafIndex + 1`, last-leaf anti-bricking guard, permissionless storage-rent refresh | Pure `blake2b256` second-preimage resistance (L1-128 / L3-192 / L5-256), zero censorship window | Pure hash-only single-owner quantum shelter |
| **Vault C** (`hybridTimelockVetoVaultScript`) | Everyday `proveDlog` enters a `720`-block (~24h) staging box locking 100% of ERG & tokens; offline WOTS+ key can **instantly veto & sweep** from any state with zero `secp256k1` signing | `secp256k1` for normal UX + pure `blake2b256` emergency override | Practical cold wallets & high-value vaults today |
| **Vault D** (`thresholdDaoVaultScript`) | **2-of-3 Post-Quantum Threshold DAO Treasury**: 3 independent guardian XMSS roots (`R4`) + per-guardian leaf counters (`R5 = [idx_0..idx_2]`), strictly distinct signers (`gA != gB`), single-copy `forall` verifier | Pure `blake2b256`, **zero `secp256k1`**, **zero Paillier / RSA** | DAO treasuries & multi-party cold reserves |
| **Vault E** (`bridgeGuardQuorum3of5Script` + `NftGatedTreasuryLockScript`) | **3-of-5 Post-Quantum Bridge Guard Sign + NFT-Gated Lock Box**: 2-input composed settlement where the untouched Lock Box delegates authority solely to `guardNftId` held by the 3-of-5 WOTS+ Guard Sign Box | Pure `blake2b256`, **zero `secp256k1`**, **zero Paillier / RSA** | Upgrading Rosen-style NFT-gated bridge treasuries on Ergo |

### Built-In Ergo Storage-Rent Immunity

All vault families include a **permissionless, zero-key Refresh / Top-Up branch** so cold vaults survive beyond Ergo's 4-year storage-rent horizon without ever touching offline PQ keys or burning a WOTS+ leaf:
- Preserves exact `propositionBytes`, `tokens`, and state registers (`R4..R9`),
- Enforces `OUTPUTS(0).creationInfo._1 >= HEIGHT - 5` (prevents creation-height backdating loops while avoiding 1-block mempool expiration),
- Admitted only when caller adds `>= 0.1 ERG` (`minTopUp`) **or** the box is at least ~3 years old (`storageRentRefreshAge = 788,400` blocks).

---

## Real Measured Sigma v6 Benchmarks

Measured directly on `org.scorexfoundation:sigma-state:6.0.3` (`treeVersion = 3`, `SigmaPropProver` + `SigmaPropVerifier`).  
`BlockCost` is the exact scaled `toBlockCost` value returned by `Interpreter.verify`, shown against Ergo's default `1,000,000` `maxBlockCost` reference (ErgoTree limit: `4,096 B`; default node `maxTransactionSize`: `98,304 B`; Merkle depth `10` = `1,024` one-time keys per root):

| Vault | Operation | ErgoTree | Witness (`Ext`) | Schnorr Proof | Block Cost | % of 1M Block |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| **Vault A** (Commit-Reveal) | Tx1: Arm (`Idle -> Armed`) | 887 B | 0 B | 0 B | **255** | 0.03% |
| **Vault A** (Commit-Reveal) | Tx2: Reveal & Partial Spend | 887 B | 39 B | 0 B | **364** | 0.04% |
| **Vault A** (Commit-Reveal) | Tx3: Timeout Slash Griefer Bond | 887 B | 0 B | 0 B | **295** | 0.03% |
| **Vault B (L1-128)** | 1-Tx Partial Spend (`leaf 0 -> 1`) | 1,388 B | 748 B | 0 B | **12,512** | 1.25% |
| **Vault B (L1-128)** | 10-Spend Peak (`min = 11,258`) | 1,388 B | 748 B | 0 B | **12,513** | 1.25% |
| **Vault B (L3-192)** | 1-Tx Partial Spend (`leaf 0 -> 1`) | 1,420 B | 1,500 B | 0 B | **16,243** | 1.62% |
| **Vault B (L3-192)** | 10-Spend Peak (`min = 15,617`) | 1,420 B | 1,500 B | 0 B | **17,498** | 1.75% |
| **Vault B (L5-256)** | Zero-Key Top-Up / Rent Refresh | 1,372 B | 0 B | 0 B | **169** | 0.02% |
| **Vault B (L5-256)** | 1-Tx Partial Spend (`leaf 0 -> 1`) | 1,372 B | 2,508 B | 0 B | **21,138** | 2.11% |
| **Vault B (L5-256)** | 10-Spend Peak (`min = 19,629`) | 1,372 B | 2,508 B | 0 B | **21,325** | 2.13% |
| **Vault C (Hybrid L5-256)** | Normal Day: `proveDlog` Arm | 1,810 B | 0 B | 56 B | **868** | 0.09% |
| **Vault C (Hybrid L5-256)** | Normal Day: `proveDlog` Execute | 1,810 B | 0 B | 56 B | **902** | 0.09% |
| **Vault C (Hybrid L5-256)** | **EMERGENCY: Instant PQ Veto -> Vault B** | 1,810 B | 2,508 B | **0 B** | **20,001** | 2.00% |
| **Vault D 2-of-3 (L1-128)** | 2-of-3 DAO Spend (`G0 + G2`) | 1,729 B | 1,487 B | 0 B | **23,009** | 2.30% |
| **Vault D 2-of-3 (L3-192)** | 2-of-3 DAO Spend (`G0 + G2`) | 1,769 B | 2,991 B | 0 B | **32,865** | 3.29% |
| **Vault E 3-of-5 (L1-128)** | 2-In Bridge Release (`Lock = 26`) | 1,802 B | 2,228 B | 0 B | **36,687** | 3.67% |
| **Vault E 3-of-5 (L3-192)** | 2-In Bridge Release (`Lock = 26`) | 1,842 B | 4,484 B | 0 B | **50,808** | 5.08% |

### Randomized WOTS+ Security Tiers (`WotsPlus.scala`)

Aligned with RFC 8391 / NIST FIPS 205 principles: every spend mixes a per-spend randomizer $R$ into the message hash (reducing forgery security to **second-preimage resistance** rather than collision resistance) and binds `(vaultNftId || signerSlot || leafIndex || chainIdx || stepIdx)` and `(vaultNftId || signerSlot || level || parentIdx)` into every chain and Merkle hash:

| Tier | Hash Width $n$ | Chains ($w=16$) | Raw Signature | Depth-10 Witness | Classical Preimage | Asymptotic Grover Preimage |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **L1-128** | 16 B (128-bit) | 35 (32 + 3) | **560 B** | 748 B | $2^{128}$ | $2^{64}$ (NIST Level 1) |
| **L3-192** | 24 B (192-bit) | 51 (48 + 3) | **1,224 B** | 1,500 B | $2^{192}$ | $2^{96}$ (NIST Level 3) |
| **L5-256** | 32 B (256-bit) | 67 (64 + 3) | **2,144 B** | 2,508 B | $2^{256}$ | $2^{128}$ (NIST Level 5) |

---

## Quick Start (Reproduce Everything Locally)

Requires **JDK 17+** and **sbt**.

```bash
# Run all 6 test suites (multi-tier WOTS+, Vaults A-E, storage-rent refresh, and adversarial attack battery)
sbt test

# Run interactive Sigma v6 CLI demo (prints mainnet P2S addresses + simulates live secp256k1 break & 2-of-3 DAO spend)
sbt run
```

---

## Adversarial Test Coverage (`QuantumVaultBenchmarkSpec.scala`)

- **Vault A:** Backdated `revealAfterHeight` (`HEIGHT + K - 1`), missing anti-grief bond, premature reveal (`unlock - 1`), mempool payout hijack, unrotated secret reuse, premature spam refresh, backdated refresh `creationHeight` — all rejected; timeout bond-slashing verified.
- **Vault B (all 3 tiers):** Recipient hijack, 1-nanoERG skim, leaf-index reuse (`R4` unchanged), 1-bit randomizer flip, 1-bit WOTS+ chain flip, forged Merkle path, last-leaf partial bricking (`leaf 1023 -> 1024`), backdated/spam refresh — all rejected; last-leaf terminal rotation verified.
- **Vault C:** Skipping timelock via `proveDlog`, premature execute (`unlock - 1`), post-delay recipient swap, refresh while armed, rotating `hotOwnerPk` to point-at-infinity — all rejected; full end-to-end **Escape Pod (`Compromised Vault C -> Instant PQ Veto -> Vault B -> Vault B Spend`)** verified with 0-byte Schnorr proof.
- **Vault D (L1-128 & L3-192):** Double-counting one guardian (`gA == gB`), cross-slot signature replay, tampering with offline guardian's leaf index, failing to increment participating guardian's index, mempool hijack / 1-nanoERG skim, last-leaf partial bricking, out-of-range guardian slot — all rejected; consecutive `(G0+G2) -> (G1+G2) -> (G0+G1)` progression verified.
- **Vault E (L1-128 & L3-192):** Spending NFT-gated Lock Box without `GuardSignBox`, forged Guard NFT token ID, duplicate guardian in 3-of-5 quorum (`gA=0, gB=2, gC=2`), offline guardian counter tampering, payout hijack in 2-input settlement — all rejected; valid 2-input 3-of-5 settlement verified across both input scripts.

---

## Honest Security Boundaries & Non-Claims

This repository is a **research & engineering reference implementation**, not an externally audited production wallet:

1. **Execution scope:** Verified end-to-end against standalone `org.scorexfoundation:sigma-state:6.0.3` (`treeVersion = 3`) JVM prover and verifier; not yet deployed or soak-tested on live Ergo mainnet/testnet nodes.
2. **Unconfirmed same-leaf double-signing:** On-chain consensus permanently blocks reusing any *confirmed* `leafIndex`, but off-chain signers must still never sign two *conflicting unconfirmed transactions* at the same `leafIndex` before confirmation.
3. **Vault A censorship trade-off:** Commit-reveal (Vault A) is ultra-cheap, but a sustained 51% miner censoring Tx 2 for `minDelay` blocks after seeing `S` could mount a censorship attack; Vaults B–E eliminate this entirely via 1-tx atomic WOTS+.
4. **No external audit:** Do not lock real mainnet funds without an independent security audit, testnet soak tests, and hardened offline key-management / backup UX.

---

## Deep-Dive Documentation

- [DESIGN.md](DESIGN.md) — Exact cryptographic formulas, register ABIs, context-extension layouts, and storage-rent anti-backdating proofs.
- [docs/BRIDGE-FACTORING-HARDENING.md](docs/BRIDGE-FACTORING-HARDENING.md) — Why classical integer factoring threatens Paillier-based ECDSA bridge TSS before it threatens Ergo/Bitcoin L1, and concrete migration paths (`MuSig2/FROST`, `DKLs23`, and Ergo Vault E PQ Guard Sign Boxes).

## Repository Structure

```text
src/
  main/scala/ergo/quantum/
    WotsPlus.scala                   # Multi-tier randomized WOTS+ (w=16) + tweakable XMSS Merkle tree
    QuantumVaultContracts.scala      # ErgoScript v6 Vaults A-E + compiler & P2S encoder
    VaultDemoApp.scala               # Interactive Sigma v6 CLI demo & mainnet/testnet P2S generator
  test/scala/ergo/quantum/
    QuantumVaultBenchmarkSpec.scala  # Full benchmark matrix + adversarial & multi-input test suite
docs/
  BRIDGE-FACTORING-HARDENING.md      # Bridge factoring/Paillier & post-quantum migration guide
DESIGN.md                            # Full technical specification & register ABIs
```

## License

MIT — Copyright (c) 2026 A. Shannon.
