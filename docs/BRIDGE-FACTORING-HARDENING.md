# Hardening Cross-Chain Bridges Against Factoring & Post-Quantum Threats

## 1. Why Classical Integer Factoring Hits GG18/GG20 Bridges Before Ergo or Bitcoin L1

A purely classical polynomial-time integer factorization algorithm (IFP in P) does **not** directly break prime-order elliptic curves such as `secp256k1` or `Ed25519`, nor hash-based Proof-of-Work (`Blake2b-256`, `SHA-256d`).

However, many cross-chain bridges and institutional custodians run **threshold ECDSA (GG18 / GG20 / CGGMP21)**, for example via `tss-lib`, to manage lock boxes on ECDSA chains (Bitcoin, Ethereum, BSC, Dogecoin). Those protocols rely internally on:

1. **Paillier homomorphic encryption** (modulus $N = p \cdot q$) during Multiplicative-to-Additive (MtA) share conversion in signing rounds, and
2. **Safe-prime RSA / Ring-Pedersen setup parameters** ($\tilde{N} = \tilde{p} \cdot \tilde{q}$) for zero-knowledge range proofs.

If factoring $N$ becomes practical, a party with access to the relevant MtA ciphertexts or range-proof transcripts (such as a malicious or compromised participant inside the signing quorum, or an adversary intercepting unencrypted peer traffic) can decrypt Paillier ciphertexts and forge ZK range proofs to recover other signers' ECDSA shares and reconstruct the lock-box private key, even while `secp256k1` ECDLP itself remains unbroken. (Under a quantum computer running Shor's algorithm, the ordering reverses: 256-bit `secp256k1` ECDLP requires fewer resources than 2048-bit RSA/Paillier factoring, so the "bridges fall first" ordering applies strictly to a classical factoring advance.)

---

## 2. Concrete Migration Paths by Chain Family

| Bridge Custody Surface | Current Factoring Exposure | Recommended Factoring-Free Target | Post-Quantum Status |
| --- | --- | --- | --- |
| **Ergo Treasury (NFT-Gated Lock Box)** | None (native Sigma `atLeast` over `secp256k1`) | Already factoring-free; prototype **3-of-5 Bridge Guard (`bridgeGuardQuorum3of5Script`)** can replace the Guard Sign Box if the live deployed lock script is pure NFT-gated (verify against deployed Rosen contracts before assuming zero lock redeployment) | **Ergo-side hash-only quorum prototype** (`36,284` L1 / `51,216` L3 script units in `QuantumVaultBenchmarkSpec`, `36,297` combined L1 in `FrostBridgeCompanionSpec`, against `8,001,091` mainnet block limit; not benchmarked at L5; unaudited; overall bridge remains as PQ as its weakest external chain) |
| **EdDSA Chains** (Cardano, Solana) | None (Ed25519 threshold Schnorr uses no Paillier) | Already factoring-free | Vulnerable to ECDLP/Shor (not classical factoring) |
| **Bitcoin Lock Box (`rsBTC`)** | **High** if using GG18/GG20 ECDSA TSS (`tss-lib`) | Migrate to **Taproot Schnorr (`MuSig2` / `FROST`)** or native **P2WSH/Tapscript multisig** (eliminates Paillier and RSA moduli; still `secp256k1` against Shor) | Factoring-free immediately; future PQ depends on Bitcoin L1 |
| **EVM Chains (`rsETH`, BSC)** | **High** if using GG18/GG20 ECDSA TSS (`tss-lib`) | Migrate to **OT-based threshold ECDSA (e.g., DKLs23)** (zero Paillier / zero RSA moduli) or audited on-chain multisig / smart-account vault | Factoring-free immediately; future PQ depends on EVM L1 |
| **Operator Transport & Release PKI** | **High** wherever RSA TLS/SSH/PGP certs remain | Enforce **Ed25519 / ECDSA** (plus hybrid PQ TLS where supported) for all node, watcher, guard, explorer, and release-signing infrastructure | Eliminates RSA supply-chain & MITM surface |

---

## 3. Why Ergo's NFT-Gated Vault Pattern Simplifies Ergo-Side Guard Migration

In an Ergo-centric bridge model where a Treasury Lock Box delegates authorization to a Guard Sign Box carrying a singleton NFT:
- The **Treasury Lock Box** model (`NftGatedTreasuryLockScript`) never hardcodes individual guard keys; it checks only that the singleton `guardNftId` is spent in the same transaction (assuming the guard box remains in custody, has supply 1, and exposes no multi-input permissionless branch, enforced by `isSoloRentRefresh` with `INPUTS.size == 1`).
- Upgrading the guard committee from `secp256k1` `atLeast(t, pks)` to the **3-of-5 Bridge Guard (`bridgeGuardQuorum3of5Script`)** requires transferring `guardNftId` into the new PQ Guard Sign Box, conditional on verifying the exact deployed lock-box script in production.
- In our deterministic Sigma v6 (`sigma-state 6.0.3`) test suite (`QuantumVaultBenchmarkSpec`, `EndToEndHardeningSpec`, and `FrostBridgeCompanionSpec`), the 2-input Ergo settlement (`3-of-5 Bridge Guard` + local `NftGatedTreasuryLockScript`) verifies 3 distinct 1,024-key XMSS/WOTS+ guardians plus the Lock Box check (`LockCost = 26`) in one atomic transaction (**`36,284`** L1 / **`51,216`** L3 script units in `QuantumVaultBenchmarkSpec`; **`36,297`** combined L1 in `FrostBridgeCompanionSpec`, against Ergo's `8,001,091` mainnet block cost limit, excluding fixed per-tx and token-access node overhead; benchmarked at L1 and L3 only, not L5).
- Separately, `FactoringFreeFrost.scala` demonstrates a local **zero-Paillier / zero-RSA 3-of-5 Pedersen DKG + 2-round BIP-340 Schnorr** signer passing official Bitcoin BIP-340 Test Vectors #0 & #1. This local verification proves BIP-340 signature formatting and group math only; it does not execute Bitcoin-chain settlement, cross-chain atomic bridging, or Rosen production migration, and requires an independent cryptographic audit of DKG robustness and nonce handling before any production use.
