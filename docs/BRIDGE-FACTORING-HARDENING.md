# Hardening Cross-Chain Bridges Against Factoring & Post-Quantum Threats

## 1. Why Pure Integer Factoring Hits Bridges Before It Hits Ergo or Bitcoin L1

A purely classical polynomial-time integer factorization algorithm (IFP in P) does **not** directly break prime-order elliptic curves such as `secp256k1` or `Ed25519`, nor hash-based Proof-of-Work (`Blake2b-256`, `SHA-256d`).

However, many production cross-chain bridges and institutional custodians run **threshold ECDSA (GG18 / GG20 / CGGMP21)**—for example via `tss-lib`—to manage lock boxes on ECDSA chains (Bitcoin, Ethereum, BSC, Dogecoin). Those protocols rely internally on:

1. **Paillier homomorphic encryption** (modulus $N = p \cdot q$) during Multiplicative-to-Additive (MtA) share conversion in signing rounds, and
2. **Safe-prime RSA / Ring-Pedersen setup parameters** ($\tilde{N} = \tilde{p} \cdot \tilde{q}$) for zero-knowledge range proofs.

If factoring $N$ becomes practical:
- An attacker observing signing transcripts (or compromising even **one** signer well below the $t$-of-$n$ threshold) can decrypt Paillier ciphertexts and break ZK range proofs, recovering other signers' ECDSA shares and reconstructing the full lock-box private key—**even while `secp256k1` itself remains completely unbroken.**

---

## 2. Concrete Migration Paths by Chain Family

| Bridge Custody Surface | Current Factoring Exposure | Recommended Factoring-Free Target | Post-Quantum Status |
| --- | --- | --- | --- |
| **Ergo Treasury (NFT-Gated Lock Box)** | None (native Sigma `atLeast` over `secp256k1`) | Already factoring-free; can upgrade Guard Sign Box directly to the **3-of-5 Bridge Guard (pure WOTS+)** with **zero Lock Box redeployment** | **Full PQ ready today** (pure `blake2b256`, ~3.54% of 1M block) |
| **EdDSA Chains** (Cardano, Solana) | None (Ed25519 threshold Schnorr uses no Paillier) | Already factoring-free | Vulnerable only to ECDLP/quantum (not pure factoring) |
| **Bitcoin Lock Box (`rsBTC`)** | **High** if using GG18/GG20 ECDSA TSS (`tss-lib`) | Migrate to **Taproot Schnorr (`MuSig2` / `FROST`)** or native **P2WSH/Tapscript multisig** — completely eliminates Paillier & RSA moduli | Factoring-free immediately; future PQ depends on Bitcoin L1 |
| **EVM Chains (`rsETH`, BSC)** | **High** if using GG18/GG20 ECDSA TSS (`tss-lib`) | Migrate to **OT-based threshold ECDSA (e.g., DKLs23)** (zero Paillier / zero RSA moduli) or audited on-chain multisig / smart-account vault | Factoring-free immediately; future PQ depends on EVM L1 |
| **Operator Transport & Release PKI** | **High** wherever RSA TLS/SSH/PGP certs remain | Enforce **Ed25519 / ECDSA** (plus hybrid PQ TLS where supported) for all node, watcher, guard, explorer, and release-signing infrastructure | Eliminates RSA supply-chain & MITM surface |

---

## 3. Why Ergo's NFT-Gated Vault Pattern Makes Ergo-Side PQ Migration Uniquely Clean

In an Ergo-centric bridge architecture (such as Rosen Bridge's Lock Box + Guard Sign Box separation):
- The high-value **Treasury Lock Box** never hardcodes individual guard keys—it checks only that the singleton `guardNftId` is spent in the same transaction (`NftGatedTreasuryLockScript`).
- Upgrading the guard committee from `secp256k1` `atLeast(t, pks)` to the **3-of-5 Bridge Guard (`bridgeGuardQuorum3of5Script`)** requires only transferring `guardNftId` into the new PQ Guard Sign Box.
- As demonstrated in `QuantumVaultBenchmarkSpec.scala`, `EndToEndHardeningSpec.scala`, and `FrostBridgeCompanionSpec.scala`, the combined 2-input Ergo settlement (`3-of-5 Bridge Guard` + `NftGatedTreasuryLockBox`) verifies 3 distinct 1,024-key XMSS/WOTS+ guardians plus the Lock Box check in a single atomic transaction on Sigma v6 today (~3.54% block cost, zero elliptic curves, zero Paillier, zero consensus fork) — while `FactoringFreeFrost.scala` demonstrates the paired **zero-Paillier / zero-RSA 3-of-5 Pedersen DKG + 2-round BIP-340 Bitcoin Taproot Schnorr** lock side (verified against official Bitcoin BIP-340 Test Vectors #0 & #1 with attributable fault detection on corrupted partial signatures).
