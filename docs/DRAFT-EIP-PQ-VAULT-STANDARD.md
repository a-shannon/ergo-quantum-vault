# Draft EIP: Zero-Fork Post-Quantum Vault & Guard Standard for Ergo Sigma v6

- **Status:** Draft / Community Discussion
- **Author:** A. Shannon
- **Target Protocol:** Ergo Sigma v6 (`ErgoTree` version `3`) — **Zero consensus fork required**
- **Reference Implementation:** `https://github.com/a-shannon/ergo-quantum-vault`

---

## 1. Motivation

Current Ergo spend authorization (`proveDlog` / Schnorr over `secp256k1`) provides efficient, compact proofs, but is not post-quantum safe and embeds raw public keys on-chain in standard P2PK boxes. Waiting for a cryptanalytic crisis before standardizing post-quantum custody creates severe migration risk.

This draft specifies:
1. **Standardized, zero-fork hash-only and hybrid vault templates** operable on Ergo Sigma v6 today using native `blake2b256`, `Box.bytesWithoutRef`, typed registers, and singleton NFTs, so wallets, watchtowers, explorers, and bridge operators can recognize and interoperate with them consistently; and
2. **A three-horizon post-quantum roadmap** situating today's zero-fork vaults alongside proposal-bound **EIP-0045 (native STARK verification)** and a future native L1 PQ signature opcode.

---

## 2. Canonical Domain Separation & Hash Primitives

All conforming implementations MUST use native `blake2b256` with the following exact domain tags:

| Tag / Constant | Exact Value | Purpose |
| --- | --- | --- |
| `OUTPUTS_INIT_SEED` | `blake2b256("ERGO_PQ_VAULT_OUTS_V2")` | Initial 32-byte accumulator for canonical `OUTPUTS` fold |
| `WOTS_DOMAIN_TAG` | UTF-8 `"ERGO_PQ_WOTS_V2"` | Randomized WOTS+ message digest domain tag |
| `COMMIT_DOMAIN_TAG` | UTF-8 `"ERGO_PQ_COMMIT_V2"` | Commit-reveal digest domain tag |
| `CHANNEL_STATE_TAG` | UTF-8 `"ERGO_PQ_ELTOO_STATE_V3"` | PQ Eltoo off-chain channel state domain tag |
| `LEAF_PREFIX` | `0x00` | XMSS Merkle leaf compression prefix |
| `NODE_PREFIX` | `0x01` | XMSS tweakable internal node prefix |

### Standard WOTS+ Security Tiers ($w = 16$, Depth-10 XMSS = 1,024 Keys)

| Tier ID | Width $n$ | Chains ($L_1 + L_2$) | Per-Spend Randomizer $R$ | Raw Signature | Packed Witness (`R \|\| sig \|\| path`) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `L1-128` | 16 B | 35 (32 + 3) | 16 B | 560 B | 736 B |
| `L3-192` | 24 B | 51 (48 + 3) | 24 B | 1,224 B | 1,488 B |
| `L5-256` | 32 B | 67 (64 + 3) | 32 B | 2,144 B | 2,496 B |

Every spend binds **all** transaction outputs via:
```ergoscript
OUTPUTS.fold(outputsInitSeed, { (acc: Coll[Byte], b: Box) => blake2b256(acc ++ b.bytesWithoutRef) })
```

---

## 3. Canonical Register & ContextExtension ABIs

### 3.1 Single-Device Hash Vault (Sequential Stateful WOTS+ / XMSS)
- **Token `0`:** `(vaultNftId, 1L)` singleton anchor.
- **Registers:** `R4: Int = leafIndex` (`0 .. maxLeaves - 1`), `R5: Coll[Byte] = merkleRoot` ($n$ bytes).
- **ContextExtension (`<= 3` vars):** `0 -> R || sigFlat`, `1 -> pathFlat`, `2 -> isTerminal (0 | 1)`.
- **Mandatory safety invariants:**
  - Partial spend (`isTerminal == 0`) MUST enforce `leafIndex + 1 < maxLeaves`, `OUTPUTS(0).R4 == leafIndex + 1`, exact `propositionBytes`, `vaultNftId`, and `merkleRoot`.
  - Storage-rent refresh MUST enforce exact clone of script/tokens/registers AND `OUTPUTS(0).creationInfo._1 >= HEIGHT - 5`.

### 3.2 Hybrid Escape Vault (Timelocked `proveDlog` + Instant PQ Veto)
- **Token `0`:** `(vaultNftId, 1L)` singleton anchor.
- **Registers:**
  - `R4: GroupElement = hotOwnerPk` (MUST NOT equal point-at-infinity `groupGenerator.exp(0)`),
  - `R5: Int = state` (`0` = Resting, `1` = TimelockedWithdrawal),
  - `R6: Int = leafIndex`,
  - `R7: Coll[Byte] = pqMerkleRoot`,
  - `R8: Int = unlockHeight` (`>= HEIGHT + timelockDelay` on Arm),
  - `R9: Coll[Byte] = pendingOutputsDigest` (32 bytes on Arm).
- **Lazy cost rule:** `verifyWots` MUST be gated behind `if (getVar[Coll[Byte]](0).isDefined && ...)` so normal `proveDlog` transitions incur zero WOTS+ JIT cost.

### 3.3 Fixed Threshold DAO & 3-of-5 Bridge Guard Sign Box
- **Token `0`:** `(guardNftId, 1L)` singleton anchor.
- **Registers:**
  - `R4: Coll[Coll[Byte]]` — $n$ guardian XMSS Merkle roots `[root_0 .. root_{n-1}]`,
  - `R5: Coll[Int]` — $n$ independent monotonic guardian counters `[idx_0 .. idx_{n-1}]`.
- **ContextExtension (`<= 4` vars for $t \le 3$):** `0 .. t-1` hold each participating guardian's packed witness (`R || sig || path`); var `t` holds `Coll(g_0, ..., g_{t-1}, isTerminal)`.
- **Mandatory invariants:**
  - All $t$ guardian slots MUST be pairwise distinct (`g_i != g_j`) and in `[0, n-1]`.
  - Every participating guardian binds its own `signerSlot = g_i.toByte` into WOTS+ and Merkle tweaks (preventing cross-slot replay).
  - Successor `R5` MUST increment **only** the $t$ participating indices (enforcing `idx + 1 < maxLeaves`) while preserving all $n - t$ non-participating indices verbatim.

---

## 4. Off-Chain Wallet & Watchtower Security Requirements

1. **Encrypted Keystore:** Offline XMSS seeds MUST be encrypted at rest (minimum AES-256-GCM + PBKDF2-HMAC-SHA256 with `>= 310,000` iterations, or Argon2id) with public vault metadata bound as GCM AAD.
2. **Unconfirmed Same-Leaf Reuse Lock:** While consensus prevents reusing any *confirmed* `leafIndex`, off-chain signing software MUST persist `(leafIndex -> outputsDigest)` locally before releasing a signature and MUST refuse to sign a conflicting `outputsDigest` at the same `leafIndex`.
3. **Hybrid Escape Watchtower:** Owners of a **Hybrid Escape Vault** SHOULD run an automated watchtower monitoring `state == 1` transitions against a local allowlist of authorized withdrawal digests, holding a pre-configured escape policy to sweep into a pure **Single-Device Hash Vault** before `HEIGHT >= R8`.

---

## 5. Three-Horizon Post-Quantum Roadmap for Ergo

| Horizon | Mechanism | Fork Required? | Measured / Expected Profile | Role |
| --- | --- | --- | --- | --- |
| **Horizon 1 (Today)** | **10 Zero-Fork Sigma v6 Architectures** (Personal Custody, DAOs & Bridges, Payments & Swaps + pure-JS browser Tx SDK) | **None** (runs on Sigma v6 today) | 1.05%–2.15% (single/swap/multi-device/inheritance), 2.29%–4.19% (channel/DAO/bridge) | Immediate cold vaults, inheritance, escape pods, payment channels, DAOs & bridge treasuries |
| **Horizon 2 (Proposed)** | **EIP-0045 (`VerifyStark`)** (proposal-bound, not active consensus) | Soft fork (when finalized & activated) | Constant-size hash-based STARK proof | **Crypto-agility & PQ signature aggregation** — verify arbitrary PQ schemes or batch dozens of bulky PQ signatures in one proof without recurring hard forks |
| **Horizon 3 (Long-Term)** | **Native L1 PQ Spend Opcode** (SLH-DSA / ML-DSA / Falcon + hash-committed addresses) | Soft fork | Compact native everyday P2PK replacement + hybrid `secp256k1 && PQ` | Seamless everyday retail wallets once NIST PQ ecosystem & hardware signers mature |
