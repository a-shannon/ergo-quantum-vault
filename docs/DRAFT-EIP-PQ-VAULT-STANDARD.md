# Draft EIP: Zero-Fork Post-Quantum Vault & Guard Standard for Ergo Sigma v6

- **Status:** Draft / Community Discussion (companion to [Master PQ Migration Architecture](PQ-MIGRATION-ARCHITECTURE.md) and [Stateless SLH-DSA Wallet Spec](WALLET-INTEGRATION-SLHDSA.md))
- **Author:** A. Shannon
- **Target Protocol:** Ergo Sigma v6 (`ErgoTree` version `3`) - **Zero consensus fork required**
- **Reference Implementation:** `https://github.com/a-shannon/ergo-quantum-vault`

---

## 1. Motivation

Current Ergo spend authorization (`proveDlog` / Schnorr over `secp256k1`) provides efficient, compact proofs, but is not post-quantum safe and embeds raw public keys on-chain in standard P2PK boxes. Waiting for a cryptanalytic crisis before standardizing post-quantum custody creates severe migration risk.

This draft specifies:
1. **Standardized, zero-fork hash-only and hybrid vault templates** operable on Ergo Sigma v6 today using native `blake2b256`, `Box.bytesWithoutRef`, typed registers, and singleton NFTs, so wallets, watchtowers, explorers, and bridge operators can recognize and interoperate with them consistently; and
2. **A four-layer post-quantum roadmap** situating today's zero-fork vaults alongside Layer 1 dormant break-glass, Layer 2 native L1 PQ signature opcodes, and proposal-bound **EIP-0045 (native STARK verification)**.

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
| `L1-128` (benchmark only) | 16 B | 35 (32 + 3) | 16 B | 560 B | 736 B |
| `L3-192` | 24 B | 51 (48 + 3) | 24 B | 1,224 B | 1,488 B |
| `L5-256` (default) | 32 B | 67 (64 + 3) | 32 B | 2,144 B | 2,496 B raw (`2,508 B` serialized `ContextExtension`) |

- **Cryptographic Scope & Interoperability Note:** `L5-256` (`n = 32`, targeting `2^256` classical / `2^128` single-target Grover preimage work) is the recommended custody default for the **optional stateful WOTS+/XMSS track**; `L1-128` (`~2^64` single-target Grover) is retained strictly for cost-curve benchmarking. The reference `WotsPlus.scala` construction is a bespoke, unaudited tweakable Blake2b-256 WOTS+ scheme (without bitmasks or a published formal security reduction). For **zero-fork stateless custody** using a finalized NIST standard (NIST Category 1, `n = 16`, FIPS 205 `SLH-DSA-SHA2-128s`, `0` NFT, `0` registers, `0` leaf state), see `StatelessSlhDsaVaults.scala` (`ergo-slhdsa-pure-v1` Scheme `2` and `ergo-slhdsa-hybrid-v1` Scheme `101`) and [WALLET-INTEGRATION-SLHDSA.md](WALLET-INTEGRATION-SLHDSA.md). Exact stateful message-digest, `seedPrefix`, `chainStep`, `compressLeafPk`, and `merkleParentHash` equations are pinned in `DESIGN.md` and `WotsPlus.scala` and MUST match byte-for-byte for cross-wallet interoperability.

Branches that authorize the ordered payment outputs use this digest:
```ergoscript
OUTPUTS.fold(outputsInitSeed, { (acc: Coll[Byte], b: Box) => blake2b256(acc ++ b.bytesWithoutRef) })
```

---

## 3. Canonical Register & ContextExtension ABIs

### 3.1 Single-Device Hash Vault (Sequential Stateful WOTS+ / XMSS)
- **Token `0`:** `(vaultNftId, 1L)` singleton anchor.
- **Registers:** `R4: Int = leafIndex` (`0 .. maxLeaves - 1`), `R5: Coll[Byte] = merkleRoot` ($n$ bytes).
- **ContextExtension:** Inline WOTS+ spends use slots `0 -> R || sigFlat` (`Coll[Byte]`), `1 -> pathFlat` (`Coll[Byte]`), and `2 -> isTerminal` (`0 | 1`, `Byte`). Stub-wrapped spends additionally supply the standalone verifier AST bytes in the pinned stub slot (default `var 7`).
- **Mandatory safety invariants:**
  - Partial spend (`isTerminal == 0`) MUST enforce `leafIndex + 1 < maxLeaves`, `OUTPUTS(0).R4 == leafIndex + 1`, exact `propositionBytes`, `vaultNftId`, and `merkleRoot`.
  - **Permissionless storage-rent refresh (`isSoloRentRefresh`):** MUST require the vault as the sole input (`INPUTS.size == 1`, blocking any-height top-up races and cross-contract co-spends), `OUTPUTS.size <= 2` with optional `OUTPUTS(1)` restricted strictly to `ErgoTreePredef.feeProposition(720)`, input age `>= storageRentRefreshAge` (default `788,400` blocks), exact preservation of `propositionBytes`, `tokens`, `R4`, and `R5`, successor creation height `>= HEIGHT - 5`, successor value in `[max(2,000,000, SELF.value - 2,000,000), SELF.value]`, and `succ.bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1`.

### 3.2 Hybrid Escape Vault (Timelocked `proveDlog` + Instant PQ Veto)
- **Token `0`:** `(vaultNftId, 1L)` singleton anchor.
- **Registers:**
  - `R4: GroupElement = hotOwnerPk` (MUST NOT equal point-at-infinity `groupGenerator.exp(0.toBigInt)`),
  - `R5: Int = state` (`0` = Resting, `1` = TimelockedWithdrawal),
  - `R6: Int = leafIndex`,
  - `R7: Coll[Byte] = pqMerkleRoot`,
  - `R8: Int = unlockHeight` (`HEIGHT + timelockDelay <= R8 <= HEIGHT + timelockDelay + 5` on Arm; `0` when Resting),
  - `R9: Coll[Byte] = pendingOutputsDigest` (32 bytes on Arm; empty `Coll[Byte]` when Resting).
- **ContextExtension:** For inline vaults, empty on `proveDlog` Arm, `proveDlog` Execute, and permissionless solo refresh; PQ Veto uses `0 -> R || sigFlat` (`Coll[Byte]`), `1 -> pathFlat` (`Coll[Byte]`), `2 -> isTerminal` (`0 | 1`, `Byte`). Every stub-wrapped transition (Arm, Execute, solo refresh, and PQ Veto) additionally supplies the standalone verifier AST bytes in the pinned stub slot (default `var 7`).
- **Mandatory transitions & lazy cost rule:**
  - `Arm` (`state 0 -> 1`, `proveDlog(hotOwnerPk)`): preserves `OUTPUTS(0).propositionBytes`, `(vaultNftId, 1L)` at token slot `0`, `tokens`, `value >= SELF.value`, `R4`, `R6`, and `R7`, with `R8` within `[HEIGHT + timelockDelay, HEIGHT + timelockDelay + 5]` and `R9.size == 32`.
  - `Execute` (`state 1 -> 0` or terminal, `HEIGHT >= R8`, `proveDlog(hotOwnerPk)`): enforces `outputsDigest == R9` and, when continuing with `vaultNftId` in `OUTPUTS(0)`, preserves `propositionBytes`, `(vaultNftId, 1L)` at token slot `0`, `R4`, `R6`, and `R7` while resetting `R5 = 0`, `R8 = 0`, `R9 = empty`.
  - `PQ Veto` (`0 B` Schnorr WOTS+): binds `outputsDigest`; on non-terminal continuation (`isTerminal == 0`), requires `OUTPUTS(0)` to preserve `propositionBytes`, `(vaultNftId, 1L)` at token slot `0`, and `R7` (`pqMerkleRoot`), increments `R6 == leafIndex + 1` (with `leafIndex + 1 < maxLeaves`), enforces non-infinity `R4`, and resets `R5 = 0`, `R8 = 0`, `R9 = empty`.
  - Permissionless storage-rent refresh MUST enforce `state == 0` (Resting only), preserving `R4`, `R6`, `R7` with `R5 = 0`, `R8 = 0`, `R9 = empty`, plus the full `INPUTS.size == 1` / `>= storageRentRefreshAge` / canonical fee / value / `+1 B` invariants of Section 3.1.
  - `verifyWots` MUST be gated behind `if (getVar[Coll[Byte]](0).isDefined && ...)` so normal `proveDlog` transitions incur zero WOTS+ JIT cost.

### 3.3 Fixed Threshold DAO & 3-of-5 Bridge Guard Sign Box
- **Token `0`:** `(guardNftId, 1L)` singleton anchor.
- **Registers:**
  - `R4: Coll[Coll[Byte]]` - $n$ guardian XMSS Merkle roots `[root_0 .. root_{n-1}]`,
  - `R5: Coll[Int]` - $n$ independent monotonic guardian counters `[idx_0 .. idx_{n-1}]`.
- **ContextExtension:** Inline signed spends use `t + 1` vars (`0 .. t-1` hold each participating guardian's packed `Coll[Byte]` witness `R || sig || path`; `var t` holds `Coll[Byte](g_0, ..., g_{t-1}, isTerminal)`). Stub-wrapped signed spends use `t + 2` vars (adding the standalone verifier AST in the pinned stub slot, default `var 7`; e.g., `5` vars for a stub-wrapped 3-of-5 spend). Permissionless solo refresh uses an empty extension for inline boxes and supplies only the pinned verifier AST slot for stub-wrapped boxes.
- **Mandatory invariants:**
  - All $t$ guardian slots MUST be pairwise distinct (`g_i != g_j`) and in `[0, n-1]`.
  - Every participating guardian binds its own `signerSlot = g_i.toByte` into WOTS+ and Merkle tweaks (preventing cross-slot replay).
  - On a non-terminal spend (`isTerminal == 0`), require `OUTPUTS(0)` to preserve `propositionBytes`, `(guardNftId, 1L)` at token slot `0`, and guardian roots `R4` verbatim, and increment **only** the $t$ participating counters in `R5` (enforcing `idx + 1 < maxLeaves`) while preserving all $n - t$ non-participating counters verbatim. Terminal signatures (`isTerminal == 1`) still bind the ordered `outputsDigest`.
  - **Guard refresh and statutory rent.** The scripted refresh MUST enforce Section 3.1's solo input, output and fee limits, refresh age, script, tokens, R4/R5, value bounds and +1 B size cap. Native rent at age 1,051,200 blocks bypasses the Guard script and its `INPUTS.size == 1` condition. NFT-only treasury authorization requires continued singleton custody, adequate Guard rent reserve and confirmed pre-expiry refresh. The tightened `NftGatedTreasuryLock` MUST check `HEIGHT - b.creationInfo._1 < 1051200` on the same input b carrying `(guardNftId,1L)`. This rejects an expired Guard co-spend. A treasury that must retain quorum protection after singleton custody is lost MUST verify quorum in its own script.

### 3.4 Concurrent ERG Receiving (`VaultDepositBox`) for Sequential XMSS Vaults
Because a sequential XMSS vault (Section 3.1) holds a single singleton NFT (`vaultNftId`) and a single evolving leaf counter (`R4`), concurrent payers or parallel Layer 1 break-glass sweep batches MUST NOT attempt to spend or recreate the same singleton simultaneously.
- **Reference Deposit Box Pattern (unaudited prototype; `473 B` compiled ErgoTree in `QuantumVaultContracts.scala`, exercised live on Mainnet Block `#1,931,687` with a 2-deposit ERG merge; independent external audit required before Mainnet custody or Layer 1 admission):**
  - **ERG-only scope and Layer 1 activation.** `VaultDepositBox` checks the successor singleton and handles ERG deposits only. Before Layer 1 activation an active, audited, concurrent-safe token-preserving PQ destination MUST exist. Core developers have three options: (1) activate and admit Layer 2's output-binding `0xBA` policy with or before Layer 1, (2) specify, implement, and independently audit a Layer 0 `TokenVaultDepositBox`, or (3) independently audit and admit the zero-fork stateless Layer 0 `ergo-slhdsa-pure-v1` `64 B` stub template (`StatelessSlhDsaVaults.scala`) with explicit AST-backup/template admission in `destSpecBytes` and multi-token chunk packing kept safely within the `ergo#2251` rent-overflow bound (`<= 858 B` full serialized box at governance ceiling `2,500,000`, unless `ergo#2251` is patched in the same release). Token-bearing sweeps cannot use the ERG-only template. [Layer 1, Section 2.1](DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md#21-independent-feature-gates)
  - **Three pinned custody anchors (anti-rent-hijack):** `VaultDepositBox` pins all three of `(vaultNftId, vaultScriptHash, expectedRoot)` so a storage-rent-captured singleton NFT cannot hijack pending deposits into a different script or Merkle root, requires the input vault to be younger than `1,051,200` blocks (`HEIGHT - INPUTS(0).creationInfo._1 < 1,051,200`), and preserves the successor script, NFT, and `R5` root.
  - **Aggregate merge-only ERG accounting without double-counting:** The script restricts `OUTPUTS.size <= 2` (optional `OUTPUTS(1)` canonical `ErgoTreePredef.feeProposition(720)` only; pure merge-only, no third-party payment output), folds over **all inputs sharing `SELF.propositionBytes`**, and enforces that `OUTPUTS(0)` (carrying `(vaultNftId, 1L)`, matching `vaultScriptHash` and `R5 == expectedRoot`) receives at least `INPUTS(0).value + sum(allDepositInputs) - maxMergeFee` (allowing a single `2,000,000` nanoERG deduction across the entire merge transaction, distinct from any first-hop recovery fee paid when creating the deposit box). Multiple ERG deposits merge atomically into the vault in one owner-signed XMSS transition (consuming a single WOTS+ leaf). Wallets MUST reserve a penultimate leaf (e.g., `maxLeaves - 2`) for final deposit consolidation before spending the last leaf (`maxLeaves - 1`) in a terminal vault migration, and MUST reject any terminal migration transaction that recreates the retired vault lineage (because the on-chain `isTerminal == 1` branch accepts owner-signed outputs without checking the successor counter).

---

## 4. Off-Chain Wallet & Watchtower Security Requirements

1. **Encrypted Keystore:** Offline XMSS seeds MUST be encrypted at rest (minimum AES-256-GCM + PBKDF2-HMAC-SHA256 with `>= 310,000` iterations for newly created keystores, or Argon2id) with public vault metadata bound as GCM AAD. Note that the repository's browser WebCrypto keystore (`ergo-pq-keystore-v1` in `docs/ergo-pq-tx-sdk.js`) and Scala CLI keystore (`EncryptedXmssKeystore` v2 in `VaultDemoApp`, emitting pre-EIP-0055 `ergo-pq-vault-descriptor-v1` watch-only JSON) are intentionally distinct local tool formats and are not cross-interoperable; both fail closed if given the other format, and EIP-0055 wallet descriptors use `format: "ergo-pq-descriptor/v1"`.
2. **Unconfirmed Same-Leaf Reuse Lock:** Ordinary vault transitions track leaf use on the current lineage. Before releasing a one-time signature, a production wallet MUST durably reserve the leaf under a single writer, authenticate the signing journal, and refuse to sign on rollback, uncertain freshness, or an unresolved reservation (never signing a conflicting `outputsDigest` at the same `leafIndex`).
3. **Hybrid Escape Watchtower:** Owners of a **Hybrid Escape Vault** SHOULD run an automated watchtower monitoring `state == 1` transitions against a local allowlist of authorized withdrawal digests, holding a pre-configured escape policy to sweep into a pure **Single-Device Hash Vault** before `HEIGHT >= R8`. If someone else may know the hot key, an escape SHOULD be signed for an armed box (`state == 1`) only: at `state == 0`, whoever holds this key can arm the box first and add value to it, so that the signed outputs no longer fit and the leaf is lost. A watchtower MUST NOT run on a copy of a stateful XMSS keystore while another signer can also sign with the same tree; keep a single active writer backed by an external freshness journal outside the keystore directory.

---

## 5. Four-Layer Post-Quantum Roadmap Alignment (RFC `#5447`)

This Layer 0 vault standard operates today without a fork and anchors the broader four-layer migration architecture documented in ErgoForum RFC `#5447` and companion drafts:

| Layer | Mechanism | Fork Required? | Companion Draft / Role |
| --- | --- | --- | --- |
| **Layer 0 (Today)** | **Zero-Fork Sigma v6 Stateless `SLH-DSA-SHA2-128s` (`ergo-slhdsa-pure-v1` / `hybrid-v1`, Mainnet `#1,935,300` & `#1,937,559`) + Optional Stateful WOTS+/XMSS Vaults (`#1,931,687`)** | **None** (runs on Sigma v6 today) | [PQ-MIGRATION-ARCHITECTURE.md](PQ-MIGRATION-ARCHITECTURE.md) + [WALLET-INTEGRATION-SLHDSA.md](WALLET-INTEGRATION-SLHDSA.md) + this draft + `DRAFT-EIP-RULE-B-KEY-DERIVATION.md` |
| **Layer 1 (Break-Glass)** | **Dormant Ratchet-Armed Break-Glass** (Protocol-native AVL+ Registry + Sigma-Leaf PQ Shadowing, Lane 2 commit-reveal, optional Lane 3 seed ZKP, Lane 4 drip cap) | Peacetime soft fork, armed via latched asymmetric ratchet (`>= 513/1,024` legacy-compatible signal + settlement buffer; disarm requires >90% over 32 voting epochs and the standard activation delay) | `DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md` - emergency defense for legacy exposed `secp256k1` keys (P2PK, miner rewards, multisigs, timelocks) |
| **Layer 2 (Native PQ)** | **Native Stateless PQ Verification Opcode (`ErgoTree v4`, `0xBA`)** (`SLH-DSA-SHA2-128s`, optional companion `SHRINCS`) | Soft fork (`ErgoTree v4`) | `DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md` - stateless everyday custody replacing stateful WOTS+/XMSS leaf management |
| **Layer 3 (Privacy & Aggregation)** | **Proposal-Bound Native STARK Verification (`EIP-0045`, `0xB9`)** | Soft fork (when finalized & activated) | Post-quantum privacy and signature aggregation once a **PQ-safe, hash-only, witness-hiding** profile is specified and audited (`EIP-0045`'s initial classical profile does NOT establish PQ recovery soundness) |
