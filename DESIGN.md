# Technical Design Specification — Ergo Zero-Fork Quantum Vaults

**Target Runtime:** Ergo Sigma v6 (`org.scorexfoundation:sigma-state:6.0.3`, `ErgoTree` version `3`, size flag + constant segregation enabled).  
**Consensus Requirement:** Zero soft-fork, zero hard-fork, zero custom opcodes.

---

## 1. Cryptographic Construction (`WotsPlus.scala`)

### 1.1 Parameterized Security Tiers ($w = 16$)

All post-quantum contracts share one parameterized Winternitz One-Time Signature Plus (**WOTS+**) + tweakable binary Merkle tree (**XMSS**) construction built exclusively over Ergo's native `blake2b256`:

| Parameter | L1-128 | L3-192 | L5-256 |
| --- | ---: | ---: | ---: |
| Digest / chain width $n$ | 16 bytes | 24 bytes | 32 bytes |
| Winternitz base $w$ | 16 (4 bits/digit) | 16 (4 bits/digit) | 16 (4 bits/digit) |
| Max chain steps $w - 1$ | 15 | 15 | 15 |
| Message chains $L_1 = 2n$ | 32 | 48 | 64 |
| Checksum chains $L_2$ | 3 | 3 | 3 |
| Total chains $L = L_1 + L_2$ | 35 | 51 | 67 |
| Randomizer $R$ | 16 bytes | 24 bytes | 32 bytes |
| Signature bytes $L \cdot n$ | 560 bytes | 1,224 bytes | 2,144 bytes |
| Depth-10 Merkle path ($10 \cdot n$) | 160 bytes | 240 bytes | 320 bytes |
| Packed witness per signer | 736 bytes | 1,488 bytes | 2,496 bytes |

Let $H_n(x) = \text{blake2b256}(x)[0 \dots n-1]$.

### 1.2 Transaction-Wide Output Digest Binding

Every spend binds **all** transaction outputs (values, recipient `propositionBytes`, creation heights, tokens, and registers `R4..R9`) via canonical iterative hashing of `Box.bytesWithoutRef`:

$$\text{outsDigest} = \text{fold}_{b \in \text{OUTPUTS}}\Big(\text{seed}_0,\; (\text{acc}, b) \mapsto \text{blake2b256}(\text{acc} \parallel b.\text{bytesWithoutRef})\Big)$$

where $\text{seed}_0 = \text{blake2b256}(\text{"ERGO\_PQ\_VAULT\_OUTS\_V2"})$.

Changing even 1 nanoERG, 1 token unit, 1 register byte, or 1 recipient byte anywhere in `OUTPUTS` alters `outsDigest` and invalidates the signature or commitment.

### 1.3 Randomized Message Hashing & Tweakable Domain Separation

Aligned with RFC 8391 / NIST FIPS 205 (SLH-DSA) design principles:

1. **Per-spend randomizer $R$ ($n$ bytes):** Mixed into the message digest:
   $$\text{seedPrefix} = \text{vaultNftId} \parallel \text{byte}(\text{signerSlot}) \parallel \text{be64}(\text{leafIdx})$$
   $$M = H_n(\text{"ERGO\_PQ\_WOTS\_V2"} \parallel R \parallel \text{seedPrefix} \parallel \text{outsDigest})$$
   Mixing $R$ reduces forgery security to **second-preimage resistance** rather than collision resistance.
2. **Tweakable WOTS+ chaining:** Each step $s \in [0, 14]$ on chain $i \in [0, L-1]$ computes:
   $$F_{i, s}(x) = H_n(\text{seedPrefix} \parallel \text{byte}(i) \parallel \text{byte}(s) \parallel x)$$
   This binds the vault's unique singleton NFT ID, the guardian slot, the leaf index, the chain index, and the step index into every hash call, preventing multi-target and cross-vault / cross-guardian attacks.
3. **Leaf compression:** Folded iteratively starting from `0x00 || seedPrefix` across all $L$ public chain endpoints.
4. **Tweakable Merkle tree (depth $D = 10$, 1,024 keys):** Every internal node at level $\ell \in [0, D-1]$ and parent index $p$ computes:
   $$P_{\ell, p} = H_n(\text{0x01} \parallel \text{vaultNftId} \parallel \text{byte}(\text{signerSlot}) \parallel \text{byte}(\ell) \parallel \text{be64}(p) \parallel \text{left} \parallel \text{right})$$
   Distinct `0x00` (leaf) vs. `0x01` (internal node) prefixes prevent second-preimage tree-extension attacks.

---

## 2. eUTXO Box Topology & Register ABIs

### 2.1 Commit-Reveal Vault (Consensus-Height "Guy Fawkes")
- **Singleton anchor:** `tokens(0) == (vaultNftId, 1L)`
- **Registers:**
  - `R4: Coll[Byte]` — `secretHash = blake2b256(S)` (must rotate on partial reveal: `succ.R4 != SELF.R4`)
  - `R5: Int` — `state` (`0` = Idle, `1` = Armed)
  - `R6: Coll[Byte]` — `armedCommitment` (`0 B` in Idle, `32 B` in Armed)
  - `R7: Int` — `revealAfterHeight` (`0` in Idle, `>= HEIGHT + minDelay` enforced by consensus in Tx 1)
  - `R8: Int` — `spendNonce` (strictly increments on reveal and timeout slash)
  - `R9: Long` — `preBondValue` (records pre-bond ERG balance when Armed)
- **Why not `dataInput.creationInfo._1`?** On Ergo, a box's `creationHeight` (`creationInfo._1`) is self-declared by the creator and constrained only by `<= blockHeight`, so a standalone commit box could be backdated to the past in the same block as a reveal. The Commit-Reveal Vault eliminates this trap by anchoring maturity directly to consensus `HEIGHT` in the `Idle -> Armed` transition.

### 2.2 Single-Device Hash Vault (Consensus-Enforced Stateful WOTS+ / XMSS)
- **Singleton anchor:** `tokens(0) == (vaultNftId, 1L)`
- **Registers:**
  - `R4: Int` — `leafIndex` (`0 .. maxLeaves - 1`; consensus requires `succ.R4 == SELF.R4 + 1` and `leafIndex + 1 < maxLeaves` on partial spends so the final leaf `1023` cannot brick the vault)
  - `R5: Coll[Byte]` — `merkleRoot` ($n$ bytes)
- **ContextExtension (3 vars):** `0 -> R || sigFlat`, `1 -> pathFlat`, `2 -> isTerminal (0 | 1)`.

### 2.3 Hybrid Escape Vault (Timelocked `proveDlog` + Instant PQ WOTS+ Veto)
- **Singleton anchor:** `tokens(0) == (vaultNftId, 1L)`
- **Registers:**
  - `R4: GroupElement` — `hotOwnerPk` (validated `!= groupGenerator.exp(0)`)
  - `R5: Int` — `state` (`0` = Resting, `1` = TimelockedWithdrawal)
  - `R6: Int` — `leafIndex` (offline PQ WOTS+ monotonic index)
  - `R7: Coll[Byte]` — `pqMerkleRoot` ($n$ bytes)
  - `R8: Int` — `unlockHeight` (`>= HEIGHT + timelockDelay` on Arm)
  - `R9: Coll[Byte]` — `pendingOutputsDigest` (`32 B` locked withdrawal digest)
- **Lazy cost isolation:** `isPqVeto` is guarded by `if (hasSelfNft && hasPqVars)` so normal everyday `proveDlog` transitions incur **zero** WOTS+ reduction cost (`868` / `902` block-cost units).

### 2.4 Fixed 2-of-3 DAO Vault (Post-Quantum Threshold Treasury)
- **Singleton anchor:** `tokens(0) == (vaultNftId, 1L)`
- **Registers:**
  - `R4: Coll[Coll[Byte]]` — 3 guardian XMSS roots `[root_0, root_1, root_2]`
  - `R5: Coll[Int]` — 3 independent guardian leaf counters `[idx_0, idx_1, idx_2]`
- **ContextExtension (3 vars):** `0 -> packedWitnessA`, `1 -> packedWitnessB`, `2 -> Coll(gA, gB, isTerminal)`.
- **Consensus guarantees:** `gA != gB`, both in `[0, 2]`, `nextIndices(gA) == idxA + 1`, `nextIndices(gB) == idxB + 1`, and `nextIndices(3 - gA - gB) == indices(3 - gA - gB)`. Single-copy ErgoTree verification via `Coll(0, 1).forall`.

### 2.5 3-of-5 Bridge Guard + NFT-Gated Treasury Lock Box
- **Cooperating 2-input composition:**
  - `INPUTS(0)` = `BridgeGuardQuorum3of5Script` carrying `guardNftId`, `R4 = [root_0..root_4]`, `R5 = [idx_0..idx_4]`, `ContextExtension` vars `0..2` (3 guardian witnesses) + var `3` (`Coll(gA, gB, gC, isTerminal)`).
  - `INPUTS(1)` = `NftGatedTreasuryLockScript` verifying `INPUTS.exists(b => b.tokens.size > 0 && b.tokens(0)._1 == guardNftId && b.tokens(0)._2 == 1L)`.
- **Security property:** All 3 distinct guardians sign `outsDigest` covering **every output** of the 2-input transaction (Guard successor + Treasury Lock Box change + recipient payout). The Lock Box never hardcodes a single key and requires zero redeployment when migrating from `secp256k1` multisig to a pure hash-only post-quantum guard quorum.

### 2.6 Multi-Device Hash Vault (AVL+ Out-of-Order XMSS)
- **Singleton anchor:** `tokens(0) == (vaultNftId, 1L)`
- **Registers:**
  - `R4: Coll[Byte]` — `merkleRoot` ($n$ bytes, depth-10 XMSS = 1,024 one-time keys partitioned into disjoint ranges across multiple devices)
  - `R5: AvlTree` — `usedLeavesTree` (`AvlTreeFlags.InsertOnly = 0x01`, `keyLength = 32`, `valueLengthOpt = Some(1)`, 33-byte constant digest)
  - `R6: Int` — `usedCount` (`0 .. maxLeaves - 1`; enforces `usedCount + 1 < maxLeaves` on partial spends so the final unused key forces clean rotation)
- **ContextExtension (4 vars):** `0 -> R || sigFlat`, `1 -> pathFlat`, `2 -> avlInsertProof`, `3 -> packedMeta: Long = leafIdx * 2L + isTerminal`.
- **Consensus nullifier invariant:** On **both** partial and terminal spends, the script computes `nullifierKey = blake2b256(vaultNftId ++ longToByteArray(leafIdx.toLong))` and evaluates `usedLeavesTree.insert(Coll((nullifierKey, Coll(1.toByte))), avlProof)`. Under Sigma v6 (`treeVersion = 3`), inserting a duplicate key returns `None`, permanently preventing leaf replay across arbitrary out-of-order spends (`#777 -> #3 -> #512`) while preserving exact `digest`, `flags`, `keyLength`, and `valueLengthOpt` via `succ.R5[AvlTree].get == nextTree`.

### 2.7 Atomic Swap Escrow (Pure Hash-Only PQ-HTLC)
- **Single-use box (no Merkle tree or singleton NFT needed):**
  - `R4: Coll[Byte]` — `swapHash = blake2b256(swapPreimage)` (32 bytes)
  - `R5: Coll[Byte]` — `receiverWotsPkLeaf` ($n$ bytes, `roleSlot = 0`)
  - `R6: Coll[Byte]` — `senderWotsPkLeaf` ($n$ bytes, `roleSlot = 1`)
  - `R7: Int` — `refundDeadline`
- **ContextExtension (2 vars):** `0 -> R || sigFlat`, `1 -> swapPreimage` (`32 B` for Claim, `0 B` for Refund).
- **Resolving the `SELF.id` chicken-and-egg dependency:** Because `R5` and `R6` are hashed inside `SELF.id`, key derivation (`seedPrefix = swapHash ++ Coll(roleSlot) ++ be64(0)`) anchors to `swapHash` (known pre-funding), while the spend-time message digest additionally binds `SELF.id`:
  $$M = H_n(\text{"ERGO\_PQ\_WOTS\_V2"} \parallel R \parallel \text{SELF.id} \parallel \text{seedPrefix} \parallel \text{outsDigest})$$
  This guarantees cross-HTLC replay is impossible even when two HTLC boxes share the same `swapHash`.

### 2.8 Dynamic Unlimited DAO (`AvlTree 0x07`)
- **Singleton anchor:** `tokens(0) == (vaultNftId, 1L)`
- **Registers:**
  - `R4: AvlTree` — `committeeTree` (`AvlTreeFlags.AllOperationsAllowed = 0x07`, `keyLength = 32`, `valueLengthOpt = Some(n + 8)`), storing arbitrary unlimited guardians:
    $$\text{key} = \text{blake2b256}(\text{vaultNftId} \parallel \text{be64}(\text{guardianId})), \quad \text{value} = \text{merkleRoot}_n \parallel \text{be64}(\text{leafIndex})$$
  - `R5: Int` — `memberCount` (invariant `>= 2` so revocations can never brick the 2-of-N threshold)
- **Domain separation:** Each guardian's 32-byte `guardianKey` serves simultaneously as their AVL+ dictionary key AND their XMSS `wDomainId` (`signerSlot = 0`), supporting $2^{63}-1$ distinct guardian IDs with automatic cross-DAO and cross-guardian separation.
- **ContextExtension (4 vars):** `0 -> packedA`, `1 -> packedB`, `2 -> avlProofsPacked (u16 lookupLen || lookupProof || u16 updateLen || updateProof || mutProof)`, `3 -> meta (action || isTerminal || gA(8) || gB(8) || targetG(8) || newRootOpt)`.
- **Four consensus-verified governance actions:**
  - `Action 0` (Treasury Spend): `getMany(keyA, keyB)` + `update` incrementing both counters (or terminal sweep when `isTerminal == 1`).
  - `Action 1` (Add Guardian): `insert(targetKey -> newRoot || 0)` (rejects duplicate IDs), preserves treasury value & tokens, increments `R5 = memberCount + 1`.
  - `Action 2` (Revoke Compromised Guardian): requires `memberCount > 2 && targetG != gA && targetG != gB`, executes `remove(targetKey)`, preserves value & tokens, decrements `R5 = memberCount - 1`.
  - `Action 3` (Rotate Guardian Root): looks up `(keyA, keyB, targetKey)`, enforces `newRoot != oldTargetRoot` (preventing leaf-reset replay!), executes `update(targetKey -> newRoot || 0)` — giving the DAO infinite post-quantum lifetime!

### 2.9 Eltoo Payment Channel (Post-Quantum Bidirectional L2)
- **Singleton anchor:** `tokens(0) == (channelNftId, 1L)`
- **Registers:**
  - `R4: Coll[Byte]` — `aliceRoot` ($n$ bytes, `signerSlot = 0`)
  - `R5: Coll[Byte]` — `bobRoot` ($n$ bytes, `signerSlot = 1`)
  - `R6: Coll[Byte]` — `alicePayoutPropHash` (32B `blake2b256(alicePropositionBytes)`)
  - `R7: Coll[Byte]` — `bobPayoutPropHash` (32B `blake2b256(bobPropositionBytes)`)
  - `R8: Coll[Int]` — `Coll(status, claimedSeq, disputeDeadline)` (`status = 0` Open, `1` Contested)
  - `R9: Coll[Long]` — `Coll(claimedAliceBal, claimedBobBal)`
- **Off-chain state commitment:** `blake2b256("ERGO_PQ_ELTOO_STATE_V3" ++ channelNftId ++ be64(seq) ++ be64(aliceBal) ++ be64(bobBal))` signed by BOTH Alice & Bob at WOTS+ leaf `seq` (`0 <= seq < maxLeaves - 1`). Leaf `maxLeaves - 1` (`1023`) is reserved exclusively for 1-block Instant Cooperative Close signing `outsDigest`.
- **Anti-griefing deadline pin:** Both Unilateral Close (`mode = 1`) and Eltoo Supersede (`mode = 2`) enforce `HEIGHT + contestPeriod <= nextDeadline <= HEIGHT + contestPeriod + 5`, preventing deadline-extension DoS while allowing 5-block mempool tolerance.
- **Zero-signature Timeout Finalize:** Once `status == 1 && HEIGHT >= disputeDeadline`, anyone can finalize with `ContextExtension.empty` (`243` block cost = `0.02%`) to pinned output positions (`OUTPUTS(0)` -> Alice, `OUTPUTS(1)` -> Bob), eliminating double-satisfaction.

### 2.10 Inheritance Vault (Post-Quantum Sovereign Dead-Man's Switch)
- **Singleton anchor:** `tokens(0) == (vaultNftId, 1L)`
- **Registers:**
  - `R4: Coll[Byte]` — `ownerRoot` ($n$ bytes, `signerSlot = 0`)
  - `R5: Coll[Byte]` — `heirRoot` ($n$ bytes, `signerSlot = 1`; owner may rotate on any non-terminal heartbeat/spend to update their on-chain will!)
  - `R6: Coll[Int]` — `Coll(status, ownerLeafIdx, heirLeafIdx, lastCheckInHeight, claimUnlockHeight)`
  - `R7: Coll[Byte]` — `pendingHeirOutputsDigest` (`0 B` while Active; `32 B` committed distribution while Claim Pending)
- **ContextExtension (3 vars on signed paths; 0 vars on Rent Refresh & Heir Finalize):** `0 -> R || sigFlat`, `1 -> pathFlat`, `2 -> Coll(roleMode, isTerminal)`.
- **Critical liveness invariants:**
  1. **Non-resetting storage-rent refresh:** Branch 0 enforces `succ.R6 == SELF.R6`, so a permissionless 3-year rent refresher can NEVER bump `lastCheckInHeight` or block legitimate heirs.
  2. **Owner instant veto & heartbeat:** `roleMode == 0` works from BOTH `status == 0` and `status == 1`, resetting `status = 0`, bumping `lastCheckInHeight` into `[HEIGHT - 5, HEIGHT]`, and cancelling any premature heir claim in 1 block.
  3. **Tightly bounded grace window:** `roleMode == 1` requires `HEIGHT >= lastCheckInHeight + inactivityTimeout` and pins `claimUnlockHeight` to `[HEIGHT + gracePeriod, HEIGHT + gracePeriod + 5]`. After `HEIGHT >= claimUnlockHeight`, anyone finalizes matching `pendingHeirOutputsDigest` with **0 signatures (`190` cost = `0.02%`)**.

---

## 3. Storage-Rent Refresh & Anti-Backdating Rule

All stateful architectures (Commit-Reveal, Single-Device Hash, Hybrid Escape, Fixed 2-of-3 DAO, 3-of-5 Bridge Guard, Multi-Device Hash, Dynamic Unlimited DAO, Open Eltoo Payment Channel, and Active Inheritance Vault) expose a permissionless zero-key Refresh / Top-Up branch preserving exact `propositionBytes`, `tokens`, and state registers while enforcing:
1. `OUTPUTS(0).creationInfo._1 >= HEIGHT - 5` — prevents a griefer from backdating the refreshed box's `creationHeight` to trigger infinite refresh chains while avoiding 1-block mempool expiration.
2. `(OUTPUTS(0).value >= SELF.value + minTopUp) || (HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge && OUTPUTS(0).value >= SELF.value)` — either caller donates `>= 0.1 ERG` into the vault, or the box is at least ~3 years old (1 full year ahead of Ergo's 4-year storage-rent window).
