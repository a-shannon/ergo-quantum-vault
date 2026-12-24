# Technical Design Specification - Ergo Zero-Fork Quantum Vaults

**Target Runtime:** Ergo Sigma v6 (`org.scorexfoundation:sigma-state:6.0.3`, `ErgoTree` version `3`, size flag + constant segregation enabled).  
**Consensus Requirement:** Zero soft-fork, zero hard-fork, zero custom opcodes.

---

## 1. Cryptographic Construction (`WotsPlus.scala`)

### 1.1 Parameterized Security Tiers ($w = 16$)

All post-quantum contracts share one parameterized Winternitz One-Time Signature Plus (**WOTS+**) + tweakable binary Merkle tree (**XMSS**) construction built exclusively over Ergo's native `blake2b256`. Note: this is a bespoke tweakable Blake2b-256 WOTS+ construction (without bitmasks), not a NIST FIPS scheme, and has not undergone independent external cryptographic review. `L5-256` (`n = 32`) is the default tier targeting a Category-5 single-target preimage work factor (`2^256` classical / `2^128` Grover); `L1-128` (`n = 16`) is a cost-curve benchmark tier only.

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

For transitions that sign or commit to the output set, the digest covers each output's value, proposition, creation height, tokens and registers using `bytesWithoutRef`.

$$\text{outsDigest} = \text{fold}_{b \in \text{OUTPUTS}}\Big(\text{seed}_0,\; (\text{acc}, b) \mapsto \text{blake2b256}(\text{acc} \parallel b.\text{bytesWithoutRef})\Big)$$

where $\text{seed}_0 = \text{blake2b256}(\text{"ERGO\_PQ\_VAULT\_OUTS\_V2"})$.

Changing an output changes this digest. Eltoo unilateral close and supersede sign a channel state. An inheritance claim signs the intended payout digest stored in the pending successor. Sections 2.9 and 2.10 define those messages.

### 1.3 Randomized Message Hashing & Tweakable Domain Separation

Uses randomized message hashing and domain-separated chaining (bespoke unreviewed Blake2b-256 construction, not a NIST FIPS standard):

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
  - `R4: Coll[Byte]` - `secretHash = blake2b256(S)` (must rotate on partial reveal: `succ.R4 != SELF.R4`)
  - `R5: Int` - `state` (`0` = Idle, `1` = Armed)
  - `R6: Coll[Byte]` - `armedCommitment` (`0 B` in Idle, `32 B` in Armed)
  - `R7: Int` - `revealAfterHeight` (`0` in Idle, `>= HEIGHT + minDelay` enforced by consensus in Tx 1)
  - `R8: Int` - `spendNonce` (strictly increments on reveal and timeout slash)
  - `R9: Long` - `preBondValue` (records pre-bond ERG balance when Armed)
- **Arm, reveal and slash.** Arm records `SELF.value` in successor `R9`, adds at least `antiGriefBond` and sets `R7` in `[HEIGHT + minDelay, HEIGHT + minDelay + 5]`. Both reveal and slash require a defined, nonnegative `SELF.R9` and `SELF.value - SELF.R9 >= antiGriefBond`. Reveal is valid from `revealAfterHeight` inclusive to `revealAfterHeight.toLong + revealWindow` exclusive. Slash starts at `revealAfterHeight.toLong + revealWindow + 10L`, leaving ten intervening heights. The comparisons widen to `Long`. Arm and slash require `succ.creationInfo._1 >= HEIGHT - 5`.

### 2.2 Single-Device Hash Vault (Consensus-Enforced Stateful WOTS+ / XMSS)
- **Singleton anchor:** `tokens(0) == (vaultNftId, 1L)`
- **Registers:**
  - `R4: Int` - `leafIndex` (`0 .. maxLeaves - 1`; consensus requires `succ.R4 == SELF.R4 + 1` and `leafIndex + 1 < maxLeaves` on partial spends so the final leaf `1023` cannot brick the vault)
  - `R5: Coll[Byte]` - `merkleRoot` ($n$ bytes)
- **ContextExtension (3 vars):** `0 -> R || sigFlat`, `1 -> pathFlat`, `2 -> isTerminal (0 | 1)`.

### 2.3 Hybrid Escape Vault (Timelocked `proveDlog` + Instant PQ WOTS+ Veto)
- **Singleton anchor:** `tokens(0) == (vaultNftId, 1L)`
- **Registers:**
  - `R4: GroupElement` - `hotOwnerPk` (validated `!= groupGenerator.exp(0)`)
  - `R5: Int` - `state` (`0` = Resting, `1` = TimelockedWithdrawal)
  - `R6: Int` - `leafIndex` (offline PQ WOTS+ monotonic index)
  - `R7: Coll[Byte]` - `pqMerkleRoot` ($n$ bytes)
  - `R8: Int` - `unlockHeight` (`>= HEIGHT + timelockDelay` on Arm)
  - `R9: Coll[Byte]` - `pendingOutputsDigest` (`32 B` locked withdrawal digest)
- **Hot transitions.** Arm requires `succ.creationInfo._1 >= HEIGHT - 5` and sets `unlockHeight` within five blocks of `HEIGHT + timelockDelay`. At or after unlock, execute must match the committed outputs. A continuing singleton stays at `OUTPUTS(0).tokens(0)` under the same script. It preserves `R4` (hot key), `R6` (leaf) and `R7` (root), resets `R5` and `R8` to zero, and clears `R9`. Otherwise every output must omit `vaultNftId`, burning the singleton.
- **PQ veto.** It spends a resting or an armed box, and signs the outputs only. Whoever holds the hot key can arm a resting box before the escape is in a block and add value to it: the signed outputs then no longer fit, and the leaf is lost. If someone else may know the hot key, sign from state 1: arm the box, or wait until it is armed. Until `unlockHeight`, only the PQ veto spends an armed box.
- The hot paths skip WOTS+ evaluation. The depth-10 L5 benchmark measured 890 script units for arm and 937 for execute.

### 2.4 Fixed 2-of-3 DAO Vault (Post-Quantum Threshold Treasury)
- **Singleton anchor:** `tokens(0) == (vaultNftId, 1L)`
- **Registers:**
  - `R4: Coll[Coll[Byte]]` - 3 guardian XMSS roots `[root_0, root_1, root_2]`
  - `R5: Coll[Int]` - 3 independent guardian leaf counters `[idx_0, idx_1, idx_2]`
- **ContextExtension (3 vars):** `0 -> packedWitnessA`, `1 -> packedWitnessB`, `2 -> Coll(gA, gB, isTerminal)`.
- **Consensus guarantees:** `gA != gB`, both in `[0, 2]`, `nextIndices(gA) == idxA + 1`, `nextIndices(gB) == idxB + 1`, and `nextIndices(3 - gA - gB) == indices(3 - gA - gB)`. Single-copy ErgoTree verification via `Coll(0, 1).forall`.

### 2.5 3-of-5 Bridge Guard + NFT-Gated Treasury Lock Box
- **Cooperating 2-input composition:**
  - `INPUTS(0)` = `BridgeGuardQuorum3of5Script` carrying `guardNftId`, `R4 = [root_0..root_4]`, `R5 = [idx_0..idx_4]`, `ContextExtension` vars `0..2` (3 guardian witnesses) + var `3` (`Coll(gA, gB, gC, isTerminal)`).
  - `INPUTS(1)` is the treasury lock. `NftGatedTreasuryLockScript` requires an input `b` with `(guardNftId, 1L)` in its first token slot and `HEIGHT - b.creationInfo._1 < 1051200`. An input eligible for four-year storage rent cannot authorize the treasury. The pinned variant also requires `blake2b256(b.propositionBytes) == guardScriptHash`.
- All three guardians sign `WotsPlus.inputsAndOutputsDigest(INPUTS, OUTPUTS)`, binding both every input box ID (`INPUTS.fold(..., b.id)`) and every output (`guard successor`, `treasury change`, `recipient payout`) so a quorum signature cannot be replayed against a different treasury lock box holding extra tokens. The NFT-only lock can follow a rotated guard that retains the NFT. A script-pinned lock also requires the configured guard proposition.

### 2.6 Multi-Device Hash Vault (AVL+ Out-of-Order XMSS)
- **Singleton anchor:** `tokens(0) == (vaultNftId, 1L)`
- **Registers:**
  - `R4: Coll[Byte]` - `merkleRoot` ($n$ bytes, depth-10 XMSS = 1,024 one-time keys partitioned into disjoint ranges across multiple devices)
  - `R5: AvlTree` - `usedLeavesTree` (`AvlTreeFlags.InsertOnly = 0x01`, `keyLength = 32`, `valueLengthOpt = Some(1)`, 33-byte constant digest)
  - `R6: Int` - `usedCount` (`0 .. maxLeaves - 1`; enforces `usedCount + 1 < maxLeaves` on partial spends so the final unused key forces clean rotation)
- **ContextExtension (4 vars):** `0 -> R || sigFlat`, `1 -> pathFlat`, `2 -> avlInsertProof`, `3 -> packedMeta: Long = leafIdx * 2L + isTerminal`.
- **Consensus nullifier invariant:** On **both** partial and terminal spends, the script computes `nullifierKey = blake2b256(vaultNftId ++ longToByteArray(leafIdx.toLong))` and evaluates `usedLeavesTree.insert(Coll((nullifierKey, Coll(1.toByte))), avlProof)`. Under Sigma v6 (`treeVersion = 3`), inserting a duplicate key returns `None`, permanently preventing leaf replay across arbitrary out-of-order spends (`#777 -> #3 -> #512`) while preserving exact `digest`, `flags`, `keyLength`, and `valueLengthOpt` via `succ.R5[AvlTree].get == nextTree`.

### 2.7 Atomic Swap Escrow (Pure Hash-Only PQ-HTLC)
- **Single-use box (no Merkle tree or singleton NFT needed):**
  - `R4: Coll[Byte]` - `swapHash = blake2b256(swapPreimage)` (32 bytes)
  - `R5: Coll[Byte]` - `receiverWotsPkLeaf` ($n$ bytes, `roleSlot = 0`)
  - `R6: Coll[Byte]` - `senderWotsPkLeaf` ($n$ bytes, `roleSlot = 1`)
  - `R7: Int` - `refundDeadline`
- **ContextExtension (2 vars):** `0 -> R || sigFlat`, `1 -> swapPreimage` (`32 B` for Claim, `0 B` for Refund).
- **Resolving the `SELF.id` chicken-and-egg dependency:** Because `R5` and `R6` are hashed inside `SELF.id`, key derivation (`seedPrefix = swapHash ++ Coll(roleSlot) ++ be64(0)`) anchors to `swapHash` (known pre-funding), while the spend-time message digest additionally binds `SELF.id`:
  $$M = H_n(\text{"ERGO\_PQ\_WOTS\_V2"} \parallel R \parallel \text{SELF.id} \parallel \text{seedPrefix} \parallel \text{outsDigest})$$
  This guarantees cross-HTLC replay is impossible when two HTLC boxes carry different `SELF.id`s. **Mandatory one-time key discipline:** each HTLC box MUST still use a strictly unique one-time key (fresh `secretSeed` or unique per-HTLC `swapAnchor`); signing two distinct HTLC boxes that share the same `(secretSeed, swapAnchor, roleSlot)` exposes overlapping WOTS+ chains and leaks forgery preimages (`WotsPlus.OneTimeLeafGuard` enforces this within one process only; production signers must also persist each reservation before signing).

### 2.8 Dynamic Unlimited DAO (`AvlTree 0x07`)
- **Singleton anchor:** `tokens(0) == (vaultNftId, 1L)`
- **Registers:**
  - `R4: AvlTree` - `committeeTree` (`AvlTreeFlags.AllOperationsAllowed = 0x07`, `keyLength = 32`, `valueLengthOpt = Some(n + 8)`), storing arbitrary unlimited guardians:
    $$\text{key} = \text{blake2b256}(\text{vaultNftId} \parallel \text{be64}(\text{guardianId})), \quad \text{value} = \text{merkleRoot}_n \parallel \text{be64}(\text{leafIndex})$$
  - `R5: Int` - `memberCount` (invariant `>= 2` so revocations can never brick the 2-of-N threshold)
- **Domain separation:** Each guardian's 32-byte `guardianKey` serves simultaneously as their AVL+ dictionary key AND their XMSS `wDomainId` (`signerSlot = 0`), supporting $2^{63}-1$ distinct guardian IDs with automatic cross-DAO and cross-guardian separation.
- **ContextExtension (4 vars):** `0 -> packedA`, `1 -> packedB`, `2 -> avlProofsPacked (u16 lookupLen || lookupProof || u16 updateLen || updateProof || mutProof)`, `3 -> meta (action || isTerminal || gA(8) || gB(8) || targetG(8) || newRootOpt)`.
- **Four consensus-verified governance actions:**
  - `Action 0` (Treasury Spend): `getMany(keyA, keyB)` + `update` incrementing both counters (or terminal sweep when `isTerminal == 1`).
  - `Action 1` (Add Guardian): `insert(targetKey -> newRoot || 0)` (rejects duplicate IDs), preserves treasury value & tokens, increments `R5 = memberCount + 1`.
  - `Action 2` (Revoke Compromised Guardian): requires `memberCount > 2 && targetG != gA && targetG != gB`, executes `remove(targetKey)`, preserves value & tokens, decrements `R5 = memberCount - 1`.
  - `Action 3` (Rotate Guardian Root): looks up `(keyA, keyB, targetKey)`, enforces `newRoot != oldTargetRoot` on chain (immediate previous root; historical `C -> D -> C` reuse across multiple rotations is blocked off-chain by `AvlCommitteeProver` tracking retired roots per guardian), and executes `update(targetKey -> newRoot || 0)`. A signer using its final leaf must either close or rotate its own root.

### 2.9 Eltoo Payment Channel (Post-Quantum Bidirectional L2)
- **Channel input.** `SELF.tokens.size == 1` and `SELF.tokens(0) == (channelNftId, 1L)`. The channel holds ERG and its singleton.
- **Registers:**
  - `R4: Coll[Byte]` - `aliceRoot` ($n$ bytes, `signerSlot = 0`)
  - `R5: Coll[Byte]` - `bobRoot` ($n$ bytes, `signerSlot = 1`)
  - `R6: Coll[Byte]` - `alicePayoutPropHash` (32B `blake2b256(alicePropositionBytes)`)
  - `R7: Coll[Byte]` - `bobPayoutPropHash` (32B `blake2b256(bobPropositionBytes)`)
  - `R8: Coll[Int]` - `Coll(status, claimedSeq, disputeDeadline)` (`status = 0` Open, `1` Contested)
  - `R9: Coll[Long]` - `Coll(claimedAliceBal, claimedBobBal)`
- **Off-chain state commitment:** `blake2b256("ERGO_PQ_ELTOO_STATE_V3" ++ channelNftId ++ be64(seq) ++ be64(aliceBal) ++ be64(bobBal))` signed by BOTH Alice & Bob at WOTS+ leaf `seq` (`0 <= seq < maxLeaves - 1`). Leaf `maxLeaves - 1` (`1023`) is reserved exclusively for 1-block Instant Cooperative Close signing `outsDigest`.
- **Unilateral close and supersede.** Both require `0 <= aliceBal <= SELF.value`, `bobBal == SELF.value - aliceBal` and `succ.value == SELF.value`. The successor must satisfy `succ.creationInfo._1 >= HEIGHT - 5` and `HEIGHT + contestPeriod <= nextDeadline <= HEIGHT + contestPeriod + 5`. Supersede requires a higher sequence before the current deadline.
- **Timeout finalize.** At or after the contested deadline, `INPUTS(0).id == SELF.id`. Each nonzero balance requires a payout to the corresponding proposition hash for at least that balance, with `R4[Coll[Byte]] == SELF.id`. Alice receives `OUTPUTS(0)` when owed funds, and Bob receives `OUTPUTS(1)` when both are owed funds. A Bob-only payout occupies `OUTPUTS(0)`. Every output must omit the channel NFT. The fixture used an empty extension and cost 330 script units.

### 2.10 Inheritance Vault (Post-Quantum Sovereign Dead-Man's Switch)
- **Singleton anchor:** `tokens(0) == (vaultNftId, 1L)`
- **Registers:**
  - `R4: Coll[Byte]` - `ownerRoot` ($n$ bytes, `signerSlot = 0`)
  - `R5: Coll[Byte]` - `heirRoot` ($n$ bytes, `signerSlot = 1`; owner may rotate on any non-terminal heartbeat/spend to update their on-chain will!)
  - `R6: Coll[Int]` - `Coll(status, ownerLeafIdx, heirLeafIdx, lastCheckInHeight, claimUnlockHeight)`
  - `R7: Coll[Byte]` - `pendingHeirOutputsDigest` (`0 B` while Active; `32 B` committed distribution while Claim Pending)
- **ContextExtension (3 vars on signed paths; 0 vars on Rent Refresh & Heir Finalize):** `0 -> R || sigFlat`, `1 -> pathFlat`, `2 -> Coll(roleMode, isTerminal)`.
- **Critical liveness invariants:**
  1. **Non-resetting storage-rent refresh:** Branch 0 enforces `succ.R6 == SELF.R6`, so a permissionless 3-year rent refresher can NEVER bump `lastCheckInHeight` or block legitimate heirs.
  2. **Owner heartbeat or veto.** An owner continuation from either state returns to Active, clears the pending payout and satisfies `lastCheckInHeight <= nextSt(3) <= HEIGHT`. The signed heartbeat remains usable if inclusion takes more than five blocks. Rotating the heir root resets the heir counter. Keeping the same root preserves its counter.
  3. **Heir claim and finalize.** An active vault permits a claim when `HEIGHT.toLong >= lastCheckInHeight.toLong + inactivityTimeout` and `0 <= heirLeafIdx < maxLeaves`, including the final heir leaf. The heir signs `blake2b256(heirClaimTag || vaultNftId || be64(heirLeafIdx) || succ.R7)`, where `succ.R7` commits to the payout outputs. The same witness can refresh the claim transaction's timing for that payout. The successor preserves tokens, both roots and the last check-in, increments the heir counter, satisfies `succ.creationInfo._1 >= HEIGHT - 5` and sets unlock in `[HEIGHT + gracePeriod, HEIGHT + gracePeriod + 5]`. At or after unlock anyone can finalize the committed payout with zero signatures (205 script units).

---

## 3. Hardened Storage-Rent Refresh, Separate Deposit Box & Zero-Fork Stub-Tree (`v2-hardened`)

### 3.1 Solo 3-Year Storage-Rent Refresh (`isSoloRentRefresh`)

Any-height permissionless singleton top-ups are intentionally disallowed across all 9 stateful architectures to prevent arbitrary-height mempool races against owner WOTS+ spends. Instead, all 8 non-Eltoo stateful architectures expose a uniform permissionless **solo 3-year storage-rent refresh** (`isSoloRentRefresh`) preserving exact `propositionBytes`, `tokens`, and state registers while enforcing:
1. `INPUTS.size == 1 && OUTPUTS.size <= 2` and `(OUTPUTS.size == 1 || blake2b256(OUTPUTS(1).propositionBytes) == minerFeePropHash)` - prevents co-spending external boxes (such as NFT-gated Lock Boxes or deposit boxes) and restricts any self-funded fee output strictly to Ergo's canonical miner fee proposition (`ErgoScriptPredef.feeProposition(720)`).
2. `HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge` (default `788,400` blocks, ~3 years; constructor requires `1 <= storageRentRefreshAge < 1,051,200`) and `OUTPUTS(0).creationInfo._1 >= HEIGHT - 5` - ensures the refresh runs only after ~3 years and actually resets the 4-year storage-rent clock rather than preserving stale `SELF.creationHeight` (which EIP-39 alone would permit).
3. `OUTPUTS(0).value >= SELF.value - 2000000L && OUTPUTS(0).value <= SELF.value && OUTPUTS(0).value >= 2000000L` - allows at most `0.002 ERG` canonical miner fee while keeping the refreshed singleton above the dust floor (`4,096 B * 360 = 1,474,560`).
4. `OUTPUTS(0).bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1` - bounds net serialized box growth to at most `+1 B` per cycle (covering mainnet's `2,097,152` creationHeight VLQ step while blocking multi-byte register-padding rent bloat).

**Eltoo value-neutral refresh.** An open, mature channel must be input zero (`INPUTS(0).id == SELF.id`). The permitted input sets satisfy `INPUTS.size == 1 || (INPUTS.size == 2 && isBareP2PK(INPUTS(1).propositionBytes))`. Output zero preserves the channel state, singleton and exact value. An optional output one must use the canonical miner fee script. A third output is allowed only with a sponsor and must return change to that sponsor's proposition. The five-block successor freshness and one-byte growth limits also apply.

**Mature-Box Wallet Rule:** Once a box reaches age `788,400`, a permissionless refresh can race an owner spend. Wallets and SDK builders must refuse to sign WOTS+ spends once `HEIGHT - inputCreationHeight >= 787,400` (default 1,000-block safety margin), refresh first, wait for confirmation, and sign against the refreshed box.

### 3.2 Merge-Only Separate Deposit Box (`VaultDepositBoxScript`, `473 B`)

Scoped strictly to `Single-Device Hash Vault` (inline or stub-wrapped, ERG-only deposits). Anyone may fund this P2S address at any height without mutating the vault singleton:
- Pins ALL THREE: `INPUTS(0).tokens(0) == (vaultNftId, 1L)`, `blake2b256(INPUTS(0).propositionBytes) == vaultScriptHash`, and `INPUTS(0).R5[Coll[Byte]].get == expectedRoot` (excluding P2PK, Hybrid, CommitReveal, Eltoo, Inheritance, and two-step rent-recreated attacker-root vaults).
- Enforces `HEIGHT - INPUTS(0).creationInfo._1 < 1051200` (strictly below Ergo's 4-year `StoragePeriod`), merge-only conservation across all matching deposit inputs (`outV.value >= inV.value + totalDepErg - 2000000L`), `OUTPUTS.size <= 2`, and `OUTPUTS(1)` restricted strictly to `minerFeePropHash`.

### 3.3 Zero-Fork Hash-Pinned Stub-Tree (`stubHashPinnedVaultScript`, `64 B`)

Wraps a standalone serialized verifier AST (`ValueSerializer.serialize(tree.toProposition(replaceConstants = true))`, `1,214 B` for `L5-256` depth-10) in a `64 B` stub that verifies `blake2b256(getVar[Coll[Byte]](7)) == verifierScriptHash` before running `executeFromVar[SigmaProp](7)` (`verifierVarId` restricted to `4..124` for new funding, reserving `0..3` for vault witnesses, `125..126` for `Pay2SHAddress.scriptId` (`126`) and any future `v4` 64-bit storage-rent slot (`125` or `126`), and `127` for legacy Ergo storage rent; `125..126` remain reconstructible only for legacy descriptor recovery). This shrinks the resting `L5-256` `ErgoBox` from `1,577 B` to `177 B` (`94`-char mainnet P2S address, `-88.78%` 4-year rent exposure). **Prerequisite:** the verifier AST bytes are not on chain before the first spend and must be backed up and hash-verified with the vault descriptor prior to funding.

---

## 4. Stateless `SLH-DSA-SHA2-128s` Vaults & Layer 1 Reference Model

In addition to the ten stateful bespoke WOTS+/XMSS families specified in Sections 1-3 above, this repository includes the core stateless post-quantum migration components documented in [docs/PQ-MIGRATION-ARCHITECTURE.md](docs/PQ-MIGRATION-ARCHITECTURE.md):

- **Zero-Fork Stateless NIST FIPS 205 `SLH-DSA-SHA2-128s` Vaults (`StatelessSlhDsaVaults.scala`):** Pure (`ergo-slhdsa-pure-v1`, EIP-0055 Scheme `2`, `1,660 B` AST behind `64 B` stub) and Separate-Cold-Escape Hybrid (`ergo-slhdsa-hybrid-v1`, Experimental Scheme `101`, `1,799 B` AST behind `64 B` stub) with `0` NFT, `0` registers, `0` leaf counter, Mode `0/1/2/3` ABI, Pure-JS wallet SDK (`scripts/ergo-pq-slhdsa-wallet.mjs`), and Lean 4 model proofs (`formal/REVIEW.md`). See [docs/WALLET-INTEGRATION-SLHDSA.md](docs/WALLET-INTEGRATION-SLHDSA.md).
- **Offline Layer 1 Break-Glass Reference Model (`Layer1BreakGlassModel.scala`):** Executable Scala reference model for [Layer 1 Rev 5](docs/DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md) covering canonical `Manifest M[h]`, the asymmetric arm/disarm ratchet, three real `BatchAVLProver` trees (`reg01`/`regPin`/`regMiner`), 16-block checkpoints, rollback, FIPS 205 `0x01`/`0x03`/`0x02`/`0x04`/`0x05` operations, reduced-`SigmaBoolean` shadowing classification, Rev 5 `185 B` Lane 3 auth record sizing, and Lane 4 `D(v)` reconciliation.
