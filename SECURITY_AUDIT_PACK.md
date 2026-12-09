# Ergo Zero-Fork Quantum Vaults - Security Audit Pack

> **Scope & Status:** Reproducible pre-audit evidence dossier for independent cryptographic, ErgoScript, and operational reviewers. Unit tests, JVM verifier parity, and historical Ergo Testnet runs **do not** substitute for an independent external human audit and live node verification prior to Mainnet custody.

---

## 1. Verified build and test baseline

| Dimension | Exact Measured Value |
| :--- | :--- |
| **Sigma Runtime** | `org.scorexfoundation:sigma-state:6.0.3` (`treeVersion = 3`, `HeaderVersion = 3`) |
| **Executable Test Suite** | **60 / 60** ScalaTest cases passed across 12 suites (`TopUpRaceAndRuleBSpec`, `NativePqAndCanarySpec`, `AuditReadinessParitySpec`, `AdversarialSixGateAuditSpec`, `QuantumVaultBenchmarkSpec`, `MultiDeviceAndSwapSpec`, `DynamicDaoAndChannelSpec`, `InheritanceVaultSpec`, `EndToEndHardeningSpec`, `FrostBridgeCompanionSpec`, `SlhDsaNodeBenchmarkSpec`, `TrackBHardeningSpec`) |
| **Current browser templates** | **9 / 9** compiled templates in `docs/ergo-pq-tx-sdk.js` (`STUB_HASH_L5_D4` 64 B + 1,206 B AST, `STUB_HASH_L5_D6` 64 B + 1,210 B AST, `HASH_L5_D4` 1,456 B, `HASH_L5_D6` 1,460 B, `HYBRID_L5_D4` 1,972 B, `HASH_L1_D4` 1,472 B, `HASH_L1_D6` 1,476 B, `HYBRID_L1_D4` 1,990 B, `DEPOSIT_BOX_L5` 473 B) + canonical `MINER_FEE_ERGO_TREE_HEX` + `4/4` NUMS Canaries `#0..3` verified byte-for-byte against Scala in `AuditReadinessParitySpec` |
| **Browser and wallet SDKs** | The browser transaction builders preserve `extraTokens`, enforce dense registers, match `scorex-util` 0.2.1 `SInt` extrema, reconstruct the canonical wrapper in `verifyStubDescriptor` and reserve leaves through a shared `withReservedLeaf` IndexedDB transaction. The UI has zero dynamic `innerHTML` assignments and a dedicated `#qvHotOwnerPk` input. The zero-dependency Rule B Section 5/7 wallet SDK ships with [JavaScript](scripts/ergo-pq-rule-b.mjs), [TypeScript declarations](scripts/ergo-pq-rule-b.d.ts) and [import tests](scripts/test-rule-b-sdk.mjs). |
| **Reference Node Parity Status** | **Verified (`v2-hardened`):** **`18 / 18`** contracts matched official **`ergo-6.0.8.jar`** (`/script/p2sAddress` + `/script/addressToTree`, `treeVersion = 3`, `exactByteMatch = true`), AND **`16 / 16`** serialized binary wire transactions passed/rejected identically through official **`ergo-6.0.8.jar` (`sigma-state 6.0.7`)** `ErgoTransaction.statelessValidity()` + `statefulValidity()` at exact mainnet `Parameters` (`blockVersion = 4`, `maxBlockCost = 8,001,091`, `Delta = +0` on all 7 projected spend/refresh/HTLC rows, plus `39,153` inline / `41,727` stub 2-deposit merges and exact `1,051,199` vs `1,051,200` age boundary). |
| **Live Testnet Proofs (`v2-hardened`)** | **3 / 3** transactions mined in **Ergo Testnet Block `#684,203`** (`blockId = 824eee47102a...`, `blockVersion = 4`): `PQ-V2-1` Mint NFT `deec2d76...` + lock `0.20 tERG` in **`64 B` Stub-Tree (`executeFromVar[SigmaProp](7)`, `94`-char P2S)** + 2x **`473 B` `VaultDepositBox`** (`35abb042...`); `PQ-V2-2` **`0 B` Schnorr** atomic 2-deposit merge `+0.12 tERG` (`1b0ec488...`, leaf `0 -> 1`); `PQ-V2-3` **`0 B` Schnorr** `L5-256` `1in/3out` `0.10 tERG` payment (`3de356b8...`, leaf `1 -> 2`). |
| **Historical Testnet Proofs (`v1`)** | **4 / 4** transactions mined on public Ergo Testnet (`Blocks #670,037` & `#670,787`, `ergo-6.1.3`) on the **legacy v1 pre-hardening `HASH_L1_D4` (`1,380 B`)** template (preserved strictly as historical baseline). |
| **Live Mainnet PoC (`v2-hardened`, `0.01 ERG`)** | **3 / 3** chained `L5-256` transactions mined atomically in **Ergo Mainnet Block `#1,931,687`** (`blockId = 4a76a2c4780b4291655cd241b24ddd4d312947ae3f52245ccb2044ed9f4ebd46`, Singleton NFT `1dcdc703...2730`, **`64 B` Stub-Tree `94`-char Mainnet P2S `2o3LeikP...t9aa`**): `PQ-M1` Mint + Stub64 + 2x `473 B` `VaultDepositBox` (`244ec213...`, `1,312 B`); `PQ-M2` **`0 B` Schnorr** (`proofBytes = ""` on all 3 inputs) atomic 2-deposit merge (`6d15f47c...`, `3,887 B`, leaf `0 -> 1`); `PQ-M3` **`0 B` Schnorr** `0.002 ERG` payment straight into **Mainnet NUMS Canary `#0`** (`faab3ad1...`, `3,863 B`, leaf `1 -> 2`). Technical `0.01 ERG` proof-of-concept only; NOT an audit substitute. |
| **Live Mainnet NUMS Canary `#0`** | **Confirmed on Ergo Mainnet Block `#1,931,675`** (`txId = 4787c2a04c1bb202942752ce3172956b1b1f30f2fafdf10d68a8583c1779f99c`, `boxId = 66fb3c228758b24e8259141d3373b68fe7ac1fe10e29276f20a386c6ace8e50c`, `0.01 ERG`, `creationHeight = 1,931,673`) + **`+0.002 ERG`** from `PQ-M3` (`faab3ad1...`, Block `#1,931,687`) -> **`0.012 ERG` total** at P2PK `9fveNG1rtU9VXuo2oVQn1Pu2TNWYNViHJvgGoHDAdtKePwaK1rM` (`ERGO_PQ_NUMS_CANARY_V1` `index=0, counter=0`, rent-free window through block `#2,982,873`). |

---

## 2. Current template inventory and historical bytecode scan

### 2.1 Current compiled browser templates

`AuditReadinessParitySpec` verifies all nine embedded templates byte-for-byte against Scala `compileV6`. The scanner column records the seven-template `v2-hardened` run. The two stub wrappers were outside that scan.

| Template ID | Contract profile | Current ErgoTree | Sentinel pins | Scala byte parity | Baseline scanner result |
| :--- | :--- | ---: | :--- | :--- | :--- |
| **`HASH_L5_D4`** | Single-Device Hash Vault `L5-256` (16 leaves, default) | `1,456 B` | `vaultNftId` | Verified (`AuditReadinessParitySpec`) | `0 ERROR`, `1 WARN` (`ERGO-AST-004`) |
| **`HASH_L5_D6`** | Single-Device Hash Vault `L5-256` (64 leaves, default) | `1,460 B` | `vaultNftId` | Verified (`AuditReadinessParitySpec`) | `0 ERROR`, `1 WARN` (`ERGO-AST-004`) |
| **`HYBRID_L5_D4`** | Hybrid Escape Vault `L5-256` (16 leaves, 720b timelock) | `1,972 B` | `vaultNftId` | Verified (`AuditReadinessParitySpec`) | Earlier 1,931 B tree had one warning. Current bytes await scan. |
| **`HASH_L1_D4`** | Single-Device Hash Vault `L1-128` (16 leaves, cost curve) | `1,472 B` | `vaultNftId` | Verified (`AuditReadinessParitySpec`) | `0 ERROR`, `1 WARN` (`ERGO-AST-004`) |
| **`HASH_L1_D6`** | Single-Device Hash Vault `L1-128` (64 leaves, cost curve) | `1,476 B` | `vaultNftId` | Verified (`AuditReadinessParitySpec`) | `0 ERROR`, `1 WARN` (`ERGO-AST-004`) |
| **`HYBRID_L1_D4`** | Hybrid Escape Vault `L1-128` (16 leaves, 720b timelock) | `1,990 B` | `vaultNftId` | Verified (`AuditReadinessParitySpec`) | Earlier 1,949 B tree had one warning. Current bytes await scan. |
| **`DEPOSIT_BOX_L5`** | Merge-Only `VaultDepositBox` for Single-Device `L5-256` | `473 B` | `vaultNftId`, `vaultScriptHash`, `expectedRoot` | Verified (`AuditReadinessParitySpec`) | **`0 ERROR`, `0 WARNING`** |
| `STUB_HASH_L5_D4` | Single-Device stub, 1,206 B verifier AST | 64 B | Verifier hash | Verified | Outside baseline scan |
| `STUB_HASH_L5_D6` | Single-Device stub, 1,210 B verifier AST | 64 B | Verifier hash | Verified | Outside baseline scan |

The 18/18 node compilations, 16/16 wire replays, seven-template scan, Testnet block `#684,203` and Mainnet block `#1,931,687` belong to `v2-hardened`. The Single-Device Hash Vault, 64 B stub and `VaultDepositBox` templates retain those bytes. The changed Hybrid Escape, Eltoo, Inheritance, Commit-Reveal and NFT-gated lock have local `sigma-state 6.0.3` evidence. JS byte parity covers the shipped browser templates, including both revised Hybrid trees. Repeat the external node and scanner checks on the revised contracts before Mainnet use.

### 2.2 `ergo-redteam-lab v0.6.0` Bytecode Audit (`v2-hardened` 7-Template Set)

- **Historical `v2-hardened` result (`ergo-redteam-lab-0.6.0.jar audit-tree`):** **`0 ERROR`** across all 7 templates; **`0 ERROR, 0 WARNING`** on `DEPOSIT_BOX_L5` (`473 B`, `headerVersion = 3`, `30` constants); **`0 ERROR, 1 WARNING`** (`ERGO-AST-004`: `OptionGet(GetVar)`) on the 6 vault templates.
- **Baseline `v2-hardened` `ERGO-AST-004` mitigation & empirical test:** `statefulWotsVaultScript` and `hybridTimelockVetoVaultScript` isolate all `getVar(...).get` reads inside `if (!isSoloRentRefresh && hasSelfNft && hasVars)` / `if (!isSoloRentRefresh && hasSelfNft && hasPqVars)`. In `AuditReadinessParitySpec` test #2, 3-year solo rent refresh passes `SigmaPropVerifier 6.0.3` with `extension = {}` (`0 B`) and `proofBytes = ""` (`0 B`) at **`cost = 227`** (while V1 any-height `+0.10 ERG` top-up is rejected by both JS SDK and Scala consensus). A future mainnet candidate may still replace guarded `.get` with fail-closed `.map(...).getOrElse(false)` if auditors prefer zero-warning bytecode across future compiler versions.

### 2.3 Original six-gate hardening pass (`v2-hardened`)

1. **CRITICAL - Cross-Contract 0-Sig Drain (`BridgeGuardQuorum3of5Script x NftGatedTreasuryLockScript`):** Replaced the earlier multi-input top-up/refresh branch with `isSoloRentRefresh` enforcing `INPUTS.size == 1`, `OUTPUTS.size <= 2`, canonical `minerFeePropHash`, `HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge`, and `<= 0.002 ERG` self-funded fee (**`cost = 248`** on `v2-hardened`), isolating external NFT-gated Lock Boxes (`91 B`, `LockCost = 26`).
2. **Commit-Reveal arm height.** The baseline constrained `succ.R7` to `[HEIGHT + minDelay, HEIGHT + minDelay + 5]`. The current script also widens the deadline arithmetic to `Long`, as described in Section 2.4.
3. **MEDIUM - Unbounded Arm Height (`hybridTimelockVetoVaultScript.isHotArm`):** Enforced upper bound `succ.R8[Int].get <= HEIGHT + timelockDelay + 5`.
4. **MEDIUM - Stale Heir Leaf Counter on Will Rotation (`pqInheritanceVaultScript`):** Rotating `R5` (`heirRoot`) to a new heir resets `nextSt(2) = 0` iff `succ.R5 != heirRoot`, preventing lockout while blocking same-heir resets.
5. **Bounds and scaling.** The baseline bounded AVL nullifier metadata, DAO guardian indices and Eltoo balances. Its 11 box fixtures peaked at 2,874 B (Dynamic DAO L5). Multi-Device L1 proofs measured 67 to 409 B at 1 to 1,000 leaves. Dynamic DAO L1 proofs measured 370 to 1,868 B at 3 to 10,000 guardians (3,190 B total extension at the upper end). Section 2.4 gives the current box maxima.

### 2.4 Track B Hardening Pass

`TrackBHardeningSpec` contains 20 tests. Sixteen cover serialization, deployment bounds, contract transitions, the watchtower, AVL provers and XMSS. Four more cover the keystore, descriptor backup, FROST and Rule B. Updated fixtures in `QuantumVaultBenchmarkSpec`, `DynamicDaoAndChannelSpec`, `InheritanceVaultSpec` and `AuditReadinessParitySpec` exercise the revised contracts and browser templates.

- **Contracts.** Commit-Reveal checks the recorded bond, fresh successors and disjoint reveal/slash heights. Hybrid pins the hot successor or burns the NFT. The treasury requires a pre-rent guard and supports a script-hash pin. Eltoo preserves capacity, funds fees externally and binds timeout receipts to the input. Inheritance separates the signed payout from claim timing and permits the final heir leaf. Multi-Device carries ordinary tokens alongside the singleton. The Dynamic DAO permits final-leaf self-rotation or closure. Section 2 of the [design](DESIGN.md) gives the register transitions.
- **Provers and deployment.** Failed AVL membership operations preserve the digest, counters and subsequent proof. XMSS verification validates depth, leaf index, root and digest widths. Deployment checks cover NFT and hash widths, depths 1 through 16, delays and the bond. The 64 B wrapper preserves both verifier-variable references.
- **Custody.** The Scala v2 keystore authenticates the leaf ledger and commits reservations before releasing witnesses. Backup verification reconstructs the descriptor, and key generation rejects existing destinations. The watchtower checks the watched box, shelter and fee before reserving a rescue leaf. Section 4 describes the signing and recovery boundaries.
- **FROST and Rule B.** The BIP-340 companion binds the group public key in the RFC 9591-style binding factors, validates the signer roster and partial signatures, and consumes each signing nonce once. Rule B rejects blank mnemonics and reserved schemes for vault derivation, and compares extended key material by content. The Section 5/7 SDK exercised schemes 1, 2, 3 and 100, exact stub parity and 25 negative cases. Browser serialization, descriptor verification and durable reservations are covered in Section 1.

**Serialized box measurements.** In the original 11-fixture size test the current maximum is 2,887 B for depth-10 Eltoo L5, leaving 1,209 B under 4,096 B. The separate depth-16 fixtures cover Hybrid, Eltoo, Inheritance and Multi-Device (one extra token) at all three tiers. The largest is Eltoo L3 at 2,937 B, leaving 1,159 B. Both maxima describe the measured register and token inventories.

---

## 3. Historical Pre-Hardening Testnet Proof Ledger (`v1` `HASH_L1_D4`, Blocks `#670,037` & `#670,787`)

Preserved strictly as a historical record of the v1 pre-hardening `HASH_L1_D4` (`1,380 B`) deployment (Singleton NFT `7cff9d475366163021e9995512c834e69a96f5fa33f48107906d8ed842e2e82f`, XMSS Root `eadd930618a1e74c384927895eefe544`). **PQ-4 exercised the v1 any-height top-up branch that is removed in `v2-hardened`.**

| Step | Historical `v1` On-Chain Action | Mined Block | Vault `proofBytes` | Vault `extension` | Vault Cost | Leaf `R4` Transition | Testnet Explorer |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **PQ-1** | Mint Singleton NFT & Lock `0.20 tERG` | `#670,037` | `56 B` (funding) | `0 B` | `403` | `-> 0` | [`ab2dba21...`](https://testnet.ergoplatform.com/en/transactions/ab2dba212b174aefcc46fc51fdfe2bf2b844fad8fd8c8504af374b2d30943351) |
| **PQ-2** | Pure Blake2b-256 WOTS+ Spend (Leaf `#0`) | `#670,037` | **`0 B`** | `748 B` | `11,537` | `0 -> 1` | [`bb4162a3...`](https://testnet.ergoplatform.com/en/transactions/bb4162a3dee977eb3f9f9b6f4d5a9e11e8d8d342cc8b9e5fd878c2f98cf55675) |
| **PQ-3** | Consecutive WOTS+ Spend (Leaf `#1`) | `#670,037` | **`0 B`** | `748 B` | `11,742` | `1 -> 2` | [`ef77a683...`](https://testnet.ergoplatform.com/en/transactions/ef77a6837eb867e6a2692314fcdd728799137c14b4b6dd6681aae3fe566c241b) |
| **PQ-4 (Legacy v1)** | Legacy any-height `+0.10 tERG` top-up (removed in `v2-hardened`) | `#670,787` | **`0 B`** | **`0 B`** | `169` | `2 -> 2` | [`c1d1c327...`](https://testnet.ergoplatform.com/en/transactions/c1d1c327192caa488a52b85906c7832cec7a53b7baba8805b9557063a1ba2c04) |

---

## 4. Security invariants and regression coverage

### 4.1 Signature Binding & Cryptographic Scope

1. **Output-Set & State Binding:**
   - Vault spends in Single-Device, Hybrid Escape, Multi-Device, Fixed DAO, Dynamic DAO, Bridge Guard, Inheritance owner actions, and Eltoo Cooperative Close sign `WotsPlus.outputsDigest` (`OUTPUTS.fold(blake2b256("ERGO_PQ_VAULT_OUTS_V2"), (acc, b) => blake2b256(acc ++ b.bytesWithoutRef))`) mixed with fresh randomizer `R`.
   - **Explicit exceptions:** Eltoo Unilateral Close (`mode = 1`) and Supersede (`mode = 2`) intentionally sign `channelStateDigest` (`seq || aliceBal || bobBal`) so off-chain updates remain independent of on-chain fee/box layout; Atomic Swap Escrow (`pqHtlcSwapScript`) binds both `outputsDigest` and `SELF.id` to prevent cross-HTLC replay. The heir claim signs a domain-separated digest of `vaultNftId`, the heir leaf and `succ.R7`, which commits to the payout independently of the pending box's timing.
2. **Domain Separation & Unreviewed Construction Caveat:**
   - Every WOTS+ chain step and XMSS Merkle node hashes explicit domain-separated tweaks (`vaultNftId || signerSlot || leafIndex || chainIndex || step`).
   - `WotsPlus.scala` is a bespoke tweakable Blake2b-256 WOTS+ construction (without bitmasks), **not** a NIST FIPS standard (such as FIPS 205 SLH-DSA), and has no published formal security proof. `L5-256` (`n = 32`) targets a `2^256` classical / `2^128` Grover single-target preimage work factor; `L1-128` (`n = 16`) is a cost-curve benchmark tier only.
3. **Stateful One-Time Signature (OTS) Monotonicity - Consensus vs. Pre-Confirmation Boundary:**
   - **Confirmed spends:** Consensus enforces `succ.R4 == leafIndex + 1` (Single-Device), `succ.R6 == leafIndex + 1` (Hybrid Escape), `AvlTree.insert` nullifier (Multi-Device), `AvlTree.update` per-guardian counter (Dynamic DAO), or monotonic `seq` (Eltoo).
   - **Pre-confirmation / stale backup risk (CRITICAL):** Signing two different transactions with the same `leafIndex` leaks overlapping WOTS+ chain preimages and enables forgery against that leaf.
   - **Controls & limits:**
     - `EncryptedXmssKeystore` v2 encrypts `signedLeaves` with the seed under AES-256-GCM and uses a fresh 12-byte IV on updates. Strict JSON parsing rejects v1 unauthenticated ledgers and out-of-range PBKDF2-HMAC-SHA256 work factors (100,000 through 2,000,000). `signAndPersistWithReuseGuard` locks the file, checks the digest and persists a new reservation before returning the witness. It fsyncs the temporary file, replaces atomically, fsyncs the published file and, on POSIX, the directory. Separate devices and restored copies still need a reconciled, current leaf ledger.
     - Browser `encryptKeystoreV1` and `decryptKeystoreV1` bind the template version and ErgoTree hash as AES-GCM associated data. `withReservedLeaf` releases the witness only after an IndexedDB transaction with strict durability commits the leaf's digest. The Node path uses an exclusive reservation file. Cleared browser storage, separate profiles and backup restoration require reconciliation of the high-water mark, pending signatures and live box before signing.
     - For multi-device custody without real-time sync, use `Multi-Device Hash Vault` (`AvlTree InsertOnly`) with **disjoint leaf ranges** pre-partitioned per device.
4. **Last-Leaf Anti-Bricking Guard:**
   - In Single-Device and Hybrid PQ continuation, `leafIndex + 1 < maxLeaves` requires the final leaf to spend terminally. Inheritance permits the last heir leaf to enter Claim Pending. Finalization needs no further signature.

### 4.2 V1 Top-Up Race, `VaultDepositBox` & Refresh Hardening (`TopUpRaceAndRuleBSpec`)

1. **V1 Any-Height Singleton Top-Up Race -> Removed (`isSoloRentRefresh` across 9 stateful families):**
   - Balanced 2-input `+0.10 ERG` legacy top-up attempts (with a validly signed companion P2PK input) are explicitly rejected by the vault input across all 9 stateful contracts (`TopUpRaceAndRuleBSpec` test #1).
   - Eight non-Eltoo stateful families enforce `INPUTS.size == 1`, `OUTPUTS.size <= 2`, optional `OUTPUTS(1)` restricted strictly to `CanonicalMinerFeePropHash`, `HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge`, `succ.creationInfo._1 >= HEIGHT - 5`, `succ.value >= SELF.value - 2000000L`, `succ.value <= SELF.value`, `succ.value >= 2000000L`, and `succ.bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1`.
   - **Eltoo.** An open, mature channel refresh preserves its exact value. `SELF.tokens.size == 1` and `INPUTS(0).id == SELF.id`. Only a bare P2PK input may sponsor the fee. Optional `OUTPUTS(1)` pays the canonical miner fee and optional `OUTPUTS(2)` returns change to that sponsor. Timeout also requires the channel at input zero, binds payout `R4` receipts to `SELF.id` and burns the channel NFT. Bob receives output zero when his is the only nonzero balance.
   - **Mature-Box Race Residual Scope:** Once a singleton reaches age `788,400` blocks (~3 years), `isSoloRentRefresh` becomes permissionless and a refresh can race an owner spend (just as native rent can at `1,051,200` blocks). The JS SDK mandates `inputCreationHeight` (failing closed if omitted) and refuses to sign once `height - inputCreationHeight >= 787,400`; wallets must refresh first and wait for confirmation before signing.
   - **Net-Growth Size Cap Precision:** `succ.bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1` bounds net serialized box growth to at most `+1 B` per cycle (covering the mainnet height `2,097,152` VLQ transition while rejecting multi-byte register bloat such as a 2-byte `ByteConstant` or 500-byte blob). It does not forbid equal-or-smaller mutation of unpinned optional registers when value VLQ shrinks by 1 byte on fee payment, so its guarantee is strictly a `+1 B` net-growth bound rather than zero register mutation.
   - **CreationHeight Freshness vs. EIP-39:** While EIP-39 (`txMonotonicHeight`) blocks backdating below `SELF.creationHeight`, `succ.creationInfo._1 >= HEIGHT - 5` is still required so a refresher cannot leave `creationHeight == SELF.creationHeight` and fail to reset the 4-year storage-rent clock (`AuditReadinessParitySpec` test #2d).
2. **Hardened Merge-Only `VaultDepositBoxScript` (`473 B`, Single-Device Hash Vault Only):**
   - Pins ALL THREE: `vaultNftId` (`1L`), `blake2b256(INPUTS(0).propositionBytes) == vaultScriptHash`, and `INPUTS(0).R5 == expectedRoot`, plus `HEIGHT - INPUTS(0).creationInfo._1 < 1,051,200` (`StoragePeriod`), merge-only `totalDepErg` conservation across all inputs matching `SELF.propositionBytes`, `OUTPUTS.size <= 2`, and `OUTPUTS(1)` restricted strictly to `CanonicalMinerFeePropHash` (`<= 0.002 ERG`).
   - **Discriminating Per-Input Regression Probes Verified (`TopUpRaceAndRuleBSpec` test #2):**
     - `2.1` & `2.4`: Happy-path 2-deposit merge (`+8 ERG`, canonical 0.001 ERG fee) succeeds on both inline and stub-wrapped `SingleDeviceHashVault` (and Pure-JS `buildDepositMergeTx` in `AuditReadinessParitySpec` test #6).
     - `2.2` & `2.3`: Multi-deposit double-satisfaction (merging only +5 of 8 ERG) and non-canonical fee diversion (`OUTPUTS(1)` to attacker P2PK) are explicitly rejected by the deposit inputs (`Vector(true, false, false)`).
     - `2.5`: Exact 4-year boundary: age `1,051,199` accepted (`Vector(true, true)`), age `1,051,200` rejected by `VaultDepositBox` while vault WOTS+ accepts (`Vector(true, false)`).
     - `2.6a-2.8` (F1 probes `P2a`, `P2b`, `P3`, `P4`): CommitReveal `Arm`, CommitReveal `TimeoutSlash`, Hybrid `HotArm` (with valid `DetHotSk`), and Eltoo `TimeoutFinalize` all pass on `INPUTS(0)` and are explicitly rejected by `VaultDepositBox` (`Vector(true, false)`).
     - `2.9-2.10` (F2 probes `P5` & two-step rent hijack): Plain P2PK NFT holder (with valid `DetAttackerSk`) AND two-step rent-recreated vault carrying the same `vaultNftId` + `vaultScriptHash` under an attacker's `R5` root both pass on `INPUTS(0)` and are explicitly rejected by `VaultDepositBox` (`Vector(true, false)`).
     - `2.11`: Co-spend during 3-year solo rent refresh is rejected by both vault and deposit box (`Vector(false, false)`).
   - **Operational Assumptions & Leaf-Index Rollback Rule:** Depositor must verify NFT supply is 1; ERG-only deposit box (`buildDepositMergeTx` rejects any **reported** non-empty `assets`/`tokens` array; live sweep callers must supply resolved box asset inventories); sweep deposits before terminal vault migration/burn and before each deposit box's own 4-year rent expiry (`516 B` deposit box => `0.645 ERG` 4-year rent at `1,250,000` nanoERG/B); maintain vault balance comfortably above its 4-year rent fee. Because `VaultDepositBox` pins `R5` (root) but not `R4`, a neglected singleton collected by 4-year rent could be recreated under the same NFT, script, and root with a rolled-back `R4` (or `R4 >= maxLeaves` stranding deposits). Because Single-Device verifies exact `R4`, wallets MUST maintain a durable local next-safe-leaf high-water mark, **STOP and refuse to sign** if on-chain `R4` is below the local mark or an unresolved pending signature exists, and sign only a reconciled, unreserved chain index.
3. **Hybrid Escape Vault (`HYBRID_L5_D4` / `HYBRID_L1_D4`):**
   - Arm requires a non-identity hot key, a successor dated at least `HEIGHT - 5` and `succ.R8` in `[HEIGHT + timelockDelay, HEIGHT + timelockDelay + 5]`. Hot execution either retains the singleton at output zero under the required resting state or burns it.
   - `EscapeWatchtower` verifies the watched script hash, NFT and root against trusted configuration, reconstructs the shelter descriptor and checks the fee and residual value before reserving the leaf. The armed rescue preserves tokens and pays `vaultBox.value - feeNanoErg` to the shelter plus the configured positive fee to the canonical miner script (default 1,000,000 nanoERG). The 0 B Schnorr rescue still needs inclusion before the deadline. The separate resting refresh pays a 1,000,000 nanoERG fee at 3,000,000 nanoERG or more. At 2,000,000 through 2,999,999 it emits a zero-fee refresh subject to relay policy.
4. **Zero-Fork Stub-Tree (`StubHashPinnedVaultScript`, `64 B`):**
   - Enforces `verifierVarId in 4..126` (avoiding witness vars `0..3` and Ergo rent var `127`) and exact 32-byte `verifierScriptHash`.
   - Operational prerequisite: the `1,214 B` standalone verifier AST is not on chain prior to first spend and must be backed up and hash-verified alongside the vault descriptor before funding.

---

## 5. Pre-Mainnet Human Audit Checklist (Remaining Work Before Mainnet Funds)

- [x] Broadcast fresh live testnet transactions on a synced public Ergo Testnet node for the `v2-hardened` `L5-256` `64 B` stub-tree and `VaultDepositBox` 2-deposit merge (**3/3 mined in Testnet Block `#684,203`**: `35abb042...`, `1b0ec488...`, `3de356b8...`; `0 B` Schnorr proofs; alongside `16/16` offline binary-wire `ergo-6.0.8.jar` `Delta = +0`, `18/18` compilation/P2S parity, and `7/7` `ergo-redteam-lab v0.6.0` scan).
- [ ] Repeat external node compilation, wire replay and bytecode scanning on the exact revised Hybrid, Eltoo, Inheritance, Commit-Reveal and treasury-lock bytes before Mainnet use.
- [ ] Independent cryptographic review of `WotsPlus.scala` parameter security margins (bespoke tweakable Blake2b-256 WOTS+ without bitmasks) and formal comparison against FIPS 205 SLH-DSA.
- [ ] Independent review of `docs/ergo-pq-blake2b.js` and `docs/ergo-pq-tx-sdk.js` side-channel posture, persistent cross-process leaf reservation (hardware/wallet integration), and historical template descriptor versioning.
- [ ] Decision on replacing guarded `getVar(...).get` with fail-closed `.map(...).getOrElse(false)` for zero-warning `ERGO-AST-004` compliance across future Sigma compiler releases.
- [ ] Economic calibration of dust limits, `storageFeeFactor` governance ceiling (`2,500,000` nanoERG/B), and the `0.002 ERG` solo refresh fee cap for multi-year Mainnet vaults.
