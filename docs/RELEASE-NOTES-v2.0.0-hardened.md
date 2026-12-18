# Release Notes - `v2.0.0-hardened`

> **Historical Release Snapshot:** These notes record the `v2.0.0-hardened` milestone only (its test counts, such as `36/36` across `10` suites, reflect that historical tag). For the current architecture, stateless `SLH-DSA-SHA2-128s` vaults, zero-fork shortcuts, Direct-Value WOTS+ oracle, Layer 1 executable model, wallet SDKs, and live repository totals (`175/175` tests across `28` suites, including the offline-tested, unaudited Wave 5 Zero-Copy `WOTS+C` `367`/`399` tx/blk, `W_v2-C` `2,520-2,808` vs `2,360` UTXOs/blk at default reserve (`M=40` with the Zero-Copy anchor; `2,720-3,000` vs `2,520` at zero reserve), size-capped Mode J3 `k_max = 125` and `Split-R*` `23.9x` references, plus the Lean `116/366 = 31.69%` Zero-Copy parity cutoff under equal `18,036` block cost units per fallback and native `0xBA` fallback assumptions), see [PQ-MIGRATION-ARCHITECTURE.md](PQ-MIGRATION-ARCHITECTURE.md) and [SECURITY_AUDIT_PACK.md](../SECURITY_AUDIT_PACK.md).

> **Pre-Mainnet Status:** This release is a hardened reference implementation, cross-language benchmark suite, and EIP specification package for Ergo post-quantum custody. Independent human cryptographic and contract audits remain required prior to mainnet funds.

---

## 1. Security Hardening (`v2-hardened`)

- **V1 Any-Height Top-Up Race Removed Across All 9 Stateful Vault Families:**
  - Replaced the earlier `isRefreshOrTopUp` branch with a uniform `isSoloRentRefresh` clause across the 8 non-Eltoo stateful families (`INPUTS.size == 1`, `OUTPUTS.size <= 2`, optional `OUTPUTS(1)` pinned strictly to `ErgoScriptPredef.feeProposition(720)` via `CanonicalMinerFeePropHash`, age `>= 788,400` blocks, self-funded fee `<= 0.002 ERG`, `>= 2,000,000` nanoERG successor floor, and `+1 B` net-growth cap).
  - `pqEltooChannelScript` enforces a strictly value-neutral 3-year rent refresh (`succ.value == SELF.value`, external fee input) so co-signed channel balances cannot become underfunded.
- **Hardened Merge-Only `VaultDepositBoxScript` (`473 B`):**
  - Scoped strictly to Single-Device Hash Vault (inline or stub-wrapped, ERG-only).
  - Pins `vaultNftId` (`1L`), `blake2b256(INPUTS(0).propositionBytes) == vaultScriptHash`, and `INPUTS(0).R5 == expectedRoot`, enforces exact `HEIGHT - INPUTS(0).creationInfo._1 < 1,051,200`, sums `totalDepErg` across all matching deposit inputs, and restricts optional `OUTPUTS(1)` to canonical miner fee (`<= 0.002 ERG`).
- **Zero-Fork `64 B` Hash-Pinned Stub-Tree (`executeFromVar[SigmaProp](7)`):**
  - Shrinks resting `L5-256` (`n = 32`, `depth = 10`) `ErgoBox` size from `1,577 B` to `177 B` (`-88.78%` 4-year storage-rent exposure: `0.22125 ERG` vs `1.97125 ERG`) and mainnet P2S address length from `2,006` to `94` characters (requiring wallet descriptor backup of the `1,214 B` standalone verifier AST prior to funding).
- **Pure-JS SDK & Browser Demo Hardening (`docs/ergo-pq-tx-sdk.js`, `docs/index.html`):**
  - Promotes `L5-256` (`n = 32`) to default across CLI, SDK, and browser UI.
  - Embeds all 9 compiled `v2-hardened` templates (`STUB_HASH_L5_D4/D6` `64 B` + `1,206/1,210 B` AST, `HASH_L5_D4/D6`, `HYBRID_L5_D4`, `HASH_L1_D4/D6`, `HYBRID_L1_D4`, `DEPOSIT_BOX_L5`) + `MINER_FEE_ERGO_TREE_HEX`, plus interactive `64 B` Stub Descriptor export/verify and local zero-server `NUMS Canary #0` recomputation.
  - Mandates explicit `inputCreationHeight` on all signing builders (fail-closed mature-box guard at age `>= 787,400`), binds `templateVersion` + `vaultErgoTreeHashHex` in WebCrypto AES-256-GCM AAD (`PBKDF2 >= 100,000` iterations), removes synthetic height/age fallbacks from personal browser signing/refresh, and enforces STOP-on-rollback guidance (`on-chain R4/R6 < local high-water mark`).

---

## 2. Official `ergo-6.0.8.jar` (`sigma-state 6.0.7`) Verification Receipts

### 2.1 Compilation & P2S Serialization Parity (`18/18`)
- `VaultDemoApp.runNodeParity` verified all **18/18** `v2-hardened` contracts `exactByteMatch = true` against official `ergo-6.0.8.jar` (`appVersion = 6.0.8`, `treeVersion = 3`, `/script/p2sAddress` + `/script/addressToTree`), including `VaultDepositBox` (`473 B`) and `StubHashPinnedVault` (`64 B`).

### 2.2 Binary Wire Stateful Consensus Execution (`16/16`, `Delta = +0`)
Verified serialized `ErgoBox` + `ErgoLikeTransaction` bytes directly through official `ergo-6.0.8.jar` (`sigma-state 6.0.7`) `ErgoTransaction.statelessValidity()` + `ErgoTransaction.statefulValidity()` at exact mainnet consensus parameters (`blockVersion = 4`, `maxBlockCost = 8,001,091`, `maxBlockSize = 1,271,009 B`, `inputCost = 2,407`, `outputCost = 298`, `tokenAccessCost = 100`, `storageFeeFactor = 1,250,000`):

- **Inline `L5-256` `1in/2out`:** `34,207` (`0.428%`, `4,137 B`, `Delta = +0`)
- **Inline `L5-256` `1in/3out` fee-bearing:** `34,635` (`0.433%`, `4,250 B`, `Delta = +0`)
- **Inline `L5-256` Solo 3-Yr Refresh:** `13,630` (`0.170%`, `1,698 B`, `Delta = +0`)
- **`64 B` Stub-Tree `L5-256` `1in/2out`:** `36,795` (`0.460%`, `3,955 B`, `Delta = +0`)
- **`64 B` Stub-Tree `L5-256` `1in/3out` fee-bearing:** `37,228` (`0.465%`, `4,068 B`, `Delta = +0`)
- **`64 B` Stub-Tree `L5-256` Solo 3-Yr Refresh:** `16,212` (`0.203%`, `1,516 B`, `Delta = +0`)
- **`VaultDepositBox` 2-Deposit Merge (Inline):** `39,153` (`0.489%`, `4,271 B`)
- **`VaultDepositBox` 2-Deposit Merge (`64 B` Stub):** `41,727` (`0.522%`, `4,089 B`)
- **`VaultDepositBox` 4-Year Age Boundary:** `1,051,199` ACCEPTED (`37,424`) vs `1,051,200` REJECTED
- **1-Time Plain WOTS+ HTLC (`depth = 0`, token-free):** `32,194` (`0.402%`, `2,416 B`, `Delta = +0`)
- **Adversarial Rejections:** 1-bit forgeries (Inline, Stub, HTLC), early solo refresh, and `sigmaProp(true)` stub AST substitution all REJECTED by `statefulValidity`.

### 2.3 Live Public Ergo Testnet & Mainnet PoC Proofs (`v2-hardened`)
- **Ergo Testnet (Block `#684,203`, `blockVersion = 4`):** All 3 chained `v2-hardened` `L5-256` transactions passed `/transactions/check` on a live public Testnet node (`v6.0.7`) and were mined in **Block `#684,203`** (`blockId = 824eee47102a...`, Singleton NFT `deec2d76ec70467c57a7c63a8f60c5af35221ea95bbe83f4439f40774c25983d`, `64 B` Stub-Tree `94`-char P2S `C2uzqTNxbU3MAyvKVmABjzREYL7ZBGSPMFfrDrE2CKB8aXiTEyY9SQMqGCBvM2QekUZxBHosMX3KfM7csbDvoMdNHZaqwM`):
  - **`PQ-V2-1` (Mint NFT + Lock `0.20 tERG` in `64 B` Stub-Tree + 2x `473 B` `VaultDepositBox`):** `35abb042eadc52fb2b02c7e2689a40a9ddb8ccc96535478b135865dba9b8b468`
  - **`PQ-V2-2` (`0 B` Schnorr Atomic 2-Deposit Merge `+0.12 tERG` into `64 B` Stub-Tree, leaf `0 -> 1`):** `1b0ec4880ff57102cfcb1945e5872f1752610ce56f71c9cb00f735ad79664bd1`
  - **`PQ-V2-3` (`0 B` Schnorr `L5-256` `1in/3out` `0.10 tERG` Payment from `64 B` Stub-Tree, leaf `1 -> 2`):** `3de356b8f08b137347b278c9eab0cb00b83cf2d43feb976aed4718591947947d`
- **Ergo Mainnet (`0.01 ERG` Technical PoC, Block `#1,931,687`):** All 3 chained `v2-hardened` `L5-256` transactions mined atomically in **Ergo Mainnet Block `#1,931,687`** (`blockId = 4a76a2c4780b4291655cd241b24ddd4d312947ae3f52245ccb2044ed9f4ebd46`, Singleton NFT `1dcdc703ccb12560a64f8301e766416c08fdf13788377d7556480fc605782730`, `64 B` Stub-Tree `94`-char Mainnet P2S `2o3LeikPcNj9M4TzJWX8eRH69u2eiyMNWYWD6wQSWGbU2B9UsLXQqFqyz9T6UDk6w9MsJdkxNjucDbgNCFvwyF2miUt9aa`; small-value protocol proof-of-concept only, NOT an audit substitute):
  - **`PQ-M1` (`1,312 B`, Mint NFT + Lock `0.0055 ERG` in `64 B` Stub-Tree + 2x `473 B` `VaultDepositBox`):** `244ec2130ba70208fd24fd009720b7cffe377bcfc92b42e3111f7df6de03e18c`
  - **`PQ-M2` (`3,887 B`, **`0 B` Schnorr** `proofBytes = ""` on all 3 inputs, Atomic 2-Deposit Merge `+0.0030 ERG`, leaf `0 -> 1`):** `6d15f47c38120523538fa904e8a60457f380cbaa786c3c801ab94b1a5d1b9aa1`
  - **`PQ-M3` (`3,863 B`, **`0 B` Schnorr** `proofBytes = ""`, `L5-256` `0.0020 ERG` Payment directly into **Mainnet NUMS Canary `#0`**, leaf `1 -> 2`):** `faab3ad1644aa75cc7566b94ff833c81304a53237d8b777a83d41fa1d977d448`

### 2.4 Static Bytecode Audit (`ergo-redteam-lab v0.6.0`)
- **`0 ERROR`** across all 7 compiled browser templates (`0 ERROR, 0 WARNING` on `DEPOSIT_BOX_L5` `473 B`; `0 ERROR, 1 WARNING ERGO-AST-004` on the 6 vault templates, with 0-var solo refresh verified at `cost = 227`).

---

## 3. Interoperability, Native PQ Benchmarks, NUMS Canaries & Draft EIPs

- **Rule B (`ergo-pq/v1`) & Exact FIPS 205 `SLH-DSA-SHA2-128s` Conformance (`RuleBKeyDerivation.scala`, `NativePqBenchmarks.scala`, `NativePqAndCanarySpec`):**
  - Reproduces all `#5385` vectors byte-for-byte, including the exact 32-byte FIPS 205 `SLH-DSA-SHA2-128s` public key `f8739c94ad3953a3f21d4760a2a7d3e1d9afa52fcb69614b9f6b7979fc227c69` (`7,856 B` sign/verify, symmetric SHA-256 count on 1-bit forgery).
  - Measured pure-JVM SHA-256 verification latency: `SLH-DSA-SHA2-128s` **`365 us`** (`2,175` hashes, `156` tx/block size-bound) vs `SHRINCS` stateful `q=0` **`53 us`** (`261` hashes, `500` tx/block) vs `SHRINCS` stateless fallback **`338 us`** (`2,150` hashes, `210` tx/block).
- **Verifiable Zero-Fork NUMS Canary Generator (`NumsCanaryGenerator.scala`) & Live Mainnet Canary `#0`:**
  - Deterministic hash-to-curve secp256k1 canaries (`ERGO_PQ_NUMS_CANARY_V1`) with independently verifiable transcripts (`Canary #0` Mainnet P2PK: `9fveNG1rtU9VXuo2oVQn1Pu2TNWYNViHJvgGoHDAdtKePwaK1rM`, `counter = 0`; `Canary #1`: `9fAL6aDyzYaj7NP721Hk7cmqyVfLKPSkXivjUVztj1seGiqbR7F`, `counter = 0`).
  - **Live Ergo Mainnet Canary `#0` Funded & Confirmed (Block `#1,931,675`):**
    - `txId`: `4787c2a04c1bb202942752ce3172956b1b1f30f2fafdf10d68a8583c1779f99c`
    - `boxId`: `66fb3c228758b24e8259141d3373b68fe7ac1fe10e29276f20a386c6ace8e50c` (`0.01 ERG`, `creationHeight = 1,931,673`)
    - `ergoTree`: `0008cd02b93ee506177a0565ef2627e0f7fc253a6870cc935eb399c188e072c135dd7416`
    - A verified non-rent Schnorr spend of this box during the rent-free window (through block `#2,982,872` inclusive; first storage-rent-eligible height is `#2,982,873`) is a public positive signal warranting immediate review of `secp256k1` security; silence is never a safety signal.
- **Companion Draft Specifications (`docs/`):**
  - [`docs/DRAFT-EIP-RULE-B-KEY-DERIVATION.md`](DRAFT-EIP-RULE-B-KEY-DERIVATION.md)
  - [`docs/DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md`](DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md)
  - [`docs/DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md`](DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md)
- **Test Suite:** **36 / 36** deterministic ScalaTest specs passing across **10 suites**.
