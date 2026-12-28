# Historical Verification Ledger and Stateful Benchmark Archive (`v1` / `v2-hardened` / Track B / Layer 0)

- **Purpose:** Complete archival ledger of live Testnet/Mainnet micro-PoC transactions, `v2-hardened` security changelog, and full deterministic 11-family stateful WOTS+/XMSS benchmark tables (moved out of the top-level [README.md](../README.md) to keep the repository front door focused on the core post-quantum migration architecture).
- **Start Here Instead for Protocol & Wallet Evaluation:** [PQ-MIGRATION-ARCHITECTURE.md](PQ-MIGRATION-ARCHITECTURE.md) | [WALLET-INTEGRATION-SLHDSA.md](WALLET-INTEGRATION-SLHDSA.md) | [SECURITY_AUDIT_PACK.md](../SECURITY_AUDIT_PACK.md)
- **Scope Note:** All live Mainnet transactions below are micro-value technical proofs of concept (`0.0031-0.02 ERG`) and do **not** substitute for an independent external human audit before production custody.

---

## 0. Recheck on Ergo Node `6.0.9` (2026-12-28)

Node measurements in this repository were made on the official `ergo-6.0.8.jar` (`sigma-state 6.0.7`) unless a line says otherwise. Ergo node `6.0.9` (`sigma-state 6.0.10`) was released on 2026-12-28. The offline programs below were run again on the official `ergo-6.0.9.jar` (SHA-256 `bbc0ae76dcf0fee192cdf26daf437ba6c6f9eb1054fee657955c20beb2a4fbe6`). Their sources are unchanged, apart from the pinned hash of the node file.

- **Offline contract programs:** all `2,120` logged checks pass. Of these, `1,221` are in the programs behind the `6.0.8` claims of [claims.json](claims.json), `51` in the `51 / 51` SLH-DSA gate of [SECURITY_AUDIT_PACK.md](../SECURITY_AUDIT_PACK.md), and `848` in other programs: first versions of the promoted contracts, the research spikes of Section 2.10 of the same file, and the Wave 6 programs. Every vault transaction has the same verdict, size and cost as on `6.0.8`.
- **Node side of the Track B replay:** the compiled trees are byte-identical, and the `39` transactions have the same verdicts and costs.
- **Carriage replays of the [Layer 1](DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md) (Section 5) and [Layer 2](DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md) drafts:** all assertions pass.
- **Public SLH-DSA replay ([scripts/slh-replay](../scripts/slh-replay/README.md)):** all seven transactions pass with the same sizes, program hashes and costs. The script accepts either node file.

Everything that is not listed here remains a `6.0.8` result. This includes the block-capacity figures. It also includes the parity corpora of the Layer 2 prototypes; these prototypes must be rebased onto the current version and compared again. Source line references are those of tag `v6.0.8` unless the text names another tag.

---

## 1. Live On-Chain Proof Ledger (Chronological Summary)

### 1.1 Live Ergo Mainnet & Testnet Stateless Hybrid `SLH-DSA-SHA2-128s` (`Scheme 101`, Block `#1,937,559`)
Both Mode `0` (ordinary SLH-DSA + Schnorr) and Mode `1` (separate-key `0 B` Schnorr cold escape) confirmed on Mainnet Block `#1,937,559` (`3b4464e4...`, `96e04caa...`, `cefac61b...`) and Testnet Blocks `#695,866`/`#695,868`. See full verification trace and single-machine key-generation caveat in [formal/NETWORK.md](../formal/NETWORK.md).

### 1.2 Live Ergo Mainnet Stateless Pure `SLH-DSA-SHA2-128s` 2-UTXO Batch (`Scheme 2`, Block `#1,935,300`, `0.0031 ERG`)
**2 / 2** chained transactions mined atomically in **Ergo Mainnet Block `#1,935,300`** (`blockId = 3d82617aa46f221d10ab48666e9dc8daa55dba5977cdb8d0ca5e76bb54a95ada`, `blockVersion = 4`, `treeVersion = 3`, `64 B` Pure Stub Scheme `2` `94`-char Mainnet P2S `2o3LeikPqGXTbiMhv7iPLWwAfuVkHkLgiTkGfrmV5z6HRDDYXXQrB5kp88YfWuTw9j63cmxRJ5HbDrfMXAugKzcbCZ8s2P`, `0` NFT / `0` registers / `0` leaf state, receipt SHA-256 `597c20e7...`):
- `SLH-1` (`621 B`, fund 2x `105 B` `64 B` Pure Stub boxes at `0.00105 ERG` each): [`e4088034...`](https://ergexplorer.com/transactions/e4088034d6df96bdec8fabb530f64d772917c9a241e489f542ff3133420747e1)
- `SLH-2` (`11,423 B`, **`0 B` Schnorr (`proofBytes = ""`) on BOTH inputs**, 2-UTXO Mode `0` FIPS 205 `SLH-DSA-SHA2-128s` + Mode `2` signature-free batch delegation, local script costs `96,849` / `3,558`): [`7ab8e307...`](https://ergexplorer.com/transactions/7ab8e307af9ba6603a9a0bfa72155e0b92d6fa328a084c3baad5427a597ddaab)

### 1.3 Live Ergo Mainnet Revised Track B Proof-of-Concept (`0.02 ERG`, Blocks `#1,935,168..#1,935,179`)
**15 / 15** transactions across all **5 revised Track B contracts** confirmed on Ergo Mainnet (`blockVersion = 4`, `treeVersion = 3`, receipt SHA-256 `d0c0b5ce...`; full 15-tx ledger in [SECURITY_AUDIT_PACK.md Section 2.6](../SECURITY_AUDIT_PACK.md#26-live-on-chain-verification-of-revised-track-b-contracts-1515-confirmed-ergo-mainnet-poc)):
- `HYB-3` (`HYBRID_L5_D4` `1,972 B`, **`0 B` Schnorr** terminal PQ veto, `#1,935,171`): [`2733bc34...`](https://ergexplorer.com/transactions/2733bc34a9a54c8783fe1e52ad5260298e49ad9862e99cc282ff39dbf21a6ab6)
- `BRG-2` (`3-of-5 Bridge Guard + 150 B Script-Hash-Pinned Lock`, **`0 B` Schnorr on BOTH inputs**, `#1,935,171`): [`79b324cc...`](https://ergexplorer.com/transactions/79b324ccb7b5df1db526e4bd3d1fefdf0208e6560527a1f4f41d0bb4926cd44f)
- `CR-3` (`Commit-Reveal`, **`0 B` Schnorr** reveal sweep, `#1,935,177`): [`62e25c33...`](https://ergexplorer.com/transactions/62e25c33621e4116967e27822059ed958bf3375c1d8e10668c607ae73e65205e)
- `ELT-2` / `ELT-3` (`Eltoo L5-256`, **`0 B` Schnorr** unilateral close `#1,935,171` + **`0 B` Schnorr / `0 B` ext** timeout NFT burn `#1,935,178`): [`4ab78465...`](https://ergexplorer.com/transactions/4ab784658028cbaf20b4d7c132432ba5fd8e28483691ebedd681389cadd8ef31) / [`adf419ec...`](https://ergexplorer.com/transactions/adf419ec757d9ebd34a5e6260af1e8a7d54fd9815994e945c8d7c1c207a5376a)
- `INH-2` / `INH-3` / `INH-4` (`Inheritance L5-256`, **`0 B` Schnorr** heartbeat `#1,935,171` + heir claim `#1,935,173` + **`0 B` Schnorr / `0 B` ext** finalize `#1,935,179`): [`668d27b1...`](https://ergexplorer.com/transactions/668d27b17ee6fa3aceb7c60a3518283f011c4f0d344caede8585ea01d15c6199) / [`3e707c0b...`](https://ergexplorer.com/transactions/3e707c0b0bbf8676f67e034a2bc38fa31fce23d19c1486702fc631be3c342bff) / [`b75e9e4d...`](https://ergexplorer.com/transactions/b75e9e4dbc3d897b202c162494771f2f6d54d0442eed3feab39aec55ca155fdb)

### 1.4 Live Ergo Mainnet `v2-hardened` Stub64 + `VaultDepositBox` PoC (`0.01 ERG`, Block `#1,931,687`)
**3 / 3** chained `L5-256` transactions mined atomically in **Ergo Mainnet Block `#1,931,687`** (`blockId = 4a76a2c4780b4291655cd241b24ddd4d312947ae3f52245ccb2044ed9f4ebd46`, Singleton NFT `1dcdc703ccb12560a64f8301e766416c08fdf13788377d7556480fc605782730`, `64 B` Stub-Tree `94`-char Mainnet P2S `2o3LeikPcNj9M4TzJWX8eRH69u2eiyMNWYWD6wQSWGbU2B9UsLXQqFqyz9T6UDk6w9MsJdkxNjucDbgNCFvwyF2miUt9aa`):
- `PQ-M1` (`1,312 B`, Mint NFT + lock `0.0055 ERG` in `64 B` Stub-Tree + 2x `473 B` `VaultDepositBox` `0.0015 ERG` each): [`244ec213...`](https://ergexplorer.com/transactions/244ec2130ba70208fd24fd009720b7cffe377bcfc92b42e3111f7df6de03e18c)
- `PQ-M2` (`3,887 B`, **`0 B` Schnorr** on all 3 inputs, atomic 2-deposit merge `+0.0030 ERG`, leaf `0 -> 1`): [`6d15f47c...`](https://ergexplorer.com/transactions/6d15f47c38120523538fa904e8a60457f380cbaa786c3c801ab94b1a5d1b9aa1)
- `PQ-M3` (`3,863 B`, **`0 B` Schnorr**, `L5-256` `1in/3out` `0.0020 ERG` payment directly into **Mainnet NUMS Canary `#0`**, raising Canary `#0` to `0.012 ERG`, leaf `1 -> 2`): [`faab3ad1...`](https://ergexplorer.com/transactions/faab3ad1644aa75cc7566b94ff833c81304a53237d8b777a83d41fa1d977d448)

### 1.5 Live Mainnet NUMS Canary `#0` (Block `#1,931,675` + Block `#1,931,687` top-up -> `0.012 ERG`)
- `txId = 4787c2a04c1bb202942752ce3172956b1b1f30f2fafdf10d68a8583c1779f99c`, `boxId = 66fb3c228758b24e8259141d3373b68fe7ac1fe10e29276f20a386c6ace8e50c`, `creationHeight = 1,931,673`, P2PK `9fveNG1rtU9VXuo2oVQn1Pu2TNWYNViHJvgGoHDAdtKePwaK1rM`, deterministic unknown-dlog `ERGO_PQ_NUMS_CANARY_V1` (`index=0, counter=0`).
- **Storage-rent boundary:** Rent-free window runs through block **`#2,982,872`** inclusive; first storage-rent-eligible height is **`#2,982,873`** (`1,931,673 + 1,051,200`). Per Layer 1 Rev 5 Section 1, a verified non-rent Schnorr spend during the rent-free window is a public positive signal warranting immediate review of `secp256k1` security; silence is never a safety signal.

### 1.6 Live Public Ergo Testnet (`v2-hardened`, Block `#684,203`, `blockVersion = 4`)
**3 / 3** chained `L5-256` transactions mined in Testnet Block `#684,203` (`blockId = 824eee47102a...`, Singleton NFT `deec2d76...`, `64 B` Stub-Tree `94`-char P2S `C2uzqTNxbU3MAyvKVmABjzREYL7ZBGSPMFfrDrE2CKB8aXiTEyY9SQMqGCBvM2QekUZxBHosMX3KfM7csbDvoMdNHZaqwM`):
- `PQ-V2-1` (Mint NFT + lock `0.20 tERG` in `64 B` Stub-Tree + 2x `473 B` `VaultDepositBox`): [`35abb042...`](https://testnet.ergoplatform.com/en/transactions/35abb042eadc52fb2b02c7e2689a40a9ddb8ccc96535478b135865dba9b8b468)
- `PQ-V2-2` (`0 B` Schnorr atomic 2-deposit merge `+0.12 tERG` into `64 B` Stub-Tree, leaf `0 -> 1`): [`1b0ec488...`](https://testnet.ergoplatform.com/en/transactions/1b0ec4880ff57102cfcb1945e5872f1752610ce56f71c9cb00f735ad79664bd1)
- `PQ-V2-3` (`0 B` Schnorr `L5-256` `1in/3out` `0.10 tERG` payment from `64 B` Stub-Tree, leaf `1 -> 2`): [`3de356b8...`](https://testnet.ergoplatform.com/en/transactions/3de356b8f08b137347b278c9eab0cb00b83cf2d43feb976aed4718591947947d)

### 1.7 Historical Pre-Hardening Testnet Proofs (`v1` `HASH_L1_D4`, Blocks `#670,037` & `#670,787`, `0 B` Schnorr)
A **v1 pre-hardening** `Single-Device Hash Vault` (`L1-128`, `1,380 B` Sigma v6 `treeVersion = 3` ErgoTree, Singleton NFT `7cff9d475366163021e9995512c834e69a96f5fa33f48107906d8ed842e2e82f`, XMSS root `eadd930618a1e74c384927895eefe544`) was spent twice consecutively with `0 B` Schnorr proof. Step PQ-4 exercised the legacy v1 any-height `+0.10 tERG` top-up path that was **removed in `v2-hardened`** and replaced by `VaultDepositBoxScript` + `isSoloRentRefresh`:

| Step | Historical On-Chain Action (`v1` Pre-Hardening) | Mined Block | Schnorr Proof | Measured Cost | Ergo Testnet Explorer |
| :---: | :--- | :---: | :---: | :---: | :--- |
| **PQ-1** | Mint Singleton NFT & Lock `0.20 tERG` (`R4 = 0`) | `#670,037` | `56 B` (funding) | `403` | [`ab2dba21...`](https://testnet.ergoplatform.com/en/transactions/ab2dba212b174aefcc46fc51fdfe2bf2b844fad8fd8c8504af374b2d30943351) |
| **PQ-2** | Pure Blake2b-256 WOTS+ Partial Spend (Leaf `#0`, `R4: 0 -> 1`) | `#670,037` | **`0 B` (`""`)** | `11,537` (`0.144%` of 8M) | [`bb4162a3...`](https://testnet.ergoplatform.com/en/transactions/bb4162a3dee977eb3f9f9b6f4d5a9e11e8d8d342cc8b9e5fd878c2f98cf55675) |
| **PQ-3** | 2nd Consecutive WOTS+ Spend (Leaf `#1`, `R4: 1 -> 2`) | `#670,037` | **`0 B` (`""`)** | `11,742` (`0.147%` of 8M) | [`ef77a683...`](https://testnet.ergoplatform.com/en/transactions/ef77a6837eb867e6a2692314fcdd728799137c14b4b6dd6681aae3fe566c241b) |
| **PQ-4 (Legacy v1)** | Legacy any-height `+0.10 tERG` top-up (removed in `v2-hardened`) | `#670,787` | **`0 B` + `0 B` ext** | `169` | [`c1d1c327...`](https://testnet.ergoplatform.com/en/transactions/c1d1c327192caa488a52b85906c7832cec7a53b7baba8805b9557063a1ba2c04) |

---

## 2. `v2-hardened` Stateful Contract Hardening Summary

- **V1 Any-Height Singleton Top-Up Race Removed:** Replaced `isRefreshOrTopUp` across all 9 stateful contracts with uniform `isSoloRentRefresh` (`INPUTS.size == 1`, `OUTPUTS.size <= 2`, optional `OUTPUTS(1)` canonical miner fee `<= 0.002 ERG`, age `>= 788,400`, `succ.creationInfo._1 >= HEIGHT - 5`, `succ.value >= 2,000,000`, `succ.bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1`). `pqEltooChannelScript` enforces a value-neutral 3-year refresh with optional bare P2PK fee sponsor.
- **Mature-Box Race Boundary:** Once a stateful singleton reaches age `788,400` blocks, permissionless refresh can race an owner WOTS+ spend. The JS SDK mandates `inputCreationHeight` and refuses to sign once `height - inputCreationHeight >= 787,400`.
- **Merge-Only `VaultDepositBoxScript` (`473 B`):** Scoped strictly to ERG-only deposits for Single-Device Hash Vaults; pins `vaultNftId`, `vaultScriptHash`, and `R5 == expectedRoot` plus `HEIGHT - INPUTS(0).creationInfo._1 < 1,051,200`.
- **Default Stateful Tier `L5-256` (`n = 32`):** Bespoke unaudited Blake2b-256 WOTS+/XMSS default; `L1-128` (`n = 16`) retained for cost-curve benchmarking only.
- **Zero-Fork `64 B` Stub-Tree (`StubHashPinnedVaultScript`):** Cuts resting `L5-256` XMSS-1024 box from `1,577 B` (`1.97125 ERG` 4-yr rent) to `177 B` (`0.22125 ERG`, `-88.78%`), requiring off-chain backup and hash verification of the `1,206-1,214 B` standalone AST prior to funding.

---

## 3. Stateful WOTS+/XMSS Deterministic Benchmark Tables (`sigma-state 6.0.3`, `treeVersion = 3`)

### 3.1 Matched `n = 32` (`L5-256`, `depth = 10`) Mainnet Node-Cost Projections & Stub-Tree Table

Deterministic and exact-asserted in `TopUpRaceAndRuleBSpec` (test #4) and independently confirmed with **`Delta = +0`** on official `ergo-6.0.8.jar` (`sigma-state 6.0.7`) at mainnet consensus parameters (`txInitCost = 10,000`, `inputCost = 2,407`, `outputCost = 298`, `tokenAccessCost = 100`, `maxBlockCost = 8,001,091`, `maxBlockSize = 1,271,009 B`, `storageFeeFactor = 1,250,000`):

| Variant (`n = 32`, `L5-256`) | Operation (Deterministic Fixture) | ErgoTree | Full Box | 4-Yr Rent Exp. | Tx Bytes | Script Cost | Projected Node Total | % of 8M Block |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Inline XMSS-1024** | Accepted Spend (`1in/2out`, leaf `0 -> 1`) | 1,464 B | 1,577 B | 1.97125 ERG | 4,137 B | **20,804** | **34,207** (+13,403) | **0.428%** |
| **Inline XMSS-1024** | Realistic Fee-Bearing Spend (`1in/3out`, canonical fee) | 1,464 B | 1,577 B | 1.97125 ERG | 4,250 B | **20,934** | **34,635** (+13,701) | **0.433%** |
| **Inline XMSS-1024** | Rejected Forgery (`1in/2out`, 1-bit flip chain 66) | 1,464 B | 1,577 B | 1.97125 ERG | 4,137 B | **20,804** | **34,207** (+13,403) | **0.428%** (rejected) |
| **Inline XMSS-1024** | 10 Sequential Spends (leaves `0..9`, `1in/2out`) | 1,464 B | 1,577 B | 1.97125 ERG | 4,137 B | **19,484..21,169** | **32,887..34,572** | **0.411..0.432%** |
| **Inline XMSS-1024** | Solo 3-Yr Rent Refresh (`1in/2out`, canonical fee) | 1,464 B | 1,577 B | 1.97125 ERG | 1,698 B | **227** | **13,630** (+13,403) | **0.170%** |
| **Stub-Tree XMSS-1024 (`executeFromVar`)** | Accepted Spend (`1in/2out`, leaf `0 -> 1`, `1,214 B` AST) | **64 B** | **177 B** | **0.22125 ERG (-88.78%)** | **3,955 B** | **23,392** | **36,795** (+13,403) | **0.460%** |
| **Stub-Tree XMSS-1024 (`executeFromVar`)** | Realistic Fee-Bearing Spend (`1in/3out`, canonical fee) | 64 B | 177 B | 0.22125 ERG | **4,068 B** | **23,527** | **37,228** (+13,701) | **0.465%** |
| **Stub-Tree XMSS-1024 (`executeFromVar`)** | Rejected Forgery (`1in/2out`, 1-bit flip chain 66) | 64 B | 177 B | 0.22125 ERG | 3,955 B | **23,392** | **36,795** (+13,403) | **0.460%** (rejected) |
| **Stub-Tree XMSS-1024 (`executeFromVar`)** | Solo 3-Yr Rent Refresh (`1in/2out`, canonical fee) | 64 B | 177 B | 0.22125 ERG | **1,516 B** | **2,809** | **16,212** (+13,403) | **0.203%** |
| **1-Time Plain WOTS+ HTLC (`depth = 0`)** | Claim Accepted / Forgery Rejected (`1in/2out`, 0 tokens) | 892 B | 1,043 B | 1.30375 ERG | 2,416 B | **19,191 / 19,191** | **32,194** (+13,003) | **0.402%** |

### 3.2 Full Stateful Architecture Deterministic JIT Script Cost Summary (`initCost = 0`)

| Architecture (`depth = 10`) | Operation | ErgoTree | Witness (`Ext`) | Schnorr Proof | Script Cost | Script % of 8M |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| **Commit-Reveal Vault** | Arm / partial reveal / timeout slash | 1,097 B | 0 / 39 / 0 B | 0 B | **313 / 409 / 352** | 0.004-0.005% |
| **Single-Device Hash (`L1-128`)** | 1-Tx Partial Spend (10-spend range) | 1,480 B | 748 B | 0 B | **11,907** (`11,283..12,535`) | 0.149% |
| **Single-Device Hash (`L3-192`)** | 1-Tx Partial Spend (10-spend range) | 1,518 B | 1,500 B | 0 B | **16,701** (`15,649..17,325`) | 0.209% |
| **Single-Device Hash (`L5-256`)** | Solo 3-Yr Rent Refresh / 1-Tx Partial Spend (10-spend range) | 1,464 B | 0 B / 2,508 B | 0 B | **217 / 20,426** (`19,856..21,552`) | 0.003% / 0.255% |
| **Hybrid Escape Vault (`L5-256`)** | Hot arm / execute | 1,980 B | 0 B | 56 B | **890 / 937** | 0.011-0.012% |
| **Hybrid Escape Vault (`L5-256`)** | Terminal PQ escape | 1,980 B | 2,508 B | 0 B | **21,197** | 0.265% |
| **Multi-Device Hash (`L1-128`)** | Out-of-Order Spend (`#777 -> #3 -> #512`) | 1,612 B | 819-854 B | 0 B | **11,587-11,796** | 0.145-0.147% |
| **Multi-Device Hash (`L5-256`)** | Out-of-Order Spend (`#777 -> #3 -> #512`) | 1,594 B | 2,579-2,614 B | 0 B | **19,785-20,537** | 0.247-0.257% |
| **Inheritance Vault (`L1-128`)** | Heartbeat / claim / veto / finalize / rent | 2,309 B | 750 B (0 B finalize/rent) | 0 B | **12,740 / 11,568 / 11,682 / 205 / 329** | 0.145-0.159% signed |
| **Inheritance Vault (`L5-256`)** | Heartbeat / claim / veto / finalize / rent | 2,291 B | 2,510 B (0 B finalize/rent) | 0 B | **19,859 / 20,699 / 20,225 / 205 / 329** | 0.248-0.259% signed |
| **Fixed 2-of-3 DAO (`L1-128` / `L3-192`)** | 2-of-3 DAO Spend (`G0 + G2`) | 1,828 / 1,868 B | 1,487 / 2,991 B | 0 B | **23,241 / 32,453** | 0.290% / 0.406% |
| **Dynamic Unlimited DAO (`L1-128`)** | Spend / Add / Revoke / Rotate / Rent | 2,773 B | 2,016 B (spend) | 0 B | **23,711 / 23,257 / 23,696 / 25,192 / 223** | 0.291-0.315% (0.003% rent) |
| **Dynamic Unlimited DAO (`L5-256`)** | Spend / Add / Revoke / Rotate / Rent | 2,755 B | 5,468 B | 0 B | **43,189 / 41,692 / 41,728 / 42,312 / 223** | 0.521-0.540% (0.003% rent) |
| **3-of-5 Bridge Guard (`L1-128` / `L3-192`)** | Two-input release (`INPUTS` + `OUTPUTS` bound), including treasury lock / guard solo refresh | 1,920 / 1,960 B | 2,228 / 4,484 B | 0 B | **37,526 / 53,167** (248 refresh) | 0.469% / 0.664% release |
| **NFT-gated treasury lock** | Lock input alone, NFT and age check | 107 B | 0 B | 0 B | **37** | 0.00046% |
| **Atomic Swap Escrow (`L1-128` / `L5-256`)** | Claim / Refund (`0 B` Schnorr) | 890 / 892 B | 616/584 & 2,216/2,184 B | 0 B | **11,582 / 10,755** & **19,039 / 18,685** | 0.134-0.238% |
| **Eltoo Payment Channel (`L1-128`)** | Cooperative close / unilateral / supersede / timeout / rent | 2,669 B | 1,499 B (0 B timeout/rent) | 0 B | **22,584 / 22,958 / 22,949 / 330 / 394** | 0.282-0.287% signed |
| **Eltoo Payment Channel (`L5-256`)** | Cooperative close / unilateral / supersede / timeout / rent | 2,651 B | 5,019 B (0 B timeout/rent) | 0 B | **40,315 / 41,916 / 40,775 / 330 / 394** | 0.504-0.524% signed |
| **VaultDepositBox (`L5-256` Merge-Only)** | 2-Deposit Merge Sweep (`depCost` per deposit box) | 473 B | 0 B | 0 B | **252** | 0.003% |

### 3.3 Hybrid Escape Vault Size & Cost Matrix

| Hybrid tier and depth | ErgoTree | Resting box | Armed box | Hot arm / execute | PQ escape cost | PQ extension |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| L1, depth 4 | 1,990 B | 2,127 B | 2,161 B | 890 / 937 | 11,370 | 651 B |
| L1, depth 10 | 1,998 B | 2,135 B | 2,169 B | 890 / 937 | 11,891 | 748 B |
| L5, depth 4 | 1,972 B | 2,125 B | 2,159 B | 890 / 937 | 20,147 | 2,316 B |
| L5, depth 10 | 1,980 B | 2,133 B | 2,167 B | 890 / 937 | 21,197 | 2,508 B |
