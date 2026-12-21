# SHRINCS on Ergo: Reference Implementations, Cross-Language Conformance, and `ErgoTree v4` Benchmark Dossier

- **Status:** Technical Feasibility, Reference Implementation, & Empirical Benchmark Dossier (companion to [Layer 2 Native Hash Opcodes](DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md), [EIP-0055 (`ergoplatform/eips#112`)](https://github.com/ergoplatform/eips/pull/112), and [Turnstile Proof-of-Seed-Knowledge Design](TURNSTILE-PROOF-OF-SEED-STARK-DESIGN.md))
- **Author:** A. Shannon
- **Pinned Upstream Specification:** [`SHRINCS/shrincs-bip`](https://github.com/SHRINCS/shrincs-bip) commit `aba7b302fbd97059a52f06c3feb2acde9d3f56e0` (dual-licensed `CC0-1.0 OR MIT`; synced from baseline `1daa02efcd40a528038b69abf6551e91ee20fb54` with bit-identical vector CSV fingerprints)
- **Executable Reference, Zero-Fork Vault & Tests in This Repository:** [`src/main/scala/ergo/quantum/ShrincsSha256.scala`](../src/main/scala/ergo/quantum/ShrincsSha256.scala), [`src/main/scala/ergo/quantum/ZeroForkShrincsVault.scala`](../src/main/scala/ergo/quantum/ZeroForkShrincsVault.scala), [`src/test/scala/ergo/quantum/ShrincsSha256Spec.scala`](../src/test/scala/ergo/quantum/ShrincsSha256Spec.scala), and [`src/test/scala/ergo/quantum/ZeroForkShrincsVaultSpec.scala`](../src/test/scala/ergo/quantum/ZeroForkShrincsVaultSpec.scala)
- **Scope Boundary:** This dossier covers two distinct Ergo layers for **SHRINCS** (*Shrunken SPHINCS*, hash-only stateful FXMSS + stateless `2^40`-budget SLH-DSA fallback over SHA-256):
  1. **Zero-Fork ErgoScript v6 (`treeVersion = 3`, Section 8):** Dual-path SHRINCS verification on Ergo's existing unmodified consensus. The Scala reference and ErgoScript vault suite (`ShrincsSha256Spec` + `ZeroForkShrincsVaultSpec` on `sigma-state 6.0.3`) are directly reproducible via `sbt test` from this repository; the supplementary offline `ergo-6.0.8.jar` (`47 / 47 PASS`) and `ergo-redteam-lab v0.6.0` gate evidence in Section 8.2 was recorded locally by the author against the official JAR (harness not tracked in this repository). No live Mainnet or Testnet SHRINCS transaction has been broadcast yet.
  2. **Candidate Native `ErgoTree v4+` Opcode (Sections 4-7):** Sizing and throughput projections for a future native opcode (deferred to `0xBC+`, preserving `0xB9` for EIP-0045 and `0xBA`/`0xBB` for Option C `SLH-DSA-SHA2-128s`). Neither native opcode is activated on Ergo Mainnet or Testnet, and upstream SHRINCS standardization and formal security-proof completion (`SHRINCS/Security-Analysis`) remain in progress.

---

## 1. Executive Summary

Evaluating `SHRINCS` (`aba7b302`) directly against Ergo's consensus parameters (`maxBlockSize = 1,271,009 B`, `maxBlockCost = 8,001,091`, `storageFeeFactor = 1,250,000` nanoERG/B) and our existing Layer 2 `0xBA` (`SLH-DSA-SHA2-128s`) prototypes yields five concrete engineering findings:

1. **Zero New Hash Primitives Beyond SHA-256:** Like FIPS 205 `SLH-DSA-SHA2-128s`, SHRINCS relies solely on **SHA-256** (already native in Ergo consensus) with zero lattice, isogeny, or pairing assumptions. A single **`48 B`** composite public key (`pk_seed[16] || sl_root[16] || sf_root[16]`) accepts either a compact stateful FXMSS signature (**`548 B`** at `ctr = 0`, **`693 B`** constant for `BXMSS-10`, up to `4,619 B` max) or a stateless `2^40`-budget SLH-DSA fallback (**`5,777 B`**, `26.5%` smaller than `SLH-DSA-SHA2-128s`'s `7,856 B`).
2. **Three-Way Bit-Exact Conformance Verified (`0` Discrepancies):** Independent Scala/JVM (`ShrincsSha256.scala`, `JvmMessageDigest` + `PureScalaMidstate`) and `#![no_std]` / `#![forbid(unsafe_code)]` Rust (`sha2` + `PureRust`) implementations match upstream Python `SHRINCS/shrincs-bip@1daa02ef` bit-for-bit, reproducing both committed upstream CSV fingerprints (`keygen.csv` `bb95274a...` and `signatures_valid.csv` `d63891b6...`), **`1,354`** strictly distinct Rust conformance cases, and **`229 + 39`** cross-language parity vectors + **`39/39`** exact post-midstate compression counts + **`160`** deterministic single-bit mutations with **`0` discrepancies**.
3. **3.08x to 3.72x Higher Projected Block Throughput Than `SLH-DSA-SHA2-128s`:** Adding `+16 B` for the `48 B` PK grows the output-binding `ErgoTree v4` custody script from `104 B` to **`120 B`** (`160 B` resting box, `0.20000 ERG` 4-year rent exposure vs `0.18000 ERG`). Under **Option A (Symmetric `36,000` JIT / `3,600` block units**, conservatively rounded up from `50,000 * 2,792 / 3,893 = 35,859`), stateful `UXMSS ctr=0 (548 B)` and `BXMSS-10 (693 B)` reach **`480` token-free / `469` 1-NFT tx/block** (`3.08x` `SLH-DSA`'s size-bound `156` tx/block), while stateless fallback (`5,777 B`) reaches **`210` tx/block** (`+34.6%`). Under **Option B (Two-Tier `7,500` JIT stateful / `36,000` JIT stateless)**, stateful spends reach **`580` token-free / `564` 1-NFT tx/block** (`3.72x` `SLH-DSA`), bounded by Ergo's fixed `13,003` per-tx cost floor.
4. **Dramatically Faster Verification + Same JVM Midstate Auto-Selection Pattern:** On a single uncontended x86-64 host (`opt-level = 3, lto = true` Rust `sha2`), stateful `UXMSS ctr=0` verifies in **`11.13 us`** and `BXMSS-10` in **`11.38 us`** (`15.1x` and `14.8x` faster than `sigma-rust` `SLH-DSA-SHA2-128s` worst-case `168.58 us`), and even synthetic stateless worst-case (`2,792` compressions) verifies in **`120.96 us`** (`1.39x` faster). On x86-64 OpenJDK 17 (`Scala 2.13.16`), `JvmMessageDigest` leads with SHA-NI ON (`29.47 us` `ctr=0`, `34.81 us` `BXMSS-10`, `178.99 us` typical stateless), while `PureScalaMidstate` beats `JvmMessageDigest` by **`1.86x-2.12x`** when `-XX:-UseSHA256Intrinsics` is active (`85.37` vs `161.83 us` `ctr=0`; `402.80` vs `853.54 us` stateless) - confirming that Layer 2 `0xBA`'s dual-backend JVM auto-selection pattern transfers directly to SHRINCS.
5. **Natural Fit for Ergo `EIP-0003` Address Reuse (`BXMSS` + `EIP-0055` Rule 3):** Unlike Bitcoin wallets that rotate internal change addresses on every spend, Ergo wallets following [EIP-0003](https://github.com/ergoplatform/eips/blob/master/eip-0003.md) omit the internal `change = 1` chain and frequently reuse receiving addresses. SHRINCS's verifier-agnostic **FXMSS** tree allows Ergo wallets to choose **`BXMSS-10`** (`693 B` constant for `1,024` spends) for reused addresses and **`UXMSS`** (`548 B` initial spend) for single-use boxes under the **exact same verifier opcode**, while falling back cleanly to stateless **`5,777 B`** signing whenever wallet state is lost or restored from seed.

---

## 2. Cryptographic Specification (`SHRINCS/shrincs-bip@aba7b302`)

> **Upstream Sync Note (`1daa02ef` -> `aba7b302`):** Syncing the Scala reference (`ShrincsSha256.scala`) from `1daa02ef` to `aba7b302fbd97059a52f06c3feb2acde9d3f56e0` incorporates upstream PR #157 (rejecting depth-0 FXMSS structures `Uxmss(0)` and `Bxmss(0)` in both `keygen` and `sign`), PR #151 (`tree_shape: UInt8` in `WotsCPrf`, identical wire bytes), and explicit `ContextTooLong` in `sign`. The committed upstream vector fingerprints (`vectors/keygen.csv.fp` `bb95274a...` and `vectors/signatures_valid.csv.fp` `d63891b6...`, renamed from `test_vectors/`) are bit-for-bit unchanged. The local Rust `#![no_std]` three-way parity receipt in Section 3 below was recorded at baseline `1daa02ef` and has not been re-run at `aba7b302`.

SHRINCS targets **NIST Security Category 1** (`128`-bit classical / `64`-bit quantum multi-target hash security with `n = 16`-byte truncated SHA-256 outputs) by binding two SHA-256 sub-schemes under one `48 B` public key:

```text
PK (48 B) = pk_seed (16 B) || sl_root (16 B) || sf_root (16 B)
SK (82 B) = sk_seed (16 B) || sk_prf (16 B) || pk_seed (16 B) || sl_root (16 B) || sf_structure (2 B) || sf_root (16 B)
```

- **First byte (`sig(0) = indicator`) routes verification:**
  - `indicator in 0..254`: **Stateful FXMSS** (`leaf_depth = 255 - indicator`, `1..255`). Uses `WOTS+C` (`w = 16`, `len = 32` chains = `512 B`, zero checksum chains, constant target nibble sum `sum = 240` enforced by a `2 B` grinding counter) plus a `16 B` randomizer `R`, `ceil(min(leaf_depth, 64) / 8)`-byte `leaf_index` (requiring `leaf_index < 2^leaf_depth` for `leaf_depth < 64`), and `16 * leaf_depth` bytes of Merkle authentication path. Total length is exact: `531 + idx_len + 16 * leaf_depth` bytes (`548 B` at depth `1`, `693 B` at depth `10`, `4,619 B` at depth `255`). Bound message input: `0x00 || len(ctx) || ctx || sl_root || msg` (cross-binding `sl_root`).
  - `indicator == 255`: **Stateless SLH-DSA Fallback** (exact FIPS 205 algorithms with non-standard `2^40`-budget parameter set: `n = 16, h = 45, d = 5, h' = 9, a = 13, k = 10, w = 16, len = 35, m = 24`). Total length is exact: **`5,777 B`** (`1 B` indicator + `16 B` `R` + `2,240 B` FORS + `3,520 B` 5-layer HT-XMSS). Bound message input: `0x00 || len(ctx) || ctx || sf_root || msg` (cross-binding `sf_root`).
- **Midstate Tweaked Hashing (`PK.seed || 0x00^48`):** Every tweaked hash (`F`, `H`, `T_l`, `H_grind`) hashes a 64-byte prefix block `pk_seed || 0x00^48` followed by a 22-byte compressed `ADRS` and body. Caching the SHA-256 midstate after that first 64-byte block pays `+1` cold-key initialization compression once per verification and halves per-tweak compressions thereafter.

### Exact Verification-Path SHA-256 Compression Counts

Counts below report exact **post-midstate verification-path compressions** (with `+1` cold-key `pk_seed || 0x00^48` init shown alongside). Note the exact message-length conditions for two-block inner `H_msg`: **`msg_len + ctx_len <= 44`** on stateful paths and **`msg_len + ctx_len <= 53`** on the stateless path (both satisfied by the SHRINCS spec 32-byte message with empty context; longer messages or non-empty `ctx` up to `255 B` add linear `H_msg` blocks):

| Profile | Sig Size | Post-Midstate Comps | Total Cold-Key (`+1` init) | No-Midstate Comps (`JvmMessageDigest`) | Scope Condition |
| :--- | ---: | ---: | ---: | ---: | :--- |
| `UXMSS ctr=0` (depth `1`) | `548 B` | **`255`** | `256` | `498` | `msg_len + ctx_len <= 44` |
| `UXMSS ctr=1` (depth `2`) | `564 B` | **`256`** | `257` | `500` | `msg_len + ctx_len <= 44` |
| `BXMSS-10` (depth `10`, 1,024 sigs) | `693 B` | **`264`** | `265` | `516` | `msg_len + ctx_len <= 44` |
| `UXMSS max` (`ctr = 254/255`, depth `255`) | `4,619 B` | **`509`** | `510` | `1,006` | `msg_len + ctx_len <= 44` |
| `SHRINCS stateless` (minimum / typical) | `5,777 B` | `467` / `~1,457-1,682` | `468` / `~1,458-1,683` | `~2,863` (Scala typ) | `msg_len + ctx_len <= 53` |
| `SHRINCS stateless` (exact worst-case) | `5,777 B` | **`2,792`** | `2,793` | `5,533` | `msg_len + ctx_len <= 53` |
| `SLH-DSA-SHA2-128s` (`0xBA`, exact worst-case) | `7,856 B` | **`3,893`** | `3,894` | `7,716` | `32 B` msg, empty `ctx` (`3,892` msg-indep. fixed in Layer 2 EIP Sec. 4.1) |

---

## 3. Three-Way Independent Conformance Evidence

To eliminate single-implementation bias, SHRINCS (`1daa02ef`) was implemented independently from scratch in **Scala 2.13 (JVM)** (`ShrincsSha256.scala`, dual `JvmMessageDigest` + `PureScalaMidstate` backends) and **Rust (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation guaranteed at compile time)** (`sha2` + `PureRust` backends), then cross-checked against the pinned upstream Python oracle (`impl/shrincs.py`):

| Verification Layer | Artifact / Suite | Exact Verified Result |
| :--- | :--- | :--- |
| **Upstream CSV Fingerprint Parity (Scala CI & Rust)** | `ShrincsSha256Spec` (self-contained) + Rust `conformance.rs` | `keygen.csv` (all `6` rows): **`bb95274a3fdcca72c7743fe0f4336827e62bab92f8a048320edacfc0548f672a`** (exact match); `signatures_valid.csv` (all `6` rows): **`d63891b6bbc7076b8e7b2b7e8c8e6a8ed346d45f1b2f77c2d37f49a9e21c364a`** (exact match) |
| **Independent Rust `#![no_std]` Conformance Suite** | Local `shrincs-ergo-proto` (`rustc 1.97.1`, receipt SHA-256 `1054126d72ee15f81dc70376af6bb19704a43173cc7ba51d6ad2c4f4450b2e40`) | **`1,354` strictly distinct cases** (`6` upstream keygen, `6` upstream sigs, `5` extra Python keygen, `212` extra Python sigs, `53` depth-matrix cases, `4` stateless/worst-case, `3` `base_2b`, `1,065` negative mutations); `100%` `sha2`/`PureRust` agreement; `fmt`, `check --no-default-features`, `clippy --all-targets -D warnings`, `test --release` all `PASS` (`exit 0`) |
| **Three-Way Python <-> Rust <-> Scala Parity** | Local `cross_parity_receipt.json` (SHA-256 `e619f209eb9251d902e6035c63253dd4a45c22908c1f57b1229b8f6e00a8c81e`) | **`30/30`** keygen (`60/60` Scala backend runs), **`229/229`** Python/Rust corpus vectors, **`39/39`** Rust parity vectors (`22` positive + `17` negative), **`39/39`** exact post-midstate compression counts (including all `17` early-abort paths), **`160/160`** deterministic single-bit mutations (`320/320` calls), **`0` discrepancies** |
| **Scala Isolated Gate & Audit Regression Checks (`aba7b302`)** | `ShrincsSha256Spec` (`4/4` tests, `0` warnings) | Verifies `UpstreamCommit == aba7b302...`, rejects depth-0 `Uxmss(0)` / `Bxmss(0)` in constructors, `keygenRaw`, and `sign` (PR #157) and returns `ContextTooLong` on `ctx.length == 256`; isolates pre-hash rejection on `ctx.length == 256` and `leaf_index >= 2^leaf_depth` (`initPkSeedCalls == 0`), isolates the WOTS+C `sum == 240` security gate (`tweakHGrindCalls == 1`, `tweakF/H/Tl == 0`) with a positive-control `sum == 240` counter walking `240` `F` calls before root mismatch, and rejects `CountingBackend(null)` |

---

## 4. Same-Host Empirical Benchmarks (Scala JVM vs. Rust `--release` vs. `SLH-DSA 0xBA`)

All measurements below are **uncontended single-host x86-64 7-round medians** (OpenJDK `17.0.19` / Scala `2.13.16`; Rust `1.97.1` `--release` with `opt-level = 3, lto = true, codegen-units = 1`). They are **NOT** cross-architecture worst-case upper bounds; physical low-power ARM64 and non-SHA-NI node measurements remain mandatory before locking consensus constants.

| Profile | Sig Size | Post-Midstate Comps | Scala JVM SHA-NI ON (`JvmMd` / `PureScala`) | Scala JVM `-XX:-UseSHA256Intrinsics` (`JvmMd` / `PureScala`) | Rust `--release` (`sha2` / `PureRust`) |
| :--- | ---: | ---: | :---: | :---: | :---: |
| **SHRINCS `UXMSS ctr=0`** | `548 B` | `255` | **`29.47 us`** / `61.81 us` | `161.83 us` / **`85.37 us`** (`1.90x`) | **`11.13 us`** / `48.26 us` |
| **SHRINCS `BXMSS-10`** | `693 B` | `264` | **`34.81 us`** / `79.27 us` | `130.68 us` / **`70.18 us`** (`1.86x`) | **`11.38 us`** / `59.70 us` |
| **SHRINCS `UXMSS max stateful`** | `4,619 B` | `509` | **`59.97 us`** / `159.62 us` | `346.41 us` / **`184.07 us`** (`1.88x`) | **`23.29 us`** / `93.42 us` |
| **SHRINCS `stateless` (typical)** | `5,777 B` | `1,457` (Scala) / `1,682` (Rust) | **`178.99 us`** / `397.38 us` | `853.54 us` / **`402.80 us`** (`2.12x`) | **`71.16 us`** / `341.93 us` |
| **SHRINCS `stateless` (synthetic worst-case)** | `5,777 B` | **`2,792`** | *(unmeasured separately; `~1.92x` compression ratio vs typ)* | *(unmeasured separately)* | **`120.96 us`** / **`613.04 us`** |
| **Reference `SLH-DSA-SHA2-128s` (`0xBA`, worst-case)** | `7,856 B` | `3,893` | `301.68 us` / `684.01 us` (`a3a74de6`) | `1,429.55 us` / `700.98 us` (`a3a74de6`) | `168.58 us` / `647.41 us` (`a3ec4cad`) |

### Key Performance & Signer-Cost Takeaways

1. **JVM Dual-Backend Auto-Selection Transfers Directly:** Without hardware SHA-256 intrinsics (`-XX:-UseSHA256Intrinsics`), `PureScalaMidstate` outperforms `JvmMessageDigest` by **`1.86x-2.12x`** across every SHRINCS path because midstate caching halves SHA-256 compressions (`498 -> 256` on `ctr=0`, `2,863 -> 1,458` on stateless). A native `ErgoTree v4+` SHRINCS opcode should reuse the exact same provider-pinned auto-selector engineered for `0xBA` (`SlhDsaSha256Backend`).
2. **Rust `sha2` Verification Ceiling (`8M` Block):** At **`120.96 us`** for the synthetic `2,792`-compression stateless worst case (`3.36 ns/JitCost` at `36,000` JIT, matching `sigma-rust` `SLH-DSA-SHA2-128s` `3.36 ns/JitCost` at `50,144` JitCost/call!), a full `80M`-JitCost block of adversarial worst-case stateless evaluations takes `~269 ms` on x86-64 `sha2` (`~1,362 ms` `PureRust`). Under Option B stateful (`7,500` JIT, `509` comps = `23.29 us` = `3.11 ns/JitCost`), an adversarial stateful block takes `~248 ms` on `sha2` (`~996 ms` `PureRust`).
3. **Keygen & Signing Cost Trade-Off (Upstream `SHRINCS.md` Exact Counts):** Verification is sub-millisecond, while key generation and uncached signing depend strongly on the chosen FXMSS tree shape (cacheable on host wallets):
   - `UXMSS-31` (`32` stateful sigs): `309,054` keygen compressions / `16,510` avg stateful sign compressions.
   - `UXMSS-255` (`256` stateful sigs): `425,982` keygen / `133,326` avg stateful sign compressions.
   - `BXMSS-10` (`1,024` stateful sigs, `693 B` constant): `826,878` keygen / `534,341` avg uncached stateful sign compressions (orders of magnitude faster with leaf/subtree caching).
   - `BXMSS-16` (`65,536` stateful sigs): `34,502,142` keygen / `34,209,599` avg uncached sign compressions (practical for hot servers/exchanges with caching, not cold consumer hardware wallets).
   - `Stateless fallback` (`2^40` budget): `1,707,229` avg sign compressions (`23%` fewer than `SLH-DSA-SHA2-128s`).

---

## 5. Ergo `ErgoTree v4` Sizing & Consensus Cost Model (`ShrincsErgoV4CostModel`)

Replacing the `32 B` `SLH-DSA` public-key segregated constant with a `48 B` `SHRINCS` public key (`+16 B`) in Layer 2's canonical output-binding custody template yields:
- **Output-binding `ErgoTree v4`:** **`120 B`** (vs `104 B` for `0xBA` `SLH-DSA`, `1,464 B` inline Layer 0 `L5-256`, or `64 B` Layer 0 stub + `1,214 B` off-chain AST).
- **Resting `ErgoBox`:** **`160 B`** (vs `144 B` for `0xBA`), `0.20000 ERG` 4-year storage-rent exposure at `1,250,000` nanoERG/B (vs `0.18000 ERG` for `0xBA`).
- **Fixed Mainnet `1in/2out` overheads:** `+13,003` token-free / `+13,403` 1-NFT, plus `+33` block units for the output-binding digest wrapper, against `maxBlockSize = 1,271,009 B` and `maxBlockCost = 8,001,091`.

Scaling Layer 2's `50,000` JIT proportionally by exact matched post-midstate worst-case compressions gives `50,000 * 2,792 / 3,893 = 35,859.23` JIT (stateless) and `50,000 * 509 / 3,893 = 6,537.37` JIT (stateful). Rounding **up** conservatively so neither tier under-charges gives two candidate schedules (verified in `ShrincsSha256Spec` test #4):

- **Option A (Symmetric `36,000` JIT = `3,600` block units):** Charges the same fixed `PerItemCost(baseCost = 36000, perChunkCost = 8, chunkSize = 64)` regardless of whether a signature is stateful or stateless. Zero variable-cost metering complexity, identical anti-DoS architecture to `0xBA`.
- **Option B (Two-Tier Indicator-Gated `7,500` / `36,000` JIT):** Inspects `sig(0)` inside `eval` before debiting `addSeqCost`, charging `7,500` JIT (`750` block units) for stateful signatures (`indicator != 255`, `<= 509` comps) and `36,000` JIT (`3,600` block units) for stateless fallback (`indicator == 255`, `<= 2,792` comps). Invalid lengths or empty signatures MUST still charge at least the full `36,000` JIT (or stateful-tier cost only if length matches a valid stateful header) before returning `false`.

| Cost Schedule | Profile | Sig (B) | 1in/2out Tx (B) | Opcode JIT / Blk | 1in/2out Cost (TF / 1-NFT) | Size Cap (`tx/blk`) | Cost Cap TF / 1-NFT | Effective TF / 1-NFT (`tx/blk`, bottleneck) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **Option A (36k Sym)** | `UXMSS ctr=0` | `548` | `814` | `36,000 / 3,600` | `16,636 / 17,036` | `1,561` | `480 / 469` | **`480 (cost) / 469 (cost)`** (`3.08x` SLH) |
| **Option A (36k Sym)** | `UXMSS ctr=1` | `564` | `830` | `36,000 / 3,600` | `16,636 / 17,036` | `1,531` | `480 / 469` | **`480 (cost) / 469 (cost)`** |
| **Option A (36k Sym)** | `BXMSS-10` | `693` | `959` | `36,000 / 3,600` | `16,636 / 17,036` | `1,325` | `480 / 469` | **`480 (cost) / 469 (cost)`** |
| **Option A (36k Sym)** | `UXMSS max` | `4,619` | `4,885` | `36,000 / 3,600` | `16,636 / 17,036` | `260` | `480 / 469` | `260 (size) / 260 (size)` |
| **Option A (36k Sym)** | `SHRINCS stateless` | `5,777` | `6,043` | `36,000 / 3,600` | `16,636 / 17,036` | `210` | `480 / 469` | **`210 (size) / 210 (size)`** (`+34.6%` SLH) |
| **Option B (7.5k/36k)** | `UXMSS ctr=0` | `548` | `814` | `7,500 / 750` | `13,786 / 14,186` | `1,561` | `580 / 564` | **`580 (cost) / 564 (cost)`** (`3.72x` SLH) |
| **Option B (7.5k/36k)** | `UXMSS ctr=1` | `564` | `830` | `7,500 / 750` | `13,786 / 14,186` | `1,531` | `580 / 564` | **`580 (cost) / 564 (cost)`** |
| **Option B (7.5k/36k)** | `BXMSS-10` | `693` | `959` | `7,500 / 750` | `13,786 / 14,186` | `1,325` | `580 / 564` | **`580 (cost) / 564 (cost)`** |
| **Option B (7.5k/36k)** | `UXMSS max` | `4,619` | `4,885` | `7,500 / 750` | `13,786 / 14,186` | `260` | `580 / 564` | `260 (size) / 260 (size)` |
| **Option B (7.5k/36k)** | `SHRINCS stateless` | `5,777` | `6,043` | `36,000 / 3,600` | `16,636 / 17,036` | `210` | `480 / 469` | **`210 (size) / 210 (size)`** |
| **Layer 2 `0xBA` (50k)** | `SLH-DSA-SHA2-128s` | `7,856` | `8,106` | `50,000 / 5,000` | `18,036 / 18,436` | `156` | `443 / 433` | `156 (size) / 156 (size)` |

**Architectural recommendation:** **Option A (`36,000` symmetric JIT)** already delivers **`82.8%` of Option B's maximum throughput (`480` vs `580` tx/block)** with **zero dynamic-cost metering complexity** because Ergo's `13,003` fixed transaction cost dominates the denominator. Option B is warranted only if core wants to squeeze the final `+20.8%` block capacity (`580` tx/block) for high-frequency stateful payments and explicitly audits the indicator-gated `addSeqCost` path.

---

## 6. Ergo State Management: `EIP-0003` Address Reuse & `EIP-0055` Slot 4

Reusing a stateful FXMSS counter under the same key pair on two distinct messages leaks overlapping `WOTS+C` chain preimages and enables forgery. Ergo's wallet architecture shapes state management in three specific ways:

1. **`EIP-0003` Address Reuse -> Prefer `BXMSS` on Reused Addresses:** Because Ergo's [EIP-0003](https://github.com/ergoplatform/eips/blob/master/eip-0003.md) eliminated internal `change = 1` addresses, retail wallets frequently reuse their primary `m/44'/429'/0'/0/0` receiving address across dozens or hundreds of spends. Under `UXMSS`, signature size grows linearly (`548 + 16 * ctr` bytes). Because SHRINCS's FXMSS verifier is agnostic to tree shape, Ergo wallets can assign **`BXMSS-10`** (`693 B` constant for `1,024` spends) to persistent/reused accounts and **`UXMSS-31`** (`548 B` first spend) to fresh single-use receive addresses under one opcode.
2. **Mandatory Wallet Invariants (`EIP-0055` Section 7 Rule 3 + Upstream `docs/state.md`):**
   - **Store-then-Sign:** Persist and fsync the incremented state counter (or exhaustion flag) into rollback-resistant storage (TPM, secure element, or authenticated redundant storage; never an unauthenticated plain filesystem alone) **before** invoking `signStateful`.
   - **Hardware-Wallet Commitment Offloading:** Constrained signers (Ledger/secure elements) store only a single 32-byte Merkle root over packed counter leaves (`p = 32` counters/leaf -> 27 hashes for `2^32` keys) while the host stores raw counters and streams sparse Merkle proofs.
   - **Fail-Closed Stateless Fallback on Restore / Conflict:** If two redundant stores disagree, if a seed is restored on a new device, or if rollback is suspected, wallets MUST **permanently refuse stateful signing** for that key pair and sign via the **`5,777 B` stateless fallback** (which needs zero state and preserves full custody without bricking funds).
3. **Provisional `EIP-0055` (Rule B) Slot 4 Mapping:** Open Draft [EIP-0055 (`ergoplatform/eips#112`)](https://github.com/ergoplatform/eips/pull/112) reserves `schemeId = 4` for SHRINCS without freezing parameters yet. `ShrincsSha256.deriveProvisionalRuleBSeed48` models the natural pre-freeze candidate:
   ```text
   seed48 = expand(leaf(account, scheme = 4, use = 0, index), "shrincs-sha2-128", 48)
          = sk_seed (16 B) || sk_prf (16 B) || pk_seed (16 B)
   ```
   On the standard 12-word `abandon ... about` mnemonic (`passphrase = ""`, `account = 0`, `index = 0`), this produces deterministic `seed48` prefix `75564310a5c9e978...` (domain-separated from Scheme 2 `SLH-DSA-SHA2-128s`) and `UXMSS-255` `pk48 = 6db8f309e791ec19d24f4698ce981f87615983da08bc90353284cc4b5f1f7bbb46ca3cabd89923166131cea5b7db080e`. This label remains **provisional** until upstream `EIP-0055` and `SHRINCS` freeze their specifications.

---

## 7. Future Alternatives Watch & Pre-Activation Release Gates

### Complementary Role vs. `SLH-DSA-SHA2-128s` (`0xBA`) & Emerging Schemes

- **`SLH-DSA-SHA2-128s` (`0xBA`/`0xBB`) vs. `SHRINCS` (`0xBC+`):** `SLH-DSA-SHA2-128s` is already a finalized **NIST FIPS 205** standard with zero state-management risk (`156` tx/block). `SHRINCS` unlocks **`3.08x-3.72x` higher throughput** (`480-580` tx/block stateful, `210` stateless) using only SHA-256, at the cost of stateful-signing discipline and pre-standardization maturity. Shipping standardized `SLH-DSA` (`0xBA`/`0xBB`) as the stateless baseline while keeping `SHRINCS` deferred to `0xBC+` until its security proof freezes preserves the decoupled-layers architecture without blocking Ergo's PQ roadmap.
- **NIST Round 2 Watch (e.g., FAEST):** Symmetric VOLE-in-the-Head signatures such as **FAEST** (`32 B` PK, `~4,506 B` `FAEST-128s` / `~3,906 B` `EM-128s` stateless signature over AES + SHAKE) remain in NIST Round 2 (no finalized FIPS/CFRG standard yet, PQ-SNARK aggregation unbenchmarked, and requiring AES + SHAKE + `GF(2^128)` consensus code beyond SHA-256). Because `EIP-0055` leaves `schemeId` slots `5..99` open, any future NIST Round 2 winner or STARK-aggregated signature scheme can plug into `ErgoTree v4+` cleanly without redesigning wallet derivation.

### Pre-Activation Release Gates Required Before Any Mainnet Proposal

1. **Upstream Formal Security Proof & Spec Freeze:** Monitor completion of [`SHRINCS/Security-Analysis`](https://github.com/SHRINCS/Security-Analysis) and freeze of `SHRINCS/shrincs-bip` parameter/wire encoding before allocating a permanent consensus opcode (`0xBC+`) or freezing `EIP-0055` slot `4`.
2. **Physical ARM64 / Non-SHA-NI Node Calibration:** Benchmark `ShrincsSha256` (JVM auto-selection) and Rust `shrincs-ergo-proto` on physical low-power ARM64 and non-SHA-NI reference hardware across all `509`- and `2,792`-compression ceilings before locking Option A (`36,000` JIT) vs. Option B (`7,500`/`36,000` JIT).
3. **Full `sigmastate-interpreter` + `sigma-rust` Integration & `ergo-6.0.8.jar` Soft-Fork Replay:** Replicate the Layer 2 `0xBA` soft-fork proof bar (`#1002 ChangedRule`, Pass-1/Pass-2 frame isolation, non-minimal VLQ parity, multi-output call-depth parity, live multi-node Testnet/DevNet activation, and independent external human cryptographic & consensus audit).

---

## 8. Zero-Fork Dual-Path SHRINCS Verification on Unmodified Ergo Consensus (`ZeroForkShrincsVault.scala`)

Without any soft fork or new opcode, [`ZeroForkShrincsVault.scala`](../src/main/scala/ergo/quantum/ZeroForkShrincsVault.scala) implements full dual-path `SHRINCS-SHA256` verification (`SHRINCS/shrincs-bip@aba7b302`, Pure Mode with empty context `0x00 || 0x00`) in pure **ErgoScript v6 (`treeVersion = 3`)** using only Ergo's existing `sha256` and `blake2b256` primitives.

### 8.1 Vault Geometry & Security Design

- **Canonical `64 B` Stub Wrapper (`executeFromVar[SigmaProp](7)`):** Sits behind the exact same EIP-0055 Section 7 Rule 2 hash-pinned `64 B` stub ErgoTree as `StatelessSlhDsaPureVault` (`107 B` resting UTXO, `94`-char Mainnet P2S address, `0 B` Schnorr proof, `0` NFT, `0` registers, `0` on-chain leaf-state box). Keeping the resting box at `107 B` avoids `ergo#2251`'s `1,717 B` 32-bit storage-rent `imul` overflow (which affects the `2,934 B` inline form) and hides the `48 B` SHRINCS public key until first spend.
- **Unified Dual-Path Standalone Verifier AST (`2,415 B`):** Dispatches on `sig(0)` (`indicator`):
  - `indicator in 0..254`: **Stateful FXMSS** (`leafDepth = 255 - indicator`, verifier-agnostic over FXMSS leaf depths `1..255`, covering `UXMSS` depths `1..255` and `BXMSS` depths `1..64`), exact length check (`531 + idxLen + 16 * leafDepth`), unsigned 64-bit `leafIndex < 2^leafDepth` bound check (for `leafDepth < 64`), `H_msg_sf` cross-binding `sl_root`, fail-closed `WOTS+C` `sum == 240` gate prior to chain hashing, 32 `WOTS+C` chains + `T_32`, and full `leafDepth`-level Merkle climb using unsigned 64-bit right shifts (`curIdx.shiftRight(1).bitwiseAnd(9223372036854775807L)`).
  - `indicator == 255`: **Stateless SLH-DSA Fallback** (exact `5,777 B` signature, `H_msg_sl` cross-binding `sf_root`, 13-bit FORS `k=10, a=13`, 5-layer `h'=9` `WOTS-TW` hypertree) against the **exact same vault UTXO and address**.
- **Modes `0`, `2`, and `3`:** Mode `0` verifies a SHRINCS signature over the injective domain-framed `txDigest` (`ergo-shrincs-pure-vault/v1/mainnet` or `testnet`). Wallets MUST place **at most one Mode `0` input per transaction per keypair** (two Mode `0` inputs sign distinct `txDigest`s because `SELF.id` is bound, so reusing a stateful counter across two Mode `0` inputs would cause OTS reuse) and delegate additional inputs at the same address via Mode `2`. Mode `2` delegates multi-UTXO consolidations to non-expired `INPUTS(0)` (`HEIGHT - creationHeight < 1,051,200`) so sweeping `N` UTXOs consumes only **one** stateful leaf counter (or one stateless fallback signature) and `0 B` Schnorr across all inputs; Mode `3` provides solo 3-year storage-rent refresh (`INPUTS.size == 1`, `succ.R4[Int].isEmpty`, canonical miner fee `<= 0.002 ERG` with `tokens.size == 0`, `0 B` sig).

### 8.2 Official `ergo-6.0.8.jar` Offline Consensus Gate (`47 / 47 PASS`)

The Scala unit/conformance suite (`ShrincsSha256Spec` + `ZeroForkShrincsVaultSpec` on `sigma-state 6.0.3`, pinning all 6 upstream `aba7b302` vectors, unsigned-64 controls, and the four `ergo-6.0.8.jar`-verified AST hashes and P2S addresses) is directly reproducible via `sbt test` from this repository. The supplementary offline binary-wire gate below was recorded locally by the author (harness not tracked in this repository) against the unmodified official Ergo reference node JAR (**`ergo-6.0.8.jar`**, SHA-256 `e1269f3c9b1c75d29f1f1bded720101792db41118757016123de113668353346`, `sigma-state 6.0.7`) at Mainnet consensus parameters (`blockVersion = 4`, `maxBlockCost = 8,001,091`, `maxBlockSize = 1,271,009`, `inputCost = 2,407`, `dataInputCost = 100`, `outputCost = 298`, `tokenAccessCost = 100`, `storageFeeFactor = 1,250,000`; `gate2-results-608.tsv` SHA-256 `1cef168014852c54153437dc4d148ef6168b86f7e7e30ba4b68e57704866fe49`):

- **Gate 1 (Byte-for-Byte Compiler & P2S Parity):** **`5 / 5` compiler parity** (`sigma-state 6.0.3` == `ergo-6.0.8.jar` `6.0.7`: `raw-verifier` `2,371 B` inline / `1,951 B` AST, plus all four `uxmss255` & `bxmss10` Mainnet/Testnet vault builds at exact `2,934 B` inline, `2,415 B` standalone AST, and `64 B` stub) and **`4 / 4` Mainnet/Testnet `94`-char P2S address parity** across the four vault configurations (the raw verifier has no stub P2S address).
- **Gate 2 (Binary-Wire `statelessValidity()` + `statefulValidity()`):** **`47 / 47 PASS`** (`22` accepted / `25` rejected; across all `20 / 20` non-statutory-rent accepted cases, `cost608 - cost603` equals the exact fixed transaction charge `10,000 + 2,407 * inputs + 100 * dataInputs + 298 * outputs + 100 * tokenAccesses`, i.e., `Delta = 0` script cost parity between `sigma-state 6.0.3` and `ergo-6.0.8.jar`):

| Case | Zero-Fork Operation (Official `ergo-6.0.8.jar`, `0 B` Schnorr) | Sig (B) | Wire Tx (B) | Whole-Tx Node Cost | `%` of 8M Block | Result |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| `U01..U06` | All `6 / 6` upstream `SHRINCS/shrincs-bip@aba7b302` `signatures_valid.csv` vectors (`d=1, 3, 5, 65, 255` + stateless) on shared `shrincsSha256CoreExpr` | `548..5,777` | `808..6,037` | `23,040..75,976` | `0.29%-0.95%` | `6 / 6` Accepted |
| `U07..U09` | Synthetic unsigned 64-bit `leafIdx` controls (`d=64, 0x8000000000000001`; `d=63, 0x7fffffffffffffff`; `d=10, 1023`) | `693..1,563` | `962..1,833` | `23,619..28,383` | `0.30%-0.35%` | `3 / 3` Accepted |
| `V01` | **Vault Mode 0: `UXMSS ctr=0` (`64 B` stub, `2,415 B` AST)** | `548` | **`3,171`** | **`28,495`** | **`0.3561%`** | Accepted |
| `V02` | **Vault Mode 0: `UXMSS ctr=1` (`64 B` stub)** | `564` | `3,187` | `28,564` | `0.3570%` | Accepted |
| `V03` | **Vault Mode 0: `BXMSS-10 ctr=42` (`64 B` stub, 1,024 reused-addr spends)** | `693` | **`3,316`** | **`29,124`** | **`0.3640%`** | Accepted |
| `V04` | **Vault Mode 0: `UXMSS max d=255` (`64 B` stub)** | `4,619` | `7,242` | `47,613` | `0.5951%` | Accepted |
| `V05` | **Vault Mode 0: Stateless Fallback (`64 B` stub, SAME UTXO/address)** | `5,777` | **`8,400`** | **`79,073`** | **`0.9883%`** | Accepted |
| `V08` | **Vault Mode 2: 10-UTXO batch (1x `548 B` sig, `0 B` Schnorr)** | `548` | `25,275` | `95,904` | `1.1986%` | Accepted |
| `V09` | **Vault Mode 2: 35-UTXO batch (`< 98,304 B` relay cap, 1x `548 B` sig)** | `548` | `86,677` | `283,171` | `3.5392%` | Accepted |
| `V11` | **Vault Mode 3: Solo 3-yr storage-rent refresh (`0 B` sig, 1 NFT preserved)** | `0` | `2,681` | `18,545` | `0.2318%` | Accepted |
| `V12..V13` | Real consensus `var(127)` statutory rent controls (`age = 1,051,200`): recreate & dust sweep | `0` | `229 / 155` | `13,053 / 12,755` | `0.16%` | `2 / 2` Accepted |
| `UN01..UN07`, `VN01..VN18` | Adversarial rejection matrix (cross-root, non-empty `ctx`, out-of-range `leafIdx` incl. `d=63` bit-63, `sum != 240`, cross-network, stateful/stateless 1-bit flips, `-1 B`/`+1 B` length, output/dataInput/box-ID tamper, wrong stub AST, Mode 2 foreign `INPUTS(0)` & expired `1,051,200`, BOTH real `var(127)` statutory rent co-spends vs Mode 2, Mode 3 `R4=Int(1)`/`Byte(0)` & 2-input co-spend) | - | `758..8,401` | Rejected | - | **`25 / 25` Rejected** |
| *Ref.* | *Zero-Fork `StatelessSlhDsaPureVault` (`SLH-DSA-SHA2-128s`, 1in/2out `A01`, Sec. 2.7)* | *`7,856`* | *`9,724`* | *`104,400`* | *`1.3048%`* | *Offline `ergo-6.0.8.jar` (separate live Mainnet `#1,935,300` 2-input batch `SLH-2` is `11,423 B`, local costs `96,849 / 3,558`)* |

- **Gate 3 (`ergo-redteam-lab-0.6.0.jar`, SHA-256 `b18c99b5...`, local persisted log `redteam-scan-608.log` SHA-256 `27d6d3ab53fb3b25227d57dd5068ed4b967790aaf14650c7c581f8a1b9809394`):** **`0 ERROR(s), 0 WARNING(s)`** on both `64 B` stubs (`stub_mainnet.hex`, `stub_testnet.hex`). On the non-recommended `2,934 B` inline tree, `0 WARNING(s)` and `1 ERROR` (`ERGO-AST-003` heuristic false positive identical to `StatelessSlhDsaVaults`: `CONTEXT.dataInputs` is only folded by `b.id` into `txDigest` and no register is read or trusted).
- **Explicit Scope & Non-Claims:** Gate 2 is an **offline synthetic-UTXO binary-wire replay** on `ergo-6.0.8.jar` (no live Mainnet or Testnet SHRINCS transaction has been broadcast). It does **not** substitute for an independent external human cryptographic and ErgoScript audit, does **not** relax stateful OTS non-reuse custody requirements (Section 6), and carries the same non-Schnorr `M1` `tx.id` malleability property (`V07`: adding unused `var(99)` alters `tx.id` from `2a7d317b...` to `8245c9ec...` without altering outputs).

---

### 8.3 Split-Leaf `138 B` P2MR Zero-Fork Ergo SHRINCS (`ZeroForkShrincsVaults.scala`) & Ecosystem Benchmark

Separating the fast one-time/few-time leaf (`Leaf 0`) from the stateless FIPS 205 `Variant C SLH-DSA-SHA2-128s` fallback (`Leaf 1`) behind a **`138 B` 2-leaf domain-separated P2MR stub** (`0x00` leaf / `0x01` node, single-pass `executeFromVar(7)` because `ergo-6.0.8.jar` rejects nested `executeFromVar`) removes the unified `2,415 B` AST overhead from every fast spend. Using **`528 B` `R*`-folded rejection-sampling `WOTS+C`** (`Blake2b-256`, target sum `S = 320` -> `160` deterministic verifier steps, `7,666.86` expected trials). Only the combinatorics are machine-checked in [`formal/Wave4Theorems.lean`](../formal/Wave4Theorems.lean): `S = 320`, the `160` deterministic verifier steps, the exact count `N_320`, the `(7666, 7667)` expected-trial bounds and the universal Sperner antichain property. The `R*` randomizer folding is the rejection-sampling design rationale for avoiding EU-CMA/QROM loss; Lean does not prove any EU-CMA or QROM security bound. [`ZeroForkShrincsVaults.scala`](../src/main/scala/ergo/quantum/ZeroForkShrincsVaults.scala) achieves **`303/303` checks (`57/57` live `6.0.3 == 6.0.7` tree parity, `170` wire txs: `55` accept, `115` reject) on unmodified `ergo-6.0.8.jar` (`wave4-promoted-608.log` `fe928868...`) and `45/45` `MATCH` on unmodified upstream `sigma-rust@e8689340` (`5cd9e718...`, strict exact-count exit gate)** (all offline-tested, unaudited, no live Mainnet tx yet):

| Zero-Fork Split-Leaf Profile (`ZeroForkShrincsVaults.scala`) | Resting Box | Tx Wire | `6.0.8` Block Cost | Real `CandidateGenerator` (`500k` / `0` res) | Key Property |
| :--- | ---: | ---: | ---: | :---: | :--- |
| **`W_1shot-C` (`528 B` Blake2b `S=320`, `138 B` P2MR L0)** | `181 B` | **`1,365 B`** | **`19,866`** | **`334 / 356` tx/blk** | `4.77x` L0 Pure, `2.14x` L2 `0xBA`, `71.1%` classical P2PK (`0 B` EC key); Leaf 1 SLH-DSA fallback on same box |
| **`W_1shot-C` (`528 B` Blake2b `S=320`, Direct Inline P2S)** | `711 B` | **`729 B`** | **`18,188`** | **`361 / 385` tx/blk** | `76.8%` classical P2PK; `< 1,717 B` `ergo#2251` safe |
| **`W_Kshot-C` (`h = 10` = `1,024` spends, `138 B` P2MR L0)** | `181 B` | **`1,726 B`** | **`20,761`** | **`321 / 342` tx/blk** | Reusable address (`21.8 ms` `h=10` keygen, promoted `wave4-promoted-608` timing) + Leaf 1 `SLH-DSA` stateless fallback |
| **`6-of-10` Per-Guard `R4: Coll[Int]` (`h=16`, `138 B` P2MR L0)** | `873 B` (`893 B` max counters) | **`7,062 B`** | **`47,454`** | **`149 / 159` tx/blk** | `824 B` below `1,717 B`; asynchronous per-guard `deltaMax = 256`; Leaf 1 `6-of-10 SLH-DSA` recovery/rotation on same box (`1,832 B` Leaf 1 AST, `50,070 B` wire, `408,209` single-fixture cost for 4A P4 / `412,495` for 4B P4, `406,661` `bySize` packed mean, `18 / 19` tx/blk) |
| **Baseline Leaf 1 `Variant C SLH-DSA` (`138 B` P2MR L1)** | `181 B` | `9,499 B` | `82,295` single fixture (`81,070` pool median) | `89-90 / 95-96` tx/blk | Stateless FIPS 205 fallback on same P2MR stub |

- **Why Ergo Should NOT Delay `0xBA`/`0xBB` for `~2.7 KB` Competition Ciphers (Lean `4.24.0` Proof):** Recent SHRINCS competition prototypes reach `~2,754 B` stateless fallback via tight `q_s <= 2^20`, `PORS+FP` Octopus forced pruning, and high-`w` `WOTS+C`, but remain unstandardized with open `PORS+FP` QROM proof work. [`formal/Wave4Theorems.lean`](../formal/Wave4Theorems.lean) machine-checks the exact `CandidateGenerator` mixed-cost block capacity and proves that shrinking the stateless fallback from `7,856 B` (`0xBA`) down to `2,754 B` produces **zero extra transactions per block** up to **`118/344` (`34.30%` fallback share)** for P2MR `W_1shot-C` and **`131/381` (`34.38%` fallback share)** for modeled native stateful (`814 B`); with `1,365 B` P2MR fast spends the first difference appears at `119` fallbacks (`343` vs `344` tx/blk). Both results rest on two explicit assumptions: (a) equal per-tx verification cost (`18,036` block cost units, the projected `0xBA` cost; the `0xBA` opcode alone is `50,008` JIT units = `5,000` block cost units under `JitCost.toBlockCost` integer division (`value / 10`)) for the `8,106 B` and `3,020 B` / `3,004 B` fallback transactions, so a cheaper compact verifier would add capacity; (b) the native `0xBA` soft-fork fallback, NOT the zero-fork Leaf 1 (`9,499 B`, `~81k-82k` block cost units), which is cost-bound at `~88-90` tx/blk and lowers the P2MR mixed maximum from `334` to `331` after a single fallback. Wave 5 Zero-Copy fast spends lower the P2MR cutoff to `116/366 = 31.69%` under the same assumptions (Section 8.4). Ergo should therefore prioritize finalized NIST FIPS 205 `0xBA`/`0xBB` alongside the zero-fork `W_1shot-C`/`W_Kshot-C` references once externally audited and keep `0xBC+` reserved.
- **Zcash NU8 (`Bonsai`, `block 3,685,000`) Real-World Validation:** Zcash Network Upgrade 8 activated **Bonsai** ([`ZIP 273`](https://zips.z.cash/zip-0273) / [`ZIP 274`](https://zips.z.cash/zip-0274): stateless hash-based `WOTS+C`-tuned transparent signatures at **`7,812 B`**, `40 B` `n=20` PK, `2^21`/`2^28` budgets) via a full hard-fork network upgrade (`v7` tx format). [`ZIP 333`](https://zips.z.cash/zip-0333) (seed derivation) is a wallet ZIP that specifies no consensus change; it is not a consensus fork rule. Bonsai is live on mainnet (activated 2026-12-17, about 2.6 ZEC at activation in Bonsai addresses; [announcement](https://zfnd.org/nu8-is-live-post-quantum-signatures-arrive-on-zcash-mainnet)), showing `~7.8 KB` hash-based transparent custody on a live L1. Ergo could reach that `~7.8 KB` stateless baseline through the proposed `0xBA`/`0xBB` soft fork (zero hard fork). Separately, offline-tested, unaudited zero-fork reference contracts reach **`1,365-1,726 B` (`321-361` tx/blk)** custody without any fork (Wave 4; the Wave 5 Zero-Copy verifiers for the same keys reach `350-407` tx/blk, Section 8.4), and **Layer 1 break-glass** is proposed for dormant legacy funds.

### 8.4 Zero-Copy WOTS+C, Winternitz `(w, S)` Pareto Frontier, `W_v2-C` Consolidation & Zero-Copy Lean Parity

All results in this section are **offline-tested, unaudited** zero-fork references on unmodified `ergo-6.0.8.jar` (`wave5-wv2c-pareto-608.log` SHA-256 `6512481a...`, `186/186` checks, `85/85` wire txs) and unmodified upstream `sigma-rust@e8689340` (`53/53` `MATCH`, fail-closed exact-count gate), with no live Mainnet tx yet and an external human audit still required. Reference code: [`ZeroForkWave5Breakthroughs.scala`](../src/main/scala/ergo/quantum/ZeroForkWave5Breakthroughs.scala).

- **Zero-Copy root cause and drop-in fix:** the Wave 4 `W_1shot-C` verifier built its digit vector and WOTS public-key accumulator with repeated `++` concatenation, so SigmaState `6.0.7` hoisted single-use `ValDef` bindings and copied collections quadratically. The `Opt3_zeroCopy_winner` rewrite extracts digits with one linear `digest.slice(0, 16).flatMap`, checks the digit sum on `allDigits` before any chain hashing, and assembles `wotsPkParts` with one linear `idx32.flatMap`. It verifies the **same `528 B` keys and signatures** (100% drop-in): `533 B` AST, `1,304 B` P2MR wire, `17,856` block cost -> **`367`/`391` P2MR tx/blk** (baseline `334`/`356`); `591 B` inline tree, `729 B` wire, `16,237` block cost -> **`399`/`425` Inline tx/blk** (baseline `361`/`385`); fast reject `-45.6%` (`3,355 -> 1,824`). The same rewrite lifts `W_Kshot-C h=10` to `1,674 B` / `18,823` -> **`350`/`374`** (from `321`/`342`) and the `6-of-10` Per-Guard `R4` Leaf 0 to `7,012 B` / `42,408` -> **`166`/`177`** (from `149`/`159`).
- **Winternitz `(w, S)` Pareto frontier (`n = 16`, NIST Category 1, real `CandidateGenerator`, `500k` / `0` reserve):**

| Profile | `w` | `len1` | `S` | Sig | Verifier hashes | `E[trials]` | P2MR wire / block cost | P2MR tx/blk | Inline wire / block cost | Inline tx/blk |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :---: | :--- | :---: |
| Wave 4 baseline | 16 | 32 | 320 | `528 B` | 160 | `7,666.86` | `1,365 B` / `19,866` | `334 / 356` | `729 B` / `18,187`* | `361 / 385` |
| **Zero-Copy `w16_320`** | 16 | 32 | 320 | `528 B` | 160 | `7,666.86` | `1,304 B` / `17,856` | **`367 / 391`** | `729 B` / `16,237` | **`399 / 425`** |
| `w16_344` | 16 | 32 | 344 | `528 B` | 136 | `246,569.22` | `1,304 B` / `17,537` | `373 / 398` | `729 B` / `15,937` | `405 / 432` |
| **`w16_352`** | 16 | 32 | 352 | `528 B` | 128 | `1,005,639.90` | `1,304 B` / `17,431` | `375 / 400` | `729 B` / `15,837` | **`407 / 435`** |
| `w8_205` | 8 | 43 | 205 | `704 B` | 96 | `30,698.39` | `1,688 B` / `17,960` | `365 / 389` | `905 B` / `15,921` | `405 / 433` |
| `w4_128` | 4 | 64 | 128 | `1,040 B` | 64 | `14,670.37` | `1,819 B` / `17,739` | `369 / 394` | `1,241 B` / `16,088` | `402 / 429` |
| **`w32_570`** | 32 | 26 | 570 | **`432 B`** | 236 | `76,557.76` | `1,353 B` / `19,187` (`1,207 B` compact AST) | `344 / 367` | `633 B` / `17,227` | `379 / 404` |

\* The Wave 4 baseline Inline block cost is `18,187` on the Wave 5 single fixture vs the `18,188` maximum in the Wave 4 pool log; both yield `361 / 385` tx/blk.

`w16_352` Inline reaches `86.6%` of the `470` classical P2PK tx/blk at the cost of about `1.0M` expected signer trials (an offline-grind budget, see `Split-R*` in [WALLET-INTEGRATION-SLHDSA.md Section 8.1](WALLET-INTEGRATION-SLHDSA.md#81-hardware-wallet--4-kb-ram-split-r-hostdevice-protocol)); `w32_570` gives the smallest signature (`432 B`) and a `1,207 B` compact-AST P2MR wire. Every profile keeps `n = 16` chain nodes, so all are NIST Category 1, not Category 5.
- **`W_v2-C` consolidation dominance:** a hardened HD box (`120 B` tree / `163 B` resting, `0 B` EC key at rest, `62` block cost units per HD script) sweeps `M_max_1M = 374` inputs at `27,206 B` or `M_max_4.9M = 1,404` at `98,277 B` (`70.0 B/UTXO`). At the default `500,000` reserve, classical 40-in P2PK assembles `2,360` UTXOs/blk; `W_v2-C` assembles `2,520` (`M=40`, Zero-Copy anchor; plain `M=40` without the anchor ties classical at `2,360`), `2,800` (`M=200`, Zero-Copy anchor; `+18.6%` vs classical 40-in, but only `+7.7%` vs a modeled `M=200` classical `2,600`) and `2,808` (`M=1,404`, requires the `4,900,000` cost policy), a `2,520-2,808` band. At zero reserve the same rows reach `2,720-3,000` (`2,720` at `M=40`, `3,000` at `M=200`) against classical `2,520`. Both bands exceed classical 40-in consolidation while the joint sweep still links the spent inputs on chain.
- **Updated Lean `4.24.0` Zero-Copy P2MR `0xBA` parity cutoff:** [`formal/Wave5Theorems.lean`](../formal/Wave5Theorems.lean) (`zeroCopyFallbackParity`, `zeroCopyStrictLoss`) proves that with `1,304 B` / `17,856` Zero-Copy fast spends (`367` tx/blk maximum) the large `8,106 B` `0xBA` fallback matches the compact `3,020 B` / `3,004 B` fallbacks exactly up to **`116/366 = 58/183 = 31.69%`** fallback share; at `117` fallbacks the maxima first differ (`364` vs `366` tx/blk) and never return to parity. The result rests on two explicit parity assumptions: (a) equal per-tx verification cost (`18,036` block cost units) for the `8,106 B`, `3,020 B` and `3,004 B` fallbacks, and (b) the native `0xBA` soft-fork fallback, excluding the zero-fork Leaf 1 (`9,499 B`, `~81k-82k` block cost units). Lean checks counting and block-budget arithmetic only; it does not prove any EUF-CMA or QROM bound.
