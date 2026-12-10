# SHRINCS on Ergo: Reference Implementations, Cross-Language Conformance, and `ErgoTree v4` Benchmark Dossier

- **Status:** Technical Feasibility, Reference Implementation, & Empirical Benchmark Dossier (companion to [Layer 2 Native Hash Opcodes](DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md), [EIP-0055 (`ergoplatform/eips#112`)](https://github.com/ergoplatform/eips/pull/112), and [Turnstile Proof-of-Seed-Knowledge Design](TURNSTILE-PROOF-OF-SEED-STARK-DESIGN.md))
- **Author:** A. Shannon
- **Pinned Upstream Specification:** [`SHRINCS/shrincs-bip`](https://github.com/SHRINCS/shrincs-bip) commit `1daa02efcd40a528038b69abf6551e91ee20fb54` (dual-licensed `CC0-1.0 OR MIT`)
- **Executable Reference & Tests in This Repository:** [`src/main/scala/ergo/quantum/ShrincsSha256.scala`](../src/main/scala/ergo/quantum/ShrincsSha256.scala) and [`src/test/scala/ergo/quantum/ShrincsSha256Spec.scala`](../src/test/scala/ergo/quantum/ShrincsSha256Spec.scala)
- **Scope Boundary:** This dossier evaluates **SHRINCS** (*Shrunken SPHINCS*, hash-only stateful FXMSS + stateless `2^40`-budget SLH-DSA fallback over SHA-256) as a candidate native `ErgoTree v4+` post-quantum signature opcode (e.g., `0xBB`) alongside standardized NIST FIPS 205 `SLH-DSA-SHA2-128s` (`0xBA`). It is **not** activated on Ergo Mainnet or Testnet, and upstream SHRINCS standardization and formal security-proof completion (`SHRINCS/Security-Analysis`) remain in progress.

---

## 1. Executive Summary

Evaluating `SHRINCS` (`1daa02ef`) directly against Ergo's consensus parameters (`maxBlockSize = 1,271,009 B`, `maxBlockCost = 8,001,091`, `storageFeeFactor = 1,250,000` nanoERG/B) and our existing Layer 2 `0xBA` (`SLH-DSA-SHA2-128s`) prototypes yields five concrete engineering findings:

1. **Zero New Hash Primitives Beyond SHA-256:** Like FIPS 205 `SLH-DSA-SHA2-128s`, SHRINCS relies solely on **SHA-256** (already native in Ergo consensus) with zero lattice, isogeny, or pairing assumptions. A single **`48 B`** composite public key (`pk_seed[16] || sl_root[16] || sf_root[16]`) accepts either a compact stateful FXMSS signature (**`548 B`** at `ctr = 0`, **`693 B`** constant for `BXMSS-10`, up to `4,619 B` max) or a stateless `2^40`-budget SLH-DSA fallback (**`5,777 B`**, `26.5%` smaller than `SLH-DSA-SHA2-128s`'s `7,856 B`).
2. **Three-Way Bit-Exact Conformance Verified (`0` Discrepancies):** Independent Scala/JVM (`ShrincsSha256.scala`, `JvmMessageDigest` + `PureScalaMidstate`) and `#![no_std]` / `#![forbid(unsafe_code)]` Rust (`sha2` + `PureRust`) implementations match upstream Python `SHRINCS/shrincs-bip@1daa02ef` bit-for-bit, reproducing both committed upstream CSV fingerprints (`keygen.csv` `bb95274a...` and `signatures_valid.csv` `d63891b6...`), **`1,354`** strictly distinct Rust conformance cases, and **`229 + 39`** cross-language parity vectors + **`39/39`** exact post-midstate compression counts + **`160`** deterministic single-bit mutations with **`0` discrepancies**.
3. **3.08x to 3.72x Higher Projected Block Throughput Than `SLH-DSA-SHA2-128s`:** Adding `+16 B` for the `48 B` PK grows the output-binding `ErgoTree v4` custody script from `104 B` to **`120 B`** (`160 B` resting box, `0.20000 ERG` 4-year rent exposure vs `0.18000 ERG`). Under **Option A (Symmetric `36,000` JIT / `3,600` block units**, conservatively rounded up from `50,000 * 2,792 / 3,893 = 35,859`), stateful `UXMSS ctr=0 (548 B)` and `BXMSS-10 (693 B)` reach **`480` token-free / `469` 1-NFT tx/block** (`3.08x` `SLH-DSA`'s size-bound `156` tx/block), while stateless fallback (`5,777 B`) reaches **`210` tx/block** (`+34.6%`). Under **Option B (Two-Tier `7,500` JIT stateful / `36,000` JIT stateless)**, stateful spends reach **`580` token-free / `564` 1-NFT tx/block** (`3.72x` `SLH-DSA`), bounded by Ergo's fixed `13,003` per-tx cost floor.
4. **Dramatically Faster Verification + Same JVM Midstate Auto-Selection Pattern:** On a single uncontended x86-64 host (`opt-level = 3, lto = true` Rust `sha2`), stateful `UXMSS ctr=0` verifies in **`11.13 us`** and `BXMSS-10` in **`11.38 us`** (`15.1x` and `14.8x` faster than `sigma-rust` `SLH-DSA-SHA2-128s` worst-case `168.58 us`), and even synthetic stateless worst-case (`2,792` compressions) verifies in **`120.96 us`** (`1.39x` faster). On x86-64 OpenJDK 17 (`Scala 2.13.16`), `JvmMessageDigest` leads with SHA-NI ON (`29.47 us` `ctr=0`, `34.81 us` `BXMSS-10`, `178.99 us` typical stateless), while `PureScalaMidstate` beats `JvmMessageDigest` by **`1.86x-2.12x`** when `-XX:-UseSHA256Intrinsics` is active (`85.37` vs `161.83 us` `ctr=0`; `402.80` vs `853.54 us` stateless) - confirming that Layer 2 `0xBA`'s dual-backend JVM auto-selection pattern transfers directly to SHRINCS.
5. **Natural Fit for Ergo `EIP-0003` Address Reuse (`BXMSS` + `EIP-0055` Rule 3):** Unlike Bitcoin wallets that rotate internal change addresses on every spend, Ergo wallets following [EIP-0003](https://github.com/ergoplatform/eips/blob/master/eip-0003.md) omit the internal `change = 1` chain and frequently reuse receiving addresses. SHRINCS's verifier-agnostic **FXMSS** tree allows Ergo wallets to choose **`BXMSS-10`** (`693 B` constant for `1,024` spends) for reused addresses and **`UXMSS`** (`548 B` initial spend) for single-use boxes under the **exact same verifier opcode**, while falling back cleanly to stateless **`5,777 B`** signing whenever wallet state is lost or restored from seed.

---

## 2. Cryptographic Specification (`SHRINCS/shrincs-bip@1daa02ef`)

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
| **Scala Isolated Gate & Audit Regression Checks** | `ShrincsSha256Spec` (`4/4` tests, `0` warnings) | Isolates pre-hash rejection on `ctx.length == 256` and `leaf_index >= 2^leaf_depth` (`initPkSeedCalls == 0`), isolates the WOTS+C `sum == 240` security gate (`tweakHGrindCalls == 1`, `tweakF/H/Tl == 0`) with a positive-control `sum == 240` counter walking `240` `F` calls before root mismatch, and rejects `CountingBackend(null)` |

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

- **`SLH-DSA-SHA2-128s` (`0xBA`) vs. `SHRINCS` (`0xBB`):** `SLH-DSA-SHA2-128s` is already a finalized **NIST FIPS 205** standard with zero state-management risk (`156` tx/block). `SHRINCS` unlocks **`3.08x-3.72x` higher throughput** (`480-580` tx/block stateful, `210` stateless) using only SHA-256, at the cost of stateful-signing discipline and pre-standardization maturity. Shipping `0xBA` as the standardized stateless baseline (or co-designing `0xBB` once SHRINCS's security proof freezes) preserves the decoupled-layers architecture without blocking Ergo's PQ roadmap.
- **NIST Round 2 Watch (e.g., FAEST):** Symmetric VOLE-in-the-Head signatures such as **FAEST** (`32 B` PK, `~4,506 B` `FAEST-128s` / `~3,906 B` `EM-128s` stateless signature over AES + SHAKE) remain in NIST Round 2 (no finalized FIPS/CFRG standard yet, PQ-SNARK aggregation unbenchmarked, and requiring AES + SHAKE + `GF(2^128)` consensus code beyond SHA-256). Because `EIP-0055` leaves `schemeId` slots `5..99` open, any future NIST Round 2 winner or STARK-aggregated signature scheme can plug into `ErgoTree v4+` cleanly without redesigning wallet derivation.

### Pre-Activation Release Gates Required Before Any Mainnet Proposal

1. **Upstream Formal Security Proof & Spec Freeze:** Monitor completion of [`SHRINCS/Security-Analysis`](https://github.com/SHRINCS/Security-Analysis) and freeze of `SHRINCS/shrincs-bip` parameter/wire encoding before allocating a permanent consensus opcode (`0xBB`) or freezing `EIP-0055` slot `4`.
2. **Physical ARM64 / Non-SHA-NI Node Calibration:** Benchmark `ShrincsSha256` (JVM auto-selection) and Rust `shrincs-ergo-proto` on physical low-power ARM64 and non-SHA-NI reference hardware across all `509`- and `2,792`-compression ceilings before locking Option A (`36,000` JIT) vs. Option B (`7,500`/`36,000` JIT).
3. **Full `sigmastate-interpreter` + `sigma-rust` Integration & `ergo-6.0.8.jar` Soft-Fork Replay:** Replicate the Layer 2 `0xBA` soft-fork proof bar (`#1002 ChangedRule`, Pass-1/Pass-2 frame isolation, non-minimal VLQ parity, multi-output call-depth parity, live multi-node Testnet/DevNet activation, and independent external human cryptographic & consensus audit).
