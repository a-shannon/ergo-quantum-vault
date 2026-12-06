# Draft Specification: Layer 2 Native Hash-Based Signature Opcodes (`ErgoTree v4`, Opcode `0xBA`)

- **Status:** Strawman Technical Specification & Local Prototype Benchmarks (companion to ErgoForum RFC `#5447` and `#5385`)
- **Category:** Consensus Soft Fork (`ErgoTree` Version `4` / Sigma v7+ Interpreter Extension)
- **Opcode Allocation:** `0xBA` (`OpCodes.newOpCode(74)`) for `verifySlhDsaSha2_128s`, explicitly preserving `0xB9` (`newOpCode(73)`) for EIP-0045 (native STARK verification)
- **Prerequisite:** Zero dependency on Layer 0 (works today) or Layer 1 (dormant break-glass); independent from Layer 3 (privacy/ZK proofs)

---

## 1. Motivation & Design Goal

Zero-fork Sigma v6 hash vaults (Layer 0, proven live on Ergo Mainnet Block `#1,931,687` at `64 B` Stub-Tree / `36,795-41,727` node cost) give Ergo users immediate post-quantum custody today, but carry three structural ceilings inherent to emulating hash-based signatures inside ErgoScript loops:

1. **Stateful Leaf Management:** WOTS+ / XMSS requires durable local leaf-index reservation (`R4` / `AvlTree` nullifiers) and careful backup discipline; accidental pre-confirmation double-signing compromises a one-time leaf.
2. **Script Cost & Off-Chain AST Overhead:** Inline `L5-256` XMSS takes `1,464 B` on chain (`1.97125 ERG` 4-year rent exposure); the `64 B` `executeFromVar[SigmaProp](7)` stub cuts resting rent by `-88.78%` (`0.22125 ERG`), but requires every owner and watchtower to back up and hash-verify the `1,206-1,214 B` standalone verifier AST off chain.
3. **Standardization & Hardware Signer Ergonomics:** NIST FIPS 205 (`SLH-DSA`, standardized stateless SPHINCS+) is implemented across mainstream cryptographic libraries and hardware security modules, enabling **100% stateless** post-quantum signatures with zero leaf-state synchronization.

Adding a single native ErgoTree `v4` boolean verification opcode `verifySlhDsaSha2_128s(pk, msg, sig)` yields a **`104 B`** production output-binding custody script (no off-chain AST backup required; bare `SELF.id` micro-benchmark is `47 B` and unsafe for custody), cuts projected `1in/2out` Mainnet node cost from `34,207-36,795` to **`15,536` (`0.194%` of an 8M block)**, and eliminates stateful leaf-reuse failure modes entirely.

---

## 2. Opcode & ErgoScript Surface

### 2.1 Wire Encoding & Strict Version Gating

- **OpCode:** `0xBA` (`LastConstantCode + 74` = `0x70 + 74` = `186`).
  - Explicitly non-overlapping with EIP-0045 (`0xB9` = `LastConstantCode + 73`).
- **AST Node:** `VerifySlhDsaSha2_128s(pk: Value[SByteArray.type], msg: Value[SByteArray.type], sig: Value[SByteArray.type]) extends NotReadyValueBoolean`
- **Serialization (`VerifySlhDsaSha2_128sSerializer`):**
  - Wire format: `0xBA || ValueSerializer(pk) || ValueSerializer(msg) || ValueSerializer(sig)`.
  - Deserialization gate: `ValueSerializer.getSerializer` MUST admit `0xBA` **only** when `VersionContext.current.isV4OrLaterErgoTreeVersion` (`ergoTreeVersion >= 4`). For tree versions `0..3`, expression decoding MUST signal `ValidationException(InvalidOpCode)`. Full-tree decoding (`ErgoTreeSerializer`) follows existing framing and may retain the error in an `UnparsedErgoTree`; before activation, end-to-end rejection MUST be verified under the intended node validation settings.
- **Runtime Evaluation Gate:**
  - `VerifySlhDsaSha2_128s.eval` MUST verify both `VersionContext.current.isV4OrLaterErgoTreeVersion` and `VersionContext.current.isV7PqActivated` (`activatedVersion >= 4`), failing closed otherwise.
- **ErgoScript Predef Signature:**
  ```scala
  verifySlhDsaSha2_128s(pk: Coll[Byte], msg: Coll[Byte], sig: Coll[Byte]): Boolean
  ```
- **Production Stateless Custody Script (`104 B` compiled `ErgoTree v4`, output-binding):**
  ```scala
  {
    val outputsDigest = OUTPUTS.fold(outputsInitSeed, { (acc: Coll[Byte], b: Box) =>
      blake2b256(acc ++ b.bytesWithoutRef)
    })
    val msg = blake2b256(SELF.id ++ outputsDigest)
    sigmaProp(verifySlhDsaSha2_128s(pk, msg, getVar[Coll[Byte]](0).get))
  }
  ```
  where `outputsInitSeed = blake2b256("ERGO_PQ_VAULT_OUTS_V2")` matches Layer 0 output-binding semantics. Modifying any output value by 1 nanoERG, changing a recipient script, or altering any register changes `outputsDigest` and causes verification to fail closed with `FalseProp`. The valid, 1-nanoERG-tamper, and `R4`-tamper cases each cost `2,533` on the `104 B` fixture; other serialized output lengths can change total digest-fold cost.
  - **Authorization Scope Note:** `SELF.id ++ outputsDigest` binds the spent box ID plus all ordered output values, scripts, tokens, creation heights, and registers `R4..R9`. It does **not** bind co-inputs, `dataInputs`, context extensions, or a network-ID discriminator (a defensible single-box payment policy when wallets display that scope; full-transaction or cross-network-isolated authorization requires a versioned, network-separated preimage with explicit exclusion of its own signature slot).
- **Security Warning on Bare `SELF.id` Micro-Benchmark (`47 B`):**
  - A minimal opcode-gating test script `{ sigmaProp(verifySlhDsaSha2_128s(pk, SELF.id, getVar[Coll[Byte]](0).get)) }` compiles to `47 B` (`ErgoTree v4`), but verifies only the input box ID and does **not** bind recipients, amounts, tokens, or custody registers. It is **UNSAFE FOR CUSTODY** (a mempool observer can reuse the revealed signature to redirect all outputs) and MUST be **excluded** from any Layer 1 destination allowlist. Only output-binding custody scripts (such as the `104 B` script above) qualify for custody.

---

## 3. Cryptographic Specification (`SLH-DSA-SHA2-128s`, FIPS 205)

| Parameter | Value | Description |
| :--- | :---: | :--- |
| Standard | **NIST FIPS 205** | `SLH-DSA-SHA2-128s` (pure mode, empty context `ctx = ""`, `M' = 0x00 || 0x00 || msg`) |
| Hash Primitive | **SHA-256** | Pure SHA-256 + MGF1-SHA-256 + truncated `16 B` (`n = 16`) tweakable `T_l` / `H` / `F` |
| Parameters | `n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, w = 16, m = 30` | Standard Category-1 `128s` small-signature profile |
| Public Key (`pk`) | **`32 B`** | `PK.seed (16 B) || PK.root (16 B)` |
| Signature (`sig`) | **`7,856 B`** | `R (16 B) || FORS (2,912 B) || 7 x HT-XMSS (4,928 B)` |
| Rule B Derivation | **Scheme `2` (`#5385`)** | `seed48 = expand(leaf(0, 2, 0, 0), "slh-dsa-sha2-128s", 48)` |
| Reference Vector (`#5385`) | `pk = f8739c94ad3953a3f21d4760a2a7d3e1d9afa52fcb69614b9f6b7979fc227c69` | Reproduced byte-for-byte across `NativePqBenchmarks.scala` and the `sigmastate` v4 prototype |

### Fail-Closed Input Validation
- If `pk.length != 32` or `sig.length != 7856`, `verifySlhDsaSha2_128s` MUST return `false` (never throw an uncosted exception) **after** charging the full symmetric operation cost.
- Pure SHA-256 implementation without external JCA/BouncyCastle provider quirks targets deterministic consensus behavior across JVM, Scala.js, and a future `sigma-rust` implementation (full cross-runtime parity MUST be proven against NIST FIPS 205 ACVP test vectors before any consensus activation).

---

## 4. Provisional Cost Model & Prototype Measurements

### 4.1 Cost Formula & Anti-DoS Symmetry

Provisional cost constant for the local prototype (`10 JIT units = 1 block cost unit`), set in the same order of magnitude as Schnorr's `3,400` JIT check (roughly `8x` below linear `CalcSha256` per-invocation parity for the measured `~2,175` SHA-256 calls in `SLH-DSA-SHA2-128s`, pending low-power ARM64 calibration):

```scala
PerItemCost(
  baseCost     = JitCost(25000), // 2,500 block cost units (provisional; 50,000 JIT also evaluated below)
  perChunkCost = JitCost(8),     // +0.8 block cost per 64 B message chunk
  chunkSize    = 64
)
```

- **Why symmetric costing is mandatory:** Charging `PerItemCost` via `addSeqCost` **before** checking `pk.length == 32 && sig.length == 7856` guarantees that malformed witnesses and 1-bit forgeries consume the exact same cost budget as valid signatures. Attackers cannot flood nodes with cheap-to-craft invalid witnesses.
- **Lazy branch quarantine:** Because `VerifySlhDsaSha2_128s` is a normal `ErgoTree` expression node, placing it inside an untaken `if (cond) ... else ...` branch executes neither verification nor the `2,500` block cost charge (measured `lazyCost = 2`).

### 4.2 Measured Prototype Results & Projections

Measured on a local `sigma-state 6.0.7`-based `v4` prototype (`VerifySlhDsaSha2_128sSpecification`, `3/3` passing at commit `f845fa8c`) and `NativePqAndCanarySpec` (`NativePqBenchmarks.scala`, `ShrincsSha256Model`). All Mainnet `1in/2out` totals and block capacities below are **projections**, not live Mainnet measurements:

| Metric | Layer 0 Inline `L5-256` (Zero-Fork) | Layer 0 `64 B` Stub-Tree (Zero-Fork, Mainnet `#1,931,687`) | Layer 2 Native `0xBA` Custody (`SLH-DSA-SHA2-128s`, `ErgoTree v4`) | Optional Companion `SHRINCS` (`ShrincsSha256Model`) |
| :--- | :---: | :---: | :---: | :---: |
| **Soft Fork Required** | None (live today) | None (live today) | Yes (`ErgoTree v4`) | Yes (`ErgoTree v4+`) |
| **Public Key Size** | `32 B` (`R5` Merkle root) | `32 B` (`R5` Merkle root) | **`32 B`** (`PK.seed \|\| PK.root`) | **`48 B`** composite (`32 B` SLH + `16 B` XMSS) |
| **Resting `ErgoTree` Size** | `1,464 B` | `64 B` (+ `1,206-1,214 B` off-chain AST) | **`104 B`** output-binding (`47 B` unsafe `SELF.id` micro-bench only) | `~120-160 B` output-binding (est.) |
| **Signature / Witness Size** | `2,496 B` raw (`2,508 B` ext, `depth = 10`) | `2,496 B` raw (`2,508 B` ext) + `1,214 B` AST | **`7,856 B`** (stateless) | **`548 B`** (`q=0` min) / `4,619 B` (deep) / **`5,777 B`** (fallback) |
| **Stateful Leaf Management** | Required (`R4` / AVL) | Required (`R4` / AVL) | **None (100% stateless)** | Stateful happy path + stateless fallback |
| **Script Block Cost (Valid)** | `20,804` | `23,392` | **`2,533`** (`104 B` custody fixture; `2,505` on `87 B` fixed-msg fixture) | `~380` (est. `q=0`) / `~2,533` (fallback) |
| **Script Cost (Tamper / Forgery / Malformed)** | `20,804` (symmetric) | `23,392` (symmetric) | **`2,533`** (1-nanoERG & `R4` tamper on `104 B`); **`2,505`** (forged/malformed on `87 B`) | Symmetric per mode |
| **Untaken Lazy `if` Branch Cost** | N/A | N/A | **`2`** | `~2` |
| **Projected Mainnet `1in/2out` Node Cost** | `34,207` (`0.428%`) | `36,795` (`0.460%`) | **`15,536` (`0.194%`)** (projection) | `~13,383` (`0.167%`, est.) |
| **Observed JVM Verify Latency** | N/A | N/A | **`262-365 us`** warmed (`1,646 us` in one retained run; `~2,175` SHA-256 calls, not raw blocks; ARM64 unmeasured) | Selected warmed runs: **`45-53 us`** (`261` calls) / **`297-338 us`** (`2,150` calls); retained run: **`195 us`** / **`1,567 us`** |
| **Projected `1-sig/tx` Block (`1.27 MB`)** | `~233` tx/blk (cost-bound) | `~217` tx/blk (cost-bound) | **`~156` tx/blk** (size-bound, projection) | **`~597` tx/blk** at `13,383` cost/tx (or **`~500`** at the benchmark's `16,000` assumption) / `~210` (fallback) |
| **Adversarial Cost-Only Eval Ceiling (`8M` block)** | Cost-bound (`8M` budget) | Cost-bound (`8M` budget) | **`~3,200` calls/blk** at `25k` JIT (**`~1,600`** at `50k` JIT; ARM64 CPU ceiling unmeasured) | Needs matching cost calibration |

> **Worst-Case Block CPU Calibration Note:** Because `verifySlhDsaSha2_128s` is a general boolean opcode, a hostile script can reuse a single `7,856 B` witness across repeated calls inside one transaction rather than paying `7,856 B` wire size per call. At `baseCost = 25,000` JIT (`2,500` block cost units), an `8,000,000` cost-only ceiling admits up to `~3,200` evaluations per block (falling to `~1,600` at `50,000` JIT, before other transaction charges). Observed single-threaded x86 JVM runs span `262-365 us` warmed up to `1,646 us` in a retained run, and low-power ARM64 boards without SHA extensions remain unmeasured. Final `baseCost` calibration MUST benchmark this repeated-evaluation attack on target low-power reference node hardware before any consensus freeze.

---

## 5. Complementary Role of `SHRINCS` (Optional Opcode `0xBB`)

`SLH-DSA-SHA2-128s` (`0xBA`) solves the primary engineering requirement: a **standardized, NIST FIPS 205, 100% stateless** post-quantum signature scheme with a **`104 B`** output-binding custody script.

Its sole trade-off is wire size (`7,856 B` per signature -> `~156` tx/block projected under Ergo's `1,271,009 B` `maxBlockSize`). **SHRINCS** (a compact stateful-first WOTS+C/XMSS tree paired with a stateless SLH-DSA fallback under one **`48 B`** composite public key, modeled in `ShrincsSha256Model`) offers a compelling optional companion (`0xBB` or versioned scheme selector):
- Minimal stateful spends (`q = 0`) drop to **`548 B`** (`~14.3x` smaller than `7,856 B`, with deeper stateful branches up to `4,619 B`); selected warmed hash-workload runs measured `45-53 us` (`261` SHA-256 calls), while the retained run measured `195 us`.
- Restoring a wallet from seed without state falls back safely to the stateless branch (**`5,777 B`**; selected warmed runs measured `297-338 us`, while the retained run measured `1,567 us`) without bricking funds.

Because `0xBA` (`SLH-DSA-SHA2-128s`) is already NIST-finalized (FIPS 205) whereas `SHRINCS` is still evolving in standardization, shipping `0xBA` cleanly without blocking on `SHRINCS` follows the **decoupled-layers** rule of RFC `#5447`.

---

## 6. Open Questions & Pre-Activation Requirements for Core Review

Before proposing any upstream `sigmastate-interpreter` or `ergo` PR, core maintainers and reviewers should settle:

1. **Hash Function Choice (`SHA-256` vs `Blake2b-256`):** FIPS 205 specifies `SLH-DSA-SHA2-128s` (hardware/library ecosystem compatibility, `#5385` Rule B Scheme 2) and `SLH-DSA-SHAKE-128s`, not Blake2b. Staying on standard `SLH-DSA-SHA2-128s` ensures immediate compatibility with Ledger/HSM/audit test vectors (NIST ACVP) at zero extra protocol complexity.
2. **Exact Cost Constant Calibration Across Reference Hardware:** Re-benchmark `VerifySlhDsaSha2_128s` on low-power ARM/x86 reference node hardware (JVM + `sigma-rust`) alongside `CalcSha256` and `Autolykos` `powHit` to lock the final `baseCost` (currently prototyped at `25,000` JIT = `2,500` block units).
3. **Differential `sigma-rust` + JVM + Scala.js Conformance:** Require 100% byte-for-byte parity across NIST FIPS 205 ACVP test vectors, malformed-length fuzzing, `v0..v3` rejection tests, and `v4` serialization round-trips in both `sigmastate-interpreter` (JVM/JS) and `sigma-rust`.
4. **Rule B Continuity:** Confirm that Scheme `2` (`expand(leaf(0, 2, 0, 0), "slh-dsa-sha2-128s", 48)`) in `DRAFT-EIP-RULE-B-KEY-DERIVATION.md` maps directly to `verifySlhDsaSha2_128s` keys with zero seed migration required for wallets that adopt Rule B early.
5. **Pre-Audit Disclaimer:** This document and the local `0xBA` prototype are research specifications for community review. They are NOT activated on Ergo Mainnet or Testnet and have NOT undergone an external consensus audit.
