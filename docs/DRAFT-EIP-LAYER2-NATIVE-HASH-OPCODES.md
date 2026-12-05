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

Adding a single native ErgoTree `v4` boolean verification opcode `verifySlhDsaSha2_128s(pk, msg, sig)` collapses the resting ErgoTree to **`47 B`** (no off-chain AST backup required), cuts projected `1in/2out` Mainnet node cost from `34,207-36,795` to **`15,508` (`0.194%` of an 8M block)**, and eliminates stateful leaf-reuse failure modes entirely.

---

## 2. Opcode & ErgoScript Surface

### 2.1 Wire Encoding & Strict Version Gating

- **OpCode:** `0xBA` (`LastConstantCode + 74` = `0x70 + 74` = `186`).
  - Explicitly non-overlapping with EIP-0045 (`0xB9` = `LastConstantCode + 73`).
- **AST Node:** `VerifySlhDsaSha2_128s(pk: Value[SByteArray.type], msg: Value[SByteArray.type], sig: Value[SByteArray.type]) extends NotReadyValueBoolean`
- **Serialization (`VerifySlhDsaSha2_128sSerializer`):**
  - Wire format: `0xBA || ValueSerializer(pk) || ValueSerializer(msg) || ValueSerializer(sig)`.
  - Deserialization gate: `ValueSerializer.getSerializer` MUST admit `0xBA` **only** when `VersionContext.current.isV4OrLaterErgoTreeVersion` (`ergoTreeVersion >= 4`). Any `ErgoTree` of version `0..3` carrying `0xBA` MUST fail closed with `ValidationException(InvalidOpCode)`.
- **Runtime Evaluation Gate:**
  - `VerifySlhDsaSha2_128s.eval` MUST verify both `VersionContext.current.isV4OrLaterErgoTreeVersion` and `VersionContext.current.isV7PqActivated` (`activatedVersion >= 4`), failing closed otherwise.
- **ErgoScript Predef Signature:**
  ```scala
  verifySlhDsaSha2_128s(pk: Coll[Byte], msg: Coll[Byte], sig: Coll[Byte]): Boolean
  ```
- **Minimal Stateless Custody Script (`47 B` compiled `ErgoTree v4`):**
  ```scala
  {
    sigmaProp(verifySlhDsaSha2_128s(pk, SELF.id, getVar[Coll[Byte]](0).get))
  }
  ```
  (Production wallets typically sign a domain-separated `outputsDigest` or `blake2b256(SELF.id ++ outputsDigest)` rather than bare `SELF.id` so the signature commits to all transaction outputs, matching Layer 0 `ERGO_PQ_VAULT_OUTS_V2` semantics.)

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
- Pure SHA-256 implementation without external JCA/BouncyCastle provider quirks guarantees identical consensus behavior across JVM, Scala.js, and `sigma-rust`.

---

## 4. Calibrated Cost Model & Prototype Measurements

### 4.1 Cost Formula & Anti-DoS Symmetry

Calibrated against existing `CalcSha256` (`PerItemCost(baseCost = 80, perChunkCost = 8, chunkSize = 64)` in JIT units, where `10 JIT units = 1 block cost unit`) and the measured ~`2,175-2,190` SHA-256 compression calls required to verify a `7,856 B` `SLH-DSA-SHA2-128s` signature:

```scala
PerItemCost(
  baseCost     = JitCost(25000), // 2,500 block cost units
  perChunkCost = JitCost(8),     // +0.8 block cost per 64 B message chunk
  chunkSize    = 64
)
```

- **Why symmetric costing is mandatory:** Charging `PerItemCost` via `addSeqCost` **before** checking `pk.length == 32 && sig.length == 7856` guarantees that malformed witnesses and 1-bit forgeries consume the exact same cost budget as valid signatures. Attackers cannot flood nodes with cheap-to-craft invalid witnesses.
- **Lazy branch quarantine:** Because `VerifySlhDsaSha2_128s` is a normal `ErgoTree` expression node, placing it inside an untaken `if (cond) ... else ...` branch executes neither verification nor the `2,500` block cost charge (measured `lazyCost = 2`).

### 4.2 Exact Measured Results (Local `sigmastate-interpreter` v4 Prototype & Pure-JVM Benchmark)

Verified end-to-end on a local `sigma-state 6.0.7`-based `v4` prototype (`VerifySlhDsaSha2_128sSpecification`, `2/2` passing) and `NativePqAndCanarySpec` (`NativePqBenchmarks.scala`):

| Metric | Layer 0 Inline `L5-256` (Zero-Fork) | Layer 0 `64 B` Stub-Tree (Zero-Fork, Mainnet `#1,931,687`) | Layer 2 Native `0xBA` (`SLH-DSA-SHA2-128s`, `ErgoTree v4`) | Optional Companion `SHRINCS` (Stateful `q=0` / Fallback) |
| :--- | :---: | :---: | :---: | :---: |
| **Soft Fork Required** | None (live today) | None (live today) | Yes (`ErgoTree v4`) | Yes (`ErgoTree v4+`) |
| **Resting `ErgoTree` Size** | `1,464 B` | `64 B` (+ `1,206-1,214 B` off-chain AST) | **`47 B`** (no off-chain AST) | `~47-80 B` |
| **Signature / Witness Size** | `2,508 B` (`depth = 10`) | `2,508 B` + `1,214 B` AST | **`7,856 B`** (stateless) | **`324 B`** (`q=0`) / `~5,800 B` (fallback) |
| **Stateful Leaf Management** | Required (`R4` / AVL) | Required (`R4` / AVL) | **None (100% stateless)** | Stateful happy path + stateless fallback |
| **Script Block Cost (Valid)** | `20,804` | `23,392` | **`2,505`** | `~350` (est. `q=0`) / `~2,500` (fallback) |
| **Script Cost (Forgery / Malformed)** | `20,804` (symmetric) | `23,392` (symmetric) | **`2,505` / `2,505`** (symmetric) | Symmetric per mode |
| **Untaken Lazy `if` Branch Cost** | N/A | N/A | **`2`** | `~2` |
| **Projected Mainnet `1in/2out` Node Cost** | `34,207` (`0.428%`) | `36,795` (`0.460%`) | **`15,508` (`0.194%`)** | `~13,353` (`0.167%`) |
| **Pure-JVM Verify Latency (Warmed)** | N/A | N/A | **`262-365 us`** (`2,175` SHA-256) | **`45-53 us`** (`261` hashes) / `297-338 us` (`2,150`) |
| **1.27 MB Block Capacity** | `~233` tx/blk (cost-bound) | `~217` tx/blk (cost-bound) | **`~156` tx/blk** (size-bound, **`~57 ms`** CPU) | **`~500` tx/blk** (`q=0`) / `~210` (fallback) |

---

## 5. Complementary Role of `SHRINCS` (Optional Opcode `0xBB`)

`SLH-DSA-SHA2-128s` (`0xBA`) solves the primary engineering requirement: a **standardized, NIST FIPS 205, 100% stateless** post-quantum signature scheme with `47 B` on-chain scripts and `< 60 ms` worst-case full-block verification CPU on JVM.

Its sole trade-off is wire size (`7,856 B` per signature -> `~156` tx/block under Ergo's current `1,271,009 B` `maxBlockSize`). **SHRINCS** (a compact stateful-first WOTS+/XMSS tree paired with a stateless SLH-DSA fallback under one `32 B` public key) offers a compelling optional companion (`0xBB` or versioned scheme selector):
- Normal stateful spends drop to **`324 B`** (`24x` smaller) and **`45-53 us`** (`~500` tx/block).
- Restoring a wallet from seed without state falls back safely to the stateless branch (`~5.8 KB`, `~300 us`) without bricking funds.

Because `0xBA` (`SLH-DSA-SHA2-128s`) is already NIST-finalized (FIPS 205) whereas `SHRINCS` is still evolving in standardization, shipping `0xBA` cleanly without blocking on `SHRINCS` follows the **decoupled-layers** rule of RFC `#5447`.

---

## 6. Open Questions & Pre-Activation Requirements for Core Review

Before proposing any upstream `sigmastate-interpreter` or `ergo` PR, core maintainers and reviewers should settle:

1. **Hash Function Choice (`SHA-256` vs `Blake2b-256`):** FIPS 205 specifies `SLH-DSA-SHA2-128s` (hardware/library ecosystem compatibility, `#5385` Rule B Scheme 2) and `SLH-DSA-SHAKE-128s`, not Blake2b. Staying on standard `SLH-DSA-SHA2-128s` ensures immediate compatibility with Ledger/HSM/audit test vectors (NIST ACVP) at zero extra protocol complexity.
2. **Exact Cost Constant Calibration Across Reference Hardware:** Re-benchmark `VerifySlhDsaSha2_128s` on low-power ARM/x86 reference node hardware (JVM + `sigma-rust`) alongside `CalcSha256` and `Autolykos` `powHit` to lock the final `baseCost` (currently prototyped at `25,000` JIT = `2,500` block units).
3. **Differential `sigma-rust` + JVM + Scala.js Conformance:** Require 100% byte-for-byte parity across NIST FIPS 205 ACVP test vectors, malformed-length fuzzing, `v0..v3` rejection tests, and `v4` serialization round-trips in both `sigmastate-interpreter` (JVM/JS) and `sigma-rust`.
4. **Rule B Continuity:** Confirm that Scheme `2` (`expand(leaf(0, 2, 0, 0), "slh-dsa-sha2-128s", 48)`) in `DRAFT-EIP-RULE-B-KEY-DERIVATION.md` maps directly to `verifySlhDsaSha2_128s` keys with zero seed migration required for wallets that adopt Rule B early.
5. **Pre-Audit Disclaimer:** This document and the local `0xBA` prototype are research specifications for community review. They are NOT activated on Ergo Mainnet or Testnet and have NOT undergone an external consensus audit.
