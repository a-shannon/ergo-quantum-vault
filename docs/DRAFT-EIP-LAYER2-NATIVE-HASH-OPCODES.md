# Draft Specification: Layer 2 Native Hash-Based Signature Opcodes (`ErgoTree v4`, Opcode `0xBA`)

- **Status:** Strawman Technical Specification & Local Prototype Benchmarks (companion to ErgoForum RFC `#5447` and `#5385`)
- **Category:** Consensus Soft Fork (`ErgoTree` Version `4` / Sigma v7+ Interpreter Extension)
- **Opcode Allocation:** `0xBA` (`OpCodes.newOpCode(74)`) for `verifySlhDsaSha2_128s`, explicitly preserving `0xB9` (`newOpCode(73)`) for EIP-0045 (native STARK verification)
- **Prerequisite:** Zero dependency on Layer 0 (works today) or Layer 1 (dormant break-glass); independent from Layer 3 (privacy/ZK proofs)

---

## 1. Motivation & Design Goal

Zero-fork Sigma v6 hash vaults (Layer 0, proven live on Ergo Mainnet Block `#1,931,687` at `64 B` Stub-Tree / `36,795-41,727` node cost) give Ergo users immediate post-quantum custody today, but carry three structural ceilings inherent to emulating hash-based signatures inside ErgoScript loops:

1. **Stateful Leaf Management:** WOTS+ / XMSS requires durable local leaf-index reservation (`R4` / `AvlTree` nullifiers) and careful backup discipline; accidental pre-confirmation double-signing compromises a one-time leaf.
2. **Script Cost & Off-Chain AST Overhead:** Inline `L5-256` XMSS takes a `1,464 B` ErgoTree (`1,577 B` full resting box, `1.97125 ERG` 4-year rent exposure); the `64 B` `executeFromVar[SigmaProp](7)` stub shrinks the full resting box to `177 B` (`-88.78%` rent, `0.22125 ERG`), but requires every owner and watchtower to back up and hash-verify the `1,206-1,214 B` standalone verifier AST off chain.
3. **Standardization & Hardware Signer Ergonomics:** NIST FIPS 205 (`SLH-DSA`, standardized stateless SPHINCS+) is implemented across mainstream cryptographic libraries and hardware security modules, enabling **100% stateless** post-quantum signatures with zero leaf-state synchronization.

Adding a single native ErgoTree `v4` boolean verification opcode `verifySlhDsaSha2_128s(pk, msg, sig)` yields a **`104 B`** production output-binding custody script (no off-chain AST backup required; bare `SELF.id` micro-benchmark is `47 B` and unsafe for custody), cuts projected `1in/2out` Mainnet node cost from `34,207-36,795` to **`15,536` (`0.194%` of an 8M block)**, and eliminates stateful leaf-reuse failure modes entirely.

---

## 2. Opcode & ErgoScript Surface

### 2.1 Wire Encoding & Strict Version Gating

- **OpCode:** `0xBA` (`LastConstantCode + 74` = `0x70 + 74` = `186`).
  - Explicitly non-overlapping with EIP-0045 (`0xB9` = `LastConstantCode + 73`).
- **AST Node:** `VerifySlhDsaSha2_128s(pk: Value[SByteArray], msg: Value[SByteArray], sig: Value[SByteArray]) extends NotReadyValueBoolean`
- **Serialization (`VerifySlhDsaSha2_128sSerializer`) & Soft-Fork Boundary:**
  - Wire format: `0xBA || ValueSerializer(pk) || ValueSerializer(msg) || ValueSerializer(sig)`.
  - **Tree-level frame isolation for `0xBA`, zero-copy bounded views, fallback-inclusive budget, sound nested reuse, and forward soft-forkability:** When a framed `v4+` (`treeVersion >= 4 && sizeOpt.isDefined`) `ErgoTree` first encounters `0xBA` (during segregated constant parsing, including nested `Constant[SBox]` registers, or expression parsing), `ErgoTreeSerializer` performs a single on-demand tree-level restart over a **zero-copy `BoundedVLQReader` view** of the full declared body `[bodyPos, bodyPos + declaredSize)` (eliminating overlapping body-slice array copies on restart while final `ErgoTree` construction retains `v6.0.7`'s per-tree `propositionBytes` array), restoring `r.position = bodyPos`, `r.positionLimit = startPos + maxTreeSizeBytes`, `r.level = savedLevel`, `r.constantStore`, `r.wasDeserialize`, and `r.wasUsingBlockchainContext` on the restart path only (`ValDefTypeStore` is backed by a persistent immutable `Map` so tree-entry snapshot, rollback, and `subR` seeding share the saved map root in `O(1)` without copying across outputs sharing a reader, while transferring `subR`'s reads/writes back to `r.valDefTypeStore` so `ValDef` nodes defined before or after `0xBA` remain consistent). On the restart path, `ErgoTreeSerializer` checks `0 <= declaredSize <= r.remaining` (`CheckOpCodeVersion` `#1021`) and `bodyPos + declaredSize <= treePositionLimit` (`CheckPositionLimit` `#1014`, computing `frameEndL` and `numBytesL` in `Long`) before restarting and before that restarted frame's own opaque fallback copy (skipping that frame's fallback copy to propagate `#1014`/`#1021` out of that frame rather than copying an out-of-bounds frame or replacing `#1021` with a raw read failure, while an enclosing non-restarted frame retains legacy `UnparsedErgoTree` handling for ordinary frame-bound errors). For non-restarted inner fallbacks inside an isolated view (`r.inIsolatedRestart`), unreadable declared frames (`numBytesL < 0`, `numBytesL > Int.MaxValue`, or `frameEndL > availableEndL`) fail fast before charging the budget so `subR` maps them to `#1021` without poisoning `budgetExceeded`, while legacy readable negative-wrap `treeSize` values (`0 <= numBytesL <= headerSize - 1`) take the same fallback copy path on both Pass 1 and isolated Pass 2 so cached and uncached parses never diverge. Separately, a shared `FramedParseState` budget (`max(maxTreeSizeBytes * (maxTreeDepth + 1) * 2, 131072)`) debits restart parse work (`declaredSize`) and any readable opaque fallback copy executed on a restarted frame or inside an isolated restart (`restartedForVerifySlhDsa || r.inIsolatedRestart`) before `getBytes`, propagating exhaustion (`isRestartBudgetExceeded` under `CheckPositionLimit` `#1014`) through every enclosing frame (including `v0..v3` ancestors entered with `framedParseState == null`) without copying. To prevent exponential nested-restart amplification without leaking cross-boundary reads, depth, constant-store, context-flag, or identifier state, `FramedParseState` keys cached nested parses by `(absStartPos, maxTreeSizeBytes, checkType, resolvePlaceholdersToConstants, scriptVersion, level, maxTreeDepth, wasDeserialize, wasUsingBlockchainContext)`, caches a completed nested `ErgoTree` parse (`tree.root.isRight || restartedForVerifySlhDsa`) **only** when `r.level`, `constantStore` (identity and unread `ConstantStore.readCount`), `wasDeserialize`, and `wasUsingBlockchainContext` are unchanged across the call, and reuses a keyed entry **only** when `highWaterAbsPos` lies within the current reader's available frame and position limit and all recorded incoming present-or-absent `ValDefTypeStore` reads (`Option[SType]`) match (recording reads and replaying recorded `ValDefTypeStore` writes on hit; hit work is keyed lookup plus validation/replay of recorded `ValDef` entries, or constant-time when none are touched). In the prototype regression suite at depths `L = 5, 10, 20, 40, 60`, this achieves `restartedBodySliceCopies == 0`, `treeRestarts == L + 1`, `memoHits == L`, and `distinctRestartedParseBytes <= wire length` (measuring forward unique bytes read within each `BoundedVLQReader` view, excluding memoized skips and rereads below a view's high-water mark), while `ThreadLocal` diagnostics retain only an immutable `ParseStatsSnapshot` (zero `FramedParseState`/`memo` retention). Inside the isolated body parse (and in `VerifySlhDsaSha2_128sSerializer.parse`), **all existing `ValidationException`s (e.g., `#1001`, `#1002`, `#1014`, `#1016`, `#1017`, `#1018`, `#1020`, `#1021`) and `ReaderPositionLimitExceeded` (`#1014`) are preserved verbatim for forward soft-forkability**, whereas `BoundedVLQReader` frame-boundary underflow (`BufferUnderflowException`), other non-`ValidationException` parse/EOF/OOB failures, bad operand types (`pk/msg/sig != SByteArray`), and declared-vs-consumed frame-length mismatches (`subR.position != declaredSize`) map to dedicated rule `CheckOpCodeVersion` (`#1021`). Trees that never enter the restart path (`v0..v3`, framed `v4+` trees without `0xBA`, or trees failing before reaching `0xBA`) preserve exact `v6.0.7` `startPos + maxTreeSizeBytes` position-limit semantics (including 32-bit overflow to `#1014`), snapshot/restore order (`constantStore`, `wasDeserialize`, `wasUsingBlockchainContext`, and `r.level`), successful-parse offsets, and legacy fallback behavior, except that (i) restart-budget exhaustion (`isRestartBudgetExceeded`) propagates out of enclosing non-restarted ancestors as `#1014` without opaque wrapping, and (ii) non-restarted inner fallbacks executing inside an enclosing `0xBA` isolated view (`r.inIsolatedRestart`) run the pre-debit readability check and debit readable fallback copies against the shared restart budget.
  - **Two-sided `CheckValidOpCode` (`#1002`) + `CheckOpCodeVersion` (`#1021`) soft-fork contract:**
    - *Un-upgraded v6 nodes:* When an un-upgraded v6 node deserializes an `ErgoTree v4` containing `0xBA`, `CheckValidOpCode` (`#1002`) throws `ValidationException(InvalidOpCode)`. `ErgoTreeSerializer.scala:203` catches it (under `sizeBit = 1`) and wraps the bytes in `UnparsedErgoTree` with **`ErgoTree.DefaultHeader` (`version = 0`)**, bypassing `ergoTree.version > MaxSupportedScriptVersion = 3` (`Interpreter.scala:314`) and falling through to `validationSettings.isSoftFork(error)` (`Interpreter.scala:136`). Therefore, the v7 soft fork MUST ship an `ErgoValidationSettingsUpdate` updating rule `#1002` (`ChangedRule` admitting `0xBA`), or un-upgraded v6 nodes will hard-fork on the first `0xBA` spend.
    - *Upgraded v7+ nodes (preserving historical `UnparsedErgoTree` replay & exact whole-box offsets while hard-rejecting invalid spends):* Throwing an unconditional parse-time `SerializerException` on `v0..v3` `0xBA` bytes or on pre-JIT historical framed `v4+` outputs (admitted under `VersionContext.scala:20` when `activatedVersion < 2`, including default UTXO reload) would break historical block replay and persisted UTXO reload. Instead, `ValueSerializer.getSerializer(0xBA)` (`!isV4OrLaterErgoTreeVersion`), `VerifySlhDsaSha2_128sSerializer.parse` (bad operand types and non-`ValidationException` operand failures), and `ErgoTreeSerializer`'s full-body `[bodyPos, bodyPos + declaredSize)` `0xBA` restart (non-`ValidationException` constant/register/post-`0xBA` sibling/EOF failures and declared-vs-consumed frame mismatches) all signal **dedicated validation rule `CheckOpCodeVersion` (`#1021`, distinct from `#1002` `CheckValidOpCode` and upstream `v6.0.7` core `#1020` `CheckZeroWidthCollection`, and NOT mixed with `SoftForkWhenCodeAdded` or `SoftForkWhenReplaced`)**, while preserving all other `ValidationException`s (`#1001`, `#1002`, `#1014`, `#1016`, etc.) verbatim. This preserves identical opaque `UnparsedErgoTree` decoding and exact whole-box wire offsets (`08 01 ba`, forged `v3`, truncated `0c 01 ba`, `0c 03 ba 73 00`, `0c 02 ba 06`, `0c 02 ba 07`, `0c 03 ba 06 21`, post-`0xBA` truncated siblings, segregated `Constant[SBox]` `R4 = 0xBA`, bad-operand `v4`, and frame-padded `v4`, plus legacy-only `v4` without `0xBA`) across historical replay and UTXO reload while guaranteeing that neither `#1002`'s `ChangedRule(0xBA, 0xB9)` nor `#1020`'s `ReplacedRule` can **ever** waive `#1021` into `TrueSigmaProp` at spend validation or dynamic deserialization.
- **Runtime Evaluation Gate:**
  - `VerifySlhDsaSha2_128s.eval` MUST verify both `VersionContext.current.isV4OrLaterErgoTreeVersion` and `VersionContext.current.isV7PqActivated` (`activatedVersion >= 4`), throwing `InterpreterException` otherwise. Inside `addSeqCost`, `eval` MUST verify `pk.length == 32 && sig.length == 7856` **before** copying `Coll[Byte]` inputs into arrays, returning `false` on mismatch without uncosted large allocations.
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

Provisional cost constant for the local prototype (`10 JIT units = 1 block cost unit`), set in the same order of magnitude as Schnorr's `3,400` JIT check (roughly `8x` below linear `CalcSha256` per-invocation parity for typical `~2,175-2,190` SHA-256 calls in `SLH-DSA-SHA2-128s`, and roughly `14x` below parity for adversarially ground worst-case WOTS+ chains of up to `~3,600-3,825` calls, pending low-power ARM64 calibration):

```scala
PerItemCost(
  baseCost     = JitCost(25000), // 2,500 block cost units (provisional; 50,000 JIT also evaluated below)
  perChunkCost = JitCost(8),     // +0.8 block cost per 64 B message chunk
  chunkSize    = 64
)
```

- **Symmetric per-evaluation costing:** For a fixed message length, the native opcode charges the same JIT cost via `addSeqCost` **before** checking `pk.length == 32 && sig.length == 7856` (returning `false` prior to `.toArray` copies on mismatch). This bounds charged evaluations within a valid block and avoids uncosted large-array allocations on oversized witnesses.
- **Lazy branch quarantine:** Because `VerifySlhDsaSha2_128s` is a normal `ErgoTree` expression node, placing it inside an untaken `if (cond) ... else ...` branch executes neither verification nor the `2,500` block cost charge (measured `lazyCost = 2`).

### 4.2 Measured Prototype Results & Projections

Measured on a local `sigma-state 6.0.7`-based `v4` prototype (`VerifySlhDsaSha2_128sSpecification` `4/4`, `ErgoTreeSerializerSpecification` `13/13`, `DeserializationResilience` `29/29`, `SigmaValidationSettingsSerializerSpec` `3/3`, and `ScriptVersionSwitchSpecification` `7/7` = `56/56` passing post-commit at local commit `18b4c88b`) and `NativePqAndCanarySpec` (`NativePqBenchmarks.scala`, `ShrincsSha256Model`). All Mainnet `1in/2out` totals and block capacities below are **projections**, not live Mainnet measurements:

| Metric | Layer 0 Inline `L5-256` (Zero-Fork) | Layer 0 `64 B` Stub-Tree (Zero-Fork, Mainnet `#1,931,687`) | Layer 2 Native `0xBA` Custody (`SLH-DSA-SHA2-128s`, `ErgoTree v4`) | Optional Companion `SHRINCS` (`ShrincsSha256Model`) |
| :--- | :---: | :---: | :---: | :---: |
| **Soft Fork Required** | None (live today) | None (live today) | Yes (`ErgoTree v4`) | Yes (`ErgoTree v4+`) |
| **Public Key Size** | `32 B` (`R5` Merkle root) | `32 B` (`R5` Merkle root) | **`32 B`** (`PK.seed \|\| PK.root`) | **`48 B`** composite (`32 B` SLH + `16 B` XMSS) |
| **Resting `ErgoTree` Size** | `1,464 B` | `64 B` (+ `1,206-1,214 B` off-chain AST) | **`104 B`** output-binding (`47 B` unsafe `SELF.id` micro-bench only) | `~120-160 B` output-binding (est.) |
| **Signature / Witness Size** | `2,496 B` raw (`2,508 B` ext, `depth = 10`) | `2,496 B` raw (`2,508 B` ext) + `1,214 B` AST | **`7,856 B`** (stateless) | **`548 B`** (`q=0` min) / `4,619 B` (deep) / **`5,777 B`** (fallback) |
| **Stateful Leaf Management** | Required (`R4` / AVL) | Required (`R4` / AVL) | **None (100% stateless)** | Stateful happy path + stateless fallback |
| **Script Block Cost (Valid)** | `20,804` | `23,392` | **`2,533`** (`104 B` custody fixture; `2,505` on `87 B` fixed-msg fixture) | `~380` (est. `q=0`) / `~2,533` (fallback) |
| **Script Cost (Tamper / Forgery / Malformed)** | `20,804` (measured on retained same-length forgery fixture; other rejection paths vary) | `23,392` (measured on retained same-length forgery fixture; other rejection paths vary) | **`2,533`** (1-nanoERG & `R4` tamper on `104 B`); **`2,505`** (forged / short / `65 KB` malformed on `87 B`) | Unmeasured (hash-workload model only) |
| **Untaken Lazy `if` Branch Cost** | N/A | N/A | **`2`** | `~2` |
| **Projected Mainnet `1in/2out` Node Cost** | `34,207` (`0.428%`) | `36,795` (`0.460%`) | **`15,536` (`0.194%`)** (projection) | `~13,383` (`0.167%`, est.) |
| **Observed JVM Verify Latency** | N/A | N/A | **`262-365 us`** warmed (`1,646 us` in one retained run; `~2,175` SHA-256 calls, not raw blocks; ARM64 unmeasured) | Selected warmed runs: **`45-53 us`** (`261` calls) / **`297-338 us`** (`2,150` calls); retained run: **`195 us`** / **`1,567 us`** |
| **Projected `1-sig/tx` Block (`1.27 MB`)** | `~233` tx/blk (cost-bound) | `~217` tx/blk (cost-bound) | **`~156` tx/blk** (size-bound, projection) | **`~597` tx/blk** at `13,383` cost/tx (or **`~500`** at the benchmark's `16,000` assumption) / `~210` (fallback) |
| **Adversarial Cost-Only Eval Ceiling (`8M` block)** | Cost-bound (`8M` budget) | Cost-bound (`8M` budget) | **`~3,200` calls/blk** at `25k` JIT (**`~1,600`** at `50k` JIT; ARM64 CPU ceiling unmeasured) | Needs matching cost calibration |

> **Worst-Case Block CPU & Adversarial WOTS+ Chain Calibration Note:** Two multiplicative factors govern worst-case block CPU for `verifySlhDsaSha2_128s`:
> 1. *Repeated-evaluation witness reuse:* Because it is a general boolean opcode, a hostile script can reuse one `7,856 B` witness across repeated calls inside a single transaction rather than paying `7,856 B` wire size per call. At `baseCost = 25,000` JIT (`2,500` block cost units), an `8,000,000` cost-only ceiling admits up to `~3,200` evaluations per block (`~1,600` at `50,000` JIT, before other transaction charges).
> 2. *Adversarial WOTS+ chain grinding (`~1.65x-1.76x` CPU amplification) & allocation discipline:* Typical `SLH-DSA-SHA2-128s` verification runs `~2,175-2,190` SHA-256 calls (`~262.5` average WOTS+ steps per hypertree layer). However, an attacker crafting a forged or self-signed witness can grind `R` and the 7 XMSS auth nodes offline to push WOTS+ message nibbles toward `0` (up to `510` steps per layer -> `~3,600-3,825` SHA-256 calls, `1.65x-1.76x` above average). Observed single-threaded x86 JVM runs span `262-365 us` warmed up to `1,646 us` in a retained run on typical inputs, and low-power ARM64 boards without SHA extensions remain unmeasured. Production implementations MUST reuse scratch buffers and `MessageDigest` state (zero per-hash heap allocations), and final `baseCost` calibration MUST benchmark repeated adversarially ground worst-case WOTS+ inputs on target low-power reference hardware before any consensus freeze.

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

1. **Top-Level OpCode (`0xBA`) vs `SGlobal` Method Call (`MethodCallCode 0xDC`):** Sigma v6 added recent crypto and global functions (`powHit`, `encodeNbits`, `decodeNbits`, `serialize`, `deserializeTo`) as methods on `SGlobal` (`SGlobalMethods`) rather than consuming the remaining single-byte top-level opcode slots. Core reviewers should decide between top-level `0xBA` (gated by `CheckValidOpCode` `#1002` + dedicated `CheckOpCodeVersion` `#1021`) and `Global.verifySlhDsaSha2_128s` (preserving top-level opcode space and using `CheckAndGetMethodV6` `#1016`).
2. **Hash Function Choice (`SHA-256` vs `Blake2b-256`):** FIPS 205 specifies `SLH-DSA-SHA2-128s` (hardware/library ecosystem compatibility, `#5385` Rule B Scheme 2) and `SLH-DSA-SHAKE-128s`, not Blake2b. Staying on standard `SLH-DSA-SHA2-128s` ensures immediate compatibility with Ledger/HSM/audit test vectors (NIST ACVP) at zero extra protocol complexity.
3. **Exact Cost Constant & Zero-Allocation Verifier Calibration Across Reference Hardware:** Eliminate per-hash buffer allocations in `SlhDsaSha2_128sVerifier` and re-benchmark repeated **adversarially ground worst-case WOTS+ chain inputs (`~3,825` SHA-256 calls)** on low-power ARM/x86 reference node hardware (JVM + `sigma-rust`) alongside `CalcSha256` and `Autolykos` `powHit` to lock the final `baseCost` (currently prototyped at `25,000` JIT = `2,500` block units).
4. **End-to-End Soft-Fork Replay & Differential Conformance:** Prove 100% byte-for-byte parity across NIST FIPS 205 ACVP test vectors, malformed-length and malformed-operand-type fuzzing, historical pre-activation opaque output decode and UTXO reload across `v0..v3` (`08 01 ba`, forged `v3`) and pre-JIT framed `v4+` (`0c 01 ba`, `0c 03 ba 73 00`, `0c 02 ba 06`, `0c 02 ba 07`, `0c 03 ba 06 21`, post-`0xBA` truncated siblings, segregated `Constant[SBox]` `R4 = 0xBA`, inner unreadable `2,000,000`/`Int.MaxValue`/`treeSize = -100` (`numBytesL = -94`) declared frames inside isolated views vs readable negative-wrap `treeSize = -1` (`numBytesL = 5`) Pass-1/Pass-2 parity, bad-operand `v4`, frame-padded `v4`, plus legacy-only `v4` without `0xBA`) -> `UnparsedErgoTree` under `#1021` (or legacy successful parse when `0xBA` is absent, preserving exact `v6.0.7` `startPos + maxTreeSizeBytes` overflow `#1014` parity and non-restarted `constantStore`, `wasDeserialize`, `wasUsingBlockchainContext`, and `r.level` state), forward soft-fork preservation of nested `#1002`/`#1016` rules, pre-restart and pre-fallback `maxTreeSizeBytes` `#1014` / available-bytes `#1021` / shared-budget enforcement (including inline `Constant[SBox]` unwind, cross-boundary Pass-1 memo-poisoning rejection, `readerStateUnchanged` + `ConstantStore.readCount` + `wasDeserialize`/`wasUsingBlockchainContext` (`Height`) memo keying, persistent `O(1)` `ValDefTypeStore` snapshot sharing and seeded `subR` read/write transfer including `0xBA`-before-`ValDef` and present/absent `Option[SType]` read-dependent cache hit/transfer/rejection, `isRestartBudgetExceeded` propagation through `v0..v3` ancestors including `framedParseState == null`, and deterministic zero-copy counters at `L = 5, 10, 20, 40, 60`), old-vs-new whole-`ErgoBoxCandidate` wire-offset parity for `creationHeight`, post-activation spend rejection (confirming `#1002` `ChangedRule(0xBA, 0xB9)` and `#1020` `ReplacedRule` never waive `#1021` into `TrueSigmaProp`), `v4` serialization round-trips in both `sigmastate-interpreter` (JVM/JS) and `sigma-rust`, AND end-to-end replay of a `v4` `0xBA` spend on an un-upgraded `ergo-6.0.8.jar` node with the v7 `ErgoValidationSettingsUpdate` (`#1002` / `#1016` `CheckAndGetMethodV6`) applied.
5. **Rule B Continuity:** Confirm that Scheme `2` (`expand(leaf(0, 2, 0, 0), "slh-dsa-sha2-128s", 48)`) in `DRAFT-EIP-RULE-B-KEY-DERIVATION.md` maps directly to `verifySlhDsaSha2_128s` keys with zero seed migration required for wallets that adopt Rule B early.
6. **Pre-Audit Disclaimer:** This document and the local `0xBA` prototype are research specifications for community review. They are NOT activated on Ergo Mainnet or Testnet and have NOT undergone an external consensus audit.
