# Draft Specification: Layer 2 Native Hash-Based Signature Opcodes (`ErgoTree v4`, Opcode `0xBA`)

- **Status:** Strawman Technical Specification & Local Prototype Benchmarks (companion to ErgoForum RFC `#5447` and `#5385`)
- **Category:** Consensus Soft Fork (`ErgoTree` Version `4` / Sigma v7+ Interpreter Extension)
- **Recommended Opcode Allocation:** `0xBA` (`OpCodes.newOpCode(74)`) for `verifySlhDsaSha2_128s`, explicitly preserving `0xB9` (`newOpCode(73)`) for EIP-0045 (native STARK verification); empirically compared below against alternative `SGlobal` method `Global.verifySlhDsaSha2_128s` (`methodId = 11`) on unmodified `ergo-6.0.8.jar`
- **Prerequisite:** Zero dependency on Layer 0 (works today) or Layer 1 (dormant break-glass); independent from Layer 3 (privacy/ZK proofs)

---

## 1. Motivation & Design Goal

Zero-fork Sigma v6 hash vaults (Layer 0, with live `64 B` Stub-Tree deployment and spends confirmed on Ergo Mainnet Block `#1,931,687`, and separate reference-node fixture projections of `36,795-41,727` node cost) give Ergo users immediate post-quantum custody today, but carry three structural ceilings inherent to emulating hash-based signatures inside ErgoScript loops:

1. **Stateful Leaf Management:** WOTS+ / XMSS requires durable local leaf-index reservation (`R4` / `AvlTree` nullifiers) and careful backup discipline; accidental pre-confirmation double-signing compromises a one-time leaf.
2. **Script Cost & Off-Chain AST Overhead:** Inline `L5-256` XMSS takes a `1,464 B` ErgoTree (`1,577 B` full resting box, `1.97125 ERG` 4-year rent exposure); the `64 B` `executeFromVar[SigmaProp](7)` stub shrinks the full resting box to `177 B` (`-88.78%` rent, `0.22125 ERG`), but requires every owner and watchtower to back up and hash-verify the `1,206-1,214 B` standalone verifier AST off chain.
3. **Standardization & Stateless Signer Ergonomics:** NIST FIPS 205 (`SLH-DSA`, standardized stateless SPHINCS+) is a finalized NIST post-quantum signature standard, enabling **100% stateless** signatures with zero leaf-state synchronization across wallets and future hardware signers.

Adding a single native ErgoTree `v4` boolean verification opcode `verifySlhDsaSha2_128s(pk, msg, sig)` yields a **`104 B`** production output-binding custody script (no off-chain AST backup required; bare `SELF.id` micro-benchmark is `47 B` and unsafe for custody), cuts projected `1in/2out` Mainnet node cost from `34,207-36,795` to **`18,036` (`0.225%` of an 8M block)** at `baseCost = JitCost(50000)` (`5,000` block cost units), and eliminates stateful leaf-reuse failure modes entirely.

---

## 2. Opcode & ErgoScript Surface

### 2.1 Wire Encoding, Soft-Fork Frame Isolation & Strict Version Gating

- **OpCode:** `0xBA` (`LastConstantCode + 74` = `0x70 + 74` = `186`).
  - Explicitly non-overlapping with EIP-0045 (`0xB9` = `LastConstantCode + 73`).
- **AST Node:** `VerifySlhDsaSha2_128s(pk: Value[SByteArray], msg: Value[SByteArray], sig: Value[SByteArray]) extends NotReadyValueBoolean`
- **Serialization (`VerifySlhDsaSha2_128sSerializer`) & Soft-Fork Boundary:**
  - Wire format: `0xBA || ValueSerializer(pk) || ValueSerializer(msg) || ValueSerializer(sig)`.
  - **Tree-level frame isolation, exact `6.0.8` reader-state parity, non-minimal VLQ preservation, and bounded memoization:**
    - When a framed `v4+` (`treeVersion >= 4 && sizeOpt.isDefined`) `ErgoTree` first encounters `0xBA` (during segregated constant parsing, including nested `Constant[SBox]` registers, or expression parsing), `ErgoTreeSerializer` snapshots the exact legacy Pass-1 failure reader state (`level`, `constantStore`, `wasDeserialize`, `wasUsingBlockchainContext`, and `ValDefTypeStore` root), and executes a single on-demand isolated Pass-2 parse over a **zero-copy `BoundedVLQReader` view** of the full declared body `[bodyPos, bodyPos + declaredSize)` under a deterministic version context derived from the enclosing serialized tree header (`isolatedScriptVersion = treeVersion`), eliminating any UTXO-reload `(1,1)` vs block-parse `(4,4)` split while preserving outer `v5..v7` forward soft-forkability.
    - On exit of a restarted tree, `ErgoTreeSerializer` restores the exact Pass-1 failure reader state on the shared transaction reader so sibling/subsequent outputs in a multi-output transaction observe bit-for-bit identical reader state and call-depth thresholds as unmodified `ergo-6.0.8.jar` (e.g., exact `53` OK / `54` `DeserializeCallDepthExceeded` multi-output threshold for Option 1, and `50` OK / `51` FAIL for Option 2).
    - **Non-minimal VLQ wire-byte parity & `ErgoTree.template`/`SubstConstants` separation:** A successfully restarted tree retains its exact original wire bytes in private `_preservedWireBytes`, keeping `box.id`, `ErgoBoxCandidate.bytesWithNoRef`, `tx.messageToSign`, and `tx.id` bit-for-bit identical to `ergo-6.0.8.jar` even on non-minimal VLQ frames (`105 B` Option 1 / `109 B` Option 2). `ErgoTree.bytes` and `ErgoTreeSerializer.serializeErgoTree` return defensive `.clone()` copies on every call, while `ErgoBoxCandidate.propositionBytes` is a `lazy val` that obtains one clone from `ergoTree.bytes` and caches that array thereafter; `.copy(...)` cleanly drops `_preservedWireBytes` and derived metadata caches so copied trees canonicalize consistently. `ErgoTree._template` preserves exact ambient `VersionContext` for all historical `v0..v3` trees (matching `ergo-6.0.8.jar` on `v0|seg Option[Int]`: rejects under `(1,1)` and returns `d17f` under `(3,3)` and `(4,4)`) and upgrades `(1,1)` to `(headerVer, headerVer)` only for `v4+` trees (so `v4` with segregated `SHeader` succeeds under UTXO reload), while `SubstConstants` (`deserializeHeaderWithTreeBytes`) remains untouched.
    - **Fallback-inclusive restart budget & bounded O(1)/DAG-safe memoization:** A shared `FramedParseState` budget (`max(maxTreeSizeBytes * (maxTreeDepth + 1) * 4, 262144)`) debits restart parse work (`declaredSize`) and readable isolated opaque fallback copies before `getBytes`, propagating exhaustion (`isRestartBudgetExceeded` under `CheckPositionLimit` `#1014`) through every enclosing frame without opaque wrapping. Non-restarted nested parses are memoized only when `tree.root.isRight`, `entryConstStoreUnmutated`, and reader state (`level`, `constantStore` identity, `wasDeserialize`, `wasUsingBlockchainContext`) are unchanged; restarted nested parses (`restartedForVerifySlhDsa`) are also cached whenever `entryConstStoreUnmutated` holds, recording and restoring their exit reader state (`exitLevel`, `exitConstantStoreOpt`, `exitWasDeserialize`, `exitWasUsingBlockchainContext`) on a hit. Cache entries are keyed by `(absStartPos, maxTreeSizeBytes, checkType, resolvePlaceholdersToConstants, scriptVersion, level, maxTreeDepth, wasDeserialize, wasUsingBlockchainContext, hasEntryConstantStore)` plus recorded `ValDefTypeStore` and `ConstantStore` reads. `memoGuardsMatch` validates all recorded reads under a **single shared `256`-step `ExactEqState` budget**: `typesEqualBounded` tracks compound `SType` DAGs via `IdentityHashMap` (closing wire-reachable `2^60` `ValDef` `STuple` DAG DoS in O(N)) with Scala.js-safe `stringsEqualBounded` (charging string length before equality so JS `===` cannot scan uncharged strings); under `resolvePlaceholdersToConstants = true`, `constOptEqualExact` reuses cached entries strictly on exact reference identity (`ca eq cb`) or built-in `ConstantNode` fixed-width primitive constants (`SBoolean`, `SByte`, `SShort`, `SInt`, `SLong`, `SUnit`) with empty `sourceContext` on both nodes, conservatively declining reuse in O(1) for all distinct compound/box/collection/variable-width numeric (`SBigInt`/`SUnsignedBigInt`) constants and custom subclasses.
  - **Two-sided `#1002` + `#1021` + `#1022` soft-fork contract & v5/v6 SDK wire parity:**
    - *Un-upgraded `ergo-6.0.8.jar` nodes:* When an un-upgraded v6 node deserializes an `ErgoTree v4` containing `0xBA`, `CheckValidOpCode` (`#1002`) throws `ValidationException(InvalidOpCode)`. `ErgoTreeSerializer` catches it under `sizeBit = 1` and wraps the bytes in `UnparsedErgoTree` with `ErgoTree.DefaultHeader` (`version = 0`), falling through to `validationSettings.isSoftFork(error)`. Shipping an `ErgoValidationSettingsUpdate` updating rule `#1002` (`ChangedRule` admitting `0xBA`) makes unmodified `ergo-6.0.8.jar` accept `0xBA` spends across same-block `(4,4)`, P2P `(4,4)`, and UTXO reload `(1,1)` while preserving MainNet v6's `1011 -> ReplacedRule(1016)` and disabled rules `#215`/`#409`.
    - *Upgraded v7+ nodes:* Invalid `0xBA` usages (`v0..v3`, bad operand types, non-`ValidationException`/non-`ReaderPositionLimitExceeded` body or operand failures, body-level `IllegalArgumentException` inside matching-version nested trees such as `Negation(TrueLeaf)`, and declared-vs-consumed frame mismatches) map to **permanent non-waivable rule `CheckOpCodeVersion` (`#1021`)** (NOT mixed with `SoftForkWhenCodeAdded` or `SoftForkWhenReplaced`, so neither `#1002` nor `#1020` nor a direct `ReplacedRule` can waive `#1021` into `TrueSigmaProp`). Nested higher-version trees (`v5+`) encountered inside an isolated `v4` Pass-2 restart (`r.inIsolatedRestart && scriptVersion >= JitActivationVersion && treeVersion > scriptVersion`, including inside `0xBA` operands) raise `NestedTreeVersionTooHighException` and map to **dedicated soft-forkable rule `CheckNestedTreeVersionV7` (`#1022`, `SoftForkWhenReplaced`)**, ensuring identical rejection at v7 across `(1,1)` and `(4,4)` while staying forward soft-forkable at a future v8 (`ReplacedRule(#1022)`). All other `ValidationException`s (`#1001`, `#1002`, `#1014`, `#1016`, etc.) propagate verbatim out of isolated Pass 2 for forward soft-forkability, while raw `ReaderPositionLimitExceeded` wraps under `#1014`.
    - *Historical v5/v6 `SigmaValidationSettings` wire parity:* `ValidationRules.currentSettings` emits strictly the legacy `17` rules (`69 B`) for `activatedVersion <= 3` (bit-for-bit identical to `ergo-6.0.8.jar`) and adds `#1021`/`#1022` (`19` rules total in Option 1; `20` rules `#1021`/`#1022`/`#1023` in Option 2) only at `activatedVersion >= 4`.

### 2.2 Empirical Comparison: Option 1 (`0xBA`, `#1002`) vs Option 2 (`Global.verifySlhDsaSha2_128s`, `SGlobal.11`)

Both interface candidates were implemented in full on sibling `sigma-state 6.0.7` branches (`pq-slhdsa-v4-proto` @ `3661a82a` for Option 1 `0xBA`; `pq-slhdsa-v4-sglobal-proto` @ `f7a5cc3d` for Option 2 `SGlobal.11`, `methodId = 11`) and tested via in-process fixture replay against unmodified **`ergo-6.0.8.jar`** (`ErgoValidationSettings.parseExtension`, `BlockTransactionsSerializer`, `ErgoTransactionSerializer` modeling P2P ingress, `ErgoBox.sigmaSerializer` under `(1,1)` modeling UTXO reload, and `ErgoTransaction.statefulValidity`):

| Dimension (In-Process Fixture Replay Against Unmodified `ergo-6.0.8.jar`) | Option 1: Top-Level Opcode `0xBA` (`3661a82a`) | Option 2: `SGlobal.11` Method (`f7a5cc3d`) |
| :--- | :--- | :--- |
| **ErgoScript Surface** | `verifySlhDsaSha2_128s(pk, msg, sig)` | `Global.verifySlhDsaSha2_128s(pk, msg, sig)` |
| **Output-Binding Custody `ErgoTree v4` Size** | **`104 B`** (`105 B` non-minimal VLQ) | `108 B` (`+4 B`; `109 B` non-minimal VLQ) |
| **Custody Script Block Cost (Valid / Tamper)** | **`5,033`** (`18,036` proj. `1in/2out`) | `5,034` (`+1`; `18,037` proj. `1in/2out`) |
| **Historical v5 / v6 SDK `SigmaValidationSettings`** | **`17` rules (`69 B`)**, exact `6.0.8` parity | **`17` rules (`69 B`)**, exact `6.0.8` parity |
| **v7 Rule Registry (`activatedVersion >= 4`)** | `19` rules (`#1021` perm., `#1022` nested v5+) | `20` rules (`#1021` v7 method, `#1022` perm., `#1023` nested v5+) |
| **Needs `ErgoTreeSerializer` Frame Isolation?** | Yes (zero-copy Pass-2 restart + reader parity) | **Yes (identical complexity required)** |
| **Multi-Output Call-Depth Parity vs `6.0.8`** | Exact: `53` PQ+change OK / `54` FAIL | Exact: `50` PQ+change OK / `51` FAIL |
| **Register / `ContextExtension` Smuggling Parity** | Hard-rejected (`#1002` on `6.0.8` / `#1021` on v7) | Hard-rejected (`#1016` on `6.0.8` / `#1022` on v7) |
| **`Diff32` (`160` rows) & `FuzzDiff608` (`75,000` rows)** | **`160/160` identical SHA-256; `75,000/75,000` parse/reader/`Arrays.hashCode` parity (`1,968` expected `rt`/`ver`/`hd` diffs)** | **`160/160` identical SHA-256; `75,000/75,000` parse/reader/`Arrays.hashCode` parity (`6,400` expected `rt`/`ver`/`hd` diffs)** |
| **`SubstConstants` & `v0\|seg Option[Int]` `.template`** | Exact `6.0.8` parity (`(1,1)` reject, `(3,3)/(4,4)` `d17f`) | Exact `6.0.8` parity (`(1,1)` reject, `(3,3)/(4,4)` `d17f`) |
| **Unmodified `ergo-6.0.8.jar` `parseExtension` Activation** | **PASS** (`#1002 ChangedRule([0xBA])`, preserves v6 `1011->ReplacedRule(1016)` & disabled `215`/`409`) | **BLOCKED:** `#1016` throws `NoSuchElementException: key not found: 1016` (`#1016` is absent from `ErgoValidationSettings.initial`); `#1011 ChangedRule([106, 11])` clobbers MainNet v6's `1011->ReplacedRule(1016)` |
| **Unmodified `ergo-6.0.8.jar` Same-Block `(4,4)` & Modeled P2P `(4,4)`** | **PASS (`cost = 12,205`)** (non-minimal VLQ spend verified on same-block `(4,4)`) | **HARD FORK (`STATEFUL_REJECT`, `#1016`)** under `#1011` update |
| **Unmodified `ergo-6.0.8.jar` Modeled UTXO Reload `(1,1)`** | **PASS (`cost = 12,205`)** | Passes under `#1011` update (opposing verdict vs `(4,4)` block/P2P!), and **REJECTS** (`#1011`) even on a synthetic node patched to register `#1016` |
| **Drop-In Soft Fork on Tested `ergo-6.0.8.jar` Paths?** | **YES (Verified on Tested `ergo-6.0.8.jar` Replay Paths)** | **NO (Requires pre-v7 node release registering `#1016` in `ErgoValidationSettings.initial` AND aligning `(1,1)`/`(4,4)` method lookup first)** |

**Architectural Conclusion:** Because `SGlobal.11` still requires the exact same `ErgoTreeSerializer` frame-isolation machinery as `0xBA`, costs `+4 B` and `+1` unit more per custody box, AND cannot drop-in soft-fork on unmodified `ergo-6.0.8.jar` nodes without an intermediate pre-v7 node upgrade, **Option 1 (top-level opcode `0xBA`, `#1002 ChangedRule`) is the recommended Layer 2 design**. Option 2 (`SGlobal.11`) remains viable only if Ergo ships a preparatory node release before v7 activation that registers `#1016` in `ErgoValidationSettings.initial` (`sigmaSettings`) and aligns `(1,1)` UTXO reload with `(4,4)` block/P2P method-lookup validation.

### 2.3 Runtime Gate & Production Custody Script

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
  where `outputsInitSeed = blake2b256("ERGO_PQ_VAULT_OUTS_V2")` matches Layer 0 output-binding semantics. Modifying any output value by 1 nanoERG, changing a recipient script, or altering any register changes `outputsDigest` and causes verification to fail closed with `FalseProp`. The valid, 1-nanoERG-tamper, and `R4`-tamper cases each cost `5,033` on the `104 B` fixture; other serialized output lengths can change total digest-fold cost.
  - **Authorization Scope Note:** `SELF.id ++ outputsDigest` binds the spent box ID plus all ordered output values, scripts, tokens, creation heights, and registers `R4..R9`. It does **not** bind co-inputs, `dataInputs`, context extensions, or a network-ID discriminator (a defensible single-box payment policy when wallets display that scope; full-transaction or cross-network-isolated authorization requires a versioned, network-separated preimage with explicit exclusion of its own signature slot).
- **Security Warning on Bare `SELF.id` Micro-Benchmark (`47 B`):**
  - A minimal opcode-gating test script `{ sigmaProp(verifySlhDsaSha2_128s(pk, SELF.id, getVar[Coll[Byte]](0).get)) }` compiles to `47 B` (`ErgoTree v4`), but verifies only the input box ID and does **not** bind recipients, amounts, tokens, or custody registers. It is **UNSAFE FOR CUSTODY** (a mempool observer can reuse the revealed signature to redirect all outputs) and MUST be **excluded** from any Layer 1 destination allowlist. Only output-binding custody scripts (such as the `104 B` script above) qualify for custody.

---

## 3. Cryptographic Specification (`SLH-DSA-SHA2-128s`, FIPS 205)

| Parameter | Value | Description |
| :--- | :---: | :--- |
| Standard | **NIST FIPS 205** | `SLH-DSA-SHA2-128s` (pure mode, empty context `ctx = ""`, `M' = 0x00 \|\| 0x00 \|\| msg`) |
| Hash Primitive | **SHA-256** | Pure SHA-256 + MGF1-SHA-256 + truncated `16 B` (`n = 16`) tweakable `T_l` / `H` / `F` |
| Parameters | `n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, w = 16, m = 30` | Standard Category-1 `128s` small-signature profile |
| Public Key (`pk`) | **`32 B`** | `PK.seed (16 B) \|\| PK.root (16 B)` |
| Signature (`sig`) | **`7,856 B`** | `R (16 B) \|\| FORS (2,912 B) \|\| 7 x HT-XMSS (4,928 B)` |
| Rule B Derivation | **Scheme `2` (`#5385`)** | `seed48 = expand(leaf(0, 2, 0, 0), "slh-dsa-sha2-128s", 48)` |
| Reference Vector (`#5385`) | `pk = f8739c94ad3953a3f21d4760a2a7d3e1d9afa52fcb69614b9f6b7979fc227c69` | Reproduced byte-for-byte across `NativePqBenchmarks.scala` and both `sigmastate` v4 prototype branches |

### Fail-Closed Input Validation & Dual-Backend Zero-Per-Hash-Allocation Engine
- If `pk.length != 32` or `sig.length != 7856`, `verifySlhDsaSha2_128s` MUST return `false` (never throw an uncosted exception) **after** charging the full symmetric operation cost.
- **Dual-backend zero-per-hash-allocation architecture:** The local prototype splits SHA-256 execution behind `SlhDsaSha256Engine` with fixed per-call scratch buffers (`1,680 B` on Scala `2.13.18` / `1,792 B` on Scala `2.12.21` JVM SHA-NI, `2,064 B` on Scala `2.13.18` JVM `-XX:-UseSHA256Intrinsics`, and `1,584 B` Pure-Scala via `ThreadMXBean`, each invariant across `1,143 B` and `8,192 B` messages; `0 B` net raw across `200` direct JVM `verify()` calls with a `65,536 B` malformed signature; zero `ThreadLocal` retention; streaming `H_msg` with zero message copy):
  - *JVM (`data/jvm/SlhDsaSha256Backend`):* reuses a single per-verification `MessageDigest("SHA-256")` + fixed `118 B` prefix / `32 B` digest scratch buffers for HotSpot hardware SHA-NI / ARMv8 SHA2 intrinsics.
  - *Scala.js (`data/js/SlhDsaSha256Backend`) & differential JVM testing:* self-contained `PureScalaSha256Engine` with precomputed `PK.seed || 0x00^48` midstate caching (FIPS 205 Section 11.2.1) and indexed `copyBytes`/`zeroBytes`/`copyN` loops (avoiding Scala.js `System.arraycopy` `TypedArray.subarray(...)` views). Because midstate caching halves SHA-256 compressions (`3,892` vs `7,714` on `3,823` tweakable hashes), `PureScalaSha256Engine` also outperforms JVM `MessageDigest` by `1.7x-3.5x` when hardware SHA-256 intrinsics are disabled (`-XX:-UseSHA256Intrinsics`).
  - *Official NIST FIPS 205 ACVP parity (JVM 2.12, JVM 2.13, and in-tree Scala.js):* Verified `56/56` bit-identically across JVM `MessageDigest`, JVM `PureScalaSha256Engine`, and **in-tree Scala.js `scJS` (`set every useYarn := false`)** against pinned `usnistgov/ACVP-Server` commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (`28` `sigVer` + `28` `sigGen` non-preHash `SLH-DSA-SHA2-128s` vectors, upstream `isSample: true`, with `sigGen` expected pass derived; plus single-bit mutation, null/length/`ctx > 255` negative checks, and exact worst-case `3,823`-tweakable-hash fingerprint `-82597732`). `sigma-rust` differential parity remains required before any consensus activation.

---

## 4. Provisional Cost Model & Prototype Measurements

### 4.1 Cost Formula & Anti-DoS Symmetry

Provisional cost constant for the local prototype (`10 JIT units = 1 block cost unit`), calibrated against the exact worst-case FIPS 205 `SLH-DSA-SHA2-128s` workload:
- **Fixed non-message-dependent worst-case work:** `3,823` tweakable hashes (`14 F + 168 H + 1 T_14 = 183` FORS + `7 * (510 WOTS+ F + 1 T_35 + 9 H) = 3,640` hypertree, proven exhaustively via `max_{csum in 0..480}(csum + 45 - digitsum_16(csum)) = 510` steps/layer) plus `1` fixed `H_msg` MGF1 outer hash (`68 B`, `2` blocks) = **`7,714`** fixed SHA-256 compressions on JVM `MessageDigest`, or **`3,892`** compressions with `PK.seed || 0x00^48` midstate (including `1` `initPkSeed` block).
- **Message-dependent `H_msg` inner-hash term:** `floor((|msg| + 58) / 64) + 1` SHA-256 compressions (e.g., `+2` for `32 B` -> `7,716` JVM / `3,894` midstate; `+19` for `1,143 B` -> `7,733` JVM / `3,911` midstate), charged linearly by `perChunkCost = JitCost(8)` per 64-byte chunk (matching `CalcSha256`).

```scala
PerItemCost(
  baseCost     = JitCost(50000), // 5,000 block cost units (~1,600 cost-only evals per 8M block; 25,000 JIT also compared below)
  perChunkCost = JitCost(8),     // +0.8 block cost per 64 B message chunk
  chunkSize    = 64
)
```

- **Why `50,000` JIT (`5,000` block units) over `25,000` JIT:** At `50,000` JIT, worst-case `3,823`-tweakable-hash verification stays well below existing Ergo consensus opcodes in `ns/JitCost` on x86-64 JDK 17 whenever hardware SHA-NI is available (`7.60-8.34 ns/JitCost` Test 5 / `7.27-9.04 ns/JitCost` Test 4 vs `31.25-31.49 ns/JitCost` for `ProveDlog` Schnorr and `27.01-31.18 ns/JitCost` for `CalcBlake2b256(1024 B)`), as well as on the separately selected `PureScalaSha256Engine` midstate backend (`14.76-15.74 ns/JitCost` Test 5 / `14.20-17.64 ns/JitCost` Test 4 with SHA-NI ON, and `17.21 ns/JitCost` Test 5 / `19.01 ns/JitCost` Test 4 with `-XX:-UseSHA256Intrinsics`), while honest throughput stays 100% wire-size-bound (`~156` `1in/2out` transactions carrying `7,856 B` signatures plus `~250 B` estimated transaction overhead = `~8,106 B/tx` fit in a `1,271,009 B` block, with a projected cost of `~2,813,616` = `~35.2%` of the `8,001,091` cost ceiling). However, when `-XX:-UseSHA256Intrinsics` is set, the **current default JVM `MessageDigest` backend** (which performs `7,714` fixed compressions, `7,733` on the `1,143 B` fixture, without midstate caching) reaches **`1,614.2 us` (`32.19 ns/JitCost`, `2,583 ms`/8M blk, Test 4)** and **`2,986.43 us` (`59.56 ns/JitCost`, `4,765 ms`/8M blk, Test 5)**, exceeding same-run `ProveDlog` (`43.07 ns/JitCost`, `3,446 ms`) and `CalcBlake2b256` (`37.78 ns/JitCost`, `3,022 ms`) on Test 5. Auto-selecting the midstate engine when hardware SHA-256 intrinsics are absent remains a proposed mitigation (not yet wired in `SlhDsaSha256Backend`); low-power ARM64 and `sigma-rust` reference hardware calibration also remains required before locking consensus constants.
- **Symmetric per-evaluation costing:** For a fixed message length, the native opcode charges the same JIT cost via `addSeqCost` **before** checking `pk.length == 32 && sig.length == 7856` (returning `false` prior to `.toArray` copies on mismatch). This bounds charged evaluations within a valid block and avoids uncosted large-array allocations on oversized witnesses.
- **Lazy branch quarantine:** Because `VerifySlhDsaSha2_128s` is a normal `ErgoTree` expression node, placing it inside an untaken `if (cond) ... else ...` branch executes neither verification nor the `5,000` block cost charge (measured `lazyCost = 2`).

### 4.2 Same-Host Reference Opcode Calibration (`3661a82a`, x86-64 JDK 17)

Measured post-commit at local commit `3661a82a` (Option 1 `0xBA`; `76/76` across `6` targeted JVM suites on Scala `2.12.21` + `76/76` across `6` targeted JVM suites on Scala `2.13.18` + `6/6` across `2` targeted in-tree Scala.js `scJS` suites = `158/158` targeted tests passing; identical `158/158` passing on Option 2 `f7a5cc3d`). All `8M`-block projections (`80M` JitCost) are **single-host Test 5 medians** (with Test 4 `3,823`-tw medians noted alongside where they differ), not cross-architecture wall-clock upper bounds:

| Operation (Same-Host Reference Calibration, `3661a82a`, Test 5) | JitCost | Scala 2.13 SHA-NI ON (median / ns per JitCost / 8M blk) | Scala 2.12 SHA-NI ON (median / ns per JitCost / 8M blk) | Scala 2.13 `-XX:-UseSHA256Intrinsics` (median / ns per JitCost / 8M blk) |
| :--- | ---: | :--- | :--- | :--- |
| **`VerifySlhDsa (JVM-MD default, 3,823-tw)`** | `50,144` | `417.99 us` / **`8.34 ns`** / `667 ms` | `381.02 us` / **`7.60 ns`** / `608 ms` | `2,986.43 us` (`1,614.2 us` Test 4) / `59.56 ns` (`32.19 ns` Test 4) / `4,765 ms` (`2,583 ms` Test 4) |
| **`VerifySlhDsa (PureScala midstate, 3,823-tw)`** | `50,144` | `789.12 us` / **`15.74 ns`** / `1,259 ms` | `739.99 us` / **`14.76 ns`** / `1,181 ms` | **`863.05 us` (`953.3 us` Test 4) / `17.21 ns` (`19.01 ns` Test 4) / `1,377 ms` (`1,525 ms` Test 4)** (`1.69x-3.46x` faster than `JVM-MD` w/o SHA-NI) |
| **`CalcSha256 (1,024 B)`** | `208` | `3.49 us` / `16.78 ns` / `1,342 ms` | `3.53 us` / `16.97 ns` / `1,358 ms` | `4.46 us` / `21.44 ns` / `1,715 ms` |
| **`CalcBlake2b256 (1,024 B)`** | `76` | `2.05 us` / `27.01 ns` / `2,161 ms` | `2.37 us` / `31.18 ns` / `2,494 ms` | `2.87 us` / `37.78 ns` / `3,022 ms` |
| **`ProveDlog` (Schnorr full verify)** | `4,030` | `126.92 us` / `31.49 ns` / `2,520 ms` | `125.92 us` / `31.25 ns` / `2,500 ms` | `173.59 us` / `43.07 ns` / `3,446 ms` |
| **`Global.powHit (k=32, N=32)`** | `731` | `492.83 us` / `674.19 ns` / `53,935 ms` | `545.75 us` / `746.57 ns` / `59,726 ms` | `668.56 us` / `914.58 ns` / `73,166 ms` |

### 4.3 Layer Comparison & Projections

All Mainnet `1in/2out` totals, block capacities, and 8M-block CPU figures below are **single-host projections**, not cross-architecture wall-clock upper bounds or live Mainnet measurements:

| Metric | Layer 0 Inline `L5-256` (Zero-Fork) | Layer 0 `64 B` Stub-Tree (Zero-Fork, Mainnet `#1,931,687`) | Layer 2 Native `0xBA` Custody (`SLH-DSA-SHA2-128s`, `ErgoTree v4`) | Optional Companion `SHRINCS` (`ShrincsSha256Model`) |
| :--- | :---: | :---: | :---: | :---: |
| **Soft Fork Required** | None (live today) | None (live today) | Yes (`ErgoTree v4`, verified on tested `ergo-6.0.8.jar` replay paths) | Yes (`ErgoTree v4+`) |
| **Public Key Size** | `32 B` (`R5` Merkle root) | `32 B` (`R5` Merkle root) | **`32 B`** (`PK.seed \|\| PK.root`) | **`48 B`** composite (`32 B` SLH + `16 B` XMSS) |
| **Resting `ErgoTree` Size** | `1,464 B` | `64 B` (+ `1,206-1,214 B` off-chain AST) | **`104 B`** output-binding (`47 B` unsafe `SELF.id` micro-bench only) | `~120-160 B` output-binding (est.) |
| **Signature / Witness Size** | `2,496 B` raw (`2,508 B` ext, `depth = 10`) | `2,496 B` raw (`2,508 B` ext) + `1,214 B` AST | **`7,856 B`** (stateless) | **`548 B`** (`q=0` min) / `4,619 B` (deep) / **`5,777 B`** (fallback) |
| **Stateful Leaf Management** | Required (`R4` / AVL) | Required (`R4` / AVL) | **None (100% stateless)** | Stateful happy path + stateless fallback |
| **Script Block Cost (Valid)** | `20,804` | `23,392` | **`5,033`** (`104 B` custody fixture; `5,005` on `87 B` fixed-msg fixture) | `~380` (est. `q=0`) / `~5,033` (fallback) |
| **Script Cost (Tamper / Forgery / Malformed)** | `20,804` (same-length forgery fixture) | `23,392` (same-length forgery fixture) | **`5,033`** (1-nanoERG & `R4` tamper on `104 B`); **`5,005`** (forged / short / `65,000 B` malformed on `87 B`) | Unmeasured (hash-workload model only) |
| **Untaken Lazy `if` Branch Cost** | N/A | N/A | **`2`** | `~2` |
| **Projected Mainnet `1in/2out` Node Cost** | `34,207` (`0.428%`) | `36,795` (`0.460%`) | **`18,036` (`0.225%`)** (projection; `18,008` on `87 B` fixed-msg) | `~13,383` (`0.167%`, est.) |
| **Per-Verify Heap Allocation (JVM `ThreadMXBean`)** | N/A | N/A | **`1,680 B`** (`2.13`) / **`1,792 B`** (`2.12`) JVM SHA-NI; **`2,064 B`** (`2.13`) JVM no-SHA-NI; **`1,584 B`** Pure-Scala (each invariant across `1,143 B` and `8,192 B` msg); **`0 B`** net raw across `200` direct JVM calls (`65,536 B` malformed sig) | Unmeasured |
| **Single-Host JVM Latency (`3661a82a`, x86-64 JDK 17; NOT cross-arch bound)** | N/A | N/A | **SHA-NI ON (2.12/2.13):** Test 4 `234.8-268.5 us` typ (`2,143` tw) / `225.3-341.1 us` greedy (`2,398` tw) / **`364.7-453.2 us`** (`7.27-9.04 ns/JitCost`) direct `3,823` tw (Test 5: **`381.02-417.99 us`** / `7.60-8.34 ns/JitCost`); **Pure-Scala midstate:** Test 4 `462.4-590.5 us` typ / **`711.8-884.7 us`** (`14.20-17.64 ns/JitCost`) direct `3,823` tw (Test 5: **`739.99-789.12 us`** / `14.76-15.74 ns/JitCost`); **`-XX:-UseSHA256Intrinsics`:** default JVM-MD `1,614.2 us` (`32.19 ns`, Test 4) / **`2,986.43 us`** (`59.56 ns`, Test 5) vs Pure-Scala midstate **`953.3 us`** (`19.01 ns`, Test 4) / **`863.05 us`** (`17.21 ns`, Test 5). ARM64 unmeasured. | Selected warmed runs: **`45-53 us`** (`261` calls) / **`297-338 us`** (`2,150` calls); retained run: **`195 us`** / **`1,567 us`** |
| **Projected `1-sig/tx` Block (`1.27 MB`)** | `~233` tx/blk (cost-bound) | `~217` tx/blk (cost-bound) | **`~156` tx/blk** (size-bound, projection) | **`~597` tx/blk** at `13,383` cost/tx (or **`~500`** at `16,000` assumption) / `~210` (fallback) |
| **Adversarial Cost-Only Eval Ceiling (`8M` block)** | Cost-bound (`8M` budget) | Cost-bound (`8M` budget) | **`~1,600` calls/blk** at `50k` JIT (single-host `3,823`-tw proj across Test 4 & Test 5: `584-725 ms` SHA-NI / `1,139-1,525 ms` Pure-Scala midstate / **`2,583-4,765 ms` current default JVM-MD w/o SHA-256 intrinsics**; `~3,200` calls at `25k` JIT; ARM64 & `sigma-rust` unmeasured) | Needs matching cost calibration |

> **Worst-Case Block CPU & Adversarial WOTS+ Chain Calibration Note:** Two multiplicative factors govern worst-case block CPU for `verifySlhDsaSha2_128s`:
> 1. *Repeated-evaluation witness reuse:* Because it is a general boolean opcode, a hostile script can reuse one `7,856 B` witness across repeated calls inside a single transaction rather than paying `7,856 B` wire size per call. At `baseCost = 50,000` JIT (`5,000` block cost units), an `8,001,091` cost-only ceiling admits up to `~1,600` evaluations per block (`~3,200` at `25,000` JIT, before other transaction charges).
> 2. *Adversarial WOTS+ chain grinding (`up to 1.80x` tweakable-hash amplification vs uniform expectation; `1.78x` vs the `2,143`-tw ACVP fixture) & hardware-intrinsic sensitivity:* Under uniform 128-bit layer inputs, the exact expected WOTS+ step count is **`~267.12` steps per hypertree layer** (`~2,123` expected tweakable hashes = `253` fixed + `7 * 267.12`; the retained typical ACVP benchmark fixture recorded `1,890 / 7 = 270.0` steps/layer = `2,143` tweakable hashes). Exhaustive enumeration over `csum in 0..480` proves the exact FIPS 205 per-layer maximum is **`510` WOTS+ steps** (`min = 45`), yielding **`3,823` tweakable hashes** (`3,584 F + 231 H + 1 T_14 + 7 T_35`, plus `2` `H_msg` SHA-256 calls = `3,825` total SHA-256 calls). Fast test-time greedy grinding reaches `~2,398` (`~63%`), whereas an offline adversary spending `~2^35..2^54` single-hash auth-node trials per layer on a reusable invalid-signature witness reaches `435..465` steps/layer (`86%-92%` of `3,823`; `510/layer` requires `~2^128`). The prototype therefore directly benchmarks the exact synthetic `3,823`-tweakable-hash workload through the production `computeHMsg`/`forsPkFromSig`/`xmssPkFromSig` paths (`benchmarkExactMax3823Workload`, multi-stage fingerprint `-82597732` verified bit-identically across JVM SHA-NI, JVM no-intrinsics, Pure-Scala, and in-tree Scala.js/Node, with `CountingEngine` verifying `3,584 F + 231 H + 8 T_l + 2 H_msg` calls and the derived `3,911`/`7,733` compression counts for the `1,143 B` fixture outside the timed loop). Low-power ARM64 boards without SHA extensions and `sigma-rust` remain unmeasured and MUST be benchmarked before any consensus freeze.

---

## 5. Complementary Role of `SHRINCS` (Optional Opcode `0xBB`)

`SLH-DSA-SHA2-128s` (`0xBA`) solves the primary engineering requirement: a **standardized, NIST FIPS 205, 100% stateless** post-quantum signature scheme with a **`104 B`** output-binding custody script.

Its sole trade-off is wire size (`7,856 B` per signature -> `~156` tx/block projected under Ergo's `1,271,009 B` `maxBlockSize`). **SHRINCS** (a compact stateful-first WOTS+C/XMSS tree paired with a stateless SLH-DSA fallback under one **`48 B`** composite public key, modeled in `ShrincsSha256Model`) offers a compelling optional companion (`0xBB` or versioned scheme selector):
- Minimal stateful spends (`q = 0`) drop to **`548 B`** (`~14.3x` smaller than `7,856 B`, with deeper stateful branches up to `4,619 B`); selected warmed hash-workload runs measured `45-53 us` (`261` SHA-256 calls), while the retained run measured `195 us`.
- Restoring a wallet from seed without state falls back safely to the stateless branch (**`5,777 B`**; selected warmed runs measured `297-338 us`, while the retained run measured `1,567 us`) without bricking funds.

Because `SLH-DSA-SHA2-128s` is already NIST-standardized under FIPS 205 whereas `SHRINCS` is still evolving in standardization, advancing a native `SLH-DSA-SHA2-128s` proposal (`0xBA`) cleanly without blocking on `SHRINCS` follows the **decoupled-layers** rule of RFC `#5447`.

---

## 6. Open Questions & Pre-Activation Requirements for Core Review

### 6.1 Closed in the Local Scala / `ergo-6.0.8.jar` Prototype (`3661a82a` & `f7a5cc3d`)

The following previously open Scala-side engineering items are now verified post-commit across **6 targeted JVM suites on Scala `2.12.21` (`76/76`)**, **6 targeted JVM suites on Scala `2.13.18` (`76/76`)**, **2 targeted in-tree Scala.js `scJS` suites (`6/6`, `56/56` official NIST FIPS 205 ACVP + `-82597732`)**, and in-process fixture replay against unmodified **`ergo-6.0.8.jar`**:

1. **Interface Decision Evidence (`0xBA` vs `SGlobal.11`):** Both options are implemented and tested in-process against unmodified `ergo-6.0.8.jar`. Option 1 (`0xBA`, `#1002 ChangedRule`) passes all tested soft-fork replay paths (`parseExtension`, same-block `(4,4)`, modeled P2P `(4,4)`, modeled UTXO reload `(1,1)`, and non-minimal VLQ same-block `(4,4)`). Option 2 (`SGlobal.11`) is proven non-drop-in on unmodified `ergo-6.0.8.jar` (`#1016` `NoSuchElementException` and `#1011` `(4,4)` hard-fork conflict) and requires a preparatory pre-v7 node release if chosen.
2. **In-Process `ergo-6.0.8.jar` Differential, Wire & Soft-Fork Replay Parity:** Verified `160/160` fixed-corpus rows byte-identical to `6.0.8` (SHA-256 `654D7711...`), `75,000`-evaluation adversarial fuzz parity (`25,000` boxes x `(4,4)/(1,1)/(5,5)` -> `75,000/75,000` exact parity on parse outcomes, recorded reader fields, and 32-bit `Arrays.hashCode` reserialization hashes, with all `1,968` Option 1 and `6,400` Option 2 row differences confined to expected `rt`/`ver`/`hd` metadata on PQ-bearing boxes: `1,317` Opt1 `L(1002)->L(1021)` / `5,204` Opt2 `L(1011|1016)->L(1022)` rule reclassifications on invalid `v0..v5` boxes plus `651` Opt1 / `1,196` Opt2 `rt`/`ver`/`hd` updates on valid `v4`/`v5` PQ parses, covering `v0..v5` headers, non-minimal VLQs, nested `BoxConstant`s with `ConstantPlaceholder(0)` in `R4`, `DeserializeContext`, and register smuggling), non-minimal VLQ `createTxId`/`boxId`/`spendMsgToSign`/`spendTxId` bit-for-bit parity, smuggling hard-reject parity (`poison_ext`/`poison_r4`), exact multi-output call-depth parity (`53/54` Option 1, `50/51` Option 2), `SubstConstants` & `v0|seg Option[Int]` `.template` parity, `17`-rule `69 B` v5/v6 SDK `SigmaValidationSettings` parity, `CheckNestedTreeVersionV7` (`#1022`/`#1023`) forward soft-forkability, and O(N) bounded memoization closing `2^60` `ValDef` `STuple` DAG DoS and `sourceContext` aliasing across JVM and Scala.js.
3. **Same-Host Reference Opcode Calibration (SHA-NI ON & OFF):** Measured `VerifySlhDsa` (JVM-MD default and Pure-Scala midstate) directly alongside `ProveDlog`, `CalcBlake2b256`, `CalcSha256`, and `Global.powHit` on x86-64 JDK 17 with SHA-NI enabled and disabled (`-XX:-UseSHA256Intrinsics`).

### 6.2 Remaining Pre-Activation Requirements Before Any Upstream PR or Mainnet Proposal

Before proposing any upstream `sigmastate-interpreter`, `sigma-rust`, or `ergo` PR, maintainers and reviewers must still close:

1. **Full-Repository `sigmastate-interpreter` CI & Node Integration Testing:** Run the complete `sigmastate-interpreter` Scala `2.12`, Scala `2.13`, and Scala.js test suites (including `ScriptVersionSwitchSpecification` and all remaining `*Spec*.scala` files beyond the `6` JVM + `2` JS targeted suites) plus live multi-node Testnet/DevNet soft-fork activation testing.
2. **`sigma-rust` Port & Cross-Implementation Differential Parity:** Implement `SLH-DSA-SHA2-128s` (`no_std`-compatible zero-per-hash-allocation midstate verifier), `v4` `0xBA` wire/AST/serialization support, `56/56` NIST FIPS 205 ACVP + `-82597732` bit-exact parity against JVM and Scala.js, and release benchmarks vs `ProveDlog`/`CalcBlake2b256`/`CalcSha256`.
3. **Physical Low-Power Hardware Cost Calibration (ARM64 / Non-SHA-NI Reference Nodes):** Benchmark the exact `3,823`-tweakable-hash workload on physical low-power ARM64 and non-SHA-NI reference node hardware (JVM + `sigma-rust`) alongside `ProveDlog`, `CalcBlake2b256`, `CalcSha256`, and `Global.powHit` before freezing consensus `baseCost`, and decide whether JVM nodes should auto-select the midstate SHA-256 backend when hardware SHA-256 intrinsics are absent.
4. **Hash Function & Rule B Continuity Confirmation:** Confirm staying on standard FIPS 205 `SLH-DSA-SHA2-128s` (SHA-256, aligning directly with official NIST ACVP vectors and standard cryptographic libraries; hardware-wallet and HSM signing interoperability remains untested) and confirm that Rule B Scheme `2` (`expand(leaf(0, 2, 0, 0), "slh-dsa-sha2-128s", 48)`) in `DRAFT-EIP-RULE-B-KEY-DERIVATION.md` maps directly to `verifySlhDsaSha2_128s` keys with zero seed migration required.
5. **Pre-Audit Disclaimer:** This document and the local `0xBA` / `SGlobal.11` prototypes are research specifications for community review. They are NOT activated on Ergo Mainnet or Testnet and have NOT undergone an independent external human consensus audit.
