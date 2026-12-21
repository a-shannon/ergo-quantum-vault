# SLH-DSA-SHA2-128s verification and vault policy

For a worked Hybrid example and the optional offline Ergo transaction replay, see the [independent review guide](REVIEW.md).

The [Hybrid network transactions](NETWORK.md) are separate observations. Lean does not parse those blocks or verify their inclusion.

`Slh.stubVaultExact` connects the 64-byte wrapper to the local decision
when extension 7 contains the expected program, the wrapper commits to
its hash and decoding and evaluating those bytes implements the projected
route in the same context. The last condition is an assumption, tested on
the JVM, not a proof of the Sigma interpreter. See [Wrapper](#wrapper).

`Slh.vaultExact` connects the projected Pure and Hybrid standalone scripts
to the local decision in `policySpec`. It covers the transaction digest,
the key and signature supplied to the core, and the proposition returned
by each branch. A request to prove knowledge of a discrete logarithm is
not a completed spend. The theorem assumes a well-typed view, the bounds
below, a 32-byte primary key and two hash functions with 32-byte outputs.
It does not establish that a node accepts the transaction.

`Slh.verifyExact` relates the core extracted from the pure and hybrid scripts
to a separate specification in Lean. Give it a 32-byte active public key, a
signature, a message and any hash function returning 32 bytes. The core returns
false for a length other than 7856. Otherwise it compares the reconstructed
root with the last 16 bytes of the key. This is pure SLH-DSA with an empty
context. It is not a proof of transaction acceptance or of SHA-256.

The reference is [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205), Table 2,
with `n=16, h=63, d=7, h'=9, a=12, k=14, m=30, lg w=4`.
Section 5 gives `len1=32`, `len2=3` and `len=35` for these parameters.
Byte indices start at zero and upper bounds are exclusive. The initial source
is `StatelessSlhDsaVaults.scala` at `d10173e7bbe7a9125ebce80c3f90ec65006803d6`.
`Gen.lean` identifies the two compiled fixtures by SHA-256, not by a wallet
address or by a hash of the shared arithmetic alone.

## Reproduce from the repository root

Use JDK 17, sbt 1.10.7, Scala 2.13.16, sigma-state 6.0.3 and Lean 4.24.0
with its bundled Lake and Std. There are no Mathlib or external Lake packages.

```sh
sbt 'Test / runMain ergo.quantum.SlhIndexModel' 'testOnly ergo.quantum.SlhIndexSpec ergo.quantum.SlhSignatureSpec ergo.quantum.SlhCoreSpec ergo.quantum.SlhPolicySpec ergo.quantum.SlhStubSpec'
cd formal
lake build Proof
lake env lean Audit.lean
lake env lean --run Replay.lean ../target/slh-index-vectors.txt ../target/slh-layout-vectors.txt ../target/slh-wots-vectors.txt ../target/slh-chain-vectors.txt
lake exe CoreReplay ../target/slh-core-vectors.txt ../target/slh-acvp-vectors.txt
lake exe PolicyReplay ../target/slh-policy-vectors.txt ../target/slh-policy-full.txt ../target/slh-stub-guard.txt ../target/slh-stub-full.txt
```

`runMain` writes `Gen.lean`, `CoreGen.lean`, `PolicyGen.lean` and `StubGen.lean` under `target/`.
The normal `sbt test` run independently regenerates all four in memory and requires
byte equality with the files in `formal/`, including line endings and the two
fixture hashes in `Gen.lean`. The generator
emits LF even if Git checks out the Scala source with CRLF. Review any
diff before replacing any generated file. Rerun the proofs, audit and replay
after a change. Do not copy a new hash into the model by hand.

## What is checked

`SlhIndexModel` compiles the production scripts with synthetic testnet
parameters under `VersionContext(3,3)`. It requires each serialized standalone
verifier to equal its frozen template instantiation. It deserializes those
bytes, projects the expressions with `SlhSignatureModel` and `SlhCoreModel`,
and emits one set of definitions only
if both variants agree. The extractor checks binding order, the ordered
`0..34` table, the seven layers and the 12-step fold nested inside the
14-lane FORS fold. The arithmetic and core tests evaluate subexpressions.
The policy tests also evaluate unmodified standalone scripts, as detailed below.

`Prim.lean` uses bit vectors for bytes, sign extension, masks and shifts.
It models signed 32-bit arithmetic and narrowing with `Option Int`. An
out-of-range result, a zero divisor or a failed operand on the selected
path produces `none`. Division truncates toward zero. The proofs show that
the extracted checked operations return `some` of the specified value on their
domains. The checks apply before any narrowing could discard high bits.

`Audit.lean` checks the dependencies of every declaration in `Prim`,
`Gen`, `Proof`, `Layout`, `Wots`, `Chain`, `CoreGen`, `Assembly`, `Paths`,
`Verifier`, `Vault`, `PolicyGen`, `Policy`, `StubGen`, `Stub`, `Wave2Theorems`,
`Wave4Theorems` and `Wave5Theorems`. It rejects local postulates and allows
only `propext`, `Classical.choice` and `Quot.sound` as dependencies.

The 202 audited entries cover 194 named theorems and 8 `Bounds` projections.
Each requires a distinct `#print axioms` command. The theorem count includes
19 from [Wave 2](Wave2Theorems.lean), 43 from [Wave 4](Wave4Theorems.lean)
and 39 from [Wave 5](Wave5Theorems.lean). Lean also checks dependencies of
internal names, generated equations, constructor lemmas (`sizeOf_spec`, `inj`,
`injEq`) and the `GuardTrace.brecOn`, `VaultTrace.brecOn` and
`SplitTrace.brecOn` recursors. These do not add entries to the count.

## Wave 4 mathematical models

The 43 Wave 4 theorems are standalone mathematical proofs. The module
imports only `Std`. No automatic correspondence with deployed ErgoScript
or runtime code follows from these proofs.

For WOTS+C, distinct digit vectors with the same sum must differ in both
directions. With 32 base-16 digits of sum `S`, verification takes `480 - S`
chain steps. `wotsCCountExact` counts the words of sum `S` without double
counting. The trial bounds describe expected attempts only under independent,
uniform sampling.

### Guard histories

`guardTraceNoDuplicateLeaf` covers Leaf 0 histories with monotone counters
and fixed XMSS roots. Each guard uses an index at most once in that history.
Different guards may use the same index. The separate on-chain
[Leaf 1 recovery rule](../src/main/scala/ergo/quantum/ZeroForkShrincsVaults.scala)
requires `outR5(g) != inR5(g)` or `outR4(g) >= inR4(g)` for every guard `g`.
This prevents a counter rollback from reusing a WOTS leaf under an unchanged
key. A reset requires rotation to a fresh XMSS root. The comparison checks
only the previous key, so operators must never restore a retired one.

### Mixed block capacity

For a fixed number of fallbacks, `zeroForkFallbackParity` and
`nativeFallbackParity` maximize the total transaction count under the cost
and size limits. Shrinking the fallback adds zero transactions per block
through the shares below. Two assumptions determine that result.

1. Both the 8,106 B and 3,020 B fallbacks cost 18,036 block cost units per
   transaction. A cheaper compact verifier could fit more transactions
   before the size limit binds.
2. Both mixes assume the native Layer 2 `0xBA` soft-fork fallback. In
   `zeroForkFallbackParity`, only the fast path is zero-fork. The actual
   zero-fork Leaf 1 fallback is 9,499 B at roughly 81,000-82,000 block cost units.
   The [benchmark](../docs/SHRINCS-ERGO-FEASIBILITY-AND-BENCHMARK.md) reports
   89-90 transactions per block at a pool median of 81,070. With a fixed cost
   `c`, the maximum is `floor(7,476,734 / (c + 2,496))`. That gives 89 at
   81,070 and drops to 88 at 81,513. The `F2_P_p2mr_leaf1_slhdsa_Blake2b_S320`
   replay measured 81,683 block cost units, so 88 transactions fit at that
   cost and across the full 81,000-82,000 range.
   One Leaf 1 fallback lowers the P2MR mixed maximum from 334 to 331.

| Fast path | Last equal maximum (fallbacks/total) | First difference (8,106 B vs compact) |
| --- | --- | --- |
| P2MR | 118/344 (34.30%) | 119 fallbacks, 343 vs 344 transactions |
| Native | 131/381 (34.38%) | 132 fallbacks, 378 vs 381 transactions |

| Transaction | Wire size | Block cost per transaction and source |
| --- | --- | --- |
| P2MR fast path | 1,365 B with a 138 B P2MR stub and 528 B `R*`-folded WOTS+C signature | 19,866. The offline `F2_P_p2mr_leaf0_Blake2b_S320` replay measured both values on unmodified `ergo-6.0.8.jar`. |
| Native fast path | 814 B = 548 B + 266 B (signature plus one-input, two-output overhead) | The token-free [Option A `UXMSS ctr=0` row](../docs/SHRINCS-ERGO-FEASIBILITY-AND-BENCHMARK.md) in section 5 projects 16,636 = 13,003 + 33 + 3,600 (base, digest wrapper and verifier). |
| Native `0xBA` fallback | 8,106 B = 7,856 B SLH-DSA-SHA2-128s + 250 B for one input and two outputs | The [Layer 2 projection](../docs/DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md) gives 18,036 block cost units = 13,003 base + 5,033 for the full custody script. |
| Hypothetical compact fallback | 3,020 B = 2,754 B signature + 266 B conservative overhead | 18,036 by assumption, to isolate the effect of size. |

For a 32 B digest, the `0xBA` opcode alone costs 50,008 JIT units. Under
`JitCost.toBlockCost` (`value / 10` integer division), that converts to
5,000 block cost units. The 5,033 figure includes the rest of the script.

The compact estimate allows 16 B more overhead than `0xBA`. Both Lean proofs
also check 3,004 B = 2,754 + 250. Both compact sizes stay strictly cost-bound
throughout the feasible range. The cutoffs remain 118/344 and 131/381 because
only the 8,106 B fallback pushes the cost-limited block past `maxBlockSize`.

The [budget inputs](../scripts/ergo-pq-migration-simulator.mjs) use mainnet
epoch height 1,934,336 (8,001,091 block cost units and 1,271,009 B) and the 6.0.8
miner's 500,000-unit reserve. The block assembly replay measured 14,059 units
and 424 B for emission, plus 10,298 units and 2,496 per user transaction for
fee collection. That leaves 7,476,734 units before per-transaction charges.
Lean uses inclusive limits and omits fee-collection bytes. Using the miner's
strict comparisons gives the same [cutoffs](REVIEW.md#check-the-capacity-cutoffs)
for these inputs.

At a uniform charge of 16,636 plus 2,496 for fee collection, the Native
maximum is 390 transactions. With 8,106 B fallbacks, `nativeUniformParity`
allows that many through 130 fallbacks by size. Charging each fallback
18,036 instead adds 1,400 units per fallback. At 390 transactions,
`nativeFixedThreshold` then requires `f <= 10` to stay within budget.

### Burn-On-Expire

In [the contract](../src/main/scala/ergo/quantum/ZeroForkBurnAndZeroJoin.scala),
anyone can arm the vault or burn the hash-lock path at expiry without owner
authorization. Only reveal requires the preimage `s`. The SLH-DSA fallback
requires the owner's SLH-DSA signature. Lean models balances and timing
without checking those witnesses.

During `[armH + k, armH + tExpire)`, the model lets reveal return an unarmed
remainder up to principal plus bond. This conservatively overestimates the
available payout because the contract refunds the challenger's bond minus
the fee to the proposition committed in `R6`. At expiry, burning preserves
at least the principal if the bond covers the fee. The transition is
permissionless, but someone must execute it.

`slhDsaOnlyIrreversible` rules out rearming that single vault box once it
enters the SLH-DSA-only state. A later SLH-DSA spend can fund a new vault box.

## Wave 5 mathematical models

[Wave 5](Wave5Theorems.lean) extends the Wave 4 counting and block budget
proofs. Its 39 theorems cover combinatorics, arithmetic and abstract state
machines. They provide no QROM or EUF-CMA reduction. The template semantics,
wire sizes and transaction costs in block cost units are inputs to the proofs. The
[review guide](REVIEW.md#review-the-wave-5-assumptions) gives boundary checks
for each group.

### Split-R* trials and device state

Of the `2^128` strings of 32 base-16 digits, exactly
`44383521204130784290044027201113527` have sum 320. For one device prefix,
`splitRFailureBounds` raises the exact miss fraction to each trial count.
The probability interpretation assumes independent uniform draws.

| Trials | Expected hits, strict interval | Failure probability |
| ---: | ---: | ---: |
| `2^16` | (8, 9) | below `2^-12` |
| `2^17` | (17, 18) | below `2^-24` |
| `2^18` | (34, 35) | below `2^-49` |

`splitRNoReuse` covers every finite trace of one durable device without
rollback or cloning. A retry changes the 96-bit prefix and keeps the leaf.
The retry cap excludes the initial attempt. The device must persist the
consumption of a leaf before release. If it loses the pending signature,
it skips that leaf. Released indices are distinct, and the current and
recorded retry counts stay within the cap.

### J3 template delegation

A checking Follower compares the length and all bytes outside the 32-byte
key slot with a trusted template. Given a valid creation height (the Nat
model's `created <= height` precondition stands in for Int subtraction in
the contract's `(HEIGHT - c0) < 1051200` check) and input zero's age below
1,051,200 blocks, rent cannot bypass the Leader. In an
accepted transaction, `j3LeaderSoundness` then forces the Leader route.
The carrier ends in `00 01 0e 20 || H_outputs`, and every checking Follower
reads the same recomputed digest from R4. `j3FollowersAgree` follows from
that shared R4 register; the substantive content `h = hOutputs` sits in
`j3LeaderSoundness`. This assumes the template's
dispatch rule and a shared hash computation. Lean does not execute the
compiled script or establish collision resistance.

For `k` inputs, `j3LinearLimits` gives a maximum of 125 under the 98,304 B
relay limit using `152 + 782k` bytes. The separate limit of 1,000,000 block
cost units permits 138 using `10,300 + 7,151k`. These affine estimates do not
guarantee mempool admission.

`j3MeasuredCosts` compares the affine cost with three Pack 3 transactions.

| Pack 3 row | Inputs | Measured block cost units | Estimate minus measurement |
| --- | ---: | ---: | ---: |
| `J3_sweep_k125` | 125 | 904,168 | 7 |
| `M_J3_k138` | 138 | 997,129 | 9 |
| `M_J3_k139` | 139 | 1,004,279 | 10 |

### Consolidation capacity

With a 500k reserve, the [Wave 4 budget](#mixed-block-capacity) leaves
7,476,734 block cost units and 1,270,585 B. Lean fixes the size and cost
of each Pack 4 pool's first transaction and adds 2,496 block cost units
per transaction for fee collection. Each maximum fits both limits.
One more transaction would exceed the cost budget.

| Pack 4 row | Inputs per transaction | Bytes | Block cost per transaction | Transactions per block | UTXOs per block |
| --- | ---: | ---: | ---: | ---: | ---: |
| `p2pk40` (classical P2PK) | 40 | 3,792 | 122,996 | 59 | 2,360 |
| `wv2c_opt40` (Zero-Copy anchor) | 40 | 4,098 | 114,523 | 63 | 2,520 |
| `wv2c_opt200` (Zero-Copy anchor) | 200 | 15,139 | 511,100 | 14 | 2,800 |
| `wv2c_49M` (baseline) | 1,404 | 98,277 | 3,699,612 | 2 | 2,808 |

With a 500k reserve, the three W_v2-C rows span 2,520 to 2,808 UTXOs per
block against 2,360 for classical P2PK. At `M=40`, reaching 2,520 requires
the Zero-Copy anchor. Plain W_v2-C (`wv2c_40`) ties classical 40-input P2PK
at 2,360. The 1,404-input baseline needs the 4,900,000-unit transaction
policy because its cost exceeds the 1,000,000-unit limit.

With zero reserve, the same three W_v2-C rows span 2,720 to 3,000 UTXOs
per block against 2,520 for classical P2PK. The [Pack 4 replay](REVIEW.md#check-consolidation-against-pack-4)
supplies the zero-reserve results and the plain `M=40` comparison.

### Zero-Copy P2MR parity

Pack 4 row `B1_P2MR_Opt3_zeroCopy_winner` measured 1,304 B and 17,856
block cost units for the fast path. A block fits 367 fast transactions.
The mixed calculation makes two assumptions.

1. The 8,106 B fallback and both hypothetical compact fallbacks (3,020 B
   and 3,004 B) each cost 18,036 block cost units before fee collection.
2. The fallback uses native `0xBA` after a soft fork. The calculation
   excludes the zero-fork Leaf 1 verifier.

Each fallback adds 180 units. For a fixed count `0 ≤ f ≤ 364`, both compact
variants attain `floor((7,476,734 - 180f) / 20,352)` transactions.
`zeroCopyFallbackParity` proves that the 8,106 B variant matches this
maximum exactly when `f ≤ 116`. The last equal share is **116/366 = 58/183**
(approximately **31.693989%**). At `f = 117` the maxima are **364 vs 366**.
`zeroCopyStrictLoss` rules out a return to parity at any higher feasible count.

### Fixed-sum Winternitz profiles

For every base `w ≥ 2` and length `L`, `winternitzAntichain` proves the
Sperner property for words of equal sum. Componentwise order holds exactly
when the words are identical. Wave 4's digit recurrence gives the exact
count at sum `S`. Verification takes `L(w - 1) - S` chain steps.

The five profiles selected by the sweep give strict bounds on mean trials assuming
independent uniform draws over all `w^L` words, including the extra bits
in the base-8 and base-32 rows.

| Base | Length | Sum | Space | Steps | Mean trials, strict interval |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 16 | 32 | 344 | `2^128` | 136 | (246569, 246570) |
| 16 | 32 | 352 | `2^128` | 128 | (1005639, 1005640) |
| 8 | 43 | 205 | `2^129` | 96 | (30698, 30699) |
| 4 | 64 | 128 | `2^128` | 64 | (14670, 14671) |
| 32 | 26 | 570 | `2^130` | 236 | (76557, 76558) |

## Digest indices

Algorithms 2, 4, 13, 17 and 20 (lines 9 to 13) describe the indices. Only
the first 30 bytes of the 32-byte hash block contribute to them.

| Producer and consumer | Preconditions and conclusions | Single-change controls in `SlhIndexSpec` |
| --- | --- | --- |
| Signed operations | `checkedOfBounds`, `addSafe` and `mulSafe` preserve an integer, sum or product in the signed 32-bit range. `divSafe` and `remSafe` also require a nonnegative dividend and nonzero divisor. `rejectedOperations` checks specific overflows, zero divisors and narrowing of out-of-range values (`-2147483649` and `4294967807`). | A child mask of `2^32 + 511` keeps the low bits but causes the Sigma cast to throw on the all-255 block. |
| Byte conversion into leaf and FORS digits | For every byte, `byteExact` proves signed widening followed by adding 256 to negative values gives the unsigned value. | Change each of the five corrections separately. |
| Digest to initial tree and leaf | `appendByte` gives big-endian accumulation. For every 32-byte block, `treeExact` gives bytes 21 to 27 modulo 2^54; `leafExact` gives bytes 28 to 29 modulo 512. | Change the tree mask or leaf modulus. `Kernel.observe` rejects lengths 31 and 33 in the harness, not in the script. |
| Tree and leaf to first layer | For tree < 2^54 and leaf < 512, `packedExact` gives `tree * 512 + leaf`, with bit 63 clear. `initialExact` proves this for the extracted pair from any digest. | Change the left shift. |
| Layer to next layer | For any nonnegative signed 64-bit state, `splitExact` gives a checked remainder and nonnegative quotient by 512. `ascendExact` gives division by 512^steps. For every digest, `layerExact` relates each step to the separate leaf/tree recurrence of Algorithm 13 and `pathEnds` gives zero after seven steps. | Change the child mask or arithmetic right shift. Shorten the layer fold. |
| FORS lane to digest window | For lanes 0 to 13, `windowExact` gives `3 * floor(lane / 2)` with last byte below 21. | Change the stride, shorten either FORS fold or reverse the table. |
| Window to FORS leaf address | For each such lane and any three bytes, `forsExact` selects the upper 12 bits for even lanes and the lower 12 for odd lanes. The base is `lane * 4096 + digit`, below 57344. | Change the high digit multiplier, low digit modulus or tree stride separately. |
| Digest to FORS leaf address | `dropSuffix` removes any suffix of the zero-extended big-endian byte sequence by division. For every digest and lane 0 to 13, `digitExact` identifies the selected digit with the corresponding big-endian 12-bit group of the first 21 bytes. `indexedBaseExact` combines the checked offset and base with that specification. | Compare both variants to a separate implementation of the Algorithm 4 bit buffer. |

Both variants undergo every mutation. Each ordinary arithmetic change must
alter the intended definition and output, not just the hash. The out-of-range
cast must fail at evaluation. Structural changes must fail at extraction.

The differential test uses seed `0x205128`. Of 5120 blocks, 3072 consist
entirely of edge bytes (including constant blocks) and 2048 use uniform bytes.
For each block, Sigma evaluates the actual projected expressions from both
verifiers. These are synthetic inputs, not NIST test vectors. A separate
Scala `BigInt` reference consumes bytes until it has each 12-bit digit and
advances the leaf and tree separately. Packing and window offsets are local
representation checks, not FIPS requirements. Both variants must match the
reference before the test writes one shared row. `Replay.lean` evaluates
`Gen` on the same input and compares all 45 outputs: tree, leaf, packed state,
seven child/parent pairs and fourteen offset/base pairs.

## Signature layout

Algorithm 20, lines 1 to 3 and 5 to 7, specifies the size and outer split.
Algorithms 17, 13, 11 and 8 give the inner coordinates. `Layout.lean` treats
each part as a `Piece` with its own bounded coordinates. This is a statement
about raw endpoints, not how many times the VM executes a read.

| Bytes | Parts in order |
| --- | --- |
| `[0,16)` | Randomizer `R` |
| `[16,2928)` | 14 FORS groups of 208 bytes: one secret and 12 authentication nodes each |
| `[2928,7856)` | Seven layers of 704 bytes: 35 WOTS+ parts followed by nine XMSS authentication nodes each |

| Theorem | Preconditions and conclusions | Controls in `SlhSignatureSpec` |
| --- | --- | --- |
| `lengthExact` | For any natural length the extracted equality is true exactly at `(1 + 14 * 13 + 63 + 7 * 35) * 16 = 7856`. | Check extension 1, the presence test and its link to the guarded branch structurally. Evaluate the size equality with a present value. Change the slot or length. |
| `boundsExact` | For every piece, the two checked endpoints are `16 * slot` and `16 * slot + 16`, with `slot < 491`. | Compare both raw endpoints and the bytes returned by Sigma with a sequential cursor. Change starts, strides, ends and the XMSS fold length. |
| `slotInjective`, `slotComplete` | Equal slots imply equal pieces. Every natural slot below 491 has a piece. | Walk all 491 pieces in order on a signature with distinct blocks, checking the cursor at 2928 and 7856. |
| `coversExact`, `signaturePartition`, `outsideSignature` | A piece covers byte `position` iff its slot equals `position / 16`. Every position below 7856 belongs to exactly one piece. No piece covers a position at or beyond 7856. | A last end of 7857 still returns the same 16 bytes in Sigma. The endpoint comparison detects what a byte comparison alone misses. |

For seed `0x205491`, 3072 of 5120 trials draw bytes and coordinates from
edge pools and cycle through ten lengths. The other 2048 sample uniformly.
Each trial uses **separate** inputs for the size test and for the five reads
on a 7856-byte array. Scala checks the slice contents for each variant.
Lean checks the coordinate ranges and calls `Piece.bounds` on the same
five pieces. It compares 11 outputs: the length equality and ten endpoints. It never needs
the signature bytes. The coordinate ranges and the reference cursor are
independent of the formulas emitted into `Gen.lean`.

## WOTS+ digits and checksum

For Algorithm 8, lines 1 to 7, the specification in `Wots.lean` specializes
Algorithms 3 and 4 to base 16. The checksum is the sum of the complements
of 32 digits. `alignedSuffix` shifts it left by four bits, splits the result
into two big-endian bytes and takes their first three digits. The extracted
script instead divides the unshifted sum directly. The last theorem compares
the complete ordered lists, not just the sums.

| Theorem | Preconditions and conclusions | Controls in `SlhSignatureSpec` |
| --- | --- | --- |
| `subSafe`, `wotsStepExact` | Signed subtraction succeeds if the difference fits in 32 bits. For any byte and previous sum in 0 to 450, the extracted step appends the high then low digit and adds both complements. | Change signed conversion, division, remainder, digit order or the increment. |
| `messageDigitsExact`, `wotsFoldExact` | Any byte list has twice as many digits, each below 16, and sum of complements at most 30 times its length. For a natural previous sum plus that bound at most 480, the modeled fold yields exactly these digits and the updated sum. | Change the initial sum, byte index or fold length. Evaluate the compiled 16-step fold on each node. |
| `wotsSuffixExact` | For every sum from 0 to 480, the aligned value fits in two bytes and the three extracted digits equal the specification, each below 16. | Change each suffix expression independently. Include every possible sum. |
| `wotsExact` | For any 16-byte node, the result is the sum (at most 480) followed by exactly 35 digits in order, each below 16. | Check the digit lookup and upper limit of the chain slice structurally. The 15- and 17-byte rejections are harness checks only. |

For seed `0x205035`, 5120 distinct nodes include 3072 edge cases, 481 cases
constructed to cover each possible sum and 1567 uniform draws. Scala compares
the compiled fold and appended digits to independent `BigInt` extraction and
big-endian `ByteBuffer` serialization. Lean replays all 36 outputs. The sum
is an observation for testing, not an extra digit passed to a chain.

## WOTS+ chain steps and addresses

Algorithm 8, lines 8 to 11, starts each chain at the corresponding signature
piece. Algorithm 5 visits indices from the digit through 14. For digit 15
the result is the original piece. For digit 0 the result takes 15 hashes.
The extractor matches the inner fold in the append to the chain accumulator,
checks that it starts at the same slice as `wotsPart`, and follows the
compiled inputs of the truncated SHA-256 call. It also checks that the
tree sent to the address is the parent passed to the next layer.

Section 4.2, Figure 3, assigns type 0 to `WOTS_HASH`. Section 11.2, Figure 18
and Table 3, compress a 32-byte address to 22 bytes. `Chain.lean` builds the
full address by repeated division by 256, then keeps bytes 3, 8 through 15
and 19 through 31. The extracted code instead concatenates the fields
directly. `Prim.lean` checks the signed layer cast and reads big-endian
bytes by shifting fixed-width words. All offsets here are in the compressed address.

| Bytes | Field and domain | Control in the two compiled variants |
| --- | --- | --- |
| `[0,1)` | Layer 0 to 6 | Replace the byte with four bytes, or use a single zero byte at layer 6 and check byte 64. |
| `[1,9)` | Tree, packed state divided by 512, below `2^54` | Break the shared parent binding, substitute the packed state only in the WOTS+ address, or mask the parent before serialization. |
| `[9,10)` | Type 0 | Change to 5 and check byte 73 of the hash input. |
| `[10,14)` | Key pair, packed state modulo 512 | Substitute the layer for the leaf, or use the chain index and check byte 77. |
| `[14,18)` | Chain 0 to 34 | Substitute the leaf and check byte 81. |
| `[18,22)` | Hash step 0 to 14 | Substitute the leaf and check byte 85. |

Section 11.2.1 defines `F` here as the first 16 bytes of SHA-256 over
`PK.seed || zero[48] || compressed address || previous node`. The 16-byte
seed is the first half of a 32-byte key. The 16-byte node starts at byte 86
of this 102-byte input. No bytes from the second half of the key belong in it.

| Theorem | Preconditions and conclusions | Controls in `SlhSignatureSpec` |
| --- | --- | --- |
| `stepsExact`, `stepBounds` | For a digit below 16 the extracted list equals the ordered range of length `15 - digit` starting at that digit. Every step is below 15. | Shorten the table or the slice. Compare every index, including the empty range. |
| `wotsSchedules` | For every 16-byte message node and chain below 35, the output after the checksum header contains a digit below 16 at that position, with that exact schedule. | Change the lookup index. Compare the selected digit with a separate base-16 conversion. |
| `compressionExact` | For any natural fields the selected bytes of the full type-0 address equal the direct concatenation of the low bytes of each field. | Compare with a big-endian 32-byte `ByteBuffer` followed by three copies. |
| `intBytesExact`, `layerByteExact` | A natural number below `2^31` survives signed 32-bit conversion before serialization. A layer below 7 survives the checked signed byte cast. | Cross byte boundaries in the packed state and change the width of the layer. |
| `addressExact`, `layerAddressExact` | For a nonnegative signed 64-bit state and in-range fields, the extracted address equals the 22-byte reference, with a tree below `2^54`. At each of the seven layers of any digest it uses the pair from `layerIndices`. | Change each field separately as listed above. |
| `inputExact` | Under the same bounds, for a 32-byte key and 16-byte node the complete input equals the reference and has length 102. | Shift the seed or read it from the digest. Shorten the padding, change its last byte, reorder the input or replace the accumulator. |
| `runChainExact` | Under those bounds, for a digit below 16 and any function returning 32 bytes on 102-byte inputs, the extracted fold returns the same 16 bytes as the reference fold. | Shorten the initial signature slice, change the hash primitive, shorten or shift the truncation, or reverse the outer append. Compare the original Sigma fold, its individual steps and a Java `MessageDigest` reference. |

Two tests use different digit sources. The first injects digits at the
digit-fold result to exercise all `7 * 35 * 16 = 3920` combinations. Some
injected checksums cannot arise from a message. The second uses the actual
compiled digit fold on 5120 synthetic nodes (seed `0x205015`). It draws
3072 rows from edge pools and 2048 uniformly. The layer state holds the
message node in this test and a separate zero buffer for injected digits.
Only the signature piece initializes the chain. The packed states need not
be reachable at the chosen layer. Scala checks every preimage and the final
value of each chain in both tests. The Java comparison tests input construction
and iteration, not the independence or correctness of the SHA-256 providers.

Only the second test writes `target/slh-chain-vectors.txt`. Each row has
68 inputs: layer, state, chain, probe index, 32 key bytes, 16 starting bytes
and 16 message bytes. Lean compares 119 values: the digit, step count, 15
slots padded with 15, and one 102-byte input built **separately** from the
starting bytes and probe index. The probe does not add a hash to the chain,
even for digit 15. `Replay.lean` does not run `Gen.runChain` or replay
SHA-256 outputs. `runChainExact` proves the fold separately under its
output-length hypothesis.

## From message to root

`SlhCoreModel` starts at the final byte equality. In the pure script that
Boolean feeds `sigmaProp`; in the hybrid script it guards a further branch.
The projection stops at the Boolean. It substitutes the active key, signature
and result of the transaction's output fold. The index table and four zero
bytes come from the compiled environment. The projected comparison must have
exactly these five free bindings. `observe` also exports the complete message
hash block, FORS public key and final root, and checks for zero residual state.
`evaluate` runs the projected equality separately.

This is a specialized translator. It checks the hash calls, truncations,
concatenation order, coordinate sources, fold inputs, accumulator uses and
output selections before emitting fixed Lean forms for those shapes. It
emits the address tags and path arithmetic from the AST. FORS and XMSS must
agree on the height, parent and parity expressions. The generated definitions
use the previous projections for all signature slices, WOTS+ digits, chains
and index arithmetic. The translator checks that the signature binding and
7856-byte guard, randomizer and authentication slices, FORS secret and base
index, packed initial state and 35-chain fold agree with those projections.
The translation itself is trusted, not proved.

The following statements apply to a 7856-byte signature and a 32-byte key
unless stated otherwise. The hash may be any function on byte strings with
32-byte output. The reference uses the address formats of section 4.2 and
section 11.2, Figure 18. Section 11.2.1 gives the SHA2-128s instantiation.

| Source and theorems | Preconditions and conclusions | Controls in `SlhCoreSpec` |
| --- | --- | --- |
| Algorithms 20 and 24, `rootSlice`, `blockExact` | For any message the inner input is `R`, the key, two zero bytes and the message. The outer input is `R`, the seed, the inner result and a four-byte zero MGF1 counter. The block has 32 bytes, its prefix 30. The second half of the key has 16 bytes. | Reorder the salt and seed, change the hash or message order, replace the counter, or change either zero constant. |
| Algorithms 13, 17 and 20, `digestFields`, `trimDigest` | For any block, taking 30 bytes preserves the FORS digits, tree and leaf, all FORS roots and all layer transitions. The last two bytes of a 32-byte block do not affect the reconstructed root. | The cursor reference takes only 30 bytes. Both scripts return the full block for comparison. |
| `pieceExact`, `collectExact`, `bindKnown` | Each read returns the 16 bytes at the specified slot. For any count of successful 16-byte parts the appending fold gives the ordered concatenation of length `16 * count`. Binding a present value passes it unchanged. | Change the initial accumulators and reverse the append order separately. |
| `nodeAddressExact`, `nodeInputLength`, `nodeHashExact`, `nodeWidth` | Compressing the 32-byte address selects 1, 8 and 13 bytes. For a byte layer and tag, a 64-bit tree, pair below 512, height at most 12 and index below 57344, the projected hash matches the reference. The input has 86 bytes before the payload and the result has 16 bytes. | Change each domain tag, tree source, key pair or position. The reference serializes all 32 bytes first. |
| Algorithm 8, `endpointExact`, `wotsKeyExact` | Given a 16-byte message, nonnegative signed 64-bit state and layer below 7, each of 35 endpoints agrees with its type-0 chain. The type-1 compression takes 560 bytes in order, 646 including the prefix, and returns 16 bytes. | Change the type-1 hash, pair or accumulator. |
| Algorithms 11 and 17, `pathParity`, `siblingExact`, `pathExact` | For any lane and digit the global and local bits agree below level 12. Given an initial 16-byte node, at most 12 levels, global index below 57344, pair below 512 and matching bits, every parent uses the correct sibling order, height and global quotient. | Alter parity, height, parent division, address index and sibling order separately in each path. |
| Algorithm 17, `forsRootExact`, `forsKeyExact` | For every digest, each type-3 leaf and 12-level path gives the specified root. The 14 roots occupy 224 bytes. Type 4 consumes 310 bytes including the prefix and returns 16. | Change the leaf hash, truncation, index, root append or final compression. |
| Algorithms 11 and 13, `orderedFold`, `layerStepExact`, `hypertreeExact` | An ordered fold preserves the step invariant and 16-byte width. For any digest and 16-byte node each layer uses its own WOTS+ key, nine type-2 levels and the next tree state. All seven layers leave state zero. | Change the XMSS starting index, pair or transition. |
| Algorithm 20, `rebuildExact`, `verifyExact` | The reconstruction returns the specified 32-byte block, 16-byte FORS key and 16-byte root. For any signature length the guarded Boolean agrees with `verifySpec`, including rejection at every other length. | Alter the comparison or root source. Test valid and invalid signatures and check the extracted length test on adjacent sizes. |

## Mutation checks and replay

`SlhSignatureSpec` compiles each source change in each variant and records the
substitution and source and verifier hashes in `target/slh-{layout,wots,chain}-mutations.txt`.
Structural changes must fail at the named check. Each remaining mutation,
including a change to the required signature length, must change the extracted
definitions and prevent joint generation with the unmodified variant.
Two additional tests per variant change only the `pad48` constant in the
compiler environment. A 47-byte zero buffer must fail the length check.
A 48-byte buffer ending in 1 must fail the content check. These checks
preserve the expression shape and do not enter the source substitution logs.
Before inlining the WOTS+ step, the extractor traces its result back to the
two inputs and rejects unused bindings. A synthetic block tests that check
separately from the compiled script mutations. The four replay files each contain
5120 shared rows. A row is written only after both variants pass the Scala
checks. `Replay.lean` compares 1080320 values across those four files.

`SlhCoreSpec` records 53 modified scripts per variant in `target/slh-core-mutations.txt`.
Of these, 46 must fail at a named structural check in the index, signature
or core projection. Four tag substitutions and three changes to the same
arithmetic in both authentication paths (height, parent, parity) must change
the generated source and prevent joint generation. All seven keep the message
block and change the root on the fixed probe. Only the WOTS_PK and TREE tag
changes preserve the FORS key. Two more checks per variant alter `z2` or `z4`
in the environment without editing the script.

`CoreReplay` runs `Gen.rebuild` and `Gen.verify` with a separate test-only
SHA-256 implementation (`ReplayHash.lean`, FIPS 180-4, sections 5 and 6.2).
It checks nine known digests, including the 55/56-byte padding boundary.
Each row contains the key, signature, message, 32-byte hash block, FORS key,
root and decision. The first six fields are lowercase hex. Each variant
must agree with `SlhCoreReference` (JDK SHA-256, sequential signature cursor,
full addresses, separate tree and leaf) before Scala writes a shared row.

* The first 5120 synthetic rows use seed `0x20501423`, 32-byte messages and
  independently drawn signature and key bytes. The first 3072 rows use
  only boundary bytes, including 16 constant patterns. Row 5121 uses an
  all-zero key and signature and an empty message (empty third field).
  All synthetic decisions are false.
* The other 16 rows come from `nist-acvp-slhdsa-pure-subset.json` at the
  ACVP revision `c719d09ba78c58c8a2083f0967c23fafb2e088bc`. Cases 159 and
  471 pass. Case 266 fails. Case 258 is valid with its original nonempty
  context but fails here because the core supplies an empty context.
  Twelve one-byte changes to case 159 target the signature, key or message.
  These derived rows are not NIST cases or evidence of certification.
  For each passing case, Scala checks the compiled length predicate and Lean
  checks `Gen.verify` after removing the last byte or appending a zero byte.
  Both lengths must be rejected, even when the first 7856 bytes still verify.

## Standalone vault policy

The rules here come from `StatelessSlhDsaVaults.scala` (blob
`cf6cb0cade1970fc665923a1f9013f061bf04267` at `c708371f3c39050760b78d443689fd05bc2940b7`)
and `SECURITY_AUDIT_PACK.md`, section 2.7. They are application rules, not
FIPS 205 requirements. The projection starts with the standalone expression
that the stub would execute. It assumes that the correct expression has
already been selected. It does not prove the stub hash check or deserialization.

`SlhPolicyModel` takes the exact output fold, key and signature bindings and
root comparison from `SlhCoreModel`. It checks the closed binding graph,
extension types and slots, both result consumers and the surrounding branches.
It translates predicate operations, constants, fields, count encodings and
folds from the deserialized trees. The dispatcher, short-circuit guards and
success continuations use fixed translations of checked AST shapes. Generation
requires the two profiles on both networks to agree on their shared code,
with separate tags and a distinct key selector for each profile. The four
hashes in `Gen` and `PolicyGen` identify these fixtures, not arbitrary future
script instantiations. No network connection is needed to exercise a tag.

The model takes the byte strings of IDs, scripts and serialized candidates
without output references as inputs. `View.tokens` preserves order, IDs and
amounts. The supplied group point is represented by its encoding, with `none`
for the identity. Interpreting the group operation and the point encoding is
trusted. The compiler folds the 32-byte primary length check to true. The
extractor checks the constant and the final theorem requires that length.
Construction of a Hybrid environment separately rejects an identity point,
a commitment of the wrong length and a commitment to the primary key. This
does not prove that the two keys are under independent custody.

`Bounds` requires all three counts below 2^31, height in `[0, 2^31)`, SELF
and first-input creation heights below 2^31, SELF value in `[0, 2^63)` and
SELF serialized length below 2^31 minus one. The underlying fields, lengths,
extensions and R4 reads must have their Sigma types. The model uses defaults
for total list, option and arithmetic expressions. The count and presence
tests guard partial reads. `batchExact` and `refreshArithmetic` show that
the checked arithmetic returns the mathematical value where needed.
Out-of-domain evaluation errors are not modeled as authorization denials.

| Source and theorems | Local result | Evidence from `SlhPolicySpec` |
| --- | --- | --- |
| `CommonTxDigestBlock`, `computeTxDigest`: `domainExact`, `countExact`, `messageExact`, `messageWidth` | Hash the ASCII family/network tag, mode byte, SELF ID, SELF script and three big-endian four-byte counts. Then hash the current digest with each input ID, each data input ID and each output without reference, in order. The three folds equal one fold over that sequence. Width follows from the hash assumption. | Compare the actual fold with `computeTxDigest` and an independent BLAKE2b-256 replay. Change the network and reverse each list separately. |
| `StatelessSlhDsaPureScript`, `StatelessSlhDsaHybridScript`: `choiceExact`, `choiceSizes` | Extension 0 selects a mode, default byte 255. Signed modes require extension 1 of length 7856. Mode 0 uses the primary key. Success returns true for Pure and a DLog obligation for Hybrid. Only Hybrid permits mode 1, using the 32-byte key in extension 2 if its hash matches. No timelock or DLog obligation applies to this branch. | Vary presence, lengths, mode and commitment. Check the key, signature and proposition at both possible outcomes of the core. |
| `isBatchDelegated`: `batchExact`, `firstCannotDelegate`, `firstBatchRoute` | Mode 2 requires two or more inputs, a first ID different from SELF, the same script, nonnegative first creation height and age in `[0, 1051200)`. With SELF equal by ID to the first of a batch, any route that stops without calling the core denies. | Test singleton, SELF first, changed script, future creation and the expiry boundary. This does not evaluate another input on behalf of SELF. |
| `isSoloRentRefresh`: `refreshArithmetic`, `feeHashExact`, `successorExact`, `renewalExact`, `batchCannotRenew` | Mode 3 requires a singleton, nonnegative creation height and age at least 788400. One successor retains the script and tokens, with R4 empty, creation at least HEIGHT minus 5, value at least 2000000 nanoERG, loss in `[0, 2000000]` and size growth at most one byte. An optional second output must match the miner fee script hash and have no tokens. | Exercise both sides of the thresholds, register presence and wrong type, empty or extra outputs and changes to either script or token list. The local rule bounds loss, not the amount of the second output in isolation. |
| Complete standalone expression: `routeExact`, `checkedRoute`, `vaultExact` | The generated route equals the independent mode specification. Every call uses the supplied signature and a 32-byte key and message. Resolving the route with `Gen.verify` returns `some` of the specified proposition. Invalid or absent modes deny. | Evaluate the unchanged trees on six valid synthetic cases and five one-field controls per case. Check all 36 with both hashes and the generated verifier in Lean. |

### How to read the policy replay

* `slh-policy-vectors.txt` contains 5120 rows per mode, then absence and all
  256 mode bytes. The seed is `0x2050cafe`. The first 3072 cases per mode
  use the boundary pool for the varied byte and height; the other 2048 use
  seeded draws. A 32-case cycle selects size, age, token and amount controls.
  IDs are hashes of distinct labels. Each of the 20737 views is tested
  against all four standalone profiles, independently of any matching stub.
  The observed output fold also runs as a separate probe on unsigned paths.
  It need not run there in the original script.
* To isolate control flow, two probes substitute false and true for the
  expensive core, keeping the guards and consumers. Unchanged outcomes mean
  a local stop. For a call, Scala also evaluates the actual key and signature
  expressions. Codes 0 and 1 mean local denial and permission. Codes 2 and 3
  mean a call that would yield true or a DLog proposition on success. A
  failing core must deny. Scala additionally runs the intact expression for
  stops and selected signed cases. Serialization rejects negative creation
  heights. A creation height of zero can pass both delegation and renewal.
  With the successor exactly one byte larger, a nonempty integer R4 alone
  prevents renewal. A mistyped R4 or extension 0 or 1 raises `InvalidType`.
  Hybrid also reads extension 2 in both signed modes. With no signature,
  a mistyped extension 2 raises `InvalidType` in Hybrid but not in Pure.
* `slh-policy-full.txt` contains complete deterministic test signatures, not
  probe results. Each valid case has a cross-network check, a changed
  signature and three order changes. Code 0 here is an actual denial.
  `slh-policy-trace.txt` records the profile, mode, change, tree and row
  fingerprints, reduced proposition bytes and direct evaluation cost in
  block units. This is not a transaction cost or a Schnorr proof.
* `slh-policy-mutations.txt` records the unique source substitution, offset,
  parent and changed source and tree hashes and the first discriminator.
  The mutation harness normalizes CRLF to LF before compiling either side
  and requires the parent bytes to match the unnormalized frozen fixture.
  Of 81 changes, 60 move the generated predicates and 21 fail a structural
  check. Changing the Hybrid primary selector breaks the shared mode alias,
  so the extractor rejects the active key's scope before reading its binding.
  These are translation controls, not changes to production code.
* `PolicyReplay` uses test-only SHA-256 and BLAKE2b-256 implementations.
  `ReplayBlake.lean` follows RFC 7693 sections 2 and 3 for unkeyed 32-byte
  output and a low 64-bit byte counter. Seven zero-filled cases cover empty
  input and the 128- and 256-byte boundaries. Neither hash enters the proofs
  as an assumption about a specific implementation.

### If Schnorr provides no protection

What must still pass if every discrete-log proof can be supplied?
[`passesWithoutDlog`](Policy.lean) accepts both `some (.prove point)` and
`some .allow`. It rejects `some .deny` and `none`. This changes how we read
the result, not the script, the key checks or the transaction message.

Under the same input bounds, primary key size and hash widths as
`vaultExact`, the following equivalences hold for the generated Hybrid
route on either network. Both require a supplied 7,856-byte signature.

| Mode | Necessary and sufficient conditions in the model |
| --- | --- |
| 0, `hybridOrdinaryWithoutDlog` | A non-identity classical point is present and `verifySpec` accepts the signature under the primary key for the Hybrid mode 0 message of this transaction. |
| 1, `hybridRecoveryWithoutDlog` | The supplied 32-byte recovery key matches the BLAKE2b commitment and `verifySpec` accepts its signature for the Hybrid mode 1 message. No classical proof is needed in this mode even normally. |

For the wrapper, [`stubHybridOrdinaryWithoutDlog`](Stub.lean) assumes
`decoded` for the expected program. If the wrapper passes in mode 0,
either extension 7 contains those exact bytes and the ordinary conditions
hold, or different submitted bytes have the same digest. The proof does
not assume collision resistance to discard the second case.

These are local decisions. A mode 2 input can delegate and a mode 3
renewal can pass without a local signature. `firstBatchRoute` rules out
such a successful early stop at the head of a batch, not on every input.
Verifier acceptance does not prove who signed, key independence, or
resistance to forgery. In particular, both signed modes use SLH-DSA.

## Wrapper

Start with `QuantumVaultContracts.stubHashPinnedVaultScript` and
`StatelessSlhDsaVaults.buildStubTreeForAst` at revision
`eff40d76a0752f106c74d2cbd80f80ea72853077`. The first returns the guard
source, which `compileV6` compiles.
The second assembles a 64-byte ErgoTree from a fixed template and the
BLAKE2b-256 digest of the serialized standalone program. `SlhStubModel`
compares both encodings and checks the round trip of the supplied program.
It accepts only the observed block, binding, short-circuit test, hash,
equality, SigmaProp execution and false branch. It reads both slot numbers
from the tree, requires both to be 7 and emits `StubGen.lean`. The pin is a
parameter checked against each fixture. The translation of this fixed tree
shape is trusted. The proof does not cover arbitrary bytecode or other slots.

| Review question | Evidence and limit |
| --- | --- |
| What does the guard establish? | `stubDispatch`, `stubMissing` and `stubMismatch` establish which bytes reach the callback in the model. A missing value or a different digest gives `some .deny`. A value of the wrong Sigma type is outside the model. |
| What does a matching digest establish? | `stubMatch` returns exactly the callback result, including `none` on modeled failure. `stubAlternative` shows that any result other than `some .deny` uses the expected bytes or exhibits distinct bytes with the same digest. This is not a proof that collisions are impossible. |
| What connects the two proofs? | `stubVaultExact` requires the exact bytes and the `decoded` hypothesis. It uses `vaultExact` to obtain the local proposition. Review how `SlhStubSpec` supplies the exact program, keys, transaction view and extension to both JVM reductions. The theorem does not show that the JVM parses arbitrary inputs, evaluates in a particular order or stays within budget. |

`slh-stub-guard.txt` records 5,120 guard evaluations, not script executions.
Each group of four covers absence, exact bytes, an appended byte and a
changed byte (a one-byte replacement for empty input). The first 3,072
draws use boundary sizes and octets. `PolicyReplay` recomputes each pin
and calls the generated wrapper with a test callback. Six one-field source
changes must fail extraction at the expected check; `slh-stub-mutations.txt`
records their source and tree fingerprints. A separate check changes the
expected commitment.

`slh-stub-full.txt` records 28 pairs of JVM reductions on synthetic views:
one `SigmaPropVerifier.fullReduction` of SELF's wrapper and one evaluation
of the standalone expression with the same extension. Each network tag
has three signed paths plus delegation and renewal for both families.
Each path has a positive and a negative case. Only the signature or the
context height changes in each pair. Expect 12 true propositions, two
DLog obligations and 14 denials. Other inputs are not verified by this test.
Additional JVM controls supply a different valid program, the other network's
program, no program and a value of the wrong type. The first three deny;
the last raises `InvalidType`. The replay reconstructs SELF's 64 bytes,
checks the program digest and runs the generated route and verifier for
the recorded profile. It does not deserialize the supplied program in Lean.

For a separate check of proof verification, run `sbt 'testOnly ergo.quantum.StatelessSlhDsaVaultSpec'`.
That suite exercises signed transaction fixtures locally, including the
classical proof for Hybrid mode 0. No node connection or wallet is needed.

## Trust boundary

| Component | Limit |
| --- | --- |
| Lean kernel and statement of the specification | The proofs cover the stated arithmetic for all inputs in their domains. Matching the statements to FIPS 205 remains a review obligation. |
| Scala compiler, Sigma compiler, serializer, evaluator, AST selection and `Prim.lean` | Binding selection, inlining, byte reads, fold order, mapping to Lean lists and replay wiring must match the runtime. `none` represents failure, not a proof of JVM exception classes or evaluation order. Replay tests correspondence on a finite sample. It is not a compiler or code-generation proof. |
| Hashes | The proof assumes a 32-byte result for each hash. The implementations and native compilation are checked experimentally. Neither collision resistance, injectivity nor signature security follows from equivalence. |
| Transaction | The digest covers the fields listed above, not arbitrary unused context extensions or the full `messageToSign`. It does not fix a transaction ID. Box serialization, SELF membership, value conservation, storage rent, the other inputs and JVM deserialization are outside the theorem. |
| Runtime | The conclusion is a local proposition on the stated views. No proof of DLog satisfaction, key custody, signing, evaluation order, exact cost, node acceptance or deployment. No aliasing, I/O, timing or side-channel guarantee. |
