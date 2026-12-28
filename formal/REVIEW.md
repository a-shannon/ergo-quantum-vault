# How to review the Pure and Hybrid SLH-DSA vaults

Both Hybrid spending paths were confirmed on [mainnet and testnet](NETWORK.md). The live spends used distinct boxes. The offline `dual` and `escape` examples below reuse one synthetic box in separate scenarios. Both signature checks passed in `dual`.

In the Hybrid `dual` example, a valid SLH-DSA signature still leaves a question: can the spender prove knowledge of the discrete logarithm for the specified public key? Lean returns that obligation. The JVM checks the proof. Counting the first result as a completed spend would miss the distinction this example tests.

The [contract source](../src/main/scala/ergo/quantum/StatelessSlhDsaVaults.scala) implements SLH-DSA-SHA2-128s with an empty context. A 64-byte wrapper checks a hash commitment to the program supplied in context extension 7. The signature itself is 7,856 bytes. These are different objects.

## Read the claims first

For a narrower question, [give every Schnorr proof a free pass](README.md#if-schnorr-provides-no-protection).
Does the ordinary Hybrid payment still need the primary SLH-DSA signature?
Check both directions of `hybridOrdinaryWithoutDlog`, then compare the key
and message with `hybridRecoveryWithoutDlog`. The latter requires the
committed recovery key, not the primary key. For the wrapper, check both
alternatives in `stubHybridOrdinaryWithoutDlog`, including a possible hash collision.

| Question | Lean statement | What to check independently |
| --- | --- | --- |
| Does the extracted verifier return the specified Boolean? | [`verifyExact`](Verifier.lean) equates `Gen.verify` with `verifySpec` for a 32-byte key and a hash with 32-byte outputs. | Compare `reconstruction` with [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205), especially byte order, address encoding and the final root comparison. The standard was transcribed into Lean, not imported as a verified specification. |
| Which local proposition should a vault return? | [`vaultExact`](Policy.lean) resolves the generated route to [`policySpec`](Vault.lean) under the stated bounds, key size and hash widths. | Trace the message, selected key and mode in [the Scala projection](../src/test/scala/ergo/quantum/SlhPolicyModel.scala). Compare the ordinary Hybrid path with the separate cold recovery path. These rules belong to the vault, not FIPS 205. |
| Does the wrapper return that proposition? | [`stubVaultExact`](Stub.lean) assumes the exact expected bytes and `decoded`: evaluating those bytes implements the projected route in this context. | Follow [the guard extraction](../src/test/scala/ergo/quantum/SlhStubModel.scala) and the two JVM evaluations. `stubAlternative` keeps the possibility of distinct byte strings with equal digests explicit. |

The proofs do not establish the security of the hash functions or signature scheme. The translation from the Sigma syntax tree, the JVM deserializer and the exporter of transaction views remain trusted. See the [full assumptions](README.md#trust-boundary).

## Reproduce the proofs

Record `git rev-parse HEAD` and start in a clean checkout. Follow [the commands in the proof guide](README.md#reproduce-from-the-repository-root). Run the Scala step before the Lean replays: it produces their inputs. The focused suites check that the four generated Lean files match the committed versions byte for byte. To run the entire Scala suite, use `sbt test` as well.

The 202 audited entries in [Audit.lean](Audit.lean) cover 194 named theorems and 8 `Bounds` projections. The named theorems include 19 from [Wave2Theorems.lean](Wave2Theorems.lean), 43 from [Wave4Theorems.lean](Wave4Theorems.lean) and 39 from [Wave5Theorems.lean](Wave5Theorems.lean).

Check that each printed name occurs once. The audit checks dependencies
before it filters generated declarations out of the named count. This
includes the three trace recursors, even though none has a separate print
entry. The only permitted dependencies on axioms are `propext`,
`Classical.choice` and `Quot.sound`.

Wave 2 covers WOTS+ checksum dominance, the unique gap at 285 steps and the signed byte mask. For every checksum `c ≤ 480`, `slhTotalStepsAligned` equates `slhTotalSteps c` in that module with `c + checksum (alignedSuffix c)` using the definitions in [Wots.lean](Wots.lean).

`domainTagInjective`, `p2mrDomainTags`, `storageRentLeaderGuard` and `p6OptionC3DutyCycle` are elementary algebraic and arithmetic sanity lemmas. They check tag separation before hashing, the storage rent age inequality and the Option C3 duty cycle. They do not prove that ErgoScript or a finite state machine (FSM) enforces these rules at runtime.

The core replay compares 5,121 synthetic cases and 16 ACVP cases. The policy replay includes 28 wrapper comparisons. None of those counts represents transactions accepted by a network.

## Review the Wave 4 assumptions

The [Wave 4 models](README.md#wave-4-mathematical-models) are standalone mathematical proofs. They establish no automatic correspondence with deployed ErgoScript or runtime code. Review the assumptions behind each result before applying it.

| Theorem group | What to check |
| --- | --- |
| Fixed-sum WOTS+C digits (4) | `wotsCSpernerAntichain` requires equal sums. The constant step count also requires a bound on every digit. |
| Word counts (19) | `wotsCCountExact` relates the packed coefficient to enumeration. Interpreting the trial inequalities as expected attempts assumes independent uniform draws. |
| Guard histories (4) | `guardTraceNoDuplicateLeaf` covers Leaf 0 monotone-counter histories under fixed XMSS roots. Different guards may use the same index. Separately, [on-chain Leaf 1 recovery](../src/main/scala/ergo/quantum/ZeroForkShrincsVaults.scala) requires `outR5(g) != inR5(g)` or `outR4(g) >= inR4(g)` for every guard `g`. This prevents WOTS leaf reuse by rollback under the same key. A reset requires a fresh XMSS root. Check that operators never restore retired keys, since the contract compares only adjacent states. |
| Block capacity (11) | Hold the fallback count fixed. Compare the mixed-cost maxima in `zeroForkFallbackParity` and `nativeFallbackParity` with `fallbackBoundaryCapacities`. The uniform-cost lemmas charge every transaction at the fast rate. |
| Vault transitions (5) | Check the reveal window and the bond refund separately. The principal bound in `burnOnExpireReachable` requires the bond to cover the fee. |

### Check the capacity cutoffs

The compact fallback adds zero transactions per block through 118/344
(34.30%) for P2MR and 131/381 (34.38%) for Native under two assumptions.

1. Both the 8,106 B and 3,020 B fallbacks carry the same projected Layer 2
   `0xBA` cost of 18,036 block cost units per transaction. A cheaper
   compact verifier could raise mixed capacity even below these shares.
2. The fallback uses native `0xBA` after a soft fork. The result excludes
   the zero-fork Leaf 1 path, even when the fast path uses P2MR.

Check the wire sizes and transaction costs in block cost units against these inputs.

| Path | Wire bytes and cost basis |
| --- | --- |
| P2MR fast | The [split-leaf benchmark](../docs/SHRINCS-ERGO-FEASIBILITY-AND-BENCHMARK.md) uses a 138 B P2MR stub and 528 B `R*`-folded WOTS+C. The `F2_P_p2mr_leaf0_Blake2b_S320` replay on unmodified `ergo-6.0.8.jar` measured 1,365 B and 19,866 block cost units. |
| Native fast | Check the token-free [Option A `UXMSS ctr=0` row](../docs/SHRINCS-ERGO-FEASIBILITY-AND-BENCHMARK.md) in section 5. The projection uses 814 B = 548 B + 266 B (signature plus one-input, two-output overhead) and 16,636 = 13,003 + 33 + 3,600 (base, digest wrapper and verifier). |
| Native fallback | 8,106 B = 7,856 B SLH-DSA-SHA2-128s + 250 B Layer 2 one-input, two-output overhead. The [`0xBA` projection](../docs/DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md) gives 18,036 block cost units = 13,003 base + 5,033 for the full custody script. |
| Hypothetical compact fallback | 3,020 B = 2,754 B signature + 266 B conservative overhead, 16 B more than for `0xBA`. Keep the charge at 18,036 for both this size and 3,004 B = 2,754 + 250. |

For a 32 B digest, `0xBA` alone costs 50,008 JIT units, or 5,000 block cost
units under `JitCost.toBlockCost` integer division (`value / 10`). The
5,033 block cost units for the script already include the opcode.

Start with the [mainnet parameters and assembly replay](../scripts/ergo-pq-migration-simulator.mjs)
for epoch height 1,934,336. Subtract the miner reserve, emission cost and
fee-collection base from the block limit to get
`8,001,091 - 500,000 - 14,059 - 10,298 = 7,476,734`. Add 2,496 units to
each user transaction for fee collection. The size calculation includes
424 B for emission and excludes fee-collection bytes. For each fallback
count from 0 to 364, replacing Lean's inclusive limits with the miner's
strict comparisons leaves all three size profiles' maxima unchanged.

For Native, `fastCostLimits` gives a uniform maximum of
`floor(7,476,734 / (16,636 + 2,496)) = 390` transactions. At that count,
`nativeUniformParity` allows up to 130 fallbacks of 8,106 B by size.
Check the mixed cost separately in `nativeFixedThreshold`. The remaining
`7,476,734 - 390 * 19,132 = 15,254` units cover `f <= 10` fallbacks at
an extra `18,036 - 16,636 = 1,400` units each. The eleventh needs 15,400
units in total above the uniform charge.

At 119 fallbacks the P2MR cost budget allows 344 transactions, but
`424 + 225 * 1,365 + 119 * 8,106 = 1,272,163 B` exceeds the 1,271,009 B
limit. Removing one fast transaction leaves 1,270,798 B, so the first
difference is 343 vs 344. At 132 fallbacks the Native result is 378 vs 381.
Only the 8,106 B fallback pushes the cost-limited block past `maxBlockSize`.
Even `424 + 390 * 3,020 = 1,178,224 B` fits. Both compact sizes stay strictly
cost-bound, so the proofs give the same 118/344 and 131/381 cutoffs at 3,004 B.

For comparison, zero-fork Leaf 1 costs roughly 81,000-82,000 block cost units for
9,499 B. The benchmark reports 89-90 transactions per block at a pool median
of 81,070. With a fixed cost per transaction, the maximum is 89 from
81,000 through 81,512 and 88 from 81,513 through 82,000. The
`F2_P_p2mr_leaf1_slhdsa_Blake2b_S320` replay cost of 81,683 falls in the
second range. Just one such fallback cuts the P2MR maximum from 334 to
`1 + floor((7,476,734 - 81,683 - 2,496) / (19,866 + 2,496)) = 331`.

### Check Burn-On-Expire against the contract

In [`ZeroForkBurnAndZeroJoin.scala`](../src/main/scala/ergo/quantum/ZeroForkBurnAndZeroJoin.scala),
arm and burn at expiry are permissionless. Neither requires owner authorization.
Only reveal requires the preimage `s`. The fallback requires the owner's
SLH-DSA signature. `VaultStep` abstracts away these witness checks.

For reveal, compare the modeled unarmed remainder of up to principal plus
bond with the refund output. The model conservatively overestimates the
payout because the script returns the challenger's bond minus the fee
(`SELF.value - R7 - fee`) to the proposition committed in `R6`.
`slhDsaOnlyIrreversible` prevents rearming that single vault box. The owner
can still fund a new vault box with a later SLH-DSA spend.

## Review the Wave 5 assumptions

The [Wave 5 proofs](README.md#wave-5-mathematical-models) cover arithmetic,
combinatorics and abstract state transitions. They establish neither a QROM
nor an EUF-CMA reduction. The Scala replay fixtures above exercise the
extracted SLH-DSA and vault code. They do not validate the Wave 5 inputs.

| Group and theorem count | What to check independently |
| --- | --- |
| Split-R* (11) | For `N = N320`, check `(2^128 - N)^c * 2^b < (2^128)^c` for `(c,b) = (65536,12), (131072,24), (262144,49)`. These direct power bounds assume independent uniform trials for their probability interpretation. Trace `splitRTraceWitness` through release of leaf 0, discard of leaf 1 and release of leaf 2. `splitRNoReuse` assumes one durable device with no cloning or rollback. |
| J3 delegation (8) | Compare every byte outside the 32-byte key slot and check the lengths. With creation height at most the validation height, age 1,051,199 passes the non-rent guard and 1,051,200 fails it. Given the trusted template and an accepted input zero, `j3LeaderSoundness` binds R4 and the last 36 carrier bytes to the recomputed output digest. Check the template dispatch and hash computation separately. |
| W_v2-C consolidation (7) | Use the [fixed charges](README.md#consolidation-capacity) and 500k reserve to check that each maximum fits and the next transaction exceeds the budget. Compare the four results with the Pack 4 rows below. The 1,404-input baseline requires the 4,900,000-unit transaction policy. |
| Zero-Copy P2MR (6) | Hold the fallback count fixed while maximizing total transactions. Reproduce the first loss below and check `zeroCopyStrictLoss` for all later feasible blocks. |
| Winternitz (7) | In `winternitzAntichain`, keep both the same sum and the digit domain `Fin w` for any `w ≥ 2`. Recompute the [five Pareto brackets](README.md#fixed-sum-winternitz-profiles) by digit DP. Start with one empty word of sum zero. At each position add the counts for predecessor sums `S - d` over digits `0 ≤ d < w`, taking negative sums as zero. For final count `N`, check `lo * N < w^L < hi * N` and `steps = L(w - 1) - S`. |

For J3, distinguish the affine limits from the individual measurements.
`j3BoundaryValues` crosses the 98,304 B relay limit between 125 and 126
inputs. The cost model crosses 1,000,000 block cost units between 138 and
139 inputs. For `j3MeasuredCosts`, subtract each Pack 3 transaction cost
from `10,300 + 7,151k`.

| Pack 3 row | Measured block cost units | Affine estimate | Difference |
| --- | ---: | ---: | ---: |
| `J3_sweep_k125` | 904,168 | 904,175 | 7 |
| `M_J3_k138` | 997,129 | 997,138 | 9 |
| `M_J3_k139` | 1,004,279 | 1,004,289 | 10 |

### Check consolidation against Pack 4

Multiply the transaction count by `M` to recover UTXOs per block. Lean
checks the 500k reserve column for `p2pk40`, `wv2c_opt40`, `wv2c_opt200`
and `wv2c_49M`. The plain `M=40` row and the zero-reserve column are
additional CandidateGenerator replay results.

| Pack 4 row | 500k reserve | Zero reserve |
| --- | ---: | ---: |
| `p2pk40` (classical P2PK) | 59 × 40 = 2,360 | 63 × 40 = 2,520 |
| `wv2c_40` (plain W_v2-C) | 59 × 40 = 2,360 | 63 × 40 = 2,520 |
| `wv2c_opt40` (Zero-Copy anchor) | 63 × 40 = 2,520 | 68 × 40 = 2,720 |
| `wv2c_opt200` (Zero-Copy anchor) | 14 × 200 = 2,800 | 15 × 200 = 3,000 |
| `wv2c_49M` (baseline) | 2 × 1,404 = 2,808 | 2 × 1,404 = 2,808 |

With a 500k reserve, plain W_v2-C at `M=40` ties classical 40-input P2PK
at 2,360 UTXOs per block. The Zero-Copy anchor raises that count to 2,520.
The last three rows span 2,520 to 2,808 against 2,360 with a 500k reserve
and 2,720 to 3,000 against 2,520 with zero reserve.

### Recompute the Zero-Copy P2MR cutoff

Use Pack 4 row `B1_P2MR_Opt3_zeroCopy_winner` for the 1,304 B fast spend
at 17,856 block cost units. Keep the 8,106 B fallback and both compact
sizes (3,020 B and 3,004 B) at the same projected 18,036 block cost units.
All three assume a native `0xBA` soft-fork fallback.
The zero-fork Leaf 1 verifier is outside this comparison.

With the [Wave 4 budget](#check-the-capacity-cutoffs), the cost ceiling is
`floor((7,476,734 - 180f) / 20,352)` for `f` fallbacks. At both 116 and
117 fallbacks the ceiling is 366. The difference comes from the wire limit
of 1,271,009 B. For the 8,106 B variant, include the 424 B emission.

| Fallbacks | Fast spends | Total transactions | Block bytes | Fits |
| ---: | ---: | ---: | ---: | --- |
| 116 | 250 | 366 | 1,266,720 | Yes |
| 117 | 249 | 366 | 1,273,522 | No |
| 117 | 248 | 365 | 1,272,218 | No |
| 117 | 247 | 364 | 1,270,914 | Yes |

Both compact variants still fit 366. The last equal share uses the compact
maximum as denominator, **116/366 = 58/183** (approximately **31.693989%**).
The first difference is **364 vs 366** at `f = 117`.

## Follow one transaction across implementations

The [optional offline run](../scripts/slh-replay/README.md) uses the transaction validation functions in Ergo 6.0.8 or 6.0.9. For `dual`, follow row 13 of `views.tsv` and `wire/dual.tx` in the generated work directory:

1. The Scala exporter compares the wrapper reduction with evaluation of the decoded program. Both return a DLog obligation. The exporter writes the view with verdict code `3`.
2. [WireCheck.lean](../scripts/slh-replay/WireCheck.lean) checks that the same view resolves to `.prove` for the supplied 33-byte point. It consumes the exported view, not the transaction bytes.
3. [NodeCheck.scala](../scripts/slh-replay/NodeCheck.scala) reads the transaction and box bytes in a separate JVM, checks serialization and runs `statelessValidity` and `statefulValidity`. In the reference run, the normal Hybrid spend passed both the SLH-DSA check and the Schnorr proof check. This uses a synthetic state context, not a synchronized node.

The seven independent scenarios cover ordinary spends, cold recovery, consolidation and renewal. The 20 input views yield 19 local authorizations and one DLog obligation. There are only 19 distinct boxes: `dual` and `escape` are alternatives for the same box. The run does not demonstrate that both can be spent, that a box exists on-chain or that a transaction will enter a mempool or block.

## What would help most

Independent review of the mapping from FIPS 205 to `verifySpec` and from the compiled scripts to the Lean definitions would be especially useful. For a reproducibility report, include the commit, tool versions, first failing command and the smallest synthetic case that shows the discrepancy. Keep sensitive findings out of public reports. Never include wallet backups, private keys or real transaction witnesses.
