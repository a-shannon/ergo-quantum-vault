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

The axiom audit covers 112 named theorems and eight projections (120 entries in total). The 19 theorems in [Wave2Theorems.lean](Wave2Theorems.lean) include WOTS+ checksum dominance, the unique gap at 285 steps and the signed byte mask. For every checksum `c ≤ 480`, `slhTotalStepsAligned` equates `slhTotalSteps c` in that module with `c + checksum (alignedSuffix c)` using the definitions in [Wots.lean](Wots.lean).

`domainTagInjective`, `p2mrDomainTags`, `storageRentLeaderGuard` and `p6OptionC3DutyCycle` are elementary algebraic and arithmetic sanity lemmas. They check tag separation before hashing, the storage rent age inequality and the Option C3 duty cycle. They do not prove that ErgoScript or a finite state machine (FSM) enforces these rules at runtime.

The core replay compares 5,121 synthetic cases and 16 ACVP cases. The policy replay includes 28 wrapper comparisons. None of those counts represents transactions accepted by a network.

## Follow one transaction across implementations

The [optional offline run](../scripts/slh-replay/README.md) uses the transaction validation functions in Ergo 6.0.8. For `dual`, follow row 13 of `views.tsv` and `wire/dual.tx` in the generated work directory:

1. The Scala exporter compares the wrapper reduction with evaluation of the decoded program. Both return a DLog obligation. The exporter writes the view with verdict code `3`.
2. [WireCheck.lean](../scripts/slh-replay/WireCheck.lean) checks that the same view resolves to `.prove` for the supplied 33-byte point. It consumes the exported view, not the transaction bytes.
3. [NodeCheck.scala](../scripts/slh-replay/NodeCheck.scala) reads the transaction and box bytes in a separate JVM, checks serialization and runs `statelessValidity` and `statefulValidity`. In the reference run, the normal Hybrid spend passed both the SLH-DSA check and the Schnorr proof check. This uses a synthetic state context, not a synchronized node.

The seven independent scenarios cover ordinary spends, cold recovery, consolidation and renewal. The 20 input views yield 19 local authorizations and one DLog obligation. There are only 19 distinct boxes: `dual` and `escape` are alternatives for the same box. The run does not demonstrate that both can be spent, that a box exists on-chain or that a transaction will enter a mempool or block.

## What would help most

Independent review of the mapping from FIPS 205 to `verifySpec` and from the compiled scripts to the Lean definitions would be especially useful. For a reproducibility report, include the commit, tool versions, first failing command and the smallest synthetic case that shows the discrepancy. Keep sensitive findings out of public reports. Never include wallet backups, private keys or real transaction witnesses.
