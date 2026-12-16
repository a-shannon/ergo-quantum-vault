package ergo.quantum

import org.ergoplatform._
import org.scalatest.funsuite.AnyFunSuite
import scorex.crypto.hash.Blake2b256
import scorex.util.bytesToId
import scorex.util.encode.Base16
import sigma.Colls
import sigma.crypto.CryptoConstants
import sigma.data.ProveDlog
import sigma.interpreter.ContextExtension
import sigma.serialization.{ErgoTreeSerializer, GroupElementSerializer}

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets

/**
  * Executable verification suite for Ergo Layer 1 Lane 3 Proof-of-Seed-Knowledge Turnstile:
  *   1. Reproduces all 4 pinned #1627 vectors (Profile 0 canonical padded vs Profile 1 pre-#1627
  *      shortest-unsigned width) from `DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md` Rev 5 Section 4.4,
  *      plus exercises the Profile 1 depth-0 rule (preserving the full 32-byte master scalar even
  *      when `k_master[0] == 0x00`).
  *   2. Pins official 2019 `usePreEip3Derivation = true` (`m`, `m/1`) and `#1627` reference
  *      vectors from `ergoplatform/ergo@c1a69f65` (`DerivationPathSpec` and `ExtendedSecretKeySpec`),
  *      cross-verifies locally derived sequential continuations (`m/2`, `m/3`, `abandon ... about`),
  *      verifies `#1627` immunity on non-hardened `m/696` (31-byte scalar), and checks fail-closed
  *      null / off-curve / malformed inputs.
  *   3. Exercises non-circular stripped `recoveryDigest` preimage construction (proof chunks excluded
  *      from `bytesToSign`), Rev 5 authority-leaf binding (`pk || destSpecHash || pathCommit`),
  *      front-running/replay rejection, and negative unit tests rejecting both leaked depth-3 `xpub`
  *      and leaked 2019 master `M/` seed substitution.
  *   4. Verifies exact consistent-midstate and naive SHA-512 / `secp256k1` / `Blake2b256` circuit
  *      workloads across single-key, multi-account, mixed-profile, pre-EIP-3 (`m`, `m/k`, mixed),
  *      and `M = 32` batches, plus Mainnet size- and cost-bounded migration projections excluding
  *      known non-seed cohorts.
  */
class TurnstileSeedWitnessSpec extends AnyFunSuite {

  import TurnstileSeedWitness._

  test("1. Reproduces all 4 exact #1627 dual-profile vectors and verifies Profile 1 preserves 32-byte master scalar") {
    assert(CurveN == CryptoConstants.dlogGroup.order)

    // Synthetic 64-byte seed S = 60 zero bytes || 000000cd (Layer 1 Rev 5 Section 4.4)
    val seed1627 = new Array[Byte](64)
    seed1627(63) = 0xcd.toByte

    val expected = Seq(
      (PathTagCanonicalPadded, 0.toByte, "02f532d4cf53c7429d7d09009912ce23c55fa5a4bd3e5c6a6732676c263ac7a661"),
      (PathTagCanonicalPadded, 1.toByte, "0380cb90382945d0816f19ab240a830cba5edab133f5f34130d8c58c5f8f44a011"),
      (PathTagPre1627Compact,  0.toByte, "024ac9f5f6f921676af6f30037257aea12b74f3af2a0664f2bcf91ce62eec45366"),
      (PathTagPre1627Compact,  1.toByte, "02ee12c7af5fe5cc96dc14a148cb0ed99dc74c18de77a9674aa1a4c63d31b6ca1b")
    )

    // Confirm the 44' intermediate scalar has a leading zero byte (triggering the #1627 fork at 429')
    val m   = deriveMaster(seed1627).toOption.get
    val k44 = deriveHardenedChild(m, PurposeBip44, PathTagCanonicalPadded).toOption.get
    assert(ser256(k44.secretKey)(0) == 0.toByte, "Expected leading zero byte on 44' scalar")
    assert(serShortestUnsigned(k44.secretKey).length == 31, "Expected 31-byte shortest unsigned scalar")

    expected.foreach { case (tag, change, expHex) =>
      val node   = deriveLeafNode(seed1627, Lane3LeafSpec(tag, account = 0, change = change, index = 0)).toOption.get
      val gotHex = Base16.encode(node.compressedPubKey)
      assert(gotHex == expHex, s"Mismatch for tag=$tag change=$change: got $gotHex, expected $expHex")
      val tree = p2pkErgoTreeBytes(node.compressedPubKey)
      assert(Base16.encode(tree) == "0008cd" + expHex)
      assert(p2pkMainnetAddress(node.compressedPubKey).startsWith("9"))
    }

    // Exercise Rev 5 L175 Profile 1 depth-0 rule: find a deterministic seed whose master scalar has leading 0x00,
    // and verify Profile 0 and Profile 1 derive IDENTICAL 44' children (because depth 0 always preserves 32 B master).
    var ctr = 0
    var leadingZeroMasterSeed: Array[Byte] = null
    while (leadingZeroMasterSeed == null && ctr < 10000) {
      val cand = new Array[Byte](64)
      cand(62) = ((ctr >> 8) & 0xff).toByte
      cand(63) = (ctr & 0xff).toByte
      deriveMaster(cand).foreach { dm =>
        if (ser256(dm.secretKey)(0) == 0.toByte) leadingZeroMasterSeed = cand
      }
      ctr += 1
    }
    assert(leadingZeroMasterSeed != null, "Expected to find deterministic seed with leading-zero master scalar")
    val mZero    = deriveMaster(leadingZeroMasterSeed).toOption.get
    assert(serShortestUnsigned(mZero.secretKey).length <= 31)
    val k44Prof0 = deriveHardenedChild(mZero, PurposeBip44, PathTagCanonicalPadded).toOption.get
    val k44Prof1 = deriveHardenedChild(mZero, PurposeBip44, PathTagPre1627Compact).toOption.get
    assert(
      Base16.encode(k44Prof0.secretKey32) == Base16.encode(k44Prof1.secretKey32) &&
      Base16.encode(k44Prof0.chainCode) == Base16.encode(k44Prof1.chainCode),
      "Profile 1 must preserve full 32-byte master scalar at depth 0 (Rev 5 Section 4.4)"
    )
  }

  test("2. Reproduces pinned 2019 usePreEip3Derivation vectors (m, m/1), sequential continuations, #1627 immunity, and fail-closed validation") {
    // Vector Set A: upstream-pinned vectors from ergoplatform/ergo@c1a69f65 DerivationPathSpec.scala
    // (m at L104, m/1 at L67, and EIP-3 m/44'/429'/0'/0/0 at L31), plus locally derived m/2 and m/3
    // sequential continuations cross-verified independently in Scala, Python, and Node OpenSSL.
    val seedDerivSpec = RuleBKeyDerivation.bip39Seed(
      "liar exercise solve delay betray sheriff method empower disease river recall vacuum",
      ""
    )
    val upstreamDerivSpec = Seq(
      (Lane3LeafSpec(PathTagPreEip3Legacy, 0, 0, 0), "038ca7b6df7b833b2151b70aabf46fee219da230220566c5f6f6540df1d93eda28", "9hXkYAHd1hWDroNMA3w9t6st2QyS3aTVe5w6GwWPKK5q4SmpUDL"),
      (Lane3LeafSpec(PathTagPreEip3Legacy, 0, 0, 1), "0355f1844244afc5fc8026dd963ddd19ddf8e1e0120bb4df284875ebcacd04d0bc", "9h7f11AC9RMHkhFbXg46XfYHq3HNnb1A9UtMmMYo6hAuQzWxVWu"),
      (Lane3LeafSpec(PathTagCanonicalPadded, 0, 0, 0), "035d7d758b5a4a67c0ffec26421f7ee90809b0e3fdb8f66448235b89cec668bb64", "9hAymcGaRfTX7bMADNdfWfk7CKzi2ZpvRBCmtEf6d92n8E26Ax7")
    )
    val localDerivContinuations = Seq(
      (Lane3LeafSpec(PathTagPreEip3Legacy, 0, 0, 2), "037285fb873b5a45116c9fca4c2c13c48924f400ad5c7829ca666cc9c784c345f9", "9hLF37PT1z4avY1nqbaLDHBuduU1tz4Z4nvpG1JeTVnvXG228TY"),
      (Lane3LeafSpec(PathTagPreEip3Legacy, 0, 0, 3), "03c3a0ef1ec619bf9dcba61f56c724704f40d06a6ea39be33b59f8670ce9500791", "9hwxmBzkm8Ndh56tvWYZWWvavLR6CiDra7e8K8AWfqH9qkqoAGE")
    )
    (upstreamDerivSpec ++ localDerivContinuations).foreach { case (spec, expPk, expAddr) =>
      val node = deriveLeafNode(seedDerivSpec, spec).toOption.get
      assert(Base16.encode(node.compressedPubKey) == expPk, s"Pubkey mismatch for $spec")
      assert(p2pkMainnetAddress(node.compressedPubKey) == expAddr, s"Mainnet P2PK mismatch for $spec")
    }

    // Vector Set B: ergoplatform/ergo@c1a69f65 ergo-wallet ExtendedSecretKeySpec.scala (L58-L77;
    // upstream-pinned #1627 EIP-3 addresses at L70 and L76; m and m/1 below are locally derived and cross-verified)
    val seed1627Mnemonic = RuleBKeyDerivation.bip39Seed(
      "race relax argue hair sorry riot there spirit ready fetch food hedgehog hybrid mobile pretty",
      ""
    )
    val m1627   = deriveLeafNode(seed1627Mnemonic, Lane3LeafSpec(PathTagPreEip3Legacy, 0, 0, 0)).toOption.get
    val m1_1627 = deriveLeafNode(seed1627Mnemonic, Lane3LeafSpec(PathTagPreEip3Legacy, 0, 0, 1)).toOption.get
    val p0_1627 = deriveLeafNode(seed1627Mnemonic, Lane3LeafSpec(PathTagCanonicalPadded, 0, 0, 0)).toOption.get
    val p1_1627 = deriveLeafNode(seed1627Mnemonic, Lane3LeafSpec(PathTagPre1627Compact, 0, 0, 0)).toOption.get
    assert(p2pkMainnetAddress(m1627.compressedPubKey) == "9g6DpweJRVRYxQFY9UnP7wLu3xFnMRw8SKzoxTzbUD37ipfft4d")
    assert(p2pkMainnetAddress(m1627.compressedPubKey) == p2pkMainnetAddress(deriveMaster(seed1627Mnemonic).toOption.get.compressedPubKey))
    assert(p2pkMainnetAddress(m1_1627.compressedPubKey) == "9fu8KEneSbWHw6hrNdTXbdojtC8a3iuc3fV8bxq7hxvVVboY7MF")
    assert(p2pkMainnetAddress(p0_1627.compressedPubKey) == "9eYMpbGgBf42bCcnB2nG3wQdqPzpCCw5eB1YaWUUen9uCaW3wwm")
    assert(p2pkMainnetAddress(p1_1627.compressedPubKey) == "9ewv8sxJ1jfr6j3WUSbGPMTVx3TZgcJKdnjKCbJWhiJp5U62uhP")

    // Vector Set C: locally derived cross-verified vectors for standard BIP39 "abandon ... about"
    // (m, m/1, m/2) + empirical #1627 immunity check on 31-byte m/696
    val seed = RuleBKeyDerivation.bip39Seed(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      ""
    )
    val rootM  = deriveLeafNode(seed, Lane3LeafSpec(PathTagPreEip3Legacy, 0, 0, 0)).toOption.get
    val master = deriveMaster(seed).toOption.get
    val child1 = deriveLeafNode(seed, Lane3LeafSpec(PathTagPreEip3Legacy, 0, 0, 1)).toOption.get
    val child2 = deriveLeafNode(seed, Lane3LeafSpec(PathTagPreEip3Legacy, 0, 0, 2)).toOption.get
    assert(Base16.encode(rootM.compressedPubKey) == Base16.encode(master.compressedPubKey))
    assert(Base16.encode(rootM.compressedPubKey) == "03d902f35f560e0470c63313c7369168d9d7df2d49bf295fd9fb7cb109ccee0494")
    assert(p2pkMainnetAddress(rootM.compressedPubKey) == "9i7NxcP4yUwp3jWjHXQ7yJTEwhfrjX7fnPVNYDfawd7UXWDfkoX")
    assert(Base16.encode(child1.compressedPubKey) == "02ea2649b3512b9a859ab658a85e2989a7ae39b2518877b2dc0f2b44b785d5788d")
    assert(p2pkMainnetAddress(child1.compressedPubKey) == "9gJBYvv5F6zZzWZPgBzie5r1ewwynfq5BvkXrjUV8sNfP93Na2b")
    assert(Base16.encode(child2.compressedPubKey) == "03b4c210719212afb16b5f136a2dcb3cc9fc231721f711994facf3b6111afba7d0")
    assert(p2pkMainnetAddress(child2.compressedPubKey) == "9hqQuwUt4rr4kBLiQakbDZ7cKG8ph2pnx1nEu7dGcWLMdhKfpJD")

    // Confirm non-hardened m/696 has a 31-byte scalar (leading 0x00), yet non-hardened m/696/0 is invariant
    // while hardened m/696/0' diverges between Profile 0 and Profile 1 (proving pre-EIP-3 m/k is immune to #1627).
    val child696 = deriveLeafNode(seed, Lane3LeafSpec(PathTagPreEip3Legacy, 0, 0, 696)).toOption.get
    assert(serShortestUnsigned(child696.secretKey).length == 31, "Expected 31-byte scalar on m/696")
    val h696_p0 = deriveHardenedChild(child696, 0, PathTagCanonicalPadded).toOption.get
    val h696_p1 = deriveHardenedChild(child696, 0, PathTagPre1627Compact).toOption.get
    assert(Base16.encode(h696_p0.compressedPubKey) != Base16.encode(h696_p1.compressedPubKey))
    val pub696ViaXpub = derivePublicChildFromXpub(master.compressedPubKey, master.chainCode, 696).toOption.get
    assert(Base16.encode(pub696ViaXpub._1) == Base16.encode(child696.compressedPubKey))

    // Profile 2 rejects non-zero account or non-zero change, and negative index; accepts index >= 0
    assert(deriveLeafNode(seed, Lane3LeafSpec(PathTagPreEip3Legacy, 1, 0, 0)).isLeft)
    assert(deriveLeafNode(seed, Lane3LeafSpec(PathTagPreEip3Legacy, 0, 1.toByte, 1)).isLeft)
    assert(deriveLeafNode(seed, Lane3LeafSpec(PathTagPreEip3Legacy, 0, 0, -1)).isLeft)
    // Out-of-range pathTag, change, negative index, and null spec rejected without throwing
    assert(deriveLeafNode(seed, null).isLeft)
    assert(deriveLeafNode(seed, Lane3LeafSpec(3.toByte, 0, 0, 0)).isLeft)
    assert(deriveLeafNode(seed, Lane3LeafSpec(PathTagCanonicalPadded, 0, 2.toByte, 0)).isLeft)
    assert(deriveLeafNode(seed, Lane3LeafSpec(PathTagCanonicalPadded, -1, 0, 0)).isLeft)
    assert(deriveLeafNode(seed, Lane3LeafSpec(PathTagCanonicalPadded, 0, 0, -1)).isLeft)

    // Off-curve / malformed SEC1 point returns Left cleanly (no uncaught exception)
    val badPub = Array.fill[Byte](33)(0xff.toByte)
    assert(derivePublicChildFromXpub(badPub, new Array[Byte](32), 0).isLeft)
    assert(derivePublicChildFromXpub(null, new Array[Byte](32), 0).isLeft)
    assert(verifyLane3BatchOracle(null, null).isLeft)
  }

  test("3. Non-circular stripped recoveryDigest, Rev 5 authority-leaf binding, front-running and leaked-xpub rejection") {
    val seed = RuleBKeyDerivation.bip39Seed(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      ""
    )
    val leaves = Vector(
      Lane3LeafSpec(PathTagCanonicalPadded, account = 0, change = 0, index = 0),
      Lane3LeafSpec(PathTagCanonicalPadded, account = 0, change = 0, index = 1),
      Lane3LeafSpec(PathTagCanonicalPadded, account = 0, change = 1, index = 0),
      Lane3LeafSpec(PathTagPreEip3Legacy, account = 0, change = 0, index = 0),
      Lane3LeafSpec(PathTagPreEip3Legacy, account = 0, change = 0, index = 1)
    )
    val salts = leaves.indices.map(i => WotsPlus.randomBytes(32, 9000L + i)).toVector

    // Build REAL ErgoBox inputs, ErgoBoxCandidate outputs, and UnsignedErgoLikeTransaction
    val derivedPks = leaves.map(l => deriveLeafNode(seed, l).toOption.get.compressedPubKey)
    val coveredProps = derivedPks.map(p2pkErgoTreeBytes)
    val realInputs = coveredProps.zipWithIndex.map { case (propBytes, idx) =>
      val tree = ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(propBytes)
      new ErgoBoxCandidate(10_000_000_000L, tree, 2_000_000 - 100 - idx, Colls.emptyColl, Map.empty)
        .toBox(bytesToId(Blake2b256.hash(s"turnstile-in-$idx".getBytes(StandardCharsets.US_ASCII))), idx.toShort)
    }
    val destTreeBytes = StatelessSlhDsaVaults.buildPureStubVault(
      NativePqBenchmarks.SlhDsaSha2_128s.keygenFromSeed48(
        RuleBKeyDerivation.expand(RuleBKeyDerivation.deriveLeaf(seed, 0, 2, 0, 0), "slh-dsa-sha2-128s", 48)
      ).pkBytes,
      mainnet = true
    )._2
    val destTree = ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(destTreeBytes)
    val realOutputs = Vector(
      new ErgoBoxCandidate(50_000_000_000L - 2_000_000L, destTree, 2_000_000, Colls.emptyColl, Map.empty),
      new ErgoBoxCandidate(2_000_000L, QuantumVaultContracts.CanonicalMinerFeeErgoTree, 2_000_000, Colls.emptyColl, Map.empty)
    )
    val baseUnsignedTx = new UnsignedErgoLikeTransaction(
      realInputs.map(b => new UnsignedInput(b.id, ContextExtension.empty)),
      Vector.empty,
      realOutputs
    )
    val baseBody       = baseUnsignedTx.messageToSign
    val excludedSlots  = Set(10.toByte, 11.toByte, 12.toByte, 13.toByte, 14.toByte)
    val nonExcludedExt = ContextVarEntry(1.toByte, "app-param-v1".getBytes(StandardCharsets.UTF_8))

    val extAttemptA = Vector(Vector(nonExcludedExt, ContextVarEntry(10.toByte, Array.fill[Byte](64)(0x11.toByte)))) ++
      Vector.fill(realInputs.size - 1)(Vector.empty[ContextVarEntry])
    val extAttemptB = Vector(Vector(nonExcludedExt, ContextVarEntry(10.toByte, Array.fill[Byte](64)(0x22.toByte)), ContextVarEntry(14.toByte, Array.fill[Byte](32)(0x33.toByte)))) ++
      Vector.fill(realInputs.size - 1)(Vector.empty[ContextVarEntry])
    val extMutated  = Vector(Vector(ContextVarEntry(1.toByte, "app-param-tampered".getBytes(StandardCharsets.UTF_8)), ContextVarEntry(10.toByte, Array.fill[Byte](64)(0x11.toByte)))) ++
      Vector.fill(realInputs.size - 1)(Vector.empty[ContextVarEntry])

    val strippedA = encodeStrippedTxPreimage(baseBody, extAttemptA, excludedSlots).toOption.get
    val strippedB = encodeStrippedTxPreimage(baseBody, extAttemptB, excludedSlots).toOption.get
    val strippedM = encodeStrippedTxPreimage(baseBody, extMutated, excludedSlots).toOption.get
    assert(java.util.Arrays.equals(strippedA, strippedB), "Excluded proof chunks must not alter stripped preimage")
    assert(!java.util.Arrays.equals(strippedA, strippedM), "Single-fault non-excluded ContextExtension var must alter stripped preimage")

    // Build REAL Rev 5 Layer1BreakGlassModel.DestSpec + InputAuthRecord + canonicalAuthRecord
    val destSpec     = Layer1BreakGlassModel.DestSpec(0x00.toByte, destTreeBytes, Seq.empty, maxFeePpm = 1000, maxTxFeeNanoErg = 10_000_000L)
    val destSpecHash = destSpec.destSpecHash
    val pathCommits  = leaves.zip(salts).map { case (l, s) => computePathCommit(s, l) }
    val authLeaves   = derivedPks.zip(pathCommits).map { case (pk, pc) => Lane3AuthorityLeaf(pk, destSpecHash, pc) }
    val perInputFeeDebit = 2_000_000L / derivedPks.size // 400,000 nanoERG x 5 inputs = exact 2,000,000 nanoERG fee output
    val inputRecords = derivedPks.indices.map { i =>
      val reducedSigma34 = serializeReducedSigmaBoolean(
        ProveDlog(GroupElementSerializer.fromBytes(derivedPks(i)))
      )
      assert(reducedSigma34.length == 34, s"Serialized ProveDlog must be 34 bytes, got ${reducedSigma34.length}")
      assert(java.util.Arrays.equals(reducedSigma34, coveredProps(i).drop(2)), "34-byte ProveDlog must match P2PK ErgoTree minus 2-byte header/type prefix")
      // Canonical Rev 5 Section 4.1 40-byte allocation: destSpecHash (32 B) || u64be(feeDebit)
      val alloc = ByteBuffer.allocate(40).put(destSpecHash).putLong(perInputFeeDebit).array()
      Layer1BreakGlassModel.InputAuthRecord(
        inputIndex = i,
        reducedSigmaHash32 = Blake2b256.hash(reducedSigma34),
        inputRole = 1.toByte,
        leaves = Seq(Layer1BreakGlassModel.LeafDecl(Seq.empty, 3.toByte, authLeaves(i).encodeRev5Leaf.toOption.get)),
        allocation = alloc
      )
    }
    assert(inputRecords.forall(_.encode.length == Layer1BreakGlassModel.ExactRev5Lane3AuthRecordPerInputBytes))
    val genesisHeaderId = Blake2b256.hash("ergo-mainnet-genesis-test".getBytes(StandardCharsets.US_ASCII))
    val authRecord = Layer1BreakGlassModel.encodeCanonicalAuthRecord(genesisHeaderId, inputRecords, Seq.empty)
    val digestA    = computeRecoveryDigest(0x00.toByte, strippedA, authRecord)
    val digestB    = computeRecoveryDigest(0x00.toByte, strippedB, authRecord)
    val digestM    = computeRecoveryDigest(0x00.toByte, strippedM, authRecord)
    assert(java.security.MessageDigest.isEqual(digestA, digestB), "Excluded proof chunks must produce identical recoveryDigest")
    assert(!java.security.MessageDigest.isEqual(digestA, digestM), "Non-excluded ContextExtension tamper must alter recoveryDigest")

    val recoveryDigest = digestA
    val (pub, wit)     = buildLane3Batch(seed, leaves, salts, recoveryDigest).toOption.get
    assert(verifyLane3BatchOracle(pub, wit).isRight)
    assert(pub.applicationPayload.length == 99 + 65 * leaves.size)
    assert(verifyLane3BatchOracle(pub.copy(recoveryDigest = digestM), wit).isLeft)

    // Full Rev 5 Lane 3 combined end-to-end sweep verifier (recomputes recoveryDigest from actual tx + canonicalAuthRecord + destination + canonical token-free fee + STARK witness)
    val inputValues = realInputs.map(_.value)
    assert(verifyAuthorityBindings(pub, coveredProps, authLeaves).isRight)
    assert(
      verifyCompleteLane3SweepTransaction(
        0x00.toByte, genesisHeaderId, pub, wit, realInputs, extAttemptA, excludedSlots, authLeaves, inputRecords, destSpec, realOutputs
      ).isRight
    )
    // Excluded proof-chunk mutation still passes combined verifier; non-excluded ext mutation fails digest match
    assert(
      verifyCompleteLane3SweepTransaction(
        0x00.toByte, genesisHeaderId, pub, wit, realInputs, extAttemptB, excludedSlots, authLeaves, inputRecords, destSpec, realOutputs
      ).isRight
    )
    assert(
      verifyCompleteLane3SweepTransaction(
        0x00.toByte, genesisHeaderId, pub, wit, realInputs, extMutated, excludedSlots, authLeaves, inputRecords, destSpec, realOutputs
      ).isLeft
    )
    // Non-canonical miner fee script OR token-bearing fee output MUST fail closed (Rev 5 Section 4.2)
    val nonCanonFee = new ErgoBoxCandidate(2_000_000L, destTree, 2_000_000, Colls.emptyColl, Map.empty)
    assert(
      verifyAuthorityAndDestinationBindings(
        pub, coveredProps, inputValues, authLeaves, inputRecords, destSpec, realOutputs(0), nonCanonFee
      ).isLeft,
      "Non-canonical fee output script must be rejected"
    )
    val dummyTokBytes = Blake2b256.hash("fee-tok".getBytes(StandardCharsets.US_ASCII))
    val tokenFee = new ErgoBoxCandidate(
      2_000_000L,
      QuantumVaultContracts.CanonicalMinerFeeErgoTree,
      2_000_000,
      Colls.fromItems((sigma.data.Digest32Coll @@ Colls.fromArray(dummyTokBytes), 1L)),
      Map.empty
    )
    assert(
      verifyAuthorityAndDestinationBindings(
        pub, coveredProps, inputValues, authLeaves, inputRecords, destSpec, realOutputs(0), tokenFee
      ).isLeft,
      "Token-bearing fee output must be rejected"
    )
    assert(authLeaves.head.encodeRev5Leaf.toOption.get.length == 97)
    // Swapping two covered inputs breaks 1-to-1 binding
    assert(verifyAuthorityBindings(pub, coveredProps.reverse, authLeaves).isLeft)
    // Tampering a single pathCommit bit in authorityLeaves breaks binding
    val badCommit = authLeaves.head.pathCommit.clone()
    badCommit(0) = (badCommit(0) ^ 0x01).toByte
    assert(verifyAuthorityBindings(pub, coveredProps, authLeaves.updated(0, authLeaves.head.copy(pathCommit = badCommit))).isLeft)
    // Wrong feeDebit sum in allocation breaks binding
    val badAlloc = ByteBuffer.allocate(40).put(destSpecHash).putLong(perInputFeeDebit + 1L).array()
    assert(
      verifyAuthorityAndDestinationBindings(
        pub, coveredProps, inputValues, authLeaves, inputRecords.updated(0, inputRecords.head.copy(allocation = badAlloc)), destSpec, realOutputs(0), realOutputs(1)
      ).isLeft
    )

    // Front-running / actual output-redirection check: redirecting the real sweep output to an attacker SLH-DSA vault
    val attackerTreeBytes = StatelessSlhDsaVaults.buildPureStubVault(
      NativePqBenchmarks.SlhDsaSha2_128s.keygenFromSeed48(
        RuleBKeyDerivation.expand(RuleBKeyDerivation.deriveLeaf(seed, 0, 2, 0, 99), "slh-dsa-sha2-128s", 48)
      ).pkBytes,
      mainnet = true
    )._2
    val attackerTree = ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(attackerTreeBytes)
    val attackerOutputs = Vector(
      new ErgoBoxCandidate(50_000_000_000L - 2_000_000L, attackerTree, 2_000_000, Colls.emptyColl, Map.empty),
      realOutputs(1)
    )
    // 1) Keeping original DestSpec/authLeaves against redirected sweep output MUST fail destination binding
    assert(
      verifyAuthorityAndDestinationBindings(
        pub, coveredProps, inputValues, authLeaves, inputRecords, destSpec, attackerOutputs(0), attackerOutputs(1)
      ).isLeft,
      "Redirecting sweep output to an attacker script must fail destination binding"
    )
    // 2) Rewriting DestSpec + canonicalAuthRecord + stripped tx body to the attacker script invalidates STARK authTag
    val attackerDestSpec = Layer1BreakGlassModel.DestSpec(0x00.toByte, attackerTreeBytes, Seq.empty, maxFeePpm = 1000, maxTxFeeNanoErg = 10_000_000L)
    val attackerUnsignedTx = new UnsignedErgoLikeTransaction(
      realInputs.map(b => new UnsignedInput(b.id, ContextExtension.empty)),
      Vector.empty,
      attackerOutputs
    )
    val attackerStripped = encodeStrippedTxPreimage(attackerUnsignedTx.messageToSign, extAttemptA, excludedSlots).toOption.get
    val attackerAlloc    = ByteBuffer.allocate(40).put(attackerDestSpec.destSpecHash).putLong(perInputFeeDebit).array()
    val attackerRecord   = Layer1BreakGlassModel.encodeCanonicalAuthRecord(
      genesisHeaderId,
      inputRecords.map(r => r.copy(
        leaves = r.leaves.map(ld => ld.copy(authority = Lane3AuthorityLeaf(derivedPks(r.inputIndex), attackerDestSpec.destSpecHash, pathCommits(r.inputIndex)).encodeRev5Leaf.toOption.get)),
        allocation = attackerAlloc
      )),
      Seq.empty
    )
    val attackerDigest = computeRecoveryDigest(0x00.toByte, attackerStripped, attackerRecord)
    assert(verifyLane3BatchOracle(pub.copy(recoveryDigest = attackerDigest), wit).isLeft)

    // Cross-network replay check: testnet networkPrefix (0x10) vs mainnet (0x00)
    val testnetDigest = computeRecoveryDigest(0x10.toByte, strippedA, authRecord)
    assert(verifyLane3BatchOracle(pub.copy(recoveryDigest = testnetDigest), wit).isLeft)

    // Negative unit test for leaked depth-3 xpub + quantum dlog oracle seed substitution:
    // Attacker knows exported depth-3 xpub (pub_acc, cc_acc) and sk_acc = dlog(pub_acc).
    val accNode         = deriveAccountNode(seed, PathTagCanonicalPadded, account = 0).toOption.get
    val (pubCh0, ccCh0) = derivePublicChildFromXpub(accNode.compressedPubKey, accNode.chainCode, 0).toOption.get
    val (pubIdx0, _)    = derivePublicChildFromXpub(pubCh0, ccCh0, 0).toOption.get
    assert(Base16.encode(pubIdx0) == Base16.encode(pub.leaves(0).compressedPk), "xpub derives identical child pubkey")

    val forgedSeedFromXpub = accNode.secretKey32 ++ accNode.chainCode
    assert(forgedSeedFromXpub.length == 64)
    assert(verifyLane3BatchOracle(pub, wit.copy(seed64 = forgedSeedFromXpub)).isLeft)

    // Negative unit test for leaked 2019 master M/ (pub_master, c_master) + quantum dlog oracle -> (k_master, c_master):
    // Even knowing (k_master, c_master) (which derives m and every m/k) cannot forge seed S without inverting HMAC-SHA512.
    val masterNode          = deriveMaster(seed).toOption.get
    val (pubPreEip3_1, _)   = derivePublicChildFromXpub(masterNode.compressedPubKey, masterNode.chainCode, 1).toOption.get
    assert(Base16.encode(pubPreEip3_1) == Base16.encode(pub.leaves(4).compressedPk), "Master M/ derives identical m/1 pubkey")
    val forgedSeedFromMaster = masterNode.secretKey32 ++ masterNode.chainCode
    assert(forgedSeedFromMaster.length == 64)
    assert(verifyLane3BatchOracle(pub, wit.copy(seed64 = forgedSeedFromMaster)).isLeft)

    // Duplicate key in one batch MUST be rejected
    assert(buildLane3Batch(seed, Vector(leaves(0), leaves(0)), Vector(salts(0), salts(1)), recoveryDigest).isLeft)
  }

  test("4. Exact consistent-midstate vs naive SHA-512 / secp256k1 / Blake2b256 workloads and Mainnet projections") {
    // M = 1 (Profile 0):
    // Consistent midstate: master(2) + 44'(4) + 429'(4) + acc'(4) + ch(4) + idx(4) + authKey(2) + authTag(4) = 28
    // Naive uncached: 8 HMACs * 4 = 32
    val singleLeaf      = Vector(Lane3LeafSpec(PathTagCanonicalPadded, 0, 0, 0))
    val wSeed1          = estimateCircuitWorkload(singleLeaf, includePbkdf2Mnemonic = false)
    val wMnemonic1Short = estimateCircuitWorkload(singleLeaf, includePbkdf2Mnemonic = true, mnemonicOver128Bytes = false)
    val wMnemonic1Long  = estimateCircuitWorkload(singleLeaf, includePbkdf2Mnemonic = true, mnemonicOver128Bytes = true)

    assert(wSeed1.totalMidstateSha512Comps == 28L && wSeed1.totalNaiveSha512Comps == 32L)
    assert(wSeed1.secp256k1ScalarMuls == 3 && wSeed1.blake2b256Compressions == 3) // 1 pathCommit + ceil(164/128)=2 payload blocks
    assert(wMnemonic1Short.pbkdf2MidstateComps == 4098L && wMnemonic1Short.totalMidstateSha512Comps == 4126L)
    assert(wMnemonic1Long.pbkdf2MidstateComps == 4100L && wMnemonic1Long.totalMidstateSha512Comps == 4128L)
    assert(wMnemonic1Short.pbkdf2NaiveComps == 8192L && wMnemonic1Short.totalNaiveSha512Comps == 8224L)
    assert(wMnemonic1Short.totalNaiveSha512Comps / wSeed1.totalNaiveSha512Comps == 257L)

    // M = 32 (Profile 0, 1 account, 1 change branch):
    // Midstate: 2 + 4 + 4 + 4 + 4 + (2 + 64) + 6 = 90; Naive: 39 * 4 = 156; Blake2b: 32 + ceil(2179/128)=32+18=50
    val batch32  = (0 until 32).map(i => Lane3LeafSpec(PathTagCanonicalPadded, 0, 0, i)).toVector
    val wBatch32 = estimateCircuitWorkload(batch32, includePbkdf2Mnemonic = false)
    assert(wBatch32.distinctAccounts == 1 && wBatch32.distinctChangeBranches == 1)
    assert(wBatch32.totalMidstateSha512Comps == 90L && wBatch32.totalNaiveSha512Comps == 156L)
    assert(wBatch32.secp256k1ScalarMuls == 34 && wBatch32.blake2b256Compressions == 50)

    // Multi-account, mixed-profile, and pre-EIP-3 (m, m/k, mixed) workload branches
    val wRootOnly = estimateCircuitWorkload(Vector(Lane3LeafSpec(PathTagPreEip3Legacy, 0, 0, 0)), includePbkdf2Mnemonic = false)
    assert(wRootOnly.totalMidstateSha512Comps == 8L && wRootOnly.totalNaiveSha512Comps == 12L && wRootOnly.secp256k1ScalarMuls == 1)

    // Pre-EIP-3 m/1 only: master(2) + c_master(2+2) + authTag(6) = 12 midstate; 4*4 = 16 naive; pub(m) + pub(m/1) = 2 muls
    val wPreEip3One = estimateCircuitWorkload(Vector(Lane3LeafSpec(PathTagPreEip3Legacy, 0, 0, 1)), includePbkdf2Mnemonic = false)
    assert(wPreEip3One.totalMidstateSha512Comps == 12L && wPreEip3One.totalNaiveSha512Comps == 16L && wPreEip3One.secp256k1ScalarMuls == 2)

    // Pre-EIP-3 batch m + m/1..m/32 (33 keys): master(2) + c_master(2 + 64) + authTag(6) = 74 midstate; (1+32+2)*4 = 140 naive; 1+32 = 33 muls
    val preEip3Batch33 = (0 to 32).map(i => Lane3LeafSpec(PathTagPreEip3Legacy, 0, 0, i)).toVector
    val wPreEip3_33    = estimateCircuitWorkload(preEip3Batch33, includePbkdf2Mnemonic = false)
    assert(wPreEip3_33.totalMidstateSha512Comps == 74L && wPreEip3_33.totalNaiveSha512Comps == 140L && wPreEip3_33.secp256k1ScalarMuls == 33)

    // Pre-EIP-3 batch m/1..m/32 WITHOUT m (32 keys): still needs pub(m) once for non-hardened CKD -> 74 midstate, 140 naive, 33 muls
    val preEip3NoRoot32 = (1 to 32).map(i => Lane3LeafSpec(PathTagPreEip3Legacy, 0, 0, i)).toVector
    val wPreEip3NoRoot  = estimateCircuitWorkload(preEip3NoRoot32, includePbkdf2Mnemonic = false)
    assert(wPreEip3NoRoot.totalMidstateSha512Comps == 74L && wPreEip3NoRoot.totalNaiveSha512Comps == 140L && wPreEip3NoRoot.secp256k1ScalarMuls == 33)

    // Mixed EIP-3 + pre-EIP-3 m/1: shares c_master midstate setup between 44' and m/1 -> 2 + (2+4) + 16 + 6 = 30 midstate; 9*4 = 36 naive; 3 + 2 = 5 muls
    val wMixedPreEip3 = estimateCircuitWorkload(
      Vector(Lane3LeafSpec(PathTagCanonicalPadded, 0, 0, 0), Lane3LeafSpec(PathTagPreEip3Legacy, 0, 0, 1)),
      includePbkdf2Mnemonic = false
    )
    assert(wMixedPreEip3.totalMidstateSha512Comps == 30L && wMixedPreEip3.totalNaiveSha512Comps == 36L && wMixedPreEip3.secp256k1ScalarMuls == 5)

    // Duplicate leaf specs MUST be rejected by estimateCircuitWorkload
    intercept[IllegalArgumentException] {
      estimateCircuitWorkload(Vector(singleLeaf.head, singleLeaf.head), includePbkdf2Mnemonic = false)
    }

    val wMultiAcct = estimateCircuitWorkload(
      Vector(Lane3LeafSpec(PathTagCanonicalPadded, 0, 0, 0), Lane3LeafSpec(PathTagCanonicalPadded, 1, 0, 0)),
      includePbkdf2Mnemonic = false
    )
    assert(wMultiAcct.distinctProfiles == 1 && wMultiAcct.distinctAccounts == 2 && wMultiAcct.distinctChangeBranches == 2)
    assert(wMultiAcct.totalMidstateSha512Comps == 38L && wMultiAcct.totalNaiveSha512Comps == 44L && wMultiAcct.secp256k1ScalarMuls == 6)

    val wMixedProf = estimateCircuitWorkload(
      Vector(Lane3LeafSpec(PathTagCanonicalPadded, 0, 0, 0), Lane3LeafSpec(PathTagPre1627Compact, 0, 0, 0)),
      includePbkdf2Mnemonic = false
    )
    assert(wMixedProf.distinctProfiles == 2 && wMixedProf.distinctAccounts == 2)
    assert(wMixedProf.totalMidstateSha512Comps == 42L && wMixedProf.totalNaiveSha512Comps == 48L && wMixedProf.secp256k1ScalarMuls == 6)

    // Mainnet migration scenario estimates (600 B base + 6 B/chunk + 280 B/key scenario model,
    // before variable AVL+ proofs, full Carrier A header bytes, and private-witness blinding):
    // 9,921 non-omnibus whale upper bound; 127,375 illustrative 87.79% seed-eligible cohort.
    // M=1 is the unclustered baseline; M>1 is conditional on seed clustering.
    val whale1        = projectMainnetMigration(9_921, batchSize = 1,  proofBytes = ZiskStirExpectedProofBytes)
    val whale1AtMost  = projectMainnetMigration(9_921, batchSize = 1,  proofBytes = ZiskStirAtMostProofBytes)
    val whale16       = projectMainnetMigration(9_921, batchSize = 16, proofBytes = ZiskStirExpectedProofBytes)
    val whale16AtMost = projectMainnetMigration(9_921, batchSize = 16, proofBytes = ZiskStirAtMostProofBytes)
    val elig32Exp     = projectMainnetMigration(127_375, batchSize = 32, proofBytes = ZiskStirExpectedProofBytes)
    val elig32AtMost  = projectMainnetMigration(127_375, batchSize = 32, proofBytes = ZiskStirAtMostProofBytes)
    val elig64AtMost  = projectMainnetMigration(127_375, batchSize = 64, proofBytes = ZiskStirAtMostProofBytes)
    val costBoundCase = projectMainnetMigration(9_921, batchSize = 16, proofBytes = ZiskStirExpectedProofBytes, maxVerifyCostPerTx = Some(4_000_000))

    assert(whale1.proofChunkCount == 4 && elig32AtMost.proofChunkCount == 5 && elig64AtMost.proofChunkCount == 5)
    assert(!whale1.fits96KiBP2PRelay, "244 KiB STARK exceeds 96 KiB P2P relay -> requires direct miner inclusion")
    assert(whale1.txWireBytes == 250_760 && whale1.txsPerBlock == 5 && whale1.blocksRequired == 1985L)
    assert(whale1AtMost.txWireBytes == 300_622 && whale1AtMost.txsPerBlock == 4 && whale1AtMost.blocksRequired == 2481L)
    assert(whale16.txWireBytes == 254_960 && whale16.txsPerBlock == 4 && whale16.addressesPerBlock == 64 && whale16.blocksRequired == 156L && whale16.amortizedProofBytesPerAddr == 15616)
    assert(whale16AtMost.txWireBytes == 304_822 && whale16AtMost.txsPerBlock == 4 && whale16AtMost.addressesPerBlock == 64 && whale16AtMost.blocksRequired == 156L && whale16AtMost.amortizedProofBytesPerAddr == 18732)
    assert(elig32Exp.txWireBytes == 259_440 && elig32Exp.txsPerBlock == 4 && elig32Exp.addressesPerBlock == 128 && elig32Exp.blocksRequired == 996L)
    assert(elig32AtMost.txWireBytes == 309_302 && elig32AtMost.txsPerBlock == 4 && elig32AtMost.addressesPerBlock == 128 && elig32AtMost.blocksRequired == 996L)
    assert(elig64AtMost.txWireBytes == 318_262 && elig64AtMost.txsPerBlock == 3 && elig64AtMost.addressesPerBlock == 192 && elig64AtMost.blocksRequired == 664L)
    assert(costBoundCase.sizeBoundTxsPerBlock == 4 && costBoundCase.costBoundTxsPerBlock.contains(2) && costBoundCase.txsPerBlock == 2)

    info(
      f"[TURNSTILE LANE 3] M=1 midstate=${wSeed1.totalMidstateSha512Comps} (naive=${wSeed1.totalNaiveSha512Comps}) vs PBKDF2=${wMnemonic1Short.totalMidstateSha512Comps} (${wMnemonic1Short.totalMidstateSha512Comps.toDouble / wSeed1.totalMidstateSha512Comps}%.1fx) | " +
      f"M=32 midstate=${wBatch32.totalMidstateSha512Comps} (naive=${wBatch32.totalNaiveSha512Comps}), ${wBatch32.secp256k1ScalarMuls} scalar muls | " +
      f"9,921 whales @ M=16 (244 KiB): ${whale16.blocksRequired} blks (${whale16.hoursRequired}%.1f h)"
    )
  }
}
