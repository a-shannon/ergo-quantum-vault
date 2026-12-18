package ergo.quantum

import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.funsuite.AnyFunSuite
import scorex.crypto.authds.{ADDigest, ADKey, ADValue, SerializedAdProof}
import scorex.crypto.authds.avltree.batch.{BatchAVLProver, BatchAVLVerifier, Insert, Lookup, Update}
import scorex.crypto.hash.{Blake2b256, Digest32}
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CAND, CGroupElement, COR, CTHRESHOLD, ProveDHTuple, ProveDlog, SigmaBoolean, TrivialProp}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigma.{Colls, Header, VersionContext}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.eval.CPreHeader

import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.util.Arrays

/**
  * Executable specification test suite for `Layer1BreakGlassModel` (Layer 1 Rev 5):
  *   1. Canonical Manifest `M[h]` round-trip and malformed-encoding rejection.
  *   2. Asymmetric ratchet (`512/1024` no-arm vs `513/1024` arm -> settling -> enforcing),
  *      legacy-coupled disarm (`1,024`-block aligned start, simultaneous header vote `120` +
  *      `03 01 -> 01`, unsuccessful `29,491` vs successful `29,492` + legacy approval + activation
  *      check), preserving tombstones and enrolled history.
  *   3. Incremental `BatchAVLProver` / `BatchAVLVerifier` roots, strict block-level parent-state
  *      isolation (rejecting same-block read-after-write conflicts and `> 64` physical writes),
  *      Rev 5 Section 4.3 doubly-linked candidate index (`head02`, `prev/next`, `Pin`, `Pin-Replace`,
  *      `Pin-Clear`), `0x01`/`0x04` rotations, `0x05` rent markers, and exact AVL+ rollback replay.
  *   4. Integrated Sigma `reduceToCrypto` shadowing classification on real `StatelessSlhDsaVaults`
  *      (`Pure Mode 0`, `Hybrid Mode 0`, `Hybrid Mode 1`), `CTHRESHOLD` edge cases, exact `185 B`
  *      Rev 5 Lane 3 `canonicalAuthRecord`, exact declining Rev 5 Lane 4 drain & convex KuCoin
  *      ceiling reconciliation, and `ergo#2251` rent-overflow bounds (`1,717 B` / `858 B`).
  */
class Layer1BreakGlassModelSpec extends AnyFunSuite {
  import Layer1BreakGlassModel._

  private val mainSeed = RuleBKeyDerivation.bip39Seed(
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", ""
  )
  private val coldSeed = RuleBKeyDerivation.bip39Seed(
    "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong", ""
  )
  private def slhKp(idx: Int) = NativePqBenchmarks.SlhDsaSha2_128s.keygenFromSeed48(
    RuleBKeyDerivation.expand(RuleBKeyDerivation.deriveLeaf(mainSeed, 0, 2, 0, idx), "slh-dsa-sha2-128s", 48)
  )
  private def dlogPk33(v: Long): Array[Byte] =
    CGroupElement(DLogProverInput(BigInteger.valueOf(v)).publicImage.value).getEncoded.toArray
  private def ascii(s: String): Array[Byte] = s.getBytes(StandardCharsets.US_ASCII)

  test("1. Manifest M[h] canonical serialization round-trip and malformed input rejection") {
    val st  = new ChainState(hShip = 2048)
    val m0  = st.currentManifest
    val enc = m0.encode
    val dec = Manifest.decode(enc)
    assert(dec.isRight && dec.toOption.get.sameBytesAs(m0))

    // Reject wrong version, trailing bytes, non-canonical optHeight tag, and invalid state
    val badVer = enc.clone(); badVer(0) = 2.toByte
    assert(Manifest.decode(badVer).isLeft)
    assert(Manifest.decode(enc :+ 0.toByte).isLeft)
    val badState = enc.clone(); badState(5) = 3.toByte
    assert(Manifest.decode(badState).isLeft)
    val badOpt = enc.clone(); badOpt(12) = 2.toByte
    assert(Manifest.decode(badOpt).isLeft)
  }

  test("2. Asymmetric ratchet (512 no-arm, 513 arm -> settling -> enforcing) and legacy-coupled 65,536-block disarm") {
    val st   = new ChainState(hShip = 2048)
    val pk33 = dlogPk33(101L)
    val kp0  = slhKp(0)
    val kp1  = slhKp(1)

    // Block 2048: enroll pk33 in state 0 with real FIPS 205 SLH-DSA PoP
    val popMsg = ascii("ERGO_L1_ENROLL_POP_V1") ++ Array(0x00.toByte) ++ pk33 ++ kp0.pkBytes
    val popSig = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(kp0, popMsg)
    val badPop = popSig.clone(); badPop(0) = (badPop(0) ^ 0x01).toByte
    assert(st.applyBlock(Seq(Enroll01Op(pk33, kp0.pkBytes, badPop))).isLeft)

    val k429   = Blake2b256.hash(ascii("k429-disarm-test"))
    val c429   = Blake2b256.hash(ascii("c429-disarm-test"))
    val dest   = DestSpec(0x00.toByte, Array[Byte](0x1b, 0x3e), Seq.empty, 1000, 10_000_000L).destSpecHash
    val revPre = Blake2b256.hash(ascii("rev-preimage-1"))
    val commit = buildLane2Commitment(0x00.toByte, k429, c429, dest, Some(revPre))

    // Same-block Commit + Revoke MUST be rejected (Rev 5 parent-state isolation)
    assert(
      st.applyBlock(Seq(Commit03Op(commit.cInner, commit.optBytes, commit.seal), Revoke03Op(commit.commitC, revPre))).isLeft,
      "Same-block Commit + Revoke violates parent-state isolation"
    )

    // Block 2048 (epoch 1 block 0, armVote=true): enroll pk33 + commit03 on disjoint trees
    val r2048 = st.applyBlock(
      Seq(Enroll01Op(pk33, kp0.pkBytes, popSig), Commit03Op(commit.cInner, commit.optBytes, commit.seal)),
      BlockBallot(armVote = true)
    )
    assert(r2048.isRight)
    assert(r2048.toOption.get.reg01ProofOpt.isDefined && r2048.toOption.get.regPinProofOpt.isDefined)

    // Block 2049: duplicate enroll rejected; wrong revoke preimage rejected; valid revoke succeeds in next block
    assert(st.applyBlock(Seq(Enroll01Op(pk33, kp1.pkBytes, popSig))).isLeft, "First-wins enrollment must reject duplicate")
    assert(st.applyBlock(Seq(Revoke03Op(commit.commitC, Blake2b256.hash(ascii("wrong"))))).isLeft)
    val r2049 = st.applyBlock(Seq(Revoke03Op(commit.commitC, revPre)), BlockBallot(armVote = true))
    assert(r2049.isRight && r2049.toOption.get.regPinProofOpt.isDefined)
    assert(st.workingEntry03(commit.commitC).exists(_.status == StatusRevoked))

    // Finish Epoch 1 [2048..3071] with 512 total yes votes (2 already cast at 2048, 2049 -> 510 more)
    for (i <- 2 until EpochLength) {
      assert(st.applyBlock(ballot = BlockBallot(armVote = i < 512), recordSnapshot = false).isRight)
    }
    assert(st.currentManifest.height == 3071)
    assert(st.currentManifest.pqBreakGlassState == StateDormant)
    assert(st.currentManifest.ballotEpochStart == 3072)

    // Epoch 2 [3072..4095]: 513 yes votes arms at end of epoch (H0 = 3072, H_cutoff = 2048, H_arm = 4224)
    for (i <- 0 until EpochLength) {
      assert(st.applyBlock(ballot = BlockBallot(armVote = i < 513), recordSnapshot = false).isRight)
    }
    assert(st.currentManifest.pqBreakGlassState == StateArmedSettling)
    assert(st.currentManifest.h0.contains(3072))
    assert(st.currentManifest.hCutoff.contains(2048))
    assert(st.currentManifest.hArm.contains(4224))
    // 0x01 enrollment frozen immediately in state 1; arm ballot rejected outside state 0
    assert(st.applyBlock(Seq(Enroll01Op(dlogPk33(102L), kp1.pkBytes, popSig)), recordSnapshot = false).isLeft)
    assert(st.applyBlock(ballot = BlockBallot(armVote = true), recordSnapshot = false).isLeft)

    // pk33 enrolled at 2048 <= H_cutoff(2048) is timely effective
    assert(st.effectiveTimely01(pk33).isDefined)

    // Advance 128 settling blocks -> M[4223] advances state to ARMED_ENFORCING for height 4224
    for (_ <- 0 until SettleK) {
      assert(st.applyBlock(recordSnapshot = false).isRight)
    }
    assert(st.currentManifest.height == 4223)
    assert(st.currentManifest.pqBreakGlassState == StateArmedEnforcing)

    // Unaligned height 4224 MUST reject startLegacySoftForkRound ((4224 - 2048) % 1024 == 128 != 0)
    assert(
      st.applyBlock(ballot = BlockBallot(startLegacySoftForkRound = true, headerSoftForkVote = true), recordSnapshot = false).isLeft,
      "Unaligned voting boundary 4224 must reject disarm round start"
    )
    // Disarm extension signal without simultaneous legacy SoftFork header vote 120 MUST reject
    assert(
      st.applyBlock(ballot = BlockBallot(disarmExtensionSignal = true, headerSoftForkVote = false), recordSnapshot = false).isLeft
    )

    // Advance to aligned voting boundary h = 5120 (parent height 5119); save snapshot for History B
    while (st.currentManifest.height < 5119) {
      assert(st.applyBlock(recordSnapshot = (st.currentManifest.height + 1 == 5119)).isRight)
    }
    assert((5120 - st.hShip) % EpochLength == 0)

    // Starting a legacy soft-fork round at aligned 5120 WITHOUT header vote 120 MUST reject
    assert(
      st.applyBlock(ballot = BlockBallot(startLegacySoftForkRound = true, headerSoftForkVote = false), recordSnapshot = false).isLeft,
      "Starting a legacy soft-fork round without header vote 120 must reject"
    )

    // --- History A: Failed round at s = 5120 (29,491 votes < 29,492) -> 1,024-block cleanup -> earliest next start 38,912 ---
    for (i <- 0 until DisarmVotingBlocks - 1) {
      val vote = i < (DisarmVoteThreshold - 1)
      assert(
        st.applyBlock(
          ballot = BlockBallot(
            disarmExtensionSignal = vote,
            headerSoftForkVote = vote,
            startLegacySoftForkRound = (i == 0)
          ),
          recordSnapshot = false
        ).isRight
      )
    }
    // Contradictory legacySoftForkApprovedAtEndOpt = Some(true) with only 29,491 header votes MUST reject
    assert(
      st.applyBlock(
        ballot = BlockBallot(legacySoftForkApprovedAtEndOpt = Some(true)),
        recordSnapshot = false
      ).isLeft,
      "Contradictory legacy approval flag with < 29,492 header votes must reject"
    )
    // Final block of failed round (height 37,887) clears round and sets cleanup through 38,911
    assert(
      st.applyBlock(
        ballot = BlockBallot(legacySoftForkApprovedAtEndOpt = Some(false)),
        recordSnapshot = false
      ).isRight
    )
    assert(st.currentManifest.height == 37887)
    assert(st.currentManifest.disarmAt.isEmpty && st.currentManifest.disarmRoundStart.isEmpty && st.currentManifest.disarmVotes == 0)
    assert(st.currentManifest.pqBreakGlassState == StateArmedEnforcing)

    // Height 37,888 is in the mandatory 1,024-block legacy cleanup epoch [37,888..38,911] -> MUST reject new round start!
    assert(
      st.applyBlock(
        ballot = BlockBallot(startLegacySoftForkRound = true, headerSoftForkVote = true, disarmExtensionSignal = true),
        recordSnapshot = false
      ).isLeft,
      "New legacy round during 1,024-block cleanup at 37,888 must reject"
    )

    // Advance through cleanup epoch [37,888..38,911] to earliest valid restart height 38,912
    while (st.currentManifest.height < 38911) {
      assert(st.applyBlock(recordSnapshot = false).isRight)
    }
    val disarmStart = 38912 // 5120 + 32768 + 1024
    assert((disarmStart - st.hShip) % EpochLength == 0)
    for (i <- 0 until DisarmVotingBlocks) {
      val vote = i < DisarmVoteThreshold
      assert(
        st.applyBlock(
          ballot = BlockBallot(
            disarmExtensionSignal = vote,
            headerSoftForkVote = vote,
            startLegacySoftForkRound = (i == 0),
            legacySoftForkApprovedAtEndOpt = if (i == DisarmVotingBlocks - 1) Some(true) else None
          ),
          recordSnapshot = false
        ).isRight
      )
    }
    assert(st.currentManifest.disarmAt.contains(disarmStart + DisarmActivationOffset)) // 104,448

    // Disarm extension signal outside active voting window [s2, s2 + 32767] MUST be rejected
    assert(
      st.applyBlock(ballot = BlockBallot(disarmExtensionSignal = true, headerSoftForkVote = true), recordSnapshot = false).isLeft
    )

    // Advance through activation delay until 1 block before disarmAt - 1
    val targetBeforeDisarmParent = disarmStart + DisarmActivationOffset - 2
    while (st.currentManifest.height < targetBeforeDisarmParent) {
      assert(st.applyBlock(recordSnapshot = false).isRight)
    }
    // Without confirmed legacy version activation at disarmAt, final transition MUST reject
    assert(
      st.applyBlock(ballot = BlockBallot(legacyVersionActivatedAtDisarm = false), recordSnapshot = false).isLeft
    )
    // Confirmed legacy version activation at disarmAt restores DORMANT cleanly
    assert(
      st.applyBlock(ballot = BlockBallot(legacyVersionActivatedAtDisarm = true), recordSnapshot = false).isRight
    )
    assert(st.currentManifest.pqBreakGlassState == StateDormant)
    assert(st.currentManifest.h0.isEmpty && st.currentManifest.hCutoff.isEmpty && st.currentManifest.disarmAt.isEmpty)
    // Tombstone and enrolled history MUST survive disarm intact
    assert(st.workingEntry03(commit.commitC).exists(_.status == StatusRevoked))
    assert(st.applyBlock(Seq(Enroll01Op(pk33, kp1.pkBytes, popSig)), recordSnapshot = false).isLeft, "Prior 0x01 key must stay enrolled across disarm")

    // --- History B (Separate history rolled back to 5119): Legacy soft fork approved (29,492 header votes)
    //     WITHOUT disarm quorum (29,491 disarm signals) -> stays ARMED_ENFORCING; earliest next round is 71,680 ---
    assert(st.rollbackTo(5119).isRight)
    for (i <- 0 until DisarmVotingBlocks) {
      val hdrVote = i < DisarmVoteThreshold          // 29,492 header 120 votes -> legacy approved
      val extVote = i < (DisarmVoteThreshold - 1)    // 29,491 disarm extension votes -> disarm NOT scheduled
      assert(
        st.applyBlock(
          ballot = BlockBallot(
            disarmExtensionSignal = extVote,
            headerSoftForkVote = hdrVote,
            startLegacySoftForkRound = (i == 0),
            legacySoftForkApprovedAtEndOpt = if (i == DisarmVotingBlocks - 1) Some(true) else None
          ),
          recordSnapshot = false
        ).isRight
      )
    }
    assert(st.currentManifest.disarmAt.isEmpty && st.currentManifest.pqBreakGlassState == StateArmedEnforcing)
    // Reject new round at 37,888, 38,912, and 70,656 (during activation delay + cleanup epoch [70,656..71,679])
    assert(st.applyBlock(ballot = BlockBallot(startLegacySoftForkRound = true, headerSoftForkVote = true), recordSnapshot = false).isLeft)
    while (st.currentManifest.height < 38911) assert(st.applyBlock(recordSnapshot = false).isRight)
    assert(st.applyBlock(ballot = BlockBallot(startLegacySoftForkRound = true, headerSoftForkVote = true), recordSnapshot = false).isLeft)
    while (st.currentManifest.height < 70655) assert(st.applyBlock(recordSnapshot = false).isRight)
    assert(st.applyBlock(ballot = BlockBallot(startLegacySoftForkRound = true, headerSoftForkVote = true), recordSnapshot = false).isLeft)
    // Advance to 71,680 (5120 + 65536 + 1024): earliest legal next round after approved legacy soft fork succeeds
    while (st.currentManifest.height < 71679) assert(st.applyBlock(recordSnapshot = false).isRight)
    assert(
      st.applyBlock(
        ballot = BlockBallot(startLegacySoftForkRound = true, headerSoftForkVote = true, disarmExtensionSignal = true),
        recordSnapshot = false
      ).isRight
    )
    assert(st.currentManifest.disarmRoundStart.contains(71680) && st.currentManifest.disarmVotes == 1)

    // --- History C (Ergo v6.0.8 VotingData.scala:9 split-epoch regression, rolled back to 5119):
    //     29,491 eligible votes across epochs 0..28 + 1 non-eligible vote in epoch 29 (block 0 abstains, block 1 votes 120 + 03 01)
    //     -> raw joint votes = 29,492, eligible Ergo v6.0.8 VotingData votes = 29,491 -> MUST NOT schedule disarm! ---
    assert(st.rollbackTo(5119).isRight)
    for (i <- 0 until DisarmVotingBlocks) {
      val epochIdx = i / EpochLength
      val offsetInEpoch = i % EpochLength
      val vote =
        if (epochIdx < 28) true                                   // 28 * 1024 = 28,672 eligible votes
        else if (epochIdx == 28 && offsetInEpoch < 819) true      // + 819 = 29,491 eligible votes
        else if (epochIdx == 29 && offsetInEpoch == 1) true       // epoch 29 block 0 abstained -> NOT eligible in Ergo VotingData!
        else false
      assert(
        st.applyBlock(
          ballot = BlockBallot(
            disarmExtensionSignal = vote,
            headerSoftForkVote = vote,
            startLegacySoftForkRound = (i == 0),
            legacySoftForkApprovedAtEndOpt = if (i == DisarmVotingBlocks - 1) Some(false) else None
          ),
          recordSnapshot = false
        ).isRight
      )
    }
    assert(st.currentManifest.height == 37887)
    assert(st.currentManifest.disarmAt.isEmpty && st.currentManifest.disarmRoundStart.isEmpty)
    assert(st.currentManifest.pqBreakGlassState == StateArmedEnforcing)
    // Failed split-epoch round enters cleanup [37,888..38,911] and allows restart at 38,912
    assert(st.applyBlock(ballot = BlockBallot(startLegacySoftForkRound = true, headerSoftForkVote = true), recordSnapshot = false).isLeft)
    while (st.currentManifest.height < 38911) assert(st.applyBlock(recordSnapshot = false).isRight)
    assert(st.applyBlock(ballot = BlockBallot(startLegacySoftForkRound = true, headerSoftForkVote = true), recordSnapshot = false).isRight)
  }

  test("3. Incremental AVL+ proofs, parent-state isolation, doubly-linked 0x02 index, 0x01/0x04 rotations, 0x05 markers & rollback") {
    val st  = new ChainState(hShip = 2048)
    val pk1 = dlogPk33(201L)
    val kp0 = slhKp(0)
    val kp1 = slhKp(1)

    // Block 2048: enroll pk1 -> working root diverges from effective root until 16-block checkpoint at 2063
    val pop0 = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(kp0, ascii("ERGO_L1_ENROLL_POP_V1") ++ Array(0x00.toByte) ++ pk1 ++ kp0.pkBytes)
    val rEnroll = st.applyBlock(Seq(Enroll01Op(pk1, kp0.pkBytes, pop0)))
    assert(rEnroll.isRight && rEnroll.toOption.get.reg01ProofOpt.isDefined)
    val m2048 = rEnroll.toOption.get.manifest
    assert(!Arrays.equals(m2048.reg01Working, m2048.reg01Effective), "Working root must diverge before 16-block checkpoint")

    // Roll back to 2047 and verify exact empty-root restoration via AVL+ replay
    val rolled0 = st.rollbackTo(2047).toOption.get
    assert(Arrays.equals(rolled0.reg01Working, rolled0.reg01Effective))

    // Re-enroll at 2048 and cross first 16-block checkpoint (2048..2063)
    assert(st.applyBlock(Seq(Enroll01Op(pk1, kp0.pkBytes, pop0)), BlockBallot(armVote = true)).isRight)
    for (_ <- 2049 to 2063) assert(st.applyBlock(ballot = BlockBallot(armVote = true)).isRight)
    assert(st.currentManifest.lastCheckpointHeight == 2063)
    assert(Arrays.equals(st.currentManifest.reg01Working, st.currentManifest.reg01Effective))

    // Block 2064: rotate 0x01 (old-key sig + new-key PoP) AND commit cA (disjoint trees)
    val regKey = Blake2b256.hash(pk1)
    val rotMsg = ascii("ERGO_L1_ROTATE01_V1") ++ Array(0x00.toByte, 0x01.toByte) ++ regKey ++ Array[Byte](0, 0, 0, 0, 0, 0, 0, 0) ++ kp0.pkBytes ++ kp1.pkBytes
    val oldSig = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(kp0, rotMsg)
    val newPop = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(kp1, ascii("ERGO_L1_ROTATION_POP_V1") ++ rotMsg)

    val k429  = Blake2b256.hash(ascii("k429-pin-test"))
    val c429  = Blake2b256.hash(ascii("c429-pin-test"))
    val destA = DestSpec(0x00.toByte, Array[Byte](0x1b, 0x3e, 0x01), Seq.empty, 1000, 10_000_000L).destSpecHash
    val destB = DestSpec(0x00.toByte, Array[Byte](0x1b, 0x3e, 0x02), Seq.empty, 1000, 10_000_000L).destSpecHash
    val destC = DestSpec(0x00.toByte, Array[Byte](0x1b, 0x3e, 0x03), Seq.empty, 1000, 10_000_000L).destSpecHash
    val revA  = Blake2b256.hash(ascii("revA"))
    val revB  = Blake2b256.hash(ascii("revB"))
    val revC  = Blake2b256.hash(ascii("revC"))
    val cA    = buildLane2Commitment(0x00.toByte, k429, c429, destA, Some(revA))
    val cB    = buildLane2Commitment(0x00.toByte, k429, c429, destB, Some(revB))
    val cC    = buildLane2Commitment(0x00.toByte, k429, c429, destC, Some(revC))

    val r2064 = st.applyBlock(
      Seq(Rotate01Op(pk1, kp1.pkBytes, oldSig, newPop), Commit03Op(cA.cInner, cA.optBytes, cA.seal)),
      BlockBallot(armVote = true)
    )
    assert(r2064.isRight && r2064.toOption.get.reg01ProofOpt.isDefined && r2064.toOption.get.reg01EffProofOpt.isDefined && r2064.toOption.get.regPinProofOpt.isDefined)

    // Block 2065: second rotation before next checkpoint must fail; commit cB succeeds
    assert(st.applyBlock(Seq(Rotate01Op(pk1, kp0.pkBytes, oldSig, newPop)), BlockBallot(armVote = true)).isLeft)
    assert(st.applyBlock(Seq(Commit03Op(cB.cInner, cB.optBytes, cB.seal)), BlockBallot(armVote = true)).isRight)
    // Block 2066: commit cC
    assert(st.applyBlock(Seq(Commit03Op(cC.cInner, cC.optBytes, cC.seal)), BlockBallot(armVote = true)).isRight)

    // Finish Epoch 1 with >= 513 arm votes and settle 128 blocks into ARMED_ENFORCING
    val remEpoch1 = (2048 + EpochLength - 1) - st.currentManifest.height
    for (i <- 0 until remEpoch1) {
      assert(st.applyBlock(ballot = BlockBallot(armVote = i < 513), recordSnapshot = false).isRight)
    }
    for (_ <- 0 until SettleK) {
      assert(st.applyBlock(recordSnapshot = false).isRight)
    }
    assert(st.currentManifest.pqBreakGlassState == StateArmedEnforcing)

    // Negative parent-state isolation: two dependent Pin02Ops in the SAME block MUST reject
    assert(
      st.applyBlock(Seq(
        Pin02Op(k429, c429, destB, cB.commitC),
        Pin02Op(k429, c429, destA, cA.commitC)
      )).isLeft,
      "Same-block Pin02Ops on the same branch must reject"
    )

    // Negative write cap: 65 distinct Commit03Ops in one block exceeds MaxPhysicalWritesPerBlock (64)
    val overflowOps = (0 until 65).map { idx =>
      val ci = Blake2b256.hash(ascii(s"overflow-$idx"))
      Commit03Op(ci, Array(0.toByte), Blake2b256.hash(ascii(s"seal-$idx")))
    }
    assert(st.applyBlock(overflowOps).isLeft, "Block exceeding 64 physical writes must reject")

    // Distinct blocks for doubly-linked candidate index:
    // Block 1: Pin cB -> head=cB, pin=cB (verifies effective + working lookup proofs)
    val rPinB = st.applyBlock(Seq(Pin02Op(k429, c429, destB, cB.commitC)))
    assert(rPinB.isRight && rPinB.toOption.get.regPinEffProofOpt.isDefined && rPinB.toOption.get.regPinProofOpt.isDefined)
    assert(st.workingCandidateHead02(cA.branchId).exists(Arrays.equals(_, cB.commitC)))
    assert(st.workingPin02(cA.branchId).exists(e => Arrays.equals(e.commitC32, cB.commitC)))

    // Block 2: Pin cC (later commitHeight 2066 > 2065) -> head stays cB, cB.next=cC, cC.prev=cB, pin stays cB
    assert(st.applyBlock(Seq(Pin02Op(k429, c429, destC, cC.commitC))).isRight)
    assert(st.workingCandidateHead02(cA.branchId).exists(Arrays.equals(_, cB.commitC)))
    assert(st.workingEntry03(cB.commitC).flatMap(_.bindingOpt).flatMap(_.nextC32Opt).exists(Arrays.equals(_, cC.commitC)))
    assert(st.workingEntry03(cC.commitC).flatMap(_.bindingOpt).flatMap(_.prevC32Opt).exists(Arrays.equals(_, cB.commitC)))

    // Block 3: Pin cA (earlier commitHeight 2064 < 2065) -> displaces head & pin to cA; chain is cA <-> cB <-> cC
    // Also verify independent BatchAVLVerifier replay uses ONLY the exact 4 required lookups (k03(cA), k02, head, cB) with zero extra chain reads!
    val prePinADigest = st.currentManifest.regPinWorking.clone()
    val rPinA = st.applyBlock(Seq(Pin02Op(k429, c429, destA, cA.commitC)))
    assert(rPinA.isRight && rPinA.toOption.get.regPinProofOpt.isDefined)
    assert(st.workingCandidateHead02(cA.branchId).exists(Arrays.equals(_, cA.commitC)))
    assert(st.workingEntry03(cA.commitC).flatMap(_.bindingOpt).flatMap(_.nextC32Opt).exists(Arrays.equals(_, cB.commitC)))
    assert(st.workingEntry03(cB.commitC).flatMap(_.bindingOpt).flatMap(_.prevC32Opt).exists(Arrays.equals(_, cA.commitC)))
    // Independent replay of rPinA's working proof using ONLY the 4 required sorted parent lookups + 4 sorted writes (cC is NOT looked up!)
    locally {
      def cmpU(a: Array[Byte], b: Array[Byte]): Int = {
        var idx = 0
        while (idx < math.min(a.length, b.length)) {
          val d = (a(idx) & 0xff) - (b(idx) & 0xff)
          if (d != 0) return d
          idx += 1
        }
        a.length - b.length
      }
      val k03A = physicalKey(logicalKey03(cA.commitC))
      val k03B = physicalKey(logicalKey03(cB.commitC))
      val k02  = physicalKey(logicalKey02(cA.branchId))
      val kHd  = physicalKey(logicalKey02Head(cA.branchId))
      val reqLookups = Seq(k03A, k03B, k02, kHd).sortWith((x, y) => cmpU(x, y) < 0)
      val reqWrites = Seq(
        (k02, st.workingPin02(cA.branchId).get.encode),
        (kHd, Array(1.toByte) ++ cA.commitC),
        (k03B, st.workingEntry03(cB.commitC).get.encode),
        (k03A, st.workingEntry03(cA.commitC).get.encode)
      ).sortWith((x, y) => cmpU(x._1, y._1) < 0)
      val indVer = new BatchAVLVerifier[Digest32, Blake2b256.type](
        ADDigest @@ prePinADigest,
        SerializedAdProof @@ rPinA.toOption.get.regPinProofOpt.get,
        keyLength = 32,
        valueLengthOpt = None
      )
      reqLookups.foreach(k => assert(indVer.performOneOperation(Lookup(k)).isSuccess))
      reqWrites.foreach { case (k, v) => assert(indVer.performOneOperation(Update(k, ADValue @@ v)).isSuccess) }
      assert(indVer.digest.exists(d => Arrays.equals(d.toArray, rPinA.toOption.get.manifest.regPinWorking)))
    }

    // Cross checkpoint so cA becomes effective pin; save snapshot for exact AVL+ rollback test
    for (_ <- 0 until CheckpointSpacing) assert(st.applyBlock(recordSnapshot = true).isRight)
    val preRevokeHeight = st.currentManifest.height
    val preRevokePinDigest = st.currentManifest.regPinWorking.clone()
    assert(st.effectivePin02(cA.branchId).exists(e => Arrays.equals(e.commitC32, cA.commitC)))

    // Same-block Revoke + Pin-Replace MUST reject
    assert(
      st.applyBlock(Seq(Revoke03Op(cA.commitC, revA), PinReplace02Op(cA.branchId))).isLeft,
      "Same-block Revoke + Pin-Replace violates parent-state isolation"
    )

    // Block u: Revoke cA -> splices cA out, head advances to cB, cB.prev=None
    assert(st.applyBlock(Seq(Revoke03Op(cA.commitC, revA))).isRight)
    assert(st.workingCandidateHead02(cA.branchId).exists(Arrays.equals(_, cB.commitC)))
    assert(st.workingEntry03(cB.commitC).flatMap(_.bindingOpt).flatMap(_.prevC32Opt).isEmpty)

    // Block u+1: Pin-Replace promotes surviving head cB (verifies effective + working lookup proofs)
    val rRep = st.applyBlock(Seq(PinReplace02Op(cA.branchId)))
    assert(rRep.isRight && rRep.toOption.get.regPinEffProofOpt.isDefined && rRep.toOption.get.regPinProofOpt.isDefined)
    assert(st.workingPin02(cA.branchId).exists(e => Arrays.equals(e.commitC32, cB.commitC)))

    // Block u+2: Revoke tail cC -> splices cC out, cB.next=None
    assert(st.applyBlock(Seq(Revoke03Op(cC.commitC, revC))).isRight)
    assert(st.workingEntry03(cB.commitC).flatMap(_.bindingOpt).flatMap(_.nextC32Opt).isEmpty)

    // Block u+3: Revoke final candidate cB -> removes authenticated candidate-head key 02||branchId||00
    assert(st.applyBlock(Seq(Revoke03Op(cB.commitC, revB))).isRight)
    assert(st.workingCandidateHead02(cA.branchId).isEmpty)

    // Block u+4: Pin-Replace rejects (no head); Pin-Clear removes 0x02 entry
    assert(st.applyBlock(Seq(PinReplace02Op(cA.branchId))).isLeft)
    assert(st.applyBlock(Seq(PinClear02Op(cA.branchId))).isRight)
    assert(st.workingPin02(cA.branchId).isEmpty)

    // Rollback to preRevokeHeight replays full incremental AVL+ log and must match exact historical digest
    val rolled = st.rollbackTo(preRevokeHeight)
    assert(rolled.isRight)
    assert(Arrays.equals(rolled.toOption.get.regPinWorking, preRevokePinDigest))
    assert(st.workingCandidateHead02(cA.branchId).exists(Arrays.equals(_, cA.commitC)))

    // Forward-only 0x04 miner binding + 0x04 rotation + 0x05 statutory rent marker exclusion
    val minerPk    = dlogPk33(303L)
    val bindH      = st.currentManifest.height + 1
    val bindPop    = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(kp0, ascii("ERGO_L1_BIND04_POP_V1") ++ Array(0x00.toByte) ++ minerPk ++ kp0.pkBytes)
    val markedBox  = Blake2b256.hash(ascii("reward-rent-recreated"))
    val unmarked   = Blake2b256.hash(ascii("reward-unmarked"))
    assert(st.applyBlock(Seq(BindMiner04Op(pk1, kp0.pkBytes, bindPop))).isLeft, "0x04 must stay disjoint from 0x01")
    val rBind = st.applyBlock(Seq(BindMiner04Op(minerPk, kp0.pkBytes, bindPop), MarkRentRecreated05Op(markedBox)))
    assert(rBind.isRight && rBind.toOption.get.regMinerProofOpt.isDefined)

    for (_ <- 0 until CheckpointSpacing) assert(st.applyBlock(recordSnapshot = false).isRight)
    assert(!st.isMiner04SpendEligible(minerPk, unmarked, bindH - 1), "Pre-binding reward cannot use 0x04")
    assert(st.isMiner04SpendEligible(minerPk, unmarked, bindH), "Post-binding checkpoint-covered unmarked reward qualifies")
    assert(!st.isMiner04SpendEligible(minerPk, markedBox, bindH), "0x05 rent-recreated reward must be blocked from 0x04")

    // Rotate 0x04 miner key (old-key sig + new-key PoP) + consume 0x05 marker (verifies effective + working proofs)
    val minerRegKey = Blake2b256.hash(minerPk)
    val rot04Msg    = ascii("ERGO_L1_ROTATE04_V1") ++ Array(0x00.toByte, 0x04.toByte) ++ minerRegKey ++ Array[Byte](0, 0, 0, 0, 0, 0, 0, 0) ++ kp0.pkBytes ++ kp1.pkBytes
    val rot04OldSig = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(kp0, rot04Msg)
    val rot04NewPop = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(kp1, ascii("ERGO_L1_ROTATION_POP_V1") ++ rot04Msg)
    val rRot04 = st.applyBlock(Seq(Rotate04Op(minerPk, kp1.pkBytes, rot04OldSig, rot04NewPop), ConsumeRentMarker05Op(markedBox)))
    assert(rRot04.isRight && rRot04.toOption.get.regMinerEffProofOpt.isDefined && rRot04.toOption.get.regMinerProofOpt.isDefined)
    assert(st.applyBlock(Seq(Rotate04Op(minerPk, kp0.pkBytes, rot04OldSig, rot04NewPop))).isLeft, "Second 0x04 rotation before checkpoint must fail")

    // --- Independent Rev 5 transition-order AVL+ root, defensive-copy & late-tree atomicity regressions ---
    val stOrd = new ChainState(hShip = 2048)
    // Defensive copy check: mutating exposed manifest bytes must NOT corrupt internal state
    val exposedM = stOrd.currentManifest
    exposedM.regMinerWorking(0) = (exposedM.regMinerWorking(0) ^ 0xff).toByte
    assert(!Arrays.equals(exposedM.regMinerWorking, stOrd.currentManifest.regMinerWorking), "currentManifest must return defensive copies")

    // Four independent Commit03Ops in explicit non-sorted physical-key order
    val rawCommits = (0 until 4).map { idx =>
      val ci = Blake2b256.hash(ascii(s"order-commit-$idx"))
      val seal = Blake2b256.hash(ascii(s"order-seal-$idx"))
      val opt = Array(0.toByte)
      val c = recomputeCommitC(ci, opt, seal)
      val k = physicalKey(logicalKey03(c))
      val e = Entry03(ci, opt, seal, 2048, StatusLive, None).encode
      (Commit03Op(ci, opt, seal), k, e)
    }
    // Reverse sort by physical key so transition order is guaranteed strictly different from global physical-key sort
    def cmpUnsigned(a: Array[Byte], b: Array[Byte]): Int = {
      var i = 0
      while (i < math.min(a.length, b.length)) {
        val d = (a(i) & 0xff) - (b(i) & 0xff)
        if (d != 0) return d
        i += 1
      }
      a.length - b.length
    }
    val txOrdered = rawCommits.sortWith((a, b) => cmpUnsigned(a._2, b._2) > 0)
    val keySorted = rawCommits.sortWith((a, b) => cmpUnsigned(a._2, b._2) < 0)

    val indTxOrderProver = new BatchAVLProver[Digest32, Blake2b256.type](keyLength = 32, valueLengthOpt = None)
    txOrdered.foreach { case (_, k, e) => indTxOrderProver.performOneOperation(Insert(k, ADValue @@ e)).get }
    indTxOrderProver.generateProof()
    val expectedTxOrderDigest = indTxOrderProver.digest.toArray

    val indGlobalSortedProver = new BatchAVLProver[Digest32, Blake2b256.type](keyLength = 32, valueLengthOpt = None)
    keySorted.foreach { case (_, k, e) => indGlobalSortedProver.performOneOperation(Insert(k, ADValue @@ e)).get }
    indGlobalSortedProver.generateProof()
    val globalSortedDigest = indGlobalSortedProver.digest.toArray
    assert(!Arrays.equals(expectedTxOrderDigest, globalSortedDigest), "Fixture must distinguish transition order from global physical-key sort")

    // Late-tree atomicity regression: Commit03 (regPin succeeds) + MarkRentRecreated05 (regMiner fails) -> MUST restore proverPin atomically!
    val rentBoxAtom = Blake2b256.hash(ascii("atomicity-rent-box"))
    val atomOps = txOrdered.map(_._1) :+ MarkRentRecreated05Op(rentBoxAtom)
    val failedAtom = stOrd.applyBlockForAtomicityTest(atomOps, injectMinerDigestMismatchForTest = true)
    assert(failedAtom.isLeft, "Injected late-tree regMiner verification failure must reject the block")
    assert(stOrd.currentManifest.height == 2047, "Failed block must not advance manifest height")

    // Retrying the EXACT same block immediately must succeed and match exact Rev 5 transition-order AVL+ digest!
    val retriedAtom = stOrd.applyBlock(atomOps)
    assert(retriedAtom.isRight, s"Identical retry after late-tree failure must succeed atomically, got: $retriedAtom")
    assert(Arrays.equals(retriedAtom.toOption.get.manifest.regPinWorking, expectedTxOrderDigest), "regPin root must match Rev 5 transition-order prover")
    assert(!Arrays.equals(retriedAtom.toOption.get.manifest.regPinWorking, globalSortedDigest), "regPin root must NOT match globally sorted prover")

    // Malformed two-op 0x05 rent batch MUST fail cleanly with Left (no IllegalArgumentException before sorting)
    assert(
      stOrd.applyBlock(Seq(MarkRentRecreated05Op(new Array[Byte](16)), MarkRentRecreated05Op(Blake2b256.hash(ascii("valid-rent-id"))))).isLeft,
      "Malformed 0x05 boxId in multi-op rent batch must return Left without throwing"
    )

    // Verify rollback replays the identical transition-ordered sequence
    val extraCommit = Commit03Op(Blake2b256.hash(ascii("after-2048")), Array(0.toByte), Blake2b256.hash(ascii("after-seal")))
    assert(stOrd.applyBlock(Seq(extraCommit)).isRight)
    val rolledOrd = stOrd.rollbackTo(2048).toOption.get
    assert(Arrays.equals(rolledOrd.regPinWorking, expectedTxOrderDigest), "Rollback must replay identical transition-ordered mutations")
  }

  test("4. Integrated Sigma reduceToCrypto shadowing, exact 185 B Lane 3 record, declining Lane 4 drain & ergo#2251 bounds") {
    import QuantumVaultContracts.CanonicalMinerFeeErgoTree
    import StatelessSlhDsaVaults._

    // --- Part A: Structural SigmaBoolean classification + edge cases ---
    val dlogA = DLogProverInput(BigInteger.valueOf(11L)).publicImage
    val dlogB = DLogProverInput(BigInteger.valueOf(22L)).publicImage
    val g     = CryptoConstants.dlogGroup.generator
    val dht   = ProveDHTuple(g, g, g, g)

    assert(classifyReducedSigmaBoolean(TrivialProp.TrueProp) == NoDlogLeafRequired)
    assert(classifyReducedSigmaBoolean(TrivialProp.FalseProp) == UnsupportedDhtOrFalse)
    assert(classifyReducedSigmaBoolean(dht) == UnsupportedDhtOrFalse)
    assert(classifyReducedSigmaBoolean(COR(Seq(dht, dlogA))) == RequiresShadowing(1, maxQuorumSatisfiable = true, "Satisfiable via 1 DLog leaf/leaves (DHTuple branches evaluate false under Rev 5 recovery)"))

    val sevenKeys = Seq.tabulate[SigmaBoolean](7)(i => DLogProverInput(BigInteger.valueOf(100L + i)).publicImage)
    val eightKeys = Seq.tabulate[SigmaBoolean](8)(i => DLogProverInput(BigInteger.valueOf(200L + i)).publicImage)
    assert(classifyReducedSigmaBoolean(CTHRESHOLD(7, sevenKeys)).asInstanceOf[RequiresShadowing].maxQuorumSatisfiable)
    assert(!classifyReducedSigmaBoolean(CTHRESHOLD(8, eightKeys)).asInstanceOf[RequiresShadowing].maxQuorumSatisfiable)
    assert(!classifyReducedSigmaBoolean(CAND(eightKeys)).asInstanceOf[RequiresShadowing].maxQuorumSatisfiable)
    assert(classifyReducedSigmaBoolean(CTHRESHOLD(0, Seq(dlogA))) == UnsupportedDhtOrFalse)
    assertThrows[IllegalArgumentException](CTHRESHOLD(3, Seq(dlogA, dlogB)))

    // --- Part B: Integrated Sigma reduction on real compiled StatelessSlhDsaVaults scripts ---
    val h        = 2_000_000
    val erg      = 1_000_000_000L
    val pureKp   = slhKp(0)
    val hybPrim  = NativePqBenchmarks.SlhDsaSha2_128s.keygenFromSeed48(
      RuleBKeyDerivation.expand(RuleBKeyDerivation.deriveLeaf(mainSeed, 0, HybridSchemeId, 0, 0), "slh-dsa-sha2-128s", 48)
    )
    val hybEsc   = NativePqBenchmarks.SlhDsaSha2_128s.keygenFromSeed48(
      RuleBKeyDerivation.expand(RuleBKeyDerivation.deriveLeaf(coldSeed, 0, HybridSchemeId, 1, 0), "slh-dsa-sha2-128s", 48)
    )
    val clsKey   = DLogProverInput(BigInteger.valueOf(20261210L))
    val clsGe    = CGroupElement(clsKey.publicImage.value)
    val payTree  = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(0.toByte), clsKey.publicImage)
    val feeOut   = new ErgoBoxCandidate(2_000_000L, CanonicalMinerFeeErgoTree, h)
    val ph = CPreHeader(4.toByte, Colls.fromArray(new Array[Byte](32)), 1796801771591L, 104407069L, h, CGroupElement(g), Colls.fromArray(Array[Byte](0, 0, 0)))

    def reduceRealScript(box: ErgoBox, outs: IndexedSeq[ErgoBoxCandidate], ext: ContextExtension): SigmaBoolean =
      VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
        val utx = new UnsignedErgoLikeTransaction(IndexedSeq(new UnsignedInput(box.id, ext)), IndexedSeq.empty, outs)
        val stx = utx.toSigned(IndexedSeq(ProverResult(Array.emptyByteArray, ext)))
        val ctx = new ErgoLikeContext(
          AvlTreeData.dummy, Colls.emptyColl[Header], ph, IndexedSeq.empty, IndexedSeq(box), stx,
          0, ext, ValidationRules.currentSettings, 8_001_091L, 0L, VersionContext.V6SoftForkVersion
        )
        val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
        verifier.fullReduction(box.ergoTree, ctx).value
      }

    // 1) Pure Mode 0 reduces directly to TrueProp -> NoDlogLeafRequired (no Schnorr leaf to shadow)
    val (pureTree, _, pureAst, _) = buildPureStubVault(pureKp.pkBytes, mainnet = true)
    val pureBox  = new ErgoBoxCandidate(10 * erg, pureTree, h - 10, Colls.emptyColl, Map.empty)
      .toBox(scorex.util.bytesToId(Blake2b256.hash(ascii("l1-reduce-pure"))), 0.toShort)
    val pureOuts = Vector(new ErgoBoxCandidate(10 * erg - 2_000_000L, payTree, h), feeOut)
    val pureSig  = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(pureKp, computeTxDigest(PureDomainMainnet, 0.toByte, pureBox, Vector(pureBox), Vector.empty, pureOuts))
    val pureExt  = ContextExtension(Map(0.toByte -> ByteConstant(0.toByte), 1.toByte -> ByteArrayConstant(pureSig), VerifierVarId -> ByteArrayConstant(pureAst)))
    val reducedPure = reduceRealScript(pureBox, pureOuts, pureExt)
    assert(reducedPure == TrivialProp.TrueProp)
    assert(classifyReducedSigmaBoolean(reducedPure) == NoDlogLeafRequired)

    // 2) Hybrid Mode 0 reduces to ProveDlog(clsKey) -> RequiresShadowing(1) under armed Layer 1!
    val (hybTree, _, hybAst, _) = buildHybridStubVault(clsGe, hybPrim.pkBytes, Blake2b256.hash(hybEsc.pkBytes), mainnet = true)
    val hybBox   = new ErgoBoxCandidate(10 * erg, hybTree, h - 10, Colls.emptyColl, Map.empty)
      .toBox(scorex.util.bytesToId(Blake2b256.hash(ascii("l1-reduce-hyb"))), 0.toShort)
    val hybOuts  = Vector(new ErgoBoxCandidate(10 * erg - 2_000_000L, payTree, h), feeOut)
    val hybSig0  = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(hybPrim, computeTxDigest(HybridDomainMainnet, 0.toByte, hybBox, Vector(hybBox), Vector.empty, hybOuts))
    val hybExt0  = ContextExtension(Map(0.toByte -> ByteConstant(0.toByte), 1.toByte -> ByteArrayConstant(hybSig0), VerifierVarId -> ByteArrayConstant(hybAst)))
    val reducedHyb0 = reduceRealScript(hybBox, hybOuts, hybExt0)
    assert(reducedHyb0 == clsKey.publicImage)
    assert(classifyReducedSigmaBoolean(reducedHyb0) == RequiresShadowing(1, maxQuorumSatisfiable = true, "Requires 1 shadowed DLog leaf/leaves under armed Rev 5"))

    // 3) Hybrid Mode 1 (Cold Escape) reduces directly to TrueProp -> NoDlogLeafRequired (escapes armed Layer 1 with 0 B Schnorr!)
    val hybSig1  = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(hybEsc, computeTxDigest(HybridDomainMainnet, 1.toByte, hybBox, Vector(hybBox), Vector.empty, hybOuts))
    val hybExt1  = ContextExtension(Map(0.toByte -> ByteConstant(1.toByte), 1.toByte -> ByteArrayConstant(hybSig1), 2.toByte -> ByteArrayConstant(hybEsc.pkBytes), VerifierVarId -> ByteArrayConstant(hybAst)))
    val reducedHyb1 = reduceRealScript(hybBox, hybOuts, hybExt1)
    assert(reducedHyb1 == TrivialProp.TrueProp)
    assert(classifyReducedSigmaBoolean(reducedHyb1) == NoDlogLeafRequired)

    // --- Part C: Exact 185 B Rev 5 Section 4.1 Lane 3 inputRecord byte count ---
    val rec = InputAuthRecord(
      inputIndex = 0,
      reducedSigmaHash32 = new Array[Byte](32),
      inputRole = 1.toByte,
      leaves = Seq(LeafDecl(Seq.empty, 3.toByte, new Array[Byte](97))),
      allocation = new Array[Byte](40)
    )
    assert(rec.encode.length == ExactRev5Lane3AuthRecordPerInputBytes)
    assert(ExactRev5Lane3AuthRecordPerInputBytes == 185)

    // --- Part D: Exact declining Rev 5 Lane 4 drain & convex KuCoin ceiling reconciliation ---
    assert(lane4DripAllowanceNano(5L * NanoErgPerErg) == 5L * NanoErgPerErg)
    assert(lane4DripAllowanceNano(500L * NanoErgPerErg) == 10L * NanoErgPerErg)
    assert(lane4DripAllowanceNano(5_000L * NanoErgPerErg) == 50L * NanoErgPerErg)
    assert(lane4DripAllowanceNano(50_000L * NanoErgPerErg) == 100L * NanoErgPerErg)

    // Gate.io archived single box (5,266,624.3073 ERG): exact declining D(v) = 52,896 periods (~145.83 yrs)
    val gate = simulateLane4BoxDrain(5_266_624_307_300_000L)
    assert(gate.firstPeriodAllowanceNano == 100L * NanoErgPerErg)
    assert(gate.periodsToDrain == 52_896L, s"Expected 52,896 declining periods for Gate.io box, got ${gate.periodsToDrain}")
    assert(math.abs(gate.yearsAt725Blocks - 145.827) < 0.01)

    // KuCoin Rank #2 (2,473,149.6191 ERG archived, 1,835 reported boxes):
    //   - Loose 100 ERG/box ceiling: 183,500 ERG (7.42% of 2,473,149.6191 ERG)
    //   - Tight convex ceiling (D(v) <= 10 + 0.009*v): 40,608.3465719 ERG (1.64%)
    val kucoinRank2Nano = 2_473_149_619_100_000L
    assert(1_835L * (DripMaxNano / NanoErgPerErg) == 183_500L)
    val kucoinRank2Convex = lane4ConvexUpperBoundNano(1_835L, kucoinRank2Nano)
    assert(kucoinRank2Convex == 40_608_346_571_900L, s"Unexpected KuCoin #2 convex bound: $kucoinRank2Convex")
    // KuCoin Rank #3 (1,490,550.0118 ERG, 227 reported boxes): convex 15,684.9501062 ERG (1.05%) vs loose 22,700 ERG (1.52%)
    val kucoinRank3Convex = lane4ConvexUpperBoundNano(227L, 1_490_550_011_800_000L)
    assert(kucoinRank3Convex == 15_684_950_106_200L)

    // ergo#2251 32-bit storage-rent imul overflow byte limits
    assert(IntMaxSafeRentBytesAt1250k == 1_717)
    assert(IntMaxSafeRentBytesAt2500k == 858)
  }

  test("5. Rev 5 Extension byte budgets, exact 32,768/32,769 B ExtensionSerializer cap, atomic regMiner saturation rollback, and full arm/disarm cadence") {
    // --- Part A: Exact manifest byte lengths (221 B dormant / 241 B populated) & ExtensionSerializer framing ---
    assert(Layer1ExtensionCapBytes == 24_576)
    assert(CompleteExtensionCapBytes == 32_768)
    assert(ExtensionHeaderIdBytes == 32)
    assert(vlqUIntBytes(0L) == 1 && vlqUIntBytes(6L) == 1 && vlqUIntBytes(127L) == 1)
    assert(vlqUIntBytes(128L) == 2 && vlqUIntBytes(350L) == 2 && vlqUIntBytes(16_383L) == 2)
    assert(vlqUIntBytes(16_384L) == 3)
    assert(framedExtensionBytes(0) == 0)
    assert(framedExtensionBytes(1) == 4)
    assert(framedExtensionBytes(64) == 67)
    assert(framedExtensionBytes(65) == 71)
    assert(framedExtensionBytes(221) == 233 && extensionFragmentCount(221) == 4)
    assert(framedExtensionBytes(241) == 253 && extensionFragmentCount(241) == 4)

    val stCadence = new ChainState(hShip = 2048)
    val dormantManifestBytes = stCadence.currentManifest.encode
    assert(dormantManifestBytes.length == 221, s"Expected 221 B dormant manifest, got ${dormantManifestBytes.length}")
    assert(extensionFragmentCount(dormantManifestBytes.length) == 4)

    // Empty block with armVote=true: 221 B manifest (4 frags, 233 B) + 24 B empty proof stream (1 frag, 27 B) + 1 ballot (4 B) = 264 B Layer 1 fields (6 fields total);
    // Ergo v6.0.8 ExtensionSerializer adds 32 B headerId + 1 B VLQ(6) = 297 B complete Extension.
    val rFirst = stCadence.applyBlock(ballot = BlockBallot(armVote = true), recordSnapshot = false)
    assert(rFirst.isRight)
    val cFirst = rFirst.toOption.get.extensionCapacity
    assert(cFirst.manifestBytes == 221)
    assert(cFirst.rawProofBytes == 0)
    assert(cFirst.fragmentCount == 5) // 4 manifest + 1 proof stream (24 B)
    assert(cFirst.layer1FieldBytes == 233 + 27 + 4)
    assert(cFirst.completeExtensionBytes == 297)

    // --- Part B: Full arm + disarm cadence heights (2048 -> 3072 -> 3200 -> 35839 -> 68608) & 241 B populated manifest ---
    // Finish Epoch 1 [2048..3071] with 513 yes votes (1 already cast at 2048 -> 512 more)
    for (i <- 1 until EpochLength) {
      assert(stCadence.applyBlock(ballot = BlockBallot(armVote = i < ArmVoteThreshold), recordSnapshot = false).isRight)
    }
    assert(stCadence.currentManifest.height == 3071)
    assert(stCadence.currentManifest.pqBreakGlassState == StateArmedSettling)
    assert(stCadence.currentManifest.h0.contains(2048))
    assert(stCadence.currentManifest.hCutoff.contains(1024))
    assert(stCadence.currentManifest.hArm.contains(3200))
    assert(3200 - 2048 == 1152) // 1,152 blocks = 38.4 h at 2 min/block

    // Start disarm round at aligned height s = 3072 (freeze height) and run 32,768 voting blocks [3072..35839]
    for (i <- 0 until DisarmVotingBlocks) {
      val h = 3072 + i
      val vote = i < DisarmVoteThreshold
      val res = stCadence.applyBlock(
        ballot = BlockBallot(
          disarmExtensionSignal = vote,
          headerSoftForkVote = vote,
          startLegacySoftForkRound = (i == 0),
          legacySoftForkApprovedAtEndOpt = if (i == DisarmVotingBlocks - 1) Some(true) else None
        ),
        recordSnapshot = false
      )
      assert(res.isRight, s"Disarm voting block $h failed: $res")
      if (h == 3199) {
        assert(stCadence.currentManifest.pqBreakGlassState == StateArmedEnforcing, "M[3199] must enter ARMED_ENFORCING for height 3200")
      }
      if (h == 35839) {
        // Fully populated manifest: h0, hCutoff, hArm, disarmRoundStart, disarmAt ALL Some -> 241 B (4 fragments)
        val capPop = res.toOption.get.extensionCapacity
        assert(capPop.manifestBytes == 241, s"Expected 241 B fully populated manifest, got ${capPop.manifestBytes}")
        assert(extensionFragmentCount(capPop.manifestBytes) == 4)
        assert(stCadence.currentManifest.disarmAt.contains(68608)) // 3072 + 65536
      }
    }
    assert(stCadence.currentManifest.height == 35839)
    assert(68608 - 3072 == DisarmActivationOffset) // 65,536 blocks = 91.02 days

    // Advance to 68,607 -> M[68,607] activates disarm for height 68,608
    while (stCadence.currentManifest.height < 68607) {
      assert(stCadence.applyBlock(ballot = BlockBallot(legacyVersionActivatedAtDisarm = true), recordSnapshot = false).isRight)
    }
    assert(stCadence.currentManifest.height == 68607)
    assert(stCadence.currentManifest.pqBreakGlassState == StateDormant)

    // --- Part C: Exact 32,768 B acceptance vs 32,769 B atomic rejection + clean retry ---
    val stExtProbe = new ChainState(hShip = 2048)
    val extOps = (0 until 8).map(i => MarkRentRecreated05Op(Blake2b256.hash(ascii(s"ext-cap-box-$i"))))
    val baseRes = stExtProbe.applyBlock(extOps, recordSnapshot = false)
    assert(baseRes.isRight)
    val baseCap = baseRes.toOption.get.extensionCapacity
    // Use 512 valid external fields (max 512 * 67 = 34,304 B under Ergo v6.0.8 64-byte value cap) to hit exact 32,768 B / 32,769 B
    val extFields = 512
    val totalFieldsWithExt = baseCap.fragmentCount.toLong + extFields.toLong
    val exactFitExtBytes = CompleteExtensionCapBytes - (ExtensionHeaderIdBytes + vlqUIntBytes(totalFieldsWithExt) + baseCap.layer1FieldBytes)
    assert(exactFitExtBytes >= extFields * MinExtensionFieldSerializedBytes)
    assert(exactFitExtBytes + 1 <= extFields * MaxExtensionFieldSerializedBytes)

    val stExt = new ChainState(hShip = 2048)
    val preExtHeight = stExt.currentManifest.height
    val preExtRoot = stExt.currentManifest.regMinerWorking.clone()
    // Reject invalid external-field parameter combinations (incl. exceeding Ergo v6.0.8 67 B/field max)
    assert(stExt.applyBlock(extOps, externalExtensionBytes = -1).isLeft)
    assert(stExt.applyBlock(extOps, externalExtensionBytes = 100, externalFieldCount = 0).isLeft)
    assert(stExt.applyBlock(extOps, externalExtensionBytes = 10, externalFieldCount = -1).isLeft)
    assert(stExt.applyBlock(extOps, externalExtensionBytes = 5, externalFieldCount = 2).isLeft)
    val failFieldMax = stExt.applyBlock(extOps, externalExtensionBytes = 10 * MaxExtensionFieldSerializedBytes + 1, externalFieldCount = 10)
    assert(failFieldMax.isLeft && failFieldMax.left.get.contains("64 B value cap"), s"Expected 64 B value cap rejection, got $failFieldMax")

    // 32,769 B (1 byte over legacy complete Extension cap) MUST reject atomically without advancing height or mutating prover
    val fail32769 = stExt.applyBlock(extOps, externalExtensionBytes = exactFitExtBytes + 1, externalFieldCount = extFields)
    assert(fail32769.isLeft && fail32769.left.get.contains("32769 B > 32768 B"), s"Expected 32,769 B rejection, got $fail32769")
    assert(stExt.currentManifest.height == preExtHeight, "Failed complete-Extension block must not advance height")
    assert(Arrays.equals(stExt.currentManifest.regMinerWorking, preExtRoot), "Failed complete-Extension block must not mutate regMinerWorking")

    // Wide-arithmetic overflow check: Int.MaxValue with legal per-field density must reject via complete Extension cap without Int overflow
    val failOverflow = stExt.applyBlock(extOps, externalExtensionBytes = Int.MaxValue, externalFieldCount = 100_000_000)
    assert(failOverflow.isLeft && failOverflow.left.get.contains("complete Extension cap"), s"Expected complete Extension cap overflow reject, got $failOverflow")
    assert(stExt.currentManifest.height == preExtHeight)

    // Retry at exact 32,768 B boundary -> MUST accept cleanly
    val ok32768 = stExt.applyBlock(extOps, externalExtensionBytes = exactFitExtBytes, externalFieldCount = extFields)
    assert(ok32768.isRight, s"Expected exact 32,768 B boundary retry to succeed, got $ok32768")
    val capExt = ok32768.toOption.get.extensionCapacity
    assert(capExt.physicalWrites == 8 && capExt.mandatoryWrites == 8 && capExt.workingLookupCount == 8)
    assert(capExt.completeExtensionBytes == CompleteExtensionCapBytes)

    // --- Part D: Reproducible regMiner marker AVL+ saturation boundary (exact pinned fixture values) ---
    // Grow regMiner in 64-write blocks until the first 64-write batch exceeds the 24,576 B Layer 1 Extension cap;
    // verify atomic rollback (height & digest unchanged) and clean retry acceptance at 60 writes.
    // Note: this measures regMiner 0x05 marker proofs; 0x01 enrollment proof sizes remain a separate measurement.
    val stSat = new ChainState(hShip = 2048)
    var boxCounter = 0
    var satErrorOpt: Option[String] = None
    var satBatch64: Seq[RegistryOp] = Seq.empty
    var preSatHeight = stSat.currentManifest.height
    var preSatRoot = stSat.currentManifest.regMinerWorking.clone()
    var batchIdx = 0
    while (satErrorOpt.isEmpty && batchIdx < 500) {
      val batchOps = (0 until MaxPhysicalWritesPerBlock).map { i =>
        MarkRentRecreated05Op(Blake2b256.hash(ascii(s"sat-marker-${boxCounter + i}")))
      }
      preSatHeight = stSat.currentManifest.height
      preSatRoot = stSat.currentManifest.regMinerWorking.clone()
      stSat.applyBlock(batchOps, recordSnapshot = false) match {
        case Right(_) =>
          boxCounter += MaxPhysicalWritesPerBlock
          batchIdx += 1
        case Left(err) =>
          satErrorOpt = Some(err)
          satBatch64 = batchOps
      }
    }
    assert(satErrorOpt.isDefined, s"Expected 64-write batch to hit 24,576 B Layer 1 Extension cap within 500 batches (reached $boxCounter entries)")
    assert(satErrorOpt.get.contains("24809 B > 24576 B"), s"Unexpected saturation error: ${satErrorOpt.get}")
    assert(boxCounter == 26_560, s"Expected exact deterministic regMiner saturation occupancy 26,560, got $boxCounter")
    assert(stSat.currentManifest.height == preSatHeight, "Atomic Extension-cap rejection must preserve height")
    assert(Arrays.equals(stSat.currentManifest.regMinerWorking, preSatRoot), "Atomic Extension-cap rejection must preserve regMinerWorking")

    val pass60 = stSat.applyBlock(satBatch64.take(60), recordSnapshot = false)
    assert(pass60.isRight, s"Expected 60-write batch at $boxCounter entries to fit under 24,576 B, got $pass60")
    val cap60 = pass60.toOption.get.extensionCapacity
    assert(cap60.physicalWrites == 60 && cap60.mandatoryWrites == 60)
    assert(cap60.layer1FieldBytes == 23_394)
    assert(cap60.rawProofBytes == 22_099)
    assert(cap60.fragmentCount == 350)
    assert(cap60.completeExtensionBytes == 23_428) // 32 B headerId + 2 B VLQ(350) + 23,394 B Layer 1 fields
    info(s"regMiner marker saturation at $boxCounter markers: 64-write rejected (24,809 B > 24,576 B); 60-write accepted (${cap60.layer1FieldBytes} B Layer 1 / ${cap60.completeExtensionBytes} B complete Extension, ${cap60.rawProofBytes} B raw proof, ${cap60.fragmentCount} fragments)")
  }
}
