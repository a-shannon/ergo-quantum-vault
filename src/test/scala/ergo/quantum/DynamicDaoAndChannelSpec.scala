package ergo.quantum

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, R8, R9, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import scorex.crypto.hash.Blake2b256
import scorex.util.{ModifierId, bytesToId}
import sigma.Extensions.ArrayOps
import sigma.{Colls, Header, VersionContext}
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CGroupElement, Digest32Coll}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigma.serialization.SigmaSerializer
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.eval.CPreHeader

import scala.util.Try

/**
  * End-to-end Sigma v6 (treeVersion=3) benchmark & adversarial verification for:
  *   - Dynamic Unlimited DAO (`AvlTree` AllOperationsAllowed 0x07)
  *   - Eltoo Payment Channel (Zero-Fork, Pure Blake2b-256)
  */
class DynamicDaoAndChannelSpec extends AnyFlatSpec with Matchers {

  private val CostLimit: Long       = 1_000_000L
  private val TreeDepth: Int        = 10
  private val OneErg: Long          = 1_000_000_000L
  private val DummyTxId: ModifierId = bytesToId(WotsPlus.randomBytes(32, 888L))

  private def extBytes(ext: ContextExtension): Int = {
    val w = SigmaSerializer.startWriter()
    ContextExtension.serializer.serialize(ext, w)
    w.toBytes.length
  }

  private def preHeader(h: Int): CPreHeader =
    CPreHeader(
      version = 3.toByte,
      parentId = WotsPlus.randomBytes(32, h.toLong).toColl,
      timestamp = 1764300000000L + h.toLong * 120_000L,
      nBits = 19857408L,
      height = h,
      minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
      votes = Array[Byte](0, 0, 0).toColl
    )

  private def verifySpend(
      inputBox: ErgoBox,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      ext: ContextExtension
  ): Try[(Boolean, Long, Int)] = Try {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val utx = new UnsignedErgoLikeTransaction(
        IndexedSeq(new UnsignedInput(inputBox.id, ext)),
        IndexedSeq.empty,
        outputs
      )
      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput]) =
        new ErgoLikeContext(
          AvlTreeData.dummy,
          Colls.emptyColl[Header],
          preHeader(height),
          IndexedSeq.empty,
          IndexedSeq(inputBox),
          tx,
          0,
          ext,
          ValidationRules.currentSettings,
          CostLimit,
          0L,
          VersionContext.V6SoftForkVersion
        )
      val prover     = new SigmaPropProver(Seq.empty)
      val verifier   = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      val pres       = prover.prove(inputBox.ergoTree, ctxFor(utx), utx.messageToSign).get
      val pr         = ProverResult(pres.proof, ext)
      val stx        = utx.toSigned(IndexedSeq(pr))
      val (ok, cost) = verifier.verify(inputBox.ergoTree, ctxFor(stx), pr, stx.messageToSign).get
      (ok, cost, pres.proof.length)
    }
  }

  private val detKeyCounter = new java.util.concurrent.atomic.AtomicLong(1000L)
  private def p2pkTree(): ErgoTree =
    ErgoTree.fromProposition(
      ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
      DLogProverInput(java.math.BigInteger.valueOf(detKeyCounter.incrementAndGet())).publicImage
    )

  "Dynamic Unlimited DAO (AvlTree 0x07)" should
    "support spend, dynamic Add Guardian, Revoke Compromised Guardian, Rotate Root, rent refresh, and reject revoked/replay attacks" in {
      println("\n=== DYNAMIC UNLIMITED DAO (AvlTree 0x07, L1-128 & L5-256) ===")

      Seq(WotsPlus.L1_128, WotsPlus.L5_256).foreach { tier =>
        val daoNft = WotsPlus.randomBytes(32, 8000L + tier.hashLen)
        val nftTok: (TokenId, Long) = (Digest32Coll @@ daoNft.toColl, 1L)
        val (treeH, bytesH) = QuantumVaultContracts.compileV6(
          QuantumVaultContracts.dynamicAvlDaoVaultScript(tier),
          QuantumVaultContracts.wotsEnv(daoNft, TreeDepth)
        )
        val h0      = 1_600_000
        val recip   = p2pkTree()
        val proverH = new AvlCommitteeProver(daoNft, tier)

        // Arbitrary non-contiguous guardian IDs prove committee is NOT bounded to small fixed indices!
        val g100 = WotsPlus.buildXmssTree(tier, TreeDepth, WotsPlus.randomBytes(32, 1001L + tier.hashLen), proverH.guardianKeyBytes(100L), 0.toByte)
        val g200 = WotsPlus.buildXmssTree(tier, TreeDepth, WotsPlus.randomBytes(32, 1002L + tier.hashLen), proverH.guardianKeyBytes(200L), 0.toByte)
        val g300 = WotsPlus.buildXmssTree(tier, TreeDepth, WotsPlus.randomBytes(32, 1003L + tier.hashLen), proverH.guardianKeyBytes(300L), 0.toByte)
        val g9999 = WotsPlus.buildXmssTree(tier, TreeDepth, WotsPlus.randomBytes(32, 1004L + tier.hashLen), proverH.guardianKeyBytes(9999L), 0.toByte)
        val g100Fresh = WotsPlus.buildXmssTree(tier, TreeDepth, WotsPlus.randomBytes(32, 1099L + tier.hashLen), proverH.guardianKeyBytes(100L), 0.toByte)

        val initAvl = proverH.bootstrapMembers(Seq(100L -> g100.root, 200L -> g200.root, 300L -> g300.root))
        var daoBox = new ErgoBox(
          10_000L * OneErg,
          treeH,
          Colls.fromItems(nftTok),
          Map(R4 -> AvlTreeConstant(initAvl), R5 -> IntConstant(3)),
          DummyTxId,
          0.toShort,
          h0
        )

        // 1) Action 0: Treasury Spend by Guardians #100 & #300
        val bSpend1 = proverH.proveSpend(100L, 300L, isTerminal = false).get
        val succ1 = new ErgoBoxCandidate(
          9_500L * OneErg,
          treeH,
          h0 + 1,
          Colls.fromItems(nftTok),
          Map(R4 -> AvlTreeConstant(bSpend1.nextTreeData), R5 -> IntConstant(bSpend1.nextMemberCount))
        )
        val outs1 = IndexedSeq(succ1, new ErgoBoxCandidate(500L * OneErg, recip, h0 + 1))
        val dig1  = WotsPlus.outputsDigest(outs1)
        val ext1 = ContextExtension(
          Map(
            0.toByte -> ByteArrayConstant(g100.signOutputs(0, dig1).packedAll),
            1.toByte -> ByteArrayConstant(g300.signOutputs(0, dig1).packedAll),
            2.toByte -> ByteArrayConstant(bSpend1.avlProofsPacked),
            3.toByte -> ByteArrayConstant(bSpend1.metaBytes)
          )
        )
        val (ok1, cost1, pf1) = verifySpend(daoBox, outs1, h0 + 1, ext1).get
        ok1 shouldBe true
        pf1 shouldBe 0
        daoBox = succ1.toBox(DummyTxId, 0.toShort)

        // 2) Action 1: Add Brand-New Guardian #9999 (authorized by #100 & #200)
        val bAdd = proverH.proveAddGuardian(100L, 200L, 9999L, g9999.root).get
        val succ2 = new ErgoBoxCandidate(
          9_500L * OneErg,
          treeH,
          h0 + 2,
          Colls.fromItems(nftTok),
          Map(R4 -> AvlTreeConstant(bAdd.nextTreeData), R5 -> IntConstant(bAdd.nextMemberCount))
        )
        val outs2 = IndexedSeq(succ2)
        val dig2  = WotsPlus.outputsDigest(outs2)
        val ext2 = ContextExtension(
          Map(
            0.toByte -> ByteArrayConstant(g100.signOutputs(1, dig2).packedAll),
            1.toByte -> ByteArrayConstant(g200.signOutputs(0, dig2).packedAll),
            2.toByte -> ByteArrayConstant(bAdd.avlProofsPacked),
            3.toByte -> ByteArrayConstant(bAdd.metaBytes)
          )
        )
        val (ok2, cost2, _) = verifySpend(daoBox, outs2, h0 + 2, ext2).get
        ok2 shouldBe true
        bAdd.nextMemberCount shouldBe 4
        daoBox = succ2.toBox(DummyTxId, 0.toShort)

        // 3) Action 2: Revoke Compromised Guardian #300 (authorized by #200 & newly-added #9999!)
        val bRevoke = proverH.proveRevokeGuardian(200L, 9999L, 300L).get
        val succ3 = new ErgoBoxCandidate(
          9_500L * OneErg,
          treeH,
          h0 + 3,
          Colls.fromItems(nftTok),
          Map(R4 -> AvlTreeConstant(bRevoke.nextTreeData), R5 -> IntConstant(bRevoke.nextMemberCount))
        )
        val outs3 = IndexedSeq(succ3)
        val dig3  = WotsPlus.outputsDigest(outs3)
        val ext3 = ContextExtension(
          Map(
            0.toByte -> ByteArrayConstant(g200.signOutputs(1, dig3).packedAll),
            1.toByte -> ByteArrayConstant(g9999.signOutputs(0, dig3).packedAll),
            2.toByte -> ByteArrayConstant(bRevoke.avlProofsPacked),
            3.toByte -> ByteArrayConstant(bRevoke.metaBytes)
          )
        )
        val (ok3, cost3, _) = verifySpend(daoBox, outs3, h0 + 3, ext3).get
        ok3 shouldBe true
        bRevoke.nextMemberCount shouldBe 3
        daoBox = succ3.toBox(DummyTxId, 0.toShort)

        // NEGATIVE 1: Revoked Guardian #300 tries to spend with #100 using an old stale proof -> MUST FAIL!
        val revokedAttempt = verifySpend(daoBox, outs1, h0 + 4, ext1)
        revokedAttempt.map(_._1).getOrElse(false) shouldBe false

        // 4) Action 3: Rotate Guardian #100 to a fresh 1,024-key XMSS tree (resets #100 counter -> 0!)
        val bRotate = proverH.proveRotateGuardian(100L, 9999L, 100L, g100Fresh.root).get
        val succ4 = new ErgoBoxCandidate(
          9_500L * OneErg,
          treeH,
          h0 + 4,
          Colls.fromItems(nftTok),
          Map(R4 -> AvlTreeConstant(bRotate.nextTreeData), R5 -> IntConstant(bRotate.nextMemberCount))
        )
        val outs4 = IndexedSeq(succ4)
        val dig4  = WotsPlus.outputsDigest(outs4)
        val ext4 = ContextExtension(
          Map(
            0.toByte -> ByteArrayConstant(g100.signOutputs(2, dig4).packedAll),
            1.toByte -> ByteArrayConstant(g9999.signOutputs(1, dig4).packedAll),
            2.toByte -> ByteArrayConstant(bRotate.avlProofsPacked),
            3.toByte -> ByteArrayConstant(bRotate.metaBytes)
          )
        )
        val (ok4, cost4, _) = verifySpend(daoBox, outs4, h0 + 4, ext4).get
        ok4 shouldBe true
        daoBox = succ4.toBox(DummyTxId, 0.toShort)

        // 5) Prove #100 immediately signs a Spend using their BRAND-NEW rotated root at leaf #0!
        val bPostRot = proverH.proveSpend(100L, 200L, isTerminal = false).get
        val succ5 = new ErgoBoxCandidate(
          9_000L * OneErg,
          treeH,
          h0 + 5,
          Colls.fromItems(nftTok),
          Map(R4 -> AvlTreeConstant(bPostRot.nextTreeData), R5 -> IntConstant(bPostRot.nextMemberCount))
        )
        val outs5 = IndexedSeq(succ5, new ErgoBoxCandidate(500L * OneErg, recip, h0 + 5))
        val dig5  = WotsPlus.outputsDigest(outs5)
        val ext5 = ContextExtension(
          Map(
            0.toByte -> ByteArrayConstant(g100Fresh.signOutputs(0, dig5).packedAll),
            1.toByte -> ByteArrayConstant(g200.signOutputs(2, dig5).packedAll),
            2.toByte -> ByteArrayConstant(bPostRot.avlProofsPacked),
            3.toByte -> ByteArrayConstant(bPostRot.metaBytes)
          )
        )
        val (ok5, cost5, _) = verifySpend(daoBox, outs5, h0 + 5, ext5).get
        ok5 shouldBe true
        daoBox = succ5.toBox(DummyTxId, 0.toShort)

        // 6) Permissionless Storage-Rent Refresh after 3 years (zero keys burned!)
        val refreshH = h0 + 5 + QuantumVaultContracts.DefaultStorageRentAge
        val succRef = new ErgoBoxCandidate(
          9_000L * OneErg,
          treeH,
          refreshH,
          Colls.fromItems(nftTok),
          Map(R4 -> AvlTreeConstant(bPostRot.nextTreeData), R5 -> IntConstant(3))
        )
        val (okRef, costRef, _) = verifySpend(daoBox, IndexedSeq(succRef), refreshH, ContextExtension.empty).get
        okRef shouldBe true

        println(
          f"[Dynamic Unlimited DAO | ${tier.name}%-6s] ErgoTree=${bytesH.length}%4d B | Spend=$cost1%5d (${cost1 / 10000.0}%.2f%%, ext=${extBytes(ext1)}%4d B) | Add=$cost2%5d | Revoke=$cost3%5d | Rotate=$cost4%5d | PostRot=$cost5%5d | RentRefresh=$costRef%3d"
        )
      }
    }

  "Eltoo Payment Channel (Pure Blake2b-256)" should
    "support instant Cooperative Close, Unilateral Close, Watchtower Eltoo Supersede, Timeout Finalize, and reject early/stale/griefing cheats" in {
      println("\n=== ELTOO PAYMENT CHANNEL (Pure Blake2b-256, L1-128 & L5-256) ===")

      Seq(WotsPlus.L1_128, WotsPlus.L5_256).foreach { tier =>
        val channelNft = WotsPlus.randomBytes(32, 9000L + tier.hashLen)
        val nftTok: (TokenId, Long) = (Digest32Coll @@ channelNft.toColl, 1L)
        val contestPeriod = 144
        val (treeI, bytesI) = QuantumVaultContracts.compileV6(
          QuantumVaultContracts.pqEltooChannelScript(tier),
          QuantumVaultContracts.pqEltooChannelEnv(channelNft, TreeDepth, contestPeriod)
        )

        val aliceTree = WotsPlus.buildXmssTree(tier, TreeDepth, WotsPlus.randomBytes(32, 9101L + tier.hashLen), channelNft, 0.toByte)
        val bobTree   = WotsPlus.buildXmssTree(tier, TreeDepth, WotsPlus.randomBytes(32, 9102L + tier.hashLen), channelNft, 1.toByte)

        val alicePayoutTree = p2pkTree()
        val bobPayoutTree   = p2pkTree()
        val thiefPayoutTree = p2pkTree()
        val alicePropHash   = Blake2b256.hash(alicePayoutTree.bytes)
        val bobPropHash     = Blake2b256.hash(bobPayoutTree.bytes)

        val h0          = 1_700_000
        val totalCapErg = 100L * OneErg

        val openChannel = new ErgoBox(
          totalCapErg,
          treeI,
          Colls.fromItems(nftTok),
          Map(
            R4 -> ByteArrayConstant(aliceTree.root),
            R5 -> ByteArrayConstant(bobTree.root),
            R6 -> ByteArrayConstant(alicePropHash),
            R7 -> ByteArrayConstant(bobPropHash),
            R8 -> IntArrayConstant(Array(0, -1, 0)),
            R9 -> LongArrayConstant(Array(0L, 0L))
          ),
          DummyTxId,
          0.toShort,
          h0
        )

        // Scenario A: Instant 1-Tx Cooperative Close (reserved leaf 1023, zero contest delay!)
        val coopOuts = IndexedSeq(
          new ErgoBoxCandidate(25L * OneErg, alicePayoutTree, h0 + 1),
          new ErgoBoxCandidate(75L * OneErg, bobPayoutTree, h0 + 1)
        )
        val coopDig = WotsPlus.outputsDigest(coopOuts)
        val coopExt = ContextExtension(
          Map(
            0.toByte -> ByteArrayConstant(aliceTree.signOutputs(1023, coopDig).packedAll),
            1.toByte -> ByteArrayConstant(bobTree.signOutputs(1023, coopDig).packedAll),
            2.toByte -> LongArrayConstant(Array(0L, 1023L, 25L * OneErg, 75L * OneErg))
          )
        )
        val (coopOk, coopCost, coopPf) = verifySpend(openChannel, coopOuts, h0 + 1, coopExt).get
        coopOk shouldBe true
        coopPf shouldBe 0

        // Scenario B: Off-chain micropayments -> Alice cheats with stale seq=5 -> Watchtower supersedes with seq=42 -> Timeout Finalize!
        val staleSeq = 5L
        val staleA   = 70L * OneErg
        val staleB   = 30L * OneErg
        val staleDig = WotsPlus.channelStateDigest(channelNft, staleSeq, staleA, staleB)
        val staleExt = ContextExtension(
          Map(
            0.toByte -> ByteArrayConstant(aliceTree.signOutputs(staleSeq.toInt, staleDig).packedAll),
            1.toByte -> ByteArrayConstant(bobTree.signOutputs(staleSeq.toInt, staleDig).packedAll),
            2.toByte -> LongArrayConstant(Array(1L, staleSeq, staleA, staleB))
          )
        )

        // NEGATIVE 1: Alice tries to set a griefing 10-year deadline (HEIGHT + 500_000) -> REJECTED!
        val griefContested = new ErgoBoxCandidate(
          totalCapErg,
          treeI,
          h0 + 10,
          Colls.fromItems(nftTok),
          Map(
            R4 -> ByteArrayConstant(aliceTree.root),
            R5 -> ByteArrayConstant(bobTree.root),
            R6 -> ByteArrayConstant(alicePropHash),
            R7 -> ByteArrayConstant(bobPropHash),
            R8 -> IntArrayConstant(Array(1, staleSeq.toInt, h0 + 10 + 500_000)),
            R9 -> LongArrayConstant(Array(staleA, staleB))
          )
        )
        verifySpend(openChannel, IndexedSeq(griefContested), h0 + 10, staleExt).map(_._1).getOrElse(false) shouldBe false

        // Valid Unilateral Close (Alice broadcasts stale state seq=5 with valid deadline H+144)
        val deadline1 = h0 + 10 + contestPeriod
        val contestedStaleCand = new ErgoBoxCandidate(
          totalCapErg,
          treeI,
          h0 + 10,
          Colls.fromItems(nftTok),
          Map(
            R4 -> ByteArrayConstant(aliceTree.root),
            R5 -> ByteArrayConstant(bobTree.root),
            R6 -> ByteArrayConstant(alicePropHash),
            R7 -> ByteArrayConstant(bobPropHash),
            R8 -> IntArrayConstant(Array(1, staleSeq.toInt, deadline1)),
            R9 -> LongArrayConstant(Array(staleA, staleB))
          )
        )
        val (unilatOk, unilatCost, _) = verifySpend(openChannel, IndexedSeq(contestedStaleCand), h0 + 10, staleExt).get
        unilatOk shouldBe true
        val contestedStaleBox = contestedStaleCand.toBox(DummyTxId, 0.toShort)

        // NEGATIVE 2: Alice tries to finalize BEFORE contest deadline expires -> REJECTED!
        val earlyFinalizeOuts = IndexedSeq(
          new ErgoBoxCandidate(staleA, alicePayoutTree, deadline1 - 1),
          new ErgoBoxCandidate(staleB, bobPayoutTree, deadline1 - 1)
        )
        verifySpend(contestedStaleBox, earlyFinalizeOuts, deadline1 - 1, ContextExtension.empty).map(_._1).getOrElse(false) shouldBe false

        // NEGATIVE 3: Attempt to supersede with an equal/older seq (seq=5) -> REJECTED!
        val replaySupersedeExt = ContextExtension(
          Map(
            0.toByte -> ByteArrayConstant(aliceTree.signOutputs(staleSeq.toInt, staleDig).packedAll),
            1.toByte -> ByteArrayConstant(bobTree.signOutputs(staleSeq.toInt, staleDig).packedAll),
            2.toByte -> LongArrayConstant(Array(2L, staleSeq, staleA, staleB))
          )
        )
        verifySpend(contestedStaleBox, IndexedSeq(contestedStaleCand), h0 + 20, replaySupersedeExt).map(_._1).getOrElse(false) shouldBe false

        // Watchtower Eltoo Supersede! Bob's watchtower broadcasts real latest co-signed state seq=42 (25 / 75 ERG)
        val latestSeq = 42L
        val latestA   = 25L * OneErg
        val latestB   = 75L * OneErg
        val latestDig = WotsPlus.channelStateDigest(channelNft, latestSeq, latestA, latestB)
        val deadline2 = h0 + 25 + contestPeriod
        val contestedLatestCand = new ErgoBoxCandidate(
          totalCapErg,
          treeI,
          h0 + 25,
          Colls.fromItems(nftTok),
          Map(
            R4 -> ByteArrayConstant(aliceTree.root),
            R5 -> ByteArrayConstant(bobTree.root),
            R6 -> ByteArrayConstant(alicePropHash),
            R7 -> ByteArrayConstant(bobPropHash),
            R8 -> IntArrayConstant(Array(1, latestSeq.toInt, deadline2)),
            R9 -> LongArrayConstant(Array(latestA, latestB))
          )
        )
        val supersedeExt = ContextExtension(
          Map(
            0.toByte -> ByteArrayConstant(aliceTree.signOutputs(latestSeq.toInt, latestDig).packedAll),
            1.toByte -> ByteArrayConstant(bobTree.signOutputs(latestSeq.toInt, latestDig).packedAll),
            2.toByte -> LongArrayConstant(Array(2L, latestSeq, latestA, latestB))
          )
        )
        val (supOk, supCost, _) = verifySpend(contestedStaleBox, IndexedSeq(contestedLatestCand), h0 + 25, supersedeExt).get
        supOk shouldBe true
        val contestedLatestBox = contestedLatestCand.toBox(DummyTxId, 0.toShort)

        // NEGATIVE 4: Thief tries to divert Bob's 75 ERG during Timeout Finalize -> REJECTED!
        val thiefFinalizeOuts = IndexedSeq(
          new ErgoBoxCandidate(latestA, alicePayoutTree, deadline2),
          new ErgoBoxCandidate(latestB, thiefPayoutTree, deadline2)
        )
        verifySpend(contestedLatestBox, thiefFinalizeOuts, deadline2, ContextExtension.empty).map(_._1).getOrElse(false) shouldBe false

        // Permissionless Timeout Finalize (ZERO WOTS+ signatures! 0-byte context extension!)
        val finalOuts = IndexedSeq(
          new ErgoBoxCandidate(latestA, alicePayoutTree, deadline2, additionalRegisters = Map(R4 -> ByteArrayConstant(contestedLatestBox.id))),
          new ErgoBoxCandidate(latestB, bobPayoutTree, deadline2, additionalRegisters = Map(R4 -> ByteArrayConstant(contestedLatestBox.id)))
        )
        val (finOk, finCost, finPf) = verifySpend(contestedLatestBox, finalOuts, deadline2, ContextExtension.empty).get
        finOk shouldBe true
        finPf shouldBe 0

        // Permissionless Storage-Rent Refresh while Open
        val refH = h0 + QuantumVaultContracts.DefaultStorageRentAge
        val openRefCand = new ErgoBoxCandidate(
          totalCapErg,
          treeI,
          refH,
          Colls.fromItems(nftTok),
          Map(
            R4 -> ByteArrayConstant(aliceTree.root),
            R5 -> ByteArrayConstant(bobTree.root),
            R6 -> ByteArrayConstant(alicePropHash),
            R7 -> ByteArrayConstant(bobPropHash),
            R8 -> IntArrayConstant(Array(0, -1, 0)),
            R9 -> LongArrayConstant(Array(0L, 0L))
          )
        )
        val (refOk, refCost, _) = verifySpend(openChannel, IndexedSeq(openRefCand), refH, ContextExtension.empty).get
        refOk shouldBe true

        println(
          f"[Eltoo Payment Channel | ${tier.name}%-6s] ErgoTree=${bytesI.length}%4d B | CoopClose=$coopCost%5d (${coopCost / 10000.0}%.2f%%, ext=${extBytes(coopExt)}%4d B) | Unilat=$unilatCost%5d | Supersede=$supCost%5d | TimeoutFinalize=$finCost%3d (0B ext!) | RentRefresh=$refCost%3d"
        )
      }
    }
}
