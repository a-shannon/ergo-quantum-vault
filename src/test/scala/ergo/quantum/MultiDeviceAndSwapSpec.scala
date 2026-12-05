package ergo.quantum

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, TokenId}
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
import sigma.data.{AvlTreeData, AvlTreeFlags, CGroupElement, Digest32Coll}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigma.serialization.SigmaSerializer
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.eval.CPreHeader

import scala.collection.mutable.ArrayBuffer
import scala.util.{Failure, Success, Try}

/**
  * Test, benchmark, and adversarial security suite for:
  *   - Multi-Device Hash Vault: AVL+ Out-of-Order Stateful WOTS+ / XMSS (L1-128 & L5-256)
  *   - Atomic Swap Escrow: Pure Hash-Only Post-Quantum HTLC (L1-128 & L5-256)
  */
class MultiDeviceAndSwapSpec extends AnyFlatSpec with Matchers {

  private val CostLimit: Long       = 1_000_000L
  private val TreeDepth: Int        = 10
  private val OneErg: Long          = 1_000_000_000L
  private val LegacyTopUpNano: Long = 100_000_000L
  private val RentRefreshAge: Int   = QuantumVaultContracts.DefaultStorageRentAge
  private val DummyTxId1: ModifierId = bytesToId(WotsPlus.randomBytes(32, 6001L))
  private val DummyTxId2: ModifierId = bytesToId(WotsPlus.randomBytes(32, 6002L))
  private val VaultNftF: Array[Byte] = WotsPlus.randomBytes(32, 606L)

  private val RecipientTree: ErgoTree =
    ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion), DLogProverInput(new java.math.BigInteger("5050505050505050505050505050505050505050505050505050505050505055", 16)).publicImage)
  private val AttackerTree: ErgoTree =
    ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion), DLogProverInput(new java.math.BigInteger("6060606060606060606060606060606060606060606060606060606060606066", 16)).publicImage)
  private val SenderTree: ErgoTree =
    ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion), DLogProverInput(new java.math.BigInteger("7070707070707070707070707070707070707070707070707070707070707077", 16)).publicImage)

  case class Row(vault: String, op: String, treeB: Int, extB: Int, cost: Long)
  private val rows = ArrayBuffer.empty[Row]

  private def tok(nft: Array[Byte]): (TokenId, Long) = (Digest32Coll @@ nft.toColl, 1L)

  private def preHeader(h: Int): CPreHeader =
    CPreHeader(
      version = 3.toByte,
      parentId = WotsPlus.randomBytes(32, h.toLong).toColl,
      timestamp = 1764200000000L + h.toLong * 120_000L,
      nBits = 19857408L,
      height = h,
      minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
      votes = Array[Byte](0, 0, 0).toColl
    )

  private def extBytes(ext: ContextExtension): Int = {
    val w = SigmaSerializer.startWriter()
    ContextExtension.serializer.serialize(ext, w)
    w.toBytes.length
  }

  private def proveAndVerify(
      inputBox: ErgoBox,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      ext: ContextExtension = ContextExtension.empty
  ): Try[(Boolean, Long, Int)] =
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val utx = new UnsignedErgoLikeTransaction(IndexedSeq(new UnsignedInput(inputBox.id, ext)), IndexedSeq.empty, outputs)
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
      val prover   = new SigmaPropProver(Seq.empty)
      val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      prover.prove(inputBox.ergoTree, ctxFor(utx), utx.messageToSign).flatMap { pres =>
        val pr  = ProverResult(pres.proof, ext)
        val stx = utx.toSigned(IndexedSeq(pr))
        verifier.verify(inputBox.ergoTree, ctxFor(stx), pr, stx.messageToSign).map { case (ok, c) => (ok, c, pres.proof.length) }
      }
    }

  private def assertRejected(res: Try[(Boolean, Long, Int)], label: String): Unit = res match {
    case Success((true, cost, _)) => fail(s"SECURITY FAILURE [$label]: unexpectedly verified true (cost=$cost)")
    case Success((false, _, _))   => ()
    case Failure(_)               => ()
  }

  // =================================================================================================
  // 1. MULTI-DEVICE HASH VAULT: AVL+ Out-of-Order XMSS (L1-128 & L5-256)
  // =================================================================================================
  "Multi-Device Hash Vault (AVL+ Out-of-Order XMSS)" should "spend arbitrary leaves (#777 -> #3 -> #512) out-of-order and reject AVL+ replays at consensus" in {
    Seq(WotsPlus.L1_128, WotsPlus.L5_256).foreach { tier =>
      val env                     = QuantumVaultContracts.wotsEnv(VaultNftF, TreeDepth)
      val (vaultTree, vaultBytes) = QuantumVaultContracts.compileV6(QuantumVaultContracts.avlNullifierWotsVaultScript(tier), env)
      vaultBytes.length should be < 4096

      val xmss      = WotsPlus.buildXmssTree(tier, TreeDepth, WotsPlus.randomBytes(32, 6600L + tier.hashLen), VaultNftF, 0.toByte)
      val avlProver = new AvlNullifierProver(VaultNftF)

      def makeBoxF(erg: Long, avl: AvlTreeData, usedCount: Int, h: Int): ErgoBox =
        new ErgoBox(
          erg,
          vaultTree,
          Colls.fromItems(tok(VaultNftF)),
          Map(R4 -> ByteArrayConstant(xmss.root), R5 -> AvlTreeConstant(avl), R6 -> IntConstant(usedCount)),
          DummyTxId1,
          0.toShort,
          h
        )

      def makeCandF(erg: Long, avl: AvlTreeData, usedCount: Int, h: Int): ErgoBoxCandidate =
        new ErgoBoxCandidate(
          erg,
          vaultTree,
          h,
          Colls.fromItems(tok(VaultNftF)),
          Map(R4 -> ByteArrayConstant(xmss.root), R5 -> AvlTreeConstant(avl), R6 -> IntConstant(usedCount))
        )

      val h0        = 1_400_000
      val initialAvl = avlProver.currentTreeData
      val box0      = makeBoxF(100L * OneErg, initialAvl, 0, h0)

      // Any-height permissionless top-up MUST be rejected (V1 leaf-exhaustion race defense), while 3-year solo rent refresh passes!
      assertRejected(proveAndVerify(box0, IndexedSeq(makeCandF(100L * OneErg + LegacyTopUpNano, initialAvl, 0, h0 + 1)), h0 + 1), s"Vault F ${tier.name} V1 any-height top-up race")
      proveAndVerify(box0, IndexedSeq(makeCandF(100L * OneErg, initialAvl, 0, h0 + RentRefreshAge)), h0 + RentRefreshAge).get._1 shouldBe true

      // --- OUT-OF-ORDER SPEND #1: Watchtower / Device C spends leaf #777 FIRST! ---
      val (avlAfter777, proof777) = avlProver.insertLeaf(777).get
      val next1 = makeCandF(90L * OneErg, avlAfter777, 1, h0)
      val outs1 = IndexedSeq(next1, new ErgoBoxCandidate(10L * OneErg, RecipientTree, h0))
      val b777  = xmss.signOutputs(777, WotsPlus.outputsDigest(outs1))
      val ext1  = ContextExtension(
        Map(
          0.toByte -> ByteArrayConstant(b777.rAndSig),
          1.toByte -> ByteArrayConstant(b777.authPathFlat),
          2.toByte -> ByteArrayConstant(proof777),
          3.toByte -> LongConstant(777L * 2L + 0L)
        )
      )
      val res1 = proveAndVerify(box0, outs1, h0, ext1)
      res1.isSuccess shouldBe true
      res1.get._1 shouldBe true
      rows += Row(s"Multi-Device Hash (${tier.name})", "Out-of-Order Spend (leaf #777)", vaultBytes.length, extBytes(ext1), res1.get._2)

      // --- OUT-OF-ORDER SPEND #2: Laptop / Device A spends leaf #3 SECOND (jumping backwards!) ---
      val box1 = next1.toBox(DummyTxId1, 0.toShort)
      val (avlAfter3, proof3) = avlProver.insertLeaf(3).get
      val next2 = makeCandF(80L * OneErg, avlAfter3, 2, h0 + 1)
      val outs2 = IndexedSeq(next2, new ErgoBoxCandidate(10L * OneErg, RecipientTree, h0 + 1))
      val b3    = xmss.signOutputs(3, WotsPlus.outputsDigest(outs2))
      val ext2  = ContextExtension(
        Map(
          0.toByte -> ByteArrayConstant(b3.rAndSig),
          1.toByte -> ByteArrayConstant(b3.authPathFlat),
          2.toByte -> ByteArrayConstant(proof3),
          3.toByte -> LongConstant(3L * 2L + 0L)
        )
      )
      val res2 = proveAndVerify(box1, outs2, h0 + 1, ext2)
      res2.isSuccess shouldBe true
      res2.get._1 shouldBe true

      // --- OUT-OF-ORDER SPEND #3: Cold Hardware Safe / Device B spends leaf #512 THIRD! ---
      val box2 = next2.toBox(DummyTxId1, 0.toShort)
      val (avlAfter512, proof512) = avlProver.insertLeaf(512).get
      val next3 = makeCandF(70L * OneErg, avlAfter512, 3, h0 + 2)
      val outs3 = IndexedSeq(next3, new ErgoBoxCandidate(10L * OneErg, RecipientTree, h0 + 2))
      val b512  = xmss.signOutputs(512, WotsPlus.outputsDigest(outs3))
      val ext3  = ContextExtension(
        Map(
          0.toByte -> ByteArrayConstant(b512.rAndSig),
          1.toByte -> ByteArrayConstant(b512.authPathFlat),
          2.toByte -> ByteArrayConstant(proof512),
          3.toByte -> LongConstant(512L * 2L + 0L)
        )
      )
      val res3 = proveAndVerify(box2, outs3, h0 + 2, ext3)
      res3.isSuccess shouldBe true
      res3.get._1 shouldBe true
      rows += Row(s"Multi-Device Hash (${tier.name})", "3rd Spend (leaf #512, 3 keys)", vaultBytes.length, extBytes(ext3), res3.get._2)

      // --- ADVERSARIAL ATTACK F1: REPLAYING ALREADY-USED LEAF #777 MUST BE REJECTED BY AVL+ CONSENSUS! ---
      val box3       = next3.toBox(DummyTxId1, 0.toShort)
      val dupProof   = avlProver.attemptDuplicateInsertProof(777)
      val replayCand = makeCandF(60L * OneErg, avlAfter512, 4, h0 + 3)
      val replayOuts = IndexedSeq(replayCand, new ErgoBoxCandidate(10L * OneErg, AttackerTree, h0 + 3))
      val bReplay777 = xmss.signOutputs(777, WotsPlus.outputsDigest(replayOuts))
      val extReplay = ContextExtension(
        Map(
          0.toByte -> ByteArrayConstant(bReplay777.rAndSig),
          1.toByte -> ByteArrayConstant(bReplay777.authPathFlat),
          2.toByte -> ByteArrayConstant(dupProof),
          3.toByte -> LongConstant(777L * 2L + 0L)
        )
      )
      assertRejected(proveAndVerify(box3, replayOuts, h0 + 3, extReplay), s"Vault F ${tier.name} duplicate leaf #777 replay (partial)")

      // Even a TERMINAL sweep attempting to reuse already-spent leaf #777 MUST BE REJECTED!
      val termReplayOuts = IndexedSeq(new ErgoBoxCandidate(70L * OneErg, AttackerTree, h0 + 3, Colls.fromItems(tok(VaultNftF))))
      val bTermRep       = xmss.signOutputs(777, WotsPlus.outputsDigest(termReplayOuts))
      val extTermRep = ContextExtension(
        Map(
          0.toByte -> ByteArrayConstant(bTermRep.rAndSig),
          1.toByte -> ByteArrayConstant(bTermRep.authPathFlat),
          2.toByte -> ByteArrayConstant(dupProof),
          3.toByte -> LongConstant(777L * 2L + 1L)
        )
      )
      assertRejected(proveAndVerify(box3, termReplayOuts, h0 + 3, extTermRep), s"Vault F ${tier.name} duplicate leaf #777 replay (terminal)")

      // --- ADVERSARIAL ATTACK F2: Tampering with AvlTree flags (switching InsertOnly -> AllOperationsAllowed) ---
      val badFlagsAvl  = avlAfter777.copy(treeFlags = AvlTreeFlags.AllOperationsAllowed)
      val badFlagsOuts = IndexedSeq(makeCandF(90L * OneErg, badFlagsAvl, 1, h0), new ErgoBoxCandidate(10L * OneErg, RecipientTree, h0))
      val bBadFlags    = xmss.signOutputs(777, WotsPlus.outputsDigest(badFlagsOuts))
      val extBadFlags  = ContextExtension(Map(0.toByte -> ByteArrayConstant(bBadFlags.rAndSig), 1.toByte -> ByteArrayConstant(bBadFlags.authPathFlat), 2.toByte -> ByteArrayConstant(proof777), 3.toByte -> LongConstant(777L * 2L)))
      assertRejected(proveAndVerify(box0, badFlagsOuts, h0, extBadFlags), s"Vault F ${tier.name} tampered AvlTree flags")

      // --- ADVERSARIAL ATTACK F3: Failing to update AvlTree digest in successor ---
      val staleTreeOuts = IndexedSeq(makeCandF(90L * OneErg, initialAvl, 1, h0), new ErgoBoxCandidate(10L * OneErg, RecipientTree, h0))
      val bStaleTree    = xmss.signOutputs(777, WotsPlus.outputsDigest(staleTreeOuts))
      val extStaleTree  = ContextExtension(Map(0.toByte -> ByteArrayConstant(bStaleTree.rAndSig), 1.toByte -> ByteArrayConstant(bStaleTree.authPathFlat), 2.toByte -> ByteArrayConstant(proof777), 3.toByte -> LongConstant(777L * 2L)))
      assertRejected(proveAndVerify(box0, staleTreeOuts, h0, extStaleTree), s"Vault F ${tier.name} stale AvlTree digest")

      // --- ADVERSARIAL ATTACK F4: Mempool output hijack ---
      assertRejected(proveAndVerify(box0, IndexedSeq(next1, new ErgoBoxCandidate(10L * OneErg, AttackerTree, h0)), h0, ext1), s"Vault F ${tier.name} mempool hijack")

      // --- ADVERSARIAL ATTACK F5: Last remaining key anti-bricking guard (usedCount == 1023 partial rejected) ---
      val boxLastKey = makeBoxF(70L * OneErg, avlAfter512, 1023, h0 + 5)
      val (avlAfter900, proof900) = avlProver.insertLeaf(900).get
      val brickOuts = IndexedSeq(makeCandF(60L * OneErg, avlAfter900, 1024, h0 + 5), new ErgoBoxCandidate(10L * OneErg, RecipientTree, h0 + 5))
      val b900      = xmss.signOutputs(900, WotsPlus.outputsDigest(brickOuts))
      val extBrick  = ContextExtension(Map(0.toByte -> ByteArrayConstant(b900.rAndSig), 1.toByte -> ByteArrayConstant(b900.authPathFlat), 2.toByte -> ByteArrayConstant(proof900), 3.toByte -> LongConstant(900L * 2L + 0L)))
      assertRejected(proveAndVerify(boxLastKey, brickOuts, h0 + 5, extBrick), s"Vault F ${tier.name} last-key partial brick")

      // Terminal sweep at usedCount == 1023 with fresh leaf #900 MUST SUCCEED!
      val termOuts900 = IndexedSeq(new ErgoBoxCandidate(70L * OneErg, RecipientTree, h0 + 5, Colls.fromItems(tok(VaultNftF))))
      val bTerm900    = xmss.signOutputs(900, WotsPlus.outputsDigest(termOuts900))
      val extTerm900  = ContextExtension(Map(0.toByte -> ByteArrayConstant(bTerm900.rAndSig), 1.toByte -> ByteArrayConstant(bTerm900.authPathFlat), 2.toByte -> ByteArrayConstant(proof900), 3.toByte -> LongConstant(900L * 2L + 1L)))
      proveAndVerify(boxLastKey, termOuts900, h0 + 5, extTerm900).get._1 shouldBe true
    }
  }

  // =================================================================================================
  // 2. ATOMIC SWAP ESCROW: Pure Hash-Only Post-Quantum HTLC (L1-128 & L5-256)
  // =================================================================================================
  "Atomic Swap Escrow (Pure-Hash PQ-HTLC)" should "execute claim & refund with zero ECC and defeat preimage/deadline/replay attacks" in {
    Seq(WotsPlus.L1_128, WotsPlus.L5_256).foreach { tier =>
      val (htlcTree, htlcBytes) = QuantumVaultContracts.compileV6(
        QuantumVaultContracts.pqHtlcSwapScript(tier),
        QuantumVaultContracts.pqHtlcEnv()
      )
      htlcBytes.length should be < 4096

      val swapPreimage = WotsPlus.randomBytes(32, 7100L + tier.hashLen)
      val swapHash     = Blake2b256.hash(swapPreimage)
      val receiverSeed = WotsPlus.randomBytes(32, 7200L + tier.hashLen)
      val senderSeed   = WotsPlus.randomBytes(32, 7300L + tier.hashLen)
      val h0           = 1_450_000
      val deadline     = h0 + 144

      val receiverPk = WotsPlus.computeOneTimeLeafPk(tier, receiverSeed, swapHash, 0.toByte)
      val senderPk   = WotsPlus.computeOneTimeLeafPk(tier, senderSeed, swapHash, 1.toByte)

      val regs = Map(
        R4 -> ByteArrayConstant(swapHash),
        R5 -> ByteArrayConstant(receiverPk),
        R6 -> ByteArrayConstant(senderPk),
        R7 -> IntConstant(deadline)
      )
      val htlcBox1 = new ErgoBox(50L * OneErg, htlcTree, Colls.emptyColl, regs, DummyTxId1, 0.toShort, h0)
      val htlcBox2 = new ErgoBox(50L * OneErg, htlcTree, Colls.emptyColl, regs, DummyTxId2, 0.toShort, h0) // distinct SELF.id!

      // --- Happy Path 1: Receiver Claims with swapPreimage + 1-Time WOTS+ (0 B Schnorr!) ---
      val claimOuts   = IndexedSeq(new ErgoBoxCandidate(50L * OneErg, RecipientTree, h0 + 2))
      val claimSig    = WotsPlus.signOneTimeLeaf(tier, receiverSeed, swapHash, htlcBox1.id, 0.toByte, WotsPlus.outputsDigest(claimOuts))
      val claimExt    = ContextExtension(Map(0.toByte -> ByteArrayConstant(claimSig), 1.toByte -> ByteArrayConstant(swapPreimage)))
      val claimRes    = proveAndVerify(htlcBox1, claimOuts, h0 + 2, claimExt)
      claimRes.isSuccess shouldBe true
      claimRes.get._1 shouldBe true
      claimRes.get._3 shouldBe 0
      rows += Row(s"Atomic Swap Escrow (${tier.name})", "Atomic Swap Claim (0B Schnorr)", htlcBytes.length, extBytes(claimExt), claimRes.get._2)

      // --- Happy Path 2: Sender Refunds after HEIGHT >= refundDeadline via 1-Time WOTS+ ---
      val refundOuts = IndexedSeq(new ErgoBoxCandidate(50L * OneErg, SenderTree, deadline))
      val refundSig  = WotsPlus.signOneTimeLeaf(tier, senderSeed, swapHash, htlcBox1.id, 1.toByte, WotsPlus.outputsDigest(refundOuts))
      val refundExt  = ContextExtension(Map(0.toByte -> ByteArrayConstant(refundSig), 1.toByte -> ByteArrayConstant(Array.emptyByteArray)))
      val refundRes  = proveAndVerify(htlcBox1, refundOuts, deadline, refundExt)
      refundRes.isSuccess shouldBe true
      refundRes.get._1 shouldBe true
      rows += Row(s"Atomic Swap Escrow (${tier.name})", "Atomic Swap Refund (0B Schnorr)", htlcBytes.length, extBytes(refundExt), refundRes.get._2)

      // --- Adversarial Attack G1: Mempool thief steals swapPreimage and redirects payout to AttackerTree! ---
      val hijackOuts = IndexedSeq(new ErgoBoxCandidate(50L * OneErg, AttackerTree, h0 + 2))
      assertRejected(proveAndVerify(htlcBox1, hijackOuts, h0 + 2, claimExt), s"Vault G ${tier.name} mempool preimage hijack")

      // --- Adversarial Attack G2: Wrong swapPreimage ---
      val badPreimage = swapPreimage.clone()
      badPreimage(0) = (badPreimage(0) ^ 0x01).toByte
      assertRejected(proveAndVerify(htlcBox1, claimOuts, h0 + 2, ContextExtension(Map(0.toByte -> ByteArrayConstant(claimSig), 1.toByte -> ByteArrayConstant(badPreimage)))), s"Vault G ${tier.name} wrong preimage")

      // --- Adversarial Attack G3: Sender tries to claim with senderSeed + receiver's swapPreimage ---
      val senderClaimSig = WotsPlus.signOneTimeLeaf(tier, senderSeed, swapHash, htlcBox1.id, 0.toByte, WotsPlus.outputsDigest(hijackOuts))
      assertRejected(proveAndVerify(htlcBox1, hijackOuts, h0 + 2, ContextExtension(Map(0.toByte -> ByteArrayConstant(senderClaimSig), 1.toByte -> ByteArrayConstant(swapPreimage)))), s"Vault G ${tier.name} sender impersonating receiver")

      // --- Adversarial Attack G4: Premature refund at HEIGHT = deadline - 1 ---
      assertRejected(proveAndVerify(htlcBox1, refundOuts, deadline - 1, refundExt), s"Vault G ${tier.name} premature refund")

      // --- Adversarial Attack G5: Receiver tries to trigger refund branch after deadline ---
      val recRefundSig = WotsPlus.signOneTimeLeaf(tier, receiverSeed, swapHash, htlcBox1.id, 1.toByte, WotsPlus.outputsDigest(claimOuts))
      assertRejected(proveAndVerify(htlcBox1, claimOuts, deadline, ContextExtension(Map(0.toByte -> ByteArrayConstant(recRefundSig), 1.toByte -> ByteArrayConstant(Array.emptyByteArray)))), s"Vault G ${tier.name} receiver refund")

      // --- Adversarial Attack G6: Cross-HTLC replay (valid claimSig from htlcBox1 replayed onto htlcBox2!) ---
      assertRejected(proveAndVerify(htlcBox2, claimOuts, h0 + 2, claimExt), s"Vault G ${tier.name} cross-HTLC SELF.id replay")
    }

    println()
    println("=====================================================================================================")
    println("  MULTI-DEVICE HASH VAULT (AVL+ XMSS) & ATOMIC SWAP ESCROW (PQ-HTLC) SIGMA v6 BENCHMARKS")
    println("=====================================================================================================")
    println(f"  ${"Vault"}%-28s | ${"Operation"}%-31s | ${"Tree B"}%6s | ${"Ext B"}%6s | ${"BlockCost"}%9s | ${"% 1M"}%6s")
    println("-----------------------------------------------------------------------------------------------------")
    rows.foreach { r =>
      println(f"  ${r.vault}%-28s | ${r.op}%-31s | ${r.treeB}%6d | ${r.extB}%6d | ${r.cost}%9d | ${(r.cost / 10000.0)}%5.2f%%")
    }
    println("=====================================================================================================")
    println()
  }
}
