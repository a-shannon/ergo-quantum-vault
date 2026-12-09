package ergo.quantum

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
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
  *   - Inheritance Vault: Post-Quantum Sovereign Dead-Man's Switch (Pure Blake2b-256)
  */
class InheritanceVaultSpec extends AnyFlatSpec with Matchers {

  private val CostLimit: Long       = 1_000_000L
  private val TreeDepth: Int        = 10
  private val OneErg: Long          = 1_000_000_000L
  private val DummyTxId: ModifierId = bytesToId(WotsPlus.randomBytes(32, 10101L))

  private def extBytes(ext: ContextExtension): Int = {
    val w = SigmaSerializer.startWriter()
    ContextExtension.serializer.serialize(ext, w)
    w.toBytes.length
  }

  private def preHeader(h: Int): CPreHeader =
    CPreHeader(
      version = 3.toByte,
      parentId = WotsPlus.randomBytes(32, h.toLong).toColl,
      timestamp = 1764400000000L + h.toLong * 120_000L,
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

  private val detKeyCounter = new java.util.concurrent.atomic.AtomicLong(2000L)
  private def p2pkTree(): ErgoTree =
    ErgoTree.fromProposition(
      ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
      DLogProverInput(java.math.BigInteger.valueOf(detKeyCounter.incrementAndGet())).publicImage
    )

  "Inheritance Vault (Sovereign PQ Dead-Man's Switch)" should
    "support owner heartbeat + will rotation, instant veto of premature heir claim, non-resetting rent refresh, and 0-signature heir finalization" in {
      println("\n=== INHERITANCE VAULT: SOVEREIGN PQ DEAD-MAN'S SWITCH (L1-128 & L5-256) ===")

      Seq(WotsPlus.L1_128, WotsPlus.L5_256).foreach { tier =>
        val vaultNft = WotsPlus.randomBytes(32, 10200L + tier.hashLen)
        val nftTok: (TokenId, Long) = (Digest32Coll @@ vaultNft.toColl, 1L)
        val inactivityTimeout = 262_800 // ~1 year
        val gracePeriod       = 21_600  // ~30 days
        val (treeJ, bytesJ) = QuantumVaultContracts.compileV6(
          QuantumVaultContracts.pqInheritanceVaultScript(tier),
          QuantumVaultContracts.pqInheritanceEnv(vaultNft, TreeDepth, inactivityTimeout, gracePeriod)
        )

        val ownerTree = WotsPlus.buildXmssTree(tier, TreeDepth, WotsPlus.randomBytes(32, 10301L + tier.hashLen), vaultNft, 0.toByte)
        val heir1Tree = WotsPlus.buildXmssTree(tier, TreeDepth, WotsPlus.randomBytes(32, 10302L + tier.hashLen), vaultNft, 1.toByte)
        val heir2Tree = WotsPlus.buildXmssTree(tier, TreeDepth, WotsPlus.randomBytes(32, 10303L + tier.hashLen), vaultNft, 1.toByte)

        val h0       = 1_800_000
        val heirDest = p2pkTree()

        val initialBox = new ErgoBox(
          5_000L * OneErg,
          treeJ,
          Colls.fromItems(nftTok),
          Map(
            R4 -> ByteArrayConstant(ownerTree.root),
            R5 -> ByteArrayConstant(heir1Tree.root),
            R6 -> IntArrayConstant(Array(0, 0, 0, h0, 0)),
            R7 -> ByteArrayConstant(Array.emptyByteArray)
          ),
          DummyTxId,
          0.toShort,
          h0
        )

        // 1) Owner Heartbeat + Will Update (rotates heirRoot from heir1 -> heir2 at h0 + 50_000)
        val hCheckIn = h0 + 50_000
        val afterHeartbeatCand = new ErgoBoxCandidate(
          5_000L * OneErg,
          treeJ,
          hCheckIn,
          Colls.fromItems(nftTok),
          Map(
            R4 -> ByteArrayConstant(ownerTree.root),
            R5 -> ByteArrayConstant(heir2Tree.root), // updated will!
            R6 -> IntArrayConstant(Array(0, 1, 0, hCheckIn, 0)),
            R7 -> ByteArrayConstant(Array.emptyByteArray)
          )
        )
        val hbOuts = IndexedSeq(afterHeartbeatCand)
        val hbSig  = ownerTree.signOutputs(0, WotsPlus.outputsDigest(hbOuts))
        val hbExt = ContextExtension(
          Map(
            0.toByte -> ByteArrayConstant(hbSig.rAndSig),
            1.toByte -> ByteArrayConstant(hbSig.authPathFlat),
            2.toByte -> ByteArrayConstant(Array(0.toByte, 0.toByte))
          )
        )
        val (hbOk, hbCost, hbPf) = verifySpend(initialBox, hbOuts, hCheckIn, hbExt).get
        hbOk shouldBe true
        hbPf shouldBe 0
        val activeBox = afterHeartbeatCand.toBox(DummyTxId, 0.toShort)

        // 2) NEGATIVE 1: Heir2 tries to claim BEFORE 1-year inactivityTimeout -> REJECTED!
        val hTooEarly = hCheckIn + inactivityTimeout - 10
        val heirPayoutOuts = IndexedSeq(new ErgoBoxCandidate(5_000L * OneErg, heirDest, hTooEarly + gracePeriod))
        val heirPayoutDig  = WotsPlus.outputsDigest(heirPayoutOuts)
        val earlyClaimCand = new ErgoBoxCandidate(
          5_000L * OneErg,
          treeJ,
          hTooEarly,
          Colls.fromItems(nftTok),
          Map(
            R4 -> ByteArrayConstant(ownerTree.root),
            R5 -> ByteArrayConstant(heir2Tree.root),
            R6 -> IntArrayConstant(Array(1, 1, 1, hCheckIn, hTooEarly + gracePeriod)),
            R7 -> ByteArrayConstant(heirPayoutDig)
          )
        )
        val earlyClaimSig = heir2Tree.signOutputs(0, WotsPlus.heirClaimDigest(vaultNft, 0, heirPayoutDig))
        val earlyClaimExt = ContextExtension(
          Map(
            0.toByte -> ByteArrayConstant(earlyClaimSig.rAndSig),
            1.toByte -> ByteArrayConstant(earlyClaimSig.authPathFlat),
            2.toByte -> ByteArrayConstant(Array(1.toByte, 0.toByte))
          )
        )
        verifySpend(activeBox, IndexedSeq(earlyClaimCand), hTooEarly, earlyClaimExt).map(_._1).getOrElse(false) shouldBe false

        // 3) NEGATIVE 2: Third-party Storage-Rent Refresh tries to secretly reset lastCheckInHeight -> REJECTED!
        val hRent = hCheckIn + QuantumVaultContracts.DefaultStorageRentAge
        val evilRentCand = new ErgoBoxCandidate(
          5_000L * OneErg,
          treeJ,
          hRent,
          Colls.fromItems(nftTok),
          Map(
            R4 -> ByteArrayConstant(ownerTree.root),
            R5 -> ByteArrayConstant(heir2Tree.root),
            R6 -> IntArrayConstant(Array(0, 1, 0, hRent, 0)), // illegal heartbeat bump!
            R7 -> ByteArrayConstant(Array.emptyByteArray)
          )
        )
        verifySpend(activeBox, IndexedSeq(evilRentCand), hRent, ContextExtension.empty).map(_._1).getOrElse(false) shouldBe false

        // Valid Permissionless Storage-Rent Refresh preserves exact lastCheckInHeight!
        val goodRentCand = new ErgoBoxCandidate(
          5_000L * OneErg,
          treeJ,
          hRent,
          Colls.fromItems(nftTok),
          Map(
            R4 -> ByteArrayConstant(ownerTree.root),
            R5 -> ByteArrayConstant(heir2Tree.root),
            R6 -> IntArrayConstant(Array(0, 1, 0, hCheckIn, 0)), // preserved!
            R7 -> ByteArrayConstant(Array.emptyByteArray)
          )
        )
        val (rentOk, rentCost, _) = verifySpend(activeBox, IndexedSeq(goodRentCand), hRent, ContextExtension.empty).get
        rentOk shouldBe true

        // 4) Heir2 Initiates Claim AFTER 1-year owner silence (enters 30-day grace veto window!)
        val hClaim    = hCheckIn + inactivityTimeout + 5
        val hUnlock   = hClaim + gracePeriod
        val finalOuts = IndexedSeq(new ErgoBoxCandidate(5_000L * OneErg, heirDest, hUnlock))
        val finalDig  = WotsPlus.outputsDigest(finalOuts)
        val claimCand = new ErgoBoxCandidate(
          5_000L * OneErg,
          treeJ,
          hClaim,
          Colls.fromItems(nftTok),
          Map(
            R4 -> ByteArrayConstant(ownerTree.root),
            R5 -> ByteArrayConstant(heir2Tree.root),
            R6 -> IntArrayConstant(Array(1, 1, 1, hCheckIn, hUnlock)),
            R7 -> ByteArrayConstant(finalDig)
          )
        )
        val claimSig = heir2Tree.signOutputs(0, WotsPlus.heirClaimDigest(vaultNft, 0, finalDig))
        val claimExt = ContextExtension(
          Map(
            0.toByte -> ByteArrayConstant(claimSig.rAndSig),
            1.toByte -> ByteArrayConstant(claimSig.authPathFlat),
            2.toByte -> ByteArrayConstant(Array(1.toByte, 0.toByte))
          )
        )
        val (claimOk, claimCost, _) = verifySpend(activeBox, IndexedSeq(claimCand), hClaim, claimExt).get
        claimOk shouldBe true
        val pendingClaimBox = claimCand.toBox(DummyTxId, 0.toShort)

        // 5) NEGATIVE 3: Heir2 tries to finalize BEFORE 30-day grace window ends -> REJECTED!
        verifySpend(pendingClaimBox, finalOuts, hUnlock - 1, ContextExtension.empty).map(_._1).getOrElse(false) shouldBe false

        // 6) Scenario A: Owner returns during 30-day grace window & INSTANTLY VETOES claim in 1 block!
        val hVeto = hClaim + 100
        val vetoCand = new ErgoBoxCandidate(
          5_000L * OneErg,
          treeJ,
          hVeto,
          Colls.fromItems(nftTok),
          Map(
            R4 -> ByteArrayConstant(ownerTree.root),
            R5 -> ByteArrayConstant(heir2Tree.root),
            R6 -> IntArrayConstant(Array(0, 2, 1, hVeto, 0)), // status back to 0, fresh heartbeat!
            R7 -> ByteArrayConstant(Array.emptyByteArray)
          )
        )
        val vetoSig = ownerTree.signOutputs(1, WotsPlus.outputsDigest(IndexedSeq(vetoCand)))
        val vetoExt = ContextExtension(
          Map(
            0.toByte -> ByteArrayConstant(vetoSig.rAndSig),
            1.toByte -> ByteArrayConstant(vetoSig.authPathFlat),
            2.toByte -> ByteArrayConstant(Array(0.toByte, 0.toByte))
          )
        )
        val (vetoOk, vetoCost, _) = verifySpend(pendingClaimBox, IndexedSeq(vetoCand), hVeto, vetoExt).get
        vetoOk shouldBe true

        // 7) Scenario B: Owner stays silent -> after 30-day grace window, ANYONE finalizes with ZERO signatures!
        // First prove tampered destination fails:
        val thiefOuts = IndexedSeq(new ErgoBoxCandidate(5_000L * OneErg, p2pkTree(), hUnlock))
        verifySpend(pendingClaimBox, thiefOuts, hUnlock, ContextExtension.empty).map(_._1).getOrElse(false) shouldBe false

        val (finOk, finCost, finPf) = verifySpend(pendingClaimBox, finalOuts, hUnlock, ContextExtension.empty).get
        finOk shouldBe true
        finPf shouldBe 0

        println(
          f"[Inheritance Vault | ${tier.name}%-6s] ErgoTree=${bytesJ.length}%4d B | Heartbeat=$hbCost%5d (${hbCost / 10000.0}%.2f%%, ext=${extBytes(hbExt)}%4d B) | HeirClaim=$claimCost%5d | OwnerVeto=$vetoCost%5d | HeirFinalize=$finCost%3d (0B ext!) | RentRefresh=$rentCost%3d"
        )
      }
    }
}
