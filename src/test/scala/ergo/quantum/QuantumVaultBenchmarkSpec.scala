package ergo.quantum

import org.ergoplatform.ErgoBox.{AdditionalRegisters, R4, R5, R6, R7, R8, R9, TokenId}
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

import scala.collection.mutable.ArrayBuffer
import scala.util.{Failure, Success, Try}

/**
  * Comprehensive Sigma v6 (sigma-state 6.0.3, treeVersion = 3) compilation, proving,
  * verification, JIT/block-cost benchmarking, storage-rent refresh, and adversarial
  * security test suite across all four Zero-Fork Post-Quantum Ergo Vault families
  * and all three randomized WOTS+ security tiers (L1-128, L3-192, L5-256).
  */
class QuantumVaultBenchmarkSpec extends AnyFlatSpec with Matchers {

  private val CostLimit: Long         = 1_000_000L
  private val TreeDepth: Int          = 10 // 1,024 one-time keys per XMSS tree
  private val OneErg: Long            = 1_000_000_000L
  private val VaultInitialErg: Long   = 100L * OneErg
  private val AntiGriefBond: Long     = 10L * OneErg
  private val LegacyTopUpNano: Long   = 100_000_000L // historical removed top-up test amount
  private val RentRefreshAge: Int     = QuantumVaultContracts.DefaultStorageRentAge
  private val CommitMinDelay: Int     = 10
  private val CommitRevealWindow: Int = 50
  private val HybridTimelock: Int     = 720

  private val DummyTxId: ModifierId  = bytesToId(WotsPlus.randomBytes(32, 999L))
  private val VaultNftA: Array[Byte] = WotsPlus.randomBytes(32, 101L)
  private val VaultNftB: Array[Byte] = WotsPlus.randomBytes(32, 202L)
  private val VaultNftC: Array[Byte] = WotsPlus.randomBytes(32, 303L)
  private val VaultNftD: Array[Byte] = WotsPlus.randomBytes(32, 404L)
  private val VaultNftE: Array[Byte] = WotsPlus.randomBytes(32, 505L)
  private val FakeNftE: Array[Byte]  = WotsPlus.randomBytes(32, 506L)

  private val HotOwnerSecret: DLogProverInput  = DLogProverInput(new java.math.BigInteger("1010101010101010101010101010101010101010101010101010101010101011", 16))
  private val AttackerSecret: DLogProverInput  = DLogProverInput(new java.math.BigInteger("2020202020202020202020202020202020202020202020202020202020202022", 16))
  private val RecipientSecret: DLogProverInput = DLogProverInput(new java.math.BigInteger("3030303030303030303030303030303030303030303030303030303030303033", 16))
  private val ShelterSecret: DLogProverInput   = DLogProverInput(new java.math.BigInteger("4040404040404040404040404040404040404040404040404040404040404044", 16))

  private val RecipientTree: ErgoTree =
    ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion), RecipientSecret.publicImage)
  private val AttackerTree: ErgoTree =
    ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion), AttackerSecret.publicImage)
  private val ShelterTree: ErgoTree =
    ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion), ShelterSecret.publicImage)

  case class BenchmarkRow(
      vault: String,
      operation: String,
      ergoTreeBytes: Int,
      witnessExtBytes: Int,
      proofBytes: Int,
      verifyBlockCost: Long
  )
  private val benchmarks = ArrayBuffer.empty[BenchmarkRow]

  private def tokenPair(nftId: Array[Byte]): (TokenId, Long) =
    (Digest32Coll @@ nftId.toColl, 1L)

  private def makePreHeader(height: Int): CPreHeader =
    CPreHeader(
      version = 3.toByte,
      parentId = WotsPlus.randomBytes(32, height.toLong).toColl,
      timestamp = 1764200000000L + height.toLong * 120_000L,
      nBits = 19857408L,
      height = height,
      minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
      votes = Array[Byte](0, 0, 0).toColl
    )

  private def makeContext(
      height: Int,
      inputBox: ErgoBox,
      tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput],
      ext: ContextExtension = ContextExtension.empty
  ): ErgoLikeContext =
    new ErgoLikeContext(
      lastBlockUtxoRoot = AvlTreeData.dummy,
      headers = Colls.emptyColl[Header],
      preHeader = makePreHeader(height),
      dataBoxes = IndexedSeq.empty,
      boxesToSpend = IndexedSeq(inputBox),
      spendingTransaction = tx,
      selfIndex = 0,
      extension = ext,
      validationSettings = ValidationRules.currentSettings,
      costLimit = CostLimit,
      initCost = 0L,
      activatedScriptVersion = VersionContext.V6SoftForkVersion
    )

  private def serializedExtBytes(ext: ContextExtension): Int = {
    val w = SigmaSerializer.startWriter()
    ContextExtension.serializer.serialize(ext, w)
    w.toBytes.length
  }

  private def proveAndVerify(
      inputBox: ErgoBox,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      ext: ContextExtension = ContextExtension.empty,
      secrets: Seq[DLogProverInput] = Seq.empty
  ): Try[(Boolean, Long, Int)] = {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val unsignedTx = new UnsignedErgoLikeTransaction(
        inputs = IndexedSeq(new UnsignedInput(inputBox.id, ext)),
        dataInputs = IndexedSeq.empty,
        outputCandidates = outputs
      )
      val ctx      = makeContext(height, inputBox, unsignedTx, ext)
      val prover   = new SigmaPropProver(secrets)
      val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }

      prover.prove(inputBox.ergoTree, ctx, unsignedTx.messageToSign).flatMap { proverRes =>
        val pr        = ProverResult(proverRes.proof, ext)
        val signedTx  = unsignedTx.toSigned(IndexedSeq(pr))
        val verifyCtx = makeContext(height, inputBox, signedTx, ext)
        verifier
          .verify(inputBox.ergoTree, verifyCtx, pr, signedTx.messageToSign)
          .map { case (ok, verifyCost) =>
            (ok, verifyCost, proverRes.proof.length)
          }
      }
    }
  }

  /**
    * Prove and verify a multi-input transaction (e.g., Vault E Guard Sign + NFT-Gated Treasury Lock Box),
    * verifying EVERY input box's ErgoTree independently on the real Sigma v6 JVM verifier.
    */
  private def proveAndVerifyMulti(
      inputBoxes: IndexedSeq[ErgoBox],
      exts: IndexedSeq[ContextExtension],
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      secrets: Seq[DLogProverInput] = Seq.empty
  ): Try[(Boolean, IndexedSeq[Long], Long)] = {
    require(inputBoxes.length == exts.length)
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val unsignedInputs = inputBoxes.zip(exts).map { case (b, e) => new UnsignedInput(b.id, e) }
      val unsignedTx     = new UnsignedErgoLikeTransaction(unsignedInputs, IndexedSeq.empty, outputs)
      val prover         = new SigmaPropProver(secrets)
      val verifier       = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }

      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput], idx: Int) =
        new ErgoLikeContext(
          lastBlockUtxoRoot = AvlTreeData.dummy,
          headers = Colls.emptyColl[Header],
          preHeader = makePreHeader(height),
          dataBoxes = IndexedSeq.empty,
          boxesToSpend = inputBoxes,
          spendingTransaction = tx,
          selfIndex = idx,
          extension = exts(idx),
          validationSettings = ValidationRules.currentSettings,
          costLimit = CostLimit,
          initCost = 0L,
          activatedScriptVersion = VersionContext.V6SoftForkVersion
        )

      Try {
        val proverResults = inputBoxes.indices.map { i =>
          val pr = prover.prove(inputBoxes(i).ergoTree, ctxFor(unsignedTx, i), unsignedTx.messageToSign).get
          ProverResult(pr.proof, exts(i))
        }
        val signedTx = unsignedTx.toSigned(proverResults)
        val results = inputBoxes.indices.map { i =>
          verifier.verify(inputBoxes(i).ergoTree, ctxFor(signedTx, i), proverResults(i), signedTx.messageToSign).get
        }
        val allOk = results.forall(_._1)
        val costs = results.map(_._2)
        (allOk, costs, costs.sum)
      }
    }
  }

  private def assertRejected(res: Try[(Boolean, Long, Int)], label: String): Unit = {
    res match {
      case Success((true, cost, _)) =>
        fail(s"SECURITY FAILURE [$label]: adversarial transaction unexpectedly verified true (cost=$cost)!")
      case Success((false, _, _)) => ()
      case Failure(_)             => ()
    }
  }

  // =================================================================================================
  // 0. MULTI-TIER RANDOMIZED WOTS+ / XMSS CRYPTO SANITY
  // =================================================================================================
  "WotsPlus multi-tier engine" should "verify randomized signatures across L1-128, L3-192, and L5-256 and reject tampering" in {
    WotsPlus.AllTiers.foreach { tier =>
      val seed = WotsPlus.randomBytes(32, 42L + tier.hashLen)
      val tree = WotsPlus.buildXmssTree(tier, depth = TreeDepth, masterSeed = seed, vaultNftId = VaultNftB, signerSlot = 0.toByte)
      tree.numLeaves shouldBe 1024
      tree.root.length shouldBe tier.hashLen

      val outsDig = Blake2b256.hash(s"outs-${tier.name}".getBytes("UTF-8"))
      val bundle  = tree.signOutputs(leafIndex = 7, outsDigest = outsDig)
      bundle.randomizerR.length shouldBe tier.hashLen
      bundle.sigFlat.length shouldBe tier.sigBytesLen
      bundle.authPathFlat.length shouldBe TreeDepth * tier.hashLen

      WotsPlus.verifyOffchain(tier, VaultNftB, 0.toByte, 7, tree.root, TreeDepth, outsDig, bundle) shouldBe true

      // 1-bit flip in outputs digest fails
      val badDig = outsDig.clone()
      badDig(0) = (badDig(0) ^ 0x01).toByte
      WotsPlus.verifyOffchain(tier, VaultNftB, 0.toByte, 7, tree.root, TreeDepth, badDig, bundle) shouldBe false

      // 1-bit flip in randomizer R fails
      val badR = bundle.randomizerR.clone()
      badR(0) = (badR(0) ^ 0x01).toByte
      WotsPlus.verifyOffchain(tier, VaultNftB, 0.toByte, 7, tree.root, TreeDepth, outsDig, bundle.copy(randomizerR = badR)) shouldBe false

      // Wrong signer slot fails (cross-guardian domain separation)
      WotsPlus.verifyOffchain(tier, VaultNftB, 1.toByte, 7, tree.root, TreeDepth, outsDig, bundle) shouldBe false

      // Wrong leaf index fails
      WotsPlus.verifyOffchain(tier, VaultNftB, 0.toByte, 8, tree.root, TreeDepth, outsDig, bundle) shouldBe false
    }
  }

  // =================================================================================================
  // 1. VAULT A: Consensus-Height Commit-Reveal + Anti-Grief Bond + Storage-Rent Refresh
  // =================================================================================================
  "Commit-Reveal Vault (Consensus-Height Guy Fawkes)" should "compile, run all transitions, enforce storage-rent refresh, and defeat attacks" in {
    val env                   = QuantumVaultContracts.commitRevealEnv(VaultNftA, CommitMinDelay, CommitRevealWindow, AntiGriefBond)
    val (vaultTree, rawBytes) = QuantumVaultContracts.compileV6(QuantumVaultContracts.CommitRevealVaultScript, env)
    rawBytes.length should be < 4096

    val secretS0    = WotsPlus.randomBytes(32, 1001L)
    val secretHash0 = Blake2b256.hash(secretS0)
    val secretS1    = WotsPlus.randomBytes(32, 1002L)
    val secretHash1 = Blake2b256.hash(secretS1)

    def makeBoxA(erg: Long, sHash: Array[Byte], st: Int, commit: Array[Byte], revAfter: Int, nonce: Int, preBond: Long, h: Int): ErgoBox =
      new ErgoBox(
        erg,
        vaultTree,
        Colls.fromItems(tokenPair(VaultNftA)),
        Map(R4 -> ByteArrayConstant(sHash), R5 -> IntConstant(st), R6 -> ByteArrayConstant(commit), R7 -> IntConstant(revAfter), R8 -> IntConstant(nonce), R9 -> LongConstant(preBond)),
        DummyTxId,
        0.toShort,
        h
      )

    def makeCandA(erg: Long, sHash: Array[Byte], st: Int, commit: Array[Byte], revAfter: Int, nonce: Int, preBond: Long, h: Int): ErgoBoxCandidate =
      new ErgoBoxCandidate(
        erg,
        vaultTree,
        h,
        Colls.fromItems(tokenPair(VaultNftA)),
        Map(R4 -> ByteArrayConstant(sHash), R5 -> IntConstant(st), R6 -> ByteArrayConstant(commit), R7 -> IntConstant(revAfter), R8 -> IntConstant(nonce), R9 -> LongConstant(preBond))
      )

    val h0      = 1_000_000
    val idleBox = makeBoxA(VaultInitialErg, secretHash0, 0, Array.emptyByteArray, 0, 0, 0L, h0)

    // Storage-rent refresh (after 3 years) & anti-backdating test
    val hOld        = h0 + RentRefreshAge
    val refreshOk   = makeCandA(VaultInitialErg, secretHash0, 0, Array.emptyByteArray, 0, 0, 0L, hOld)
    val refRes      = proveAndVerify(idleBox, IndexedSeq(refreshOk), hOld)
    refRes.isSuccess shouldBe true
    refRes.get._1 shouldBe true
    // Backdated creationHeight on refresh must be rejected
    val backdatedRef = makeCandA(VaultInitialErg, secretHash0, 0, Array.emptyByteArray, 0, 0, 0L, hOld - 6)
    assertRejected(proveAndVerify(idleBox, IndexedSeq(backdatedRef), hOld), "Vault A backdated refresh creationHeight")
    // Spam refresh before 3 years without topUp must be rejected
    val spamRef = makeCandA(VaultInitialErg, secretHash0, 0, Array.emptyByteArray, 0, 0, 0L, h0 + 10)
    assertRejected(proveAndVerify(idleBox, IndexedSeq(spamRef), h0 + 10), "Vault A premature spam refresh")

    // Happy Path: Idle -> Armed -> Partial Reveal
    val hReveal      = h0 + CommitMinDelay + 2
    val nextIdle     = makeCandA(80L * OneErg, secretHash1, 0, Array.emptyByteArray, 0, 1, 0L, hReveal)
    val payout       = new ErgoBoxCandidate(20L * OneErg, RecipientTree, hReveal)
    val bondBack     = new ErgoBoxCandidate(AntiGriefBond, RecipientTree, hReveal)
    val revealOuts   = IndexedSeq(nextIdle, payout, bondBack)
    val commitDigest = WotsPlus.commitRevealDigest(secretS0, VaultNftA, 0, WotsPlus.outputsDigest(revealOuts))

    val armedCand = makeCandA(VaultInitialErg + AntiGriefBond, secretHash0, 1, commitDigest, h0 + CommitMinDelay, 0, VaultInitialErg, h0)
    val armRes    = proveAndVerify(idleBox, IndexedSeq(armedCand), h0)
    armRes.isSuccess shouldBe true
    armRes.get._1 shouldBe true
    benchmarks += BenchmarkRow("Commit-Reveal Vault", "Tx1: Arm (Idle -> Armed)", rawBytes.length, 0, armRes.get._3, armRes.get._2)

    // Attacks: backdated delay & missing bond
    assertRejected(proveAndVerify(idleBox, IndexedSeq(makeCandA(VaultInitialErg + AntiGriefBond, secretHash0, 1, commitDigest, h0 + CommitMinDelay - 1, 0, VaultInitialErg, h0)), h0), "Vault A backdated delay")
    assertRejected(proveAndVerify(idleBox, IndexedSeq(makeCandA(VaultInitialErg, secretHash0, 1, commitDigest, h0 + CommitMinDelay, 0, VaultInitialErg, h0)), h0), "Vault A missing anti-grief bond")

    val armedBox  = armedCand.toBox(DummyTxId, 0.toShort)
    val revealExt = ContextExtension(Map(0.toByte -> ByteArrayConstant(secretS0), 1.toByte -> ByteConstant(0.toByte)))
    val revRes    = proveAndVerify(armedBox, revealOuts, hReveal, revealExt)
    revRes.isSuccess shouldBe true
    revRes.get._1 shouldBe true
    benchmarks += BenchmarkRow("Commit-Reveal Vault", "Tx2: Reveal & Partial Spend", rawBytes.length, serializedExtBytes(revealExt), revRes.get._3, revRes.get._2)

    // Attacks: premature reveal, mempool hijack, secret reuse
    assertRejected(proveAndVerify(armedBox, revealOuts, h0 + CommitMinDelay - 1, revealExt), "Vault A premature reveal")
    assertRejected(proveAndVerify(armedBox, IndexedSeq(nextIdle, new ErgoBoxCandidate(20L * OneErg, AttackerTree, hReveal), bondBack), hReveal, revealExt), "Vault A mempool hijack")

    val reusedIdle   = makeCandA(80L * OneErg, secretHash0, 0, Array.emptyByteArray, 0, 1, 0L, hReveal)
    val reusedOuts   = IndexedSeq(reusedIdle, payout, bondBack)
    val armedBadBox  = makeBoxA(VaultInitialErg + AntiGriefBond, secretHash0, 1, WotsPlus.commitRevealDigest(secretS0, VaultNftA, 0, WotsPlus.outputsDigest(reusedOuts)), h0 + CommitMinDelay, 0, VaultInitialErg, h0)
    assertRejected(proveAndVerify(armedBadBox, reusedOuts, hReveal, revealExt), "Vault A secret reuse")

    // Defense: Timeout slash captures griefer's 10 ERG bond
    val hSlash      = h0 + CommitMinDelay + CommitRevealWindow + 10
    val slashedCand = makeCandA(VaultInitialErg + AntiGriefBond, secretHash0, 0, Array.emptyByteArray, 0, 1, 0L, hSlash)
    val end = hSlash - 10
    proveAndVerify(armedBox, revealOuts, end - 1, revealExt).get._1 shouldBe true
    assertRejected(proveAndVerify(armedBox, revealOuts, end, revealExt), "Reveal window closed")
    for (h <- Seq(end, hSlash - 1)) {
      val idle = makeCandA(VaultInitialErg + AntiGriefBond, secretHash0, 0, Array.emptyByteArray, 0, 1, 0L, h)
      assertRejected(proveAndVerify(armedBox, IndexedSeq(idle), h), "Reorganization buffer")
    }
    val slashRes    = proveAndVerify(armedBox, IndexedSeq(slashedCand), hSlash)
    slashRes.isSuccess shouldBe true
    slashRes.get._1 shouldBe true
    benchmarks += BenchmarkRow("Commit-Reveal Vault", "Tx3: Timeout Slash Bond", rawBytes.length, 0, slashRes.get._3, slashRes.get._2)
  }

  // =================================================================================================
  // 2. VAULT B: Stateful Randomized WOTS+ / XMSS across ALL THREE Security Tiers (L1, L3, L5)
  // =================================================================================================
  "Single-Device Hash Vault (Stateful WOTS+ / XMSS)" should "benchmark L1-128, L3-192, and L5-256 on Sigma v6 and defeat all attacks" in {
    WotsPlus.AllTiers.foreach { tier =>
      val env                   = QuantumVaultContracts.wotsEnv(VaultNftB, TreeDepth)
      val (vaultTree, rawBytes) = QuantumVaultContracts.compileV6(QuantumVaultContracts.statefulWotsVaultScript(tier), env)
      rawBytes.length should be < 4096

      val xmss = WotsPlus.buildXmssTree(tier, TreeDepth, WotsPlus.randomBytes(32, 7000L + tier.hashLen), VaultNftB, 0.toByte)

      def makeBoxB(erg: Long, leafIdx: Int, root: Array[Byte], h: Int): ErgoBox =
        new ErgoBox(erg, vaultTree, Colls.fromItems(tokenPair(VaultNftB)), Map(R4 -> IntConstant(leafIdx), R5 -> ByteArrayConstant(root)), DummyTxId, 0.toShort, h)

      def makeCandB(erg: Long, leafIdx: Int, root: Array[Byte], h: Int): ErgoBoxCandidate =
        new ErgoBoxCandidate(erg, vaultTree, h, Colls.fromItems(tokenPair(VaultNftB)), Map(R4 -> IntConstant(leafIdx), R5 -> ByteArrayConstant(root)))

      val h0        = 1_000_000
      val vaultBox0 = makeBoxB(VaultInitialErg, 0, xmss.root, h0)

      // Any-height permissionless +0.10 ERG top-up MUST be rejected (V1 mempool OTS race defense!)
      val topUpCand = makeCandB(VaultInitialErg + LegacyTopUpNano, 0, xmss.root, h0 + 1)
      assertRejected(proveAndVerify(vaultBox0, IndexedSeq(topUpCand), h0 + 1), s"Vault B ${tier.name} V1 any-height top-up race")

      // Solo 3-year storage-rent refresh at +788,400 blocks (zero key burned, zero WOTS+ cost!)
      val rentCand = makeCandB(VaultInitialErg, 0, xmss.root, h0 + RentRefreshAge)
      val rentRes  = proveAndVerify(vaultBox0, IndexedSeq(rentCand), h0 + RentRefreshAge)
      rentRes.isSuccess shouldBe true
      rentRes.get._1 shouldBe true
      if (tier == WotsPlus.L5_256) {
        benchmarks += BenchmarkRow(s"Single-Device Hash (${tier.name})", "Solo 3-Yr Rent Refresh (0B)", rawBytes.length, 0, rentRes.get._3, rentRes.get._2)
      }
      // Reject backdated creationHeight on refresh
      assertRejected(proveAndVerify(vaultBox0, IndexedSeq(makeCandB(VaultInitialErg, 0, xmss.root, h0 + RentRefreshAge - 6)), h0 + RentRefreshAge), s"Vault B ${tier.name} backdated refresh")
      // Reject spam refresh without topUp before 3 years
      assertRejected(proveAndVerify(vaultBox0, IndexedSeq(makeCandB(VaultInitialErg, 0, xmss.root, h0 + 10)), h0 + 10), s"Vault B ${tier.name} spam refresh")

      // 1-Tx Atomic Partial Spend (leaf 0 -> 1)
      val nextVault1 = makeCandB(75L * OneErg, 1, xmss.root, h0)
      val payout1    = new ErgoBoxCandidate(25L * OneErg, RecipientTree, h0)
      val outs1      = IndexedSeq(nextVault1, payout1)
      val b0         = xmss.signOutputs(0, WotsPlus.outputsDigest(outs1))
      val ext0       = ContextExtension(Map(0.toByte -> ByteArrayConstant(b0.rAndSig), 1.toByte -> ByteArrayConstant(b0.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))

      val spend0Res = proveAndVerify(vaultBox0, outs1, h0, ext0)
      spend0Res.isSuccess shouldBe true
      spend0Res.get._1 shouldBe true
      benchmarks += BenchmarkRow(s"Single-Device Hash (${tier.name})", "1-Tx Partial Spend (leaf 0->1)", rawBytes.length, serializedExtBytes(ext0), spend0Res.get._3, spend0Res.get._2)

      // Consecutive spend (leaf 1 -> 2)
      val vaultBox1  = nextVault1.toBox(DummyTxId, 0.toShort)
      val nextVault2 = makeCandB(50L * OneErg, 2, xmss.root, h0 + 1)
      val outs2      = IndexedSeq(nextVault2, new ErgoBoxCandidate(25L * OneErg, RecipientTree, h0 + 1))
      val b1         = xmss.signOutputs(1, WotsPlus.outputsDigest(outs2))
      val ext1       = ContextExtension(Map(0.toByte -> ByteArrayConstant(b1.rAndSig), 1.toByte -> ByteArrayConstant(b1.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))
      proveAndVerify(vaultBox1, outs2, h0 + 1, ext1).get._1 shouldBe true

      // Adversarial battery per tier
      // 1) Recipient hijack & 1-nanoERG skim
      assertRejected(proveAndVerify(vaultBox0, IndexedSeq(nextVault1, new ErgoBoxCandidate(25L * OneErg, AttackerTree, h0)), h0, ext0), s"Vault B ${tier.name} recipient hijack")
      assertRejected(proveAndVerify(vaultBox0, IndexedSeq(makeCandB(75L * OneErg - 1L, 1, xmss.root, h0), new ErgoBoxCandidate(25L * OneErg + 1L, RecipientTree, h0)), h0, ext0), s"Vault B ${tier.name} 1-nanoERG skim")

      // 2) Leaf-index reuse (R4 kept at 0)
      val reusedOuts = IndexedSeq(makeCandB(75L * OneErg, 0, xmss.root, h0), payout1)
      val bReused    = xmss.signOutputs(0, WotsPlus.outputsDigest(reusedOuts))
      val extReused  = ContextExtension(Map(0.toByte -> ByteArrayConstant(bReused.rAndSig), 1.toByte -> ByteArrayConstant(bReused.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))
      assertRejected(proveAndVerify(vaultBox0, reusedOuts, h0, extReused), s"Vault B ${tier.name} leaf reuse")

      // 3) 1-bit flip in randomizer R & 1-bit flip in WOTS+ chain
      val badRAndSig = b0.rAndSig.clone()
      badRAndSig(0) = (badRAndSig(0) ^ 0x01).toByte
      assertRejected(proveAndVerify(vaultBox0, outs1, h0, ContextExtension(Map(0.toByte -> ByteArrayConstant(badRAndSig), 1.toByte -> ByteArrayConstant(b0.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))), s"Vault B ${tier.name} randomizer flip")

      val badSig = b0.rAndSig.clone()
      badSig(tier.hashLen + 40) = (badSig(tier.hashLen + 40) ^ 0x01).toByte
      assertRejected(proveAndVerify(vaultBox0, outs1, h0, ContextExtension(Map(0.toByte -> ByteArrayConstant(badSig), 1.toByte -> ByteArrayConstant(b0.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))), s"Vault B ${tier.name} sig flip")

      // 4) Forged Merkle path
      val badPath = b0.authPathFlat.clone()
      badPath(0) = (badPath(0) ^ 0x80).toByte
      assertRejected(proveAndVerify(vaultBox0, outs1, h0, ContextExtension(Map(0.toByte -> ByteArrayConstant(b0.rAndSig), 1.toByte -> ByteArrayConstant(badPath), 2.toByte -> ByteConstant(0.toByte)))), s"Vault B ${tier.name} forged Merkle path")

      // 5) Last-leaf anti-bricking guard (leaf 1023 partial rejected; terminal accepted!)
      val lastIdx  = xmss.numLeaves - 1
      val lastBox  = makeBoxB(50L * OneErg, lastIdx, xmss.root, h0 + 5)
      val brickOut = IndexedSeq(makeCandB(25L * OneErg, lastIdx + 1, xmss.root, h0 + 5), payout1)
      val bBrick   = xmss.signOutputs(lastIdx, WotsPlus.outputsDigest(brickOut))
      val extBrick = ContextExtension(Map(0.toByte -> ByteArrayConstant(bBrick.rAndSig), 1.toByte -> ByteArrayConstant(bBrick.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))
      assertRejected(proveAndVerify(lastBox, brickOut, h0 + 5, extBrick), s"Vault B ${tier.name} last-leaf brick")

      val rotOuts = IndexedSeq(new ErgoBoxCandidate(50L * OneErg, ShelterTree, h0 + 5, Colls.fromItems(tokenPair(VaultNftB))))
      val bRot    = xmss.signOutputs(lastIdx, WotsPlus.outputsDigest(rotOuts))
      val extRot  = ContextExtension(Map(0.toByte -> ByteArrayConstant(bRot.rAndSig), 1.toByte -> ByteArrayConstant(bRot.authPathFlat), 2.toByte -> ByteConstant(1.toByte)))
      proveAndVerify(lastBox, rotOuts, h0 + 5, extRot).get._1 shouldBe true

      // 6) 10-spend cost variance sweep on each tier
      val costs = (0 until 10).map { k =>
        val o   = IndexedSeq(makeCandB(VaultInitialErg - OneErg - k.toLong, 1, xmss.root, h0 + k), new ErgoBoxCandidate(OneErg + k.toLong, RecipientTree, h0 + k))
        val bk  = xmss.signOutputs(0, WotsPlus.outputsDigest(o))
        val exk = ContextExtension(Map(0.toByte -> ByteArrayConstant(bk.rAndSig), 1.toByte -> ByteArrayConstant(bk.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))
        val r   = proveAndVerify(vaultBox0, o, h0 + k, exk)
        r.isSuccess shouldBe true
        r.get._1 shouldBe true
        r.get._2
      }
      benchmarks += BenchmarkRow(s"Single-Device Hash (${tier.name})", s"10-Spend Peak (min=${costs.min})", rawBytes.length, serializedExtBytes(ext0), 0, costs.max)
    }
  }

  // =================================================================================================
  // 3. VAULT C: Timelocked proveDlog + Instant PQ WOTS+ Veto Hybrid Vault
  // =================================================================================================
  "Hybrid Escape Vault (Timelock + Instant PQ Veto)" should "support zero-PQ-cost everyday UX and rescue funds into Single-Device Hash Vault on live secp256k1 break" in {
    val tier                  = WotsPlus.L5_256
    val env                   = QuantumVaultContracts.hybridVaultEnv(VaultNftC, TreeDepth, HybridTimelock)
    val (vaultTree, rawBytes) = QuantumVaultContracts.compileV6(QuantumVaultContracts.hybridTimelockVetoVaultScript(tier), env)
    rawBytes.length should be < 4096

    val xmss    = WotsPlus.buildXmssTree(tier, TreeDepth, WotsPlus.randomBytes(32, 8888L), VaultNftC, 0.toByte)
    val hotPkGE = CGroupElement(HotOwnerSecret.publicImage.value)

    def makeBoxC(erg: Long, hotPk: CGroupElement, st: Int, leafIdx: Int, root: Array[Byte], unlockH: Int, pendingDig: Array[Byte], h: Int): ErgoBox =
      new ErgoBox(
        erg,
        vaultTree,
        Colls.fromItems(tokenPair(VaultNftC)),
        Map(R4 -> GroupElementConstant(hotPk), R5 -> IntConstant(st), R6 -> IntConstant(leafIdx), R7 -> ByteArrayConstant(root), R8 -> IntConstant(unlockH), R9 -> ByteArrayConstant(pendingDig)),
        DummyTxId,
        0.toShort,
        h
      )

    def makeCandC(erg: Long, hotPk: CGroupElement, st: Int, leafIdx: Int, root: Array[Byte], unlockH: Int, pendingDig: Array[Byte], h: Int): ErgoBoxCandidate =
      new ErgoBoxCandidate(
        erg,
        vaultTree,
        h,
        Colls.fromItems(tokenPair(VaultNftC)),
        Map(R4 -> GroupElementConstant(hotPk), R5 -> IntConstant(st), R6 -> IntConstant(leafIdx), R7 -> ByteArrayConstant(root), R8 -> IntConstant(unlockH), R9 -> ByteArrayConstant(pendingDig))
      )

    val h0         = 1_000_000
    val restingBox = makeBoxC(VaultInitialErg, hotPkGE, 0, 0, xmss.root, 0, Array.emptyByteArray, h0)

    // Everyday Arm & Execute
    val hExec        = h0 + HybridTimelock
    val restAfterPay = makeCandC(80L * OneErg, hotPkGE, 0, 0, xmss.root, 0, Array.emptyByteArray, hExec)
    val normalOuts   = IndexedSeq(restAfterPay, new ErgoBoxCandidate(20L * OneErg, RecipientTree, hExec))
    val normalDigest = WotsPlus.outputsDigest(normalOuts)

    val armedCand = makeCandC(VaultInitialErg, hotPkGE, 1, 0, xmss.root, hExec, normalDigest, h0)
    val armRes    = proveAndVerify(restingBox, IndexedSeq(armedCand), h0, secrets = Seq(HotOwnerSecret))
    armRes.isSuccess shouldBe true
    armRes.get._1 shouldBe true
    benchmarks += BenchmarkRow("Hybrid Escape (L5-256)", "Normal Day: proveDlog Arm", rawBytes.length, 0, armRes.get._3, armRes.get._2)

    val armedBox = armedCand.toBox(DummyTxId, 0.toShort)

    // Attacks: skip timelock, premature execute, post-delay recipient swap, refresh while armed
    assertRejected(proveAndVerify(restingBox, IndexedSeq(new ErgoBoxCandidate(VaultInitialErg, AttackerTree, h0)), h0, secrets = Seq(HotOwnerSecret)), "Vault C skip timelock")
    assertRejected(proveAndVerify(armedBox, normalOuts, hExec - 1, secrets = Seq(HotOwnerSecret)), "Vault C premature execute")
    assertRejected(proveAndVerify(armedBox, IndexedSeq(restAfterPay, new ErgoBoxCandidate(20L * OneErg, AttackerTree, hExec)), hExec, secrets = Seq(HotOwnerSecret)), "Vault C swap recipient")
    assertRejected(proveAndVerify(armedBox, IndexedSeq(makeCandC(VaultInitialErg + LegacyTopUpNano, hotPkGE, 0, 0, xmss.root, 0, Array.emptyByteArray, h0 + 1)), h0 + 1), "Vault C refresh while armed")

    val execRes = proveAndVerify(armedBox, normalOuts, hExec, secrets = Seq(HotOwnerSecret))
    execRes.isSuccess shouldBe true
    execRes.get._1 shouldBe true
    benchmarks += BenchmarkRow("Hybrid Escape (L5-256)", "Normal Day: proveDlog Execute", rawBytes.length, 0, execRes.get._3, execRes.get._2)

    // Point-at-infinity attack on Branch 3 non-terminal key rotation
    val hEmergency = h0 + 5
    val infOuts    = IndexedSeq(makeCandC(VaultInitialErg, CGroupElement(CryptoConstants.dlogGroup.identity), 0, 1, xmss.root, 0, Array.emptyByteArray, hEmergency))
    val bInf       = xmss.signOutputs(0, WotsPlus.outputsDigest(infOuts))
    val infExt     = ContextExtension(Map(0.toByte -> ByteArrayConstant(bInf.rAndSig), 1.toByte -> ByteArrayConstant(bInf.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))
    assertRejected(proveAndVerify(armedBox, infOuts, hEmergency, infExt), "Vault C point-at-infinity hotPk")

    // HERO END-TO-END ESCAPE POD: Compromised Vault C -> Instant PQ WOTS+ Veto -> Pure Hash-Only Vault B -> Spend Vault B!
    val (pureVaultBTree, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.statefulWotsVaultScript(tier),
      QuantumVaultContracts.wotsEnv(VaultNftC, TreeDepth)
    )
    val shelterXmss = WotsPlus.buildXmssTree(tier, TreeDepth, WotsPlus.randomBytes(32, 9999L), VaultNftC, 0.toByte)
    val escapedCand = new ErgoBoxCandidate(
      VaultInitialErg,
      pureVaultBTree,
      hEmergency,
      Colls.fromItems(tokenPair(VaultNftC)),
      Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(shelterXmss.root))
    )
    val bEsc   = xmss.signOutputs(0, WotsPlus.outputsDigest(IndexedSeq(escapedCand)))
    val escExt = ContextExtension(Map(0.toByte -> ByteArrayConstant(bEsc.rAndSig), 1.toByte -> ByteArrayConstant(bEsc.authPathFlat), 2.toByte -> ByteConstant(1.toByte)))
    val escRes = proveAndVerify(armedBox, IndexedSeq(escapedCand), hEmergency, escExt)
    escRes.isSuccess shouldBe true
    escRes.get._1 shouldBe true
    benchmarks += BenchmarkRow("Hybrid Escape (L5-256)", "EMERGENCY: Instant PQ Escape", rawBytes.length, serializedExtBytes(escExt), escRes.get._3, escRes.get._2)

    // Spend directly from the rescued Vault B using pure WOTS+
    val escapedBox  = escapedCand.toBox(DummyTxId, 0.toShort)
    val postVault   = new ErgoBoxCandidate(90L * OneErg, pureVaultBTree, hEmergency + 1, Colls.fromItems(tokenPair(VaultNftC)), Map(R4 -> IntConstant(1), R5 -> ByteArrayConstant(shelterXmss.root)))
    val postOuts    = IndexedSeq(postVault, new ErgoBoxCandidate(10L * OneErg, RecipientTree, hEmergency + 1))
    val bPost       = shelterXmss.signOutputs(0, WotsPlus.outputsDigest(postOuts))
    val postExt     = ContextExtension(Map(0.toByte -> ByteArrayConstant(bPost.rAndSig), 1.toByte -> ByteArrayConstant(bPost.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))
    proveAndVerify(escapedBox, postOuts, hEmergency + 1, postExt).get._1 shouldBe true

    // Live verification of all 4 rows in docs/EVIDENCE-LOG.md Section 3.3 (Hybrid Escape Vault Size & Cost Matrix)
    val expectedMatrix = Seq(
      (WotsPlus.L1_128, 4,  1990, 2127, 2161, 890L, 937L, 11370L, 651),
      (WotsPlus.L1_128, 10, 1998, 2135, 2169, 890L, 937L, 11891L, 748),
      (WotsPlus.L5_256, 4,  1972, 2125, 2159, 890L, 937L, 20147L, 2316),
      (WotsPlus.L5_256, 10, 1980, 2133, 2167, 890L, 937L, 21197L, 2508)
    )
    expectedMatrix.foreach { case (mTier, mDepth, expTree, expRest, expArmed, expArm, expExec, expPqEsc, expPqExt) =>
      val mEnv = QuantumVaultContracts.hybridVaultEnv(VaultNftC, mDepth, HybridTimelock)
      val (mTree, mBytes) = QuantumVaultContracts.compileV6(QuantumVaultContracts.hybridTimelockVetoVaultScript(mTier), mEnv)
      val mXmss = WotsPlus.buildXmssTree(mTier, mDepth, WotsPlus.randomBytes(32, 8888L), VaultNftC, 0.toByte)
      val mRestBox = new ErgoBox(
        VaultInitialErg, mTree, Colls.fromItems(tokenPair(VaultNftC)),
        Map(R4 -> GroupElementConstant(hotPkGE), R5 -> IntConstant(0), R6 -> IntConstant(0), R7 -> ByteArrayConstant(mXmss.root), R8 -> IntConstant(0), R9 -> ByteArrayConstant(Array.emptyByteArray)),
        DummyTxId, 0.toShort, h0
      )
      val mRestAfter = new ErgoBoxCandidate(
        80L * OneErg, mTree, hExec, Colls.fromItems(tokenPair(VaultNftC)),
        Map(R4 -> GroupElementConstant(hotPkGE), R5 -> IntConstant(0), R6 -> IntConstant(0), R7 -> ByteArrayConstant(mXmss.root), R8 -> IntConstant(0), R9 -> ByteArrayConstant(Array.emptyByteArray))
      )
      val mNormOuts = IndexedSeq(mRestAfter, new ErgoBoxCandidate(20L * OneErg, RecipientTree, hExec))
      val mArmedCand = new ErgoBoxCandidate(
        VaultInitialErg, mTree, h0, Colls.fromItems(tokenPair(VaultNftC)),
        Map(R4 -> GroupElementConstant(hotPkGE), R5 -> IntConstant(1), R6 -> IntConstant(0), R7 -> ByteArrayConstant(mXmss.root), R8 -> IntConstant(hExec), R9 -> ByteArrayConstant(WotsPlus.outputsDigest(mNormOuts)))
      )
      val mArm = proveAndVerify(mRestBox, IndexedSeq(mArmedCand), h0, secrets = Seq(HotOwnerSecret))
      mArm.get._1 shouldBe true
      val mArmedBox = mArmedCand.toBox(DummyTxId, 0.toShort)
      val mExec = proveAndVerify(mArmedBox, mNormOuts, hExec, secrets = Seq(HotOwnerSecret))
      mExec.get._1 shouldBe true
      val (mPureTree, _) = QuantumVaultContracts.compileV6(QuantumVaultContracts.statefulWotsVaultScript(mTier), QuantumVaultContracts.wotsEnv(VaultNftC, mDepth))
      val mShelter = WotsPlus.buildXmssTree(mTier, mDepth, WotsPlus.randomBytes(32, 9999L), VaultNftC, 0.toByte)
      val mEscCand = new ErgoBoxCandidate(VaultInitialErg, mPureTree, hEmergency, Colls.fromItems(tokenPair(VaultNftC)), Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(mShelter.root)))
      val mSig = mXmss.signOutputs(0, WotsPlus.outputsDigest(IndexedSeq(mEscCand)))
      val mEscExt = ContextExtension(Map(0.toByte -> ByteArrayConstant(mSig.rAndSig), 1.toByte -> ByteArrayConstant(mSig.authPathFlat), 2.toByte -> ByteConstant(1.toByte)))
      val mEsc = proveAndVerify(mArmedBox, IndexedSeq(mEscCand), hEmergency, mEscExt)
      mEsc.get._1 shouldBe true
      mBytes.length shouldBe expTree
      mRestBox.bytes.length shouldBe expRest
      mArmedBox.bytes.length shouldBe expArmed
      mArm.get._2 shouldBe expArm
      mExec.get._2 shouldBe expExec
      mEsc.get._2 shouldBe expPqEsc
      serializedExtBytes(mEscExt) shouldBe expPqExt
    }
  }

  // =================================================================================================
  // 4. VAULT D: 2-of-3 Post-Quantum Threshold DAO / Bridge Treasury (L1-128 & L3-192)
  // =================================================================================================
  "Fixed 2-of-3 DAO Vault (PQ Threshold Treasury)" should "enforce distinct guardian signing, independent leaf counters, and defeat threshold attacks" in {
    Seq(WotsPlus.L1_128, WotsPlus.L3_192).foreach { tier =>
      val env                   = QuantumVaultContracts.wotsEnv(VaultNftD, TreeDepth)
      val (vaultTree, rawBytes) = QuantumVaultContracts.compileV6(QuantumVaultContracts.thresholdDaoVaultScript(tier), env)
      rawBytes.length should be < 4096

      val g0 = WotsPlus.buildXmssTree(tier, TreeDepth, WotsPlus.randomBytes(32, 1000L + tier.hashLen), VaultNftD, 0.toByte)
      val g1 = WotsPlus.buildXmssTree(tier, TreeDepth, WotsPlus.randomBytes(32, 2000L + tier.hashLen), VaultNftD, 1.toByte)
      val g2 = WotsPlus.buildXmssTree(tier, TreeDepth, WotsPlus.randomBytes(32, 3000L + tier.hashLen), VaultNftD, 2.toByte)
      val guardians = IndexedSeq(g0, g1, g2)
      val rootsColl = Colls.fromItems(g0.root.toColl, g1.root.toColl, g2.root.toColl)

      def makeBoxD(erg: Long, indices: Array[Int], h: Int): ErgoBox =
        new ErgoBox(
          erg,
          vaultTree,
          Colls.fromItems(tokenPair(VaultNftD)),
          Map(R4 -> CollectionConstant[SCollection[SByte.type]](rootsColl, SCollection.SByteArray), R5 -> IntArrayConstant(indices)),
          DummyTxId,
          0.toShort,
          h
        )

      def makeCandD(erg: Long, indices: Array[Int], h: Int): ErgoBoxCandidate =
        new ErgoBoxCandidate(
          erg,
          vaultTree,
          h,
          Colls.fromItems(tokenPair(VaultNftD)),
          Map(R4 -> CollectionConstant[SCollection[SByte.type]](rootsColl, SCollection.SByteArray), R5 -> IntArrayConstant(indices))
        )

      def signDao(gA: Int, idxA: Int, gB: Int, idxB: Int, isTerm: Byte, outs: IndexedSeq[ErgoBoxCandidate]): ContextExtension = {
        val dig = WotsPlus.outputsDigest(outs)
        val bA  = guardians(gA).signOutputs(idxA, dig)
        val bB  = guardians(gB).signOutputs(idxB, dig)
        ContextExtension(
          Map(
            0.toByte -> ByteArrayConstant(bA.packedAll),
            1.toByte -> ByteArrayConstant(bB.packedAll),
            2.toByte -> ByteArrayConstant(Array(gA.toByte, gB.toByte, isTerm))
          )
        )
      }

      val h0   = 1_000_000
      val box0 = makeBoxD(VaultInitialErg, Array(0, 0, 0), h0)

      // Any-height permissionless top-up MUST be rejected (V1 race defense), while 3-year solo rent refresh passes!
      val topUpCand = makeCandD(VaultInitialErg + LegacyTopUpNano, Array(0, 0, 0), h0 + 1)
      assertRejected(proveAndVerify(box0, IndexedSeq(topUpCand), h0 + 1), s"Vault D ${tier.name} V1 any-height top-up race")
      val rentCand = makeCandD(VaultInitialErg, Array(0, 0, 0), h0 + RentRefreshAge)
      proveAndVerify(box0, IndexedSeq(rentCand), h0 + RentRefreshAge).get._1 shouldBe true

      // --- Happy Path 1: Guardians (0, 2) disburse 20 ERG while Guardian 1 is offline -> [0,0,0] -> [1,0,1] ---
      val next1 = makeCandD(80L * OneErg, Array(1, 0, 1), h0)
      val outs1 = IndexedSeq(next1, new ErgoBoxCandidate(20L * OneErg, RecipientTree, h0))
      val ext1  = signDao(0, 0, 2, 0, 0.toByte, outs1)
      val res1  = proveAndVerify(box0, outs1, h0, ext1)
      res1.isSuccess shouldBe true
      res1.get._1 shouldBe true
      benchmarks += BenchmarkRow(s"Fixed 2-of-3 DAO (${tier.name})", "2-of-3 DAO Spend (G0+G2)", rawBytes.length, serializedExtBytes(ext1), res1.get._3, res1.get._2)

      // --- Happy Path 2: Guardians (1, 2) disburse 30 ERG while Guardian 0 is offline -> [1,0,1] -> [1,1,2] ---
      val box1  = next1.toBox(DummyTxId, 0.toShort)
      val next2 = makeCandD(50L * OneErg, Array(1, 1, 2), h0 + 1)
      val outs2 = IndexedSeq(next2, new ErgoBoxCandidate(30L * OneErg, RecipientTree, h0 + 1))
      val ext2  = signDao(1, 0, 2, 1, 0.toByte, outs2)
      val res2  = proveAndVerify(box1, outs2, h0 + 1, ext2)
      res2.isSuccess shouldBe true
      res2.get._1 shouldBe true

      // --- Happy Path 3: Terminal migration by Guardians (0, 1) ---
      val box2      = next2.toBox(DummyTxId, 0.toShort)
      val termOuts  = IndexedSeq(new ErgoBoxCandidate(50L * OneErg, ShelterTree, h0 + 2, Colls.fromItems(tokenPair(VaultNftD))))
      val extTerm   = signDao(0, 1, 1, 1, 1.toByte, termOuts)
      val termRes   = proveAndVerify(box2, termOuts, h0 + 2, extTerm)
      termRes.isSuccess shouldBe true
      termRes.get._1 shouldBe true

      // --- Adversarial DAO Attack Battery ---
      // Attack D1: Rogue Guardian 0 tries to double-count their own signature (gA = 0, gB = 0)!
      val dblOuts = IndexedSeq(makeCandD(80L * OneErg, Array(1, 0, 0), h0), new ErgoBoxCandidate(20L * OneErg, AttackerTree, h0))
      val dblDig  = WotsPlus.outputsDigest(dblOuts)
      val bG0     = g0.signOutputs(0, dblDig)
      val extDbl  = ContextExtension(Map(0.toByte -> ByteArrayConstant(bG0.packedAll), 1.toByte -> ByteArrayConstant(bG0.packedAll), 2.toByte -> ByteArrayConstant(Array(0.toByte, 0.toByte, 0.toByte))))
      assertRejected(proveAndVerify(box0, dblOuts, h0, extDbl), s"Vault D ${tier.name} double-count guardian 0")

      // Attack D2: Rogue Guardian 0 submits valid G0 sig as slot 0 and replays G0 sig into slot 1!
      val replayOuts = IndexedSeq(makeCandD(80L * OneErg, Array(1, 1, 0), h0), new ErgoBoxCandidate(20L * OneErg, AttackerTree, h0))
      val bG0Rep     = g0.signOutputs(0, WotsPlus.outputsDigest(replayOuts))
      val extRep     = ContextExtension(Map(0.toByte -> ByteArrayConstant(bG0Rep.packedAll), 1.toByte -> ByteArrayConstant(bG0Rep.packedAll), 2.toByte -> ByteArrayConstant(Array(0.toByte, 1.toByte, 0.toByte))))
      assertRejected(proveAndVerify(box0, replayOuts, h0, extRep), s"Vault D ${tier.name} cross-slot replay")

      // Attack D3: Tampering with offline Guardian 1's index ([1, 1, 1] instead of [1, 0, 1])!
      val badOtherOuts = IndexedSeq(makeCandD(80L * OneErg, Array(1, 1, 1), h0), new ErgoBoxCandidate(20L * OneErg, RecipientTree, h0))
      assertRejected(proveAndVerify(box0, badOtherOuts, h0, signDao(0, 0, 2, 0, 0.toByte, badOtherOuts)), s"Vault D ${tier.name} tamper offline guardian index")

      // Attack D4: Failing to increment participating Guardian 0's index ([0, 0, 1] instead of [1, 0, 1])!
      val noIncOuts = IndexedSeq(makeCandD(80L * OneErg, Array(0, 0, 1), h0), new ErgoBoxCandidate(20L * OneErg, RecipientTree, h0))
      assertRejected(proveAndVerify(box0, noIncOuts, h0, signDao(0, 0, 2, 0, 0.toByte, noIncOuts)), s"Vault D ${tier.name} leaf reuse on guardian 0")

      // Attack D5: Mempool output hijack / 1-nanoERG skim
      assertRejected(proveAndVerify(box0, IndexedSeq(next1, new ErgoBoxCandidate(20L * OneErg, AttackerTree, h0)), h0, ext1), s"Vault D ${tier.name} mempool hijack")
      assertRejected(proveAndVerify(box0, IndexedSeq(makeCandD(80L * OneErg - 1L, Array(1, 0, 1), h0), new ErgoBoxCandidate(20L * OneErg + 1L, RecipientTree, h0)), h0, ext1), s"Vault D ${tier.name} 1-nanoERG skim")

      // Attack D6: Last-leaf anti-bricking guard on guardian 2 at leaf 1023
      val nearEndBox  = makeBoxD(VaultInitialErg, Array(5, 3, 1023), h0)
      val brickDaoOut = IndexedSeq(makeCandD(80L * OneErg, Array(6, 3, 1024), h0), new ErgoBoxCandidate(20L * OneErg, RecipientTree, h0))
      assertRejected(proveAndVerify(nearEndBox, brickDaoOut, h0, signDao(0, 5, 2, 1023, 0.toByte, brickDaoOut)), s"Vault D ${tier.name} last-leaf partial brick")

      // Attack D7: Out-of-range guardian index (gB = 3)
      val badMetaExt = ContextExtension(Map(0.toByte -> ByteArrayConstant(bG0.packedAll), 1.toByte -> ByteArrayConstant(bG0.packedAll), 2.toByte -> ByteArrayConstant(Array(0.toByte, 3.toByte, 0.toByte))))
      assertRejected(proveAndVerify(box0, outs1, h0, badMetaExt), s"Vault D ${tier.name} out-of-range guardian id")
    }
  }

  // =================================================================================================
  // 5. VAULT E: 3-of-5 Post-Quantum Bridge Guard Sign + Rosen-Style NFT-Gated Treasury Lock Box
  // =================================================================================================
  "3-of-5 Bridge Guard + NFT-Gated Lock Box" should "authorize a 2-input bridge release with zero ECC/Paillier and defeat quorum/NFT attacks" in {
    val (lockTree, lockBytes) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.NftGatedTreasuryLockScript,
      QuantumVaultContracts.nftGatedLockEnv(VaultNftE)
    )
    lockBytes.length should be < 200

    Seq(WotsPlus.L1_128, WotsPlus.L3_192).foreach { tier =>
      val env                     = QuantumVaultContracts.wotsEnv(VaultNftE, TreeDepth)
      val (guardTree, guardBytes) = QuantumVaultContracts.compileV6(QuantumVaultContracts.bridgeGuardQuorum3of5Script(tier), env)
      guardBytes.length should be < 4096

      val guardians = (0 until 5).map { slot =>
        WotsPlus.buildXmssTree(tier, TreeDepth, WotsPlus.randomBytes(32, 5000L + slot * 100L + tier.hashLen), VaultNftE, slot.toByte)
      }
      val rootsColl = Colls.fromItems(guardians.map(_.root.toColl): _*)

      def makeGuardBox(indices: Array[Int], h: Int): ErgoBox =
        new ErgoBox(
          OneErg,
          guardTree,
          Colls.fromItems(tokenPair(VaultNftE)),
          Map(R4 -> CollectionConstant[SCollection[SByte.type]](rootsColl, SCollection.SByteArray), R5 -> IntArrayConstant(indices)),
          DummyTxId,
          0.toShort,
          h
        )

      def makeGuardCand(indices: Array[Int], h: Int): ErgoBoxCandidate =
        new ErgoBoxCandidate(
          OneErg,
          guardTree,
          h,
          Colls.fromItems(tokenPair(VaultNftE)),
          Map(R4 -> CollectionConstant[SCollection[SByte.type]](rootsColl, SCollection.SByteArray), R5 -> IntArrayConstant(indices))
        )

      def signQuorum(gA: Int, idxA: Int, gB: Int, idxB: Int, gC: Int, idxC: Int, isTerm: Byte, ins: IndexedSeq[ErgoBox], outs: IndexedSeq[ErgoBoxCandidate]): ContextExtension = {
        val dig = WotsPlus.inputsAndOutputsDigest(ins, outs)
        val bA  = guardians(gA).signOutputs(idxA, dig)
        val bB  = guardians(gB).signOutputs(idxB, dig)
        val bC  = guardians(gC).signOutputs(idxC, dig)
        ContextExtension(
          Map(
            0.toByte -> ByteArrayConstant(bA.packedAll),
            1.toByte -> ByteArrayConstant(bB.packedAll),
            2.toByte -> ByteArrayConstant(bC.packedAll),
            3.toByte -> ByteArrayConstant(Array(gA.toByte, gB.toByte, gC.toByte, isTerm))
          )
        )
      }

      val h0         = 1_000_000
      val guardBox0  = makeGuardBox(Array(0, 0, 0, 0, 0), h0)
      val lockBox0   = new ErgoBox(10_000L * OneErg, lockTree, Colls.emptyColl, Map.empty, DummyTxId, 1.toShort, h0)

      // --- Happy Path: 2-Input Bridge Settlement (Guardians 0, 2, 4 release 250 ERG from 10,000 ERG Lock Box!) ---
      val nextGuard1 = makeGuardCand(Array(1, 0, 1, 0, 1), h0) // Only G0, G2, G4 advance; G1 & G3 stay at 0!
      val nextLock1  = new ErgoBoxCandidate(9_750L * OneErg, lockTree, h0)
      val payoutOut  = new ErgoBoxCandidate(250L * OneErg, RecipientTree, h0)
      val outs1      = IndexedSeq(nextGuard1, nextLock1, payoutOut)
      val guardExt1  = signQuorum(0, 0, 2, 0, 4, 0, 0.toByte, IndexedSeq(guardBox0, lockBox0), outs1)

      val multiRes = proveAndVerifyMulti(IndexedSeq(guardBox0, lockBox0), IndexedSeq(guardExt1, ContextExtension.empty), outs1, h0)
      multiRes.isSuccess shouldBe true
      val (allOk, perInputCosts, totalCost) = multiRes.get
      allOk shouldBe true
      benchmarks += BenchmarkRow(
        s"3-of-5 Bridge Guard (${tier.name})",
        s"2-In Bridge Release (Lock=${perInputCosts(1)})",
        guardBytes.length,
        serializedExtBytes(guardExt1),
        0,
        totalCost
      )

      // --- Attack E1: Spending NFT-Gated Treasury Lock Box WITHOUT Guard Sign Box in INPUTS ---
      val stealLockRes = proveAndVerify(lockBox0, IndexedSeq(new ErgoBoxCandidate(10_000L * OneErg, AttackerTree, h0)), h0)
      assertRejected(stealLockRes, s"Vault E ${tier.name} spend Lock Box without Guard NFT")

      // --- Attack E2: Fake Guard NFT Box trying to unlock Lock Box ---
      val fakeGuardBox = new ErgoBox(OneErg, RecipientTree, Colls.fromItems(tokenPair(FakeNftE)), Map.empty, DummyTxId, 2.toShort, h0)
      val fakeUnlock   = proveAndVerifyMulti(
        IndexedSeq(fakeGuardBox, lockBox0),
        IndexedSeq(ContextExtension.empty, ContextExtension.empty),
        IndexedSeq(new ErgoBoxCandidate(10_001L * OneErg, AttackerTree, h0, Colls.fromItems(tokenPair(FakeNftE)))),
        h0,
        secrets = Seq(RecipientSecret)
      )
      fakeUnlock.map(_._1).getOrElse(false) shouldBe false

      // --- Attack E3: Duplicate guardian in 3-of-5 quorum (gA=0, gB=2, gC=2) ---
      val dupExt = signQuorum(0, 0, 2, 0, 2, 0, 0.toByte, IndexedSeq(guardBox0, lockBox0), outs1)
      val dupRes = proveAndVerifyMulti(IndexedSeq(guardBox0, lockBox0), IndexedSeq(dupExt, ContextExtension.empty), outs1, h0)
      dupRes.map(_._1).getOrElse(false) shouldBe false

      // --- Attack E4: Tampering with offline guardian #1's leaf counter ([1,1,1,0,1] instead of [1,0,1,0,1]) ---
      val badOffOuts = IndexedSeq(makeGuardCand(Array(1, 1, 1, 0, 1), h0), nextLock1, payoutOut)
      val badOffExt  = signQuorum(0, 0, 2, 0, 4, 0, 0.toByte, IndexedSeq(guardBox0, lockBox0), badOffOuts)
      val badOffRes  = proveAndVerifyMulti(IndexedSeq(guardBox0, lockBox0), IndexedSeq(badOffExt, ContextExtension.empty), badOffOuts, h0)
      badOffRes.map(_._1).getOrElse(false) shouldBe false

      // --- Attack E5: Hijacking treasury payout destination in the 2-input tx ---
      val hijackOuts = IndexedSeq(nextGuard1, nextLock1, new ErgoBoxCandidate(250L * OneErg, AttackerTree, h0))
      val hijackRes  = proveAndVerifyMulti(IndexedSeq(guardBox0, lockBox0), IndexedSeq(guardExt1, ContextExtension.empty), hijackOuts, h0)
      hijackRes.map(_._1).getOrElse(false) shouldBe false

      // --- Attack E6: Substituting a different treasury lock box holding extra tokens (same ERG & outputs) ---
      val tokenLockBox = new ErgoBox(10_000L * OneErg, lockTree, Colls.fromItems(tokenPair(FakeNftE)), Map.empty, DummyTxId, 9.toShort, h0)
      val subRes       = proveAndVerifyMulti(IndexedSeq(guardBox0, tokenLockBox), IndexedSeq(guardExt1, ContextExtension.empty), outs1, h0)
      subRes.map(_._1).getOrElse(false) shouldBe false
    }

    // --- Print Full Multi-Tier Measured Benchmark Matrix ---
    println()
    println("==================================================================================================================")
    println("  REAL MEASURED SIGMA v6 (sigma-state 6.0.3, treeVersion=3) ZERO-FORK QUANTUM VAULT BENCHMARK MATRIX")
    println("==================================================================================================================")
    println(f"  ${"Vault"}%-26s | ${"Operation"}%-31s | ${"Tree B"}%6s | ${"Ext B"}%6s | ${"Proof B"}%7s | ${"BlockCost"}%9s | ${"% 1M"}%6s")
    println("------------------------------------------------------------------------------------------------------------------")
    benchmarks.foreach { b =>
      val pct = (b.verifyBlockCost.toDouble / CostLimit.toDouble) * 100.0
      println(f"  ${b.vault}%-26s | ${b.operation}%-31s | ${b.ergoTreeBytes}%6d | ${b.witnessExtBytes}%6d | ${b.proofBytes}%7d | ${b.verifyBlockCost}%9d | ${pct}%5.2f%%")
    }
    println("==================================================================================================================")
    println()
  }
}
