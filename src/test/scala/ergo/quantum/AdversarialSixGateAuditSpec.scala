package ergo.quantum

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, R8, R9, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.funsuite.AnyFunSuite
import scorex.crypto.hash.Blake2b256
import scorex.util.{ModifierId, bytesToId}
import sigma.Extensions.ArrayOps
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CGroupElement, Digest32Coll}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigma.serialization.SigmaSerializer
import sigma.{Colls, Header, VersionContext}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.eval.CPreHeader

import scala.util.Try

/**
  * Empirical 6-Gate Adversarial Hardening & Full-Tree AVL+ Scaling Regression Suite:
  *   1. Cross-Contract Permissionless Drain Prevention (`BridgeGuardQuorum3of5Script x NftGatedTreasuryLockScript`)
  *      + Solo (`INPUTS.size == 1`) 3-year storage-rent refresh positive/negative matrix.
  *   2. Two-Sided Upper+Lower Bound Enforcement (`CommitRevealVaultScript.isArm` R7 & `hybridTimelockVetoVaultScript.isHotArm` R8).
  *   3. Coupled State-Rotation Invariant (`pqInheritanceVaultScript` heir rotation resets `heirLeafIdx -> 0` iff `R5 != heirRoot`).
  *   4. Overflow / Downcast Fail-Closed Guards (`avlNullifierWotsVaultScript`, `pqEltooChannelScript`, `dynamicAvlDaoVaultScript` last-leaf self-rotation).
  *   5. Consensus Box Size Ceiling (`ErgoBox.sigmaSerializer <= 4,096 B`) across all 10 architectures at worst-case occupancy.
  *   6. Full-Tree AVL+ Depth Scaling Benchmarks (`Multi-Device Hash` 1..1,000 used leaves; `Dynamic Unlimited DAO` 3..10,000 guardians).
  */
class AdversarialSixGateAuditSpec extends AnyFunSuite with VaultReductionFixture {

  // =================================================================================================
  // GATE 1: Cross-Contract Permissionless Drain Prevention (BridgeGuardQuorum3of5 x NftGatedTreasuryLock)
  // =================================================================================================
  test("1. BridgeGuard3of5 blocks 0-sig Lock Box co-spend drain while allowing SOLO 3-year rent refresh") {
    val h0       = 1_500_000
    val guardNft = WotsPlus.randomBytes(32, 1001L)
    val (guardTree, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.bridgeGuardQuorum3of5Script(WotsPlus.L1_128),
      QuantumVaultContracts.wotsEnv(guardNft, 10)
    )
    val (lockTree, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.NftGatedTreasuryLockScript,
      QuantumVaultContracts.nftGatedLockEnv(guardNft)
    )
    val roots5   = Colls.fromItems((0 until 5).map(i => WotsPlus.randomBytes(16, 1010L + i).toColl): _*)
    val guardRegs = Map(
      R4 -> CollectionConstant[SCollection[SByte.type]](roots5, SCollection.SByteArray),
      R5 -> IntArrayConstant(Array(0, 0, 0, 0, 0))
    )
    val guardBox = new ErgoBox(10L * OneErg, guardTree, Colls.fromItems(tok(guardNft)), guardRegs, DummyTxId, 0.toShort, h0)
    val lockBox  = new ErgoBox(50_000L * OneErg, lockTree, Colls.emptyColl, Map.empty, DummyTxId, 1.toShort, h0)
    val attacker = p2pkTree()

    // Attack 1a: Attempt 0-sig +0.10 ERG top-up co-spending untouched 50,000 ERG Lock Box -> MUST FAIL!
    val legacyTopUpNano = 100_000_000L
    val guardTopUp = new ErgoBoxCandidate(10L * OneErg + legacyTopUpNano, guardTree, h0 + 1, Colls.fromItems(tok(guardNft)), guardRegs)
    val stealOut1  = new ErgoBoxCandidate(50_000L * OneErg - legacyTopUpNano, attacker, h0 + 1)
    assertRejected(
      verifyMulti(IndexedSeq(guardBox, lockBox), IndexedSeq(ContextExtension.empty, ContextExtension.empty), IndexedSeq(guardTopUp, stealOut1), h0 + 1),
      "BridgeGuard 0-sig top-up Lock Box drain"
    )

    // Attack 1b: Attempt 0-sig 3-year rent refresh co-spending untouched 50,000 ERG Lock Box -> MUST FAIL (`INPUTS.size == 1`)!
    val hRent      = h0 + QuantumVaultContracts.DefaultStorageRentAge
    val guardRef   = new ErgoBoxCandidate(10L * OneErg, guardTree, hRent, Colls.fromItems(tok(guardNft)), guardRegs)
    val stealOut2  = new ErgoBoxCandidate(50_000L * OneErg, attacker, hRent)
    assertRejected(
      verifyMulti(IndexedSeq(guardBox, lockBox), IndexedSeq(ContextExtension.empty, ContextExtension.empty), IndexedSeq(guardRef, stealOut2), hRent),
      "BridgeGuard 0-sig 3yr rent refresh co-spending Lock Box"
    )

    // Positive 1c: Legitimate SOLO (`INPUTS.size == 1`) 3-year storage-rent refresh self-funding 0.002 ERG canonical miner fee -> MUST PASS!
    val minerFeeTree = QuantumVaultContracts.CanonicalMinerFeeErgoTree
    val soloRefSucc  = new ErgoBoxCandidate(10L * OneErg - 2_000_000L, guardTree, hRent, Colls.fromItems(tok(guardNft)), guardRegs)
    val soloFeeOut   = new ErgoBoxCandidate(2_000_000L, minerFeeTree, hRent)
    val (okSolo, costSolo) = verifySingle(guardBox, IndexedSeq(soloRefSucc, soloFeeOut), hRent).get
    assert(okSolo, "Solo 3-year rent refresh with <= 0.002 ERG canonical miner fee must succeed")
    // Negative 1c-divert: Diverting 0.002 ERG to a non-fee P2PK address MUST BE REJECTED!
    assertRejected(verifySingle(guardBox, IndexedSeq(soloRefSucc, new ErgoBoxCandidate(2_000_000L, attacker, hRent)), hRent), "BridgeGuard solo refresh non-fee output diversion")
    info(s"[BRIDGE GUARD SOLO 3-YR RENT REFRESH] ok=true | cost=$costSolo | INPUTS.size=1 | R5 unchanged (0 guardian keys burned)")

    // Negative 1d: Premature solo refresh (< 3yr), excessive fee skim (> 0.002 ERG), EIP-39-legal stale creationHeight (== SELF.creationHeight), OUTPUTS.size > 2
    assertRejected(verifySingle(guardBox, IndexedSeq(new ErgoBoxCandidate(10L * OneErg, guardTree, h0 + 100, Colls.fromItems(tok(guardNft)), guardRegs)), h0 + 100), "BridgeGuard premature solo refresh")
    assertRejected(verifySingle(guardBox, IndexedSeq(new ErgoBoxCandidate(10L * OneErg - 2_000_001L, guardTree, hRent, Colls.fromItems(tok(guardNft)), guardRegs), new ErgoBoxCandidate(2_000_001L, minerFeeTree, hRent)), hRent), "BridgeGuard excessive fee skim > 0.002 ERG")
    assertRejected(verifySingle(guardBox, IndexedSeq(new ErgoBoxCandidate(10L * OneErg, guardTree, h0, Colls.fromItems(tok(guardNft)), guardRegs)), hRent), "BridgeGuard EIP-39-legal stale SELF.creationHeight refresh")
    assertRejected(verifySingle(guardBox, IndexedSeq(soloRefSucc, new ErgoBoxCandidate(1_000_000L, minerFeeTree, hRent), new ErgoBoxCandidate(1_000_000L, attacker, hRent)), hRent), "BridgeGuard solo refresh OUTPUTS.size > 2")
  }

  // =================================================================================================
  // GATE 2: Two-Sided Upper+Lower Bounds (CommitReveal R7 & HybridEscape R8)
  // =================================================================================================
  test("2. CommitReveal.isArm (R7) and HybridEscape.isHotArm (R8) enforce tight two-sided bounds [H+delay, H+delay+5]") {
    val h0 = 1_500_000

    // 2a. Commit-Reveal Vault (minDelay = 10)
    val crNft = WotsPlus.randomBytes(32, 2001L)
    val (crTree, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.CommitRevealVaultScript,
      QuantumVaultContracts.commitRevealEnv(crNft, minDelay = 10, revealWindow = 50, antiGriefBond = 10L * OneErg)
    )
    val sHash = Blake2b256.hash(WotsPlus.randomBytes(32, 2002L))
    val crIdle = new ErgoBox(
      100L * OneErg, crTree, Colls.fromItems(tok(crNft)),
      Map(R4 -> ByteArrayConstant(sHash), R5 -> IntConstant(0), R6 -> ByteArrayConstant(Array.emptyByteArray), R7 -> IntConstant(0), R8 -> IntConstant(0), R9 -> LongConstant(0L)),
      DummyTxId, 0.toShort, h0
    )
    def crArmCand(r7: Int) = new ErgoBoxCandidate(
      110L * OneErg, crTree, h0, Colls.fromItems(tok(crNft)),
      Map(R4 -> ByteArrayConstant(sHash), R5 -> IntConstant(1), R6 -> ByteArrayConstant(WotsPlus.randomBytes(32, 2003L)), R7 -> IntConstant(r7), R8 -> IntConstant(0), R9 -> LongConstant(100L * OneErg))
    )
    assert(verifySingle(crIdle, IndexedSeq(crArmCand(h0 + 10)), h0).get._1, "CommitReveal R7 = H + 10 must pass")
    assert(verifySingle(crIdle, IndexedSeq(crArmCand(h0 + 15)), h0).get._1, "CommitReveal R7 = H + 15 (+5 slack) must pass")
    assertRejected(verifySingle(crIdle, IndexedSeq(crArmCand(h0 + 9)), h0), "CommitReveal R7 = H + 9 (< minDelay)")
    assertRejected(verifySingle(crIdle, IndexedSeq(crArmCand(h0 + 16)), h0), "CommitReveal R7 = H + 16 (> minDelay + 5)")
    assertRejected(verifySingle(crIdle, IndexedSeq(crArmCand(Int.MaxValue)), h0), "CommitReveal R7 = Int.MaxValue permanent lockup DoS")

    // 2b. Hybrid Escape Vault (timelockDelay = 720)
    val hyNft = WotsPlus.randomBytes(32, 2010L)
    val hotSk = DLogProverInput.random()
    val hotPk = CGroupElement(hotSk.publicImage.value)
    val root  = WotsPlus.randomBytes(16, 2011L)
    val (hyTree, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.hybridTimelockVetoVaultScript(WotsPlus.L1_128),
      QuantumVaultContracts.hybridVaultEnv(hyNft, 4, 720)
    )
    val hyIdle = new ErgoBox(
      100L * OneErg, hyTree, Colls.fromItems(tok(hyNft)),
      Map(R4 -> GroupElementConstant(hotPk), R5 -> IntConstant(0), R6 -> IntConstant(0), R7 -> ByteArrayConstant(root), R8 -> IntConstant(0), R9 -> ByteArrayConstant(Array.emptyByteArray)),
      DummyTxId, 0.toShort, h0
    )
    def hyArmCand(r8: Int) = new ErgoBoxCandidate(
      100L * OneErg, hyTree, h0, Colls.fromItems(tok(hyNft)),
      Map(R4 -> GroupElementConstant(hotPk), R5 -> IntConstant(1), R6 -> IntConstant(0), R7 -> ByteArrayConstant(root), R8 -> IntConstant(r8), R9 -> ByteArrayConstant(WotsPlus.randomBytes(32, 2012L)))
    )
    assert(verifySingle(hyIdle, IndexedSeq(hyArmCand(h0 + 720)), h0, secrets = Seq(hotSk)).get._1, "Hybrid R8 = H + 720 must pass")
    assert(verifySingle(hyIdle, IndexedSeq(hyArmCand(h0 + 725)), h0, secrets = Seq(hotSk)).get._1, "Hybrid R8 = H + 725 (+5 slack) must pass")
    assertRejected(verifySingle(hyIdle, IndexedSeq(hyArmCand(h0 + 719)), h0, secrets = Seq(hotSk)), "Hybrid R8 = H + 719 (< timelockDelay)")
    assertRejected(verifySingle(hyIdle, IndexedSeq(hyArmCand(h0 + 726)), h0, secrets = Seq(hotSk)), "Hybrid R8 = H + 726 (> timelockDelay + 5)")
    assertRejected(verifySingle(hyIdle, IndexedSeq(hyArmCand(Int.MaxValue)), h0, secrets = Seq(hotSk)), "Hybrid R8 = Int.MaxValue")
  }

  // =================================================================================================
  // GATE 3: Coupled State-Rotation Invariant (InheritanceVault will rotation resets heirLeafIdx -> 0)
  // =================================================================================================
  test("3. InheritanceVault resets heirLeafIdx to 0 iff heirRoot rotates, preventing heir exhaustion lockup and same-heir replay") {
    val h0    = 1_800_000
    val nft   = WotsPlus.randomBytes(32, 3001L)
    val (tree, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.pqInheritanceVaultScript(WotsPlus.L1_128),
      QuantumVaultContracts.pqInheritanceEnv(nft, 4, inactivityTimeout = 262_800, gracePeriod = 21_600)
    )
    val ownTree   = WotsPlus.buildXmssTree(WotsPlus.L1_128, 4, WotsPlus.randomBytes(32, 3002L), nft, 0.toByte)
    val heir1Tree = WotsPlus.buildXmssTree(WotsPlus.L1_128, 4, WotsPlus.randomBytes(32, 3003L), nft, 1.toByte)
    val heir2Tree = WotsPlus.buildXmssTree(WotsPlus.L1_128, 4, WotsPlus.randomBytes(32, 3004L), nft, 1.toByte)

    // Suppose heir1 already exhausted leaf #0..14 -> heirLeafIdx = 15 (maxLeaves - 1)!
    val exhaustedBox = new ErgoBox(
      500L * OneErg, tree, Colls.fromItems(tok(nft)),
      Map(R4 -> ByteArrayConstant(ownTree.root), R5 -> ByteArrayConstant(heir1Tree.root), R6 -> IntArrayConstant(Array(0, 0, 15, h0, 0)), R7 -> ByteArrayConstant(Array.emptyByteArray)),
      DummyTxId, 0.toShort, h0
    )

    def signOwner(leafIdx: Int, cand: ErgoBoxCandidate): ContextExtension = {
      val sig = ownTree.signOutputs(leafIdx, WotsPlus.outputsDigest(IndexedSeq(cand)))
      ContextExtension(Map(0.toByte -> ByteArrayConstant(sig.rAndSig), 1.toByte -> ByteArrayConstant(sig.authPathFlat), 2.toByte -> ByteArrayConstant(Array(0.toByte, 0.toByte))))
    }

    // Negative 3a: Same heirRoot (R5 == heir1) trying to reset heirLeafIdx 15 -> 0 MUST BE REJECTED (prevents OTS replay!)
    val badSameReset = new ErgoBoxCandidate(500L * OneErg, tree, h0 + 10, Colls.fromItems(tok(nft)), Map(R4 -> ByteArrayConstant(ownTree.root), R5 -> ByteArrayConstant(heir1Tree.root), R6 -> IntArrayConstant(Array(0, 1, 0, h0 + 10, 0)), R7 -> ByteArrayConstant(Array.emptyByteArray)))
    assertRejected(verifySingle(exhaustedBox, IndexedSeq(badSameReset), h0 + 10, signOwner(0, badSameReset)), "Inheritance same-heir leaf counter reset")

    // Negative 3b: Rotated heir2 keeping stale heir1 counter (15) MUST BE REJECTED
    val badRotStale = new ErgoBoxCandidate(500L * OneErg, tree, h0 + 10, Colls.fromItems(tok(nft)), Map(R4 -> ByteArrayConstant(ownTree.root), R5 -> ByteArrayConstant(heir2Tree.root), R6 -> IntArrayConstant(Array(0, 1, 15, h0 + 10, 0)), R7 -> ByteArrayConstant(Array.emptyByteArray)))
    assertRejected(verifySingle(exhaustedBox, IndexedSeq(badRotStale), h0 + 10, signOwner(0, badRotStale)), "Inheritance rotated-heir stale counter")

    // Positive 3c: Rotated heir2 with clean counter reset (15 -> 0) PASSES, and heir2 immediately claims leaf #0 after inactivityTimeout!
    val goodRotCand = new ErgoBoxCandidate(500L * OneErg, tree, h0 + 10, Colls.fromItems(tok(nft)), Map(R4 -> ByteArrayConstant(ownTree.root), R5 -> ByteArrayConstant(heir2Tree.root), R6 -> IntArrayConstant(Array(0, 1, 0, h0 + 10, 0)), R7 -> ByteArrayConstant(Array.emptyByteArray)))
    assert(verifySingle(exhaustedBox, IndexedSeq(goodRotCand), h0 + 10, signOwner(0, goodRotCand)).get._1, "Rotated heir2 must reset heirLeafIdx to 0")

    val rotatedBox = goodRotCand.toBox(DummyTxId, 0.toShort)
    val hClaim     = h0 + 10 + 262_800
    val payoutDigest = WotsPlus.randomBytes(32, 3005L)
    val heirClaimCand = new ErgoBoxCandidate(
      500L * OneErg, tree, hClaim, Colls.fromItems(tok(nft)),
      Map(R4 -> ByteArrayConstant(ownTree.root), R5 -> ByteArrayConstant(heir2Tree.root), R6 -> IntArrayConstant(Array(1, 1, 1, h0 + 10, hClaim + 21_600)), R7 -> ByteArrayConstant(payoutDigest))
    )
    val heir2Sig = heir2Tree.signOutputs(0, WotsPlus.heirClaimDigest(nft, 0, payoutDigest))
    val heir2Ext = ContextExtension(Map(0.toByte -> ByteArrayConstant(heir2Sig.rAndSig), 1.toByte -> ByteArrayConstant(heir2Sig.authPathFlat), 2.toByte -> ByteArrayConstant(Array(1.toByte, 0.toByte))))
    assert(verifySingle(rotatedBox, IndexedSeq(heirClaimCand), hClaim, heir2Ext).get._1, "Freshly rotated heir2 must be able to claim using leaf #0")
  }

  // =================================================================================================
  // GATE 4: Overflow / Downcast Fail-Closed Guards + Dynamic DAO Last-Leaf Self-Rotation
  // =================================================================================================
  test("4. AvlNullifier packedMeta overflow, Eltoo Long.MaxValue sum, and Dynamic DAO last-leaf self-rotation") {
    val h0 = 1_600_000

    // 4a. AvlNullifier: packedMeta = (1L << 33), -1L, and maxLeaves * 2L must reduce cleanly to false (no ArithmeticException!)
    val avlNft = WotsPlus.randomBytes(32, 4001L)
    val (avlTree, _) = QuantumVaultContracts.compileV6(QuantumVaultContracts.avlNullifierWotsVaultScript(WotsPlus.L1_128), QuantumVaultContracts.wotsEnv(avlNft, 4))
    val avlXmss = WotsPlus.buildXmssTree(WotsPlus.L1_128, 4, WotsPlus.randomBytes(32, 4002L), avlNft, 0.toByte)
    val avlPrv  = new AvlNullifierProver(avlNft)
    val initAvl = avlPrv.currentTreeData
    val (nextAvl, prf0) = avlPrv.insertLeaf(0).get
    val avlBox  = new ErgoBox(100L * OneErg, avlTree, Colls.fromItems(tok(avlNft)), Map(R4 -> ByteArrayConstant(avlXmss.root), R5 -> AvlTreeConstant(initAvl), R6 -> IntConstant(0)), DummyTxId, 0.toShort, h0)
    val avlOuts = IndexedSeq(new ErgoBoxCandidate(90L * OneErg, avlTree, h0, Colls.fromItems(tok(avlNft)), Map(R4 -> ByteArrayConstant(avlXmss.root), R5 -> AvlTreeConstant(nextAvl), R6 -> IntConstant(1))), new ErgoBoxCandidate(10L * OneErg, p2pkTree(), h0))
    val sig0    = avlXmss.signOutputs(0, WotsPlus.outputsDigest(avlOuts))
    Seq(-1L, 32L, 1L << 33, Long.MaxValue).foreach { badPacked =>
      val ext = ContextExtension(Map(0.toByte -> ByteArrayConstant(sig0.rAndSig), 1.toByte -> ByteArrayConstant(sig0.authPathFlat), 2.toByte -> ByteArrayConstant(prf0), 3.toByte -> LongConstant(badPacked)))
      val r = verifySingle(avlBox, avlOuts, h0, ext)
      assertRejected(r, s"AvlNullifier bad packedMeta=$badPacked")
      // Ensure clean boolean false reduction (Script reduced to false), NOT ArithmeticException!
      assert(!r.failed.map(_.getMessage).getOrElse("").contains("overflow"), s"Unexpected ArithmeticException on packedMeta=$badPacked: $r")
    }

    // 4b. Eltoo Channel: aliceBal = Long.MaxValue, bobBal = 1L must reduce cleanly to false (no Long overflow exception!)
    val chNft = WotsPlus.randomBytes(32, 4010L)
    val (chTree, _) = QuantumVaultContracts.compileV6(QuantumVaultContracts.pqEltooChannelScript(WotsPlus.L1_128), QuantumVaultContracts.pqEltooChannelEnv(chNft, 4, 144))
    val aTree = WotsPlus.buildXmssTree(WotsPlus.L1_128, 4, WotsPlus.randomBytes(32, 4011L), chNft, 0.toByte)
    val bTree = WotsPlus.buildXmssTree(WotsPlus.L1_128, 4, WotsPlus.randomBytes(32, 4012L), chNft, 1.toByte)
    val pHash = Blake2b256.hash(p2pkTree().bytes)
    val chBox = new ErgoBox(100L * OneErg, chTree, Colls.fromItems(tok(chNft)), Map(R4 -> ByteArrayConstant(aTree.root), R5 -> ByteArrayConstant(bTree.root), R6 -> ByteArrayConstant(pHash), R7 -> ByteArrayConstant(pHash), R8 -> IntArrayConstant(Array(0, -1, 0)), R9 -> LongArrayConstant(Array(0L, 0L))), DummyTxId, 0.toShort, h0)
    val evilDig = WotsPlus.channelStateDigest(chNft, 0L, Long.MaxValue, 1L)
    val evilSucc = new ErgoBoxCandidate(100L * OneErg, chTree, h0, Colls.fromItems(tok(chNft)), Map(R4 -> ByteArrayConstant(aTree.root), R5 -> ByteArrayConstant(bTree.root), R6 -> ByteArrayConstant(pHash), R7 -> ByteArrayConstant(pHash), R8 -> IntArrayConstant(Array(1, 0, h0 + 144)), R9 -> LongArrayConstant(Array(Long.MaxValue, 1L))))
    val evilExt = ContextExtension(Map(0.toByte -> ByteArrayConstant(aTree.signOutputs(0, evilDig).packedAll), 1.toByte -> ByteArrayConstant(bTree.signOutputs(0, evilDig).packedAll), 2.toByte -> LongArrayConstant(Array(1L, 0L, Long.MaxValue, 1L))))
    val rCh = verifySingle(chBox, IndexedSeq(evilSucc), h0, evilExt)
    assertRejected(rCh, "Eltoo Long.MaxValue + 1L overflow")
    assert(!rCh.failed.map(_.getMessage).getOrElse("").contains("overflow"), s"Unexpected ArithmeticException on Eltoo sum: $rCh")

    // 4c. Dynamic Unlimited DAO: Guardian on final leaf (#15 of depth 4) CAN self-rotate to fresh tree (counter -> 0)!
    val daoNft = WotsPlus.randomBytes(32, 4020L)
    val (daoTree, _) = QuantumVaultContracts.compileV6(QuantumVaultContracts.dynamicAvlDaoVaultScript(WotsPlus.L1_128), QuantumVaultContracts.wotsEnv(daoNft, 4))
    val daoPrv = new AvlCommitteeProver(daoNft, WotsPlus.L1_128)
    val g1     = WotsPlus.buildXmssTree(WotsPlus.L1_128, 4, WotsPlus.randomBytes(32, 4021L), daoPrv.guardianKeyBytes(1L), 0.toByte)
    val g2     = WotsPlus.buildXmssTree(WotsPlus.L1_128, 4, WotsPlus.randomBytes(32, 4022L), daoPrv.guardianKeyBytes(2L), 0.toByte)
    val g3     = WotsPlus.buildXmssTree(WotsPlus.L1_128, 4, WotsPlus.randomBytes(32, 4023L), daoPrv.guardianKeyBytes(3L), 0.toByte)
    val g1New  = WotsPlus.buildXmssTree(WotsPlus.L1_128, 4, WotsPlus.randomBytes(32, 4024L), daoPrv.guardianKeyBytes(1L), 0.toByte)
    daoPrv.bootstrapMembers(Seq(1L -> g1.root, 2L -> g2.root, 3L -> g3.root))
    // Advance g1 to final leaf #15 by alternating co-signers g2 & g3 (so neither g2 nor g3 exhausts)
    for (i <- 0 until 15) {
      val co = if (i % 2 == 0) 2L else 3L
      daoPrv.proveSpend(1L, co, isTerminal = false).get
    }
    assert(daoPrv.memberState(1L).get._2 == 15L)
    val daoBoxAt15 = new ErgoBox(1000L * OneErg, daoTree, Colls.fromItems(tok(daoNft)), Map(R4 -> AvlTreeConstant(daoPrv.currentTreeData), R5 -> IntConstant(3)), DummyTxId, 0.toShort, h0)
    val g2Idx = daoPrv.memberState(2L).get._2.toInt
    val rotBundle = daoPrv.proveRotateGuardian(1L, 2L, 1L, g1New.root).get
    val rotSucc = new ErgoBoxCandidate(1000L * OneErg, daoTree, h0 + 1, Colls.fromItems(tok(daoNft)), Map(R4 -> AvlTreeConstant(rotBundle.nextTreeData), R5 -> IntConstant(3)))
    val rotDig  = WotsPlus.outputsDigest(IndexedSeq(rotSucc))
    val rotExt  = ContextExtension(Map(
      0.toByte -> ByteArrayConstant(g1.signOutputs(15, rotDig).packedAll),
      1.toByte -> ByteArrayConstant(g2.signOutputs(g2Idx, rotDig).packedAll),
      2.toByte -> ByteArrayConstant(rotBundle.avlProofsPacked),
      3.toByte -> ByteArrayConstant(rotBundle.metaBytes)
    ))
    assert(verifySingle(daoBoxAt15, IndexedSeq(rotSucc), h0 + 1, rotExt).get._1, "Dynamic DAO guardian on final leaf #15 must be able to self-rotate to fresh root")
    assert(daoPrv.memberState(1L).get._2 == 0L)
  }

  // =================================================================================================
  // GATE 5: Worst-Case Serialized ErgoBox Size Ceiling (<= 4,096 B) Across All 10 Architectures
  // =================================================================================================
  test("5. All 10 Quantum Vault architectures stay well under Ergo's 4,096-byte serialized ErgoBox ceiling") {
    val h0    = 1_800_000
    val nft   = WotsPlus.randomBytes(32, 5001L)
    val hotPk = CGroupElement(DLogProverInput.random().publicImage.value)
    val avlN  = new AvlNullifierProver(nft).currentTreeData
    val daoP  = new AvlCommitteeProver(nft, WotsPlus.L5_256)
    val avlD  = daoP.bootstrapMembers(Seq(1L -> WotsPlus.randomBytes(32, 1L), 2L -> WotsPlus.randomBytes(32, 2L)))

    val boxes: Seq[(String, Int, ErgoBox)] = Seq(
      {
        val (t, b) = QuantumVaultContracts.compileV6(QuantumVaultContracts.CommitRevealVaultScript, QuantumVaultContracts.commitRevealEnv(nft))
        ("01_CommitReveal", b.length, new ErgoBox(100L * OneErg, t, Colls.fromItems(tok(nft)), Map(R4 -> ByteArrayConstant(WotsPlus.randomBytes(32, 1L)), R5 -> IntConstant(1), R6 -> ByteArrayConstant(WotsPlus.randomBytes(32, 2L)), R7 -> IntConstant(h0 + 10), R8 -> IntConstant(10000), R9 -> LongConstant(100L * OneErg)), DummyTxId, 0.toShort, h0))
      },
      {
        val (t, b) = QuantumVaultContracts.compileV6(QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L5_256), QuantumVaultContracts.wotsEnv(nft, 10))
        ("02_SingleDeviceHash_L5", b.length, new ErgoBox(100L * OneErg, t, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(1023), R5 -> ByteArrayConstant(WotsPlus.randomBytes(32, 1L))), DummyTxId, 0.toShort, h0))
      },
      {
        val (t, b) = QuantumVaultContracts.compileV6(QuantumVaultContracts.hybridTimelockVetoVaultScript(WotsPlus.L5_256), QuantumVaultContracts.hybridVaultEnv(nft, 10, 720))
        ("03_HybridEscape_L5", b.length, new ErgoBox(100L * OneErg, t, Colls.fromItems(tok(nft)), Map(R4 -> GroupElementConstant(hotPk), R5 -> IntConstant(1), R6 -> IntConstant(1023), R7 -> ByteArrayConstant(WotsPlus.randomBytes(32, 1L)), R8 -> IntConstant(h0 + 720), R9 -> ByteArrayConstant(WotsPlus.randomBytes(32, 2L))), DummyTxId, 0.toShort, h0))
      },
      {
        val (t, b) = QuantumVaultContracts.compileV6(QuantumVaultContracts.thresholdDaoVaultScript(WotsPlus.L3_192), QuantumVaultContracts.wotsEnv(nft, 10))
        val r3 = Colls.fromItems((0 until 3).map(i => WotsPlus.randomBytes(24, i.toLong).toColl): _*)
        ("04_FixedDao2of3_L3", b.length, new ErgoBox(100L * OneErg, t, Colls.fromItems(tok(nft)), Map(R4 -> CollectionConstant[SCollection[SByte.type]](r3, SCollection.SByteArray), R5 -> IntArrayConstant(Array(1023, 1023, 1023))), DummyTxId, 0.toShort, h0))
      },
      {
        val (t, b) = QuantumVaultContracts.compileV6(QuantumVaultContracts.NftGatedTreasuryLockScript, QuantumVaultContracts.nftGatedLockEnv(nft))
        ("05a_NftGatedLock", b.length, new ErgoBox(50_000L * OneErg, t, Colls.emptyColl, Map.empty, DummyTxId, 0.toShort, h0))
      },
      {
        val (t, b) = QuantumVaultContracts.compileV6(QuantumVaultContracts.bridgeGuardQuorum3of5Script(WotsPlus.L3_192), QuantumVaultContracts.wotsEnv(nft, 10))
        val r5 = Colls.fromItems((0 until 5).map(i => WotsPlus.randomBytes(24, i.toLong).toColl): _*)
        ("05b_BridgeGuard3of5_L3", b.length, new ErgoBox(10L * OneErg, t, Colls.fromItems(tok(nft)), Map(R4 -> CollectionConstant[SCollection[SByte.type]](r5, SCollection.SByteArray), R5 -> IntArrayConstant(Array(1023, 1023, 1023, 1023, 1023))), DummyTxId, 0.toShort, h0))
      },
      {
        val (t, b) = QuantumVaultContracts.compileV6(QuantumVaultContracts.avlNullifierWotsVaultScript(WotsPlus.L5_256), QuantumVaultContracts.wotsEnv(nft, 10))
        ("06_MultiDeviceAvl_L5", b.length, new ErgoBox(100L * OneErg, t, Colls.fromItems(tok(nft)), Map(R4 -> ByteArrayConstant(WotsPlus.randomBytes(32, 1L)), R5 -> AvlTreeConstant(avlN), R6 -> IntConstant(1023)), DummyTxId, 0.toShort, h0))
      },
      {
        val (t, b) = QuantumVaultContracts.compileV6(QuantumVaultContracts.pqHtlcSwapScript(WotsPlus.L5_256), QuantumVaultContracts.pqHtlcEnv())
        ("07_PqHtlcSwap_L5", b.length, new ErgoBox(100L * OneErg, t, Colls.emptyColl, Map(R4 -> ByteArrayConstant(WotsPlus.randomBytes(32, 1L)), R5 -> ByteArrayConstant(WotsPlus.randomBytes(32, 2L)), R6 -> ByteArrayConstant(WotsPlus.randomBytes(32, 3L)), R7 -> IntConstant(h0 + 144)), DummyTxId, 0.toShort, h0))
      },
      {
        val (t, b) = QuantumVaultContracts.compileV6(QuantumVaultContracts.dynamicAvlDaoVaultScript(WotsPlus.L5_256), QuantumVaultContracts.wotsEnv(nft, 10))
        ("08_DynamicAvlDao_L5", b.length, new ErgoBox(100L * OneErg, t, Colls.fromItems(tok(nft)), Map(R4 -> AvlTreeConstant(avlD), R5 -> IntConstant(10000)), DummyTxId, 0.toShort, h0))
      },
      {
        val (t, b) = QuantumVaultContracts.compileV6(QuantumVaultContracts.pqEltooChannelScript(WotsPlus.L5_256), QuantumVaultContracts.pqEltooChannelEnv(nft, 10, 144))
        ("09_EltooChannel_L5", b.length, new ErgoBox(100L * OneErg, t, Colls.fromItems(tok(nft)), Map(R4 -> ByteArrayConstant(WotsPlus.randomBytes(32, 1L)), R5 -> ByteArrayConstant(WotsPlus.randomBytes(32, 2L)), R6 -> ByteArrayConstant(WotsPlus.randomBytes(32, 3L)), R7 -> ByteArrayConstant(WotsPlus.randomBytes(32, 4L)), R8 -> IntArrayConstant(Array(1, 1022, h0 + 144)), R9 -> LongArrayConstant(Array(50L * OneErg, 50L * OneErg))), DummyTxId, 0.toShort, h0))
      },
      {
        val (t, b) = QuantumVaultContracts.compileV6(QuantumVaultContracts.pqInheritanceVaultScript(WotsPlus.L5_256), QuantumVaultContracts.pqInheritanceEnv(nft, 10))
        ("10_InheritanceVault_L5", b.length, new ErgoBox(100L * OneErg, t, Colls.fromItems(tok(nft)), Map(R4 -> ByteArrayConstant(WotsPlus.randomBytes(32, 1L)), R5 -> ByteArrayConstant(WotsPlus.randomBytes(32, 2L)), R6 -> IntArrayConstant(Array(1, 1023, 1023, h0, h0 + 21600)), R7 -> ByteArrayConstant(WotsPlus.randomBytes(32, 3L))), DummyTxId, 0.toShort, h0))
      }
    )

    boxes.foreach { case (name, treeLen, box) =>
      val fullBytes = boxSerializedSize(box)
      assert(fullBytes <= 4096, s"$name worst-case serialized ErgoBox ($fullBytes B) exceeds 4,096 B consensus limit!")
      info(f"[BOX SIZE <= 4096 B] $name%-24s | ErgoTree=$treeLen%4d B | FullBox=$fullBytes%4d B / 4096 B (margin=${4096 - fullBytes}%4d B)")
    }
  }

  // =================================================================================================
  // GATE 6: Full-Tree AVL+ Scaling Benchmarks (Multi-Device 1..1,000 leaves; Dynamic DAO 3..10,000 members)
  // =================================================================================================
  test("6. Full-tree AVL+ depth scaling: Multi-Device Hash (1..1,000 leaves) & Dynamic Unlimited DAO (3..10,000 members)") {
    val h0    = 1_900_000
    val recip = p2pkTree()

    // 6a. Multi-Device Hash Vault (L1-128, Depth 10 = 1,024 leaves) at 1, 100, 500, 1,000 used leaves
    val mdNft = WotsPlus.randomBytes(32, 6001L)
    val (mdTree, _) = QuantumVaultContracts.compileV6(QuantumVaultContracts.avlNullifierWotsVaultScript(WotsPlus.L1_128), QuantumVaultContracts.wotsEnv(mdNft, 10))
    val mdXmss = WotsPlus.buildXmssTree(WotsPlus.L1_128, 10, WotsPlus.randomBytes(32, 6002L), mdNft, 0.toByte)
    val mdPrv  = new AvlNullifierProver(mdNft)

    val mdCheckpoints = Seq(1, 100, 500, 1000)
    var mdInserted = 0
    mdCheckpoints.foreach { target =>
      while (mdInserted < target - 1) {
        mdPrv.insertLeaf(mdInserted).get
        mdInserted += 1
      }
      val beforeAvl = mdPrv.currentTreeData
      val leafToUse = mdInserted
      val (afterAvl, proof) = mdPrv.insertLeaf(leafToUse).get
      mdInserted += 1
      val inBox = new ErgoBox(100L * OneErg, mdTree, Colls.fromItems(tok(mdNft)), Map(R4 -> ByteArrayConstant(mdXmss.root), R5 -> AvlTreeConstant(beforeAvl), R6 -> IntConstant(leafToUse)), DummyTxId, 0.toShort, h0)
      val succ  = new ErgoBoxCandidate(99L * OneErg, mdTree, h0 + 1, Colls.fromItems(tok(mdNft)), Map(R4 -> ByteArrayConstant(mdXmss.root), R5 -> AvlTreeConstant(afterAvl), R6 -> IntConstant(leafToUse + 1)))
      val outs  = IndexedSeq(succ, new ErgoBoxCandidate(OneErg, recip, h0 + 1))
      val sig   = mdXmss.signOutputs(leafToUse, WotsPlus.outputsDigest(outs))
      val ext   = ContextExtension(Map(0.toByte -> ByteArrayConstant(sig.rAndSig), 1.toByte -> ByteArrayConstant(sig.authPathFlat), 2.toByte -> ByteArrayConstant(proof), 3.toByte -> LongConstant(leafToUse.toLong * 2L)))
      val (ok, cost) = verifySingle(inBox, outs, h0 + 1, ext).get
      assert(ok, s"Multi-Device AVL spend failed at $target leaves")
      assert(cost < 50_000L)
      info(f"[AVL SCALING | Multi-Device L1-128] usedLeaves=$target%4d | avlProof=${proof.length}%4d B | totalExt=${extBytes(ext)}%4d B | cost=$cost%5d")
    }

    // 6b. Dynamic Unlimited DAO (L1-128, Depth 4) at 3, 100, 1,000, 10,000 active guardians!
    val daoCheckpoints = Seq(3, 100, 1_000, 10_000)
    daoCheckpoints.foreach { nMembers =>
      val daoNft = WotsPlus.randomBytes(32, 6100L + nMembers)
      val (daoTree, _) = QuantumVaultContracts.compileV6(QuantumVaultContracts.dynamicAvlDaoVaultScript(WotsPlus.L1_128), QuantumVaultContracts.wotsEnv(daoNft, 4))
      val daoPrv = new AvlCommitteeProver(daoNft, WotsPlus.L1_128)
      val g0 = WotsPlus.buildXmssTree(WotsPlus.L1_128, 4, WotsPlus.randomBytes(32, 6201L), daoPrv.guardianKeyBytes(0L), 0.toByte)
      val g1 = WotsPlus.buildXmssTree(WotsPlus.L1_128, 4, WotsPlus.randomBytes(32, 6202L), daoPrv.guardianKeyBytes(1L), 0.toByte)
      val dummyRoot = WotsPlus.randomBytes(16, 6299L)
      val members = Seq(0L -> g0.root, 1L -> g1.root) ++ (2 until nMembers).map(i => i.toLong -> dummyRoot)
      val initAvl = daoPrv.bootstrapMembers(members)
      val bundle  = daoPrv.proveSpend(0L, 1L, isTerminal = false).get
      val inBox   = new ErgoBox(1000L * OneErg, daoTree, Colls.fromItems(tok(daoNft)), Map(R4 -> AvlTreeConstant(initAvl), R5 -> IntConstant(nMembers)), DummyTxId, 0.toShort, h0)
      val succ    = new ErgoBoxCandidate(990L * OneErg, daoTree, h0 + 1, Colls.fromItems(tok(daoNft)), Map(R4 -> AvlTreeConstant(bundle.nextTreeData), R5 -> IntConstant(nMembers)))
      val outs    = IndexedSeq(succ, new ErgoBoxCandidate(10L * OneErg, recip, h0 + 1))
      val dig     = WotsPlus.outputsDigest(outs)
      val ext     = ContextExtension(Map(
        0.toByte -> ByteArrayConstant(g0.signOutputs(0, dig).packedAll),
        1.toByte -> ByteArrayConstant(g1.signOutputs(0, dig).packedAll),
        2.toByte -> ByteArrayConstant(bundle.avlProofsPacked),
        3.toByte -> ByteArrayConstant(bundle.metaBytes)
      ))
      val (ok, cost) = verifySingle(inBox, outs, h0 + 1, ext).get
      assert(ok, s"Dynamic Unlimited DAO spend failed at $nMembers guardians")
      assert(cost < 100_000L)
      info(f"[AVL SCALING | Dynamic DAO L1-128 ] guardians=$nMembers%5d | avlProofs=${bundle.avlProofsPacked.length}%4d B | totalExt=${extBytes(ext)}%4d B | cost=$cost%5d")
    }
  }
}

trait VaultReductionFixture {

  protected val CostLimit: Long       = 1_000_000L
  protected val OneErg: Long          = 1_000_000_000L
  protected val DummyTxId: ModifierId = bytesToId(WotsPlus.randomBytes(32, 20261129L))

  protected def tok(nft: Array[Byte]): (TokenId, Long) = (Digest32Coll @@ nft.toColl, 1L)

  protected def preHeader(h: Int): CPreHeader =
    CPreHeader(
      version = 3.toByte,
      parentId = WotsPlus.randomBytes(32, h.toLong).toColl,
      timestamp = 1764200000000L + h.toLong * 120_000L,
      nBits = 19857408L,
      height = h,
      minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
      votes = Array[Byte](0, 0, 0).toColl
    )

  protected def p2pkTree(): ErgoTree =
    ErgoTree.fromProposition(
      ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
      DLogProverInput.random().publicImage
    )

  protected def extBytes(ext: ContextExtension): Int = {
    val w = SigmaSerializer.startWriter()
    ContextExtension.serializer.serialize(ext, w)
    w.toBytes.length
  }

  protected def boxSerializedSize(box: ErgoBox): Int = {
    val w = SigmaSerializer.startWriter()
    ErgoBox.sigmaSerializer.serialize(box, w)
    w.toBytes.length
  }

  protected def verifyMulti(
      inputs: IndexedSeq[ErgoBox],
      exts: IndexedSeq[ContextExtension],
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      secrets: Seq[DLogProverInput] = Seq.empty
  ): Try[(Boolean, IndexedSeq[Long])] = Try {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val utx = new UnsignedErgoLikeTransaction(
        inputs.zip(exts).map { case (b, e) => new UnsignedInput(b.id, e) },
        IndexedSeq.empty,
        outputs
      )
      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput], idx: Int) =
        new ErgoLikeContext(
          AvlTreeData.dummy,
          Colls.emptyColl[Header],
          preHeader(height),
          IndexedSeq.empty,
          inputs,
          tx,
          idx,
          exts(idx),
          ValidationRules.currentSettings,
          CostLimit,
          0L,
          VersionContext.V6SoftForkVersion
        )
      val prover   = new SigmaPropProver(secrets)
      val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      val prs = inputs.indices.map { i =>
        val res = prover.prove(inputs(i).ergoTree, ctxFor(utx, i), utx.messageToSign).get
        ProverResult(res.proof, exts(i))
      }
      val stx = utx.toSigned(prs)
      val res = inputs.indices.map(i => verifier.verify(inputs(i).ergoTree, ctxFor(stx, i), prs(i), stx.messageToSign).get)
      (res.forall(_._1), res.map(_._2))
    }
  }

  protected def verifySingle(
      inputBox: ErgoBox,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      ext: ContextExtension = ContextExtension.empty,
      secrets: Seq[DLogProverInput] = Seq.empty
  ): Try[(Boolean, Long)] =
    verifyMulti(IndexedSeq(inputBox), IndexedSeq(ext), outputs, height, secrets).map { case (ok, costs) => (ok, costs.head) }

  protected def assertRejected(res: Try[(Boolean, _)], label: String): Unit =
    assert(!res.map(_._1).getOrElse(false), s"SECURITY FAILURE [$label]: unexpectedly verified true ($res)")

}
