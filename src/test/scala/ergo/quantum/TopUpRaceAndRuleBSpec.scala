package ergo.quantum

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, R8, R9, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.funsuite.AnyFunSuite
import scorex.crypto.hash.Blake2b256
import scorex.util.encode.Base16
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

import scala.util.{Failure, Success, Try}

/**
  * Comprehensive hardening, adversarial regression, interoperability, and deterministic mainnet
  * node-cost benchmark suite (`sigma-state 6.0.3`, `treeVersion = 3`, `v2-hardened`):
  *   1. V1 any-height top-up race removal, canonical miner fee enforcement, co-spend rejection,
  *      register-padding bound, and Eltoo value-neutral 3-year refresh across all 9 stateful families.
  *   2. Hardened merge-only `VaultDepositBoxScript` (pins NFT + vaultScriptHash + R5 expectedRoot +
  *      `totalDepErg` + canonical miner fee + exact `age < 1,051,200` boundary), with discriminating
  *      per-input probes for CommitReveal, Hybrid hot-key, Eltoo timeout, P2PK NFT holder,
  *      two-step rent-recreated attacker-root hijack, and multi-deposit double-satisfaction.
  *   3. Rule B (`SLIP-0010 ed25519` / `"ergo-pq/v1"`) cross-project test vectors (#5385), including
  *      chain-code half and `expand` 48-byte SLH-DSA seed check, plus L5-256 XMSS spend.
  *   4. Deterministic matched `n = 32` mainnet node-cost projections (`+13,003` fixed 1-in/2-out +
  *      `+400` token access = `13,403` for 1-NFT spends; plus realistic fee-bearing 1-in/3-out
  *      `+13,701`), rejected-forgery verification costs, 10 sequential leaves `0..9`, and zero-fork
  *      stub-tree (`executeFromVar[SigmaProp](7)`) box/rent/refresh serialization measurements.
  */
class TopUpRaceAndRuleBSpec extends AnyFunSuite {

  private val CostLimit: Long       = 1_000_000L
  private val OneErg: Long          = 1_000_000_000L
  private val DummyTxId: ModifierId = bytesToId(WotsPlus.randomBytes(32, 20261205L))

  // Mainnet consensus parameters (verified at height 1,885,184 [#5369] and live v6.0.8 node height 1,931,595-1,931,597):
  private val MainnetTxInitCost: Long       = 10_000L
  private val MainnetPerInputCost: Long     = 2_407L
  private val MainnetPerOutputCost: Long    = 298L
  private val MainnetTokenAccessCost: Long  = 100L
  private val MainnetMaxBlockCost: Long     = 8_001_091L
  private val MainnetMaxBlockSize: Long     = 1_271_009L
  private val StorageFeePerByte: Long       = 1_250_000L // nanoERG per byte per 4 years

  // Deterministic secp256k1 test keys (zero randomness in benchmark or regression fixtures)
  private val DetRecipSk    = DLogProverInput(new java.math.BigInteger("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff", 16))
  private val DetFunderSk   = DLogProverInput(new java.math.BigInteger("2233445566778899001122334455667788990011223344556677889900112233", 16))
  private val DetHotSk      = DLogProverInput(new java.math.BigInteger("3344556677889900112233445566778899001122334455667788990011223344", 16))
  private val DetAttackerSk = DLogProverInput(new java.math.BigInteger("4455667788990011223344556677889900112233445566778899001122334455", 16))

  private def p2pkTree(sk: DLogProverInput): ErgoTree =
    ErgoTree.fromProposition(
      ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
      sk.publicImage
    )

  private val DetRecipTree: ErgoTree    = p2pkTree(DetRecipSk)
  private val DetFunderTree: ErgoTree   = p2pkTree(DetFunderSk)
  private val DetAttackerTree: ErgoTree = p2pkTree(DetAttackerSk)
  private val MinerFeeTree: ErgoTree    = QuantumVaultContracts.CanonicalMinerFeeErgoTree

  private def mainnetFixedNodeCharge(numInputs: Int, numOutputs: Int): Long =
    MainnetTxInitCost + numInputs.toLong * MainnetPerInputCost + numOutputs.toLong * MainnetPerOutputCost

  /**
    * ErgoBoxAssetExtractor deterministic token-access cost:
    *   (totalInTokens + totalOutTokens + uniqueInTokens + uniqueOutTokens) * tokenAccessCost
    * For a 1-NFT continuing spend: (1 + 1 + 1 + 1) * 100 = 400.
    */
  private def mainnetTokenAccessCharge(inTokens: Int, outTokens: Int, uniqueIn: Int, uniqueOut: Int): Long =
    (inTokens + outTokens + uniqueIn + uniqueOut).toLong * MainnetTokenAccessCost

  private def tok(nft: Array[Byte]): (TokenId, Long) = (Digest32Coll @@ nft.toColl, 1L)

  private def preHeader(h: Int): CPreHeader =
    CPreHeader(
      version = 3.toByte,
      parentId = WotsPlus.randomBytes(32, h.toLong).toColl,
      timestamp = 1764500000000L + h.toLong * 120_000L,
      nBits = 19857408L,
      height = h,
      minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
      votes = Array[Byte](0, 0, 0).toColl
    )

  private def boxSerializedSize(box: ErgoBox): Int = {
    val w = SigmaSerializer.startWriter()
    ErgoBox.sigmaSerializer.serialize(box, w)
    w.toBytes.length
  }

  private def txSerializedSize(tx: ErgoLikeTransaction): Int = {
    val w = SigmaSerializer.startWriter()
    ErgoLikeTransactionSerializer.serialize(tx, w)
    w.toBytes.length
  }

  /**
    * Discriminating per-input evaluator: proves and verifies EACH input individually against the
    * shared transaction context so negative tests assert WHICH input reduced to false (never passing
    * vacuously due to a missing companion secret or harness exception).
    */
  private def evaluatePerInput(
      inputs: IndexedSeq[ErgoBox],
      exts: IndexedSeq[ContextExtension],
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      secrets: Seq[DLogProverInput] = Seq.empty
  ): IndexedSeq[Boolean] =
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
      val proved   = inputs.indices.map(i => prover.prove(inputs(i).ergoTree, ctxFor(utx, i), utx.messageToSign))
      val prs = inputs.indices.map { i =>
        proved(i) match {
          case Success(p) => ProverResult(p.proof, exts(i))
          case Failure(_) => ProverResult(Array.emptyByteArray, exts(i))
        }
      }
      val stx = utx.toSigned(prs)
      inputs.indices.map { i =>
        proved(i) match {
          case Success(_) =>
            verifier.verify(inputs(i).ergoTree, ctxFor(stx, i), prs(i), stx.messageToSign).get._1
          case Failure(ex) if ex.getMessage != null && (ex.getMessage.contains("reduced to false") || ex.getMessage.contains("TrivialProp(false)")) =>
            false
          case Failure(_) =>
            // Confirm via direct verifier that the input script evaluates to false cleanly (no crash)
            verifier.verify(inputs(i).ergoTree, ctxFor(stx, i), prs(i), stx.messageToSign) match {
              case Success((ok, _)) => ok
              case Failure(vex)     => fail(s"Unexpected verifier exception on input $i: ${vex.getMessage}", vex)
            }
        }
      }
    }

  private def verifyMulti(
      inputs: IndexedSeq[ErgoBox],
      exts: IndexedSeq[ContextExtension],
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      secrets: Seq[DLogProverInput] = Seq.empty
  ): Try[(Boolean, IndexedSeq[Long], ErgoLikeTransaction)] = Try {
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
        val prRes = prover.prove(inputs(i).ergoTree, ctxFor(utx, i), utx.messageToSign).get
        ProverResult(prRes.proof, exts(i))
      }
      val stx = utx.toSigned(prs)
      val res = inputs.indices.map(i => verifier.verify(inputs(i).ergoTree, ctxFor(stx, i), prs(i), stx.messageToSign).get)
      (res.forall(_._1), res.map(_._2), stx)
    }
  }

  private def verifySingle(
      inputBox: ErgoBox,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      ext: ContextExtension = ContextExtension.empty
  ): Try[(Boolean, Long, ErgoLikeTransaction)] =
    verifyMulti(IndexedSeq(inputBox), IndexedSeq(ext), outputs, height).map { case (ok, costs, tx) => (ok, costs.head, tx) }

  /** Directly invoke SigmaPropVerifier with an empty Schnorr proof to measure exact rejected-forgery verification cost. */
  private def verifyRawDirect(
      inputBox: ErgoBox,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      ext: ContextExtension
  ): Try[(Boolean, Long)] = Try {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val pr  = ProverResult(Array.emptyByteArray, ext)
      val stx = new ErgoLikeTransaction(
        IndexedSeq(new Input(inputBox.id, pr)),
        IndexedSeq.empty,
        outputs
      )
      val ctx = new ErgoLikeContext(
        AvlTreeData.dummy,
        Colls.emptyColl[Header],
        preHeader(height),
        IndexedSeq.empty,
        IndexedSeq(inputBox),
        stx,
        0,
        ext,
        ValidationRules.currentSettings,
        CostLimit,
        0L,
        VersionContext.V6SoftForkVersion
      )
      val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      verifier.verify(inputBox.ergoTree, ctx, pr, stx.messageToSign).get
    }
  }

  // =================================================================================================
  // 1. V1 TOP-UP RACE, CANONICAL FEE, PADDING BOUND & ELTOO VALUE-NEUTRALITY ACROSS ALL 9 FAMILIES
  // =================================================================================================
  test("1. V1 Top-Up Race, Canonical Miner Fee, Co-Spend Rejection & Eltoo Value-Neutral Refresh across all 9 stateful families") {
    val h0     = 1_900_000
    val hRent  = h0 + QuantumVaultContracts.DefaultStorageRentAge
    val nft    = WotsPlus.randomBytes(32, 10001L)
    val seed   = WotsPlus.randomBytes(32, 10002L)
    val tier   = WotsPlus.L5_256
    val (tree, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.statefulWotsVaultScript(tier),
      QuantumVaultContracts.wotsEnv(nft, 4)
    )
    val xmss = WotsPlus.buildXmssTree(tier, 4, seed, nft, 0.toByte)

    val vaultBox0 = new ErgoBox(
      100L * OneErg, tree, Colls.fromItems(tok(nft)),
      Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(xmss.root)),
      DummyTxId, 0.toShort, h0
    )
    val funderBox = new ErgoBox(OneErg, DetFunderTree, Colls.emptyColl, Map.empty, DummyTxId, 1.toShort, h0)

    // Legitimate owner spend at leaf #0 passes
    val ownerSucc = new ErgoBoxCandidate(75L * OneErg, tree, h0 + 1, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(1), R5 -> ByteArrayConstant(xmss.root)))
    val ownerOuts = IndexedSeq(ownerSucc, new ErgoBoxCandidate(25L * OneErg, DetRecipTree, h0 + 1))
    val sig0      = xmss.signOutputs(0, WotsPlus.outputsDigest(ownerOuts))
    val ext0      = ContextExtension(Map(0.toByte -> ByteArrayConstant(sig0.rAndSig), 1.toByte -> ByteArrayConstant(sig0.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))
    assert(verifySingle(vaultBox0, ownerOuts, h0 + 1, ext0).get._1)

    // Balanced legacy-shaped 2-input +0.10 ERG top-up (with REAL signed funderBox!) -> vaultBox0 explicitly rejects!
    val balancedTopUpOuts = IndexedSeq(
      new ErgoBoxCandidate(100L * OneErg + 100_000_000L, tree, h0 + 1, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(xmss.root))),
      new ErgoBoxCandidate(900_000_000L, DetFunderTree, h0 + 1)
    )
    val topUpDec = evaluatePerInput(IndexedSeq(vaultBox0, funderBox), IndexedSeq(ContextExtension.empty, ContextExtension.empty), balancedTopUpOuts, h0 + 1, Seq(DetFunderSk))
    assert(topUpDec == IndexedSeq(false, true), s"Vault must reject balanced V1 top-up while funder passes; got $topUpDec")

    // Positive: 3-year SOLO rent refresh with CANONICAL miner fee 0.002 ERG PASSES!
    val soloRefSucc = new ErgoBoxCandidate(100L * OneErg - 2_000_000L, tree, hRent, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(xmss.root)))
    val soloRefFee  = new ErgoBoxCandidate(2_000_000L, MinerFeeTree, hRent)
    assert(verifySingle(vaultBox0, IndexedSeq(soloRefSucc, soloRefFee), hRent).get._1, "3-year solo rent refresh with canonical miner fee must pass")

    // Negative: Diverting 0.002 ERG fee to attacker P2PK during solo rent refresh MUST BE REJECTED!
    val divFeeOut = new ErgoBoxCandidate(2_000_000L, DetAttackerTree, hRent)
    assert(evaluatePerInput(IndexedSeq(vaultBox0), IndexedSeq(ContextExtension.empty), IndexedSeq(soloRefSucc, divFeeOut), hRent) == IndexedSeq(false))

    // Negative: Solo rent refresh draining vault below 2,000,000 nanoERG floor MUST BE REJECTED!
    val lowBox = new ErgoBox(2_500_000L, tree, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(xmss.root)), DummyTxId, 0.toShort, h0)
    val lowSucc = new ErgoBoxCandidate(1_500_000L, tree, hRent, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(xmss.root)))
    val lowFee  = new ErgoBoxCandidate(1_000_000L, MinerFeeTree, hRent)
    assert(evaluatePerInput(IndexedSeq(lowBox), IndexedSeq(ContextExtension.empty), IndexedSeq(lowSucc, lowFee), hRent) == IndexedSeq(false))

    // Register-padding cap check on 3-year rent refresh:
    // Note: `succ.bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1` bounds net serialized box growth to
    // at most +1 byte (accommodating a +1 B creationHeight VLQ step such as mainnet 2,097,152) and rejects
    // multi-byte register bloat (2-byte ByteConstant or 500-byte blob).
    val paddedTiny = new ErgoBoxCandidate(
      100L * OneErg, tree, hRent, Colls.fromItems(tok(nft)),
      Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(xmss.root), R6 -> ByteConstant(0.toByte))
    )
    assert(evaluatePerInput(IndexedSeq(vaultBox0), IndexedSeq(ContextExtension.empty), IndexedSeq(paddedTiny), hRent) == IndexedSeq(false))

    val paddedBlobs = new ErgoBoxCandidate(
      100L * OneErg, tree, hRent, Colls.fromItems(tok(nft)),
      Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(xmss.root), R6 -> ByteArrayConstant(WotsPlus.randomBytes(500, 99L)))
    )
    assert(evaluatePerInput(IndexedSeq(vaultBox0), IndexedSeq(ContextExtension.empty), IndexedSeq(paddedBlobs), hRent) == IndexedSeq(false))

    // Discriminating co-spend negative during 3-year solo rent refresh: funderBox signs validly (true), vaultBox0 rejects (`INPUTS.size == 1`)!
    val coSpendDec = evaluatePerInput(
      IndexedSeq(vaultBox0, funderBox),
      IndexedSeq(ContextExtension.empty, ContextExtension.empty),
      IndexedSeq(soloRefSucc, new ErgoBoxCandidate(OneErg + 2_000_000L, MinerFeeTree, hRent)),
      hRent,
      Seq(DetFunderSk)
    )
    assert(coSpendDec == IndexedSeq(false, true), s"Vault must reject co-spend during 3-year refresh; got $coSpendDec")

    // Verify balanced legacy-shaped +0.10 ERG top-up is explicitly rejected on ALL OTHER 8 STATEFUL FAMILIES!
    val hotPk = CGroupElement(DetHotSk.publicImage.value)
    def assertTopUpRejected(label: String, box: ErgoBox, succ: ErgoBoxCandidate): Unit = {
      val dec = evaluatePerInput(
        IndexedSeq(box, funderBox),
        IndexedSeq(ContextExtension.empty, ContextExtension.empty),
        IndexedSeq(succ, new ErgoBoxCandidate(900_000_000L, DetFunderTree, h0 + 1)),
        h0 + 1,
        Seq(DetFunderSk)
      )
      assert(dec == IndexedSeq(false, true), s"$label must reject balanced V1 top-up; got $dec")
    }

    // 2) CommitReveal
    val (crTree, _) = QuantumVaultContracts.compileV6(QuantumVaultContracts.CommitRevealVaultScript, QuantumVaultContracts.commitRevealEnv(nft))
    val crRegs = Map(R4 -> ByteArrayConstant(WotsPlus.randomBytes(32, 1L)), R5 -> IntConstant(0), R6 -> ByteArrayConstant(Array.emptyByteArray), R7 -> IntConstant(0), R8 -> IntConstant(0), R9 -> LongConstant(0L))
    assertTopUpRejected("CommitReveal",
      new ErgoBox(100L * OneErg, crTree, Colls.fromItems(tok(nft)), crRegs, DummyTxId, 0.toShort, h0),
      new ErgoBoxCandidate(100L * OneErg + 100_000_000L, crTree, h0 + 1, Colls.fromItems(tok(nft)), crRegs)
    )

    // 3) HybridEscape
    val (hyTree, _) = QuantumVaultContracts.compileV6(QuantumVaultContracts.hybridTimelockVetoVaultScript(tier), QuantumVaultContracts.hybridVaultEnv(nft, 4, 720))
    val hyRegs = Map(R4 -> GroupElementConstant(hotPk), R5 -> IntConstant(0), R6 -> IntConstant(0), R7 -> ByteArrayConstant(xmss.root), R8 -> IntConstant(0), R9 -> ByteArrayConstant(Array.emptyByteArray))
    assertTopUpRejected("HybridEscape",
      new ErgoBox(100L * OneErg, hyTree, Colls.fromItems(tok(nft)), hyRegs, DummyTxId, 0.toShort, h0),
      new ErgoBoxCandidate(100L * OneErg + 100_000_000L, hyTree, h0 + 1, Colls.fromItems(tok(nft)), hyRegs)
    )

    // 4) ThresholdDao (2-of-3)
    val (tDaoTree, _) = QuantumVaultContracts.compileV6(QuantumVaultContracts.thresholdDaoVaultScript(tier), QuantumVaultContracts.wotsEnv(nft, 4))
    val roots3 = Colls.fromItems(xmss.root.toColl, xmss.root.toColl, xmss.root.toColl)
    val tDaoRegs = Map(R4 -> CollectionConstant[SCollection[SByte.type]](roots3, SCollection.SByteArray), R5 -> IntArrayConstant(Array(0, 0, 0)))
    assertTopUpRejected("ThresholdDao",
      new ErgoBox(100L * OneErg, tDaoTree, Colls.fromItems(tok(nft)), tDaoRegs, DummyTxId, 0.toShort, h0),
      new ErgoBoxCandidate(100L * OneErg + 100_000_000L, tDaoTree, h0 + 1, Colls.fromItems(tok(nft)), tDaoRegs)
    )

    // 5) BridgeGuard3of5
    val (bgTree, _) = QuantumVaultContracts.compileV6(QuantumVaultContracts.bridgeGuardQuorum3of5Script(WotsPlus.L1_128), QuantumVaultContracts.wotsEnv(nft, 4))
    val xmssL1 = WotsPlus.buildXmssTree(WotsPlus.L1_128, 4, seed, nft, 0.toByte)
    val roots5 = Colls.fromItems((0 until 5).map(_ => xmssL1.root.toColl): _*)
    val bgRegs = Map(R4 -> CollectionConstant[SCollection[SByte.type]](roots5, SCollection.SByteArray), R5 -> IntArrayConstant(Array(0, 0, 0, 0, 0)))
    assertTopUpRejected("BridgeGuard3of5",
      new ErgoBox(100L * OneErg, bgTree, Colls.fromItems(tok(nft)), bgRegs, DummyTxId, 0.toShort, h0),
      new ErgoBoxCandidate(100L * OneErg + 100_000_000L, bgTree, h0 + 1, Colls.fromItems(tok(nft)), bgRegs)
    )

    // 6) AvlNullifier (Multi-Device Hash Vault)
    val avlNull = new AvlNullifierProver(nft)
    val (avlTree, _) = QuantumVaultContracts.compileV6(QuantumVaultContracts.avlNullifierWotsVaultScript(tier), QuantumVaultContracts.wotsEnv(nft, 4))
    val avlRegs = Map(R4 -> ByteArrayConstant(xmss.root), R5 -> AvlTreeConstant(avlNull.currentTreeData), R6 -> IntConstant(0))
    assertTopUpRejected("AvlNullifier",
      new ErgoBox(100L * OneErg, avlTree, Colls.fromItems(tok(nft)), avlRegs, DummyTxId, 0.toShort, h0),
      new ErgoBoxCandidate(100L * OneErg + 100_000_000L, avlTree, h0 + 1, Colls.fromItems(tok(nft)), avlRegs)
    )

    // 7) DynamicAvlDao
    val daoPrv = new AvlCommitteeProver(nft, tier)
    val daoAvl = daoPrv.bootstrapMembers(Seq(1L -> xmss.root, 2L -> WotsPlus.randomBytes(32, 2L)))
    val (daoTree, _) = QuantumVaultContracts.compileV6(QuantumVaultContracts.dynamicAvlDaoVaultScript(tier), QuantumVaultContracts.wotsEnv(nft, 4))
    val daoRegs = Map(R4 -> AvlTreeConstant(daoAvl), R5 -> IntConstant(2))
    assertTopUpRejected("DynamicAvlDao",
      new ErgoBox(100L * OneErg, daoTree, Colls.fromItems(tok(nft)), daoRegs, DummyTxId, 0.toShort, h0),
      new ErgoBoxCandidate(100L * OneErg + 100_000_000L, daoTree, h0 + 1, Colls.fromItems(tok(nft)), daoRegs)
    )

    // 8) EltooChannel + Value-Neutral 3-Year Refresh Verification
    val (chTree, _) = QuantumVaultContracts.compileV6(QuantumVaultContracts.pqEltooChannelScript(tier), QuantumVaultContracts.pqEltooChannelEnv(nft, 4, 144))
    val pHash = Blake2b256.hash(DetRecipTree.bytes)
    val chRegs = Map(R4 -> ByteArrayConstant(xmss.root), R5 -> ByteArrayConstant(xmss.root), R6 -> ByteArrayConstant(pHash), R7 -> ByteArrayConstant(pHash), R8 -> IntArrayConstant(Array(0, -1, 0)), R9 -> LongArrayConstant(Array(0L, 0L)))
    val chBox  = new ErgoBox(100L * OneErg, chTree, Colls.fromItems(tok(nft)), chRegs, DummyTxId, 0.toShort, h0)
    assertTopUpRejected("EltooChannel", chBox, new ErgoBoxCandidate(100L * OneErg + 100_000_000L, chTree, h0 + 1, Colls.fromItems(tok(nft)), chRegs))

    // Eltoo value-reducing refresh (-0.002 ERG) MUST BE REJECTED so 100%-allocated off-chain states stay solvent!
    val chReducedOuts = IndexedSeq(
      new ErgoBoxCandidate(100L * OneErg - 2_000_000L, chTree, hRent, Colls.fromItems(tok(nft)), chRegs),
      new ErgoBoxCandidate(2_000_000L, MinerFeeTree, hRent)
    )
    assert(evaluatePerInput(IndexedSeq(chBox), IndexedSeq(ContextExtension.empty), chReducedOuts, hRent) == IndexedSeq(false), "Eltoo MUST reject value-reducing rent refresh")

    // The P2PK input pays the canonical fee and receives the remaining change.
    val chNeutralSucc = new ErgoBoxCandidate(100L * OneErg, chTree, hRent, Colls.fromItems(tok(nft)), chRegs)
    val chNeutralOuts = IndexedSeq(
      chNeutralSucc,
      new ErgoBoxCandidate(1_000_000L, MinerFeeTree, hRent),
      new ErgoBoxCandidate(OneErg - 1_000_000L, DetFunderTree, hRent)
    )
    val chNeutralDec = evaluatePerInput(IndexedSeq(chBox, funderBox), IndexedSeq(ContextExtension.empty, ContextExtension.empty), chNeutralOuts, hRent, Seq(DetFunderSk))
    assert(chNeutralDec == IndexedSeq(true, true))
    assert(evaluatePerInput(IndexedSeq(chBox), IndexedSeq(ContextExtension.empty), IndexedSeq(chNeutralSucc), hRent) == IndexedSeq(true))

    // 9) InheritanceVault
    val (inhTree, _) = QuantumVaultContracts.compileV6(QuantumVaultContracts.pqInheritanceVaultScript(tier), QuantumVaultContracts.pqInheritanceEnv(nft, 4))
    val inhRegs = Map(R4 -> ByteArrayConstant(xmss.root), R5 -> ByteArrayConstant(xmss.root), R6 -> IntArrayConstant(Array(0, 0, 0, h0, 0)), R7 -> ByteArrayConstant(Array.emptyByteArray))
    assertTopUpRejected("InheritanceVault",
      new ErgoBox(100L * OneErg, inhTree, Colls.fromItems(tok(nft)), inhRegs, DummyTxId, 0.toShort, h0),
      new ErgoBoxCandidate(100L * OneErg + 100_000_000L, inhTree, h0 + 1, Colls.fromItems(tok(nft)), inhRegs)
    )
  }

  // =================================================================================================
  // 2. HARDENED MERGE-ONLY VAULT DEPOSIT BOX (F1, F2, P1..P6, DOUBLE-SATISFACTION & EXACT BOUNDARY)
  // =================================================================================================
  test("2. VaultDepositBox enforces merge-only conservation, pins NFT+scriptHash+root, blocks F1/F2 hijacks, and hits exact 1,051,200 boundary") {
    val h0   = 1_900_000
    val nft  = WotsPlus.randomBytes(32, 20001L)
    val seed = WotsPlus.randomBytes(32, 20002L)
    val tier = WotsPlus.L5_256
    val (vaultTree, vaultBytes) = QuantumVaultContracts.compileV6(QuantumVaultContracts.statefulWotsVaultScript(tier), QuantumVaultContracts.wotsEnv(nft, 4))
    val vaultHash = Blake2b256.hash(vaultBytes)
    val xmss      = WotsPlus.buildXmssTree(tier, 4, seed, nft, 0.toByte)
    val (depTree, depBytes) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.VaultDepositBoxScript,
      QuantumVaultContracts.vaultDepositEnv(nft, vaultHash, xmss.root)
    )
    assert(depBytes.length == 473, s"Expected hardened VaultDepositBox ErgoTree 473 B, got ${depBytes.length} B")

    val vaultBox = new ErgoBox(100L * OneErg, vaultTree, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(xmss.root)), DummyTxId, 0.toShort, h0)
    val depBox1  = new ErgoBox(5L * OneErg, depTree, Colls.emptyColl, Map.empty, DummyTxId, 1.toShort, h0 + 1)
    val depBox2  = new ErgoBox(3L * OneErg, depTree, Colls.emptyColl, Map.empty, DummyTxId, 2.toShort, h0 + 2)

    // 2.1 Happy Path: Owner merges BOTH deposit boxes (+8 ERG, 0.001 ERG canonical miner fee) into SingleDeviceHashVault!
    val mergedSucc = new ErgoBoxCandidate(108L * OneErg - 1_000_000L, vaultTree, h0 + 5, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(1), R5 -> ByteArrayConstant(xmss.root)))
    val sweepOuts  = IndexedSeq(mergedSucc, new ErgoBoxCandidate(1_000_000L, MinerFeeTree, h0 + 5))
    val sweepSig   = xmss.signOutputs(0, WotsPlus.outputsDigest(sweepOuts))
    val sweepExt   = ContextExtension(Map(0.toByte -> ByteArrayConstant(sweepSig.rAndSig), 1.toByte -> ByteArrayConstant(sweepSig.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))

    val (okSweep, costsSweep, _) = verifyMulti(
      IndexedSeq(vaultBox, depBox1, depBox2),
      IndexedSeq(sweepExt, ContextExtension.empty, ContextExtension.empty),
      sweepOuts,
      h0 + 5
    ).get
    assert(okSweep, "Owner WOTS+ merge sweep of 2 deposit boxes must pass")
    info(s"[HARDENED VAULT DEPOSIT BOX] ErgoTree=${depBytes.length} B | 2-deposit merge ok=true | depCost=${costsSweep(1)}")

    // 2.2 Multi-deposit double-satisfaction negative: 5 + 3 ERG deposits, but outV only receives +5 ERG (3 ERG diverted) -> deposit boxes reject!
    val dsOuts = IndexedSeq(
      new ErgoBoxCandidate(105L * OneErg, vaultTree, h0 + 5, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(1), R5 -> ByteArrayConstant(xmss.root))),
      new ErgoBoxCandidate(3L * OneErg, MinerFeeTree, h0 + 5)
    )
    val dsSig = xmss.signOutputs(0, WotsPlus.outputsDigest(dsOuts))
    val dsExt = ContextExtension(Map(0.toByte -> ByteArrayConstant(dsSig.rAndSig), 1.toByte -> ByteArrayConstant(dsSig.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))
    val dsDec = evaluatePerInput(IndexedSeq(vaultBox, depBox1, depBox2), IndexedSeq(dsExt, ContextExtension.empty, ContextExtension.empty), dsOuts, h0 + 5)
    assert(dsDec == IndexedSeq(true, false, false), s"Double-satisfaction must be rejected by deposit boxes; got $dsDec")

    // 2.3 Non-canonical fee diversion on deposit merge (OUTPUTS(1) = 0.001 ERG to attacker P2PK) -> deposit box rejects!
    val divOuts = IndexedSeq(mergedSucc, new ErgoBoxCandidate(1_000_000L, DetAttackerTree, h0 + 5))
    val divSig  = xmss.signOutputs(0, WotsPlus.outputsDigest(divOuts))
    val divExt  = ContextExtension(Map(0.toByte -> ByteArrayConstant(divSig.rAndSig), 1.toByte -> ByteArrayConstant(divSig.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))
    val divDec  = evaluatePerInput(IndexedSeq(vaultBox, depBox1, depBox2), IndexedSeq(divExt, ContextExtension.empty, ContextExtension.empty), divOuts, h0 + 5)
    assert(divDec == IndexedSeq(true, false, false), s"Non-canonical fee output must be rejected by deposit boxes; got $divDec")

    // 2.4 Stub-tree wrapped SingleDeviceHashVault also cleanly sweeps its pinned VaultDepositBox!
    val verifierAst = QuantumVaultContracts.serializeStandaloneVerifier(vaultTree)
    val (stubTree, stubBytes) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.stubHashPinnedVaultScript(7),
      QuantumVaultContracts.stubHashPinnedEnv(Blake2b256.hash(verifierAst))
    )
    val (stubDepTree, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.VaultDepositBoxScript,
      QuantumVaultContracts.vaultDepositEnv(nft, Blake2b256.hash(stubBytes), xmss.root)
    )
    val stubVaultBox = new ErgoBox(100L * OneErg, stubTree, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(xmss.root)), DummyTxId, 0.toShort, h0)
    val stubDepBox   = new ErgoBox(5L * OneErg, stubDepTree, Colls.emptyColl, Map.empty, DummyTxId, 1.toShort, h0 + 1)
    val stubMergeOuts = IndexedSeq(new ErgoBoxCandidate(105L * OneErg, stubTree, h0 + 5, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(1), R5 -> ByteArrayConstant(xmss.root))))
    val stubSig = xmss.signOutputs(0, WotsPlus.outputsDigest(stubMergeOuts))
    val stubExt = ContextExtension(Map(0.toByte -> ByteArrayConstant(stubSig.rAndSig), 1.toByte -> ByteArrayConstant(stubSig.authPathFlat), 2.toByte -> ByteConstant(0.toByte), 7.toByte -> ByteArrayConstant(verifierAst)))
    assert(evaluatePerInput(IndexedSeq(stubVaultBox, stubDepBox), IndexedSeq(stubExt, ContextExtension.empty), stubMergeOuts, h0 + 5) == IndexedSeq(true, true))

    // 2.5 Exact 4-year StoragePeriod boundary (V2): age 1,051,199 ACCEPTED vs age 1,051,200 REJECTED by deposit box!
    val hBoundaryOk  = h0 + 1_051_199
    val bOkOuts      = IndexedSeq(new ErgoBoxCandidate(105L * OneErg, vaultTree, hBoundaryOk, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(1), R5 -> ByteArrayConstant(xmss.root))))
    val bOkSig       = xmss.signOutputs(0, WotsPlus.outputsDigest(bOkOuts))
    val bOkExt       = ContextExtension(Map(0.toByte -> ByteArrayConstant(bOkSig.rAndSig), 1.toByte -> ByteArrayConstant(bOkSig.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))
    assert(evaluatePerInput(IndexedSeq(vaultBox, depBox1), IndexedSeq(bOkExt, ContextExtension.empty), bOkOuts, hBoundaryOk) == IndexedSeq(true, true))

    val hBoundaryExp = h0 + 1_051_200
    val bExpOuts     = IndexedSeq(new ErgoBoxCandidate(105L * OneErg, vaultTree, hBoundaryExp, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(1), R5 -> ByteArrayConstant(xmss.root))))
    val bExpSig      = xmss.signOutputs(0, WotsPlus.outputsDigest(bExpOuts))
    val bExpExt      = ContextExtension(Map(0.toByte -> ByteArrayConstant(bExpSig.rAndSig), 1.toByte -> ByteArrayConstant(bExpSig.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))
    assert(
      evaluatePerInput(IndexedSeq(vaultBox, depBox1), IndexedSeq(bExpExt, ContextExtension.empty), bExpOuts, hBoundaryExp) == IndexedSeq(true, false),
      "Age == 1,051,200 MUST be accepted by vault WOTS+ yet rejected by VaultDepositBox!"
    )

    // 2.6a F1 Regression Probe P2a (CommitReveal Arm) -> CommitReveal accepts, VaultDepositBox rejects!
    val (crTree, _) = QuantumVaultContracts.compileV6(QuantumVaultContracts.CommitRevealVaultScript, QuantumVaultContracts.commitRevealEnv(nft, antiGriefBond = 2L * OneErg))
    val crBox = new ErgoBox(100L * OneErg, crTree, Colls.fromItems(tok(nft)), Map(R4 -> ByteArrayConstant(xmss.root), R5 -> IntConstant(0), R6 -> ByteArrayConstant(Array.emptyByteArray), R7 -> IntConstant(0), R8 -> IntConstant(0), R9 -> LongConstant(0L)), DummyTxId, 0.toShort, h0)
    val crArmSucc = new ErgoBoxCandidate(102L * OneErg, crTree, h0 + 5, Colls.fromItems(tok(nft)), Map(R4 -> ByteArrayConstant(xmss.root), R5 -> IntConstant(1), R6 -> ByteArrayConstant(WotsPlus.randomBytes(32, 77L)), R7 -> IntConstant(h0 + 5 + 10), R8 -> IntConstant(0), R9 -> LongConstant(100L * OneErg)))
    val crArmOuts = IndexedSeq(crArmSucc, new ErgoBoxCandidate(3L * OneErg, DetAttackerTree, h0 + 5))
    assert(evaluatePerInput(IndexedSeq(crBox, depBox1), IndexedSeq(ContextExtension.empty, ContextExtension.empty), crArmOuts, h0 + 5) == IndexedSeq(true, false))

    // 2.6b F1 Regression Probe P2b (CommitReveal TimeoutSlash) -> CommitReveal accepts, VaultDepositBox rejects!
    val crArmedBox = new ErgoBox(102L * OneErg, crTree, Colls.fromItems(tok(nft)), Map(R4 -> ByteArrayConstant(xmss.root), R5 -> IntConstant(1), R6 -> ByteArrayConstant(WotsPlus.randomBytes(32, 77L)), R7 -> IntConstant(h0 + 15), R8 -> IntConstant(0), R9 -> LongConstant(100L * OneErg)), DummyTxId, 0.toShort, h0 + 5)
    val hSlash = h0 + 15 + 50 + 10
    val crSlashSucc = new ErgoBoxCandidate(102L * OneErg, crTree, hSlash, Colls.fromItems(tok(nft)), Map(R4 -> ByteArrayConstant(xmss.root), R5 -> IntConstant(0), R6 -> ByteArrayConstant(Array.emptyByteArray), R7 -> IntConstant(0), R8 -> IntConstant(1), R9 -> LongConstant(0L)))
    val crSlashOuts = IndexedSeq(crSlashSucc, new ErgoBoxCandidate(5L * OneErg, DetAttackerTree, hSlash))
    assert(evaluatePerInput(IndexedSeq(crArmedBox, depBox1), IndexedSeq(ContextExtension.empty, ContextExtension.empty), crSlashOuts, hSlash) == IndexedSeq(true, false))

    // 2.7 F1 Regression Probe P3 (Hybrid Hot-Key Arm with REAL DetHotSk!) -> Hybrid accepts, VaultDepositBox rejects!
    val (hyTree, _) = QuantumVaultContracts.compileV6(QuantumVaultContracts.hybridTimelockVetoVaultScript(tier), QuantumVaultContracts.hybridVaultEnv(nft, 4, 720))
    val hotPkGE = CGroupElement(DetHotSk.publicImage.value)
    val hyBox = new ErgoBox(100L * OneErg, hyTree, Colls.fromItems(tok(nft)), Map(R4 -> GroupElementConstant(hotPkGE), R5 -> IntConstant(0), R6 -> IntConstant(0), R7 -> ByteArrayConstant(xmss.root), R8 -> IntConstant(0), R9 -> ByteArrayConstant(Array.emptyByteArray)), DummyTxId, 0.toShort, h0)
    val hyArmSucc = new ErgoBoxCandidate(100L * OneErg, hyTree, h0 + 5, Colls.fromItems(tok(nft)), Map(R4 -> GroupElementConstant(hotPkGE), R5 -> IntConstant(1), R6 -> IntConstant(0), R7 -> ByteArrayConstant(xmss.root), R8 -> IntConstant(h0 + 5 + 720), R9 -> ByteArrayConstant(WotsPlus.randomBytes(32, 88L))))
    val hyArmOuts = IndexedSeq(hyArmSucc, new ErgoBoxCandidate(5L * OneErg, DetAttackerTree, h0 + 5))
    assert(evaluatePerInput(IndexedSeq(hyBox, depBox1), IndexedSeq(ContextExtension.empty, ContextExtension.empty), hyArmOuts, h0 + 5, Seq(DetHotSk)) == IndexedSeq(true, false))

    // 2.8 F1 Regression Probe P4 (Eltoo TimeoutFinalize) -> Eltoo accepts, VaultDepositBox rejects!
    val (elTree, _) = QuantumVaultContracts.compileV6(QuantumVaultContracts.pqEltooChannelScript(tier), QuantumVaultContracts.pqEltooChannelEnv(nft, 4, 144))
    val pHash = Blake2b256.hash(DetRecipTree.bytes)
    val elBox = new ErgoBox(100L * OneErg, elTree, Colls.fromItems(tok(nft)), Map(R4 -> ByteArrayConstant(xmss.root), R5 -> ByteArrayConstant(xmss.root), R6 -> ByteArrayConstant(pHash), R7 -> ByteArrayConstant(pHash), R8 -> IntArrayConstant(Array(1, 0, h0 + 10)), R9 -> LongArrayConstant(Array(60L * OneErg, 40L * OneErg))), DummyTxId, 0.toShort, h0)
    val receipt = Map[org.ergoplatform.ErgoBox.NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](R4 -> ByteArrayConstant(elBox.id))
    val elOuts = IndexedSeq(new ErgoBoxCandidate(60L * OneErg, DetRecipTree, h0 + 10, additionalRegisters = receipt), new ErgoBoxCandidate(40L * OneErg, DetRecipTree, h0 + 10, additionalRegisters = receipt), new ErgoBoxCandidate(5L * OneErg, DetAttackerTree, h0 + 10))
    assert(evaluatePerInput(IndexedSeq(elBox, depBox1), IndexedSeq(ContextExtension.empty, ContextExtension.empty), elOuts, h0 + 10) == IndexedSeq(true, false))

    // 2.9 F2 Regression Probe P5 (Plain P2PK NFT holder with REAL DetAttackerSk!) -> P2PK accepts, VaultDepositBox rejects!
    val p2pkNftBox = new ErgoBox(OneErg, DetAttackerTree, Colls.fromItems(tok(nft)), Map.empty, DummyTxId, 0.toShort, h0)
    val p2pkOuts   = IndexedSeq(new ErgoBoxCandidate(6L * OneErg, DetAttackerTree, h0 + 5, Colls.fromItems(tok(nft))))
    assert(evaluatePerInput(IndexedSeq(p2pkNftBox, depBox1), IndexedSeq(ContextExtension.empty, ContextExtension.empty), p2pkOuts, h0 + 5, Seq(DetAttackerSk)) == IndexedSeq(true, false))

    // 2.10 F2 Two-Step Rent-Recreated Vault Hijack: Attacker recreates exact same vaultTree + nft, but with R5 = attackerXmss.root!
    val attackerXmss = WotsPlus.buildXmssTree(tier, 4, WotsPlus.randomBytes(32, 99999L), nft, 0.toByte)
    val hijackedVaultBox = new ErgoBox(OneErg, vaultTree, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(attackerXmss.root)), DummyTxId, 0.toShort, h0)
    val hijackOuts = IndexedSeq(new ErgoBoxCandidate(6L * OneErg, vaultTree, h0 + 5, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(1), R5 -> ByteArrayConstant(attackerXmss.root))))
    val hijackSig  = attackerXmss.signOutputs(0, WotsPlus.outputsDigest(hijackOuts))
    val hijackExt  = ContextExtension(Map(0.toByte -> ByteArrayConstant(hijackSig.rAndSig), 1.toByte -> ByteArrayConstant(hijackSig.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))
    assert(
      evaluatePerInput(IndexedSeq(hijackedVaultBox, depBox1), IndexedSeq(hijackExt, ContextExtension.empty), hijackOuts, h0 + 5) == IndexedSeq(true, false),
      "Two-step rent-recreated vault with attacker's XMSS root MUST be rejected by expectedRoot pin!"
    )

    // 2.10b Isolated single-fault probes (D1: wrong NFT with same script & root; D2: wrong scriptHash with same NFT & root)
    val otherNft = WotsPlus.randomBytes(32, 20099L)
    val (depWrongNftTree, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.VaultDepositBoxScript,
      QuantumVaultContracts.vaultDepositEnv(otherNft, vaultHash, xmss.root)
    )
    val depWrongNft = new ErgoBox(5L * OneErg, depWrongNftTree, Colls.emptyColl, Map.empty, DummyTxId, 3.toShort, h0 + 1)
    val d1Outs = IndexedSeq(new ErgoBoxCandidate(105L * OneErg, vaultTree, h0 + 5, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(1), R5 -> ByteArrayConstant(xmss.root))))
    val d1Sig  = xmss.signOutputs(0, WotsPlus.outputsDigest(d1Outs))
    val d1Ext  = ContextExtension(Map(0.toByte -> ByteArrayConstant(d1Sig.rAndSig), 1.toByte -> ByteArrayConstant(d1Sig.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))
    assert(evaluatePerInput(IndexedSeq(vaultBox, depWrongNft), IndexedSeq(d1Ext, ContextExtension.empty), d1Outs, h0 + 5) == IndexedSeq(true, false), "D1: wrong vaultNftId pin alone must reject")

    val (_, d6Bytes) = QuantumVaultContracts.compileV6(QuantumVaultContracts.statefulWotsVaultScript(tier), QuantumVaultContracts.wotsEnv(nft, 6))
    val (depWrongHashTree, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.VaultDepositBoxScript,
      QuantumVaultContracts.vaultDepositEnv(nft, Blake2b256.hash(d6Bytes), xmss.root)
    )
    val depWrongHash = new ErgoBox(5L * OneErg, depWrongHashTree, Colls.emptyColl, Map.empty, DummyTxId, 4.toShort, h0 + 1)
    assert(evaluatePerInput(IndexedSeq(vaultBox, depWrongHash), IndexedSeq(d1Ext, ContextExtension.empty), d1Outs, h0 + 5) == IndexedSeq(true, false), "D2: wrong vaultScriptHash pin alone must reject")

    // 2.11 Co-spend during 3-year solo rent refresh: BOTH vault (INPUTS.size == 1) AND deposit (diverted output) reject!
    val hRent = h0 + QuantumVaultContracts.DefaultStorageRentAge
    val stealOuts = IndexedSeq(
      new ErgoBoxCandidate(100L * OneErg, vaultTree, hRent, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(xmss.root))),
      new ErgoBoxCandidate(5L * OneErg, DetAttackerTree, hRent)
    )
    assert(evaluatePerInput(IndexedSeq(vaultBox, depBox1), IndexedSeq(ContextExtension.empty, ContextExtension.empty), stealOuts, hRent) == IndexedSeq(false, false))
  }

  // =================================================================================================
  // 3. RULE B (#5385) CROSS-PROJECT VECTORS + CHAIN CODE + EXPAND + QUANTUM VAULT ADAPTER
  // =================================================================================================
  test("3. Rule B (SLIP-0010 ed25519 / 'ergo-pq/v1') reproduces all #5385 vectors, chain code, expand(48), and drives an L5-256 spend") {
    val mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

    // BIP39 standard check ("TREZOR" passphrase)
    val trezorSeed = RuleBKeyDerivation.bip39Seed(mnemonic, "TREZOR")
    assert(
      Base16.encode(trezorSeed) == "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
    )

    // Guard check: deriveRoot requires exact 64-byte BIP39 seed; expand requires non-empty printable ASCII; experimental scheme in 100..255
    intercept[IllegalArgumentException](RuleBKeyDerivation.deriveRoot(new Array[Byte](32)))
    intercept[IllegalArgumentException](RuleBKeyDerivation.deriveHardenedChild(RuleBKeyDerivation.deriveRoot(trezorSeed), -1))
    for (scheme <- Seq(0, 256))
      intercept[IllegalArgumentException](RuleBKeyDerivation.deriveLeaf(trezorSeed, 0, scheme, 0, 0))
    assert(RuleBKeyDerivation.deriveLeaf(trezorSeed, 0, 255, 0, 0).length == 32)
    assert(RuleBKeyDerivation.deriveHardenedChild(RuleBKeyDerivation.deriveRoot(trezorSeed), 256).key.length == 32)
    val dummyLeaf = new Array[Byte](32)
    intercept[IllegalArgumentException](RuleBKeyDerivation.expand(dummyLeaf, "", 32))
    intercept[IllegalArgumentException](RuleBKeyDerivation.expand(dummyLeaf, "bad\nlabel", 32))
    intercept[IllegalArgumentException](RuleBKeyDerivation.expand(dummyLeaf, "caf\u00e9", 32))
    intercept[IllegalArgumentException](RuleBKeyDerivation.expand(dummyLeaf, "ok", 0))
    intercept[IllegalArgumentException](RuleBKeyDerivation.expand(dummyLeaf, "ok", 65))
    intercept[IllegalArgumentException](RuleBKeyDerivation.deriveQuantumVaultSeed(trezorSeed, scheme = 0))
    intercept[IllegalArgumentException](RuleBKeyDerivation.deriveQuantumVaultSeed(trezorSeed, scheme = 2))
    intercept[IllegalArgumentException](RuleBKeyDerivation.deriveQuantumVaultSeed(trezorSeed, scheme = 50))
    intercept[IllegalArgumentException](RuleBKeyDerivation.deriveQuantumVaultSeed(trezorSeed, scheme = 101))
    intercept[IllegalArgumentException](RuleBKeyDerivation.deriveQuantumVaultSeed(trezorSeed, scheme = 256))

    // #5385 published Rule B vectors (empty passphrase)
    val seed = RuleBKeyDerivation.bip39Seed(mnemonic, "")
    assert(Base16.encode(seed).startsWith("5eb00bbd") && Base16.encode(seed).endsWith("38e4"))

    val root = RuleBKeyDerivation.deriveRoot(seed)
    assert(Base16.encode(root.key) == "6fb665e5d01fa298da3586ac1d91c97396920acc43b1661f82d3dd64af8d6a3a")
    assert(Base16.encode(root.chainCode) == "0a352cd486403761c37992c7131ec9cc20618a1352c63431ff13de3bc3f3121c")

    val leaf100 = RuleBKeyDerivation.deriveLeaf(seed, account = 0, scheme = 1, use = 0, index = 0)
    assert(Base16.encode(leaf100) == "814126ba88dbcd6ffc6ba0e71bb0d816b977bd0c055fac1b945267d5b80bd8e5")

    val slot1Commit = RuleBKeyDerivation.referenceSlot1VaultCommitment(seed, account = 0, vaultIdx = 0)
    assert(Base16.encode(slot1Commit) == "e0c3312f15ca107b405ebfc24c1f569aab90f6b21eab7f95f96c84e94feaa66e")

    val slot3Root = RuleBKeyDerivation.referenceSlot3ScheduleRoot(seed, account = 0)
    assert(Base16.encode(slot3Root) == "eae2740a929f626e61901dae348d8e2f2d26bd0199436f6eca84c303a99bfb88")

    // Verify expand() against exact pinned upstream derive-B.json literal (Slot 2 SLH-DSA 48-byte seed)
    val leaf200 = RuleBKeyDerivation.deriveLeaf(seed, account = 0, scheme = 2, use = 0, index = 0)
    assert(Base16.encode(leaf200) == "4c3ed6f350b8d9d6f772f15ca6239096daed02cdb51e94315d443f58be66e87f")
    val slh48   = RuleBKeyDerivation.expand(leaf200, "slh-dsa-sha2-128s", 48)
    assert(
      Base16.encode(slh48) == "9b1a103a2e727a557cb3d321f9c36b88dad9242c9c88ab350739cfb78d7ca9f8f8739c94ad3953a3f21d4760a2a7d3e1",
      s"Rule B expand(48) literal mismatch: ${Base16.encode(slh48)}"
    )

    // Determinism + L5-256 XMSS vault spend derived directly from provisional local scheme 100
    val vaultMasterSeed  = RuleBKeyDerivation.deriveQuantumVaultSeed(seed, account = 0, vaultIndex = 0)
    val vaultMasterSeed2 = RuleBKeyDerivation.deriveQuantumVaultSeed(seed, account = 0, vaultIndex = 0)
    assert(java.util.Arrays.equals(vaultMasterSeed, vaultMasterSeed2))
    assert(!java.util.Arrays.equals(vaultMasterSeed, leaf100))

    val nft  = WotsPlus.randomBytes(32, 30001L)
    val h0   = 1_900_000
    val xmss = WotsPlus.buildXmssTree(WotsPlus.L5_256, 4, vaultMasterSeed, nft, 0.toByte)
    val (tree, _) = QuantumVaultContracts.compileV6(QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L5_256), QuantumVaultContracts.wotsEnv(nft, 4))
    val box  = new ErgoBox(10L * OneErg, tree, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(xmss.root)), DummyTxId, 0.toShort, h0)
    val outs = IndexedSeq(
      new ErgoBoxCandidate(8L * OneErg, tree, h0 + 1, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(1), R5 -> ByteArrayConstant(xmss.root))),
      new ErgoBoxCandidate(2L * OneErg, DetRecipTree, h0 + 1)
    )
    val sig = xmss.signOutputs(0, WotsPlus.outputsDigest(outs))
    val ext = ContextExtension(Map(0.toByte -> ByteArrayConstant(sig.rAndSig), 1.toByte -> ByteArrayConstant(sig.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))
    assert(verifySingle(box, outs, h0 + 1, ext).get._1, "Rule B derived L5-256 XMSS spend must verify true on Sigma v6")
    info(s"[RULE B VECTORS] 4 #5385 vectors + chainCode + expand(48)=${Base16.encode(slh48).take(16)}... matched | scheme100_root=${Base16.encode(xmss.root)}")
  }

  // =================================================================================================
  // 4. DETERMINISTIC MATCHED n=32 MAINNET NODE-COST PROJECTION & ZERO-FORK STUB-TREE BENCHMARK
  // =================================================================================================
  test("4. Deterministic matched n=32 mainnet node-cost projections (+13,003 fixed, +400 token access, fee-bearing 1-in/3-out) & stub-tree measurements") {
    val h0    = 1_900_000
    val depth = 10 // 1,024 leaves
    val tier  = WotsPlus.L5_256
    val nft   = WotsPlus.randomBytes(32, 40001L)
    val seed  = WotsPlus.randomBytes(32, 40002L)
    val xmss  = WotsPlus.buildXmssTree(tier, depth, seed, nft, 0.toByte)

    val fixed1In2Out     = mainnetFixedNodeCharge(numInputs = 1, numOutputs = 2) // 13,003
    val fixed1In3Out     = mainnetFixedNodeCharge(numInputs = 1, numOutputs = 3) // 13,301
    val nftTokenAccess   = mainnetTokenAccessCharge(1, 1, 1, 1)                  //    400
    val overhead1In2Nft  = fixed1In2Out + nftTokenAccess                         // 13,403
    val overhead1In3Nft  = fixed1In3Out + nftTokenAccess                         // 13,701
    assert(fixed1In2Out == 13_003L && nftTokenAccess == 400L && overhead1In2Nft == 13_403L && overhead1In3Nft == 13_701L)

    // --- 4A. Inline L5-256 Single-Device Hash Vault (depth=10, 1,024 leaves) ---
    val (inlineTree, inlineTreeBytes) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.statefulWotsVaultScript(tier),
      QuantumVaultContracts.wotsEnv(nft, depth)
    )
    val inlineBox = new ErgoBox(
      100L * OneErg, inlineTree, Colls.fromItems(tok(nft)),
      Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(xmss.root)),
      DummyTxId, 0.toShort, h0
    )
    val inlineFullBoxBytes = boxSerializedSize(inlineBox)
    val inlineRent4YrErg   = (inlineFullBoxBytes.toLong * StorageFeePerByte).toDouble / OneErg.toDouble

    // 1-in / 2-out (matching #5369/#5372 comparator shape)
    val inlineOuts = IndexedSeq(
      new ErgoBoxCandidate(75L * OneErg, inlineTree, h0 + 1, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(1), R5 -> ByteArrayConstant(xmss.root))),
      new ErgoBoxCandidate(25L * OneErg, DetRecipTree, h0 + 1)
    )
    val sig0      = xmss.signOutputs(0, WotsPlus.outputsDigest(inlineOuts))
    val inlineExt = ContextExtension(Map(0.toByte -> ByteArrayConstant(sig0.rAndSig), 1.toByte -> ByteArrayConstant(sig0.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))
    val (okInline, inlineScriptCost, inlineTx) = verifySingle(inlineBox, inlineOuts, h0 + 1, inlineExt).get
    assert(okInline)
    val inlineNodeTotal = inlineScriptCost + overhead1In2Nft
    val inlineTxBytes   = txSerializedSize(inlineTx)

    // Realistic fee-bearing 1-in / 3-out spend (vault successor + recipient + canonical 0.001 ERG miner fee)
    val inlineFeeOuts = IndexedSeq(
      new ErgoBoxCandidate(75L * OneErg - 1_000_000L, inlineTree, h0 + 1, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(1), R5 -> ByteArrayConstant(xmss.root))),
      new ErgoBoxCandidate(25L * OneErg, DetRecipTree, h0 + 1),
      new ErgoBoxCandidate(1_000_000L, MinerFeeTree, h0 + 1)
    )
    val sigFee0      = xmss.signOutputs(0, WotsPlus.outputsDigest(inlineFeeOuts))
    val inlineFeeExt = ContextExtension(Map(0.toByte -> ByteArrayConstant(sigFee0.rAndSig), 1.toByte -> ByteArrayConstant(sigFee0.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))
    val (okInlineFee, inlineFeeScriptCost, inlineFeeTx) = verifySingle(inlineBox, inlineFeeOuts, h0 + 1, inlineFeeExt).get
    assert(okInlineFee)
    val inlineFeeNodeTotal = inlineFeeScriptCost + overhead1In3Nft
    val inlineFeeTxBytes   = txSerializedSize(inlineFeeTx)

    // Rejected-forgery cost (1-bit flip in last WOTS+ chain)
    val forgedRAndSig = sig0.rAndSig.clone()
    forgedRAndSig(forgedRAndSig.length - 1) = (forgedRAndSig(forgedRAndSig.length - 1) ^ 0x01).toByte
    val forgedExt = ContextExtension(Map(0.toByte -> ByteArrayConstant(forgedRAndSig), 1.toByte -> ByteArrayConstant(sig0.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))
    val (forgedOk, forgedScriptCost) = verifyRawDirect(inlineBox, inlineOuts, h0 + 1, forgedExt).get
    assert(!forgedOk, "1-bit flipped forgery MUST reduce to false")
    val forgedNodeTotal = forgedScriptCost + overhead1In2Nft

    // 10 deterministic SEQUENTIAL spends (leaves 0..9!) to measure realistic data-dependent spread without OTS reuse
    var curBox = inlineBox
    val seqCosts = (0 until 10).map { leaf =>
      val hStep = h0 + 1 + leaf
      val nextVal = curBox.value - OneErg
      val succCand = new ErgoBoxCandidate(nextVal, inlineTree, hStep, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(leaf + 1), R5 -> ByteArrayConstant(xmss.root)))
      val outs = IndexedSeq(succCand, new ErgoBoxCandidate(OneErg, DetRecipTree, hStep))
      val s = xmss.signOutputs(leaf, WotsPlus.outputsDigest(outs))
      val e = ContextExtension(Map(0.toByte -> ByteArrayConstant(s.rAndSig), 1.toByte -> ByteArrayConstant(s.authPathFlat), 2.toByte -> ByteConstant(0.toByte)))
      val (ok, c, tx) = verifySingle(curBox, outs, hStep, e).get
      assert(ok)
      curBox = tx.outputs.head
      c
    }

    // --- 4B. Zero-Fork Hash-Pinned Stub-Tree (`executeFromVar[SigmaProp](7)`) wrapping the EXACT SAME L5-256 Vault! ---
    val verifierAstBytes = QuantumVaultContracts.serializeStandaloneVerifier(inlineTree)
    val verifierHash     = Blake2b256.hash(verifierAstBytes)
    val (stubTree, stubTreeBytes) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.stubHashPinnedVaultScript(verifierVarId = 7),
      QuantumVaultContracts.stubHashPinnedEnv(verifierHash)
    )
    val stubBox = new ErgoBox(
      100L * OneErg, stubTree, Colls.fromItems(tok(nft)),
      Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(xmss.root)),
      DummyTxId, 0.toShort, h0
    )
    val stubFullBoxBytes = boxSerializedSize(stubBox)
    val stubRent4YrErg   = (stubFullBoxBytes.toLong * StorageFeePerByte).toDouble / OneErg.toDouble

    val stubOuts = IndexedSeq(
      new ErgoBoxCandidate(75L * OneErg, stubTree, h0 + 1, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(1), R5 -> ByteArrayConstant(xmss.root))),
      new ErgoBoxCandidate(25L * OneErg, DetRecipTree, h0 + 1)
    )
    val stubSig0 = xmss.signOutputs(0, WotsPlus.outputsDigest(stubOuts))
    val stubExt  = ContextExtension(Map(0.toByte -> ByteArrayConstant(stubSig0.rAndSig), 1.toByte -> ByteArrayConstant(stubSig0.authPathFlat), 2.toByte -> ByteConstant(0.toByte), 7.toByte -> ByteArrayConstant(verifierAstBytes)))
    val (okStub, stubScriptCost, stubTx) = verifySingle(stubBox, stubOuts, h0 + 1, stubExt).get
    assert(okStub)
    val stubNodeTotal = stubScriptCost + overhead1In2Nft
    val stubTxBytes   = txSerializedSize(stubTx)

    // Realistic fee-bearing 1-in / 3-out stub spend
    val stubFeeOuts = IndexedSeq(
      new ErgoBoxCandidate(75L * OneErg - 1_000_000L, stubTree, h0 + 1, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(1), R5 -> ByteArrayConstant(xmss.root))),
      new ErgoBoxCandidate(25L * OneErg, DetRecipTree, h0 + 1),
      new ErgoBoxCandidate(1_000_000L, MinerFeeTree, h0 + 1)
    )
    val stubFeeSig = xmss.signOutputs(0, WotsPlus.outputsDigest(stubFeeOuts))
    val stubFeeExt = ContextExtension(Map(0.toByte -> ByteArrayConstant(stubFeeSig.rAndSig), 1.toByte -> ByteArrayConstant(stubFeeSig.authPathFlat), 2.toByte -> ByteConstant(0.toByte), 7.toByte -> ByteArrayConstant(verifierAstBytes)))
    val (okStubFee, stubFeeScriptCost, stubFeeTx) = verifySingle(stubBox, stubFeeOuts, h0 + 1, stubFeeExt).get
    assert(okStubFee)
    val stubFeeNodeTotal = stubFeeScriptCost + overhead1In3Nft
    val stubFeeTxBytes   = txSerializedSize(stubFeeTx)

    // Stub rejected forgery
    val badStubRAndSig = stubSig0.rAndSig.clone()
    badStubRAndSig(badStubRAndSig.length - 1) = (badStubRAndSig(badStubRAndSig.length - 1) ^ 0x01).toByte
    val badStubExt = ContextExtension(Map(0.toByte -> ByteArrayConstant(badStubRAndSig), 1.toByte -> ByteArrayConstant(stubSig0.authPathFlat), 2.toByte -> ByteConstant(0.toByte), 7.toByte -> ByteArrayConstant(verifierAstBytes)))
    val (badStubOk, badStubScriptCost) = verifyRawDirect(stubBox, stubOuts, h0 + 1, badStubExt).get
    assert(!badStubOk)

    // Stub verifier substitution attack: `sigmaProp(true)` in var 7 MUST BE REJECTED
    val (evilTrueTree, _) = QuantumVaultContracts.compileV6("{ sigmaProp(true) }")
    val evilStubExt       = ContextExtension(Map(7.toByte -> ByteArrayConstant(QuantumVaultContracts.serializeStandaloneVerifier(evilTrueTree))))
    assert(!verifyRawDirect(stubBox, IndexedSeq(new ErgoBoxCandidate(100L * OneErg, DetAttackerTree, h0 + 1)), h0 + 1, evilStubExt).get._1)

    // Stub 3-year solo rent refresh (canonical miner fee, serialized separately!)
    val hRent = h0 + QuantumVaultContracts.DefaultStorageRentAge
    val stubRentOuts = IndexedSeq(
      new ErgoBoxCandidate(100L * OneErg - 2_000_000L, stubTree, hRent, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(xmss.root))),
      new ErgoBoxCandidate(2_000_000L, MinerFeeTree, hRent)
    )
    val (okStubRent, stubRentCost, stubRentTx) = verifySingle(stubBox, stubRentOuts, hRent, ContextExtension(Map(7.toByte -> ByteArrayConstant(verifierAstBytes)))).get
    assert(okStubRent)
    val stubRentTxBytes   = txSerializedSize(stubRentTx)
    val stubRentNodeTotal = stubRentCost + overhead1In2Nft

    // --- 4C. Matched 1-Time Plain WOTS+ HTLC Claim (n=32, depth=0, token-free: +13,003 fixed, 0 token access) ---
    val (htlcTree, htlcTreeBytes) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.pqHtlcSwapScript(tier),
      QuantumVaultContracts.pqHtlcEnv()
    )
    val swapPre  = WotsPlus.randomBytes(32, 41001L)
    val swapHash = Blake2b256.hash(swapPre)
    val recvPk   = WotsPlus.computeOneTimeLeafPk(tier, seed, swapHash, 0.toByte)
    val sndPk    = WotsPlus.computeOneTimeLeafPk(tier, WotsPlus.randomBytes(32, 41002L), swapHash, 1.toByte)
    val htlcBox  = new ErgoBox(
      50L * OneErg, htlcTree, Colls.emptyColl,
      Map(R4 -> ByteArrayConstant(swapHash), R5 -> ByteArrayConstant(recvPk), R6 -> ByteArrayConstant(sndPk), R7 -> IntConstant(h0 + 144)),
      DummyTxId, 0.toShort, h0
    )
    val htlcOuts = IndexedSeq(
      new ErgoBoxCandidate(49L * OneErg, DetRecipTree, h0 + 1),
      new ErgoBoxCandidate(OneErg, MinerFeeTree, h0 + 1)
    )
    val htlcSig = WotsPlus.signOneTimeLeaf(tier, seed, swapHash, htlcBox.id, 0.toByte, WotsPlus.outputsDigest(htlcOuts))
    val htlcExt = ContextExtension(Map(0.toByte -> ByteArrayConstant(htlcSig), 1.toByte -> ByteArrayConstant(swapPre)))
    val (okHtlc, htlcScriptCost, htlcTx) = verifySingle(htlcBox, htlcOuts, h0 + 1, htlcExt).get
    assert(okHtlc)
    val htlcNodeTotal = htlcScriptCost + fixed1In2Out // Token-free box -> 0 token access charge
    val htlcTxBytes   = txSerializedSize(htlcTx)
    val badHtlcSig    = htlcSig.clone()
    badHtlcSig(badHtlcSig.length - 1) = (badHtlcSig(badHtlcSig.length - 1) ^ 0x01).toByte
    val (badHtlcOk, badHtlcScriptCost) = verifyRawDirect(htlcBox, htlcOuts, h0 + 1, ContextExtension(Map(0.toByte -> ByteArrayConstant(badHtlcSig), 1.toByte -> ByteArrayConstant(swapPre)))).get
    assert(!badHtlcOk)

    // Inline 3-year solo rent refresh (canonical miner fee)
    val inlineRentOuts = IndexedSeq(
      new ErgoBoxCandidate(100L * OneErg - 2_000_000L, inlineTree, hRent, Colls.fromItems(tok(nft)), Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(xmss.root))),
      new ErgoBoxCandidate(2_000_000L, MinerFeeTree, hRent)
    )
    val (okInlineRent, inlineRentCost, inlineRentTx) = verifySingle(inlineBox, inlineRentOuts, hRent).get
    assert(okInlineRent)
    val inlineRentTxBytes   = txSerializedSize(inlineRentTx)
    val inlineRentNodeTotal = inlineRentCost + overhead1In2Nft

    val rentSavingsPct = (1.0 - stubRent4YrErg / inlineRent4YrErg) * 100.0
    val inlineP2sLen   = QuantumVaultContracts.p2sAddress(inlineTree, mainnet = true).length
    val stubP2sLen     = QuantumVaultContracts.p2sAddress(stubTree, mainnet = true).length

    // Exact deterministic assertions locking every published figure against drift
    assert(inlineTreeBytes.length == 1_464 && inlineFullBoxBytes == 1_577 && inlineP2sLen == 2_006)
    assert(inlineScriptCost == 20_804L && inlineNodeTotal == 34_207L && inlineTxBytes == 4_137)
    assert(inlineFeeScriptCost == 20_934L && inlineFeeNodeTotal == 34_635L && inlineFeeTxBytes == 4_250)
    assert(forgedScriptCost == 20_804L && forgedNodeTotal == 34_207L)
    assert(seqCosts.min == 19_484L && seqCosts.max == 21_169L)
    assert(inlineRentCost == 227L && inlineRentNodeTotal == 13_630L && inlineRentTxBytes == 1_698)
    assert(stubTreeBytes.length == 64 && stubFullBoxBytes == 177 && stubP2sLen == 94 && verifierAstBytes.length == 1_214)
    assert(stubScriptCost == 23_392L && stubNodeTotal == 36_795L && stubTxBytes == 3_955)
    assert(stubFeeScriptCost == 23_527L && stubFeeNodeTotal == 37_228L && stubFeeTxBytes == 4_068)
    assert(badStubScriptCost == 23_392L && stubRentCost == 2_809L && stubRentNodeTotal == 16_212L && stubRentTxBytes == 1_516)
    assert(htlcTreeBytes.length == 892 && boxSerializedSize(htlcBox) == 1_043)
    assert(htlcScriptCost == 19_191L && htlcNodeTotal == 32_194L && badHtlcScriptCost == 19_191L && htlcTxBytes == 2_416)

    println()
    println("==========================================================================================================================")
    println("  DETERMINISTIC MATCHED n=32 (256-bit hash) MAINNET NODE-COST PROJECTIONS & STUB-TREE REPORT (sigma-state 6.0.3)")
    println(s"  Mainnet refs (h=1,885,184 & 1,931,595): 1in/2out=$fixed1In2Out | +NFT_tokens=$nftTokenAccess => $overhead1In2Nft | 1in/3out+NFT=$overhead1In3Nft | maxBlkCost=$MainnetMaxBlockCost")
    println("--------------------------------------------------------------------------------------------------------------------------")
    println(f"  Inline XMSS-1024 (1in/2out)       : script=$inlineScriptCost%6d | nodeProj=$inlineNodeTotal%6d (${inlineNodeTotal * 100.0 / MainnetMaxBlockCost}%.3f%%) | tx=$inlineTxBytes%5d B | tree=${inlineTreeBytes.length}%4d B | box=$inlineFullBoxBytes%4d B | p2s=$inlineP2sLen%4d ch | 4yrRent=$inlineRent4YrErg%.5f ERG")
    println(f"  Inline XMSS-1024 (1in/3out+fee)   : script=$inlineFeeScriptCost%6d | nodeProj=$inlineFeeNodeTotal%6d (${inlineFeeNodeTotal * 100.0 / MainnetMaxBlockCost}%.3f%%) | tx=$inlineFeeTxBytes%5d B")
    println(f"  Inline XMSS-1024 Forgery (1-bit)  : script=$forgedScriptCost%6d | nodeProj=$forgedNodeTotal%6d | rejected=true")
    println(f"  Inline XMSS-1024 Seq Leaves 0..9  : script min=${seqCosts.min}%6d / max=${seqCosts.max}%6d | nodeProj min=${seqCosts.min + overhead1In2Nft}%6d / max=${seqCosts.max + overhead1In2Nft}%6d")
    println(f"  Inline Solo 3-Yr Rent Refresh     : script=$inlineRentCost%6d | nodeProj=$inlineRentNodeTotal%6d | tx=$inlineRentTxBytes%5d B")
    println(f"  Stub-Tree XMSS-1024 (1in/2out)    : script=$stubScriptCost%6d | nodeProj=$stubNodeTotal%6d (${stubNodeTotal * 100.0 / MainnetMaxBlockCost}%.3f%%) | tx=$stubTxBytes%5d B | tree=${stubTreeBytes.length}%3d B | box=$stubFullBoxBytes%4d B | p2s=$stubP2sLen%4d ch | 4yrRent=$stubRent4YrErg%.5f ERG (-$rentSavingsPct%.2f%%) | ast=${verifierAstBytes.length}%4d B")
    println(f"  Stub-Tree XMSS-1024 (1in/3out+fee): script=$stubFeeScriptCost%6d | nodeProj=$stubFeeNodeTotal%6d (${stubFeeNodeTotal * 100.0 / MainnetMaxBlockCost}%.3f%%) | tx=$stubFeeTxBytes%5d B")
    println(f"  Stub-Tree Forgery (1-bit)         : script=$badStubScriptCost%6d | nodeProj=${badStubScriptCost + overhead1In2Nft}%6d | rejected=true")
    println(f"  Stub-Tree Solo 3-Yr Rent Refresh  : script=$stubRentCost%6d | nodeProj=$stubRentNodeTotal%6d | tx=$stubRentTxBytes%5d B")
    println(f"  1-Time Plain WOTS+ HTLC (1in/2out): script=$htlcScriptCost%6d | nodeProj=$htlcNodeTotal%6d (${htlcNodeTotal * 100.0 / MainnetMaxBlockCost}%.3f%%) | forgeryScript=$badHtlcScriptCost%6d | tx=$htlcTxBytes%5d B | tree=${htlcTreeBytes.length}%4d B | box=${boxSerializedSize(htlcBox)}%4d B")
    println("==========================================================================================================================")
    println()
  }
}
