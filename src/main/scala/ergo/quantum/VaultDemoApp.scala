package ergo.quantum

import org.ergoplatform.ErgoBox.{AdditionalRegisters, R4, R5, R6, R7, R8, R9, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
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

/**
  * Interactive CLI demonstration & mainnet/testnet P2S address generator (`sbt run`).
  * Compiles all four zero-fork quantum vault families across security tiers L1/L3/L5
  * and executes a live end-to-end Sigma v6 simulation of:
  *   - "The Day secp256k1 Broke" (Hybrid Vault C -> Instant PQ WOTS+ Veto -> Pure Hash-Only Vault B)
  *   - 2-of-3 Post-Quantum DAO / Bridge Treasury spend (Vault D)
  */
object VaultDemoApp extends App {

  private val CostLimit: Long = 1_000_000L
  private val TreeDepth: Int  = 10 // 1,024 one-time keys per XMSS root
  private val OneErg: Long    = 1_000_000_000L
  private val DummyTxId: ModifierId = bytesToId(WotsPlus.randomBytes(32, 999L))

  private def extBytes(ext: ContextExtension): Int = {
    val w = SigmaSerializer.startWriter()
    ContextExtension.serializer.serialize(ext, w)
    w.toBytes.length
  }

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

  private def verifySpend(
      inputBox: ErgoBox,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      ext: ContextExtension,
      secrets: Seq[DLogProverInput] = Seq.empty
  ): (Boolean, Long, Int) = {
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
      val prover   = new SigmaPropProver(secrets)
      val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      val pres     = prover.prove(inputBox.ergoTree, ctxFor(utx), utx.messageToSign).get
      val pr       = ProverResult(pres.proof, ext)
      val stx      = utx.toSigned(IndexedSeq(pr))
      val (ok, cost) = verifier.verify(inputBox.ergoTree, ctxFor(stx), pr, stx.messageToSign).get
      (ok, cost, pres.proof.length)
    }
  }

  println("=============================================================================================")
  println("  ERGO ZERO-FORK QUANTUM VAULTS — REAL SIGMA v6 (sigma-state 6.0.3, treeVersion=3) DEMO CLI")
  println("=============================================================================================")
  println()

  val sampleNft = WotsPlus.randomBytes(32, 2026L)
  val (treeA, bytesA) = QuantumVaultContracts.compileV6(
    QuantumVaultContracts.CommitRevealVaultScript,
    QuantumVaultContracts.commitRevealEnv(sampleNft)
  )
  println(f"[Vault A: Commit-Reveal]      ErgoTree = ${bytesA.length}%4d B | Mainnet P2S: ${QuantumVaultContracts.p2sAddress(treeA, mainnet = true).take(26)}...")

  WotsPlus.AllTiers.foreach { tier =>
    val (treeB, bytesB) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.statefulWotsVaultScript(tier),
      QuantumVaultContracts.wotsEnv(sampleNft, TreeDepth)
    )
    println(
      f"[Vault B: Stateful ${tier.name}%-6s]    ErgoTree = ${bytesB.length}%4d B | Sig = ${tier.sigBytesLen}%4d B | Mainnet P2S: ${QuantumVaultContracts.p2sAddress(treeB, mainnet = true).take(26)}..."
    )
  }

  val (treeC, bytesC) = QuantumVaultContracts.compileV6(
    QuantumVaultContracts.hybridTimelockVetoVaultScript(WotsPlus.L5_256),
    QuantumVaultContracts.hybridVaultEnv(sampleNft, TreeDepth)
  )
  println(f"[Vault C: Hybrid Veto L5-256] ErgoTree = ${bytesC.length}%4d B | Mainnet P2S: ${QuantumVaultContracts.p2sAddress(treeC, mainnet = true).take(26)}...")

  Seq(WotsPlus.L1_128, WotsPlus.L3_192).foreach { tier =>
    val (treeD, bytesD) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.thresholdDaoVaultScript(tier),
      QuantumVaultContracts.wotsEnv(sampleNft, TreeDepth)
    )
    println(f"[Vault D: 2-of-3 DAO ${tier.name}%-6s]  ErgoTree = ${bytesD.length}%4d B | Mainnet P2S: ${QuantumVaultContracts.p2sAddress(treeD, mainnet = true).take(26)}...")
  }

  println()
  println("--- Live Simulation 1: 'The Day secp256k1 Broke' (Vault C -> Instant PQ Veto -> Vault B L5) ---")
  val hotSecret  = DLogProverInput.random()
  val hotPkGE    = CGroupElement(hotSecret.publicImage.value)
  val xmssC      = WotsPlus.buildXmssTree(WotsPlus.L5_256, TreeDepth, WotsPlus.randomBytes(32, 11L), sampleNft, 0.toByte)
  val xmssB      = WotsPlus.buildXmssTree(WotsPlus.L5_256, TreeDepth, WotsPlus.randomBytes(32, 22L), sampleNft, 0.toByte)
  val (treeBL5, _) = QuantumVaultContracts.compileV6(
    QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L5_256),
    QuantumVaultContracts.wotsEnv(sampleNft, TreeDepth)
  )
  val nftTok: (TokenId, Long) = (Digest32Coll @@ sampleNft.toColl, 1L)
  val h0 = 1_500_000

  val restingC = new ErgoBox(
    1000L * OneErg,
    treeC,
    Colls.fromItems(nftTok),
    Map(R4 -> GroupElementConstant(hotPkGE), R5 -> IntConstant(0), R6 -> IntConstant(0), R7 -> ByteArrayConstant(xmssC.root), R8 -> IntConstant(0), R9 -> ByteArrayConstant(Array.emptyByteArray)),
    DummyTxId,
    0.toShort,
    h0
  )
  val attackerCommit = WotsPlus.randomBytes(32, 666L)
  val armedByThief = new ErgoBoxCandidate(
    1000L * OneErg,
    treeC,
    h0,
    Colls.fromItems(nftTok),
    Map(R4 -> GroupElementConstant(hotPkGE), R5 -> IntConstant(1), R6 -> IntConstant(0), R7 -> ByteArrayConstant(xmssC.root), R8 -> IntConstant(h0 + 720), R9 -> ByteArrayConstant(attackerCommit))
  )
  val (thiefArmOk, thiefArmCost, _) = verifySpend(restingC, IndexedSeq(armedByThief), h0, ContextExtension.empty, Seq(hotSecret))
  println(s"  1) Thief steals secp256k1 key & arms drain: ok=$thiefArmOk, cost=$thiefArmCost -> 1,000 ERG TRAPPED for 720 blocks (~24h)!")

  val trappedBox = armedByThief.toBox(DummyTxId, 0.toShort)
  val shelterB = new ErgoBoxCandidate(
    1000L * OneErg,
    treeBL5,
    h0 + 3,
    Colls.fromItems(nftTok),
    Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(xmssB.root))
  )
  val escBundle = xmssC.signOutputs(0, WotsPlus.outputsDigest(IndexedSeq(shelterB)))
  val escExt = ContextExtension(
    Map(0.toByte -> ByteArrayConstant(escBundle.rAndSig), 1.toByte -> ByteArrayConstant(escBundle.authPathFlat), 2.toByte -> ByteConstant(1.toByte))
  )
  val (vetoOk, vetoCost, vetoProofLen) = verifySpend(trappedBox, IndexedSeq(shelterB), h0 + 3, escExt)
  println(s"  2) Owner slams hash-only PQ Panic Button 3 blocks later: ok=$vetoOk, cost=$vetoCost, schnorrProof=${vetoProofLen}B, ext=${extBytes(escExt)}B -> 1,000 ERG RESCUED into pure Vault B!")

  println()
  println("--- Live Simulation 2: 2-of-3 Post-Quantum DAO Treasury (Vault D @ L1-128, zero ECC/Paillier!) ---")
  val daoNft = WotsPlus.randomBytes(32, 3030L)
  val (treeDL1, _) = QuantumVaultContracts.compileV6(
    QuantumVaultContracts.thresholdDaoVaultScript(WotsPlus.L1_128),
    QuantumVaultContracts.wotsEnv(daoNft, TreeDepth)
  )
  val g0 = WotsPlus.buildXmssTree(WotsPlus.L1_128, TreeDepth, WotsPlus.randomBytes(32, 100L), daoNft, 0.toByte)
  val g1 = WotsPlus.buildXmssTree(WotsPlus.L1_128, TreeDepth, WotsPlus.randomBytes(32, 200L), daoNft, 1.toByte)
  val g2 = WotsPlus.buildXmssTree(WotsPlus.L1_128, TreeDepth, WotsPlus.randomBytes(32, 300L), daoNft, 2.toByte)
  val rootsColl = Colls.fromItems(g0.root.toColl, g1.root.toColl, g2.root.toColl)
  val daoTok: (TokenId, Long) = (Digest32Coll @@ daoNft.toColl, 1L)

  val daoBox = new ErgoBox(
    5000L * OneErg,
    treeDL1,
    Colls.fromItems(daoTok),
    Map(R4 -> CollectionConstant[SCollection[SByte.type]](rootsColl, SCollection.SByteArray), R5 -> IntArrayConstant(Array(0, 0, 0))),
    DummyTxId,
    0.toShort,
    h0
  )
  val recipTree = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion), DLogProverInput.random().publicImage)
  val daoNext = new ErgoBoxCandidate(
    4500L * OneErg,
    treeDL1,
    h0,
    Colls.fromItems(daoTok),
    Map(R4 -> CollectionConstant[SCollection[SByte.type]](rootsColl, SCollection.SByteArray), R5 -> IntArrayConstant(Array(1, 0, 1))) // Guardians 0 & 2 advance; Guardian 1 stays at 0!
  )
  val grantOut = new ErgoBoxCandidate(500L * OneErg, recipTree, h0)
  val daoOuts  = IndexedSeq(daoNext, grantOut)
  val daoDig   = WotsPlus.outputsDigest(daoOuts)
  val bA       = g0.signOutputs(0, daoDig)
  val bB       = g2.signOutputs(0, daoDig)
  val daoExt   = ContextExtension(
    Map(
      0.toByte -> ByteArrayConstant(bA.packedAll),
      1.toByte -> ByteArrayConstant(bB.packedAll),
      2.toByte -> ByteArrayConstant(Array(0.toByte, 2.toByte, 0.toByte))
    )
  )
  val (daoOk, daoCost, daoProofLen) = verifySpend(daoBox, daoOuts, h0, daoExt)
  println(s"  Guardians #0 and #2 disburse 500 ERG DAO grant (Guardian #1 offline): ok=$daoOk, cost=$daoCost (${f"${daoCost / 10000.0}%.2f"}% of 1M block), schnorrProof=${daoProofLen}B, totalExt=${extBytes(daoExt)}B!")
  println("  Resulting consensus leaf counters: [1, 0, 1] — Guardian #1's unused key #0 stays intact!")
}
