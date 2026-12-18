package ergo.quantum

import org.ergoplatform.ErgoBox.{NonMandatoryRegisterId, R4}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import scorex.crypto.hash.Blake2b256
import scorex.util.bytesToId
import scorex.util.encode.Base16
import sigma.Extensions.ArrayOps
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CGroupElement, Digest32Coll}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigma.serialization.{ErgoTreeSerializer, SigmaSerializer, ValueSerializer}
import sigma.{Colls, Header, VersionContext}
import sigmastate.NodePosition
import sigmastate.crypto.DLogProtocol.{DLogProverInput, FirstDLogProverMessage}
import sigmastate.eval.CPreHeader
import sigmastate.interpreter.{HintsBag, OwnCommitment}

import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Paths}
import java.security.MessageDigest
import java.util.Base64
import scala.collection.mutable
import scala.util.Try

/**
  * Deterministic cross-language spend-vector exporter and pure-JS transaction verifier for
  * zero-fork stateless NIST FIPS 205 `SLH-DSA-SHA2-128s` vaults:
  *   - Pure Scheme 2 (`pq/429'/0'/2'/0'/0'`, `ergo-slhdsa-pure-v1`, 0 B Schnorr)
  *   - Isolated Hybrid Scheme 101 (`pq/429'/0'/101'/0'/0'` hot primary + `pq/429'/0'/101'/1'/0'`
  *     independent cold escape, `ergo-slhdsa-hybrid-v1`)
  */
object SlhDsaSpendVectors {
  import QuantumVaultContracts.CanonicalMinerFeeErgoTree
  import StatelessSlhDsaVaults._

  private val H         = 2_000_000
  private val ERG       = 1_000_000_000L
  private val CostLimit = 8_001_091L

  val PrimaryMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
  val ColdMnemonic    = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"
  val ClassicalKeyBigInt: BigInteger = BigInteger.valueOf(20261210L)

  private def sha256Hex(bytes: Array[Byte]): String =
    Base16.encode(MessageDigest.getInstance("SHA-256").digest(bytes))

  private def b64(bytes: Array[Byte]): String = Base64.getEncoder.encodeToString(bytes)

  private def preHeader(h: Int): CPreHeader = CPreHeader(
    version = 4.toByte,
    parentId = Colls.fromArray(new Array[Byte](32)),
    timestamp = 1796801771591L,
    nBits = 104407069L,
    height = h,
    minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
    votes = Colls.fromArray(Array[Byte](0, 0, 0))
  )

  private def makeBox(
      value: Long,
      tree: ErgoTree,
      created: Int,
      label: String,
      tokens: Seq[(Array[Byte], Long)] = Seq.empty,
      index: Short = 0.toShort,
      regs: Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]] = Map.empty
  ): ErgoBox = {
    val assets = Colls.fromItems(tokens.map { case (id, amt) => (Digest32Coll @@ id.toColl, amt) }: _*)
    new ErgoBoxCandidate(value, tree, created, assets, regs)
      .toBox(bytesToId(Blake2b256.hash(label.getBytes(StandardCharsets.US_ASCII))), index)
  }

  private def dlogProof(key: DLogProverInput, msg: Array[Byte]): Array[Byte] = {
    val g     = CryptoConstants.dlogGroup
    val nonce = new BigInteger(1, Blake2b256.hash(key.w.toByteArray ++ msg)).mod(g.order.subtract(BigInteger.ONE)).add(BigInteger.ONE)
    val first = FirstDLogProverMessage(g.exponentiate(g.generator, nonce))
    val hints = HintsBag(Seq(OwnCommitment(key.publicImage, nonce, first, NodePosition.CryptoTreePrefix)))
    new SigmaPropProver(Seq(key)).signMessage(key.publicImage, msg, hints).get
  }

  private def serializeValHex(v: EvaluatedValue[SType]): String = {
    val w = SigmaSerializer.startWriter()
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      ValueSerializer.serialize(v, w)
    }
    Base16.encode(w.toBytes)
  }

  private def verifyTx(
      height: Int,
      inputs: IndexedSeq[ErgoBox],
      dataInputs: IndexedSeq[ErgoBox],
      outputs: IndexedSeq[ErgoBoxCandidate],
      exts: IndexedSeq[ContextExtension],
      schnorrSigners: Map[Int, DLogProverInput] = Map.empty,
      externalProofs: Map[Int, Array[Byte]] = Map.empty
  ): (Boolean, Long, String, Int) =
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val utx = new UnsignedErgoLikeTransaction(
        inputs.zip(exts).map { case (b, e) => new UnsignedInput(b.id, e) },
        dataInputs.map(b => DataInput(b.id)),
        outputs
      )
      val proofs = inputs.indices.map { i =>
        val p = externalProofs.get(i).getOrElse(
          schnorrSigners.get(i).map(k => dlogProof(k, utx.messageToSign)).getOrElse(Array.emptyByteArray)
        )
        ProverResult(p, exts(i))
      }
      val stx = utx.toSigned(proofs)
      val txBytes = {
        val w = SigmaSerializer.startWriter()
        ErgoLikeTransactionSerializer.serialize(stx, w)
        w.toBytes.length
      }
      val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      var allOk    = true
      var sumCost  = 0L
      for (i <- inputs.indices) {
        val ctx = new ErgoLikeContext(
          AvlTreeData.dummy,
          Colls.emptyColl[Header],
          preHeader(height),
          dataInputs,
          inputs,
          stx,
          i,
          exts(i),
          ValidationRules.currentSettings,
          CostLimit,
          0L,
          VersionContext.V6SoftForkVersion
        )
        val res = Try(verifier.verify(inputs(i).ergoTree, ctx, proofs(i), stx.messageToSign).get)
        res.toOption match {
          case Some((ok, cost)) =>
            if (!ok) allOk = false
            sumCost += cost
          case None =>
            allOk = false
        }
      }
      (allOk, sumCost, stx.id, txBytes)
    }

  private def extPure(sig: Array[Byte], ast: Array[Byte]): ContextExtension =
    ContextExtension(Map(0.toByte -> ByteConstant(0.toByte), 1.toByte -> ByteArrayConstant(sig), VerifierVarId -> ByteArrayConstant(ast)))

  private def extEsc(sig: Array[Byte], escPk: Array[Byte], ast: Array[Byte]): ContextExtension =
    ContextExtension(Map(0.toByte -> ByteConstant(1.toByte), 1.toByte -> ByteArrayConstant(sig), 2.toByte -> ByteArrayConstant(escPk), VerifierVarId -> ByteArrayConstant(ast)))

  private def extDel(ast: Array[Byte]): ContextExtension =
    ContextExtension(Map(0.toByte -> ByteConstant(2.toByte), VerifierVarId -> ByteArrayConstant(ast)))

  private def extRef(ast: Array[Byte]): ContextExtension =
    ContextExtension(Map(0.toByte -> ByteConstant(3.toByte), VerifierVarId -> ByteArrayConstant(ast)))

  private def jsonStr(s: String): String =
    "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\""

  private def boxJson(b: ErgoBox): String = {
    val toks = b.additionalTokens.toArray.map { case (tid, amt) =>
      s"""{"tokenId":"${Base16.encode(tid.toArray)}","amount":$amt}"""
    }.mkString("[", ",", "]")
    val regs = b.additionalRegisters.toSeq.sortBy(_._1.number).map { case (rid, v) =>
      s""""R${rid.number}":"${serializeValHex(v.asInstanceOf[EvaluatedValue[SType]])}""""
    }.mkString("{", ",", "}")
    s"""{"boxId":"${Base16.encode(b.id)}","transactionId":"${b.transactionId}","index":${b.index},"value":${b.value},"ergoTree":"${Base16.encode(b.ergoTree.bytes)}","creationHeight":${b.creationHeight},"assets":$toks,"additionalRegisters":$regs}"""
  }

  private def candJson(c: ErgoBoxCandidate): String = {
    val toks = c.additionalTokens.toArray.map { case (tid, amt) =>
      s"""{"tokenId":"${Base16.encode(tid.toArray)}","amount":$amt}"""
    }.mkString("[", ",", "]")
    val regs = c.additionalRegisters.toSeq.sortBy(_._1.number).map { case (rid, v) =>
      s""""R${rid.number}":"${serializeValHex(v.asInstanceOf[EvaluatedValue[SType]])}""""
    }.mkString("{", ",", "}")
    s"""{"value":${c.value},"ergoTree":"${Base16.encode(c.ergoTree.bytes)}","creationHeight":${c.creationHeight},"assets":$toks,"additionalRegisters":$regs,"bytesWithoutRefHex":"${Base16.encode(c.bytesWithNoRef)}"}"""
  }

  private def extFullHexJson(ext: ContextExtension): String = {
    ext.values.toSeq.sortBy(_._1 & 0xff).map { case (k, v) =>
      s""""${k & 0xff}":"${serializeValHex(v.asInstanceOf[EvaluatedValue[SType]])}""""
    }.mkString("{", ",", "}")
  }

  private def extMetaJson(ext: ContextExtension, includeSigB64: Boolean): String = {
    val entries = ext.values.toSeq.sortBy(_._1 & 0xff).map { case (k, v) =>
      val hex = serializeValHex(v.asInstanceOf[EvaluatedValue[SType]])
      if (k == 1.toByte && !includeSigB64) {
        s""""${k & 0xff}":"<7856B-sig-sha256:${sha256Hex(v.value.asInstanceOf[sigma.Coll[Byte]].toArray)}>""""
      } else if (k == VerifierVarId) {
        s""""${k & 0xff}":"<ast-blake2b256:${Base16.encode(Blake2b256.hash(v.value.asInstanceOf[sigma.Coll[Byte]].toArray))}>""""
      } else {
        s""""${k & 0xff}":"$hex""""
      }
    }.mkString("{", ",", "}")
    entries
  }

  /** Export canonical pure-ASCII JSON spend vectors for Pure Scheme 2 and isolated Hybrid Scheme 101. */
  def exportVectorsJson(): String = {
    val primarySeed = RuleBKeyDerivation.bip39Seed(PrimaryMnemonic, "")
    val coldSeed    = RuleBKeyDerivation.bip39Seed(ColdMnemonic, "")

    val pureSeed48 = RuleBKeyDerivation.expand(RuleBKeyDerivation.deriveLeaf(primarySeed, 0, PureSchemeId, 0, 0), "slh-dsa-sha2-128s", 48)
    val pureKp     = NativePqBenchmarks.SlhDsaSha2_128s.keygenFromSeed48(pureSeed48)

    val hybPrimSeed48 = RuleBKeyDerivation.expand(RuleBKeyDerivation.deriveLeaf(primarySeed, 0, HybridSchemeId, 0, 0), "slh-dsa-sha2-128s", 48)
    val hybPrimKp     = NativePqBenchmarks.SlhDsaSha2_128s.keygenFromSeed48(hybPrimSeed48)
    val hybEscSeed48  = RuleBKeyDerivation.expand(RuleBKeyDerivation.deriveLeaf(coldSeed, 0, HybridSchemeId, 1, 0), "slh-dsa-sha2-128s", 48)
    val hybEscKp      = NativePqBenchmarks.SlhDsaSha2_128s.keygenFromSeed48(hybEscSeed48)
    val hybEscPkHash  = Blake2b256.hash(hybEscKp.pkBytes)

    val classicalKey = DLogProverInput(ClassicalKeyBigInt)
    val classicalGe  = CGroupElement(classicalKey.publicImage.value)
    val wrongKey     = DLogProverInput(BigInteger.valueOf(99999999L))
    val payTree      = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(0.toByte), classicalKey.publicImage)
    val attackerTree = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(0.toByte), wrongKey.publicImage)
    val feeOut       = new ErgoBoxCandidate(2_000_000L, CanonicalMinerFeeErgoTree, H)

    val (pureMainStubTree, pureMainStubBytes, pureMainAst, pureMainAddr) = buildPureStubVault(pureKp.pkBytes, mainnet = true)
    val (_, pureTestStubBytes, pureTestAst, pureTestAddr)                = buildPureStubVault(pureKp.pkBytes, mainnet = false)
    val (hybMainStubTree, hybMainStubBytes, hybMainAst, hybMainAddr)     = buildHybridStubVault(classicalGe, hybPrimKp.pkBytes, hybEscPkHash, mainnet = true)
    val (_, hybTestStubBytes, hybTestAst, hybTestAddr)                   = buildHybridStubVault(classicalGe, hybPrimKp.pkBytes, hybEscPkHash, mainnet = false)

    val tokA = Blake2b256.hash("vec-tok-A".getBytes(StandardCharsets.US_ASCII))
    val tokB = Blake2b256.hash("vec-tok-B".getBytes(StandardCharsets.US_ASCII))

    // Case 1: Pure Mode 0 single spend
    val pBox0  = makeBox(10 * ERG, pureMainStubTree, H - 10, "vec_pure_m0")
    val pOuts0 = Vector(
      new ErgoBoxCandidate(7 * ERG, payTree, H),
      new ErgoBoxCandidate(3 * ERG - 2_000_000L, pureMainStubTree, H),
      feeOut
    )
    val pDig0 = computeTxDigest(PureDomainMainnet, 0.toByte, pBox0, Vector(pBox0), Vector.empty, pOuts0)
    val pSig0 = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(pureKp, pDig0)
    val pExt0 = extPure(pSig0, pureMainAst)
    val (pOk0, pCost0, pTxId0, pWire0) = verifyTx(H, Vector(pBox0), Vector.empty, pOuts0, Vector(pExt0))
    require(pOk0, "Pure Mode 0 vector must verify")

    // Case 2: Pure Mode 0 + Mode 2 multi-token 3-UTXO consolidation (includes index=128 2-byte VLQ boxId coverage)
    val pm0 = makeBox(3 * ERG, pureMainStubTree, H - 4, "vec_pure_mt0", Seq(tokA -> 100L, tokB -> 50L), index = 0.toShort)
    val pm1 = makeBox(4 * ERG, pureMainStubTree, H - 10, "vec_pure_mt1", Seq(tokA -> 25L), index = 128.toShort)
    val pm2 = makeBox(5 * ERG, pureMainStubTree, H - 20, "vec_pure_mt2", Seq(tokB -> 30L), index = 2.toShort)
    val pmIns = Vector(pm0, pm1, pm2)
    val pmOuts = Vector(
      new ErgoBoxCandidate(2 * ERG, payTree, H, Colls.fromItems((Digest32Coll @@ tokA.toColl, 40L)), Map.empty),
      new ErgoBoxCandidate(10 * ERG - 2_000_000L, pureMainStubTree, H,
        Colls.fromItems((Digest32Coll @@ tokA.toColl, 85L), (Digest32Coll @@ tokB.toColl, 80L)), Map.empty),
      feeOut
    )
    val pmDig  = computeTxDigest(PureDomainMainnet, 0.toByte, pm0, pmIns, Vector.empty, pmOuts)
    val pmSig  = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(pureKp, pmDig)
    val pmExts = Vector(extPure(pmSig, pureMainAst), extDel(pureMainAst), extDel(pureMainAst))
    val (pmOk, pmCost, pmTxId, pmWire) = verifyTx(H, pmIns, Vector.empty, pmOuts, pmExts)
    require(pmOk, "Pure Mode 2 multi-token batch vector must verify")

    // Case 2b (8th positive case): Pure Mode 0 with non-empty dataInputs AND output R4 register
    val dataBox0 = makeBox(1_000_000L, payTree, H - 50, "vec_data_in0", Seq.empty, index = 7.toShort)
    val pR4Box0  = makeBox(8 * ERG, pureMainStubTree, H - 12, "vec_pure_r4_in0", Seq.empty, index = 1.toShort)
    val pR4Outs  = Vector(
      new ErgoBoxCandidate(8 * ERG - 2_000_000L, payTree, H, Colls.emptyColl, Map(R4 -> ByteArrayConstant("ergo-pq-r4-memo".getBytes(StandardCharsets.US_ASCII)))),
      feeOut
    )
    val pR4Dig  = computeTxDigest(PureDomainMainnet, 0.toByte, pR4Box0, Vector(pR4Box0), Vector(dataBox0), pR4Outs)
    val pR4Sig  = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(pureKp, pR4Dig)
    val pR4Ext  = extPure(pR4Sig, pureMainAst)
    val (pR4Ok, pR4Cost, pR4TxId, pR4Wire) = verifyTx(H, Vector(pR4Box0), Vector(dataBox0), pR4Outs, Vector(pR4Ext))
    require(pR4Ok, "Pure Mode 0 dataInput + R4 vector must verify")

    // Case 3: Pure Mode 3 solo 3-year rent refresh with tokens
    val pOld3  = makeBox(10 * ERG, pureMainStubTree, H - DefaultStorageRentAge, "vec_pure_m3", Seq(tokA -> 85L, tokB -> 80L))
    val pOuts3 = Vector(new ErgoBoxCandidate(10 * ERG - 2_000_000L, pureMainStubTree, H, pOld3.additionalTokens, Map.empty), feeOut)
    val (pOk3, pCost3, pTxId3, pWire3) = verifyTx(H, Vector(pOld3), Vector.empty, pOuts3, Vector(extRef(pureMainAst)))
    require(pOk3, "Pure Mode 3 rent refresh vector must verify")

    // Case 4: Isolated Hybrid Scheme 101 Mode 0 (ProveDlog && SLH-DSA(primary))
    val hBox0  = makeBox(10 * ERG, hybMainStubTree, H - 10, "vec_hyb_m0")
    val hOuts0 = Vector(new ErgoBoxCandidate(10 * ERG - 2_000_000L, payTree, H), feeOut)
    val hDig0  = computeTxDigest(HybridDomainMainnet, 0.toByte, hBox0, Vector(hBox0), Vector.empty, hOuts0)
    val hSig0  = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(hybPrimKp, hDig0)
    val (hOk0, hCost0, hTxId0, hWire0) = verifyTx(H, Vector(hBox0), Vector.empty, hOuts0, Vector(extPure(hSig0, hybMainAst)), Map(0 -> classicalKey))
    require(hOk0, "Hybrid Mode 0 vector must verify")

    // Case 5: Isolated Hybrid Scheme 101 Mode 1 (Hidden Cold Escape, 0 B Schnorr)
    val hDig1 = computeTxDigest(HybridDomainMainnet, 1.toByte, hBox0, Vector(hBox0), Vector.empty, hOuts0)
    val hSig1 = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(hybEscKp, hDig1)
    val (hOk1, hCost1, hTxId1, hWire1) = verifyTx(H, Vector(hBox0), Vector.empty, hOuts0, Vector(extEsc(hSig1, hybEscKp.pkBytes, hybMainAst)))
    require(hOk1, "Hybrid Mode 1 cold escape vector must verify")

    // Case 6: Isolated Hybrid Scheme 101 Mode 1 + Mode 2 cold escape batch (2 inputs, 0 B Schnorr)
    val hBox1   = makeBox(15 * ERG, hybMainStubTree, H - 5, "vec_hyb_m2_b1")
    val hbIns   = Vector(hBox1, hBox0) // Youngest at INPUTS(0)
    val hbOuts  = Vector(new ErgoBoxCandidate(25 * ERG - 2_000_000L, payTree, H), feeOut)
    val hbDig   = computeTxDigest(HybridDomainMainnet, 1.toByte, hBox1, hbIns, Vector.empty, hbOuts)
    val hbSig   = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(hybEscKp, hbDig)
    val (hbOk, hbCost, hbTxId, hbWire) = verifyTx(H, hbIns, Vector.empty, hbOuts, Vector(extEsc(hbSig, hybEscKp.pkBytes, hybMainAst), extDel(hybMainAst)))
    require(hbOk, "Hybrid Mode 1+2 batch vector must verify")

    // Case 7: Isolated Hybrid Scheme 101 Mode 3 solo 3-year rent refresh
    val hOld3  = makeBox(10 * ERG, hybMainStubTree, H - DefaultStorageRentAge, "vec_hyb_m3", Seq(tokA -> 5L))
    val hOuts3 = Vector(new ErgoBoxCandidate(10 * ERG - 2_000_000L, hybMainStubTree, H, hOld3.additionalTokens, Map.empty), feeOut)
    val (hOk3, hCost3, hTxId3, hWire3) = verifyTx(H, Vector(hOld3), Vector.empty, hOuts3, Vector(extRef(hybMainAst)))
    require(hOk3, "Hybrid Mode 3 rent refresh vector must verify")

    // Negative / behavioral controls
    // N1: M1 malleability (unused var(99) changes txId on Mode 1 while still verifying true!)
    val malExt = ContextExtension(Map(
      0.toByte -> ByteConstant(1.toByte),
      1.toByte -> ByteArrayConstant(hSig1),
      2.toByte -> ByteArrayConstant(hybEscKp.pkBytes),
      VerifierVarId -> ByteArrayConstant(hybMainAst),
      99.toByte -> ByteConstant(42.toByte)
    ))
    val (m1Ok, _, m1TxId, _) = verifyTx(H, Vector(hBox0), Vector.empty, hOuts0, Vector(malExt))
    require(m1Ok && m1TxId != hTxId1)

    // N2: Expired INPUTS(0) at exact 1,051,200 boundary in Mode 2 -> MUST reject
    val expIn0  = makeBox(10 * ERG, pureMainStubTree, H - ConsensusStoragePeriod, "vec_exp_in0")
    val expIns  = Vector(expIn0, pBox0)
    val expOuts = Vector(new ErgoBoxCandidate(20 * ERG - 2_000_000L, payTree, H), feeOut)
    val expDig  = computeTxDigest(PureDomainMainnet, 0.toByte, expIn0, expIns, Vector.empty, expOuts)
    val expSig  = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(pureKp, expDig)
    val expExts = Vector(extPure(expSig, pureMainAst), extDel(pureMainAst))
    val (n2Ok, _, _, _) = verifyTx(H, expIns, Vector.empty, expOuts, expExts)
    require(!n2Ok)

    // N3: Foreign P2PK INPUTS(0) with Mode 2 vault at INPUTS(1) -> MUST reject
    val foreignIn0  = makeBox(1 * ERG, payTree, H - 5, "vec_foreign_in0")
    val n3Ins       = Vector(foreignIn0, pBox0)
    val n3Outs      = Vector(new ErgoBoxCandidate(11 * ERG - 2_000_000L, attackerTree, H), feeOut)
    val n3Exts      = Vector(ContextExtension.empty, extDel(pureMainAst))
    val (n3Ok, _, _, _) = verifyTx(H, n3Ins, Vector.empty, n3Outs, n3Exts, Map(0 -> classicalKey))
    require(!n3Ok)

    // N4: Mode 3 R4 Int stuffing -> MUST reject
    val r4Bad  = new ErgoBoxCandidate(10 * ERG - 2_000_000L, pureMainStubTree, H, pOld3.additionalTokens, Map(R4 -> IntConstant(1)))
    val n4Outs = Vector(r4Bad, feeOut)
    val n4Exts = Vector(extRef(pureMainAst))
    val (n4Ok, _, _, _) = verifyTx(H, Vector(pOld3), Vector.empty, n4Outs, n4Exts)
    require(!n4Ok)

    // N5: Mode 3 +2 B VLQ creationHeight bloat -> MUST reject
    val tinyH  = makeBox(10 * ERG, pureMainStubTree, 10, "vec_tiny_h", Seq(tokA -> 1L))
    val bloat  = new ErgoBoxCandidate(10 * ERG, pureMainStubTree, H, tinyH.additionalTokens, Map.empty)
    require(bloat.bytesWithNoRef.length == tinyH.bytesWithNoRef.length + 2)
    val n5Outs = Vector(bloat)
    val n5Exts = Vector(extRef(pureMainAst))
    val (n5Ok, _, _, _) = verifyTx(H, Vector(tinyH), Vector.empty, n5Outs, n5Exts)
    require(!n5Ok)

    // N6: Cross-network domain mismatch (testnet sig submitted to mainnet box) -> MUST reject
    val testDig = computeTxDigest(PureDomainTestnet, 0.toByte, pBox0, Vector(pBox0), Vector.empty, pOuts0)
    val testSig = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(pureKp, testDig)
    val n6Exts  = Vector(extPure(testSig, pureMainAst))
    val (n6Ok, _, _, _) = verifyTx(H, Vector(pBox0), Vector.empty, pOuts0, n6Exts)
    require(!n6Ok)

    def renderCase(
        id: String,
        templateId: String,
        schemeId: Int,
        mode: Int,
        digestModeOpt: Option[Int],
        inputs: Vector[ErgoBox],
        dataInputs: Vector[ErgoBox],
        outputs: Vector[ErgoBoxCandidate],
        exts: Vector[ContextExtension],
        digestOpt: Option[Array[Byte]],
        sigOpt: Option[Array[Byte]],
        includeSigB64: Boolean,
        requiresSchnorr: Boolean,
        verifiedOk: Boolean,
        scriptCost: Long,
        txId: String,
        wireBytes: Int
    ): String = {
      val dmLine     = digestModeOpt.map(m => s""""digestMode": $m,""").getOrElse(""""digestMode": null,""")
      val digLine    = digestOpt.map(d => s""""txDigestHex": "${Base16.encode(d)}",""").getOrElse(""""txDigestHex": null,""")
      val sigShaLine = sigOpt.map(s => s""""sigSha256Hex": "${sha256Hex(s)}",""").getOrElse(""""sigSha256Hex": null,""")
      val sigB64Line = if (includeSigB64 && sigOpt.isDefined) s""""sigB64": "${b64(sigOpt.get)}",""" else """"sigB64": null,"""
      s"""    {
         |      "id": ${jsonStr(id)},
         |      "templateId": ${jsonStr(templateId)},
         |      "schemeId": $schemeId,
         |      "mode": $mode,
         |      $dmLine
         |      "height": $H,
         |      "requiresSchnorr": $requiresSchnorr,
         |      "expectedValid": $verifiedOk,
         |      "scalaVerifiedOk": $verifiedOk,
         |      "scalaScriptCost": $scriptCost,
         |      "scalaTxId": ${jsonStr(txId)},
         |      "scalaWireBytes": $wireBytes,
         |      $digLine
         |      $sigShaLine
         |      $sigB64Line
         |      "inputs": [${inputs.map(boxJson).mkString(",")}],
         |      "dataInputs": [${dataInputs.map(boxJson).mkString(",")}],
         |      "outputs": [${outputs.map(candJson).mkString(",")}],
         |      "extensionsHex": [${exts.map(extFullHexJson).mkString(",")}],
         |      "extensionsSummary": [${exts.map(e => extMetaJson(e, includeSigB64 = false)).mkString(",")}]
         |    }""".stripMargin
    }

    def renderControl(
        id: String,
        expectedValid: Boolean,
        scalaVerifiedOk: Boolean,
        requiresSchnorr: Boolean,
        inputs: Vector[ErgoBox],
        outputs: Vector[ErgoBoxCandidate],
        exts: Vector[ContextExtension],
        rule: String,
        extraFields: String = ""
    ): String = {
      s"""    {
         |      "id": ${jsonStr(id)},
         |      "height": $H,
         |      "expectedValid": $expectedValid,
         |      "scalaVerifiedOk": $scalaVerifiedOk,
         |      "requiresSchnorr": $requiresSchnorr,
         |      $extraFields"inputs": [${inputs.map(boxJson).mkString(",")}],
         |      "dataInputs": [],
         |      "outputs": [${outputs.map(candJson).mkString(",")}],
         |      "extensionsHex": [${exts.map(extFullHexJson).mkString(",")}],
         |      "rule": ${jsonStr(rule)}
         |    }""".stripMargin
    }

    val positiveCases = Seq(
      renderCase("pure-mode0-single", PureTemplateId, PureSchemeId, 0, Some(0), Vector(pBox0), Vector.empty, pOuts0, Vector(pExt0), Some(pDig0), Some(pSig0), includeSigB64 = true, requiresSchnorr = false, pOk0, pCost0, pTxId0, pWire0),
      renderCase("pure-mode0-datainput-and-r4", PureTemplateId, PureSchemeId, 0, Some(0), Vector(pR4Box0), Vector(dataBox0), pR4Outs, Vector(pR4Ext), Some(pR4Dig), Some(pR4Sig), includeSigB64 = true, requiresSchnorr = false, pR4Ok, pR4Cost, pR4TxId, pR4Wire),
      renderCase("pure-mode2-multitoken-batch", PureTemplateId, PureSchemeId, 2, Some(0), pmIns, Vector.empty, pmOuts, pmExts, Some(pmDig), Some(pmSig), includeSigB64 = true, requiresSchnorr = false, pmOk, pmCost, pmTxId, pmWire),
      renderCase("pure-mode3-rent-refresh", PureTemplateId, PureSchemeId, 3, None, Vector(pOld3), Vector.empty, pOuts3, Vector(extRef(pureMainAst)), None, None, includeSigB64 = false, requiresSchnorr = false, pOk3, pCost3, pTxId3, pWire3),
      renderCase("hybrid-mode0-dual", HybridTemplateId, HybridSchemeId, 0, Some(0), Vector(hBox0), Vector.empty, hOuts0, Vector(extPure(hSig0, hybMainAst)), Some(hDig0), Some(hSig0), includeSigB64 = true, requiresSchnorr = true, hOk0, hCost0, hTxId0, hWire0),
      renderCase("hybrid-mode1-cold-escape", HybridTemplateId, HybridSchemeId, 1, Some(1), Vector(hBox0), Vector.empty, hOuts0, Vector(extEsc(hSig1, hybEscKp.pkBytes, hybMainAst)), Some(hDig1), Some(hSig1), includeSigB64 = true, requiresSchnorr = false, hOk1, hCost1, hTxId1, hWire1),
      renderCase("hybrid-mode2-cold-batch", HybridTemplateId, HybridSchemeId, 2, Some(1), hbIns, Vector.empty, hbOuts, Vector(extEsc(hbSig, hybEscKp.pkBytes, hybMainAst), extDel(hybMainAst)), Some(hbDig), Some(hbSig), includeSigB64 = true, requiresSchnorr = false, hbOk, hbCost, hbTxId, hbWire),
      renderCase("hybrid-mode3-rent-refresh", HybridTemplateId, HybridSchemeId, 3, None, Vector(hOld3), Vector.empty, hOuts3, Vector(extRef(hybMainAst)), None, None, includeSigB64 = false, requiresSchnorr = false, hOk3, hCost3, hTxId3, hWire3)
    ).mkString(",\n")

    val controls = Seq(
      renderControl(
        "m1-unused-var99-malleates-txid",
        expectedValid = true, scalaVerifiedOk = m1Ok, requiresSchnorr = false,
        Vector(hBox0), hOuts0, Vector(malExt),
        "Unused var(99) on non-Schnorr spend alters tx.id while remaining consensus-valid; wallets must not pre-sign unconfirmed children by tx.id",
        s""""txIdChanged": true, "baseTxId": ${jsonStr(hTxId1)}, "malleatedTxId": ${jsonStr(m1TxId)}, """
      ),
      renderControl("mode2-expired-inputs0-at-1051200", expectedValid = false, scalaVerifiedOk = n2Ok, requiresSchnorr = false, expIns, expOuts, expExts, "Mode 2 requires HEIGHT - INPUTS(0).creationHeight < 1,051,200"),
      renderControl("mode2-foreign-inputs0-p2pk", expectedValid = false, scalaVerifiedOk = n3Ok, requiresSchnorr = true, n3Ins, n3Outs, n3Exts, "Mode 2 requires INPUTS(0).propositionBytes == SELF.propositionBytes"),
      renderControl("mode3-r4-int-stuffing", expectedValid = false, scalaVerifiedOk = n4Ok, requiresSchnorr = false, Vector(pOld3), n4Outs, n4Exts, "Mode 3 enforces succ.R4[Int].isEmpty"),
      renderControl("mode3-vlq-plus2b-bloat", expectedValid = false, scalaVerifiedOk = n5Ok, requiresSchnorr = false, Vector(tinyH), n5Outs, n5Exts, "Mode 3 enforces succ.bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1"),
      renderControl("pure-cross-network-domain-mismatch", expectedValid = false, scalaVerifiedOk = n6Ok, requiresSchnorr = false, Vector(pBox0), pOuts0, n6Exts, "Testnet domain tag signature must fail on mainnet vault box")
    ).mkString(",\n")

    s"""{
       |  "format": "ergo-slhdsa-spend-vectors/v1",
       |  "sigmaStateVersion": "6.0.3",
       |  "treeVersion": 3,
       |  "fips205Mode": "SLH-DSA-SHA2-128s-pure-empty-context",
       |  "height": $H,
       |  "fixtures": {
       |    "primaryMnemonic": ${jsonStr(PrimaryMnemonic)},
       |    "coldMnemonic": ${jsonStr(ColdMnemonic)},
       |    "passphrase": "",
       |    "pureScheme2": {
       |      "templateId": ${jsonStr(PureTemplateId)},
       |      "path": "pq/429'/0'/2'/0'/0'",
       |      "expandLabel": "slh-dsa-sha2-128s",
       |      "pkHex": "${Base16.encode(pureKp.pkBytes)}",
       |      "mainnetAstHashHex": "${Base16.encode(Blake2b256.hash(pureMainAst))}",
       |      "mainnetStubHex": "${Base16.encode(pureMainStubBytes)}",
       |      "mainnetAddress": ${jsonStr(pureMainAddr)},
       |      "testnetAstHashHex": "${Base16.encode(Blake2b256.hash(pureTestAst))}",
       |      "testnetStubHex": "${Base16.encode(pureTestStubBytes)}",
       |      "testnetAddress": ${jsonStr(pureTestAddr)}
       |    },
       |    "hybridScheme101Isolated": {
       |      "templateId": ${jsonStr(HybridTemplateId)},
       |      "primaryPath": "pq/429'/0'/101'/0'/0' (hot mnemonic)",
       |      "coldEscapePath": "pq/429'/0'/101'/1'/0' (independent cold mnemonic)",
       |      "classicalKeyScalarDec": "${ClassicalKeyBigInt.toString}",
       |      "classicalPkSec1Hex": "${Base16.encode(classicalGe.getEncoded.toArray)}",
       |      "primaryPqPkHex": "${Base16.encode(hybPrimKp.pkBytes)}",
       |      "coldEscapePqPkHex": "${Base16.encode(hybEscKp.pkBytes)}",
       |      "coldEscapePqPkHashHex": "${Base16.encode(hybEscPkHash)}",
       |      "mainnetAstHashHex": "${Base16.encode(Blake2b256.hash(hybMainAst))}",
       |      "mainnetStubHex": "${Base16.encode(hybMainStubBytes)}",
       |      "mainnetAddress": ${jsonStr(hybMainAddr)},
       |      "testnetAstHashHex": "${Base16.encode(Blake2b256.hash(hybTestAst))}",
       |      "testnetStubHex": "${Base16.encode(hybTestStubBytes)}",
       |      "testnetAddress": ${jsonStr(hybTestAddr)}
       |    }
       |  },
       |  "positiveCases": [
       |$positiveCases
       |  ],
       |  "negativeAndBehavioralControls": [
       |$controls
       |  ]
       |}""".stripMargin
  }

  // --- Minimal strict recursive-descent JSON parser (zero external deps) ---
  private sealed trait JVal
  private case class JObj(fields: Map[String, JVal]) extends JVal
  private case class JArr(items: Vector[JVal]) extends JVal
  private case class JStr(v: String) extends JVal
  private case class JNum(v: String) extends JVal
  private case class JBool(v: Boolean) extends JVal
  private case object JNull extends JVal

  private def parseJson(src: String): JVal = {
    var i = 0
    val n = src.length
    def skipWs(): Unit = while (i < n && src.charAt(i).isWhitespace) i += 1
    def parseVal(): JVal = {
      skipWs()
      if (i >= n) throw new IllegalArgumentException("Unexpected end of JSON")
      src.charAt(i) match {
        case '{' => parseObj()
        case '[' => parseArr()
        case '"' => JStr(parseStr())
        case 't' => if (src.startsWith("true", i)) { i += 4; JBool(true) } else throw new IllegalArgumentException("Invalid token")
        case 'f' => if (src.startsWith("false", i)) { i += 5; JBool(false) } else throw new IllegalArgumentException("Invalid token")
        case 'n' => if (src.startsWith("null", i)) { i += 4; JNull } else throw new IllegalArgumentException("Invalid token")
        case c if c == '-' || c.isDigit => parseNum()
        case c => throw new IllegalArgumentException(s"Unexpected char '$c' at $i")
      }
    }
    def parseStr(): String = {
      require(src.charAt(i) == '"'); i += 1
      val sb = new StringBuilder
      while (i < n && src.charAt(i) != '"') {
        val c = src.charAt(i); i += 1
        if (c == '\\') {
          val e = src.charAt(i); i += 1
          e match {
            case '"' | '\\' | '/' => sb.append(e)
            case 'n' => sb.append('\n')
            case 'r' => sb.append('\r')
            case 't' => sb.append('\t')
            case 'u' => sb.append(Integer.parseInt(src.substring(i, i + 4), 16).toChar); i += 4
            case other => throw new IllegalArgumentException(s"Bad escape \\$other")
          }
        } else sb.append(c)
      }
      require(i < n && src.charAt(i) == '"'); i += 1
      sb.toString
    }
    def parseNum(): JNum = {
      val s = i
      if (src.charAt(i) == '-') i += 1
      while (i < n && (src.charAt(i).isDigit || ".eE+-".indexOf(src.charAt(i)) >= 0)) i += 1
      JNum(src.substring(s, i))
    }
    def parseArr(): JArr = {
      require(src.charAt(i) == '['); i += 1
      val buf = Vector.newBuilder[JVal]
      skipWs()
      if (i < n && src.charAt(i) == ']') { i += 1; return JArr(Vector.empty) }
      var done = false
      while (!done) {
        buf += parseVal()
        skipWs()
        src.charAt(i) match {
          case ',' => i += 1
          case ']' => i += 1; done = true
          case c   => throw new IllegalArgumentException(s"Expected ',' or ']' got '$c'")
        }
      }
      JArr(buf.result())
    }
    def parseObj(): JObj = {
      require(src.charAt(i) == '{'); i += 1
      val map = mutable.Map.empty[String, JVal]
      skipWs()
      if (i < n && src.charAt(i) == '}') { i += 1; return JObj(Map.empty) }
      var done = false
      while (!done) {
        skipWs()
        val k = parseStr()
        skipWs()
        require(src.charAt(i) == ':'); i += 1
        val v = parseVal()
        map.update(k, v)
        skipWs()
        src.charAt(i) match {
          case ',' => i += 1
          case '}' => i += 1; done = true
          case c   => throw new IllegalArgumentException(s"Expected ',' or '}' got '$c'")
        }
      }
      JObj(map.toMap)
    }
    val res = parseVal()
    skipWs()
    require(i == n, s"Trailing JSON content at $i")
    res
  }

  private def jObj(v: JVal): Map[String, JVal] = v.asInstanceOf[JObj].fields
  private def jArr(v: JVal): Vector[JVal]      = v.asInstanceOf[JArr].items
  private def jStr(v: JVal): String            = v.asInstanceOf[JStr].v
  private def jLong(v: JVal): Long = v match {
    case JNum(s) => s.toLong
    case JStr(s) => s.toLong
    case other   => throw new IllegalArgumentException(s"Expected numeric or decimal-string Long, got $other")
  }
  private def jBool(v: JVal): Boolean          = v.asInstanceOf[JBool].v

  /**
    * Verify a bundle of pure-JS-constructed stateless SLH-DSA transactions using real Scala
    * `SigmaPropVerifier` (`sigma-state 6.0.3`, `treeVersion = 3`).
    */
  def verifyJsBundle(bundlePath: String): Unit = {
    val raw  = Files.readString(Paths.get(bundlePath), StandardCharsets.UTF_8)
    val root = jObj(parseJson(raw))
    val cases = jArr(root("cases"))
    require(cases.nonEmpty, "Empty JS SLH-DSA bundle")

    val classicalKey = DLogProverInput(ClassicalKeyBigInt)
    var passedCount  = 0

    cases.foreach { cVal =>
      val c             = jObj(cVal)
      val id            = jStr(c("id"))
      val height        = jLong(c("height")).toInt
      val expectedValid = jBool(c("expectedValid"))
      val signSchnorr0  = c.get("coSignClassicalInput0").exists(jBool)
      val tx            = jObj(c("tx"))

      def parseAssets(v: JVal): sigma.Coll[(ErgoBox.TokenId, Long)] = {
        val arr = jArr(v).map { av =>
          val ao = jObj(av)
          (Digest32Coll @@ Base16.decode(jStr(ao("tokenId"))).get.toColl, jLong(ao("amount")))
        }.toArray
        Colls.fromArray(arr)
      }

      def parseRegs(v: JVal): Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]] = {
        jObj(v).map { case (rk, rv) =>
          val rid = ErgoBox.registerByIndex(rk.stripPrefix("R").toInt.toByte).asInstanceOf[NonMandatoryRegisterId]
          val ev = VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
            ValueSerializer.deserialize(Base16.decode(jStr(rv)).get).asInstanceOf[EvaluatedValue[SType]]
          }
          rid -> ev
        }
      }

      val inputBoxes = jArr(c("inputBoxes")).map { bv =>
        val bo   = jObj(bv)
        val tree = ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(Base16.decode(jStr(bo("ergoTree"))).get)
        val cand = new ErgoBoxCandidate(jLong(bo("value")), tree, jLong(bo("creationHeight")).toInt, parseAssets(bo("assets")), parseRegs(bo("additionalRegisters")))
        val txId = bytesToId(Base16.decode(jStr(bo("transactionId"))).get)
        val box  = cand.toBox(txId, jLong(bo("index")).toShort)
        val expectedBoxId = jStr(bo("boxId"))
        require(Base16.encode(box.id).equalsIgnoreCase(expectedBoxId), s"[$id] boxId mismatch: Scala=${Base16.encode(box.id)} JS=$expectedBoxId")
        box
      }

      val dataBoxes = jArr(c.getOrElse("dataInputBoxes", JArr(Vector.empty))).map { bv =>
        val bo   = jObj(bv)
        val tree = ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(Base16.decode(jStr(bo("ergoTree"))).get)
        val cand = new ErgoBoxCandidate(jLong(bo("value")), tree, jLong(bo("creationHeight")).toInt, parseAssets(bo("assets")), parseRegs(bo("additionalRegisters")))
        val box  = cand.toBox(bytesToId(Base16.decode(jStr(bo("transactionId"))).get), jLong(bo("index")).toShort)
        bo.get("boxId") match {
          case Some(JStr(expectedId)) if expectedId.nonEmpty =>
            require(Base16.encode(box.id).equalsIgnoreCase(expectedId), s"[$id] dataInput boxId mismatch: Scala=${Base16.encode(box.id)} JS=$expectedId")
          case Some(JNull) | None => ()
          case Some(other) =>
            throw new IllegalArgumentException(s"[$id] dataInput boxId must be a non-empty hex string, got $other")
        }
        box
      }
      tx.get("dataInputs").foreach { diVal =>
        val txDataInputs = jArr(diVal)
        require(txDataInputs.size == dataBoxes.size, s"[$id] tx.dataInputs size (${txDataInputs.size}) != dataInputBoxes size (${dataBoxes.size})")
        txDataInputs.zipWithIndex.foreach { case (div, idx) =>
          val dio = jObj(div)
          require(jStr(dio("boxId")).equalsIgnoreCase(Base16.encode(dataBoxes(idx).id)), s"[$id] tx.dataInputs($idx).boxId mismatch")
        }
      }

      val txInputs = jArr(tx("inputs"))
      require(txInputs.size == inputBoxes.size, s"[$id] tx.inputs size mismatch")
      val extProofsBuilder = Map.newBuilder[Int, Array[Byte]]
      val exts = txInputs.zipWithIndex.map { case (iv, idx) =>
        val io = jObj(iv)
        require(jStr(io("boxId")).equalsIgnoreCase(Base16.encode(inputBoxes(idx).id)), s"[$id] tx.inputs($idx).boxId mismatch")
        val extObj = io.get("spendingProof") match {
          case Some(sp) =>
            val spObj = jObj(sp)
            spObj.get("proofBytes") match {
              case Some(JStr(pbHex)) if pbHex.nonEmpty =>
                extProofsBuilder += (idx -> Base16.decode(pbHex).get)
              case Some(JStr(_)) | Some(JNull) | None => ()
              case Some(other) =>
                throw new IllegalArgumentException(s"[$id] tx.inputs($idx).spendingProof.proofBytes must be a hex string, got $other")
            }
            jObj(spObj("extension"))
          case None =>
            jObj(io("extension"))
        }
        val extMap = extObj.map { case (k, hv) =>
          val ev = VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
            ValueSerializer.deserialize(Base16.decode(jStr(hv)).get).asInstanceOf[EvaluatedValue[SType]]
          }
          k.toInt.toByte -> ev
        }
        ContextExtension(extMap)
      }
      val externalProofs = extProofsBuilder.result()
      require(!(signSchnorr0 && externalProofs.contains(0)), s"[$id] Cannot set both coSignClassicalInput0=true and external proofBytes on input 0")

      val outputs = jArr(tx("outputs")).map { ov =>
        val oo   = jObj(ov)
        val tree = ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(Base16.decode(jStr(oo("ergoTree"))).get)
        new ErgoBoxCandidate(jLong(oo("value")), tree, jLong(oo("creationHeight")).toInt, parseAssets(oo("assets")), parseRegs(oo("additionalRegisters")))
      }

      // Check JS txDigest matches Scala computeTxDigest whenever supplied
      c.get("txDigestHex") match {
        case Some(JStr(jsDig)) if jsDig.nonEmpty =>
          val domainTag = jStr(c("domainTagAscii")).getBytes(StandardCharsets.US_ASCII)
          val modeByte  = jLong(c("mode")).toByte
          val scalaDig  = Base16.encode(computeTxDigest(domainTag, modeByte, inputBoxes.head, inputBoxes, dataBoxes, outputs))
          require(jsDig.equalsIgnoreCase(scalaDig), s"[$id] txDigest mismatch! JS=$jsDig Scala=$scalaDig")
        case _ => ()
      }

      // Validate all supplied expectedTxId / tx.id fields strictly (reject empty/non-string expectedTxId;
      // never let empty/null expectedTxId shadow tx.id; require txId binding on external-proof receipts).
      val expectedIds = mutable.ArrayBuffer.empty[(String, String)]
      c.get("expectedTxId").foreach {
        case JStr(s) if s.nonEmpty => expectedIds += ("expectedTxId" -> s)
        case JStr(_) =>
          throw new IllegalArgumentException(s"[$id] expectedTxId must be a non-empty hex string (omit field if unused)")
        case JNull => ()
        case other =>
          throw new IllegalArgumentException(s"[$id] expectedTxId must be a string, got $other")
      }
      tx.get("id").foreach {
        case JStr(s) if s.nonEmpty => expectedIds += ("tx.id" -> s)
        case JStr(_) | JNull       => ()
        case other =>
          throw new IllegalArgumentException(s"[$id] tx.id must be a string, got $other")
      }
      if (externalProofs.nonEmpty) {
        require(expectedIds.nonEmpty, s"[$id] External-proof bundle must bind expectedTxId or tx.id")
      }

      val signers = if (signSchnorr0) Map(0 -> classicalKey) else Map.empty[Int, DLogProverInput]
      val (ok, cost, txId, wireBytes) = verifyTx(height, inputBoxes, dataBoxes, outputs, exts, signers, externalProofs)
      expectedIds.foreach { case (field, expTxId) =>
        require(txId.equalsIgnoreCase(expTxId), s"[$id] $field mismatch! Scala=$txId expected=$expTxId")
      }
      require(ok == expectedValid, s"[$id] Expected SigmaPropVerifier=$expectedValid, got $ok (cost=$cost)")
      passedCount += 1
      val proofSource = if (externalProofs.nonEmpty) "external-proof" else if (signSchnorr0) "scala-cosign" else "pq-only"
      val txIdCheck   = if (expectedIds.nonEmpty) "bound" else "absent"
      println(s"  [JS_SLHDSA_SIGMA_V6] id=$id | mode=$proofSource | txIdCheck=$txIdCheck | ok=$ok (expected=$expectedValid) | inputs=${inputBoxes.size} | outputs=${outputs.size} | cost=$cost | wire=${wireBytes}B | txId=${txId.take(16)}...")
    }
    println(s"JS_SLHDSA_BUNDLE_VERIFIED=true | cases=$passedCount/${cases.size}")
  }
}
