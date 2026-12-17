package ergo.quantum

import org.ergoplatform._
import org.ergoplatform.ErgoBox.{NonMandatoryRegisterId, R4, R5, R6}
import org.scalatest.funsuite.AnyFunSuite
import scorex.crypto.hash.Blake2b256
import scorex.util.bytesToId
import scorex.util.encode.Base16
import sigma.{Colls, Header, VersionContext}
import sigma.Extensions.ArrayOps
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CAnyValue, CGroupElement, Digest32Coll}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.eval.CPreHeader

import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.util.Arrays
import scala.util.{Failure, Success, Try}

private object ZeroForkWave5BreakthroughsSpec {
  final case class InputOutcome(ok: Boolean, cost: Long, error: Option[Throwable])

  final case class EvalResult(
      ok: Boolean,
      totalCost: Long,
      wireBytes: Int,
      outcomes: IndexedSeq[InputOutcome],
      tx: ErgoLikeTransaction
  ) {
    def firstFailure: Option[Throwable] = outcomes.flatMap(_.error).headOption
  }

  final case class J3Participant(
      xmss: ZeroForkShrincsVaults.FullXmssTree,
      tree: ErgoTree,
      treeBytes: Array[Byte],
      outTree: ErgoTree
  )

  final case class J3Fixture(
      ins: IndexedSeq[ErgoBox],
      outs: IndexedSeq[ErgoBoxCandidate],
      exts: IndexedSeq[ContextExtension],
      hOuts: Array[Byte],
      sigs: IndexedSeq[ZeroForkBurnAndZeroJoin.W16Sig],
      ps: IndexedSeq[J3Participant]
  )

  /**
    * Exact serialized byte lengths and Blake2b-256 digests pinned across 26 templates/ASTs:
    *   - 23 extracted directly from manifested Pack 3 (3 entries in `wave5-zerojoin-j3-608/fixtures-608.json`)
    *     and Pack 4 (20 entries in `wave5-wv2c-and-pareto-608/fixtures-608.json`, zero overlap) wire bytes
    *     on unmodified `ergo-6.0.8.jar` (`sigma-state 6.0.7`);
    *   - 3 inline-only variant regression digests (`Opt3b_zeroCopy_compactInline`,
    *     `WKShotC_zeroCopy_inline`, `Pareto_w32_570_compact_inline`) verified locally in sbt against
    *     `sigma-state 6.0.3` (not exported in Pack 4; their P2MR standalone AST counterparts are verified
    *     in Pack 4).
    */
  val Wave5OracleParity: Map[String, (Int, String)] = Map(
    // Mode J3 external 6.0.8 pack
    "J3_inline_template"            -> ((1137, "f4b8a9c69c82721981d3230c948eafcb5cf8b5ebb2b2665c9eb0993bd3cb1ade")),
    "J3_P2MR_destination_stub"      -> ((138,  "a9097a5aafa02ce11535d54f9a65df8cc58b95912875cc6a1b985955c978af4d")),
    "J3_canonical_fee_tree"         -> ((105,  "e540cceffd3b8dd0f401193576cc413467039695969427df94454193dddfb375")),
    // W_v2-C & Zero-Copy/Pareto external 6.0.8 pack
    "HD_hardened_120B"              -> ((120,  "ef50e9809548e2f453936690ad0a5afde876c8a3ab18b87f74ce29a12c7fd6f4")),
    "P2MR_138B_master"              -> ((138,  "84f92a734547e688f9174283db3d493e0c5ac3c00c72c813fc2f220bcc9e36e5")),
    "Opt3_zeroCopy_winner_ast"      -> ((533,  "589e5a366fcfe402889834749788352c0be5d1f22860c90fde5a3038b94b318e")),
    "Opt3_zeroCopy_winner_inline"   -> ((591,  "5f1aab41ced642a06bd5bec2932f771395d218addb3481d54180e3179f161b9c")),
    "Opt3b_zeroCopy_compactAst"     -> ((464,  "bae6c53d68000f2ea9012077485491e75db3c10253b85759c77ac3cb01762dce")),
    "Opt3b_zeroCopy_compactInline"  -> ((520,  "aa972ec99e9915d326f7cc44955f3c3fc5801a37dc38fd668953d88f354ac18b")), // local sbt 6.0.3 regression pin (not exported in Pack 4)
    "WKShotC_zeroCopy_ast"          -> ((736,  "b4b9279bcdbfa0a332b0cfa1ee027f814ca89f1d534c0985d81e60260ccd8686")),
    "WKShotC_zeroCopy_inline"       -> ((834,  "a0630d3a81c6981d61c2001849453e72c10b020aa56c7184b3f1265632f56aab")), // local sbt 6.0.3 regression pin (not exported in Pack 4)
    "Multisig6of10_zeroCopy_ast"    -> ((1189, "f4e1c92385df8bf59b7962c0e3de14aee6d26e50cab2a7ac789f7f1099d2db70")),
    "Pareto_w16_320_ast"            -> ((533,  "018734471a46bba36373a549bf8f68d78e5d9855769c7d091740f0b27417af26")),
    "Pareto_w16_320_inline"         -> ((591,  "36b121c6a176eacdafd0fe2d334e9a63d537e3ce37c3fe72439f9547041da165")),
    "Pareto_w16_344_ast"            -> ((533,  "8529f57901d927b0dc32779ee964d9ad0ab9ddd4915a6f50447b2af57cc8b758")),
    "Pareto_w16_344_inline"         -> ((591,  "82135b3a8d7530e2d1c5079364820989f0a477b099ae75d5f9a6257d674b77aa")),
    "Pareto_w16_352_ast"            -> ((533,  "f93d087e3cc36f93376349839cdbe890eef82a320f525f9ea2ab994530809880")),
    "Pareto_w16_352_inline"         -> ((591,  "8d988cc738b8a0c5777224e50ca6812032c8b09ce354a57100caa4abd328df3c")),
    "Pareto_w8_205_ast"             -> ((741,  "63647589179acbb03c133408b3eb9afa03d46e1d764a918e2cdf23fe1c5c6584")),
    "Pareto_w8_205_inline"          -> ((859,  "9a2fc86ff8d6fee10c8c99fa2cafbbcd146c806275c4cc1ddfd6775400dd834b")),
    "Pareto_w4_128_ast"             -> ((536,  "bc9f37d89f4e4b46833011530eed529e0af86f6bc1dc30396fd7e4bf1fef45b0")),
    "Pareto_w4_128_inline"          -> ((602,  "ca6d94bd108245276083a2cddd746aa076bb5c04275cc5e871410b9258ad1797")),
    "Pareto_w32_570_ast"            -> ((678,  "3f3bb3d39f94864e01c57ae2b33a2ced4a6292dc82eb60738d9c00e5c3a4fed2")),
    "Pareto_w32_570_inline"         -> ((782,  "196b8517ead29b3b70aa8615abe1eeaa6f45126022b450ff23dcc417dde4fc79")),
    "Pareto_w32_570_compact_ast"    -> ((532,  "2126147d22c69963d5c9601fa1670ea3f47840a4749112b8a707c02bfbd76515")),
    "Pareto_w32_570_compact_inline" -> ((602,  "5cecfe1c050476239357a141ec37c712c5ce347f6a2cd831de70f06e020146ff"))  // local sbt 6.0.3 regression pin (not exported in Pack 4)
  )
}

/**
  * Comprehensive verification suite for Wave 5 zero-fork PQ breakthroughs (`ZeroForkWave5Breakthroughs`)
  * under `sigma-state 6.0.3` (Sigma v6 / `ErgoTree v3`), pinning exact 6.0.3 == 6.0.7 Blake2b-256
  * parity against unmodified `ergo-6.0.8.jar` (23 distinct digests extracted directly from manifested
  * Pack 3 [3] and Pack 4 [20] `fixtures-608.json` wire bytes, plus 3 inline-only variant regression
  * digests verified locally in sbt against `sigma-state 6.0.3` and not exported in Pack 4).
  */
class ZeroForkWave5BreakthroughsSpec extends AnyFunSuite {
  import ZeroForkBurnAndZeroJoin.{W16Height, W16PathBytes, W16SigBytes, W16WitBytes, indexOfUnique, parseTree}
  import ZeroForkShrincsVaults._
  import ZeroForkWave5Breakthroughs._
  import ZeroForkWave5BreakthroughsSpec.{EvalResult, InputOutcome, J3Fixture, J3Participant, Wave5OracleParity}

  private val H         = 1934400
  private val CreateH   = H - 100
  private val ERG       = 1000000000L
  private val ValIn     = 10L * ERG
  private val FeeVal    = 1100000L
  private val CostLimit = 8001091L

  private val feeTree      = ErgoTreePredef.feeProposition(720)
  private val payKey       = DLogProverInput(BigInteger.valueOf(20261217L))
  private val attKey       = DLogProverInput(BigInteger.valueOf(66600666L))
  private val payTree      = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(0.toByte), payKey.publicImage)
  private val attTree      = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(0.toByte), attKey.publicImage)
  private val trueTree     = compileV6("{ sigmaProp(true) }")._1
  private val shortP2sTree = compileV6("{ sigmaProp(OUTPUTS.size > 0) }")._1

  private lazy val sharedSlhKp = SlhDsaEngine.keygen("wave5b-master-slh")
  private lazy val sharedL1Ast = slhFallbackAst(sharedSlhKp.pkBytes, DomainSlhFall)

  private def hex(a: Array[Byte]): String = Base16.encode(a)

  private def b2bHex(a: Array[Byte]): String = hex(Blake2b256.hash(a))

  private def flipBit(a: Array[Byte], byteIdx: Int, bitMask: Int = 1): Array[Byte] = {
    val c = a.clone()
    c(byteIdx) = (c(byteIdx) ^ bitMask).toByte
    c
  }

  private def hasDeserializeVar7(tree: ErgoTree): Boolean = {
    var found = false
    def walk(x: Any): Unit = if (!found) x match {
      case d: DeserializeContext[_] if d.id == 7.toByte => found = true
      case v: Value[_]                                  => v.asInstanceOf[Product].productIterator.foreach(walk)
      case t: Tuple2[_, _]                              => walk(t._1); walk(t._2)
      case o: Option[_]                                 => o.foreach(walk)
      case s: Seq[_]                                    => s.foreach(walk)
      case _                                            =>
    }
    tree.root match {
      case Right(v) => walk(v)
      case Left(_)  => ()
    }
    found
  }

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
      regs: Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]] = Map.empty
  ): ErgoBox = {
    val assets = Colls.fromItems(tokens.map { case (id, amt) => (Digest32Coll @@ id.toColl, amt) }: _*)
    new ErgoBoxCandidate(value, tree, created, assets, regs)
      .toBox(bytesToId(Blake2b256.hash(label.getBytes(StandardCharsets.US_ASCII))), 0.toShort)
  }

  private def makeCand(
      value: Long,
      tree: ErgoTree,
      created: Int,
      tokens: Seq[(Array[Byte], Long)] = Seq.empty,
      regs: Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]] = Map.empty
  ): ErgoBoxCandidate = {
    val assets = Colls.fromItems(tokens.map { case (id, amt) => (Digest32Coll @@ id.toColl, amt) }: _*)
    new ErgoBoxCandidate(value, tree, created, assets, regs)
  }

  private def stdOuts(total: Long = ValIn, dest: ErgoTree = payTree, fee: Long = FeeVal, height: Int = H): IndexedSeq[ErgoBoxCandidate] =
    Vector(makeCand(total - fee, dest, height), new ErgoBoxCandidate(fee, feeTree, height))

  private def evalTx(
      inputs: IndexedSeq[ErgoBox],
      dataInputs: IndexedSeq[ErgoBox],
      outputs: IndexedSeq[ErgoBoxCandidate],
      exts: IndexedSeq[ContextExtension],
      height: Int = H
  ): EvalResult = VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
    require(inputs.size == exts.size)
    val utx = new UnsignedErgoLikeTransaction(
      inputs.zip(exts).map { case (b, e) => new UnsignedInput(b.id, e) },
      dataInputs.map(b => DataInput(b.id)),
      outputs
    )
    val proofs   = exts.map(e => ProverResult(Array.emptyByteArray, e))
    val stx      = utx.toSigned(proofs)
    val wireLen  = ErgoLikeTransactionSerializer.toBytes(stx).length
    val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
    val outcomes = Vector.newBuilder[InputOutcome]
    var allOk    = true
    var sumCost  = 0L
    var i        = 0
    while (i < inputs.size) {
      val ctx = new ErgoLikeContext(
        AvlTreeData.dummy,
        Colls.emptyColl[Header],
        preHeader(height),
        dataInputs,
        inputs,
        stx,
        i,
        exts(i),
        org.ergoplatform.validation.ValidationRules.currentSettings,
        CostLimit,
        0L,
        VersionContext.V6SoftForkVersion
      )
      Try(verifier.verify(inputs(i).ergoTree, ctx, proofs(i), stx.messageToSign).get) match {
        case Success((ok, cost)) =>
          if (!ok) allOk = false
          sumCost += cost
          outcomes += InputOutcome(ok, cost, None)
        case Failure(ex) =>
          allOk = false
          outcomes += InputOutcome(ok = false, cost = -1L, Some(ex))
      }
      i += 1
    }
    EvalResult(allOk, sumCost, wireLen, outcomes.result(), stx)
  }

  private def assertParity(key: String, bytes: Array[Byte]): Unit = {
    val (expLen, expHash) = Wave5OracleParity(key)
    assert(bytes.length == expLen, s"$key length mismatch: got ${bytes.length}, expected $expLen")
    assert(b2bHex(bytes) == expHash, s"$key Blake2b-256 mismatch: got ${b2bHex(bytes)}, expected $expHash")
  }

  private def sameLengthTrueTree(targetLen: Int): (ErgoTree, Array[Byte]) = {
    val src    = "{ sigmaProp((padBytes ++ INPUTS(0).id).size >= 0) }"
    var padLen = targetLen - 30
    var iter   = 0
    while (iter < 16) {
      val (t, b) = compileV6(src, Map("padBytes" -> CAnyValue(detBytes(s"zj3/pad/$padLen", padLen).toColl)))
      if (b.length == targetLen) return (t, b)
      padLen += (targetLen - b.length)
      require(padLen >= 0, s"cannot reach targetLen=$targetLen")
      iter += 1
    }
    sys.error(s"failed to build sameLengthTrueTree of length $targetLen")
  }

  // ===============================================================================================
  // 1. Exact 6.0.3 == 6.0.7 Template/Tree/AST Blake2b-256 Parity & BigInt DP Counts
  // ===============================================================================================

  test("1. Exact 6.0.3 == 6.0.7 Blake2b-256 parity across 23 Pack 3/4 templates/ASTs + 3 inline-only sbt regression pins + exact BigInt DP") {
    // Mode J3 pack
    assert(j3PkOffset == 40)
    assertParity("J3_inline_template", j3TemplateBytes)
    assertParity("J3_P2MR_destination_stub", j3StubTemplateBytes)
    assertParity("J3_canonical_fee_tree", feeTree.bytes)

    // Hardened W_v2-C pack
    assert(hdHardenedTemplate.commitOff == 16)
    assertParity("HD_hardened_120B", hdHardenedTemplate.templateBytes)
    val masterKey   = wotsCKeygen(Blake2bFamily, "wave5b-partA-master")
    val masterVault = buildWv2cMasterVault(masterKey.pkBytes, sharedL1Ast, zeroCopy = false, DefaultTargetSum, DomainW1ShotC)
    assertParity("P2MR_138B_master", masterVault.treeBytes)

    // Zero-Copy W_1shot-C (Opt3 & Opt3b), W_Kshot-C h=10, 6-of-10 Per-Guard R4 h=16
    val b1Key = wotsCKeygen(Blake2bFamily, "wave5b-partB1-w16")
    assertParity("Opt3_zeroCopy_winner_ast", w1ShotCZeroCopyLeafAst(b1Key.pkBytes, 320, DomainW1ShotC))
    assertParity("Opt3_zeroCopy_winner_inline", w1ShotCZeroCopyInlineTree(b1Key.pkBytes, 320, DomainW1ShotC)._2)
    assertParity("Opt3b_zeroCopy_compactAst", w1ShotCZeroCopyCompactLeafAst(b1Key.pkBytes, 320, DomainW1ShotC))
    assertParity("Opt3b_zeroCopy_compactInline", w1ShotCZeroCopyCompactInlineTree(b1Key.pkBytes, 320, DomainW1ShotC)._2)

    val wkTree = new FullXmssTree(Blake2bFamily, WotsLen1, 10, detBytes("w5b-wk-pkSeed", N), detBytes("w5b-wk-skSeed", N))
    assertParity("WKShotC_zeroCopy_ast", wkShotCZeroCopyLeafAst(wkTree.pkBytes, 320, DomainWKShot))
    assertParity("WKShotC_zeroCopy_inline", wkShotCZeroCopyInlineTree(wkTree.pkBytes, 320, DomainWKShot)._2)

    val msNftId = Blake2b256.hash(ascii("wave5b-multisig-nft"))
    assertParity("Multisig6of10_zeroCopy_ast", multisig6of10ZeroCopyLeaf0Ast(msNftId, 320, DomainMultisig))

    // Full Winternitz (w, S) Pareto family (n = 16)
    AllParetoSpecs.foreach { spec =>
      val key = keygenGeneralWotsC(spec.w, spec.len1, s"wave5b-pareto-${spec.key}")
      assertParity(s"Pareto_${spec.key}_ast", paretoLeafAst(spec, key))
      assertParity(s"Pareto_${spec.key}_inline", paretoInlineTree(spec, key)._2)
      if (spec.key == "w32_570") {
        assertParity("Pareto_w32_570_compact_ast", w32CompactLeafAst(key, spec))
        assertParity("Pareto_w32_570_compact_inline", w32CompactInlineTree(key, spec)._2)
      }
    }

    // Exact BigInt DP N_320 and expected grinding trials across the Pareto frontier
    assert(exactDpCount(16, 32, 320) == BigInt("44383521204130784290044027201113527"))
    assert(math.abs(exactDpExpectedTrials(16, 32, 320) - 7666.86) < 0.02)
    assert(math.abs(exactDpExpectedTrials(16, 32, 344) - 246569.22) < 0.05)
    assert(math.abs(exactDpExpectedTrials(16, 32, 352) - 1005639.90) < 0.10)
    assert(math.abs(exactDpExpectedTrials(8, 43, 205) - 30698.39) < 0.05)
    assert(math.abs(exactDpExpectedTrials(4, 64, 128) - 14670.37) < 0.05)
    assert(math.abs(exactDpExpectedTrials(32, 26, 570) - 76557.76) < 0.05)
    info(s"[PARITY] All ${Wave5OracleParity.size}/${Wave5OracleParity.size} templates/ASTs matched pinned Blake2b-256 digests (23 Pack 3/4 6.0.8 parity + 3 inline-only 6.0.3 regression pins)")
  }

  // ===============================================================================================
  // 2. Zero-Copy W_1shot-C, W_Kshot-C (h=10), and 6-of-10 Per-Guard R4 (h=16) Drop-In Compatibility
  // ===============================================================================================

  test("2. Drop-in Zero-Copy W_1shot-C (Opt3/Opt3b), W_Kshot-C h=10, and 6-of-10 Per-Guard R4 h=16 (with Leaf 1 non-reuse)") {
    val outs = stdOuts()

    // 2A. W_1shot-C Opt3_zeroCopy_winner & Opt3b_compact vs Wave 4 Baseline (exact same 528 B signature!)
    val w1Key    = wotsCKeygen(Blake2bFamily, "w5-zc-w1shotc")
    val baseAst  = w1ShotCLeafAst(Blake2bFamily, w1Key.pkBytes, 320, DomainW1ShotC)
    val opt3Ast  = w1ShotCZeroCopyLeafAst(w1Key.pkBytes, 320, DomainW1ShotC)
    val opt3bAst = w1ShotCZeroCopyCompactLeafAst(w1Key.pkBytes, 320, DomainW1ShotC)
    val (baseInlT, baseInlB) = w1ShotCInlineTree(Blake2bFamily, w1Key.pkBytes, 320, DomainW1ShotC)
    val (opt3InlT, opt3InlB) = w1ShotCZeroCopyInlineTree(w1Key.pkBytes, 320, DomainW1ShotC)
    assert(opt3Ast.length == 533 && opt3InlB.length == 591 && opt3bAst.length == 464)
    assert(opt3Ast.length < baseAst.length && opt3InlB.length < baseInlB.length)

    val baseVault  = buildP2mr2LeafVault(baseAst, sharedL1Ast)
    val opt3Vault  = buildP2mr2LeafVault(opt3Ast, sharedL1Ast)
    val opt3bVault = buildP2mr2LeafVault(opt3bAst, sharedL1Ast)
    val baseBox    = makeBox(ValIn, baseVault.tree, CreateH, "w5-zc-base-box")
    val opt3Box    = makeBox(ValIn, opt3Vault.tree, CreateH, "w5-zc-opt3-box")
    val opt3bBox   = makeBox(ValIn, opt3bVault.tree, CreateH, "w5-zc-opt3b-box")
    val baseInlBox = makeBox(ValIn, baseInlT, CreateH, "w5-zc-base-inl")
    val opt3InlBox = makeBox(ValIn, opt3InlT, CreateH, "w5-zc-opt3-inl")

    val baseSig = signWotsC(Blake2bFamily, w1Key.pkSeed, w1Key.skSeed, w1Key.pkRoot, 0,
      spendDigest(DomainW1ShotC, 0.toByte, baseBox, Vector(baseBox), Vector.empty, outs), detBytes("w5-r0-base", N), 320)
    val opt3Sig = signWotsC(Blake2bFamily, w1Key.pkSeed, w1Key.skSeed, w1Key.pkRoot, 0,
      spendDigest(DomainW1ShotC, 0.toByte, opt3Box, Vector(opt3Box), Vector.empty, outs), detBytes("w5-r0-opt3", N), 320)
    val opt3bSig = signWotsC(Blake2bFamily, w1Key.pkSeed, w1Key.skSeed, w1Key.pkRoot, 0,
      spendDigest(DomainW1ShotC, 0.toByte, opt3bBox, Vector(opt3bBox), Vector.empty, outs), detBytes("w5-r0-opt3b", N), 320)

    val rBase  = evalTx(Vector(baseBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(baseSig.bytes), 7 -> bytesConst(baseAst), 8 -> bytesConst(baseVault.leaf1Hash), 9 -> boolConst(false))))
    val rOpt3  = evalTx(Vector(opt3Box), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(opt3Sig.bytes), 7 -> bytesConst(opt3Ast), 8 -> bytesConst(opt3Vault.leaf1Hash), 9 -> boolConst(false))))
    val rOpt3b = evalTx(Vector(opt3bBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(opt3bSig.bytes), 7 -> bytesConst(opt3bAst), 8 -> bytesConst(opt3bVault.leaf1Hash), 9 -> boolConst(false))))
    assert(rBase.ok && rOpt3.ok && rOpt3b.ok)
    assert(rOpt3.wireBytes == 1304 && rOpt3b.wireBytes == 1235)
    assert(rOpt3.totalCost < rBase.totalCost, s"Opt3 cost ${rOpt3.totalCost} should beat baseline ${rBase.totalCost}")

    // Direct Inline P2S drop-in
    val baseInlSig = signWotsC(Blake2bFamily, w1Key.pkSeed, w1Key.skSeed, w1Key.pkRoot, 0,
      spendDigest(DomainW1ShotC, 0.toByte, baseInlBox, Vector(baseInlBox), Vector.empty, outs), detBytes("w5-r0-binl", N), 320)
    val opt3InlSig = signWotsC(Blake2bFamily, w1Key.pkSeed, w1Key.skSeed, w1Key.pkRoot, 0,
      spendDigest(DomainW1ShotC, 0.toByte, opt3InlBox, Vector(opt3InlBox), Vector.empty, outs), detBytes("w5-r0-oinl", N), 320)
    val rBaseInl = evalTx(Vector(baseInlBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(baseInlSig.bytes))))
    val rOpt3Inl = evalTx(Vector(opt3InlBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(opt3InlSig.bytes))))
    assert(rBaseInl.ok && rOpt3Inl.ok && rOpt3Inl.wireBytes == 729)
    assert(rOpt3Inl.totalCost < rBaseInl.totalCost)

    // Fast-reject on wrong digit sum + sig bitflip + altered output + Leaf 1 SLH-DSA fallback on exact same box
    val badSum = flipBit(opt3Sig.bytes, 0, 0xff)
    val rRej   = evalTx(Vector(opt3Box), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(badSum), 7 -> bytesConst(opt3Ast), 8 -> bytesConst(opt3Vault.leaf1Hash), 9 -> boolConst(false))))
    assert(!rRej.ok && rRej.firstFailure.isEmpty && rRej.totalCost < 2500L, s"expected fast reject < 2500, got ${rRej.totalCost}")
    assert(!evalTx(Vector(opt3Box), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(flipBit(opt3Sig.bytes, 100)), 7 -> bytesConst(opt3Ast), 8 -> bytesConst(opt3Vault.leaf1Hash), 9 -> boolConst(false)))).ok)
    assert(!evalTx(Vector(opt3InlBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(flipBit(opt3InlSig.bytes, 100))))).ok)
    assert(!evalTx(Vector(opt3Box), Vector.empty, stdOuts(ValIn, attTree, FeeVal), Vector(contextExt(1 -> bytesConst(opt3Sig.bytes), 7 -> bytesConst(opt3Ast), 8 -> bytesConst(opt3Vault.leaf1Hash), 9 -> boolConst(false)))).ok)
    val opt3L1Sig = sharedSlhKp.sign(spendDigest(DomainSlhFall, 0.toByte, opt3Box, Vector(opt3Box), Vector.empty, outs))
    val rOpt3L1   = evalTx(Vector(opt3Box), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(opt3L1Sig), 7 -> bytesConst(sharedL1Ast), 8 -> bytesConst(opt3Vault.leaf0Hash), 9 -> boolConst(true))))
    assert(rOpt3L1.ok)

    // 2B. Drop-in Zero-Copy W_Kshot-C (h = 10)
    val wkTree     = new FullXmssTree(Blake2bFamily, WotsLen1, 10, detBytes("w5-wk-pk", N), detBytes("w5-wk-sk", N))
    val wkBaseAst  = wkShotCAst(Blake2bFamily, wkTree.pkBytes, 320, DomainWKShot)
    val wkOptAst   = wkShotCZeroCopyLeafAst(wkTree.pkBytes, 320, DomainWKShot)
    val (wkOptInlT, _) = wkShotCZeroCopyInlineTree(wkTree.pkBytes, 320, DomainWKShot)
    assert(wkOptAst.length == 736 && wkOptAst.length < wkBaseAst.length)
    val wkBaseVault = buildP2mr2LeafVault(wkBaseAst, sharedL1Ast)
    val wkOptVault  = buildP2mr2LeafVault(wkOptAst, sharedL1Ast)
    val wkBaseBox   = makeBox(ValIn, wkBaseVault.tree, CreateH, "w5-wk-base")
    val wkOptBox    = makeBox(ValIn, wkOptVault.tree, CreateH, "w5-wk-opt")
    val wkOptInlBox = makeBox(ValIn, wkOptInlT, CreateH, "w5-wk-inl")

    val (wkBaseSig, wkBasePath) = wkTree.signLeafWotsC(42, spendDigest(DomainWKShot, 0.toByte, wkBaseBox, Vector(wkBaseBox), Vector.empty, outs), detBytes("w5-wk-rb", N), 320)
    val rWkBase = evalTx(Vector(wkBaseBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(wkBaseSig.bytes), 2 -> bytesConst(wkBasePath), 3 -> intConst(42), 7 -> bytesConst(wkBaseAst), 8 -> bytesConst(wkBaseVault.leaf1Hash), 9 -> boolConst(false))))
    assert(rWkBase.ok)

    for (leafIdx <- Seq(0, 42, 1023)) {
      val (sg, pt) = wkTree.signLeafWotsC(leafIdx, spendDigest(DomainWKShot, 0.toByte, wkOptBox, Vector(wkOptBox), Vector.empty, outs), detBytes(s"w5-wk-ro-$leafIdx", N), 320)
      val r = evalTx(Vector(wkOptBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sg.bytes), 2 -> bytesConst(pt), 3 -> intConst(leafIdx), 7 -> bytesConst(wkOptAst), 8 -> bytesConst(wkOptVault.leaf1Hash), 9 -> boolConst(false))))
      val expWire = if (leafIdx < 64) 1674 else 1675 // ZigZag VLQ(leafIdx) is 1 B for 0..63, 2 B for 64..8191
      assert(r.ok && r.wireBytes == expWire && r.totalCost < rWkBase.totalCost)
      if (leafIdx == 42) {
        assert(!evalTx(Vector(wkOptBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sg.bytes), 2 -> bytesConst(pt), 3 -> intConst(43), 7 -> bytesConst(wkOptAst), 8 -> bytesConst(wkOptVault.leaf1Hash), 9 -> boolConst(false)))).ok)
        assert(!evalTx(Vector(wkOptBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sg.bytes), 2 -> bytesConst(flipBit(pt, 0)), 3 -> intConst(42), 7 -> bytesConst(wkOptAst), 8 -> bytesConst(wkOptVault.leaf1Hash), 9 -> boolConst(false)))).ok)
        val oob = evalTx(Vector(wkOptBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sg.bytes), 2 -> bytesConst(pt), 3 -> intConst(1024), 7 -> bytesConst(wkOptAst), 8 -> bytesConst(wkOptVault.leaf1Hash), 9 -> boolConst(false))))
        assert(!oob.ok && oob.firstFailure.isEmpty)
      }
    }
    val (wkInlSig, wkInlPath) = wkTree.signLeafWotsC(42, spendDigest(DomainWKShot, 0.toByte, wkOptInlBox, Vector(wkOptInlBox), Vector.empty, outs), detBytes("w5-wk-ri", N), 320)
    val rWkInl = evalTx(Vector(wkOptInlBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(wkInlSig.bytes), 2 -> bytesConst(wkInlPath), 3 -> intConst(42))))
    assert(rWkInl.ok && rWkInl.wireBytes == 896)

    // 2C. Drop-in Zero-Copy 6-of-10 Per-Guard R4 (h = 16) + Leaf 1 SLH-DSA (outR5 != inR5 || outR4 >= inR4)
    val msNft   = Blake2b256.hash(ascii("w5-ms6-nft"))
    val msAct   = Set(0, 1, 255, 256)
    val guards  = (0 until MultisigGuardCount).map(g => new BenchmarkOnlySparseExactXmssTree(Blake2bFamily, WotsLen1, MultisigTreeHeight, detBytes(s"w5-ms-pk-$g", N), detBytes(s"w5-ms-sk-$g", N), msAct))
    val rotGuards = (0 until MultisigGuardCount).map(g => new BenchmarkOnlySparseExactXmssTree(Blake2bFamily, WotsLen1, MultisigTreeHeight, detBytes(s"w5-ms-rpk-$g", N), detBytes(s"w5-ms-rsk-$g", N), Set(0)))
    val slhGuards = (0 until MultisigGuardCount).map(g => SlhDsaEngine.keygen(s"w5-ms-slh-$g"))
    val r5Init    = packMultisigR5(guards.map(_.pkBytes))
    val r5Rot     = packMultisigR5(rotGuards.map(_.pkBytes))
    val r6Bytes   = packMultisigR6(slhGuards.map(_.pkBytes))
    val signers   = Seq(0, 2, 3, 5, 7, 9)

    val msBaseVault = buildMultisig6of10P2mr(msNft, useWotsCBlake2b = true, 320)
    val msOptVault  = buildMultisig6of10ZeroCopyP2mr(msNft, 320)
    assert(msOptVault.leaf0Ast.length == 1189 && msOptVault.leaf0Ast.length < msBaseVault.leaf0Ast.length)
    assert(Arrays.equals(msOptVault.leaf1Ast, msBaseVault.leaf1Ast), "Leaf 1 SLH-DSA recovery AST must be preserved identically")

    def runMs(vault: P2mr2LeafVault, inR4: Seq[Int], outR4: Seq[Int], tag: String): EvalResult = {
      val inRegs  = Map(R4 -> intCollConst(inR4), R5 -> bytesConst(r5Init), R6 -> bytesConst(r6Bytes))
      val outRegs = Map(R4 -> intCollConst(outR4), R5 -> bytesConst(r5Init), R6 -> bytesConst(r6Bytes))
      val inBox   = makeBox(100L * ERG, vault.tree, CreateH, s"ms-$tag", Seq(msNft -> 1L), inRegs)
      val succ    = makeCand(99L * ERG, vault.tree, H, Seq(msNft -> 1L), outRegs)
      val msOuts  = Vector(succ, makeCand(1L * ERG - FeeVal, payTree, H), new ErgoBoxCandidate(FeeVal, feeTree, H))
      val dig     = spendDigest(DomainMultisig, 0.toByte, inBox, Vector(inBox), Vector.empty, msOuts)
      val sp      = signers.map(g => guards(g).signLeafWotsC(math.max(0, outR4(g)), dig, detBytes(s"ms-$tag-g$g", N), 320))
      val ext     = contextExt(1 -> collBytesConst(sp.map(_._1.bytes)), 2 -> collBytesConst(sp.map(_._2)), 3 -> intCollConst(signers), 7 -> bytesConst(vault.leaf0Ast), 8 -> bytesConst(vault.leaf1Hash), 9 -> boolConst(false))
      evalTx(Vector(inBox), Vector.empty, msOuts, Vector(ext))
    }

    val r4Genesis = Seq.fill(10)(-1)
    val r4Step0   = (0 until 10).map(g => if (signers.contains(g)) 0 else -1)
    val rMsBase   = runMs(msBaseVault, r4Genesis, r4Step0, "base0")
    val rMsOpt    = runMs(msOptVault, r4Genesis, r4Step0, "opt0")
    assert(rMsBase.ok && rMsOpt.ok && rMsOpt.wireBytes == 7012)
    assert(rMsOpt.totalCost < rMsBase.totalCost, s"Zero-copy 6-of-10 cost ${rMsOpt.totalCost} should beat baseline ${rMsBase.totalCost}")

    // Monotonic R4 rules: +256 skip accept, replay reject, +257 skip reject, non-signer mutation reject
    val r4Skip256 = (0 until 10).map(g => if (signers.contains(g)) 256 else -1)
    val r4In0     = (0 until 10).map(g => if (signers.contains(g)) 0 else -1)
    assert(runMs(msOptVault, r4In0, r4Skip256, "skip256").ok)
    assert(!runMs(msOptVault, r4In0, r4In0, "replay").ok)
    assert(!runMs(msOptVault, r4Genesis, (0 until 10).map(g => if (signers.contains(g)) 256 else -1), "skip257").ok)
    assert(!runMs(msOptVault, r4Genesis, (0 until 10).map(g => if (signers.contains(g) || g == 1) 0 else -1), "nonsigner-mut").ok)

    // Leaf 1 SLH-DSA per-guard (outR5 != inR5 || outR4 >= inR4) rule on zero-copy vault
    val inR4Used = Seq.fill(10)(5)
    val l1InBox  = makeBox(100L * ERG, msOptVault.tree, CreateH, "ms-l1-in", Seq(msNft -> 1L), Map(R4 -> intCollConst(inR4Used), R5 -> bytesConst(r5Init), R6 -> bytesConst(r6Bytes)))
    def runMsL1(outR4: Seq[Int], outR5: Array[Byte]): EvalResult = {
      val succ   = makeCand(99L * ERG, msOptVault.tree, H, Seq(msNft -> 1L), Map(R4 -> intCollConst(outR4), R5 -> bytesConst(outR5), R6 -> bytesConst(r6Bytes)))
      val msOuts = Vector(succ, makeCand(1L * ERG - FeeVal, payTree, H), new ErgoBoxCandidate(FeeVal, feeTree, H))
      val dig    = spendDigest(DomainMultisigRecovery, 0.toByte, l1InBox, Vector(l1InBox), Vector.empty, msOuts)
      val sigs   = signers.map(g => slhGuards(g).sign(dig))
      val ext    = contextExt(1 -> collBytesConst(sigs), 3 -> intCollConst(signers), 7 -> bytesConst(msOptVault.leaf1Ast), 8 -> bytesConst(msOptVault.leaf0Hash), 9 -> boolConst(true))
      evalTx(Vector(l1InBox), Vector.empty, msOuts, Vector(ext))
    }
    assert(!runMsL1(Seq.fill(10)(-1), r5Init).ok, "Leaf 1 must reject lowering R4 without rotating R5")
    assert(runMsL1(Seq.fill(10)(-1), r5Rot).ok, "Leaf 1 must allow resetting R4=-1 when rotating R5")

    // Mixed-rotation Leaf 1 cases: guard 0 rotates R5(0) and resets outR4(0)=-1 while guard 1 keeps R5(1) unchanged
    val r5Mixed = packMultisigR5(rotGuards(0).pkBytes +: guards.tail.map(_.pkBytes))
    val outR4MixedOk = Seq(-1, 6, 5, 5, 5, 5, 5, 5, 5, 5)
    assert(
      runMsL1(outR4MixedOk, r5Mixed).ok,
      "Leaf 1 must allow mixed rotation: guard 0 rotates R5(0) with outR4(0)=-1 while unrotated guard 1 advances outR4(1) >= inR4(1)"
    )
    val outR4MixedBad = Seq(-1, 4, 5, 5, 5, 5, 5, 5, 5, 5)
    val rMixedBad = runMsL1(outR4MixedBad, r5Mixed)
    assert(
      !rMixedBad.ok && rMixedBad.firstFailure.isEmpty,
      "Leaf 1 must reject mixed rotation when unrotated guard 1 keeps R5(1) unchanged and lowers outR4(1)"
    )
  }

  // ===============================================================================================
  // 3. Full Winternitz (w, S) Pareto Family & Signer Validation / Exhaustion Guards
  // ===============================================================================================

  test("3. Full Winternitz (w, S) Pareto family (n=16, w in {4,8,16,32}) + supported-profile & bounded maxAttempts guards") {
    val outs = stdOuts()
    val expectedSizes = Map(
      "w16_320" -> ((528, 160, 533, 1304, 729)),
      "w16_344" -> ((528, 136, 533, 1304, 729)),
      "w16_352" -> ((528, 128, 533, 1304, 729)),
      "w8_205"  -> ((704, 96,  741, 1688, 905)),
      "w4_128"  -> ((1040, 64, 536, 1819, 1241)),
      "w32_570" -> ((432, 236, 678, 1353, 633))
    )

    AllParetoSpecs.foreach { spec =>
      val (expSigB, expHashes, expAstB, expP2mrWire, expInlWire) = expectedSizes(spec.key)
      assert(spec.sigBytes == expSigB && spec.hashes == expHashes && spec.totalBits >= 128)
      val key = keygenGeneralWotsC(spec.w, spec.len1, s"w5-par-${spec.key}")
      val (inlT, _) = paretoInlineTree(spec, key)
      val ast   = serializeStandalone(inlT)
      val vault = buildP2mr2LeafVault(ast, sharedL1Ast)
      assert(ast.length == expAstB)

      // Positive P2MR Leaf 0
      val pBox = makeBox(ValIn, vault.tree, CreateH, s"par-p2mr-${spec.key}")
      val pDig = spendDigest(spec.domain, 0.toByte, pBox, Vector(pBox), Vector.empty, outs)
      val pSig = signGeneralWotsC(spec, key, pDig, detBytes(s"par-r0-p-${spec.key}", N))
      assert(pSig.bytes.length == expSigB && pSig.verifierSteps == expHashes)
      val pExt = contextExt(1 -> bytesConst(pSig.bytes), 7 -> bytesConst(ast), 8 -> bytesConst(vault.leaf1Hash), 9 -> boolConst(false))
      val rP   = evalTx(Vector(pBox), Vector.empty, outs, Vector(pExt))
      assert(rP.ok && rP.wireBytes == expP2mrWire, s"${spec.key} P2MR wire=${rP.wireBytes} != $expP2mrWire")

      // Positive Direct Inline P2S
      val iBox = makeBox(ValIn, inlT, CreateH, s"par-inl-${spec.key}")
      val iDig = spendDigest(spec.domain, 0.toByte, iBox, Vector(iBox), Vector.empty, outs)
      val iSig = signGeneralWotsC(spec, key, iDig, detBytes(s"par-r0-i-${spec.key}", N))
      val rI   = evalTx(Vector(iBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(iSig.bytes))))
      assert(rI.ok && rI.wireBytes == expInlWire, s"${spec.key} inline wire=${rI.wireBytes} != $expInlWire")

      // Negatives: wrong sum fast-reject, chain bitflip, altered output
      val badSum = flipBit(pSig.bytes, 0, 0xff)
      val rBadS  = evalTx(Vector(pBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(badSum), 7 -> bytesConst(ast), 8 -> bytesConst(vault.leaf1Hash), 9 -> boolConst(false))))
      assert(!rBadS.ok && rBadS.firstFailure.isEmpty && rBadS.totalCost < 3500L)
      assert(!evalTx(Vector(pBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(flipBit(pSig.bytes, N + 5)), 7 -> bytesConst(ast), 8 -> bytesConst(vault.leaf1Hash), 9 -> boolConst(false)))).ok)
      assert(!evalTx(Vector(pBox), Vector.empty, stdOuts(ValIn, attTree, FeeVal), Vector(pExt)).ok)

      // Compact w=32 P2MR twin (532 B AST, 1,207 B wire)
      if (spec.key == "w32_570") {
        val cAst   = w32CompactLeafAst(key, spec)
        val cVault = buildP2mr2LeafVault(cAst, sharedL1Ast)
        val cBox   = makeBox(ValIn, cVault.tree, CreateH, "par-w32-compact")
        val cSig   = signGeneralWotsC(spec, key, spendDigest(spec.domain, 0.toByte, cBox, Vector(cBox), Vector.empty, outs), detBytes("par-r0-w32c", N))
        val rC     = evalTx(Vector(cBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(cSig.bytes), 7 -> bytesConst(cAst), 8 -> bytesConst(cVault.leaf1Hash), 9 -> boolConst(false))))
        assert(cAst.length == 532 && rC.ok && rC.wireBytes == 1207)
      }
    }

    // Supported (w, len1, S) validation and bounded maxAttempts > 0 counter exhaustion on every signer
    val pkSeed = detBytes("guard-pk", N)
    val pkRoot = detBytes("guard-rt", N)
    val dig    = detBytes("guard-dg", 32)
    val r0     = detBytes("guard-r0", N)
    val r12    = detBytes("guard-r12", 12)

    assertThrows[IllegalArgumentException](ParetoSpec("bad-w", "bad", 2, 64, 64, DomainW1ShotC))
    assertThrows[IllegalArgumentException](ParetoSpec("bad-len", "bad", 16, 31, 320, DomainW1ShotC))
    assertThrows[IllegalArgumentException](ParetoSpec("bad-sum", "bad", 16, 32, 333, DomainW1ShotC))
    assertThrows[IllegalArgumentException](ParetoSpec("bad-w8s", "bad", 8, 43, 190, DomainW1ShotCW8))
    assertThrows[IllegalArgumentException](keygenGeneralWotsC(64, 22, "bad"))
    assertThrows[IllegalArgumentException](w1ShotCZeroCopyEnv(pkSeed ++ pkRoot, targetSum = 333))
    assertThrows[IllegalArgumentException](grindGeneralWotsC(16, 32, 333, pkSeed, pkRoot, dig, r0))
    assertThrows[IllegalArgumentException](grindGeneralWotsC(16, 32, 320, pkSeed, pkRoot, dig, r0, maxAttempts = 0))
    assertThrows[IllegalArgumentException](grindGeneralWotsC(16, 32, 320, pkSeed, pkRoot, dig, r0, maxAttempts = -5))
    assertThrows[IllegalStateException](grindGeneralWotsC(16, 32, 320, pkSeed, pkRoot, dig, r0, maxAttempts = 1))
    assertThrows[IllegalStateException](grindGeneralWotsC(32, 26, 570, pkSeed, pkRoot, dig, r0, maxAttempts = 1))
    assertThrows[IllegalArgumentException](grindW16J3(pkSeed, pkRoot, dig, r12, targetSum = 300))
    assertThrows[IllegalArgumentException](grindW16J3(pkSeed, pkRoot, dig, r12, maxAttempts = 0))
    assertThrows[IllegalStateException](grindW16J3(pkSeed, pkRoot, dig, r12, maxAttempts = 1))
  }

  // ===============================================================================================
  // 4 & 5. Hardened W_v2-C Single-Signature Cross-Address HD Consolidation (Positives & Negatives)
  // ===============================================================================================

  test("4. Hardened W_v2-C HD consolidation: resting unlinkability, Leaf 0 (Baseline & Zero-Copy) & Leaf 1 sweeps, and age boundary") {
    val masterKey       = wotsCKeygen(Blake2bFamily, "w5-wv2c-master")
    val masterVaultBase = buildWv2cMasterVault(masterKey.pkBytes, sharedL1Ast, zeroCopy = false)
    val masterVaultOpt  = buildWv2cMasterVault(masterKey.pkBytes, sharedL1Ast, zeroCopy = true)
    val destKey         = wotsCKeygen(Blake2bFamily, "w5-wv2c-dest")
    val destVault       = buildWv2cMasterVault(destKey.pkBytes, sharedL1Ast, zeroCopy = true)
    val masterHashBase  = Blake2b256.hash(masterVaultBase.treeBytes)

    // Resting box sizes, 0 B EC key, unlinkability (16 distinct HD boxes, 0 masterHash leaks, no executeFromVar(7))
    val salts = (0 until 40).map(i => detBytes(s"w5-wv2c-salt-$i", HdSaltBytes))
    val comms = salts.map(s => hdCommitment(s, masterVaultBase.treeBytes))
    val hdTrees = (0 until 16).map(i => hdHardenedTree(comms(i)))
    val hdBoxes = hdTrees.zipWithIndex.map { case ((t, _), i) => makeBox(ValIn, t, CreateH, s"w5-hd-rest-$i") }
    assert(hdHardenedTemplate.templateBytes.length == 120 && hdHardenedTemplate.commitOff == 16)
    assert(hdBoxes.head.bytes.length == 163)
    assert(makeBox(ValIn, masterVaultBase.tree, CreateH, "w5-m-rest").bytes.length == 181)
    assert(hdTrees.map(tb => hex(tb._2)).distinct.size == 16)
    assert(hdTrees.forall { case (t, b) => !hex(b).contains(hex(masterHashBase)) && !hasDeserializeVar7(t) })

    def buildSweep(
        m: Int,
        vault: P2mr2LeafVault,
        masterCreateH: Int = CreateH,
        label: String
    ): (IndexedSeq[ErgoBox], IndexedSeq[ErgoBoxCandidate], IndexedSeq[ContextExtension]) = {
      val mBox  = makeBox(ValIn, vault.tree, masterCreateH, s"wv2c-$label-master")
      val hdIns = (0 until (m - 1)).map { i =>
        val (ht, _) = hdHardenedTreeForMaster(salts(i), vault.treeBytes)
        makeBox(ValIn, ht, CreateH, s"wv2c-$label-hd-$i")
      }
      val ins  = mBox +: hdIns
      val outs = Vector(makeCand(m.toLong * ValIn - FeeVal, destVault.tree, H), new ErgoBoxCandidate(FeeVal, feeTree, H))
      val dig  = spendDigest(DomainW1ShotC, 0.toByte, mBox, ins, Vector.empty, outs)
      val sig  = signWotsC(Blake2bFamily, masterKey.pkSeed, masterKey.skSeed, masterKey.pkRoot, 0, dig, detBytes(s"wv2c-r0-$label", N), 320)
      val ext0 = contextExt(1 -> bytesConst(sig.bytes), 7 -> bytesConst(vault.leaf0Ast), 8 -> bytesConst(vault.leaf1Hash), 9 -> boolConst(false))
      val exts = ext0 +: (0 until (m - 1)).map(i => hdInputExt(salts(i)))
      (ins, outs, exts)
    }

    // Positive Leaf 0 sweeps: M = 1, 10, 40 (Baseline) + M = 10 (Zero-Copy)
    val (ins1, outs1, exts1)       = buildSweep(1, masterVaultBase, label = "m1")
    val (ins10, outs10, exts10)    = buildSweep(10, masterVaultBase, label = "m10")
    val (ins40, outs40, exts40)    = buildSweep(40, masterVaultBase, label = "m40")
    val (ins10z, outs10z, exts10z) = buildSweep(10, masterVaultOpt, label = "m10z")
    val r1   = evalTx(ins1, Vector.empty, outs1, exts1)
    val r10  = evalTx(ins10, Vector.empty, outs10, exts10)
    val r40  = evalTx(ins40, Vector.empty, outs40, exts40)
    val r10z = evalTx(ins10z, Vector.empty, outs10z, exts10z)
    assert(r1.ok && r10.ok && r40.ok && r10z.ok)
    assert(r1.wireBytes == 1467 && r10.wireBytes == 2089 && r40.wireBytes == 4159)
    assert(r10z.wireBytes == 2028 && r10z.totalCost < r10.totalCost)
    assert(r10.outcomes(1).cost == 62L, s"expected 62 block cost units for HD script, got ${r10.outcomes(1).cost}")
    assert((r40.wireBytes - r10.wireBytes) == 30 * 69, "marginal wire per HD input must be exact 69 B")

    // Positive Leaf 1 SLH-DSA fallback sweep (M = 4) + negative Leaf 1 sig bitflip
    val mBoxL1 = makeBox(ValIn, masterVaultOpt.tree, CreateH, "wv2c-l1-master")
    val hdL1   = (0 until 3).map(i => makeBox(ValIn, hdHardenedTreeForMaster(salts(i), masterVaultOpt.treeBytes)._1, CreateH, s"wv2c-l1-hd-$i"))
    val insL1  = mBoxL1 +: hdL1
    val outsL1 = Vector(makeCand(4L * ValIn - FeeVal, destVault.tree, H), new ErgoBoxCandidate(FeeVal, feeTree, H))
    val sigL1  = sharedSlhKp.sign(spendDigest(DomainSlhFall, 0.toByte, mBoxL1, insL1, Vector.empty, outsL1))
    val ext0L1 = contextExt(1 -> bytesConst(sigL1), 7 -> bytesConst(masterVaultOpt.leaf1Ast), 8 -> bytesConst(masterVaultOpt.leaf0Hash), 9 -> boolConst(true))
    val extsL1 = ext0L1 +: (0 until 3).map(i => hdInputExt(salts(i)))
    val rL1    = evalTx(insL1, Vector.empty, outsL1, extsL1)
    assert(rL1.ok && rL1.wireBytes == 9809)
    val badExt0L1 = contextExt(1 -> bytesConst(flipBit(sigL1, 2000)), 7 -> bytesConst(masterVaultOpt.leaf1Ast), 8 -> bytesConst(masterVaultOpt.leaf0Hash), 9 -> boolConst(true))
    val rL1Bad    = evalTx(insL1, Vector.empty, outsL1, badExt0L1 +: extsL1.tail)
    assert(!rL1Bad.ok && !rL1Bad.outcomes(0).ok && rL1Bad.outcomes.tail.forall(_.ok))

    // Defensive Leader-age guard boundary: age 1,051,199 ACCEPT vs age 1,051,200 REJECT (blocks var(127) bypass)
    val (insYoung, outsYoung, extsYoung) = buildSweep(2, masterVaultOpt, masterCreateH = H - StoragePeriod + 1, label = "age1051199")
    assert(evalTx(insYoung, Vector.empty, outsYoung, extsYoung).ok, "age == 1,051,199 must accept")

    val (insAged, outsAged, extsAged) = buildSweep(2, masterVaultOpt, masterCreateH = H - StoragePeriod, label = "age1051200")
    val rAged = evalTx(insAged, Vector.empty, outsAged, extsAged)
    assert(!rAged.ok && rAged.outcomes(0).ok && !rAged.outcomes(1).ok && rAged.outcomes(1).error.isEmpty,
      "age == 1,051,200 must reject cleanly on HD input even with valid Master sig")

    // Simulated var(127) storage-rent bypass attempt on aged INPUTS(0) with d10100 filler -> HD input rejects cleanly
    val var127 = ShortConstant(0.toShort).asInstanceOf[EvaluatedValue[SType]]
    val rentExts = Vector(
      contextExt(127 -> var127, 7 -> bytesConst(FalsePropDummy)),
      extsAged(1)
    )
    val rRentBlocked = evalTx(insAged, Vector.empty, outsAged, rentExts)
    assert(!rRentBlocked.ok && !rRentBlocked.outcomes(1).ok && rRentBlocked.outcomes(1).error.isEmpty)

    // Future creationHeight (c0 > HEIGHT) rejected cleanly by HEIGHT >= c0 guard
    val (insFut, outsFut, extsFut) = buildSweep(2, masterVaultOpt, masterCreateH = H + 1, label = "future-c0")
    val rFut = evalTx(insFut, Vector.empty, outsFut, extsFut)
    assert(!rFut.ok && !rFut.outcomes(1).ok && rFut.outcomes(1).error.isEmpty)
  }

  test("5. Hardened W_v2-C negative matrix (wrong salt, salt len 31/33 B, wrong master prop, mutated outputs, d10100 filler, self-anchor)") {
    val masterKey   = wotsCKeygen(Blake2bFamily, "w5-wv2c-neg-master")
    val masterVault = buildWv2cMasterVault(masterKey.pkBytes, sharedL1Ast, zeroCopy = true)
    val otherKey    = wotsCKeygen(Blake2bFamily, "w5-wv2c-neg-other")
    val otherVault  = buildWv2cMasterVault(otherKey.pkBytes, sharedL1Ast, zeroCopy = true)
    val destKey     = wotsCKeygen(Blake2bFamily, "w5-wv2c-neg-dest")
    val destVault   = buildWv2cMasterVault(destKey.pkBytes, sharedL1Ast, zeroCopy = true)
    val masterHash  = Blake2b256.hash(masterVault.treeBytes)

    val salt0 = detBytes("w5-neg-salt-0", HdSaltBytes)
    val salt1 = detBytes("w5-neg-salt-1", HdSaltBytes)
    val mBox  = makeBox(ValIn, masterVault.tree, CreateH, "w5-neg-master")
    val hdBox = makeBox(ValIn, hdHardenedTreeForMaster(salt0, masterVault.treeBytes)._1, CreateH, "w5-neg-hd")
    val ins   = Vector(mBox, hdBox)
    val outs  = Vector(makeCand(2L * ValIn - FeeVal, destVault.tree, H), new ErgoBoxCandidate(FeeVal, feeTree, H))
    val sig0  = signWotsC(Blake2bFamily, masterKey.pkSeed, masterKey.skSeed, masterKey.pkRoot, 0,
      spendDigest(DomainW1ShotC, 0.toByte, mBox, ins, Vector.empty, outs), detBytes("w5-neg-r0", N), 320)
    val ext0  = contextExt(1 -> bytesConst(sig0.bytes), 7 -> bytesConst(masterVault.leaf0Ast), 8 -> bytesConst(masterVault.leaf1Hash), 9 -> boolConst(false))
    val ext1  = hdInputExt(salt0)
    assert(evalTx(ins, Vector.empty, outs, Vector(ext0, ext1)).ok)

    // N1: wrong salt
    val rWrongSalt = evalTx(ins, Vector.empty, outs, Vector(ext0, hdInputExt(salt1)))
    assert(!rWrongSalt.ok && rWrongSalt.outcomes(0).ok && !rWrongSalt.outcomes(1).ok)

    // N2 & N3: wrong salt length (31 B and 33 B) even when commitment matches Blake2b256(badSalt || masterHash)
    for (badLen <- Seq(31, 33)) {
      val badSalt = detBytes(s"w5-badlen-$badLen", badLen)
      val badBox  = makeBox(ValIn, hdHardenedTree(Blake2b256.hash(badSalt ++ masterHash))._1, CreateH, s"w5-badlen-box-$badLen")
      val insB    = Vector(mBox, badBox)
      val sigB    = signWotsC(Blake2bFamily, masterKey.pkSeed, masterKey.skSeed, masterKey.pkRoot, 0,
        spendDigest(DomainW1ShotC, 0.toByte, mBox, insB, Vector.empty, outs), detBytes(s"w5-bl-r0-$badLen", N), 320)
      val e0B = contextExt(1 -> bytesConst(sigB.bytes), 7 -> bytesConst(masterVault.leaf0Ast), 8 -> bytesConst(masterVault.leaf1Hash), 9 -> boolConst(false))
      val rB  = evalTx(insB, Vector.empty, outs, Vector(e0B, contextExt(0 -> bytesConst(badSalt))))
      assert(!rB.ok && rB.outcomes(0).ok && !rB.outcomes(1).ok && rB.outcomes(1).error.isEmpty)
    }

    // N4: missing var(0) on HD box
    val rNoSalt = evalTx(ins, Vector.empty, outs, Vector(ext0, ContextExtension.empty))
    assert(!rNoSalt.ok && !rNoSalt.outcomes(1).ok && rNoSalt.outcomes(1).error.isEmpty)

    // N5: wrong INPUTS(0) proposition (sigmaProp(true) AND another valid P2MR vault)
    val trueBox = makeBox(ValIn, trueTree, CreateH, "w5-neg-true-in0")
    val rTrue0  = evalTx(Vector(trueBox, hdBox), Vector.empty, outs, Vector(ContextExtension.empty, ext1))
    assert(!rTrue0.ok && rTrue0.outcomes(0).ok && !rTrue0.outcomes(1).ok)

    val otherBox  = makeBox(ValIn, otherVault.tree, CreateH, "w5-neg-other-in0")
    val insOther  = Vector(otherBox, hdBox)
    val outsOther = Vector(makeCand(2L * ValIn - FeeVal, attTree, H), new ErgoBoxCandidate(FeeVal, feeTree, H))
    val sigOther  = signWotsC(Blake2bFamily, otherKey.pkSeed, otherKey.skSeed, otherKey.pkRoot, 0,
      spendDigest(DomainW1ShotC, 0.toByte, otherBox, insOther, Vector.empty, outsOther), detBytes("w5-neg-other-r0", N), 320)
    val e0Other = contextExt(1 -> bytesConst(sigOther.bytes), 7 -> bytesConst(otherVault.leaf0Ast), 8 -> bytesConst(otherVault.leaf1Hash), 9 -> boolConst(false))
    val rOther  = evalTx(insOther, Vector.empty, outsOther, Vector(e0Other, ext1))
    assert(!rOther.ok && rOther.outcomes(0).ok && !rOther.outcomes(1).ok)

    // N6 & N7: mutated consolidated output value and destination
    val outsMutVal = Vector(makeCand(2L * ValIn - FeeVal - 100000L, destVault.tree, H), new ErgoBoxCandidate(FeeVal + 100000L, feeTree, H))
    val rMutVal    = evalTx(ins, Vector.empty, outsMutVal, Vector(ext0, ext1))
    assert(!rMutVal.ok && !rMutVal.outcomes(0).ok && rMutVal.outcomes(1).ok)

    val outsMutDst = Vector(makeCand(2L * ValIn - FeeVal, attTree, H), new ErgoBoxCandidate(FeeVal, feeTree, H))
    val rMutDst    = evalTx(ins, Vector.empty, outsMutDst, Vector(ext0, ext1))
    assert(!rMutDst.ok && !rMutDst.outcomes(0).ok && rMutDst.outcomes(1).ok)

    // N8 & N9: missing Leaf 0 sig on Master Anchor, and d10100 filler on untaken branch
    val e0NoSig = contextExt(7 -> bytesConst(masterVault.leaf0Ast), 8 -> bytesConst(masterVault.leaf1Hash), 9 -> boolConst(false))
    assert(!evalTx(ins, Vector.empty, outs, Vector(e0NoSig, ext1)).ok)
    val rDummy = evalTx(ins, Vector.empty, outs, Vector(masterAnchorUntakenExt(masterVault.leaf1Hash, isRight = false), ext1))
    assert(!rDummy.ok && !rDummy.outcomes(0).ok && rDummy.outcomes(0).error.isEmpty)

    // N10: self-anchoring guard (HD box at INPUTS(0) -> in0.id != SELF.id)
    val rSelf = evalTx(Vector(hdBox), Vector.empty, stdOuts(ValIn, attTree, FeeVal), Vector(ext1))
    assert(!rSelf.ok && !rSelf.outcomes(0).ok && rSelf.outcomes(0).error.isEmpty)
  }

  // ===============================================================================================
  // 6, 7 & 8. PQ-ZeroJoin Mode J3 (Structural Proof, Positives, Age Boundary, Full Negative Matrix)
  // ===============================================================================================

  test("6. PQ-ZeroJoin Mode J3: exact pkOffset=40 constant-pool structural proof, two-key byte-diff proof, and fee+R4 36 B suffix proof") {
    val tb  = j3TemplateBytes
    val rep = j3PoolReport
    assert(tb.length == 1137)
    assert(rep.headerByte == 0x1b.toByte)
    assert(rep.constCount == 74 && rep.constPoolStart == 4 && rep.constPoolEnd == 358)
    assert(rep.wotsPkConstIndex == 2 && rep.pkOffset == 40 && j3PkOffset == 40)
    assert(tb(38) == 0x0e.toByte && tb(39) == 0x20.toByte)
    assert(rep.pkOffset >= rep.constPoolStart + 2 && rep.pkOffset + 32 <= rep.constPoolEnd)

    // Independent compilation of two maximally-distinct keys pkA and ~pkA differs ONLY on [40..71]
    val pkA            = detBytes("wave5-j3/proof-pkA", 32)
    val pkB            = pkA.map(b => (b ^ 0xff).toByte)
    val (_, srcBytesA) = compileJ3FromSource(pkA)
    val (_, srcBytesB) = compileJ3FromSource(pkB)
    val (_, subBytesA) = j3Tree(pkA)
    val (_, subBytesB) = j3Tree(pkB)
    val diffs          = (0 until tb.length).filter(i => srcBytesA(i) != srcBytesB(i))
    assert(srcBytesA.length == 1137 && srcBytesB.length == 1137)
    assert(diffs == (40 until 72))
    assert(Arrays.equals(srcBytesA, subBytesA) && Arrays.equals(srcBytesB, subBytesB))

    // Valid mutation anchors strictly before pkOffset and strictly after pkOffset + 32
    val domOff     = indexOfUnique(tb, ZjDomainJ3)
    val tailHdrOff = indexOfUnique(tb, CarrierTailHdr)
    assert(domOff + ZjDomainJ3.length <= 38)
    assert(tailHdrOff >= 72 && tailHdrOff + CarrierTailHdr.length <= rep.constPoolEnd)

    // Canonical feeProposition(720) + R4 exact 36-byte tail (off-chain + on-chain bytesWithoutRef check)
    val probeH32     = Blake2b256.hash(ascii("wave5-j3/decisive-test1-H_outputs"))
    val probeFeeR4   = makeCand(FeeVal, feeTree, H, Seq.empty, Map(R4 -> ByteArrayConstant(probeH32)))
    val probeFeeNoR4 = makeCand(FeeVal, feeTree, H)
    val probeBytes   = probeFeeR4.bytesWithNoRef
    val noR4Bytes    = probeFeeNoR4.bytesWithNoRef
    assert(feeTree.bytes.length == 105 && noR4Bytes.length == 113 && probeBytes.length == 147)
    assert(Arrays.equals(probeBytes.dropRight(36), noR4Bytes.dropRight(2)))
    assert(Arrays.equals(probeBytes.takeRight(36), CarrierTailHdr ++ probeH32))

    val checkTree = compileV6(
      "{ sigmaProp(OUTPUTS(1).bytesWithoutRef == expectedBytes && OUTPUTS(1).R4[Coll[Byte]].get == expectedR4) }",
      Map("expectedBytes" -> CAnyValue(probeBytes.toColl), "expectedR4" -> CAnyValue(probeH32.toColl))
    )._1
    val d1In = makeBox(ERG + FeeVal, checkTree, CreateH, "w5-j3-d1-in")
    val d1R  = evalTx(Vector(d1In), Vector.empty, Vector(makeCand(ERG, trueTree, H), probeFeeR4), Vector(ContextExtension.empty))
    assert(d1R.ok)
  }

  private lazy val j3Pool: IndexedSeq[J3Participant] = (0 until 8).map { i =>
    val x       = new FullXmssTree(Blake2bFamily, WotsLen1, W16Height, detBytes(s"w5-zj3/p$i/pk", N), detBytes(s"w5-zj3/p$i/sk", N))
    val (jt, b) = j3Tree(x.pkBytes)
    val (ot, _) = j3StubTree(detBytes(s"w5-zj3/p$i/out", 32))
    J3Participant(x, jt, b, ot)
  }

  private def buildJ3Tx(
      k: Int,
      tag: String,
      in0CreateH: Int = CreateH,
      in0Tokens: Seq[(Array[Byte], Long)] = Seq.empty,
      extraNonCarrierOuts: IndexedSeq[ErgoBoxCandidate] = IndexedSeq.empty
  ): J3Fixture = {
    val ps          = j3Pool.take(k)
    val extraOutVal = extraNonCarrierOuts.map(_.value).sum
    val feeVal      = k.toLong * FeeVal
    val ins = (0 until k).map { j =>
      val v    = if (j == 0) ERG + FeeVal + extraOutVal else ERG + FeeVal
      val ch   = if (j == 0) in0CreateH else CreateH
      val toks = if (j == 0) in0Tokens else Seq.empty
      makeBox(v, ps(j).tree, ch, s"w5-zj3/$tag/k$k/in$j", toks)
    }
    val perm = (0 until k).sortBy(j => hex(Blake2b256.hash(ascii(s"w5-zj3/perm/$tag/$k/$j")))).toArray
    val denomOuts = perm.map(j => makeCand(ERG, ps(j).outTree, H)).toIndexedSeq ++ extraNonCarrierOuts
    val (hOuts, carrier) = computeJ3HOutputs(denomOuts, feeVal, feeTree, H)
    val outs = denomOuts :+ carrier
    val sigs = (0 until k).map { j =>
      signW16J3(ps(j).xmss, (k + j) % 16, j3Msg(ins(j), hOuts), detBytes(s"w5-zj3/$tag/k$k/r$j", 12))
    }
    val exts = sigs.map(s => contextExt(0 -> bytesConst(s.witness)))
    J3Fixture(ins, outs, exts, hOuts, sigs, ps)
  }

  test("7. PQ-ZeroJoin Mode J3: positive k=1/2/8 joins, bound change, zero metadata, O(1) Follower cost, and age 1,051,199 vs 1,051,200") {
    val j1 = buildJ3Tx(1, "pos-k1")
    val j2 = buildJ3Tx(2, "pos-k2")
    val j8 = buildJ3Tx(8, "pos-k8")
    val r1 = evalTx(j1.ins, Vector.empty, j1.outs, j1.exts)
    val r2 = evalTx(j2.ins, Vector.empty, j2.outs, j2.exts)
    val r8 = evalTx(j8.ins, Vector.empty, j8.outs, j8.exts)
    assert(r1.ok && r1.wireBytes == 933)
    assert(r2.ok && r2.wireBytes == 1716)
    assert(r8.ok && r8.wireBytes == 6408)

    // Zero privacy metadata: ONLY var(0) (596 B W_16shot witness) on every input
    assert(j8.exts.forall(ce => ce.values.keySet == Set(0.toByte)))
    assert(j8.sigs.forall(_.witness.length == W16WitBytes))

    // Strict O(1) Follower script cost independent of k, while Leader scales O(k)
    val f2Cost = r2.outcomes(1).cost
    val f8Costs = r8.outcomes.tail.map(_.cost)
    assert(f8Costs.forall(c => math.abs(c - f2Cost) <= 16L), s"Follower cost should be O(1): k=2 $f2Cost vs k=8 $f8Costs")
    assert(r8.outcomes(0).cost > r2.outcomes(0).cost, "Leader cost hashes k outputs once")

    // Bound heterogeneous change output
    val changeTree = j3StubTree(detBytes("w5-zj3/change-root", 32))._1
    val j8Chg      = buildJ3Tx(8, "pos-chg", extraNonCarrierOuts = Vector(makeCand(37000000L, changeTree, H)))
    val r8Chg      = evalTx(j8Chg.ins, Vector.empty, j8Chg.outs, j8Chg.exts)
    assert(r8Chg.ok && r8Chg.wireBytes == 6555)

    // Leader-age boundary: 1,051,199 accept vs 1,051,200 reject (Leader passes, all Followers reject)
    val jAgeOk = buildJ3Tx(8, "age-ok", in0CreateH = H - StoragePeriod + 1)
    assert(evalTx(jAgeOk.ins, Vector.empty, jAgeOk.outs, jAgeOk.exts).ok)

    val jAgeExp = buildJ3Tx(8, "age-exp", in0CreateH = H - StoragePeriod)
    val rAgeExp = evalTx(jAgeExp.ins, Vector.empty, jAgeExp.outs, jAgeExp.exts)
    assert(!rAgeExp.ok && rAgeExp.outcomes(0).ok && rAgeExp.outcomes.tail.forall(o => !o.ok && o.error.isEmpty))
  }

  test("8. PQ-ZeroJoin Mode J3: full negative matrix (spoofed INPUTS(0), carrier R4/R5/token/height/val/prop, outputs, bad witnesses)") {
    val j8         = buildJ3Tx(8, "neg-base")
    val attStub    = j3StubTree(detBytes("w5-zj3/att-stub", 32))._1
    val lastIdx    = j8.outs.size - 1
    val domOff     = indexOfUnique(j3TemplateBytes, ZjDomainJ3)
    val tailHdrOff = indexOfUnique(j3TemplateBytes, CarrierTailHdr)

    def withW(j: Int, w: Array[Byte]): IndexedSeq[ContextExtension] =
      j8.exts.updated(j, contextExt(0 -> bytesConst(w)))
    def withLeaf(w: Array[Byte], leaf: Int): Array[Byte] = {
      val c = w.clone()
      System.arraycopy(int4(leaf), 0, c, W16SigBytes + W16PathBytes, 4)
      c
    }
    def spoofTx(spoofIn0: ErgoBox, spoofExt: ContextExtension, redirect: Boolean): EvalResult = {
      val ins  = j8.ins.updated(0, spoofIn0)
      val outs = if (redirect) Vector(makeCand(8L * ERG, attStub, H), makeCand(8L * FeeVal, feeTree, H, Seq.empty, Map(R4 -> ByteArrayConstant(j8.hOuts)))) else j8.outs
      evalTx(ins, Vector.empty, outs, j8.exts.updated(0, spoofExt))
    }

    // Spoofed INPUTS(0): TrueProp, wrong-length P2S, 1-B mutated before pkOffset, 1-B mutated after pkOffset+32, same-length padded TrueProp
    val rSpoofTrue = spoofTx(makeBox(ERG + FeeVal, trueTree, CreateH, "j3-sp-true"), ContextExtension.empty, redirect = true)
    assert(!rSpoofTrue.ok && rSpoofTrue.outcomes(0).ok && rSpoofTrue.outcomes.tail.forall(!_.ok))

    val rSpoofShort = spoofTx(makeBox(ERG + FeeVal, shortP2sTree, CreateH, "j3-sp-short"), ContextExtension.empty, redirect = true)
    assert(!rSpoofShort.ok && rSpoofShort.outcomes(0).ok && rSpoofShort.outcomes.tail.forall(!_.ok))

    val mutBeforeBytes = flipBit(j8.ps(0).treeBytes, domOff + 5)
    val mutBeforeTree  = parseTree(mutBeforeBytes)
    val spoofMutBefore = makeBox(ERG + FeeVal, mutBeforeTree, CreateH, "j3-sp-mut-before")
    val mutDom         = flipBit(ZjDomainJ3, 5)
    var mbAcc          = Blake2b256.hash(mutDom ++ int4(j8.outs.size))
    j8.outs.dropRight(1).foreach(o => mbAcc = Blake2b256.hash(mbAcc ++ o.bytesWithNoRef))
    val mbHOuts        = Blake2b256.hash(mbAcc ++ j8.outs.last.bytesWithNoRef.dropRight(36))
    val mbOuts         = j8.outs.updated(lastIdx, makeCand(8L * FeeVal, feeTree, H, Seq.empty, Map(R4 -> ByteArrayConstant(mbHOuts))))
    val mbSig0         = signW16J3(j8.ps(0).xmss, 0, Blake2b256.hash(mutDom ++ spoofMutBefore.id ++ mbHOuts), detBytes("j3-mb-r0", 12))
    val rMutBefore     = evalTx(j8.ins.updated(0, spoofMutBefore), Vector.empty, mbOuts, j8.exts.updated(0, contextExt(0 -> bytesConst(mbSig0.witness))))
    assert(!rMutBefore.ok && rMutBefore.outcomes(0).ok && rMutBefore.outcomes.tail.forall(!_.ok))

    val mutAfterBytes = flipBit(j8.ps(0).treeBytes, tailHdrOff + 1)
    val rMutAfter     = spoofTx(makeBox(ERG + FeeVal, parseTree(mutAfterBytes), CreateH, "j3-sp-mut-after"), j8.exts(0), redirect = false)
    assert(!rMutAfter.ok && rMutAfter.outcomes.tail.forall(!_.ok))

    val (sameLenTrueT, sameLenTrueB) = sameLengthTrueTree(j3TemplateBytes.length)
    assert(sameLenTrueB.length == 1137)
    val rSameLen = spoofTx(makeBox(ERG + FeeVal, sameLenTrueT, CreateH, "j3-sp-samelen"), ContextExtension.empty, redirect = true)
    assert(!rSameLen.ok && rSameLen.outcomes(0).ok && rSameLen.outcomes.tail.forall(!_.ok))

    // Mutated carrier: wrong R4, missing R4, 31 B R4
    assert(!evalTx(j8.ins, Vector.empty, j8.outs.updated(lastIdx, makeCand(8L * FeeVal, feeTree, H, Seq.empty, Map(R4 -> ByteArrayConstant(flipBit(j8.hOuts, 0))))), j8.exts).ok)
    val rMissR4 = evalTx(j8.ins, Vector.empty, j8.outs.updated(lastIdx, makeCand(8L * FeeVal, feeTree, H)), j8.exts)
    assert(!rMissR4.ok && rMissR4.outcomes.forall(o => !o.ok && o.error.isEmpty))
    val r31R4 = evalTx(j8.ins, Vector.empty, j8.outs.updated(lastIdx, makeCand(8L * FeeVal, feeTree, H, Seq.empty, Map(R4 -> ByteArrayConstant(j8.hOuts.take(31))))), j8.exts)
    assert(!r31R4.ok && r31R4.outcomes.forall(o => !o.ok && o.error.isEmpty))

    // Carrier extra R5 register: both mempool append AND everyone re-signing -> Leader's 36 B tail lock rejects!
    assert(!evalTx(j8.ins, Vector.empty, j8.outs.updated(lastIdx, makeCand(8L * FeeVal, feeTree, H, Seq.empty, Map(R4 -> ByteArrayConstant(j8.hOuts), R5 -> ByteArrayConstant(Array(0x42.toByte))))), j8.exts).ok)
    val r5Dummy = makeCand(8L * FeeVal, feeTree, H, Seq.empty, Map(R4 -> ByteArrayConstant(new Array[Byte](32)), R5 -> ByteArrayConstant(Array(0x42.toByte))))
    var r5Acc   = Blake2b256.hash(ZjDomainJ3 ++ int4(j8.outs.size))
    j8.outs.dropRight(1).foreach(o => r5Acc = Blake2b256.hash(r5Acc ++ o.bytesWithNoRef))
    val r5HOuts = Blake2b256.hash(r5Acc ++ r5Dummy.bytesWithNoRef.dropRight(36))
    val r5Outs  = j8.outs.updated(lastIdx, makeCand(8L * FeeVal, feeTree, H, Seq.empty, Map(R4 -> ByteArrayConstant(r5HOuts), R5 -> ByteArrayConstant(Array(0x42.toByte)))))
    val r5Exts  = (0 until 8).map(j => contextExt(0 -> bytesConst(signW16J3(j8.ps(j).xmss, (8 + j) % 16, j3Msg(j8.ins(j), r5HOuts), detBytes(s"j3-r5-$j", 12)).witness)))
    val rR5Resigned = evalTx(j8.ins, Vector.empty, r5Outs, r5Exts)
    assert(!rR5Resigned.ok && !rR5Resigned.outcomes(0).ok && rR5Resigned.outcomes(1).ok)

    // Non-zero carrier token: both mempool AND everyone re-signing -> Leader rejects!
    val mockTok = Seq(detBytes("w5-j3-tok", 32) -> 1000L)
    val jTok    = buildJ3Tx(8, "neg-tok", in0Tokens = mockTok)
    assert(!evalTx(jTok.ins, Vector.empty, jTok.outs.updated(lastIdx, makeCand(8L * FeeVal, feeTree, H, mockTok, Map(R4 -> ByteArrayConstant(jTok.hOuts)))), jTok.exts).ok)
    val tokDummy = makeCand(8L * FeeVal, feeTree, H, mockTok, Map(R4 -> ByteArrayConstant(new Array[Byte](32))))
    var tokAcc   = Blake2b256.hash(ZjDomainJ3 ++ int4(jTok.outs.size))
    jTok.outs.dropRight(1).foreach(o => tokAcc = Blake2b256.hash(tokAcc ++ o.bytesWithNoRef))
    val tokHOuts = Blake2b256.hash(tokAcc ++ tokDummy.bytesWithNoRef.dropRight(36))
    val tokOuts  = jTok.outs.updated(lastIdx, makeCand(8L * FeeVal, feeTree, H, mockTok, Map(R4 -> ByteArrayConstant(tokHOuts))))
    val tokExts  = (0 until 8).map(j => contextExt(0 -> bytesConst(signW16J3(jTok.ps(j).xmss, (8 + j) % 16, j3Msg(jTok.ins(j), tokHOuts), detBytes(s"j3-tok-$j", 12)).witness)))
    val rTokResigned = evalTx(jTok.ins, Vector.empty, tokOuts, tokExts)
    assert(!rTokResigned.ok && !rTokResigned.outcomes(0).ok && rTokResigned.outcomes(1).ok)

    // Mutated carrier creationHeight, value, propositionBytes
    val rCarH = evalTx(j8.ins, Vector.empty, j8.outs.updated(lastIdx, makeCand(8L * FeeVal, feeTree, H - 1, Seq.empty, Map(R4 -> ByteArrayConstant(j8.hOuts)))), j8.exts)
    assert(!rCarH.ok && !rCarH.outcomes(0).ok)
    assert(!evalTx(j8.ins, Vector.empty, j8.outs.updated(0, makeCand(ERG + 1L, j8.outs(0).ergoTree, H)).updated(lastIdx, makeCand(8L * FeeVal - 1L, feeTree, H, Seq.empty, Map(R4 -> ByteArrayConstant(j8.hOuts)))), j8.exts).ok)
    assert(!evalTx(j8.ins, Vector.empty, j8.outs.updated(lastIdx, makeCand(8L * FeeVal, attTree, H, Seq.empty, Map(R4 -> ByteArrayConstant(j8.hOuts)))), j8.exts).ok)

    // Mutated participant outputs: value, propositionBytes, swapped order, injected before carrier, appended after carrier
    assert(!evalTx(j8.ins, Vector.empty, j8.outs.updated(0, makeCand(ERG - 1L, j8.outs(0).ergoTree, H)).updated(1, makeCand(ERG + 1L, j8.outs(1).ergoTree, H)), j8.exts).ok)
    assert(!evalTx(j8.ins, Vector.empty, j8.outs.updated(0, makeCand(ERG, attStub, H)), j8.exts).ok)
    assert(!evalTx(j8.ins, Vector.empty, j8.outs.updated(0, j8.outs(1)).updated(1, j8.outs(0)), j8.exts).ok)
    val outsBefore = (j8.outs.dropRight(1).updated(0, makeCand(ERG - 100000L, j8.outs(0).ergoTree, H)) :+ makeCand(100000L, attTree, H)) :+ j8.outs.last
    assert(!evalTx(j8.ins, Vector.empty, outsBefore, j8.exts).ok)
    val outsAfter = j8.outs.updated(0, makeCand(ERG - 100000L, j8.outs(0).ergoTree, H)) :+ makeCand(100000L, attTree, H)
    assert(!evalTx(j8.ins, Vector.empty, outsAfter, j8.exts).ok)

    // Bad witnesses: Leader & Follower chain/ctr/path/leafIdx/OOB/missing/short
    val rLChain = evalTx(j8.ins, Vector.empty, j8.outs, withW(0, flipBit(j8.sigs(0).witness, 21)))
    assert(!rLChain.ok && !rLChain.outcomes(0).ok && rLChain.outcomes(1).ok)
    assert(!evalTx(j8.ins, Vector.empty, j8.outs, withW(0, flipBit(j8.sigs(0).witness, 15))).ok)
    assert(!evalTx(j8.ins, Vector.empty, j8.outs, withW(0, flipBit(j8.sigs(0).witness, W16SigBytes + 3))).ok)
    assert(!evalTx(j8.ins, Vector.empty, j8.outs, withW(0, withLeaf(j8.sigs(0).witness, j8.sigs(0).leafIdx ^ 1))).ok)
    val rLOob = evalTx(j8.ins, Vector.empty, j8.outs, withW(0, withLeaf(j8.sigs(0).witness, 16)))
    assert(!rLOob.ok && !rLOob.outcomes(0).ok && rLOob.outcomes(0).error.isEmpty)

    val rFChain = evalTx(j8.ins, Vector.empty, j8.outs, withW(1, flipBit(j8.sigs(1).witness, 21)))
    assert(!rFChain.ok && rFChain.outcomes(0).ok && !rFChain.outcomes(1).ok)
    assert(!evalTx(j8.ins, Vector.empty, j8.outs, withW(1, flipBit(j8.sigs(1).witness, 15))).ok)
    assert(!evalTx(j8.ins, Vector.empty, j8.outs, withW(1, flipBit(j8.sigs(1).witness, W16SigBytes + 3))).ok)
    assert(!evalTx(j8.ins, Vector.empty, j8.outs, withW(1, withLeaf(j8.sigs(1).witness, j8.sigs(1).leafIdx ^ 1))).ok)
    val rFMiss = evalTx(j8.ins, Vector.empty, j8.outs, j8.exts.updated(1, ContextExtension.empty))
    assert(!rFMiss.ok && !rFMiss.outcomes(1).ok && rFMiss.outcomes(1).error.isEmpty)
    val rFShort = evalTx(j8.ins, Vector.empty, j8.outs, withW(1, j8.sigs(1).witness.take(W16WitBytes - 1)))
    assert(!rFShort.ok && !rFShort.outcomes(1).ok && rFShort.outcomes(1).error.isEmpty)
  }

  // ===============================================================================================
  // 9 & 10. Hardware-Wallet (< 4 KB RAM) Split-R* Host/Device Signing Protocol
  // ===============================================================================================

  test("9. Split-R* host/device protocol: constants, 321 device hashes, consume-before-release, and drop-in on-chain verification on W_1shot-C & W_Kshot-C") {
    import SplitRStar._
    assert(DefaultCMax == 131072)
    assert(DefaultRMax == 4)
    assert(RDevBytes == 12)
    assert(HostCtrBytes == 4)
    assert(TargetSum == 320)

    val outs = stdOuts()

    // 9A. Split-R* on Zero-Copy W_1shot-C (138 B P2MR + Direct Inline P2S) & Wave 4 Baseline W_1shot-C
    val w1Key    = wotsCKeygen(Blake2bFamily, "w5-splitr-w1shotc")
    val opt3Ast  = w1ShotCZeroCopyLeafAst(w1Key.pkBytes, 320, DomainW1ShotC)
    val opt3Vault = buildP2mr2LeafVault(opt3Ast, sharedL1Ast)
    val (opt3InlT, _) = w1ShotCZeroCopyInlineTree(w1Key.pkBytes, 320, DomainW1ShotC)
    val baseAst  = w1ShotCLeafAst(Blake2bFamily, w1Key.pkBytes, 320, DomainW1ShotC)
    val baseVault = buildP2mr2LeafVault(baseAst, sharedL1Ast)

    val pBox = makeBox(ValIn, opt3Vault.tree, CreateH, "w5-splitr-w1-p2mr")
    val pDig = spendDigest(DomainW1ShotC, 0.toByte, pBox, Vector(pBox), Vector.empty, outs)

    var persistedBeforeWalk = false
    var devRef: DeviceState = null
    devRef = new DeviceState(
      pkSeed = w1Key.pkSeed,
      skSeed = w1Key.skSeed,
      skPrf = detBytes("w5-splitr-skprf-1", 32),
      pkRoot = w1Key.pkRoot,
      maxLeaves = 1,
      onPersistConsumed = leaf => {
        persistedBeforeWalk = (leaf == 0) && devRef.isConsumed(0) && devRef.chainWalkHashCount == 0L
      }
    )

    val sigRes = signWithSplitRStar(devRef, 0, pDig)
    assert(sigRes.isRight, s"Split-R* W_1shot-C signing failed: $sigRes")
    val devSig = sigRes.toOption.get
    assert(persistedBeforeWalk, "leaf MUST be persisted as consumed strictly before WOTS chain computation")
    assert(devSig.sigBytes.length == WotsCSigBytes)
    assert(devSig.deviceHashCalls == 321)
    assert(devRef.hashCheckCount == 1L && devRef.chainWalkHashCount == 320L && devRef.isConsumed(0))
    assert(devSig.ctr >= 0 && devSig.ctr < DefaultCMax)

    // Verify exact 528 B Split-R* signature on-chain inside Zero-Copy W_1shot-C P2MR (zero on-chain changes!)
    val rOpt3P2mr = evalTx(
      Vector(pBox), Vector.empty, outs,
      Vector(contextExt(1 -> bytesConst(devSig.sigBytes), 7 -> bytesConst(opt3Ast), 8 -> bytesConst(opt3Vault.leaf1Hash), 9 -> boolConst(false)))
    )
    assert(rOpt3P2mr.ok && rOpt3P2mr.wireBytes == 1304)

    // Also verify Split-R* on Direct Inline P2S Zero-Copy W_1shot-C and Wave 4 Baseline W_1shot-C (with fresh DeviceState per box)
    val iBox = makeBox(ValIn, opt3InlT, CreateH, "w5-splitr-w1-inl")
    val iDig = spendDigest(DomainW1ShotC, 0.toByte, iBox, Vector(iBox), Vector.empty, outs)
    val devInl = new DeviceState(w1Key.pkSeed, w1Key.skSeed, detBytes("w5-splitr-skprf-inl", 32), w1Key.pkRoot, maxLeaves = 1)
    val sigInl = signWithSplitRStar(devInl, 0, iDig).toOption.get
    assert(evalTx(Vector(iBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sigInl.sigBytes)))).ok)

    val bBox = makeBox(ValIn, baseVault.tree, CreateH, "w5-splitr-w1-base")
    val bDig = spendDigest(DomainW1ShotC, 0.toByte, bBox, Vector(bBox), Vector.empty, outs)
    val devBase = new DeviceState(w1Key.pkSeed, w1Key.skSeed, detBytes("w5-splitr-skprf-base", 32), w1Key.pkRoot, maxLeaves = 1)
    val sigBase = signWithSplitRStar(devBase, 0, bDig).toOption.get
    assert(evalTx(Vector(bBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sigBase.sigBytes), 7 -> bytesConst(baseAst), 8 -> bytesConst(baseVault.leaf1Hash), 9 -> boolConst(false)))).ok)

    // 9B. Split-R* on Zero-Copy W_Kshot-C (h = 10, deterministic PRF + custom CSPRNG source)
    val wkTree   = new FullXmssTree(Blake2bFamily, WotsLen1, 10, detBytes("w5-splitr-wk-pk", N), detBytes("w5-splitr-wk-sk", N))
    val wkOptAst = wkShotCZeroCopyLeafAst(wkTree.pkBytes, 320, DomainWKShot)
    val wkVault  = buildP2mr2LeafVault(wkOptAst, sharedL1Ast)
    val wkBox    = makeBox(ValIn, wkVault.tree, CreateH, "w5-splitr-wk-box")
    val wkDig    = spendDigest(DomainWKShot, 0.toByte, wkBox, Vector(wkBox), Vector.empty, outs)

    val wkDevPrf = new DeviceState(wkTree.pkSeed, wkTree.skSeed, detBytes("w5-splitr-wk-skprf", 32), wkTree.pkRoot, maxLeaves = 1024)
    for (leafIdx <- Seq(0, 42, 1023)) {
      val s = signWithSplitRStar(wkDevPrf, leafIdx, wkDig).toOption.get
      val r = evalTx(
        Vector(wkBox), Vector.empty, outs,
        Vector(contextExt(1 -> bytesConst(s.sigBytes), 2 -> bytesConst(wkTree.authPath(leafIdx)), 3 -> intConst(leafIdx), 7 -> bytesConst(wkOptAst), 8 -> bytesConst(wkVault.leaf1Hash), 9 -> boolConst(false)))
      )
      val expWire = if (leafIdx < 64) 1674 else 1675 // ZigZag VLQ(leafIdx) is 1 B for 0..63, 2 B for 64..8191
      assert(r.ok && r.wireBytes == expWire && wkDevPrf.isConsumed(leafIdx))
    }

    // Custom CSPRNG R_dev supplier verification on W_Kshot-C
    var rngSeq = 0
    val wkDevRng = new DeviceState(
      wkTree.pkSeed, wkTree.skSeed, detBytes("w5-splitr-unused-prf", 16), wkTree.pkRoot, maxLeaves = 1024,
      rDevSource = Some(() => { rngSeq += 1; detBytes(s"w5-csprng-rdev-$rngSeq", RDevBytes) })
    )
    val sRng = signWithSplitRStar(wkDevRng, 77, wkDig).toOption.get
    val rRng = evalTx(
      Vector(wkBox), Vector.empty, outs,
      Vector(contextExt(1 -> bytesConst(sRng.sigBytes), 2 -> bytesConst(wkTree.authPath(77)), 3 -> intConst(77), 7 -> bytesConst(wkOptAst), 8 -> bytesConst(wkVault.leaf1Hash), 9 -> boolConst(false)))
    )
    assert(rRng.ok && rngSeq >= 1)
  }

  test("10. Split-R* fail-closed negatives: cMax ceiling, ctr >= cMax before hashing, InvalidDigitSum challenge invalidation, retry cap, consumed leaf reuse, restart restore") {
    import SplitRStar._

    val w1Key = wotsCKeygen(Blake2bFamily, "w5-splitr-neg")
    val dig   = Blake2b256.hash(ascii("w5-splitr-neg-spendDig"))
    val dev   = new DeviceState(w1Key.pkSeed, w1Key.skSeed, detBytes("w5-splitr-neg-prf", 32), w1Key.pkRoot, maxLeaves = 16)

    // 0. Enforce 1 <= cMax <= DefaultCMax (131072 = 2^17) on BOTH DeviceState and HostGrinder
    val rDevProbe = detBytes("w5-splitr-cmax-probe", RDevBytes)
    for (badCMax <- Seq(-1, 0, DefaultCMax + 1, Int.MaxValue)) {
      assertThrows[IllegalArgumentException] {
        new DeviceState(w1Key.pkSeed, w1Key.skSeed, detBytes("w5-splitr-badcmax-prf", 32), w1Key.pkRoot, maxLeaves = 4, cMax = badCMax)
      }
      assertThrows[IllegalArgumentException] {
        HostGrinder.grind(rDevProbe, w1Key.pkSeed, w1Key.pkRoot, dig, cMax = badCMax)
      }
    }
    val devAtMaxCMax = new DeviceState(w1Key.pkSeed, w1Key.skSeed, detBytes("w5-splitr-maxcmax-prf", 32), w1Key.pkRoot, maxLeaves = 4, cMax = DefaultCMax)
    assert(devAtMaxCMax.cMax == DefaultCMax)
    val maxCMaxGrind = HostGrinder.grind(rDevProbe, w1Key.pkSeed, w1Key.pkRoot, dig, cMax = DefaultCMax)
    assert(maxCMaxGrind.exists(c => c >= 0 && c < DefaultCMax))

    // 1. Out-of-bounds leafIdx & missing session fail closed before hashing
    assert(dev.requestChallenge(-1, dig) == Left(LeafOutOfRange(-1, 16)))
    assert(dev.requestChallenge(16, dig) == Left(LeafOutOfRange(16, 16)))
    assert(dev.finalizeSignature(3, 0) == Left(NoActiveSession(3)))
    assert(dev.hashCheckCount == 0L && dev.chainWalkHashCount == 0L)

    // 2. Start session on leaf 5; ctr >= cMax, ctr < 0, and SpendDigestMismatch MUST reject BEFORE hashing!
    val ch1 = dev.requestChallenge(5, dig).toOption.get
    assert(ch1.leafIdx == 5 && ch1.attempt == 1 && ch1.rDev.length == RDevBytes)
    val validCtr1 = HostGrinder.grindForChallenge(ch1, w1Key.pkSeed, w1Key.pkRoot).get
    assert(dev.finalizeSignature(5, DefaultCMax) == Left(CounterOutOfBounds(DefaultCMax, DefaultCMax)))
    assert(dev.finalizeSignature(5, DefaultCMax + 1) == Left(CounterOutOfBounds(DefaultCMax + 1, DefaultCMax)))
    assert(dev.finalizeSignature(5, Int.MaxValue) == Left(CounterOutOfBounds(Int.MaxValue, DefaultCMax)))
    assert(dev.finalizeSignature(5, -1) == Left(CounterOutOfBounds(-1, DefaultCMax)))
    assert(dev.finalizeSignature(5, validCtr1, Some(flipBit(dig, 0))) == Left(SpendDigestMismatch(5)))
    assert(dev.hashCheckCount == 0L, "ctr out-of-bounds and digest mismatch MUST reject before hashing")
    assert(dev.chainWalkHashCount == 0L && !dev.isConsumed(5) && dev.activeLeafIdx.contains(5))

    // 3. Wrong-sum ctr MUST reject after 1 hash check, IMMEDIATELY invalidate the active challenge
    //    WITHOUT consuming leaf 5 or advancing leafIdx, so a second ctr against the same R_dev
    //    fails closed with NoActiveSession BEFORE any further hashing!
    var badCtr = 0
    while (nibbles16(blake2b(buildRStar(ch1.rDev, badCtr), w1Key.pkSeed, w1Key.pkRoot, dig)).sum == TargetSum) badCtr += 1
    val wrongSumRes = dev.finalizeSignature(5, badCtr)
    wrongSumRes match {
      case Left(_: InvalidDigitSum) => ()
      case other                    => fail(s"expected InvalidDigitSum, got $other")
    }
    assert(dev.hashCheckCount == 1L && dev.chainWalkHashCount == 0L && !dev.isConsumed(5))
    assert(dev.activeLeafIdx.isEmpty && dev.attemptsUsed(5) == 1)
    assert(dev.finalizeSignature(5, validCtr1, Some(dig)) == Left(NoActiveSession(5)))
    assert(dev.finalizeSignature(5, badCtr, Some(dig)) == Left(NoActiveSession(5)))
    assert(dev.retryActiveSession() == Left(NoActiveSession(-1)))
    assert(dev.hashCheckCount == 1L && dev.chainWalkHashCount == 0L && !dev.isConsumed(5))

    // 4. Fresh requestChallenge after InvalidDigitSum preserves leafIdx, issues a fresh R_dev
    //    (counted against rMax), and succeeds on a valid counter (verified on dedicated leaf 7)!
    val ch7a = dev.requestChallenge(7, dig).toOption.get
    assert(ch7a.leafIdx == 7 && ch7a.attempt == 1 && dev.attemptsUsed(7) == 1)
    var badCtr7 = 0
    while (nibbles16(blake2b(buildRStar(ch7a.rDev, badCtr7), w1Key.pkSeed, w1Key.pkRoot, dig)).sum == TargetSum) badCtr7 += 1
    val hcBefore7 = dev.hashCheckCount
    dev.finalizeSignature(7, badCtr7, Some(dig)) match {
      case Left(_: InvalidDigitSum) => ()
      case other                    => fail(s"expected InvalidDigitSum on leaf 7, got $other")
    }
    assert(dev.activeLeafIdx.isEmpty && !dev.isConsumed(7) && dev.hashCheckCount == hcBefore7 + 1L)
    assert(dev.finalizeSignature(7, badCtr7, Some(dig)) == Left(NoActiveSession(7)))
    assert(dev.hashCheckCount == hcBefore7 + 1L, "second ctr against invalidated challenge must not hash")
    val ch7b = dev.requestChallenge(7, dig).toOption.get
    assert(ch7b.leafIdx == 7 && ch7b.attempt == 2 && dev.attemptsUsed(7) == 2 && !Arrays.equals(ch7b.rDev, ch7a.rDev))
    val validCtr7b = HostGrinder.grindForChallenge(ch7b, w1Key.pkSeed, w1Key.pkRoot).get
    val signed7 = dev.finalizeSignature(7, validCtr7b, Some(dig))
    assert(signed7.isRight && dev.isConsumed(7) && signed7.toOption.get.leafIdx == 7)

    // 5. Retry on leaf 5 preserves leafIdx == 5, changes ONLY R_dev, and invalidates old R_dev's ctr;
    //    retry cap > R_max (4) rejects cleanly!
    val ch2 = dev.requestChallenge(5, dig).toOption.get
    assert(ch2.leafIdx == 5 && ch2.attempt == 2 && !Arrays.equals(ch2.rDev, ch1.rDev))
    assert(dev.activeLeafIdx.contains(5))
    // Old ch1's validCtr1 must no longer pass under ch2's fresh R_dev (unless freak 1/7667 collision)
    if (nibbles16(blake2b(buildRStar(ch2.rDev, validCtr1), w1Key.pkSeed, w1Key.pkRoot, dig)).sum != TargetSum) {
      dev.finalizeSignature(5, validCtr1, Some(dig)) match {
        case Left(_: InvalidDigitSum) => ()
        case other                    => fail(s"stale ctr from ch1 must fail under ch2, got $other")
      }
      assert(!dev.isConsumed(5) && dev.activeLeafIdx.isEmpty && dev.chainWalkHashCount == 320L)
    }
    val ch3 = dev.requestChallenge(5, dig).toOption.get
    val ch4 = dev.retryActiveSession().toOption.get
    assert(ch3.leafIdx == 5 && ch3.attempt == 3 && !Arrays.equals(ch3.rDev, ch2.rDev))
    assert(ch4.leafIdx == 5 && ch4.attempt == 4 && !Arrays.equals(ch4.rDev, ch3.rDev))
    assert(Seq(ch1.rDev, ch2.rDev, ch3.rDev, ch4.rDev).map(hex).distinct.size == 4)

    // 5th attempt (> DefaultRMax = 4) MUST be refused cleanly, leaf 5 remains unconsumed
    val overCap = dev.retryActiveSession()
    assert(overCap == Left(RetryLimitExceeded(5, DefaultRMax, DefaultRMax)))
    assert(dev.requestChallenge(5, dig) == Left(RetryLimitExceeded(5, DefaultRMax, DefaultRMax)))
    assert(!dev.isConsumed(5) && dev.chainWalkHashCount == 320L)

    // End-to-end signWithSplitRStar with tiny cMax=1 exhausts all R_max retries cleanly without consuming leaf
    val exhaustDev = new DeviceState(w1Key.pkSeed, w1Key.skSeed, detBytes("w5-exhaust-prf", 32), w1Key.pkRoot, maxLeaves = 4, cMax = 1, rMax = DefaultRMax)
    val exhaustRes = signWithSplitRStar(exhaustDev, 1, dig)
    assert(exhaustRes == Left(RetryLimitExceeded(1, DefaultRMax, DefaultRMax)))
    assert(!exhaustDev.isConsumed(1) && exhaustDev.attemptsUsed(1) == DefaultRMax && exhaustDev.chainWalkHashCount == 0L)

    // 6. Second signature / second ctr on a consumed leaf MUST be refused BEFORE hashing
    val chLeaf6 = dev.requestChallenge(6, dig).toOption.get
    val ctr6    = HostGrinder.grindForChallenge(chLeaf6, w1Key.pkSeed, w1Key.pkRoot).get
    val signed6 = dev.finalizeSignature(6, ctr6, Some(dig))
    assert(signed6.isRight && dev.isConsumed(6))
    val hcAfterSign = dev.hashCheckCount
    val cwAfterSign = dev.chainWalkHashCount
    assert(dev.finalizeSignature(6, ctr6) == Left(LeafAlreadyConsumed(6)))
    assert(dev.finalizeSignature(6, (ctr6 + 1) % DefaultCMax) == Left(LeafAlreadyConsumed(6)))
    assert(dev.requestChallenge(6, Blake2b256.hash(ascii("second-tx"))) == Left(LeafAlreadyConsumed(6)))
    assert(dev.hashCheckCount == hcAfterSign && dev.chainWalkHashCount == cwAfterSign)

    // 7. Invalid R_dev length from bad RNG supplier fails closed
    val badRngDev = new DeviceState(
      w1Key.pkSeed, w1Key.skSeed, detBytes("w5-bad-rng-prf", 16), w1Key.pkRoot, maxLeaves = 4,
      rDevSource = Some(() => new Array[Byte](11))
    )
    assert(badRngDev.requestChallenge(0, dig) == Left(InvalidRDevLength(11)))

    // 8. Persistence failure before chain walk leaves leaf consumed with 0 chain preimages computed/leaked
    val crashDev = new DeviceState(
      w1Key.pkSeed, w1Key.skSeed, detBytes("w5-crash-prf", 16), w1Key.pkRoot, maxLeaves = 4,
      onPersistConsumed = _ => throw new IllegalStateException("simulated flash write interruption")
    )
    val chCrash  = crashDev.requestChallenge(2, dig).toOption.get
    val ctrCrash = HostGrinder.grindForChallenge(chCrash, w1Key.pkSeed, w1Key.pkRoot).get
    assertThrows[IllegalStateException](crashDev.finalizeSignature(2, ctrCrash, Some(dig)))
    assert(crashDev.isConsumed(2) && crashDev.chainWalkHashCount == 0L)
    assert(crashDev.requestChallenge(2, dig) == Left(LeafAlreadyConsumed(2)))

    // 9. Simulated restart restore via initialConsumedLeaves immediately refuses to sign consumed leaf 0 before hashing
    val restoredDev = new DeviceState(
      w1Key.pkSeed, w1Key.skSeed, detBytes("w5-restore-prf", 32), w1Key.pkRoot,
      maxLeaves = 4,
      initialConsumedLeaves = Set(0)
    )
    assert(restoredDev.isConsumed(0) && restoredDev.consumedCount == 1 && !restoredDev.isConsumed(1))
    assert(restoredDev.requestChallenge(0, dig) == Left(LeafAlreadyConsumed(0)))
    assert(restoredDev.finalizeSignature(0, 0, Some(dig)) == Left(LeafAlreadyConsumed(0)))
    assert(signWithSplitRStar(restoredDev, 0, dig) == Left(LeafAlreadyConsumed(0)))
    assert(restoredDev.hashCheckCount == 0L && restoredDev.chainWalkHashCount == 0L)
    assert(signWithSplitRStar(restoredDev, 1, dig).isRight && restoredDev.isConsumed(1))
    assertThrows[IllegalArgumentException] {
      new DeviceState(w1Key.pkSeed, w1Key.skSeed, detBytes("w5-restore-oob-prf", 32), w1Key.pkRoot, maxLeaves = 4, initialConsumedLeaves = Set(4))
    }
  }
}
