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
import scala.collection.mutable
import scala.util.{Failure, Success, Try}

private object ZeroForkShrincsVaultsSpec {
  final case class EvalResult(
      ok: Boolean,
      cost: Long,
      wireBytes: Int,
      tx: ErgoLikeTransaction,
      firstFailure: Option[Throwable]
  )
}

/**
  * Comprehensive verification suite for hardened Zero-Fork Ergo SHRINCS (`ZeroForkShrincsVaults`)
  * under `sigma-state 6.0.3` (Sigma v6 / `ErgoTree v3`), covering:
  *   1. Stub architecture (`64 B` 1-leaf, `138 B` 2-leaf P2MR, nested `executeFromVar` rejection),
  *      FIPS 205 `TypeWotsPrf = 0x05`, `SLH-DSA-SHA2-128s` bit-for-bit parity, `R*`-folded `528 B`
  *      `WOTS+C` DP trials, and `BenchmarkOnlySparseExactXmssTree` exactness.
  *   2. Family 1 (`W_1shot` `SHA-256` `576 B`) + Leaf 1 `Variant C SLH-DSA` in `138 B` P2MR,
  *      `64 B` stub, and Direct Inline P2S, plus full negatives and `FalsePropDummy` (`d10100`).
  *   3. Dedicated Leaf 1 `Variant C SLH-DSA-SHA2-128s` negative suite (`>= 7` distinct negatives).
  *   4. Family 2 (`W_1shot-C` `528 B` `R*`-folded `WOTS+C`, `Blake2b-256` & `SHA-256`,
  *      `S in {240, 280, 300, 320}`), `138 B` P2MR + Leaf 1 + `64 B` stub + Inline P2S + negatives.
  *   5. Family 3 (`W_Kshot` `SHA-256` `576 B` & `W_Kshot-C` `Blake2b` `528 B` `S=320`, `h = 10` = 1,024 spends),
  *      `138 B` P2MR + Leaf 1 + `64 B` stub + Inline P2S + negatives.
  *   6. Family 4A (`138 B` P2MR Per-Guard `R4: Coll[Int]` `6-of-10` Singleton Multisig, `h = 16`,
  *      Leaf 0 `528 B` `Blake2b WOTS+C S=320` + Leaf 1 `6-of-10 SLH-DSA-SHA2-128s` recovery/rotation)
  *      and full negative matrix.
  *   7. Family 4B (`138 B` P2MR Per-Guard `R4: Coll[Int]` `6-of-10` Singleton Multisig, `h = 16`,
  *      Leaf 0 `576 B` `SHA-256 WOTS+` + Leaf 1 `6-of-10 SLH-DSA-SHA2-128s` recovery/rotation)
  *      and full negative matrix.
  */
class ZeroForkShrincsVaultsSpec extends AnyFunSuite {
  import ZeroForkShrincsVaults._
  import ZeroForkShrincsVaultsSpec.EvalResult

  private val H           = 1934400
  private val CreateH     = H - 100
  private val ERG         = 1000000000L
  private val ValIn       = 10L * ERG
  private val FeeVal      = 1100000L
  private val CostLimit   = 8001091L
  private val MaxTxBytes  = 98304
  private val MaxRecCost           = 1000000L
  private val Ergo2251Cap          = 1717
  private val CompactTxBudgetBytes = 2048

  private val recipKey     = DLogProverInput(BigInteger.valueOf(77777777L))
  private val attackerKey  = DLogProverInput(BigInteger.valueOf(99999999L))
  private val recipTree    = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(0.toByte), recipKey.publicImage)
  private val attackerTree = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(0.toByte), attackerKey.publicImage)
  private val feeTree      = QuantumVaultContracts.CanonicalMinerFeeErgoTree

  private val sharedSlhKp     = SlhDsaEngine.keygen("wave4-hardened-slh-fallback")
  private val wrongSlhKp      = SlhDsaEngine.keygen("wave4-hardened-slh-wrong-key")
  private val sharedSlhL1Ast  = slhFallbackAst(sharedSlhKp.pkBytes, DomainSlhFall)
  private val singletonNftId  = Blake2b256.hash(ascii("wave4-hardened-6of10-singleton-nft"))
  private val wrongNftId      = Blake2b256.hash(ascii("wave4-hardened-6of10-wrong-nft"))

  private lazy val guardSlhKps: Seq[SlhDsaEngine.SlhKeyPair] =
    (0 until MultisigGuardCount).map(g => SlhDsaEngine.keygen(s"wave4-guard-slh-$g"))

  private lazy val guardR6Bytes: Array[Byte] =
    packMultisigR6(guardSlhKps.map(_.pkBytes))

  private def flipBit(a: Array[Byte], byteIdx: Int, bitMask: Int = 1): Array[Byte] = {
    val c = a.clone()
    c(byteIdx) = (c(byteIdx) ^ bitMask).toByte
    c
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
      created: Int = H,
      tokens: Seq[(Array[Byte], Long)] = Seq.empty,
      regs: Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]] = Map.empty
  ): ErgoBoxCandidate = {
    val assets = Colls.fromItems(tokens.map { case (id, amt) => (Digest32Coll @@ id.toColl, amt) }: _*)
    new ErgoBoxCandidate(value, tree, created, assets, regs)
  }

  private def stdOuts(total: Long = ValIn, dest: ErgoTree = recipTree, fee: Long = FeeVal): IndexedSeq[ErgoBoxCandidate] =
    Vector(makeCand(total - fee, dest, H), new ErgoBoxCandidate(fee, feeTree, H))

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
    var allOk    = true
    var sumCost  = 0L
    var firstErr = Option.empty[Throwable]
    var i = 0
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
        case Failure(ex) =>
          allOk = false
          if (firstErr.isEmpty) firstErr = Some(ex)
      }
      i += 1
    }
    EvalResult(allOk, sumCost, wireLen, stx, firstErr)
  }

  private def assertSameBoxDistinctTxs(box: ErgoBox, resL0: EvalResult, resL1: EvalResult, label: String): Unit = {
    assert(resL0.ok && resL1.ok, s"$label: both Leaf 0 and Leaf 1 spends must pass")
    assert(resL0.tx.id != resL1.tx.id, s"$label: Leaf 0 and Leaf 1 must produce distinct signed transactions")
    assert(
      Arrays.equals(resL0.tx.inputs(0).boxId, resL1.tx.inputs(0).boxId),
      s"$label: Leaf 0 and Leaf 1 Input.boxId must be identical"
    )
    assert(
      Arrays.equals(resL0.tx.inputs(0).boxId, box.id),
      s"$label: Input.boxId must equal target box.id"
    )
  }

  // ===============================================================================================
  // 1. Core Engines, FIPS 205 TypeWotsPrf (F5), SLH-DSA Parity, DP Trials, Sparse h=16 (F6), Stubs
  // ===============================================================================================

  test("1. Core engines: FIPS 205 TypeWotsPrf=0x05 (F5), SLH-DSA parity, R*-folded 528 B WOTS+C DP, sparse h=16 exactness (F6), and stub architecture") {
    // Fix F5: exact FIPS 205 Table 1 ADRS type codes
    assert(TypeWotsPrf == 0x05.toByte)
    assert(TypeForsPrf == 0x06.toByte)
    val probePkSeed = detBytes("f5-pkSeed", N)
    val probeSkSeed = detBytes("f5-skSeed", N)
    val expectedSk0 = hash16(Sha256Family, probePkSeed, new Array[Byte](48), new Array[Byte](9), Array(0x05.toByte), int4(7), int4(3), int4(0), probeSkSeed)
    val wrongSk06   = hash16(Sha256Family, probePkSeed, new Array[Byte](48), new Array[Byte](9), Array(0x06.toByte), int4(7), int4(3), int4(0), probeSkSeed)
    assert(Arrays.equals(wotsSkElem(Sha256Family, probePkSeed, probeSkSeed, 7, 3), expectedSk0))
    assert(!Arrays.equals(wotsSkElem(Sha256Family, probePkSeed, probeSkSeed, 7, 3), wrongSk06))

    // Bit-for-bit FIPS 205 SLH-DSA-SHA2-128s parity vs NativePqBenchmarks reference
    val seed48 = detBytes("slh-parity-seed48", 48)
    val kpFast = SlhDsaEngine.keygenFromSeed48(seed48)
    val kpRef  = NativePqBenchmarks.SlhDsaSha2_128s.keygenFromSeed48(seed48)
    assert(Arrays.equals(kpFast.pkBytes, kpRef.pkBytes), "SLH-DSA keygen must match FIPS 205 reference bit-for-bit")
    val msg = sha256(ascii("slh-parity-msg"))
    val sigFast = SlhDsaEngine.signDeterministic(kpFast, msg)
    val sigRef  = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(kpRef, msg)
    assert(sigFast.length == SlhSigBytes)
    assert(Arrays.equals(sigFast, sigRef), "Parallel SLH-DSA signer must match FIPS 205 reference bit-for-bit")

    // Exact BigInt DP expected trials for S in {240, 280, 300, 320}
    assert(math.abs(wotsCExpectedTrials(240) - 65.68) < 0.02)
    assert(math.abs(wotsCExpectedTrials(280) - 210.10) < 0.02)
    assert(math.abs(wotsCExpectedTrials(300) - 921.35) < 0.02)
    assert(math.abs(wotsCExpectedTrials(320) - 7666.86) < 0.02)
    assert(WotsCSigBytes == 528)
    val r0 = detBytes("rstar-test", N)
    val rStar0 = foldCtrIntoR(r0, 0)
    val rStarK = foldCtrIntoR(r0, 0x01020304)
    assert(Arrays.equals(rStar0, r0))
    assert(!Arrays.equals(rStarK, r0) && rStarK.length == N)
    assert(Arrays.equals(foldCtrIntoR(rStarK, 0x01020304), r0), "R* = R_0 XOR ctr must be an exact involution")

    // R1A-I4: grindWotsC target-sum guard and bounded counter exhaustion
    val grindPkSeed = detBytes("r1a-i4-pkSeed", N)
    val grindPkRoot = detBytes("r1a-i4-pkRoot", N)
    val grindDig    = detBytes("r1a-i4-dig", 32)
    val grindR0     = detBytes("r1a-i4-r0", N)
    for (hf <- Seq[HashFamily](Blake2bFamily, Sha256Family)) {
      for (badTarget <- Seq(160, 481, -1, 0, 480)) {
        assertThrows[IllegalArgumentException](grindWotsC(hf, grindPkSeed, grindPkRoot, grindDig, grindR0, badTarget))
      }
      assertThrows[IllegalArgumentException](grindWotsC(hf, grindPkSeed, grindPkRoot, grindDig, grindR0, DefaultTargetSum, maxAttempts = 0))
      assertThrows[IllegalArgumentException](grindWotsC(hf, grindPkSeed, grindPkRoot, grindDig, grindR0, DefaultTargetSum, maxAttempts = -1))
      assertThrows[IllegalStateException](grindWotsC(hf, grindPkSeed, grindPkRoot, grindDig, grindR0, DefaultTargetSum, maxAttempts = 1))
    }

    // R1B-M5: guard key distinctness setup-hygiene checks (all 10 R5 keys/roots and all 10 R6 keys must be distinct)
    val distinctR5 = packMultisigR5((0 until MultisigGuardCount).map(g => detBytes(s"r1b-m5-r5-$g", 32)))
    val distinctR6 = packMultisigR6((0 until MultisigGuardCount).map(g => detBytes(s"r1b-m5-r6-$g", SlhPkBytes)))
    validateMultisigGuardKeys(distinctR5, distinctR6)
    val dupR5 = distinctR5.clone()
    System.arraycopy(dupR5, 0, dupR5, 32, 32)
    assertThrows[IllegalArgumentException](validateMultisigGuardKeys(dupR5, distinctR6))
    val dupR5RootOnly = distinctR5.clone()
    System.arraycopy(dupR5RootOnly, N, dupR5RootOnly, 32 + N, N)
    assertThrows[IllegalArgumentException](validateMultisigGuardKeys(dupR5RootOnly, distinctR6))
    val dupR6 = distinctR6.clone()
    System.arraycopy(dupR6, 0, dupR6, SlhPkBytes, SlhPkBytes)
    assertThrows[IllegalArgumentException](validateMultisigGuardKeys(distinctR5, dupR6))

    // Fix F6: BenchmarkOnlySparseExactXmssTree matches FullXmssTree bit-for-bit when all leaves are active
    val h4PkSeed = detBytes("f6-h4-pk", N)
    val h4SkSeed = detBytes("f6-h4-sk", N)
    val fullH4   = new FullXmssTree(Blake2bFamily, WotsLen1, 4, h4PkSeed, h4SkSeed)
    val sparseH4 = new BenchmarkOnlySparseExactXmssTree(Blake2bFamily, WotsLen1, 4, h4PkSeed, h4SkSeed, (0 until 16).toSet)
    assert(Arrays.equals(fullH4.pkRoot, sparseH4.pkRoot))
    for (idx <- 0 until 16) assert(Arrays.equals(fullH4.authPath(idx), sparseH4.authPath(idx)))
    val partialH4 = new BenchmarkOnlySparseExactXmssTree(Blake2bFamily, WotsLen1, 4, h4PkSeed, h4SkSeed, Set(0, 15))
    assertThrows[IllegalArgumentException](partialH4.authPath(7))

    // Stub sizes and empirical rejection of 2-level nested executeFromVar(8) inside 64 B stub
    val dummyL0 = compileStandalone("{ sigmaProp(true) }")
    val dummyL1 = compileStandalone("{ sigmaProp(1 == 1) }")
    val p2mrDummy = buildP2mr2LeafVault(dummyL0, dummyL1)
    assert(p2mrDummy.treeBytes.length == 138)
    val (stub64T, stub64B) = compileStub64(dummyL0)
    assert(stub64B.length == 64 && stub64T.constants.nonEmpty)

    val nestedRouterSrc =
      """{
        |  val s       = getVar[Coll[Byte]](8)
        |  val sib     = getVar[Coll[Byte]](9)
        |  val isRight = getVar[Boolean](10)
        |  if (s.isDefined && sib.isDefined && isRight.isDefined && sib.get.size == 32) {
        |    val lh   = blake2b256(Coll(0.toByte) ++ s.get)
        |    val pair = if (isRight.get) sib.get ++ lh else lh ++ sib.get
        |    if (blake2b256(Coll(1.toByte) ++ pair) == merkleRoot) executeFromVar[SigmaProp](8) else sigmaProp(false)
        |  } else {
        |    sigmaProp(false)
        |  }
        |}""".stripMargin
    val routerAst = compileStandalone(nestedRouterSrc, Map("merkleRoot" -> CAnyValue(p2mrDummy.merkleRoot.toColl)))
    val (outer64Tree, outer64Bytes) = compileStub64(routerAst)
    assert(outer64Bytes.length == 64)
    val probeBox = makeBox(ValIn, outer64Tree, CreateH, "p0-nested-exec-probe")
    val probeExt = contextExt(
      7 -> bytesConst(routerAst),
      8 -> bytesConst(dummyL0),
      9 -> bytesConst(p2mrDummy.leaf1Hash),
      10 -> boolConst(false)
    )
    val probeRes = evalTx(Vector(probeBox), Vector.empty, stdOuts(), Vector(probeExt))
    assert(!probeRes.ok && probeRes.firstFailure.exists(_.toString.contains("DeserializeContext")))
    info(s"[PART 0] 64 B 1-leaf stub=${stub64B.length} B | 138 B P2MR stub=${p2mrDummy.treeBytes.length} B | Leaf1 SLH-DSA AST=${sharedSlhL1Ast.length} B | nested executeFromVar rejected cleanly")
  }

  // ===============================================================================================
  // 2. Family 1: W_1shot (SHA-256 576 B) + Leaf 1 SLH-DSA (138 B P2MR, 64 B Stub, Direct Inline)
  // ===============================================================================================

  test("2. Family 1 (W_1shot SHA-256 576 B): 138 B P2MR Leaf0/Leaf1 same-box, 64 B stub, Direct Inline P2S, and full negatives") {
    val w1Key      = wots1ShotKeygen("f1-w1shot-key")
    val leaf0Ast   = w1ShotLeafAst(w1Key.pkBytes, DomainW1Shot)
    val p2mr       = buildP2mr2LeafVault(leaf0Ast, sharedSlhL1Ast)
    val (stub64T, stub64B) = compileStub64(leaf0Ast)
    val (inlT, inlB)       = w1ShotInlineTree(w1Key.pkBytes, DomainW1Shot)

    val p2mrBox   = makeBox(ValIn, p2mr.tree, CreateH, "f1-p2mr-box")
    val stub64Box = makeBox(ValIn, stub64T, CreateH, "f1-stub64-box")
    val inlBox    = makeBox(ValIn, inlT, CreateH, "f1-inline-box")
    val outs      = stdOuts()
    val r0        = detBytes("f1-R-0", N)

    // Positive 1: P2MR Leaf 0 (W_1shot 576 B)
    val digL0 = spendDigest(DomainW1Shot, 0.toByte, p2mrBox, Vector(p2mrBox), Vector.empty, outs)
    val sigL0 = signWotsPlus(w1Key.pkSeed, w1Key.skSeed, w1Key.pkRoot, 0, digL0, r0)
    assert(sigL0.bytes.length == WotsSigBytes)
    val extL0 = contextExt(1 -> bytesConst(sigL0.bytes), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(p2mr.leaf1Hash), 9 -> boolConst(false))
    val resL0 = evalTx(Vector(p2mrBox), Vector.empty, outs, Vector(extL0))
    assert(resL0.ok, s"Family 1 P2MR Leaf 0 failed: ${resL0.firstFailure}")

    // Positive 2: P2MR Leaf 1 (Variant C SLH-DSA) on EXACT SAME box (Fix F8 distinct Input.boxId check)
    val digL1 = spendDigest(DomainSlhFall, 0.toByte, p2mrBox, Vector(p2mrBox), Vector.empty, outs)
    val sigL1 = sharedSlhKp.sign(digL1)
    val extL1 = contextExt(1 -> bytesConst(sigL1), 7 -> bytesConst(sharedSlhL1Ast), 8 -> bytesConst(p2mr.leaf0Hash), 9 -> boolConst(true))
    val resL1 = evalTx(Vector(p2mrBox), Vector.empty, outs, Vector(extL1))
    assertSameBoxDistinctTxs(p2mrBox, resL0, resL1, "Family 1 W_1shot")

    // Positive 3: 64 B 1-leaf stub
    val dig64 = spendDigest(DomainW1Shot, 0.toByte, stub64Box, Vector(stub64Box), Vector.empty, outs)
    val sig64 = signWotsPlus(w1Key.pkSeed, w1Key.skSeed, w1Key.pkRoot, 0, dig64, r0)
    val res64 = evalTx(Vector(stub64Box), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sig64.bytes), 7 -> bytesConst(leaf0Ast))))
    assert(res64.ok, "Family 1 64 B stub spend failed")

    // Positive 4: Direct Inline P2S
    val digInl = spendDigest(DomainW1Shot, 0.toByte, inlBox, Vector(inlBox), Vector.empty, outs)
    val sigInl = signWotsPlus(w1Key.pkSeed, w1Key.skSeed, w1Key.pkRoot, 0, digInl, r0)
    val resInl = evalTx(Vector(inlBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sigInl.bytes))))
    assert(resInl.ok, "Family 1 Direct Inline P2S spend failed")
    assert(resL0.wireBytes <= CompactTxBudgetBytes && res64.wireBytes <= CompactTxBudgetBytes && resInl.wireBytes <= CompactTxBudgetBytes)

    info(
      s"[FAMILY 1 W_1shot] restingBox: P2MR=${p2mrBox.bytes.length} B (tree=${p2mr.treeBytes.length} B, leaf0Ast=${leaf0Ast.length} B), " +
        s"Stub64=${stub64Box.bytes.length} B (tree=${stub64B.length} B), Inline=${inlBox.bytes.length} B (tree=${inlB.length} B) | " +
        s"Leaf0 P2MR: wire=${resL0.wireBytes} B cost=${resL0.cost} | Stub64: wire=${res64.wireBytes} B cost=${res64.cost} | " +
        s"Inline: wire=${resInl.wireBytes} B cost=${resInl.cost} | Leaf1 SLH-DSA: wire=${resL1.wireBytes} B cost=${resL1.cost}"
    )

    // Negatives (including Fix F7 accurate "endpoint mismatch" naming and Fix F9 FalsePropDummy d10100 test)
    assert(!evalTx(Vector(p2mrBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(flipBit(sigL0.bytes, 16)), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(p2mr.leaf1Hash), 9 -> boolConst(false)))).ok, "sig bitflip")

    // Fix F7: endpoint mismatch (chain element advanced by 1 step)
    val targetChain = (0 until 32).find(c => sigL0.digits(c) < 15).get
    val endpointMismatchSig = sigL0.bytes.clone()
    val advancedElem = chainF(Sha256Family, w1Key.pkSeed, 0, targetChain, sigL0.digits(targetChain), slice(endpointMismatchSig, 16 + targetChain * 16, 16))
    System.arraycopy(advancedElem, 0, endpointMismatchSig, 16 + targetChain * 16, 16)
    assert(!evalTx(Vector(p2mrBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(endpointMismatchSig), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(p2mr.leaf1Hash), 9 -> boolConst(false)))).ok, "endpoint mismatch (chain element advanced by 1 step)")

    assert(!evalTx(Vector(p2mrBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(flipBit(sigL0.bytes, 0)), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(p2mr.leaf1Hash), 9 -> boolConst(false)))).ok, "wrong R")
    assert(!evalTx(Vector(p2mrBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sigL0.bytes), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(flipBit(p2mr.leaf1Hash, 0)), 9 -> boolConst(false)))).ok, "wrong merkle sibling")
    assert(!evalTx(Vector(p2mrBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sigL0.bytes), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(p2mr.leaf1Hash), 9 -> boolConst(true)))).ok, "wrong isRight")
    assert(!evalTx(Vector(p2mrBox), Vector.empty, stdOuts(ValIn, recipTree, FeeVal + 1L), Vector(extL0)).ok, "altered output value")
    assert(!evalTx(Vector(p2mrBox), Vector.empty, stdOuts(ValIn, attackerTree, FeeVal), Vector(extL0)).ok, "altered output dest")

    val badPk  = flipBit(w1Key.pkBytes, 0)
    val badAst = w1ShotLeafAst(badPk, DomainW1Shot)
    assert(!evalTx(Vector(p2mrBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sigL0.bytes), 7 -> bytesConst(badAst), 8 -> bytesConst(p2mr.leaf1Hash), 9 -> boolConst(false)))).ok, "mutated pkSeed on P2MR")

    val (badInlT, _) = w1ShotInlineTree(badPk, DomainW1Shot)
    val badInlBox    = makeBox(ValIn, badInlT, CreateH, "f1-bad-pkseed-inline")
    val sigWrongSeed = signWotsPlus(w1Key.pkSeed, w1Key.skSeed, w1Key.pkRoot, 0, spendDigest(DomainW1Shot, 0.toByte, badInlBox, Vector(badInlBox), Vector.empty, outs), r0)
    assert(!evalTx(Vector(badInlBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sigWrongSeed.bytes)))).ok, "mutated pkSeed on inline P2S")

    // Untaken executeFromVar(7) branch carrying portable d10100 filler (F9 convention)
    val untakenRes = evalTx(
      Vector(p2mrBox),
      Vector.empty,
      outs,
      Vector(contextExt(1 -> bytesConst(sigL0.bytes), 7 -> bytesConst(FalsePropDummy), 8 -> bytesConst(new Array[Byte](31)), 9 -> boolConst(false)))
    )
    assert(!untakenRes.ok && untakenRes.firstFailure.isEmpty, "untaken executeFromVar(7) with d10100 filler must reduce cleanly to false")
  }

  // ===============================================================================================
  // 3. Dedicated Leaf 1 Variant C SLH-DSA-SHA2-128s Negative Suite (Fix F1: >= 7 distinct negatives)
  // ===============================================================================================

  test("3. Dedicated Leaf 1 SLH-DSA-SHA2-128s negative suite (Fix F1: 11 distinct rejections)") {
    val w1Key    = wots1ShotKeygen("f1-slh-neg-anchor")
    val leaf0Ast = w1ShotLeafAst(w1Key.pkBytes, DomainW1Shot)
    val p2mr     = buildP2mr2LeafVault(leaf0Ast, sharedSlhL1Ast)
    val box      = makeBox(ValIn, p2mr.tree, CreateH, "f1-slh-neg-box")
    val outs     = stdOuts()
    val digL1    = spendDigest(DomainSlhFall, 0.toByte, box, Vector(box), Vector.empty, outs)
    val validSig = sharedSlhKp.sign(digL1)
    assert(validSig.length == SlhSigBytes)

    def runLeaf1(
        sig: Array[Byte] = validSig,
        ast: Array[Byte] = sharedSlhL1Ast,
        sib: Array[Byte] = p2mr.leaf0Hash,
        isRight: Boolean = true,
        txOuts: IndexedSeq[ErgoBoxCandidate] = outs
    ): EvalResult =
      evalTx(
        Vector(box),
        Vector.empty,
        txOuts,
        Vector(contextExt(1 -> bytesConst(sig), 7 -> bytesConst(ast), 8 -> bytesConst(sib), 9 -> boolConst(isRight)))
      )

    // Positive control
    val pos = runLeaf1()
    assert(pos.ok, s"Leaf 1 positive control failed: ${pos.firstFailure}")

    // F1 Neg 1: sig byte 16 (FORS sk first byte) bit-flip
    assert(!runLeaf1(sig = flipBit(validSig, 16)).ok, "F1.1 FORS sk byte 16 bit-flip must reject")
    // F1 Neg 2: sig byte 2928 (HT layer 0 first byte) bit-flip
    assert(!runLeaf1(sig = flipBit(validSig, 2928)).ok, "F1.2 HT layer 0 byte 2928 bit-flip must reject")
    // F1 Neg 3: sig byte 7855 (last auth node last byte) bit-flip
    assert(!runLeaf1(sig = flipBit(validSig, 7855)).ok, "F1.3 last auth node byte 7855 bit-flip must reject")
    // F1 Neg 4: wrong R (sig byte 0 bit-flip)
    assert(!runLeaf1(sig = flipBit(validSig, 0)).ok, "F1.4 wrong R byte 0 bit-flip must reject")
    // F1 Neg 5: altered output value
    assert(!runLeaf1(txOuts = stdOuts(ValIn, recipTree, FeeVal + 1L)).ok, "F1.5 altered output value must reject")
    // F1 Neg 6a: wrong pk (signature from a different SLH-DSA keypair against genuine Leaf 1 AST)
    val wrongKeySig = wrongSlhKp.sign(digL1)
    assert(!runLeaf1(sig = wrongKeySig).ok, "F1.6a signature from wrong SLH-DSA keypair must reject")
    // F1 Neg 6b: wrong pk (Leaf 1 AST compiled for wrong SLH-DSA pk against P2MR Merkle root)
    val wrongPkAst = slhFallbackAst(wrongSlhKp.pkBytes, DomainSlhFall)
    assert(!runLeaf1(sig = wrongKeySig, ast = wrongPkAst).ok, "F1.6b wrong SLH-DSA pk AST must fail P2MR root check")
    // F1 Neg 7: wrong isRight (false instead of true)
    assert(!runLeaf1(isRight = false).ok, "F1.7 wrong isRight=false on Leaf 1 must reject")
    // F1 Neg 8: wrong Merkle sibling
    assert(!runLeaf1(sib = flipBit(p2mr.leaf0Hash, 0)).ok, "F1.8 wrong Merkle sibling must reject")
    // F1 Neg 9: truncated / oversized signature lengths
    assert(!runLeaf1(sig = Arrays.copyOf(validSig, SlhSigBytes - 1)).ok, "F1.9a truncated 7855 B sig must reject")
    assert(!runLeaf1(sig = validSig :+ 0.toByte).ok, "F1.9b oversized 7857 B sig must reject")
    info(s"[LEAF 1 SLH-DSA NEGATIVES] positive wire=${pos.wireBytes} B cost=${pos.cost} | all 11 distinct F1 negative rejections verified")
  }

  // ===============================================================================================
  // 4. Family 2: W_1shot-C (528 B R*-Folded WOTS+C, Blake2b & SHA-256, S in {240, 280, 300, 320})
  // ===============================================================================================

  test("4. Family 2 (W_1shot-C 528 B R*-folded WOTS+C): Blake2b-256 & SHA-256 across S in {240,280,300,320}, P2MR/Stub64/Inline, and negatives") {
    val outs = stdOuts()
    for (hf <- Seq[HashFamily](Blake2bFamily, Sha256Family)) {
      val kp = wotsCKeygen(hf, "f2-w1shotc-key")
      for (targetS <- SupportedTargetSums) {
        val leaf0Ast           = w1ShotCLeafAst(hf, kp.pkBytes, targetS, DomainW1ShotC)
        val p2mr               = buildP2mr2LeafVault(leaf0Ast, sharedSlhL1Ast)
        val (stub64T, _)       = compileStub64(leaf0Ast)
        val (inlT, inlB)       = w1ShotCInlineTree(hf, kp.pkBytes, targetS, DomainW1ShotC)

        val p2mrBox   = makeBox(ValIn, p2mr.tree, CreateH, s"f2-p2mr-${hf.name}-S$targetS")
        val stub64Box = makeBox(ValIn, stub64T, CreateH, s"f2-stub64-${hf.name}-S$targetS")
        val inlBox    = makeBox(ValIn, inlT, CreateH, s"f2-inl-${hf.name}-S$targetS")

        val costs = mutable.ArrayBuffer.empty[Long]
        var p2mrRes0: EvalResult = null
        var sig0: WotsCSig = null
        for (m <- 0 until 4) {
          val bx = if (m == 0) p2mrBox else makeBox(ValIn, p2mr.tree, CreateH, s"f2-msg-${hf.name}-S$targetS-$m")
          val d  = spendDigest(DomainW1ShotC, 0.toByte, bx, Vector(bx), Vector.empty, outs)
          val sg = signWotsC(hf, kp.pkSeed, kp.skSeed, kp.pkRoot, 0, d, detBytes(s"f2-R-${hf.name}-S$targetS-$m", N), targetS)
          assert(sg.bytes.length == WotsCSigBytes && sg.verifierSteps == 480 - targetS)
          val e  = contextExt(1 -> bytesConst(sg.bytes), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(p2mr.leaf1Hash), 9 -> boolConst(false))
          val rr = evalTx(Vector(bx), Vector.empty, outs, Vector(e))
          assert(rr.ok, s"Family 2 ${hf.name} S=$targetS m=$m failed: ${rr.firstFailure}")
          costs += rr.cost
          if (m == 0) { p2mrRes0 = rr; sig0 = sg }
        }
        assert(costs.max - costs.min <= 32, s"Expected near-constant WOTS+C cost for ${hf.name} S=$targetS, got $costs")

        // 64 B stub & Direct Inline P2S positives
        val d64  = spendDigest(DomainW1ShotC, 0.toByte, stub64Box, Vector(stub64Box), Vector.empty, outs)
        val sg64 = signWotsC(hf, kp.pkSeed, kp.skSeed, kp.pkRoot, 0, d64, detBytes(s"f2-64-R-${hf.name}-S$targetS", N), targetS)
        val r64  = evalTx(Vector(stub64Box), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sg64.bytes), 7 -> bytesConst(leaf0Ast))))
        assert(r64.ok)

        val dInl  = spendDigest(DomainW1ShotC, 0.toByte, inlBox, Vector(inlBox), Vector.empty, outs)
        val sgInl = signWotsC(hf, kp.pkSeed, kp.skSeed, kp.pkRoot, 0, dInl, detBytes(s"f2-inl-R-${hf.name}-S$targetS", N), targetS)
        val rInl  = evalTx(Vector(inlBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sgInl.bytes))))
        assert(rInl.ok)
        assert(p2mrRes0.wireBytes <= CompactTxBudgetBytes && r64.wireBytes <= CompactTxBudgetBytes && rInl.wireBytes <= CompactTxBudgetBytes)

        info(
          f"[FAMILY 2 W_1shot-C] ${hf.name}%-11s S=$targetS%3d (steps=${480 - targetS}%3d) | " +
            f"ast=${leaf0Ast.length}%3d B inlineTree=${inlB.length}%3d B (restBox: P2MR=${p2mrBox.bytes.length} B Stub64=${stub64Box.bytes.length} B Inline=${inlBox.bytes.length} B) | " +
            f"P2MR=${p2mrRes0.wireBytes}%4d B (cost=${costs.min}/${costs.max}) | " +
            f"Stub64=${r64.wireBytes}%4d B (cost=${r64.cost}) | Inline=${rInl.wireBytes}%4d B (cost=${rInl.cost})"
        )

        // Default S=320: Leaf 1 SLH-DSA on exact same box (F8) + full negative matrix
        if (targetS == DefaultTargetSum) {
          val digL1 = spendDigest(DomainSlhFall, 0.toByte, p2mrBox, Vector(p2mrBox), Vector.empty, outs)
          val sigL1 = sharedSlhKp.sign(digL1)
          val resL1 = evalTx(
            Vector(p2mrBox),
            Vector.empty,
            outs,
            Vector(contextExt(1 -> bytesConst(sigL1), 7 -> bytesConst(sharedSlhL1Ast), 8 -> bytesConst(p2mr.leaf0Hash), 9 -> boolConst(true)))
          )
          assertSameBoxDistinctTxs(p2mrBox, p2mrRes0, resL1, s"Family 2 ${hf.name} S=$targetS")

          val d0 = spendDigest(DomainW1ShotC, 0.toByte, p2mrBox, Vector(p2mrBox), Vector.empty, outs)
          // N1: wrong digitSum != 320 (valid chains for a non-320 R* -> fast reject before chain hashing)
          var badCtr = sig0.ctr + 1
          while (nibbles16(hash32(hf, foldCtrIntoR(sig0.r0, badCtr), kp.pkSeed, kp.pkRoot, d0)).sum == DefaultTargetSum) badCtr += 1
          val badRStar  = foldCtrIntoR(sig0.r0, badCtr)
          val badDigits = nibbles16(hash32(hf, badRStar, kp.pkSeed, kp.pkRoot, d0))
          val badSumSig = new Array[Byte](WotsCSigBytes)
          System.arraycopy(badRStar, 0, badSumSig, 0, N)
          var c = 0
          while (c < WotsLen1) {
            val sc = chainWalk(hf, kp.pkSeed, 0, c, 0, badDigits(c), wotsSkElem(hf, kp.pkSeed, kp.skSeed, 0, c))
            System.arraycopy(sc, 0, badSumSig, N + c * N, N)
            c += 1
          }
          val badSumRes = evalTx(Vector(p2mrBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(badSumSig), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(p2mr.leaf1Hash), 9 -> boolConst(false))))
          assert(!badSumRes.ok && badSumRes.cost < 5000L, s"${hf.name} wrong digitSum must fail fast before chain hashing")

          // N2: altered R* folded counter tail byte (byte 15)
          assert(!evalTx(Vector(p2mrBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(flipBit(sig0.bytes, 15)), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(p2mr.leaf1Hash), 9 -> boolConst(false)))).ok, "altered R* folded ctr")
          // N3: bit-flip in chain element (byte 16)
          assert(!evalTx(Vector(p2mrBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(flipBit(sig0.bytes, 16)), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(p2mr.leaf1Hash), 9 -> boolConst(false)))).ok, "sig chain bitflip")
          // N4 (Fix F7): endpoint mismatch (chain element advanced by 1 step)
          val tc = (0 until WotsLen1).find(ci => sig0.digits(ci) < 15).get
          val epMismatch = sig0.bytes.clone()
          val nxt = chainF(hf, kp.pkSeed, 0, tc, sig0.digits(tc), slice(epMismatch, N + tc * N, N))
          System.arraycopy(nxt, 0, epMismatch, N + tc * N, N)
          assert(!evalTx(Vector(p2mrBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(epMismatch), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(p2mr.leaf1Hash), 9 -> boolConst(false)))).ok, "endpoint mismatch (chain element advanced by 1 step)")
          // N5: altered output value
          assert(!evalTx(Vector(p2mrBox), Vector.empty, stdOuts(ValIn, recipTree, FeeVal + 1L), Vector(contextExt(1 -> bytesConst(sig0.bytes), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(p2mr.leaf1Hash), 9 -> boolConst(false)))).ok, "altered output")
          // N6: wrong Merkle sibling
          assert(!evalTx(Vector(p2mrBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sig0.bytes), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(flipBit(p2mr.leaf1Hash, 0)), 9 -> boolConst(false)))).ok, "wrong sibling")
          // N7: wrong isRight
          assert(!evalTx(Vector(p2mrBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sig0.bytes), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(p2mr.leaf1Hash), 9 -> boolConst(true)))).ok, "wrong isRight")
          // N8: legacy 532 B signature length rejected by 528 B R*-folded contract
          val oversized532 = sig0.bytes ++ new Array[Byte](4)
          assert(!evalTx(Vector(p2mrBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(oversized532), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(p2mr.leaf1Hash), 9 -> boolConst(false)))).ok, "532 B legacy sig rejected")
        }
      }
    }
  }

  // ===============================================================================================
  // 5. Family 3: W_Kshot / W_Kshot-C (h = 10 XMSS = 1,024 Spends) + Leaf 1 SLH-DSA
  // ===============================================================================================

  test("5. Family 3 (W_Kshot SHA-256 576 B & W_Kshot-C Blake2b/SHA-256 528 B S=320, h=10): 138 B P2MR, 64 B stub, Direct Inline, and negatives") {
    val outs       = stdOuts()
    val xmss10Sha  = new FullXmssTree(Sha256Family, WotsLen, 10, detBytes("f3-sha-pk", N), detBytes("f3-sha-sk", N))
    val xmss10B2b  = new FullXmssTree(Blake2bFamily, WotsLen1, 10, detBytes("f3-b2b-pk", N), detBytes("f3-b2b-sk", N))
    val xmss10ShaC = new FullXmssTree(Sha256Family, WotsLen1, 10, detBytes("f3-shac-pk", N), detBytes("f3-shac-sk", N))

    val shaAst       = wkShotSha256Ast(xmss10Sha.pkBytes, DomainWKShot)
    val shaP2mr      = buildP2mr2LeafVault(shaAst, sharedSlhL1Ast)
    val (sha64T, _)  = compileStub64(shaAst)
    val (shaInlT, shaInlB) = wkShotSha256InlineTree(xmss10Sha.pkBytes, DomainWKShot)

    val b2bAst       = wkShotCAst(Blake2bFamily, xmss10B2b.pkBytes, DefaultTargetSum, DomainWKShot)
    val b2bP2mr      = buildP2mr2LeafVault(b2bAst, sharedSlhL1Ast)
    val (b2b64T, _)  = compileStub64(b2bAst)
    val (b2bInlT, b2bInlB) = wkShotCInlineTree(Blake2bFamily, xmss10B2b.pkBytes, DefaultTargetSum, DomainWKShot)

    val shaCAst       = wkShotCAst(Sha256Family, xmss10ShaC.pkBytes, DefaultTargetSum, DomainWKShot)
    val shaCP2mr      = buildP2mr2LeafVault(shaCAst, sharedSlhL1Ast)
    val (shaC64T, _)  = compileStub64(shaCAst)
    val (shaCInlT, shaCInlB) = wkShotCInlineTree(Sha256Family, xmss10ShaC.pkBytes, DefaultTargetSum, DomainWKShot)

    def runFamily3(
        tag: String,
        p2mr: P2mr2LeafVault,
        leaf0Ast: Array[Byte],
        stub64T: ErgoTree,
        inlT: ErgoTree,
        inlBytesLen: Int,
        signFn: (Int, Array[Byte], Array[Byte]) => (Array[Byte], Array[Byte])
    ): Unit = {
      val sameBox   = makeBox(ValIn, p2mr.tree, CreateH, s"f3-$tag-p2mr")
      val stub64Box = makeBox(ValIn, stub64T, CreateH, s"f3-$tag-stub64")
      val inlBox    = makeBox(ValIn, inlT, CreateH, s"f3-$tag-inline")

      val d0 = spendDigest(DomainWKShot, 0.toByte, sameBox, Vector(sameBox), Vector.empty, outs)
      var resIdx0: EvalResult = null
      for (leafIdx <- Seq(0, 513, 1023)) {
        val (sigB, pathB) = signFn(leafIdx, d0, detBytes(s"f3-$tag-R-$leafIdx", N))
        val e = contextExt(
          1 -> bytesConst(sigB),
          2 -> bytesConst(pathB),
          3 -> intConst(leafIdx),
          7 -> bytesConst(leaf0Ast),
          8 -> bytesConst(p2mr.leaf1Hash),
          9 -> boolConst(false)
        )
        val r = evalTx(Vector(sameBox), Vector.empty, outs, Vector(e))
        assert(r.ok, s"Family 3 $tag leafIdx=$leafIdx failed: ${r.firstFailure}")
        if (leafIdx == 0) resIdx0 = r
      }

      // Leaf 1 SLH-DSA on exact same P2MR box (Fix F8)
      val d1    = spendDigest(DomainSlhFall, 0.toByte, sameBox, Vector(sameBox), Vector.empty, outs)
      val resL1 = evalTx(
        Vector(sameBox),
        Vector.empty,
        outs,
        Vector(contextExt(1 -> bytesConst(sharedSlhKp.sign(d1)), 7 -> bytesConst(sharedSlhL1Ast), 8 -> bytesConst(p2mr.leaf0Hash), 9 -> boolConst(true)))
      )
      assertSameBoxDistinctTxs(sameBox, resIdx0, resL1, s"Family 3 $tag")

      // 64 B stub and Direct Inline P2S positives
      val (sig64, path64) = signFn(42, spendDigest(DomainWKShot, 0.toByte, stub64Box, Vector(stub64Box), Vector.empty, outs), detBytes(s"f3-$tag-64", N))
      val res64 = evalTx(Vector(stub64Box), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sig64), 2 -> bytesConst(path64), 3 -> intConst(42), 7 -> bytesConst(leaf0Ast))))
      assert(res64.ok)

      val (sigInl, pathInl) = signFn(42, spendDigest(DomainWKShot, 0.toByte, inlBox, Vector(inlBox), Vector.empty, outs), detBytes(s"f3-$tag-inl", N))
      val resInl = evalTx(Vector(inlBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sigInl), 2 -> bytesConst(pathInl), 3 -> intConst(42))))
      assert(resInl.ok)

      info(
        s"[FAMILY 3 $tag] leaf0Ast=${leaf0Ast.length} B inlineTree=$inlBytesLen B (restBox: P2MR=${sameBox.bytes.length} B Stub64=${stub64Box.bytes.length} B Inline=${inlBox.bytes.length} B) | " +
          s"P2MR Leaf0: wire=${resIdx0.wireBytes} B cost=${resIdx0.cost} | Stub64: wire=${res64.wireBytes} B cost=${res64.cost} | " +
          s"Inline: wire=${resInl.wireBytes} B cost=${resInl.cost} | Leaf1 SLH-DSA: wire=${resL1.wireBytes} B cost=${resL1.cost}"
      )

      // 7 Negatives
      val (sig513, path513) = signFn(513, d0, detBytes(s"f3-$tag-neg513", N))
      assert(!evalTx(Vector(sameBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sig513), 2 -> bytesConst(path513), 3 -> intConst(514), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(p2mr.leaf1Hash), 9 -> boolConst(false)))).ok, "wrong leafIdx")
      assert(!evalTx(Vector(sameBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sig513), 2 -> bytesConst(flipBit(path513, 0)), 3 -> intConst(513), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(p2mr.leaf1Hash), 9 -> boolConst(false)))).ok, "authPath node 0 bitflip")
      assert(!evalTx(Vector(sameBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sig513), 2 -> bytesConst(flipBit(path513, 159)), 3 -> intConst(513), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(p2mr.leaf1Hash), 9 -> boolConst(false)))).ok, "authPath node 9 bitflip")
      val oobHi = evalTx(Vector(sameBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sig513), 2 -> bytesConst(path513), 3 -> intConst(1024), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(p2mr.leaf1Hash), 9 -> boolConst(false))))
      val oobLo = evalTx(Vector(sameBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sig513), 2 -> bytesConst(path513), 3 -> intConst(-1), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(p2mr.leaf1Hash), 9 -> boolConst(false))))
      assert(!oobHi.ok && oobHi.firstFailure.isEmpty, "leafIdx=1024 must reduce cleanly to false")
      assert(!oobLo.ok && oobLo.firstFailure.isEmpty, "leafIdx=-1 must reduce cleanly to false")
      assert(!evalTx(Vector(sameBox), Vector.empty, stdOuts(ValIn, recipTree, FeeVal + 1L), Vector(contextExt(1 -> bytesConst(sig513), 2 -> bytesConst(path513), 3 -> intConst(513), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(p2mr.leaf1Hash), 9 -> boolConst(false)))).ok, "altered output")
      assert(!evalTx(Vector(sameBox), Vector.empty, outs, Vector(contextExt(1 -> bytesConst(sig513), 2 -> bytesConst(path513), 3 -> intConst(513), 7 -> bytesConst(leaf0Ast), 8 -> bytesConst(flipBit(p2mr.leaf1Hash, 0)), 9 -> boolConst(false)))).ok, "wrong sibling")
    }

    runFamily3("3A_WKShot_SHA256", shaP2mr, shaAst, sha64T, shaInlT, shaInlB.length, (idx, d, r) => {
      val (sg, p) = xmss10Sha.signLeafWotsPlus(idx, d, r); (sg.bytes, p)
    })
    runFamily3("3B_WKShotC_B2B_S320", b2bP2mr, b2bAst, b2b64T, b2bInlT, b2bInlB.length, (idx, d, r) => {
      val (sg, p) = xmss10B2b.signLeafWotsC(idx, d, r, DefaultTargetSum); (sg.bytes, p)
    })
    runFamily3("3C_WKShotC_SHA256_S320", shaCP2mr, shaCAst, shaC64T, shaCInlT, shaCInlB.length, (idx, d, r) => {
      val (sg, p) = xmss10ShaC.signLeafWotsC(idx, d, r, DefaultTargetSum); (sg.bytes, p)
    })
  }

  // ===============================================================================================
  // 6 & 7. Family 4: Hardened 138 B P2MR Per-Guard R4: Coll[Int] 6-of-10 Singleton Multisig (F2/F3/F4)
  // ===============================================================================================

  private def runFamily4HardenedSuite(tag: String, useWotsCBlake2b: Boolean): Unit = {
    val hf        = if (useWotsCBlake2b) Blake2bFamily else Sha256Family
    val numChains = if (useWotsCBlake2b) WotsLen1 else WotsLen

    // Active leaves needed for genesis (-1 -> 0), skip/retry jumps (+256), negatives (+257), and max leaf (65534 -> 65535)
    val activeLeaves: Set[Int] = Set(0, 1, 2, 4, 5, 6, 10, 255, 256, 261, 262, 65534, 65535)
    val guardTrees = (0 until MultisigGuardCount).map { g =>
      new BenchmarkOnlySparseExactXmssTree(hf, numChains, MultisigTreeHeight, detBytes(s"$tag-pk-$g", N), detBytes(s"$tag-sk-$g", N), activeLeaves)
    }
    val rotatedTrees = (0 until MultisigGuardCount).map { g =>
      new BenchmarkOnlySparseExactXmssTree(hf, numChains, MultisigTreeHeight, detBytes(s"$tag-rot-pk-$g", N), detBytes(s"$tag-rot-sk-$g", N), Set(0))
    }

    val r5Init    = packMultisigR5(guardTrees.map(_.pkBytes))
    val r5Rotated = packMultisigR5(rotatedTrees.map(_.pkBytes))
    validateMultisigGuardKeys(r5Init, guardR6Bytes)
    validateMultisigGuardKeys(r5Rotated, guardR6Bytes)

    val p2mr = buildMultisig6of10P2mr(singletonNftId, useWotsCBlake2b, DefaultTargetSum)
    assert(p2mr.treeBytes.length == 138)

    def mkSingletonBox(
        r4: Seq[Int],
        r5: Array[Byte],
        r6: Array[Byte],
        label: String,
        nftOpt: Option[(Array[Byte], Long)] = Some(singletonNftId -> 1L)
    ): ErgoBox = makeBox(
      100L * ERG,
      p2mr.tree,
      CreateH,
      label,
      tokens = nftOpt.toSeq,
      regs = Map(R4 -> intCollConst(r4), R5 -> bytesConst(r5), R6 -> bytesConst(r6))
    )

    def mkSingletonOuts(
        outR4: Seq[Int],
        outR5: Array[Byte],
        outR6: Array[Byte],
        payout: Long = 1L * ERG,
        fee: Long = FeeVal,
        nftOpt: Option[(Array[Byte], Long)] = Some(singletonNftId -> 1L),
        succTree: ErgoTree = p2mr.tree,
        inVal: Long = 100L * ERG
    ): IndexedSeq[ErgoBoxCandidate] = Vector(
      makeCand(
        inVal - payout - fee,
        succTree,
        H,
        tokens = nftOpt.toSeq,
        regs = Map(R4 -> intCollConst(outR4), R5 -> bytesConst(outR5), R6 -> bytesConst(outR6))
      ),
      makeCand(payout, recipTree, H),
      new ErgoBoxCandidate(fee, feeTree, H)
    )

    def signLeaf0Quorum(
        trees: Seq[BenchmarkOnlySparseExactXmssTree],
        idxs: Seq[Int],
        leafPerPos: Seq[Int],
        dig: Array[Byte],
        label: String
    ): (Seq[Array[Byte]], Seq[Array[Byte]]) = {
      val pairs = idxs.zip(leafPerPos).zipWithIndex.map { case ((g, leafIdx), pos) =>
        val r = detBytes(s"$tag-$label-g$g-p$pos-l$leafIdx", N)
        if (useWotsCBlake2b) {
          val (sg, p) = trees(g).signLeafWotsC(leafIdx, dig, r, DefaultTargetSum)
          assert(sg.bytes.length == WotsCSigBytes)
          (sg.bytes, p)
        } else {
          val (sg, p) = trees(g).signLeafWotsPlus(leafIdx, dig, r)
          assert(sg.bytes.length == WotsSigBytes)
          (sg.bytes, p)
        }
      }
      (pairs.map(_._1), pairs.map(_._2))
    }

    def leaf0Ext(sigs: Seq[Array[Byte]], paths: Seq[Array[Byte]], idxs: Seq[Int]): ContextExtension =
      contextExt(
        1 -> collBytesConst(sigs),
        2 -> collBytesConst(paths),
        3 -> intCollConst(idxs),
        7 -> bytesConst(p2mr.leaf0Ast),
        8 -> bytesConst(p2mr.leaf1Hash),
        9 -> boolConst(false)
      )

    def leaf1Ext(sigs: Seq[Array[Byte]], idxs: Seq[Int]): ContextExtension =
      contextExt(
        1 -> collBytesConst(sigs),
        3 -> intCollConst(idxs),
        7 -> bytesConst(p2mr.leaf1Ast),
        8 -> bytesConst(p2mr.leaf0Hash),
        9 -> boolConst(true)
      )

    // Resting singleton box size check (< 1,717 B ergo#2251 with large headroom)
    val initR4      = Seq.fill(MultisigGuardCount)(-1)
    val restingBox  = mkSingletonBox(initR4, r5Init, guardR6Bytes, s"$tag-genesis-box")
    val highCtrBox  = mkSingletonBox(Seq.fill(MultisigGuardCount)(65535), r5Init, guardR6Bytes, s"$tag-highctr-box")
    assert(restingBox.bytes.length < Ergo2251Cap && restingBox.bytes.length < 1000, s"$tag resting box ${restingBox.bytes.length} B must stay far below 1,717 B")
    assert(highCtrBox.bytes.length < Ergo2251Cap && highCtrBox.bytes.length < 1000, s"$tag max-counter box ${highCtrBox.bytes.length} B must stay far below 1,717 B")

    // ---- Positive 1: Genesis Leaf 0 spend (-1 -> 0 for signing quorum {0..5}, untouched -1 for {6..9}) ----
    val qGen     = Seq(0, 1, 2, 3, 4, 5)
    val r4After1 = Seq(0, 0, 0, 0, 0, 0, -1, -1, -1, -1)
    val outsGen  = mkSingletonOuts(r4After1, r5Init, guardR6Bytes)
    val digGen   = spendDigest(DomainMultisig, 0.toByte, restingBox, Vector(restingBox), Vector.empty, outsGen)
    val (sigsGen, pathsGen) = signLeaf0Quorum(guardTrees, qGen, qGen.map(r4After1), digGen, "p1-genesis")
    val resGen   = evalTx(Vector(restingBox), Vector.empty, outsGen, Vector(leaf0Ext(sigsGen, pathsGen, qGen)))
    assert(resGen.ok, s"$tag P1 genesis Leaf 0 failed: ${resGen.firstFailure}")

    // ---- Positive 2: Mixed-quorum asymmetric skip-on-retry including exact +256 jump ----
    val boxAfter1 = mkSingletonBox(r4After1, r5Init, guardR6Bytes, s"$tag-after1-box")
    val qMix      = Seq(0, 2, 4, 6, 8, 9)
    // Guard 0: 0->2, Guard 2: 0->5, Guard 4: 0->256 (exact +256!), Guard 6: -1->0, Guard 8: -1->10, Guard 9: -1->255 (exact +256!)
    // Non-signing guards 1, 3, 5, 7 stay unchanged: 0, 0, 0, -1
    val r4After2  = Seq(2, 0, 5, 0, 256, 0, 0, -1, 10, 255)
    val outsMix   = mkSingletonOuts(r4After2, r5Init, guardR6Bytes)
    val digMix    = spendDigest(DomainMultisig, 0.toByte, boxAfter1, Vector(boxAfter1), Vector.empty, outsMix)
    val (sigsMix, pathsMix) = signLeaf0Quorum(guardTrees, qMix, qMix.map(r4After2), digMix, "p2-mixed-skip256")
    val resMix    = evalTx(Vector(boxAfter1), Vector.empty, outsMix, Vector(leaf0Ext(sigsMix, pathsMix, qMix)))
    assert(resMix.ok, s"$tag P2 mixed quorum +256 skip failed: ${resMix.firstFailure}")

    // ---- Positive 3: Max leaf boundary 65534 -> 65535 ----
    val r4NearMax = Seq(65534, 65534, 10, 65534, 256, 65534, 0, 65534, 10, 65534)
    val qMax      = Seq(0, 1, 3, 5, 7, 9)
    val r4AtMax   = Seq(65535, 65535, 10, 65535, 256, 65535, 0, 65535, 10, 65535)
    val boxMax    = mkSingletonBox(r4NearMax, r5Init, guardR6Bytes, s"$tag-nearmax-box")
    val outsMax   = mkSingletonOuts(r4AtMax, r5Init, guardR6Bytes)
    val digMax    = spendDigest(DomainMultisig, 0.toByte, boxMax, Vector(boxMax), Vector.empty, outsMax)
    val (sigsMax, pathsMax) = signLeaf0Quorum(guardTrees, qMax, qMax.map(r4AtMax), digMax, "p3-max65535")
    val resMax    = evalTx(Vector(boxMax), Vector.empty, outsMax, Vector(leaf0Ext(sigsMax, pathsMax, qMax)))
    assert(resMax.ok, s"$tag P3 max leaf 65535 failed: ${resMax.firstFailure}")

    def signLeaf1Quorum(inBox: ErgoBox, outs: IndexedSeq[ErgoBoxCandidate], idxs: Seq[Int]): Seq[Array[Byte]] = {
      val dig = spendDigest(DomainMultisigRecovery, 0.toByte, inBox, Vector(inBox), Vector.empty, outs)
      idxs.map(g => guardSlhKps(g).sign(dig))
    }

    // ---- Positive 4: Leaf 1 6-of-10 SLH-DSA-SHA2-128s Emergency Recovery & Root Rotation on EXACT SAME genesis box ----
    val qRec    = Seq(0, 1, 2, 3, 4, 5)
    val outsRec = mkSingletonOuts(initR4, r5Rotated, guardR6Bytes, payout = 0L + 1000000L)
    val slhSigs = signLeaf1Quorum(restingBox, outsRec, qRec)
    val resRec  = evalTx(Vector(restingBox), Vector.empty, outsRec, Vector(leaf1Ext(slhSigs, qRec)))
    assertSameBoxDistinctTxs(restingBox, resGen, resRec, s"$tag 6-of-10 singleton")
    assert(resRec.wireBytes < MaxTxBytes, s"$tag Leaf 1 recovery tx ${resRec.wireBytes} B must be < $MaxTxBytes B")
    assert(resRec.cost < MaxRecCost, s"$tag Leaf 1 recovery cost ${resRec.cost} must be < $MaxRecCost")

    // ---- Positive 5 (R1A-I6): Post-rotation Leaf 0 spend directly on P4's actual 99.9979 ERG successor box ----
    val rotatedBox = resRec.tx.outputs(0)
    assert(rotatedBox.value == 99997900000L, s"$tag P4 successor value must be 99.9979 ERG, got ${rotatedBox.value}")
    val outsPostR  = mkSingletonOuts(r4After1, r5Rotated, guardR6Bytes, inVal = rotatedBox.value)
    val digPostR   = spendDigest(DomainMultisig, 0.toByte, rotatedBox, Vector(rotatedBox), Vector.empty, outsPostR)
    val (sigsPR, pathsPR) = signLeaf0Quorum(rotatedTrees, qGen, qGen.map(r4After1), digPostR, "p5-post-rot")
    val resPostR   = evalTx(Vector(rotatedBox), Vector.empty, outsPostR, Vector(leaf0Ext(sigsPR, pathsPR, qGen)))
    assert(resPostR.ok, s"$tag P5 post-rotation Leaf 0 spend failed: ${resPostR.firstFailure}")

    // ---- Positive 6 (R1B-I3): Leaf 1 partial R5 rotation unlocks R4 reset to -1; unchanged R5 allows R4 >= inR4 ----
    val baseR4 = Seq(5, 5, 5, 5, 5, 5, 0, 0, 0, 0)
    val bxBase = mkSingletonBox(baseR4, r5Init, guardR6Bytes, s"$tag-neg-base5")
    val r5PartialRot = r5Init.clone()
    System.arraycopy(rotatedTrees(0).pkBytes, 0, r5PartialRot, 0, 32)
    validateMultisigGuardKeys(r5PartialRot, guardR6Bytes)
    val r4PartialRot = Seq(-1, 7, 5, 5, 5, 5, 0, 0, 0, 0)
    val outsPartialRot = mkSingletonOuts(r4PartialRot, r5PartialRot, guardR6Bytes, payout = 1000000L)
    val sigsPartialRot = signLeaf1Quorum(bxBase, outsPartialRot, qRec)
    val resPartialRot  = evalTx(Vector(bxBase), Vector.empty, outsPartialRot, Vector(leaf1Ext(sigsPartialRot, qRec)))
    assert(resPartialRot.ok, s"$tag P6 Leaf 1 partial R5 rotation + R4 reset failed: ${resPartialRot.firstFailure}")

    info(
      s"[FAMILY 4 $tag] restingBox=${restingBox.bytes.length} B (maxCtr=${highCtrBox.bytes.length} B, < $Ergo2251Cap B ergo#2251) | " +
        s"P2MR=138 B leaf0Ast=${p2mr.leaf0Ast.length} B leaf1Ast=${p2mr.leaf1Ast.length} B | " +
        s"Leaf0: wire=${resGen.wireBytes} B cost=${resGen.cost} | " +
        s"Leaf1 6-of-10 SLH-DSA recovery: wire=${resRec.wireBytes} B (< $MaxTxBytes B) cost=${resRec.cost} (< $MaxRecCost)"
    )

    // ---- Full Family 4 Negative Matrix (Fix F2: executed for BOTH Blake2b WOTS+C AND SHA-256 WOTS+) ----
    val q6     = Seq(0, 1, 2, 3, 4, 5)
    val okOutR4 = Seq(6, 6, 6, 6, 6, 6, 0, 0, 0, 0)

    def tryNegLeaf0(
        name: String,
        inBox: ErgoBox,
        outs: IndexedSeq[ErgoBoxCandidate],
        idxs: Seq[Int],
        leafPerPos: Seq[Int],
        mutateSigs: Seq[Array[Byte]] => Seq[Array[Byte]] = identity
    ): Unit = {
      val dig = spendDigest(DomainMultisig, 0.toByte, inBox, Vector(inBox), Vector.empty, outs)
      val (sigs0, paths) = signLeaf0Quorum(guardTrees, idxs, leafPerPos, dig, name)
      val r = evalTx(Vector(inBox), Vector.empty, outs, Vector(leaf0Ext(mutateSigs(sigs0), paths, idxs)))
      assert(!r.ok, s"$tag negative '$name' unexpectedly passed")
    }

    // 1. outR4(g) == inR4(g) (replay)
    tryNegLeaf0("n1_replay_eq", bxBase, mkSingletonOuts(baseR4, r5Init, guardR6Bytes), q6, Seq.fill(6)(5))
    // 2. outR4(g) < inR4(g) (rollback)
    tryNegLeaf0("n2_rollback_lt", bxBase, mkSingletonOuts(Seq(4, 6, 6, 6, 6, 6, 0, 0, 0, 0), r5Init, guardR6Bytes), q6, Seq(4, 6, 6, 6, 6, 6))
    // 3. outR4(g) > inR4(g) + 256 (jump 257: 5 -> 262)
    tryNegLeaf0("n3_jump_257", bxBase, mkSingletonOuts(Seq(262, 6, 6, 6, 6, 6, 0, 0, 0, 0), r5Init, guardR6Bytes), q6, Seq(262, 6, 6, 6, 6, 6))
    // 4. outR4(g) == 65536 (exceeds h=16 leaf space)
    val bx65535 = mkSingletonBox(Seq(65535, 5, 5, 5, 5, 5, 0, 0, 0, 0), r5Init, guardR6Bytes, s"$tag-neg-65535")
    tryNegLeaf0("n4_overflow_65536", bx65535, mkSingletonOuts(Seq(65536, 6, 6, 6, 6, 6, 0, 0, 0, 0), r5Init, guardR6Bytes), q6, Seq(65535, 6, 6, 6, 6, 6))
    // 5. Non-signing guard outR4(h) mutated (guard 6 changed 0 -> 1)
    tryNegLeaf0("n5_nonsigner_r4_mutated", bxBase, mkSingletonOuts(Seq(6, 6, 6, 6, 6, 6, 1, 0, 0, 0), r5Init, guardR6Bytes), q6, Seq.fill(6)(6))
    // 6a. Duplicate signer index [0, 0, 1, 2, 3, 4]
    tryNegLeaf0("n6a_dup_signer_idx", bxBase, mkSingletonOuts(Seq(6, 6, 6, 6, 6, 5, 0, 0, 0, 0), r5Init, guardR6Bytes), Seq(0, 0, 1, 2, 3, 4), Seq.fill(6)(6))
    // 6b. Unsorted signer index [1, 0, 2, 3, 4, 5]
    tryNegLeaf0("n6b_unsorted_signer_idx", bxBase, mkSingletonOuts(okOutR4, r5Init, guardR6Bytes), Seq(1, 0, 2, 3, 4, 5), Seq.fill(6)(6))
    // 7. < 6 signers on Leaf 0 (5 signers)
    tryNegLeaf0("n7_only_5_signers", bxBase, mkSingletonOuts(Seq(6, 6, 6, 6, 6, 5, 0, 0, 0, 0), r5Init, guardR6Bytes), Seq(0, 1, 2, 3, 4), Seq.fill(5)(6))
    // 8a. Tampered R5 on Leaf 0
    tryNegLeaf0("n8a_tampered_R5", bxBase, mkSingletonOuts(okOutR4, flipBit(r5Init, 0), guardR6Bytes), q6, Seq.fill(6)(6))
    // 8b. Tampered R6 on Leaf 0
    tryNegLeaf0("n8b_tampered_R6", bxBase, mkSingletonOuts(okOutR4, r5Init, flipBit(guardR6Bytes, 0)), q6, Seq.fill(6)(6))
    // 9a. Missing singleton NFT on Leaf 0
    tryNegLeaf0("n9a_missing_nft", bxBase, mkSingletonOuts(okOutR4, r5Init, guardR6Bytes, nftOpt = None), q6, Seq.fill(6)(6))
    // 9b. Wrong singleton NFT on Leaf 0
    tryNegLeaf0("n9b_wrong_nft", bxBase, mkSingletonOuts(okOutR4, r5Init, guardR6Bytes, nftOpt = Some(wrongNftId -> 1L)), q6, Seq.fill(6)(6))
    // 9c. Non-singleton token amount (2L != 1L) on input box
    val bxAmt2 = mkSingletonBox(baseR4, r5Init, guardR6Bytes, s"$tag-neg-amt2", nftOpt = Some(singletonNftId -> 2L))
    tryNegLeaf0("n9c_nft_amount_2", bxAmt2, mkSingletonOuts(okOutR4, r5Init, guardR6Bytes, nftOpt = Some(singletonNftId -> 2L)), q6, Seq.fill(6)(6))
    // 9d. Mutated successor propositionBytes on Leaf 0
    tryNegLeaf0("n9d_wrong_succ_script", bxBase, mkSingletonOuts(okOutR4, r5Init, guardR6Bytes, succTree = attackerTree), q6, Seq.fill(6)(6))
    // 10a. Forged Leaf 0 sig bit-flip
    tryNegLeaf0("n10a_forged_leaf0_sig_bitflip", bxBase, mkSingletonOuts(okOutR4, r5Init, guardR6Bytes), q6, Seq.fill(6)(6),
      mutateSigs = ss => ss.updated(2, flipBit(ss(2), 16)))
    // 10b. Mismatched leaf index (guard 3 signs leaf 5 instead of outR4(3)=6)
    tryNegLeaf0("n10b_mismatched_leaf_idx", bxBase, mkSingletonOuts(okOutR4, r5Init, guardR6Bytes), q6, Seq(6, 6, 6, 5, 6, 6))
    // 10c. Mutated payout output after Leaf 0 signing
    val outsOrig = mkSingletonOuts(okOutR4, r5Init, guardR6Bytes, payout = 1L * ERG)
    val outsMut  = mkSingletonOuts(okOutR4, r5Init, guardR6Bytes, payout = 2L * ERG)
    val digOrig  = spendDigest(DomainMultisig, 0.toByte, bxBase, Vector(bxBase), Vector.empty, outsOrig)
    val (sigsOrig, pathsOrig) = signLeaf0Quorum(guardTrees, q6, Seq.fill(6)(6), digOrig, "n10c_mut_payout")
    assert(!evalTx(Vector(bxBase), Vector.empty, outsMut, Vector(leaf0Ext(sigsOrig, pathsOrig, q6))).ok, s"$tag n10c mutated payout must reject")

    def tryNegLeaf1Signed(
        name: String,
        inBox: ErgoBox,
        outs: IndexedSeq[ErgoBoxCandidate],
        idxs: Seq[Int] = qRec
    ): Unit = {
      val sigs = signLeaf1Quorum(inBox, outs, idxs)
      val r    = evalTx(Vector(inBox), Vector.empty, outs, Vector(leaf1Ext(sigs, idxs)))
      assert(!r.ok && r.firstFailure.isEmpty, s"$tag Leaf 1 structural negative '$name' must reduce cleanly to false (err=${r.firstFailure})")
      assert(r.cost < 20000L, s"$tag Leaf 1 structural negative '$name' must fail on structural predicate before SLH-DSA, got cost=${r.cost}")
    }

    // 11. Forged Leaf 1 SLH-DSA sig bit-flip (mutate one of the 6 recovery signatures)
    val forgedSlhSigs = slhSigs.updated(3, flipBit(slhSigs(3), 16))
    assert(!evalTx(Vector(restingBox), Vector.empty, outsRec, Vector(leaf1Ext(forgedSlhSigs, qRec))).ok, s"$tag n11 forged Leaf 1 SLH-DSA bitflip must reject")

    // 12a. < 6 Leaf 1 SLH-DSA signers (5 valid signers over outsRec)
    val r12a = evalTx(Vector(restingBox), Vector.empty, outsRec, Vector(leaf1Ext(slhSigs.take(5), qRec.take(5))))
    assert(!r12a.ok && r12a.firstFailure.isEmpty && r12a.cost < 20000L, s"$tag n12a < 6 Leaf 1 SLH-DSA signers must reject structurally")
    // 12b. Duplicate / unsorted Leaf 1 SLH-DSA signer indices (valid sigs over outsRec)
    val dupSlhSigs = Seq(slhSigs(0), slhSigs(0), slhSigs(1), slhSigs(2), slhSigs(3), slhSigs(4))
    val r12b = evalTx(Vector(restingBox), Vector.empty, outsRec, Vector(leaf1Ext(dupSlhSigs, Seq(0, 0, 1, 2, 3, 4))))
    assert(!r12b.ok && r12b.firstFailure.isEmpty && r12b.cost < 20000L, s"$tag n12b duplicate Leaf 1 SLH-DSA index must reject structurally")
    val unsSlhSigs = Seq(slhSigs(1), slhSigs(0), slhSigs(2), slhSigs(3), slhSigs(4), slhSigs(5))
    val r12c = evalTx(Vector(restingBox), Vector.empty, outsRec, Vector(leaf1Ext(unsSlhSigs, Seq(1, 0, 2, 3, 4, 5))))
    assert(!r12c.ok && r12c.firstFailure.isEmpty && r12c.cost < 20000L, s"$tag n12c unsorted Leaf 1 SLH-DSA index must reject structurally")
    // 12d. Missing singleton NFT on Leaf 1 recovery (R1A-I6: independently signed over mutated tx)
    tryNegLeaf1Signed("n12d_missing_nft", restingBox, mkSingletonOuts(initR4, r5Rotated, guardR6Bytes, payout = 1000000L, nftOpt = None))
    // 12e. Malformed outR5 size on Leaf 1 recovery (R1A-I6: independently signed over mutated tx)
    tryNegLeaf1Signed("n12e_wrong_outR5_size", restingBox, mkSingletonOuts(initR4, Arrays.copyOf(r5Rotated, 319), guardR6Bytes, payout = 1000000L))
    // 12f. Out-of-range outR4 counter (-2) on Leaf 1 recovery (R1A-I6: independently signed over mutated tx)
    tryNegLeaf1Signed("n12f_outR4_neg2", restingBox, mkSingletonOuts(Seq(-2, -1, -1, -1, -1, -1, -1, -1, -1, -1), r5Rotated, guardR6Bytes, payout = 1000000L))
    // 12g. Mutated rotated R5 after Leaf 1 SLH-DSA signing (proves spendDigest binds rotated R5)
    assert(!evalTx(Vector(restingBox), Vector.empty, mkSingletonOuts(initR4, flipBit(r5Rotated, 0), guardR6Bytes, payout = 1000000L), Vector(leaf1Ext(slhSigs, qRec))).ok, s"$tag n12g mutated outR5 after Leaf 1 signing must reject")
    // 12h. Mutated successor script on Leaf 1 recovery (R1A-I6: independently signed over mutated tx)
    tryNegLeaf1Signed("n12h_wrong_succ_script", restingBox, mkSingletonOuts(initR4, r5Rotated, guardR6Bytes, payout = 1000000L, succTree = attackerTree))
    // 12i. R1B-I3: reset outR4(0) to -1 while keeping outR5(0) unchanged (independently signed over mutated tx)
    tryNegLeaf1Signed("n12i_reset_r4_without_r5_rot", bxBase, mkSingletonOuts(Seq(-1, 5, 5, 5, 5, 5, 0, 0, 0, 0), r5Init, guardR6Bytes, payout = 1000000L))
    // 12j. R1B-I3: lower outR4(0) from 5 to 4 while keeping outR5(0) unchanged (independently signed over mutated tx)
    tryNegLeaf1Signed("n12j_lower_r4_without_r5_rot", bxBase, mkSingletonOuts(Seq(4, 5, 5, 5, 5, 5, 0, 0, 0, 0), r5Init, guardR6Bytes, payout = 1000000L))
  }

  test("6. Family 4A (Hardened 138 B P2MR 6-of-10 Singleton, Blake2b 528 B WOTS+C S=320 Leaf0 + 6-of-10 SLH-DSA Leaf1): positives, rotation, and full F2 negatives") {
    runFamily4HardenedSuite("4A_B2B_WOTSC_S320", useWotsCBlake2b = true)
  }

  test("7. Family 4B (Hardened 138 B P2MR 6-of-10 Singleton, SHA-256 576 B WOTS+ Leaf0 + 6-of-10 SLH-DSA Leaf1): positives, rotation, and full F2 negatives") {
    runFamily4HardenedSuite("4B_SHA256_WOTSPLUS", useWotsCBlake2b = false)
  }
}
