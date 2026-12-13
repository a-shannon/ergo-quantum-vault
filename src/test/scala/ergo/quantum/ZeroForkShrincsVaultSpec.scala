package ergo.quantum

import org.ergoplatform._
import org.ergoplatform.ErgoBox.R4
import org.scalatest.funsuite.AnyFunSuite
import scorex.crypto.hash.Blake2b256
import scorex.util.bytesToId
import scorex.util.encode.Base16
import sigma.Extensions.ArrayOps
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CGroupElement, Digest32Coll}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigma.{Colls, Header, VersionContext}
import sigmastate.NodePosition
import sigmastate.crypto.DLogProtocol.{DLogProverInput, FirstDLogProverMessage}
import sigmastate.eval.CPreHeader
import sigmastate.interpreter.{HintsBag, OwnCommitment}

import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.util.Arrays
import scala.util.Try

/**
  * Comprehensive verification suite for `ZeroForkShrincsVault` (`SHRINCS/shrincs-bip@aba7b302`,
  * zero-fork Ergo Sigma v6 `treeVersion = 3` behind the canonical `64 B` EIP-0055 stub-tree):
  *
  *   1. Direct on-chain `SigmaPropVerifier` execution of ALL 6 official upstream
  *      `SHRINCS/shrincs-bip@aba7b302` `vectors/signatures_valid.csv` vectors (stateful depths
  *      `1`, `3`, `5`, `65`, `255` + stateless `5,777 B` fallback) through the exact shared
  *      `shrincsSha256CoreExpr`, plus cross-root, non-empty-ctx, `leafIndex >= 2^depth`
  *      (including 63-bit boundary), and `sum != 240` negative rejections.
  *   2. Full `ZeroForkShrincsVault` (`64 B` stub, `0 B` Schnorr, `48 B` PK) lifecycle:
  *      Mode 0 dual-path spends (`UXMSS ctr=0`, `UXMSS ctr=1`, `BXMSS-10 ctr=42`, `UXMSS max depth=255`,
  *      and stateless `5,777 B` fallback against the exact same vault UTXO), Mode 2 10-UTXO batch
  *      consolidation with 1 stateful signature + expiry boundary + foreign-`INPUTS(0)` guard,
  *      Mode 3 solo 3-year rent refresh + `R4` register lock + every individual guard rule,
  *      `M1` tx-ID malleability demonstration, and full adversarial negative matrix.
  */
class ZeroForkShrincsVaultSpec extends AnyFunSuite {
  import QuantumVaultContracts._
  import ZeroForkShrincsVault._

  private val H         = 2000000
  private val ERG       = 1000000000L
  private val CostLimit = 8001091L

  private val classicalKey = DLogProverInput(BigInteger.valueOf(20261213L))
  private val wrongKey     = DLogProverInput(BigInteger.valueOf(88888888L))
  private val payTree      = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(0.toByte), classicalKey.publicImage)
  private val attackerTree = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(0.toByte), wrongKey.publicImage)
  private val feeOut       = new ErgoBoxCandidate(2000000L, CanonicalMinerFeeErgoTree, H)
  private val userTok      = Blake2b256.hash("shrincs-vault-spec-user-tok".getBytes(StandardCharsets.US_ASCII))

  private def hexToBytes(hex: String): Array[Byte] = Base16.decode(hex).get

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
      tokens: Seq[(Array[Byte], Long)] = Seq.empty
  ): ErgoBox = {
    val assets = Colls.fromItems(tokens.map { case (id, amt) => (Digest32Coll @@ id.toColl, amt) }: _*)
    new ErgoBoxCandidate(value, tree, created, assets, Map.empty)
      .toBox(bytesToId(Blake2b256.hash(label.getBytes(StandardCharsets.US_ASCII))), 0.toShort)
  }

  private def dlogProof(key: DLogProverInput, msg: Array[Byte]): Array[Byte] = {
    val g     = CryptoConstants.dlogGroup
    val nonce = new BigInteger(1, Blake2b256.hash(key.w.toByteArray ++ msg)).mod(g.order.subtract(BigInteger.ONE)).add(BigInteger.ONE)
    val first = FirstDLogProverMessage(g.exponentiate(g.generator, nonce))
    val hints = HintsBag(Seq(OwnCommitment(key.publicImage, nonce, first, NodePosition.CryptoTreePrefix)))
    new SigmaPropProver(Seq(key)).signMessage(key.publicImage, msg, hints).get
  }

  private def verifyTx(
      height: Int,
      inputs: IndexedSeq[ErgoBox],
      dataInputs: IndexedSeq[ErgoBox],
      outputs: IndexedSeq[ErgoBoxCandidate],
      exts: IndexedSeq[ContextExtension],
      schnorrSigners: Map[Int, DLogProverInput] = Map.empty
  ): (Boolean, Long, Int, String) =
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val utx = new UnsignedErgoLikeTransaction(
        inputs.zip(exts).map { case (b, e) => new UnsignedInput(b.id, e) },
        dataInputs.map(b => DataInput(b.id)),
        outputs
      )
      val proofs = inputs.indices.map { i =>
        val p = schnorrSigners.get(i).map(k => dlogProof(k, utx.messageToSign)).getOrElse(Array.emptyByteArray)
        ProverResult(p, exts(i))
      }
      val stx      = utx.toSigned(proofs)
      val txBytes  = ErgoLikeTransactionSerializer.toBytes(stx).length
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
          org.ergoplatform.validation.ValidationRules.currentSettings,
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
      (allOk, sumCost, txBytes, stx.id)
    }

  private def extMode0(sig: Array[Byte], ast: Array[Byte]): ContextExtension =
    ContextExtension(Map(0.toByte -> ByteConstant(0.toByte), 1.toByte -> ByteArrayConstant(sig), VerifierVarId -> ByteArrayConstant(ast)))

  private def extDel(ast: Array[Byte]): ContextExtension =
    ContextExtension(Map(0.toByte -> ByteConstant(2.toByte), VerifierVarId -> ByteArrayConstant(ast)))

  private def extRef(ast: Array[Byte]): ContextExtension =
    ContextExtension(Map(0.toByte -> ByteConstant(3.toByte), VerifierVarId -> ByteArrayConstant(ast)))

  // ===============================================================================================
  // 1. All 6 Official Upstream SHRINCS/shrincs-bip@aba7b302 signatures_valid.csv Vectors On-Chain
  // ===============================================================================================

  test("1. Exact shared shrincsSha256CoreExpr verifies all 6 upstream SHRINCS/shrincs-bip@aba7b302 vectors on-chain and rejects negatives") {
    val (rawTree, rawTreeBytes) = compileV6(TestOnlyRawShrincsVerifierScript, baseCryptoEnv)
    val rawBox  = makeBox(10 * ERG, rawTree, H - 10, "shrincs_raw_upstream_box")
    val rawOuts = Vector(new ErgoBoxCandidate(10 * ERG - 2000000L, payTree, H), feeOut)

    def evalRaw(pk: Array[Byte], sig: Array[Byte], msg: Array[Byte]): (Boolean, Long) = {
      val ext = ContextExtension(Map(
        0.toByte -> ByteArrayConstant(pk),
        1.toByte -> ByteArrayConstant(sig),
        2.toByte -> ByteArrayConstant(msg)
      ))
      val (ok, cost, _, _) = verifyTx(H, Vector(rawBox), Vector.empty, rawOuts, Vector(ext))
      (ok, cost)
    }

    val skUxmss6 = hexToBytes(
      "9808b8a20a3985fe718939c9346d8965" +
      "d46620508f040f53774de8070795a061" +
      "759a6b5e090187b5ec68cd47e03b7339" +
      "b001fdf281e15e0cdf8f43c54ebc8a96" +
      "0006" +
      "08aaad9493ab2c607c3c3addfa746b6b"
    )
    val skBxmss5 = hexToBytes(
      "659f1db58b8e2d879fc3915ba778c93b" +
      "62262cbc144bf4707d0705780ba2e2e8" +
      "fd88bc133af444b91aa77bcd01bd27dd" +
      "a8750154f486a3e00a563d51d96729ad" +
      "0105" +
      "d5dab9e1d2e67006791e40f0a8e5f1a9"
    )
    val skUxmss255 = hexToBytes(
      "da5224d25101b32ec768fe5d206ec439" +
      "c1fd6eedad5b4f07ead77a8a36b1158b" +
      "18c9d2e2458f0582e6c6b00c8730d32e" +
      "4f1e1570c8dba6513f40863fb1182bd0" +
      "00ff" +
      "3f9abe47a311611b9c19528571e21f23"
    )
    val hello = "hello".getBytes(StandardCharsets.UTF_8)

    val upstreamVectors: Seq[(String, Array[Byte], Option[Long], Int)] = Seq(
      ("uxmss-6 ctr=0 (d=1)", skUxmss6, Some(0L), 548),
      ("uxmss-6 ctr=2 (d=3)", skUxmss6, Some(2L), 580),
      ("bxmss-5 ctr=22 (d=5)", skBxmss5, Some(22L), 612),
      ("stateless (ind=255)", skUxmss6, None, 5777),
      ("uxmss-255 ctr=64 (d=65)", skUxmss255, Some(64L), 1579),
      ("uxmss-255 ctr=254 (d=255)", skUxmss255, Some(254L), 4619)
    )

    upstreamVectors.foreach { case (label, sk, ctrOpt, expectedLen) =>
      val pk  = ShrincsSha256.pubkeyFromSeckey(sk)
      val sig = ShrincsSha256.sign(sk, hello, ctrOpt).toOption.get
      assert(sig.length == expectedLen)
      val (ok, cost) = evalRaw(pk, sig, hello)
      assert(ok, s"Upstream vector '$label' failed on-chain SigmaPropVerifier")
      info(f"[ON-CHAIN UPSTREAM] $label%-26s | sig=${sig.length}%4d B | rawTree=${rawTreeBytes.length} B | localCost=$cost%6d")

      // 1-bit flip in message MUST fail
      val badMsg = hello.clone(); badMsg(0) = (badMsg(0) ^ 0x01).toByte
      assert(!evalRaw(pk, sig, badMsg)._1, s"Message tamper passed for $label")

      // Cross-root binding tamper MUST fail (flip sl_root on stateful, sf_root on stateless)
      val badPk = pk.clone()
      if (ctrOpt.isDefined) badPk(16) = (badPk(16) ^ 0x01).toByte // flip sl_root
      else badPk(32) = (badPk(32) ^ 0x01).toByte                  // flip sf_root
      assert(!evalRaw(badPk, sig, hello)._1, s"Cross-root tamper passed for $label")
    }

    // Non-empty ctx signature MUST be rejected by empty-context on-chain verifier
    val pkUx6   = ShrincsSha256.pubkeyFromSeckey(skUxmss6)
    val sfCtx   = ShrincsSha256.signStateful(skUxmss6, hello, 0L, "ctx".getBytes(StandardCharsets.US_ASCII)).toOption.get
    val slCtx   = ShrincsSha256.signStateless(skUxmss6, hello, "ctx".getBytes(StandardCharsets.US_ASCII)).toOption.get
    assert(!evalRaw(pkUx6, sfCtx, hello)._1, "Non-empty ctx stateful sig must fail empty-ctx verifier")
    assert(!evalRaw(pkUx6, slCtx, hello)._1, "Non-empty ctx stateless sig must fail empty-ctx verifier")

    // Exact unsigned 64-bit leafIndex boundary checks:
    //   - leafDepth=1 (indicator=254): leafIdx=2 must fail before hashing
    val sfCtr0 = ShrincsSha256.signStateful(skUxmss6, hello, 0L).toOption.get
    val badIdxD1 = sfCtr0.clone(); badIdxD1(17) = 2.toByte
    val (okBadD1, costBadD1) = evalRaw(pkUx6, badIdxD1, hello)
    assert(!okBadD1 && costBadD1 < 2000L, s"Out-of-range leafIdx=2 at d=1 should fail fast: ok=$okBadD1 cost=$costBadD1")

    //   - leafDepth=63 (indicator=192): idxLen=8, expectedLen=531+8+63*16=1547, bit63=1 (0x8000000000000000) must fail fast
    val badIdxD63 = new Array[Byte](1547)
    badIdxD63(0) = 192.toByte
    badIdxD63(17) = 0x80.toByte
    val (okBadD63, costBadD63) = evalRaw(pkUx6, badIdxD63, hello)
    assert(!okBadD63 && costBadD63 < 2000L, s"Out-of-range 63-bit leafIdx should fail fast: ok=$okBadD63 cost=$costBadD63")

    //   - WOTS+C sum != 240 gate fails fast before 240 chain hashes
    val origCtr = ((sfCtr0(18) & 0xff) << 8) | (sfCtr0(19) & 0xff)
    var foundFastSumReject = false
    var delta = 1
    while (delta < 200 && !foundFastSumReject) {
      val cand = (origCtr + delta) & 0xffff
      val mut  = sfCtr0.clone()
      mut(18) = ((cand >>> 8) & 0xff).toByte
      mut(19) = (cand & 0xff).toByte
      val (okMut, costMut) = evalRaw(pkUx6, mut, hello)
      assert(!okMut)
      if (costMut < 3000L) foundFastSumReject = true
      delta += 1
    }
    assert(foundFastSumReject, "Expected WOTS+C sum != 240 gate to fail fast before chain hashing")

    //   - Synthetic high-bit unsigned 64-bit leafIndex positive controls:
    //     proves unsigned `>>> 1` (`shiftRight(1) & 0x7fffffffffffffffL`) and `idxOk` match
    //     ShrincsSha256.verify bit-for-bit at `leafDepth = 64, leafIdx = 0x8000000000000001L`
    //     (bit 63 = 1, negative signed Long, right-child parity) and `leafDepth = 63, leafIdx = Long.MaxValue`.
    def synthSingleLeafValidVector(leafDepth: Int, leafIdx: Long, seedTag: String): (Array[Byte], Array[Byte], Array[Byte]) = {
      val sha = java.security.MessageDigest.getInstance("SHA-256")
      def sha16(parts: Array[Byte]*): Array[Byte] = {
        sha.reset(); parts.foreach(sha.update); Arrays.copyOf(sha.digest(), 16)
      }
      def sha32(parts: Array[Byte]*): Array[Byte] = {
        sha.reset(); parts.foreach(sha.update); sha.digest()
      }
      def be32(v: Int): Array[Byte] =
        Array((v >>> 24).toByte, (v >>> 16).toByte, (v >>> 8).toByte, v.toByte)
      def be64(v: Long): Array[Byte] = Array(
        (v >>> 56).toByte, (v >>> 48).toByte, (v >>> 40).toByte, (v >>> 32).toByte,
        (v >>> 24).toByte, (v >>> 16).toByte, (v >>> 8).toByte, v.toByte
      )
      val leafHeight = 255 - leafDepth
      val pkSeed     = Arrays.copyOf(sha32(s"$seedTag-pk".getBytes(StandardCharsets.US_ASCII)), 16)
      val slRoot     = Arrays.copyOf(sha32(s"$seedTag-sl".getBytes(StandardCharsets.US_ASCII)), 16)
      val rBytes     = Arrays.copyOf(sha32(s"$seedTag-r".getBytes(StandardCharsets.US_ASCII)), 16)
      val pkPad      = pkSeed ++ new Array[Byte](48)
      val leaf9      = Array(leafHeight.toByte) ++ be64(leafIdx)
      val z4         = new Array[Byte](4)
      val z8         = new Array[Byte](8)
      val z12        = new Array[Byte](12)
      val msg        = s"synth-$seedTag".getBytes(StandardCharsets.US_ASCII)

      // 32 deterministic WOTS+C secret chain starts & their chain-end public values
      val skChains = Array.tabulate(32)(i => sha16(s"$seedTag-sk-$i".getBytes(StandardCharsets.US_ASCII)))
      val pkBuf    = new Array[Byte](512)
      for (c <- 0 until 32) {
        var cur = skChains(c).clone()
        for (s <- 0 until 15) {
          cur = sha16(pkPad, leaf9, Array(16.toByte), z4, be32(c), be32(s), cur)
        }
        System.arraycopy(cur, 0, pkBuf, c * 16, 16)
      }
      var curNode = sha16(pkPad, leaf9, Array(17.toByte), z12, pkBuf)
      val auth    = Array.tabulate(leafDepth)(lvl => sha16(s"$seedTag-auth-$lvl".getBytes(StandardCharsets.US_ASCII)))
      var curIdx  = leafIdx
      for (lvl <- 0 until leafDepth) {
        val nextIdx = curIdx >>> 1
        val pair    = if ((curIdx & 1L) == 0L) curNode ++ auth(lvl) else auth(lvl) ++ curNode
        curNode = sha16(pkPad, Array((leafHeight + lvl + 1).toByte), be64(nextIdx), Array(18.toByte), z12, pair)
        curIdx = nextIdx
      }
      val sfRoot = curNode
      val pk48   = pkSeed ++ slRoot ++ sfRoot

      val inner  = sha32(rBytes, pkSeed, sfRoot, leaf9, Array(0.toByte, 0.toByte), slRoot, msg)
      val hmsg32 = sha32(rBytes, pkSeed, inner, leaf9)
      var ctr    = 0
      var digits: Array[Int] = null
      while (ctr < 65536 && digits == null) {
        val c2  = Array(((ctr >>> 8) & 0xff).toByte, (ctr & 0xff).toByte)
        val g16 = sha16(pkPad, leaf9, Array(22.toByte), hmsg32, z8, c2)
        val d   = new Array[Int](32)
        var sum = 0
        for (i <- 0 until 16) {
          val u = g16(i) & 0xff
          d(2 * i)     = u >>> 4
          d(2 * i + 1) = u & 0x0f
          sum += d(2 * i) + d(2 * i + 1)
        }
        if (sum == 240) digits = d else ctr += 1
      }
      require(digits != null, s"Grind failed for $seedTag")

      val idxLen = (math.min(leafDepth, 64) + 7) / 8
      val idxRaw = Arrays.copyOfRange(be64(leafIdx), 8 - idxLen, 8)
      val sigOut = new java.io.ByteArrayOutputStream()
      sigOut.write(leafHeight)
      sigOut.write(rBytes)
      sigOut.write(idxRaw)
      sigOut.write((ctr >>> 8) & 0xff)
      sigOut.write(ctr & 0xff)
      for (c <- 0 until 32) {
        var cur = skChains(c).clone()
        for (s <- 0 until digits(c)) {
          cur = sha16(pkPad, leaf9, Array(16.toByte), z4, be32(c), be32(s), cur)
        }
        sigOut.write(cur)
      }
      auth.foreach(sigOut.write)
      (pk48, sigOut.toByteArray, msg)
    }

    val (pkD64Hi, sigD64Hi, msgD64Hi) = synthSingleLeafValidVector(64, 0x8000000000000001L, "d64-bit63")
    assert(ShrincsSha256.verify(pkD64Hi, msgD64Hi, sigD64Hi, Array.emptyByteArray, ShrincsSha256Backend.JvmMessageDigest))
    assert(ShrincsSha256.verify(pkD64Hi, msgD64Hi, sigD64Hi, Array.emptyByteArray, ShrincsSha256Backend.PureScalaMidstate))
    val (okD64Hi, costD64Hi) = evalRaw(pkD64Hi, sigD64Hi, msgD64Hi)
    assert(okD64Hi, "Unsigned 64-bit leafIdx=0x8000000000000001L at d=64 MUST pass on-chain")
    info(f"[ON-CHAIN UNSIGNED-64] d=64 idx=0x8000000000000001 | sig=${sigD64Hi.length}%4d B | localCost=$costD64Hi%6d")

    val (pkD63Max, sigD63Max, msgD63Max) = synthSingleLeafValidVector(63, Long.MaxValue, "d63-max")
    assert(ShrincsSha256.verify(pkD63Max, msgD63Max, sigD63Max, Array.emptyByteArray, ShrincsSha256Backend.PureScalaMidstate))
    val (okD63Max, costD63Max) = evalRaw(pkD63Max, sigD63Max, msgD63Max)
    assert(okD63Max, "Max valid 63-bit leafIdx=0x7fffffffffffffffL at d=63 MUST pass on-chain")
    info(f"[ON-CHAIN UNSIGNED-64] d=63 idx=0x7fffffffffffffff | sig=${sigD63Max.length}%4d B | localCost=$costD63Max%6d")

    // Also test leafDepth=10 max valid index (1023) vs rejected index (1024)
    val (pkD10Max, sigD10Max, msgD10Max) = synthSingleLeafValidVector(10, 1023L, "d10-1023")
    assert(ShrincsSha256.verify(pkD10Max, msgD10Max, sigD10Max, Array.emptyByteArray, ShrincsSha256Backend.PureScalaMidstate))
    assert(evalRaw(pkD10Max, sigD10Max, msgD10Max)._1)
    val badD10Idx = sigD10Max.clone(); badD10Idx(17) = 0x04.toByte; badD10Idx(18) = 0x00.toByte // 1024
    assert(!ShrincsSha256.verify(pkD10Max, msgD10Max, badD10Idx))
    assert(!evalRaw(pkD10Max, badD10Idx, msgD10Max)._1)
  }

  // ===============================================================================================
  // 2. Full ZeroForkShrincsVault Lifecycle: Dual-Path Mode 0, Mode 2 Batch, Mode 3 Refresh & Negatives
  // ===============================================================================================

  test("2. ZeroForkShrincsVault (64 B stub, 0 B Schnorr): dual-path stateful/stateless spends, 10-UTXO batch, R4-locked refresh & rejects") {
    val mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    val seed48   = ShrincsSha256.deriveProvisionalRuleBSeed48(mnemonic, passphrase = "", account = 0, index = 0)
    val kpUx255  = ShrincsSha256.keygen(seed48, ShrincsSha256.Uxmss(255)).toOption.get
    val kpBx10   = ShrincsSha256.keygen(seed48, ShrincsSha256.Bxmss(10)).toOption.get

    val (stubTree, stubBytes, ast, mainAddr)           = buildStubVault(kpUx255.pkBytes, mainnet = true)
    val (bxStubTree, bxStubBytes, bxAst, bxMainAddr)   = buildStubVault(kpBx10.pkBytes, mainnet = true)
    val (_, testStubBytes, testAst, testAddr)          = buildStubVault(kpUx255.pkBytes, mainnet = false)
    val (_, bxTestStubBytes, bxTestAst, bxTestAddr)    = buildStubVault(kpBx10.pkBytes, mainnet = false)

    assert(stubBytes.length == 64 && bxStubBytes.length == 64 && testStubBytes.length == 64 && bxTestStubBytes.length == 64)
    assert(ast.length == 2415 && bxAst.length == 2415 && testAst.length == 2415 && bxTestAst.length == 2415)
    assert(mainAddr.length == 94 && bxMainAddr.length == 94 && testAddr.length == 94 && bxTestAddr.length == 94)

    // Pin exact byte-for-byte official ergo-6.0.8.jar (sigma-state 6.0.7) verified AST hashes, 64 B stubs, and P2S addresses
    assert(Base16.encode(Blake2b256.hash(ast)) == "bc96e523b38e12976eca9441d1df1a779392d64587135a1c4c57ad30b5f0dacb")
    assert(mainAddr == "2o3LeikPiZm6Syb6NxYyDiPdepHh5eC9Mpu7DtKZbCooznhN52zx5Bh33YAwZY5VcoqjenjgMwvj5ZmyJDZ3NGSj8BZnmT")
    assert(Base16.encode(Blake2b256.hash(testAst)) == "80f3e705decd2b01b185d5b6324aaf2f2e7ab8ac36266f5a759ff09e25bc9489")
    assert(testAddr == "C2uzqTNx769GC3a18NDL8rFSj9WmB2aC2acVrsLZV7h6QKrkkjrjGD76qAdtxU6tgwU1H1QzX9AVekeQFX3oDngcbZfL3S")
    assert(Base16.encode(Blake2b256.hash(bxAst)) == "9cf8ca5b8a18d889fc83a7b4f5ce552e665d099588a3b4764481f2707a405967")
    assert(bxMainAddr == "2o3LeikPaFySP2Xbw8Dxm2vuSVSg8mjoTzVcGDib1q2HdvxV1NpqCP7fotLVTvyF9FZY3PUrW3Z58XLeFg5d1suuH3yT3L")
    assert(Base16.encode(Blake2b256.hash(bxTestAst)) == "f6e656b4b159daa1a7043759d798bc68981f77f71dde44d4ed159d40518a6b09")
    assert(bxTestAddr == "C2uzqTNxe5Qvped4i3d9bfBVSUUnR1dMHB4kZpCNXWuBzwHFZHPq1vQ3PkCPLQozWARZjmZKFugJ9UvujP3DujozCgsYqx")

    val boxA    = makeBox(10 * ERG, stubTree, H - 10, "shrincs_box_A")
    val boxB    = makeBox(20 * ERG, stubTree, H - 5, "shrincs_box_B")
    val bxBox   = makeBox(10 * ERG, bxStubTree, H - 10, "shrincs_bx10_box")
    val data1   = makeBox(1 * ERG, payTree, H - 20, "shrincs_data1")
    val data2   = makeBox(1 * ERG, payTree, H - 19, "shrincs_data2")
    val outs1   = Vector(new ErgoBoxCandidate(10 * ERG - 2000000L, payTree, H), feeOut)
    val restLen = boxA.bytes.length
    assert(restLen < 120, s"Expected compact resting stub box (~107 B), got $restLen B")

    info(s"[VAULT GEOMETRY] stub=${stubBytes.length} B | restingBox=$restLen B | standaloneAst=${ast.length} B | astBlake2b=${Base16.encode(Blake2b256.hash(ast))} | p2s=$mainAddr")

    // Positive 2A: Mode 0 UXMSS ctr=0 (548 B sig), ctr=1 (564 B sig), max depth=255 (4,619 B sig), AND stateless fallback (5,777 B) on SAME vault box!
    val dig1 = computeTxDigest(DomainMainnet, 0.toByte, boxA, Vector(boxA), Vector.empty, outs1)
    val sigCtr0   = ShrincsSha256.signStateful(kpUx255.skBytes, dig1, 0L).toOption.get
    val sigCtr1   = ShrincsSha256.signStateful(kpUx255.skBytes, dig1, 1L).toOption.get
    val sigMax255 = ShrincsSha256.signStateful(kpUx255.skBytes, dig1, 254L).toOption.get
    val sigSl     = ShrincsSha256.signStateless(kpUx255.skBytes, dig1).toOption.get

    val (ok0, cost0, txLen0, baseTxId) = verifyTx(H, Vector(boxA), Vector.empty, outs1, Vector(extMode0(sigCtr0, ast)))
    val (ok1, cost1, txLen1, _)        = verifyTx(H, Vector(boxA), Vector.empty, outs1, Vector(extMode0(sigCtr1, ast)))
    val (okMax, costMax, txLenMax, _)  = verifyTx(H, Vector(boxA), Vector.empty, outs1, Vector(extMode0(sigMax255, ast)))
    val (okSl, costSl, txLenSl, _)     = verifyTx(H, Vector(boxA), Vector.empty, outs1, Vector(extMode0(sigSl, ast)))

    assert(ok0 && ok1 && okMax && okSl, s"Dual-path Mode 0 spends failed: ctr0=$ok0 ctr1=$ok1 max=$okMax sl=$okSl")

    // Positive 2B: BXMSS-10 ctr=42 (693 B sig) on BXMSS-10 vault
    val bxDig = computeTxDigest(DomainMainnet, 0.toByte, bxBox, Vector(bxBox), Vector.empty, outs1)
    val sigBx = ShrincsSha256.signStateful(kpBx10.skBytes, bxDig, 42L).toOption.get
    val (okBx, costBx, txLenBx, _) = verifyTx(H, Vector(bxBox), Vector.empty, outs1, Vector(extMode0(sigBx, bxAst)))
    assert(okBx, "BXMSS-10 Mode 0 spend failed")

    info(f"[VAULT MODE 0] UXMSS ctr=0: sig=${sigCtr0.length} B tx=$txLen0 B cost=$cost0 | ctr=1: tx=$txLen1 B cost=$cost1 | BXMSS-10: sig=${sigBx.length} B tx=$txLenBx B cost=$costBx | UXMSS max255: sig=${sigMax255.length} B tx=$txLenMax B cost=$costMax | Stateless: sig=${sigSl.length} B tx=$txLenSl B cost=$costSl")

    // Positive 2C: Mode 2 10-UTXO batch consolidation using ONLY ONE 548 B UXMSS ctr=0 signature (0 B Schnorr across all 10 inputs!)
    val b10Ins  = (0 until 10).map(i => makeBox(1 * ERG, stubTree, H - 10 + (i % 4), s"shrincs_b10_$i")).toVector
    val b10Outs = Vector(new ErgoBoxCandidate(10 * ERG - 2000000L, payTree, H), feeOut)
    val b10Dig  = computeTxDigest(DomainMainnet, 0.toByte, b10Ins.head, b10Ins, Vector.empty, b10Outs)
    val b10Sig  = ShrincsSha256.signStateful(kpUx255.skBytes, b10Dig, 0L).toOption.get
    val b10Exts = extMode0(b10Sig, ast) +: Vector.fill(9)(extDel(ast))
    val (okB10, costB10, txLenB10, _) = verifyTx(H, b10Ins, Vector.empty, b10Outs, b10Exts)
    assert(okB10, "10-UTXO Mode 2 SHRINCS batch spend must succeed")
    info(f"[VAULT MODE 2] 10-UTXO batch (1x 548 B sig, 0 B Schnorr): tx=$txLenB10 B cost=$costB10")

    // Positive 2D: M1 explicit non-Schnorr tx.id malleability demonstration (unused ContextExtension var(99))
    val malExt = ContextExtension(Map(
      0.toByte -> ByteConstant(0.toByte),
      1.toByte -> ByteArrayConstant(sigCtr0),
      VerifierVarId -> ByteArrayConstant(ast),
      99.toByte -> ByteConstant(42.toByte)
    ))
    val (okMal, _, _, malTxId) = verifyTx(H, Vector(boxA), Vector.empty, outs1, Vector(malExt))
    assert(okMal && malTxId != baseTxId, "M1 must demonstrate non-Schnorr txId malleability under unused ContextExtension var")

    // Mode 2 exact non-expired boundary (1,051,199 pass vs 1,051,200 fail) & foreign INPUTS(0) theft guard
    val ageOk0  = makeBox(10 * ERG, stubTree, H - ZeroForkShrincsVault.ConsensusStoragePeriod + 1, "shrincs_age_ok")
    val ageBad0 = makeBox(10 * ERG, stubTree, H - ZeroForkShrincsVault.ConsensusStoragePeriod, "shrincs_age_exp")
    val outs2   = Vector(new ErgoBoxCandidate(30 * ERG - 2000000L, payTree, H), feeOut)
    val digOk   = computeTxDigest(DomainMainnet, 0.toByte, ageOk0, Vector(ageOk0, boxB), Vector.empty, outs2)
    val sigOk   = ShrincsSha256.signStateful(kpUx255.skBytes, digOk, 0L).toOption.get
    assert(verifyTx(H, Vector(ageOk0, boxB), Vector.empty, outs2, Vector(extMode0(sigOk, ast), extDel(ast)))._1)
    val digExp  = computeTxDigest(DomainMainnet, 0.toByte, ageBad0, Vector(ageBad0, boxB), Vector.empty, outs2)
    val sigExp  = ShrincsSha256.signStateful(kpUx255.skBytes, digExp, 0L).toOption.get
    assert(!verifyTx(H, Vector(ageBad0, boxB), Vector.empty, outs2, Vector(extMode0(sigExp, ast), extDel(ast)))._1)

    val foreignBox0 = makeBox(1 * ERG, payTree, H - 5, "shrincs_foreign_in0")
    val foreignOuts = Vector(new ErgoBoxCandidate(11 * ERG - 2000000L, attackerTree, H), feeOut)
    assert(
      !verifyTx(H, Vector(foreignBox0, boxA), Vector.empty, foreignOuts,
        Vector(ContextExtension.empty, extDel(ast)), Map(0 -> classicalKey))._1,
      "Mode 2 MUST reject foreign-script INPUTS(0)"
    )

    // DataInput binding & section-boundary shift protection
    val dDig = computeTxDigest(DomainMainnet, 0.toByte, boxA, Vector(boxA), Vector(data1), outs1)
    val dSig = ShrincsSha256.signStateful(kpUx255.skBytes, dDig, 0L).toOption.get
    assert(verifyTx(H, Vector(boxA), Vector(data1), outs1, Vector(extMode0(dSig, ast)))._1)
    assert(!verifyTx(H, Vector(boxA), Vector(data2), outs1, Vector(extMode0(dSig, ast)))._1)
    val shiftOuts = Vector(new ErgoBoxCandidate(11 * ERG - 2000000L, payTree, H), feeOut)
    assert(!verifyTx(H, Vector(boxA, data1), Vector.empty, shiftOuts, Vector(extMode0(dSig, ast), ContextExtension.empty), Map(1 -> classicalKey))._1)

    // Negative: cross-network domain mismatch (testnet sig on mainnet box)
    val tDig = computeTxDigest(DomainTestnet, 0.toByte, boxA, Vector(boxA), Vector.empty, outs1)
    val tSig = ShrincsSha256.signStateful(kpUx255.skBytes, tDig, 0L).toOption.get
    assert(!verifyTx(H, Vector(boxA), Vector.empty, outs1, Vector(extMode0(tSig, ast)))._1)

    // Negative: 1-bit flips across stateful & stateless signatures, truncated/trailing sigs, output tamper, cross-box replay, wrong AST
    for (flipOff <- Seq(0, 1, 17, 18, 20, 260, 540)) {
      val bad = sigCtr0.clone(); bad(flipOff) = (bad(flipOff) ^ 0x01).toByte
      assert(!verifyTx(H, Vector(boxA), Vector.empty, outs1, Vector(extMode0(bad, ast)))._1, s"Stateful bitflip $flipOff passed")
    }
    for (flipOff <- Seq(0, 1, 20, 2260, 5770)) {
      val bad = sigSl.clone(); bad(flipOff) = (bad(flipOff) ^ 0x01).toByte
      assert(!verifyTx(H, Vector(boxA), Vector.empty, outs1, Vector(extMode0(bad, ast)))._1, s"Stateless bitflip $flipOff passed")
    }
    assert(!verifyTx(H, Vector(boxA), Vector.empty, outs1, Vector(extMode0(Arrays.copyOf(sigCtr0, sigCtr0.length - 1), ast)))._1)
    assert(!verifyTx(H, Vector(boxA), Vector.empty, outs1, Vector(extMode0(sigCtr0 :+ 0.toByte, ast)))._1)
    assert(!verifyTx(H, Vector(boxA), Vector.empty, outs1, Vector(extMode0(Arrays.copyOf(sigSl, sigSl.length - 1), ast)))._1)
    assert(!verifyTx(H, Vector(boxA), Vector.empty, outs1, Vector(extMode0(sigSl :+ 0.toByte, ast)))._1)
    assert(!verifyTx(H, Vector(boxA), Vector.empty, Vector(new ErgoBoxCandidate(10 * ERG - 2000000L, attackerTree, H), feeOut), Vector(extMode0(sigCtr0, ast)))._1)
    assert(!verifyTx(H, Vector(boxB), Vector.empty, Vector(new ErgoBoxCandidate(20 * ERG - 2000000L, payTree, H), feeOut), Vector(extMode0(sigCtr0, ast)))._1)
    val validTrueAst = serializeStandaloneVerifier(compileV6("{ sigmaProp(true) }")._1)
    assert(!verifyTx(H, Vector(boxA), Vector.empty, outs1, Vector(extMode0(sigCtr0, validTrueAst)))._1)

    // Negative: all-Mode-2 with no Mode 0 anchor, missing var(0), and unknown mode=99
    assert(!verifyTx(H, Vector(boxA, boxB), Vector.empty, outs2, Vector(extDel(ast), extDel(ast)))._1)
    assert(!verifyTx(H, Vector(boxA), Vector.empty, outs1, Vector(ContextExtension(Map(VerifierVarId -> ByteArrayConstant(ast)))))._1)
    assert(!verifyTx(H, Vector(boxA), Vector.empty, outs1, Vector(ContextExtension(Map(0.toByte -> ByteConstant(99.toByte), VerifierVarId -> ByteArrayConstant(ast)))))._1)

    // Positive & Negative: Mode 3 solo 3-year rent refresh (clean accept + R4 lock + every guard rule)
    val old3yr   = makeBox(10 * ERG, stubTree, H - ZeroForkShrincsVault.DefaultStorageRentAge, "shrincs_old3yr", Seq(userTok -> 9L))
    val earlyBox = makeBox(10 * ERG, stubTree, H - ZeroForkShrincsVault.DefaultStorageRentAge + 1, "shrincs_early", Seq(userTok -> 9L))
    val refClean = new ErgoBoxCandidate(10 * ERG - 2000000L, stubTree, H, old3yr.additionalTokens, Map.empty)
    val (okRef, costRef, txLenRef, _) = verifyTx(H, Vector(old3yr), Vector.empty, Vector(refClean, feeOut), Vector(extRef(ast)))
    assert(okRef, "Clean Mode 3 refresh must succeed")
    info(f"[VAULT MODE 3] Solo 3-yr rent refresh (0 B sig, 0 B Schnorr): tx=$txLenRef B cost=$costRef")

    // Mode 3 negative guards
    assert(!verifyTx(H, Vector(earlyBox), Vector.empty, Vector(refClean, feeOut), Vector(extRef(ast)))._1)
    assert(!verifyTx(H, Vector(old3yr), Vector.empty, Vector(refClean, new ErgoBoxCandidate(2000000L, attackerTree, H)), Vector(extRef(ast)))._1)
    val mintFee = new ErgoBoxCandidate(2000000L, CanonicalMinerFeeErgoTree, H, Colls.fromItems((Digest32Coll @@ old3yr.id.toColl, 1L)), Map.empty)
    assert(!verifyTx(H, Vector(old3yr), Vector.empty, Vector(refClean, mintFee), Vector(extRef(ast)))._1)
    val extraFee2In = new ErgoBoxCandidate(20 * ERG + 2000000L, CanonicalMinerFeeErgoTree, H)
    assert(!verifyTx(H, Vector(old3yr, boxB), Vector.empty, Vector(refClean, extraFee2In), Vector(extRef(ast), extDel(ast)))._1)
    // R4 Int & Byte stuffing across 2^28 VLQ boundary
    val vlqOld      = makeBox((1L << 28) + 1000000L, stubTree, H - ZeroForkShrincsVault.DefaultStorageRentAge, "shrincs_vlq_old", Seq(userTok -> 9L))
    val vlqRefClean = new ErgoBoxCandidate((1L << 28) - 1000000L, stubTree, H, vlqOld.additionalTokens, Map.empty)
    val vlqRefIntR4 = new ErgoBoxCandidate((1L << 28) - 1000000L, stubTree, H, vlqOld.additionalTokens, Map(R4 -> IntConstant(1)))
    val vlqRefBytR4 = new ErgoBoxCandidate((1L << 28) - 1000000L, stubTree, H, vlqOld.additionalTokens, Map(R4 -> ByteConstant(0.toByte)))
    assert(vlqRefIntR4.bytesWithNoRef.length == vlqOld.bytesWithNoRef.length + 1)
    assert(verifyTx(H, Vector(vlqOld), Vector.empty, Vector(vlqRefClean, feeOut), Vector(extRef(ast)))._1)
    assert(!verifyTx(H, Vector(vlqOld), Vector.empty, Vector(vlqRefIntR4, feeOut), Vector(extRef(ast)))._1)
    assert(!verifyTx(H, Vector(vlqOld), Vector.empty, Vector(vlqRefBytR4, feeOut), Vector(extRef(ast)))._1)
    // Wrong successor script, token theft, stale height, excess fee, below floor, value growth, size bloat, 3 outputs
    assert(!verifyTx(H, Vector(old3yr), Vector.empty, Vector(new ErgoBoxCandidate(10 * ERG - 2000000L, attackerTree, H, old3yr.additionalTokens, Map.empty), feeOut), Vector(extRef(ast)))._1)
    assert(!verifyTx(H, Vector(old3yr), Vector.empty, Vector(new ErgoBoxCandidate(10 * ERG - 2000000L, stubTree, H, Colls.fromItems((Digest32Coll @@ userTok.toColl, 8L)), Map.empty), feeOut), Vector(extRef(ast)))._1)
    assert(!verifyTx(H, Vector(old3yr), Vector.empty, Vector(new ErgoBoxCandidate(10 * ERG - 2000000L, stubTree, H - 6, old3yr.additionalTokens, Map.empty), feeOut), Vector(extRef(ast)))._1)
    assert(!verifyTx(H, Vector(old3yr), Vector.empty, Vector(new ErgoBoxCandidate(10 * ERG - 2000001L, stubTree, H, old3yr.additionalTokens, Map.empty), new ErgoBoxCandidate(2000001L, CanonicalMinerFeeErgoTree, H)), Vector(extRef(ast)))._1)
    val smallOld = makeBox(2500000L, stubTree, H - ZeroForkShrincsVault.DefaultStorageRentAge, "shrincs_small_old")
    assert(!verifyTx(H, Vector(smallOld), Vector.empty, Vector(new ErgoBoxCandidate(1500000L, stubTree, H), new ErgoBoxCandidate(1000000L, CanonicalMinerFeeErgoTree, H)), Vector(extRef(ast)))._1)
    assert(!verifyTx(H, Vector(old3yr), Vector.empty, Vector(new ErgoBoxCandidate(10 * ERG + 1L, stubTree, H, old3yr.additionalTokens, Map.empty)), Vector(extRef(ast)))._1)
    val tinyHeightOld = makeBox(10 * ERG, stubTree, 10, "shrincs_tiny_h", Seq(userTok -> 9L))
    assert(!verifyTx(H, Vector(tinyHeightOld), Vector.empty, Vector(new ErgoBoxCandidate(10 * ERG, stubTree, H, tinyHeightOld.additionalTokens, Map.empty)), Vector(extRef(ast)))._1)
    assert(!verifyTx(H, Vector(old3yr), Vector.empty, Vector(refClean, feeOut, new ErgoBoxCandidate(1000000L, attackerTree, H)), Vector(extRef(ast)))._1)
  }
}
