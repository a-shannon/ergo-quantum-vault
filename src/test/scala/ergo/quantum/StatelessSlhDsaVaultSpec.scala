package ergo.quantum

import org.ergoplatform._
import org.ergoplatform.ErgoBox.R4
import org.ergoplatform.ErgoBox.{NonMandatoryRegisterId, R5, R6, R7, R8, R9}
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
import scala.io.Source
import scala.util.Try

/**
  * Comprehensive verification suite for zero-fork stateless NIST FIPS 205 `SLH-DSA-SHA2-128s` vaults:
  *   1. Byte-for-byte frozen AST & zero-compiler 64 B stub template parity vs live `SigmaCompiler`
  *      (`sigma-state 6.0.3`, pinned against unmodified `ergo-6.0.8.jar` / `6.0.7` mainnet & testnet
  *      AST hashes, 64 B stubs, and 94-char P2S addresses) across randomized keys & both networks,
  *      plus Rule B Scheme `101` vs Scheme `2` key isolation check.
  *   2. `StatelessSlhDsaPureVault` (EIP-0055 Scheme 2, single seed, 0 B Schnorr):
  *      stub spend, inline spend, 10-UTXO batch consolidation, solo 3-yr rent refresh with
  *      token preservation & `R4` register lock (`Int` & `Byte` stuffing rejected), Mode 2 foreign
  *      `INPUTS(0)` guard, individual negative probes for every Mode 3 solo refresh rule (script,
  *      tokens, creationHeight, fee cap, floor, value growth, size bloat, 3 outputs, fee token mint),
  *      and cryptographic/replay guards (cross-network domain mismatch, bitflips, output/dataInput/input
  *      tampering, cross-box replay, expired `INPUTS(0)` boundary `1,051,199` vs `1,051,200`,
  *      valid `sigmaProp(true)` wrong stub AST).
  *   3. `StatelessSlhDsaHybridVault` (Experimental Scheme 101, Dual-Signature Hybrid + Separate-Cold-Escape):
  *      Mode 0 (`ProveDlog && SLH-DSA(primary)`), Mode 1 Hidden Q-Day Escape (`0 B` Schnorr from
  *      independent cold seed), Mode 2 5-UTXO sweep & foreign `INPUTS(0)` rejection, Mode 3 rent refresh
  *      (clean accept + `R4` & wrong-script rejects), explicit `M1` Mode 1 `tx.id` malleability
  *      demonstration, constructor guards against identical primary/escape or point-at-infinity,
  *      and full adversarial negative checks.
  *   4. Direct on-chain `SigmaPropVerifier` execution of pinned official NIST FIPS 205 ACVP
  *      (`usnistgov/ACVP-Server@c719d09b`) pure external vectors (`3` applicable empty-context cases:
  *      `tc159` pass, `tc471` pass, `tc266` fail; plus `1` non-empty-context `tc258` rejected by design)
  *      through the exact shared verifier core.
  */
class StatelessSlhDsaVaultSpec extends AnyFunSuite {
  import QuantumVaultContracts._
  import StatelessSlhDsaVaults._

  private val H         = 2000000
  private val ERG       = 1000000000L
  private val CostLimit = 8001091L

  private val primaryMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
  private val coldMnemonic    = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"
  private val primarySeed     = RuleBKeyDerivation.bip39Seed(primaryMnemonic, "")
  private val coldSeed        = RuleBKeyDerivation.bip39Seed(coldMnemonic, "")

  private val primaryKp = NativePqBenchmarks.SlhDsaSha2_128s.keygenFromSeed48(
    RuleBKeyDerivation.expand(RuleBKeyDerivation.deriveLeaf(primarySeed, 0, 2, 0, 0), "slh-dsa-sha2-128s", 48)
  )
  // Pre-isolation spike fixture escape key (used solely to pin exact byte parity against ergo-6.0.8.jar hybrid_stub.hex)
  private val spikeEscapeKp = NativePqBenchmarks.SlhDsaSha2_128s.keygenFromSeed48(
    RuleBKeyDerivation.expand(RuleBKeyDerivation.deriveLeaf(coldSeed, 0, 2, 0, 0), "slh-dsa-sha2-128s", 48)
  )
  private val spikeEscapePkHash = Blake2b256.hash(spikeEscapeKp.pkBytes)

  // Production Rule B Scheme 101 isolated keys: primary (scheme=101, use=0) on hot seed, cold escape (scheme=101, use=1) on independent cold seed
  private val hybridPrimaryKp = NativePqBenchmarks.SlhDsaSha2_128s.keygenFromSeed48(
    RuleBKeyDerivation.expand(RuleBKeyDerivation.deriveLeaf(primarySeed, 0, HybridSchemeId, 0, 0), "slh-dsa-sha2-128s", 48)
  )
  private val hybridEscapeColdKp = NativePqBenchmarks.SlhDsaSha2_128s.keygenFromSeed48(
    RuleBKeyDerivation.expand(RuleBKeyDerivation.deriveLeaf(coldSeed, 0, HybridSchemeId, 1, 0), "slh-dsa-sha2-128s", 48)
  )
  private val hybridEscapeColdPkHash = Blake2b256.hash(hybridEscapeColdKp.pkBytes)

  private val attackerKp = NativePqBenchmarks.SlhDsaSha2_128s.keygenFromSeed48(
    RuleBKeyDerivation.expand(RuleBKeyDerivation.deriveLeaf(coldSeed, 0, HybridSchemeId, 1, 99), "slh-dsa-sha2-128s", 48)
  )

  private val classicalKey = DLogProverInput(BigInteger.valueOf(20261210L))
  private val wrongKey     = DLogProverInput(BigInteger.valueOf(99999999L))
  private val classicalGe  = CGroupElement(classicalKey.publicImage.value)
  private val payTree      = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(0.toByte), classicalKey.publicImage)
  private val attackerTree = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(0.toByte), wrongKey.publicImage)
  private val feeOut       = new ErgoBoxCandidate(2000000L, CanonicalMinerFeeErgoTree, H)
  private val userTok      = Blake2b256.hash("stateless-spec-user-tok".getBytes(StandardCharsets.US_ASCII))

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
  ): (Boolean, Long, String) =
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
      (allOk, sumCost, stx.id)
    }

  private def extPure(sig: Array[Byte], ast: Array[Byte]): ContextExtension =
    ContextExtension(Map(0.toByte -> ByteConstant(0.toByte), 1.toByte -> ByteArrayConstant(sig), VerifierVarId -> ByteArrayConstant(ast)))

  private def extHyb(sig: Array[Byte], ast: Array[Byte]): ContextExtension =
    ContextExtension(Map(0.toByte -> ByteConstant(0.toByte), 1.toByte -> ByteArrayConstant(sig), VerifierVarId -> ByteArrayConstant(ast)))

  private def extEsc(sig: Array[Byte], escPk: Array[Byte], ast: Array[Byte]): ContextExtension =
    ContextExtension(Map(0.toByte -> ByteConstant(1.toByte), 1.toByte -> ByteArrayConstant(sig), 2.toByte -> ByteArrayConstant(escPk), VerifierVarId -> ByteArrayConstant(ast)))

  private def extDel(ast: Array[Byte]): ContextExtension =
    ContextExtension(Map(0.toByte -> ByteConstant(2.toByte), VerifierVarId -> ByteArrayConstant(ast)))

  private def extRef(ast: Array[Byte]): ContextExtension =
    ContextExtension(Map(0.toByte -> ByteConstant(3.toByte), VerifierVarId -> ByteArrayConstant(ast)))

  test("1. Frozen Pure & Hybrid AST & 64 B stub templates match SigmaCompiler and pinned ergo-6.0.8.jar vectors") {
    assert(Base16.encode(primaryKp.pkBytes) == "f8739c94ad3953a3f21d4760a2a7d3e1d9afa52fcb69614b9f6b7979fc227c69")
    // Rule B domain separation: Scheme 101 primary key must differ from Scheme 2 primary key for the same seed/account/index
    val s101Leaf = RuleBKeyDerivation.deriveLeaf(primarySeed, 0, HybridSchemeId, 0, 0)
    val s2Leaf   = RuleBKeyDerivation.deriveLeaf(primarySeed, 0, PureSchemeId, 0, 0)
    assert(!Arrays.equals(s101Leaf, s2Leaf), "Scheme 101 and Scheme 2 Rule B leaves must be domain-separated")

    // Exact pinned reference vectors: mainnet stubs exported directly by unmodified ergo-6.0.8.jar
    // (pure_stub.hex / hybrid_stub.hex); testnet values derived from jar-exported testnet templates.
    // Note: the spike Hybrid jar export predates Scheme 101 key isolation; the isolated Scheme 101
    // cross-runtime Scala <-> JS parity vector is pinned immediately below.
    val (_, pMainStub, pMainAst, pMainAddr) = buildPureStubVault(primaryKp.pkBytes, mainnet = true)
    assert(Base16.encode(Blake2b256.hash(pMainAst)) == "185b4d8d33a92da6cbe5c4e3d41d6fe44f00e57e0eb3d0a3ba494ca52f1bbaf6")
    assert(Base16.encode(pMainStub) == "1b3e020e20185b4d8d33a92da6cbe5c4e3d41d6fe44f00e57e0eb3d0a3ba494ca52f1bbaf60100d801d601e3070e95ede6720193cbe472017300d40807d17301")
    assert(pMainAddr == "2o3LeikNyRC2sTFHTgCHZXQhDF6baFTdNzf8H65oeykCYyBCT2WyVm7RCpPpELQ3zMcuv6fDQvwpBsSArM3L5PSAqrukn6")

    val (_, pTestStub, pTestAst, pTestAddr) = buildPureStubVault(primaryKp.pkBytes, mainnet = false)
    assert(Base16.encode(Blake2b256.hash(pTestAst)) == "90ca26424f334ecfbf3a12c641acfaa3ca06d39936a4c513be4f43b3854b4c4d")
    assert(Base16.encode(pTestStub) == "1b3e020e2090ca26424f334ecfbf3a12c641acfaa3ca06d39936a4c513be4f43b3854b4c4d0100d801d601e3070e95ede6720193cbe472017300d40807d17301")
    assert(pTestAddr == "C2uzqTNxBFTvsA63CrWWcyBSvUM6LJ6P36eKctEsJe19nARzzKyRMUAbRTqCY8bTC5xXE4GdHsddU95aBrvvr7e2GCcVD4")

    val (_, hSpikeMainStub, hSpikeMainAst, hSpikeMainAddr) = buildHybridStubVault(classicalGe, primaryKp.pkBytes, spikeEscapePkHash, mainnet = true)
    assert(Base16.encode(Blake2b256.hash(hSpikeMainAst)) == "315fa829bce4cc7188a44677d030e36cd762e5978ded81fb5e1cf230e2e78b1b")
    assert(Base16.encode(hSpikeMainStub) == "1b3e020e20315fa829bce4cc7188a44677d030e36cd762e5978ded81fb5e1cf230e2e78b1b0100d801d601e3070e95ede6720193cbe472017300d40807d17301")
    assert(hSpikeMainAddr == "2o3LeikP5zQ5q3FfmKEfnhmvE7bkz6BPjx5Lxy4aArBHfDWgXPoRTS3QLPzBn7KCjumUZYsheLWhFwwQG6wnXr7UrUvDsp")

    val (_, hSpikeTestStub, hSpikeTestAst, hSpikeTestAddr) = buildHybridStubVault(classicalGe, primaryKp.pkBytes, spikeEscapePkHash, mainnet = false)
    assert(Base16.encode(Blake2b256.hash(hSpikeTestAst)) == "a542d6a09a0c65feefc7eade767572496368c9b4909274ef4c0f2f828409213c")
    assert(Base16.encode(hSpikeTestStub) == "1b3e020e20a542d6a09a0c65feefc7eade767572496368c9b4909274ef4c0f2f828409213c0100d801d601e3070e95ede6720193cbe472017300d40807d17301")
    assert(hSpikeTestAddr == "C2uzqTNxGdQc4Yq276KenLkLvxzTV9Yd1oNzmBQ5yp5xqDvGyMirPfE53cRKZrfRQy1QLBfuFzUiAJ4TLtuXQ9orn7iHBo")

    // Cross-runtime Scheme 101 derived-key parity vector (primary: scheme=101/use=0, cold escape: scheme=101/use=1)
    assert(Base16.encode(hybridPrimaryKp.pkBytes) == "7dc4b0a573ad96e9f3fadeec7b4ab8a027c9201527f2c48366bbc4948f06dd98")
    assert(Base16.encode(hybridEscapeColdKp.pkBytes) == "bb1e53d225db3d51e62e5da5c2ccf9cabf4d874bab4f111db4850756c4f1b5f9")
    assert(Base16.encode(hybridEscapeColdPkHash) == "93986446b0f6b09511da941011109ec39e0951b1b932c36e128279ad10a102bc")
    val (_, h101MainStub, h101MainAst, h101MainAddr) = buildHybridStubVault(classicalGe, hybridPrimaryKp.pkBytes, hybridEscapeColdPkHash, mainnet = true)
    assert(Base16.encode(Blake2b256.hash(h101MainAst)) == "b79bc5b8f082e65f70ae054625e567f75cccf76b93fa08d6bdedd4d65b240317")
    assert(Base16.encode(h101MainStub) == "1b3e020e20b79bc5b8f082e65f70ae054625e567f75cccf76b93fa08d6bdedd4d65b2403170100d801d601e3070e95ede6720193cbe472017300d40807d17301")
    assert(h101MainAddr == "2o3LeikPhFrvpxawPWvRr8Lu8Je7Rtz2mJRCaqUhsUWHZNzUTuizRB2PggtWJPvL1qnnYrNiWXrSDEGEFnJeEEFgDb5mfh")
    val (_, h101TestStub, h101TestAst, h101TestAddr) = buildHybridStubVault(classicalGe, hybridPrimaryKp.pkBytes, hybridEscapeColdPkHash, mainnet = false)
    assert(Base16.encode(Blake2b256.hash(h101TestAst)) == "f1b2c1432f60931df856eddc70731aeaf46a638811c0c41fcd5c3da8bbbbd4a4")
    assert(Base16.encode(h101TestStub) == "1b3e020e20f1b2c1432f60931df856eddc70731aeaf46a638811c0c41fcd5c3da8bbbbd4a40100d801d601e3070e95ede6720193cbe472017300d40807d17301")
    assert(h101TestAddr == "C2uzqTNxci9qfM1GNwYgPEaFqbQmbENmSkbBBZRjgSX2rGK9WfxQGkbr58qofcdgEXu8SqGasKV9TJ9CNkgRfkyUevTvtP")

    for (i <- 0 until 6) {
      val pk   = if (i == 0) hybridPrimaryKp.pkBytes else Blake2b256.hash(s"tpl-pk-$i".getBytes(StandardCharsets.US_ASCII))
      val escH = if (i == 0) hybridEscapeColdPkHash else Blake2b256.hash(s"tpl-esc-$i".getBytes(StandardCharsets.US_ASCII))
      val sk   = if (i == 0) classicalKey else DLogProverInput(BigInteger.valueOf(500000L + i * 1337L))
      val ge   = CGroupElement(sk.publicImage.value)
      val sec1 = ge.getEncoded.toArray

      for (mainnet <- Seq(true, false)) {
        val (pTree, pBytes) = compileV6(StatelessSlhDsaPureScript, pureEnv(pk, mainnet))
        val pCompiledAst    = serializeStandaloneVerifier(pTree)
        val pFrozenAst      = instantiatePureVerifierAst(pk, mainnet)
        assert(pBytes.length == PureInlineLength)
        assert(pFrozenAst.length == PureAstLength)
        assert(Arrays.equals(pCompiledAst, pFrozenAst), s"Pure template mismatch i=$i mainnet=$mainnet")

        val (_, pStubBytes, _, pAddr) = buildPureStubVault(pk, mainnet)
        val (_, pCompiledStubBytes)   = compileV6(stubHashPinnedVaultScript(VerifierVarId.toInt), stubHashPinnedEnv(Blake2b256.hash(pFrozenAst)))
        assert(pStubBytes.length == 64 && Arrays.equals(pStubBytes, pCompiledStubBytes))
        assert(pAddr.length == 94)

        val (hTree, hBytes) = compileV6(StatelessSlhDsaHybridScript, hybridEnv(ge, pk, escH, mainnet))
        val hCompiledAst    = serializeStandaloneVerifier(hTree)
        val hFrozenAst      = instantiateHybridVerifierAst(sec1, pk, escH, mainnet)
        assert(hBytes.length == HybridInlineLength)
        assert(hFrozenAst.length == HybridAstLength)
        assert(Arrays.equals(hCompiledAst, hFrozenAst), s"Hybrid template mismatch i=$i mainnet=$mainnet")

        val (_, hStubBytes, _, hAddr) = buildHybridStubVault(ge, pk, escH, mainnet)
        val (_, hCompiledStubBytes)   = compileV6(stubHashPinnedVaultScript(VerifierVarId.toInt), stubHashPinnedEnv(Blake2b256.hash(hFrozenAst)))
        assert(hStubBytes.length == 64 && Arrays.equals(hStubBytes, hCompiledStubBytes))
        assert(hAddr.length == 94)
      }
    }

    // Fail-closed constructor guards (R1 & point-at-infinity)
    val infGe = CGroupElement(CryptoConstants.dlogGroup.identity)
    intercept[IllegalArgumentException](hybridEnv(infGe, hybridPrimaryKp.pkBytes, hybridEscapeColdPkHash, mainnet = true))
    intercept[IllegalArgumentException](hybridEnv(classicalGe, hybridPrimaryKp.pkBytes, Blake2b256.hash(hybridPrimaryKp.pkBytes), mainnet = true))
    intercept[IllegalArgumentException](instantiateHybridVerifierAst(new Array[Byte](33), hybridPrimaryKp.pkBytes, hybridEscapeColdPkHash, mainnet = true))
    intercept[IllegalArgumentException](instantiateHybridVerifierAst(classicalGe.getEncoded.toArray, hybridPrimaryKp.pkBytes, Blake2b256.hash(hybridPrimaryKp.pkBytes), mainnet = true))

    // EIP-0055 Section 7 Rule 2 new-funding (4..124) vs. legacy recovery (125..126) stub verifierVarId boundary
    val pMainAstHash = Blake2b256.hash(pMainAst)
    for (v <- Seq(4, 124)) {
      val (_, stubBytes, _) = buildStubTreeForAst(pMainAst, verifierVarId = v)
      val (_, compiledStub) = compileV6(stubHashPinnedVaultScript(verifierVarId = v), stubHashPinnedEnv(pMainAstHash))
      assert(stubBytes.length == 64 && Arrays.equals(stubBytes, compiledStub), s"Stub parity failed for new-funding varId=$v")
    }
    for (bad <- Seq(3, 125, 126, 127)) {
      intercept[IllegalArgumentException](stubHashPinnedVaultScript(verifierVarId = bad))
      intercept[IllegalArgumentException](buildStubTreeForAst(pMainAst, verifierVarId = bad))
    }
    for (legacy <- Seq(125, 126)) {
      val (_, stubBytes, _) = buildStubTreeForAst(pMainAst, verifierVarId = legacy, allowLegacyVerifierVarId = true)
      val (_, compiledStub) = compileV6(
        stubHashPinnedVaultScript(verifierVarId = legacy, allowLegacyVerifierVarId = true),
        stubHashPinnedEnv(pMainAstHash)
      )
      assert(stubBytes.length == 64 && Arrays.equals(stubBytes, compiledStub), s"Stub parity failed for legacy recovery varId=$legacy")
    }
    for (alwaysBad <- Seq(3, 127)) {
      intercept[IllegalArgumentException](stubHashPinnedVaultScript(verifierVarId = alwaysBad, allowLegacyVerifierVarId = true))
      intercept[IllegalArgumentException](buildStubTreeForAst(pMainAst, verifierVarId = alwaysBad, allowLegacyVerifierVarId = true))
    }
  }

  test("2. StatelessSlhDsaPureVault (EIP-0055 Scheme 2): stub/inline spend, 10-UTXO batch, R4-locked refresh & adversarial rejects") {
    val (stubTree, _, ast, _) = buildPureStubVault(primaryKp.pkBytes, mainnet = true)
    val (inlineTree, _)       = compileV6(StatelessSlhDsaPureScript, pureEnv(primaryKp.pkBytes, mainnet = true))

    val boxA    = makeBox(10 * ERG, stubTree, H - 10, "pure_A")
    val boxB    = makeBox(20 * ERG, stubTree, H - 5, "pure_B")
    val data1   = makeBox(1 * ERG, payTree, H - 20, "pure_data1")
    val data2   = makeBox(1 * ERG, payTree, H - 19, "pure_data2")
    val outs1   = Vector(new ErgoBoxCandidate(10 * ERG - 2000000L, payTree, H), feeOut)
    val dig1    = computeTxDigest(PureDomainMainnet, 0.toByte, boxA, Vector(boxA), Vector.empty, outs1)
    val sig1    = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(primaryKp, dig1)

    // Positive: stub spend (0 B Schnorr)
    val (okStub, costStub, _) = verifyTx(H, Vector(boxA), Vector.empty, outs1, Vector(extPure(sig1, ast)))
    assert(okStub, "Pure stub spend must succeed")
    assert(costStub < 130000L, s"Unexpectedly high script cost: $costStub")

    // Positive: inline spend
    val inlBox = makeBox(10 * ERG, inlineTree, H - 10, "pure_inline")
    val inlDig = computeTxDigest(PureDomainMainnet, 0.toByte, inlBox, Vector(inlBox), Vector.empty, outs1)
    val inlSig = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(primaryKp, inlDig)
    assert(verifyTx(H, Vector(inlBox), Vector.empty, outs1,
      Vector(ContextExtension(Map(0.toByte -> ByteConstant(0.toByte), 1.toByte -> ByteArrayConstant(inlSig)))))._1)

    // Positive: 10-UTXO batch consolidation using ONLY 1 SLH-DSA signature (0 B Schnorr across all 10 inputs!)
    val b10Ins  = (0 until 10).map(i => makeBox(1 * ERG, stubTree, H - 10 + (i % 4), s"pure_b10_$i")).toVector
    val b10Outs = Vector(new ErgoBoxCandidate(10 * ERG - 2000000L, payTree, H), feeOut)
    val b10Dig  = computeTxDigest(PureDomainMainnet, 0.toByte, b10Ins.head, b10Ins, Vector.empty, b10Outs)
    val b10Sig  = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(primaryKp, b10Dig)
    val b10Exts = extPure(b10Sig, ast) +: Vector.fill(9)(extDel(ast))
    val (okB10, costB10, _) = verifyTx(H, b10Ins, Vector.empty, b10Outs, b10Exts)
    assert(okB10, "10-UTXO Pure batch spend must succeed")
    assert(costB10 < 180000L, s"Unexpectedly high 10-UTXO batch cost: $costB10")

    // Positive: exact non-expired boundary 1,051,199 vs Negative: expired 1,051,200
    val ageOk0  = makeBox(10 * ERG, stubTree, H - StatelessSlhDsaVaults.ConsensusStoragePeriod + 1, "pure_age_ok")
    val ageBad0 = makeBox(10 * ERG, stubTree, H - StatelessSlhDsaVaults.ConsensusStoragePeriod, "pure_age_exp")
    val outs2   = Vector(new ErgoBoxCandidate(30 * ERG - 2000000L, payTree, H), feeOut)
    val digOk   = computeTxDigest(PureDomainMainnet, 0.toByte, ageOk0, Vector(ageOk0, boxB), Vector.empty, outs2)
    val sigOk   = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(primaryKp, digOk)
    assert(verifyTx(H, Vector(ageOk0, boxB), Vector.empty, outs2, Vector(extPure(sigOk, ast), extDel(ast)))._1)
    val digExp  = computeTxDigest(PureDomainMainnet, 0.toByte, ageBad0, Vector(ageBad0, boxB), Vector.empty, outs2)
    val sigExp  = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(primaryKp, digExp)
    assert(!verifyTx(H, Vector(ageBad0, boxB), Vector.empty, outs2, Vector(extPure(sigExp, ast), extDel(ast)))._1)

    // Positive: dataInput bound & Negative: dataInput tamper + section boundary shift
    val dDig = computeTxDigest(PureDomainMainnet, 0.toByte, boxA, Vector(boxA), Vector(data1), outs1)
    val dSig = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(primaryKp, dDig)
    assert(verifyTx(H, Vector(boxA), Vector(data1), outs1, Vector(extPure(dSig, ast)))._1)
    assert(!verifyTx(H, Vector(boxA), Vector(data2), outs1, Vector(extPure(dSig, ast)))._1)
    val shiftOuts = Vector(new ErgoBoxCandidate(11 * ERG - 2000000L, payTree, H), feeOut)
    assert(!verifyTx(H, Vector(boxA, data1), Vector.empty, shiftOuts, Vector(extPure(dSig, ast), ContextExtension.empty), Map(1 -> classicalKey))._1)

    // Negative: cross-network domain mismatch (testnet sig on mainnet box)
    val tDig = computeTxDigest(PureDomainTestnet, 0.toByte, boxA, Vector(boxA), Vector.empty, outs1)
    val tSig = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(primaryKp, tDig)
    assert(!verifyTx(H, Vector(boxA), Vector.empty, outs1, Vector(extPure(tSig, ast)))._1)

    // Negative: 1-bit flip in R, FORS, HT + output tamper + cross-box replay + truncated sig + valid TrueSigmaProp wrong stub AST
    for (flipOff <- Seq(0, 20, 3000)) {
      val bad = sig1.clone(); bad(flipOff) = (bad(flipOff) ^ 0x01).toByte
      assert(!verifyTx(H, Vector(boxA), Vector.empty, outs1, Vector(extPure(bad, ast)))._1)
    }
    assert(!verifyTx(H, Vector(boxA), Vector.empty, Vector(new ErgoBoxCandidate(10 * ERG - 2000000L, attackerTree, H), feeOut), Vector(extPure(sig1, ast)))._1)
    assert(!verifyTx(H, Vector(boxB), Vector.empty, Vector(new ErgoBoxCandidate(20 * ERG - 2000000L, payTree, H), feeOut), Vector(extPure(sig1, ast)))._1)
    assert(!verifyTx(H, Vector(boxA), Vector.empty, outs1, Vector(extPure(Arrays.copyOf(sig1, 7855), ast)))._1)
    val validTrueAst = serializeStandaloneVerifier(compileV6("{ sigmaProp(true) }")._1)
    assert(!verifyTx(H, Vector(boxA), Vector.empty, outs1, Vector(extPure(sig1, validTrueAst)))._1)

    // Negative (theft-critical): Mode 2 foreign INPUTS(0) (validly signed P2PK box at INPUTS(0) trying to drain Pure vault at INPUTS(1))
    val foreignBox0 = makeBox(1 * ERG, payTree, H - 5, "pure_foreign_in0")
    val foreignOuts = Vector(new ErgoBoxCandidate(11 * ERG - 2000000L, attackerTree, H), feeOut)
    assert(
      !verifyTx(H, Vector(foreignBox0, boxA), Vector.empty, foreignOuts,
        Vector(ContextExtension.empty, extDel(ast)), Map(0 -> classicalKey))._1,
      "Mode 2 MUST reject a foreign-script INPUTS(0)"
    )

    // Positive & Negative: Mode 3 solo 3-yr rent refresh (clean ok + individual negative tests for EVERY guard rule)
    val old3yr   = makeBox(10 * ERG, stubTree, H - StatelessSlhDsaVaults.DefaultStorageRentAge, "pure_old3yr", Seq(userTok -> 9L))
    val earlyBox = makeBox(10 * ERG, stubTree, H - StatelessSlhDsaVaults.DefaultStorageRentAge + 1, "pure_early", Seq(userTok -> 9L))
    val refClean = new ErgoBoxCandidate(10 * ERG - 2000000L, stubTree, H, old3yr.additionalTokens, Map.empty)
    assert(verifyTx(H, Vector(old3yr), Vector.empty, Vector(refClean, feeOut), Vector(extRef(ast)))._1)
    // 1) Too early (< 788,400 blocks)
    assert(!verifyTx(H, Vector(earlyBox), Vector.empty, Vector(refClean, feeOut), Vector(extRef(ast)))._1)
    // 2) Non-canonical miner fee output
    assert(!verifyTx(H, Vector(old3yr), Vector.empty, Vector(refClean, new ErgoBoxCandidate(2000000L, attackerTree, H)), Vector(extRef(ast)))._1)
    // 3) Fee output minting/carrying tokens
    val mintFee = new ErgoBoxCandidate(2000000L, CanonicalMinerFeeErgoTree, H, Colls.fromItems((Digest32Coll @@ old3yr.id.toColl, 1L)), Map.empty)
    assert(!verifyTx(H, Vector(old3yr), Vector.empty, Vector(refClean, mintFee), Vector(extRef(ast)))._1)
    // 4) Single-fault multi-input Mode 3 co-spend (all value/script/token/fee/size/R4 checks on old3yr pass; ONLY INPUTS.size == 1 fails)
    val extraFee2In = new ErgoBoxCandidate(20 * ERG + 2000000L, CanonicalMinerFeeErgoTree, H)
    assert(!verifyTx(H, Vector(old3yr, boxB), Vector.empty, Vector(refClean, extraFee2In),
      Vector(extRef(ast), extDel(ast)))._1)
    // 5) Single-fault R4 Int & Byte stuffing across the 2^28 VLQ value boundary:
    //    value shrinks 1 B (5 B -> 4 B VLQ) while R4 adds 2 B => net +1 B (passes size cap; ONLY succ.R4[Int].isEmpty fails!)
    val vlqOld      = makeBox((1L << 28) + 1000000L, stubTree, H - StatelessSlhDsaVaults.DefaultStorageRentAge, "pure_vlq_old", Seq(userTok -> 9L))
    val vlqRefClean = new ErgoBoxCandidate((1L << 28) - 1000000L, stubTree, H, vlqOld.additionalTokens, Map.empty)
    val vlqRefIntR4 = new ErgoBoxCandidate((1L << 28) - 1000000L, stubTree, H, vlqOld.additionalTokens, Map(R4 -> IntConstant(1)))
    val vlqRefBytR4 = new ErgoBoxCandidate((1L << 28) - 1000000L, stubTree, H, vlqOld.additionalTokens, Map(R4 -> ByteConstant(0.toByte)))
    assert(vlqRefClean.bytesWithNoRef.length == vlqOld.bytesWithNoRef.length - 1)
    assert(vlqRefIntR4.bytesWithNoRef.length == vlqOld.bytesWithNoRef.length + 1)
    assert(vlqRefBytR4.bytesWithNoRef.length == vlqOld.bytesWithNoRef.length + 1)
    assert(verifyTx(H, Vector(vlqOld), Vector.empty, Vector(vlqRefClean, feeOut), Vector(extRef(ast)))._1)
    assert(!verifyTx(H, Vector(vlqOld), Vector.empty, Vector(vlqRefIntR4, feeOut), Vector(extRef(ast)))._1)
    assert(!verifyTx(H, Vector(vlqOld), Vector.empty, Vector(vlqRefBytR4, feeOut), Vector(extRef(ast)))._1)
    // 6) Theft-critical: wrong successor script
    val refWrongScript = new ErgoBoxCandidate(10 * ERG - 2000000L, attackerTree, H, old3yr.additionalTokens, Map.empty)
    assert(!verifyTx(H, Vector(old3yr), Vector.empty, Vector(refWrongScript, feeOut), Vector(extRef(ast)))._1)
    // 7) Theft-critical: token theft / mismatch (missing or reduced token count)
    val refStolenTok = new ErgoBoxCandidate(10 * ERG - 2000000L, stubTree, H, Colls.fromItems((Digest32Coll @@ userTok.toColl, 8L)), Map.empty)
    assert(!verifyTx(H, Vector(old3yr), Vector.empty, Vector(refStolenTok, feeOut), Vector(extRef(ast)))._1)
    // 8) Stale creationHeight (< HEIGHT - 5)
    val refStaleH = new ErgoBoxCandidate(10 * ERG - 2000000L, stubTree, H - 6, old3yr.additionalTokens, Map.empty)
    assert(!verifyTx(H, Vector(old3yr), Vector.empty, Vector(refStaleH, feeOut), Vector(extRef(ast)))._1)
    // 9) Excess fee (> 0.002 ERG)
    val refExcessFee = new ErgoBoxCandidate(10 * ERG - 2000001L, stubTree, H, old3yr.additionalTokens, Map.empty)
    assert(!verifyTx(H, Vector(old3yr), Vector.empty, Vector(refExcessFee, new ErgoBoxCandidate(2000001L, CanonicalMinerFeeErgoTree, H)), Vector(extRef(ast)))._1)
    // 10) Value floor (< 2,000,000 nanoERG)
    val smallOld = makeBox(2500000L, stubTree, H - StatelessSlhDsaVaults.DefaultStorageRentAge, "pure_small_old")
    val refBelowFloor = new ErgoBoxCandidate(1500000L, stubTree, H)
    assert(!verifyTx(H, Vector(smallOld), Vector.empty, Vector(refBelowFloor, new ErgoBoxCandidate(1000000L, CanonicalMinerFeeErgoTree, H)), Vector(extRef(ast)))._1)
    // 11) Excess successor value (> SELF.value)
    val refGrowVal = new ErgoBoxCandidate(10 * ERG + 1L, stubTree, H, old3yr.additionalTokens, Map.empty)
    assert(!verifyTx(H, Vector(old3yr), Vector.empty, Vector(refGrowVal), Vector(extRef(ast)))._1)
    // 12) Serialized size bloat (> SELF.bytesWithoutRef.size + 1) with empty R4 (1-byte VLQ height 10 -> 3-byte VLQ height 2,000,000 = +2 B)
    val tinyHeightOld = makeBox(10 * ERG, stubTree, 10, "pure_tiny_h", Seq(userTok -> 9L))
    val refPlus2B     = new ErgoBoxCandidate(10 * ERG, stubTree, H, tinyHeightOld.additionalTokens, Map.empty)
    assert(refPlus2B.bytesWithNoRef.length == tinyHeightOld.bytesWithNoRef.length + 2)
    assert(!verifyTx(H, Vector(tinyHeightOld), Vector.empty, Vector(refPlus2B), Vector(extRef(ast)))._1)
    // 13) OUTPUTS.size == 3
    val refSplit = new ErgoBoxCandidate(10 * ERG - 2000000L, stubTree, H, old3yr.additionalTokens, Map.empty)
    assert(!verifyTx(H, Vector(old3yr), Vector.empty, Vector(refSplit, feeOut, new ErgoBoxCandidate(1000000L, attackerTree, H)), Vector(extRef(ast)))._1)
  }

  test("3. StatelessSlhDsaHybridVault (Separate-Cold-Escape Scheme 101): Mode 0 Hybrid, Mode 1 Cold Escape, M1 txId malleability & rejects") {
    val (stubTree, _, ast, _) = buildHybridStubVault(classicalGe, hybridPrimaryKp.pkBytes, hybridEscapeColdPkHash, mainnet = true)
    val boxA = makeBox(10 * ERG, stubTree, H - 10, "hyb_A")
    val boxB = makeBox(20 * ERG, stubTree, H - 5, "hyb_B")
    val outs = Vector(new ErgoBoxCandidate(10 * ERG - 2000000L, payTree, H), feeOut)

    // Mode 0: Normal Dual-Signature Hybrid (`ProveDlog(classicalPk) && SLH-DSA(scheme101PrimaryPqPk)`), escapeColdPk never revealed
    val d0 = computeTxDigest(HybridDomainMainnet, 0.toByte, boxA, Vector(boxA), Vector.empty, outs)
    val s0 = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(hybridPrimaryKp, d0)
    assert(verifyTx(H, Vector(boxA), Vector.empty, outs, Vector(extHyb(s0, ast)), Map(0 -> classicalKey))._1)

    // Mode 0 negatives: missing Schnorr, wrong Schnorr, Q-Day valid Schnorr + bitflipped SLH-DSA
    assert(!verifyTx(H, Vector(boxA), Vector.empty, outs, Vector(extHyb(s0, ast)), Map.empty)._1)
    assert(!verifyTx(H, Vector(boxA), Vector.empty, outs, Vector(extHyb(s0, ast)), Map(0 -> wrongKey))._1)
    val s0Flip = s0.clone(); s0Flip(4000) = (s0Flip(4000) ^ 0x01).toByte
    assert(!verifyTx(H, Vector(boxA), Vector.empty, outs, Vector(extHyb(s0Flip, ast)), Map(0 -> classicalKey))._1)

    // Mode 1: Hidden Q-Day Escape from INDEPENDENT cold mnemonic (Rule B scheme=101, use=1; 0 B Schnorr!)
    val d1 = computeTxDigest(HybridDomainMainnet, 1.toByte, boxA, Vector(boxA), Vector.empty, outs)
    val s1 = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(hybridEscapeColdKp, d1)
    val (okEsc, _, baseTxId) = verifyTx(H, Vector(boxA), Vector.empty, outs, Vector(extEsc(s1, hybridEscapeColdKp.pkBytes, ast)), Map.empty)
    assert(okEsc)

    // M1 (R3 explicit malleability demonstration): adding unused var(99) alters txId while remaining valid
    val malExt = ContextExtension(Map(
      0.toByte -> ByteConstant(1.toByte),
      1.toByte -> ByteArrayConstant(s1),
      2.toByte -> ByteArrayConstant(hybridEscapeColdKp.pkBytes),
      VerifierVarId -> ByteArrayConstant(ast),
      99.toByte -> ByteConstant(42.toByte)
    ))
    val (okMal, _, malTxId) = verifyTx(H, Vector(boxA), Vector.empty, outs, Vector(malExt), Map.empty)
    assert(okMal && malTxId != baseTxId, "M1 must demonstrate Mode 1 txId malleability under unused ContextExtension var")

    // Mode 1 negatives: wrong attacker preimage, substituting hybridPrimaryKp, mode confusion, missing var(2)
    val attSig = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(attackerKp, d1)
    assert(!verifyTx(H, Vector(boxA), Vector.empty, outs, Vector(extEsc(attSig, attackerKp.pkBytes, ast)))._1)
    val primAsEsc = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(hybridPrimaryKp, d1)
    assert(!verifyTx(H, Vector(boxA), Vector.empty, outs, Vector(extEsc(primAsEsc, hybridPrimaryKp.pkBytes, ast)))._1)
    assert(!verifyTx(H, Vector(boxA), Vector.empty, outs, Vector(extEsc(s0, hybridEscapeColdKp.pkBytes, ast)))._1)
    assert(!verifyTx(H, Vector(boxA), Vector.empty, outs, Vector(ContextExtension(Map(0.toByte -> ByteConstant(1.toByte), 1.toByte -> ByteArrayConstant(s1), VerifierVarId -> ByteArrayConstant(ast)))))._1)

    // Mode 2: 5-UTXO Cold Escape batch sweep (0 B Schnorr across all 5 inputs!) + self-delegation & foreign INPUTS(0) rejects
    val hBatchIns = (0 until 5).map(i => makeBox(4 * ERG, stubTree, H - 10 + i, s"hyb_b5_$i")).toVector
    val bOuts = Vector(new ErgoBoxCandidate(20 * ERG - 2000000L, payTree, H), feeOut)
    val dB    = computeTxDigest(HybridDomainMainnet, 1.toByte, hBatchIns.head, hBatchIns, Vector.empty, bOuts)
    val sB    = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(hybridEscapeColdKp, dB)
    val bExts = extEsc(sB, hybridEscapeColdKp.pkBytes, ast) +: Vector.fill(4)(extDel(ast))
    assert(verifyTx(H, hBatchIns, Vector.empty, bOuts, bExts)._1)
    assert(!verifyTx(H, Vector(boxA, boxB), Vector.empty, Vector(new ErgoBoxCandidate(30 * ERG - 2000000L, payTree, H), feeOut), Vector(extDel(ast), extDel(ast)))._1)
    val foreignIn0 = makeBox(1 * ERG, payTree, H - 5, "hyb_foreign_in0")
    assert(
      !verifyTx(H, Vector(foreignIn0, boxA), Vector.empty, Vector(new ErgoBoxCandidate(11 * ERG - 2000000L, attackerTree, H), feeOut),
        Vector(ContextExtension.empty, extDel(ast)), Map(0 -> classicalKey))._1,
      "Hybrid Mode 2 MUST reject a foreign-script INPUTS(0)"
    )

    // Mode 3: Hybrid solo 3-yr rent refresh (clean accept + single-fault VLQ-boundary R4 Int/Byte rejects + wrong successor script)
    val hybVlqOld   = makeBox((1L << 28) + 1000000L, stubTree, H - StatelessSlhDsaVaults.DefaultStorageRentAge, "hyb_vlq_old", Seq(userTok -> 5L))
    val hybRefOk    = new ErgoBoxCandidate((1L << 28) - 1000000L, stubTree, H, hybVlqOld.additionalTokens, Map.empty)
    val hybRefIntR4 = new ErgoBoxCandidate((1L << 28) - 1000000L, stubTree, H, hybVlqOld.additionalTokens, Map(R4 -> IntConstant(1)))
    val hybRefBytR4 = new ErgoBoxCandidate((1L << 28) - 1000000L, stubTree, H, hybVlqOld.additionalTokens, Map(R4 -> ByteConstant(0.toByte)))
    assert(hybRefIntR4.bytesWithNoRef.length == hybVlqOld.bytesWithNoRef.length + 1)
    assert(hybRefBytR4.bytesWithNoRef.length == hybVlqOld.bytesWithNoRef.length + 1)
    assert(verifyTx(H, Vector(hybVlqOld), Vector.empty, Vector(hybRefOk, feeOut), Vector(extRef(ast)))._1)
    assert(!verifyTx(H, Vector(hybVlqOld), Vector.empty, Vector(hybRefIntR4, feeOut), Vector(extRef(ast)))._1)
    assert(!verifyTx(H, Vector(hybVlqOld), Vector.empty, Vector(hybRefBytR4, feeOut), Vector(extRef(ast)))._1)
    assert(!verifyTx(H, Vector(hybVlqOld), Vector.empty, Vector(new ErgoBoxCandidate((1L << 28) - 1000000L, attackerTree, H, hybVlqOld.additionalTokens, Map.empty), feeOut), Vector(extRef(ast)))._1)
  }

  test("4. Official NIST FIPS 205 ACVP (c719d09b) pure vectors verify directly inside SigmaPropVerifier") {
    val stream = getClass.getResourceAsStream("/nist-acvp-slhdsa-pure-subset.json")
    assert(stream != null, "Missing /nist-acvp-slhdsa-pure-subset.json test resource")
    val raw = try Source.fromInputStream(stream, StandardCharsets.UTF_8.name()).mkString finally stream.close()
    assert(raw.contains("c719d09ba78c58c8a2083f0967c23fafb2e088bc"))

    val caseRe = """"tcId"\s*:\s*(\d+),\s*"pk"\s*:\s*"([0-9A-Fa-f]+)",\s*"message"\s*:\s*"([0-9A-Fa-f]*)",\s*"context"\s*:\s*"([0-9A-Fa-f]*)",\s*"signature"\s*:\s*"([0-9A-Fa-f]+)",\s*"testPassed"\s*:\s*(true|false)""".r
    val cases = caseRe.findAllMatchIn(raw).toVector
    assert(cases.size == 4, s"Expected 4 pinned NIST ACVP cases, parsed ${cases.size}")

    val (acvpTree, _) = compileV6(TestOnlyAcvpVerifierScript, baseCryptoEnv)
    val acvpBox       = makeBox(10 * ERG, acvpTree, H - 10, "acvp_spec_box")
    val acvpOuts      = Vector(new ErgoBoxCandidate(10 * ERG - 2000000L, payTree, H), feeOut)

    var passedEmptyCtx = 0
    var failedEmptyCtx = 0
    var rejectedNonEmptyCtx = 0
    cases.foreach { m =>
      val tcId = m.group(1).toInt
      val pk   = Base16.decode(m.group(2)).get
      val msg  = if (m.group(3).isEmpty) Array.emptyByteArray else Base16.decode(m.group(3)).get
      val ctx  = if (m.group(4).isEmpty) Array.emptyByteArray else Base16.decode(m.group(4)).get
      val sig  = Base16.decode(m.group(5)).get
      val tp   = m.group(6).toBoolean
      val expectOnChain = tp && ctx.isEmpty
      val ext = ContextExtension(Map(
        0.toByte -> ByteArrayConstant(pk),
        1.toByte -> ByteArrayConstant(sig),
        2.toByte -> ByteArrayConstant(msg)
      ))
      val (ok, cost, _) = verifyTx(H, Vector(acvpBox), Vector.empty, acvpOuts, Vector(ext))
      assert(ok == expectOnChain, s"NIST ACVP tcId=$tcId (ctxLen=${ctx.length}, testPassed=$tp) expected $expectOnChain, got $ok")
      if (ctx.isEmpty && tp) {
        passedEmptyCtx += 1
        assert(cost > 0L && cost < 120000L, s"Unexpected ACVP script cost for tcId=$tcId: $cost")
      } else if (ctx.isEmpty) {
        failedEmptyCtx += 1
      } else {
        rejectedNonEmptyCtx += 1
      }
    }
    assert(passedEmptyCtx == 2 && failedEmptyCtx == 1 && rejectedNonEmptyCtx == 1)
  }

  test("5. Multi-token concurrent deposits, Mode 2 consolidation, split change, Mode 3 token refresh & ergo#2251 box-size boundary") {
    val (stubTree, _, ast, _) = buildPureStubVault(primaryKp.pkBytes, mainnet = true)
    val tokA = Blake2b256.hash("l1-dest-tok-A".getBytes(StandardCharsets.US_ASCII))
    val tokB = Blake2b256.hash("l1-dest-tok-B".getBytes(StandardCharsets.US_ASCII))
    val tokC = Blake2b256.hash("l1-dest-tok-C".getBytes(StandardCharsets.US_ASCII))

    // Three concurrent deposits carrying overlapping and distinct tokens arrive independently at the same 64 B Pure stub address
    val dep0 = makeBox(3 * ERG, stubTree, H - 4, "mt_dep0", Seq(tokA -> 100L, tokB -> 50L))
    val dep1 = makeBox(4 * ERG, stubTree, H - 10, "mt_dep1", Seq(tokA -> 25L, tokC -> 7L))
    val dep2 = makeBox(5 * ERG, stubTree, H - 20, "mt_dep2", Seq(tokB -> 30L))

    // Mode 2 consolidation + token-preserving payment + multi-token change back to the same Pure stub address (1 SLH-DSA sig)
    val payOut = new ErgoBoxCandidate(
      2 * ERG,
      payTree,
      H,
      Colls.fromItems((Digest32Coll @@ tokA.toColl, 40L), (Digest32Coll @@ tokB.toColl, 10L)),
      Map.empty
    )
    val changeOut = new ErgoBoxCandidate(
      10 * ERG - 2000000L,
      stubTree,
      H,
      Colls.fromItems((Digest32Coll @@ tokA.toColl, 85L), (Digest32Coll @@ tokB.toColl, 70L), (Digest32Coll @@ tokC.toColl, 7L)),
      Map.empty
    )
    val mtIns  = Vector(dep0, dep1, dep2) // Youngest box at INPUTS(0)
    val mtOuts = Vector(payOut, changeOut, feeOut)
    val mtDig  = computeTxDigest(PureDomainMainnet, 0.toByte, dep0, mtIns, Vector.empty, mtOuts)
    val mtSig  = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(primaryKp, mtDig)
    val mtExts = Vector(extPure(mtSig, ast), extDel(ast), extDel(ast))
    val (mtOk, mtCost, _) = verifyTx(H, mtIns, Vector.empty, mtOuts, mtExts)
    assert(mtOk, "Multi-token 3-UTXO Pure consolidation + split change must succeed with 1 SLH-DSA sig")
    assert(mtCost < 150000L, s"Unexpected multi-token batch cost: $mtCost")

    // Mode 3 solo 3-yr rent refresh preserving all 3 tokens
    val agedMt = makeBox(
      10 * ERG,
      stubTree,
      H - StatelessSlhDsaVaults.DefaultStorageRentAge,
      "mt_aged",
      Seq(tokA -> 85L, tokB -> 70L, tokC -> 7L)
    )
    val agedRef = new ErgoBoxCandidate(10 * ERG - 2000000L, stubTree, H, agedMt.additionalTokens, Map.empty)
    assert(verifyTx(H, Vector(agedMt), Vector.empty, Vector(agedRef, feeOut), Vector(extRef(ast)))._1)

    // Pin exact serialized ErgoBox sizes vs ergo#2251 32-bit storage-rent imul overflow limits (1,717 B @ 1.25M, 858 B @ 2.5M)
    def fullBoxBytes(tokCount: Int, amt: Long): Int = {
      val toks = (0 until tokCount).map(i => (Blake2b256.hash(s"rent-tok-$i".getBytes(StandardCharsets.US_ASCII)), amt))
      val b    = makeBox(10 * ERG, stubTree, H, s"rent_box_${tokCount}_$amt", toks)
      val w    = sigma.serialization.SigmaSerializer.startWriter()
      ErgoBox.sigmaSerializer.serialize(b, w)
      w.toBytes.length
    }
    assert(fullBoxBytes(0, 1L) == 107, "Empty 64 B Pure stub box must be 107 B")
    // With 1-byte VLQ amounts (e.g. NFTs, 33 B/token): 48 tokens = 1,691 B <= 1,717 B; 49 tokens = 1,724 B > 1,717 B
    assert(fullBoxBytes(48, 1L) == 1_691 && fullBoxBytes(48, 1L) <= Layer1BreakGlassModel.IntMaxSafeRentBytesAt1250k)
    assert(fullBoxBytes(49, 1L) == 1_724 && fullBoxBytes(49, 1L) > Layer1BreakGlassModel.IntMaxSafeRentBytesAt1250k)
    // With 2-byte VLQ amounts (1,000 units, 34 B/token): 47 tokens = 1,705 B <= 1,717 B; 48 tokens = 1,739 B > 1,717 B
    assert(fullBoxBytes(47, 1000L) == 1_705 && fullBoxBytes(47, 1000L) <= Layer1BreakGlassModel.IntMaxSafeRentBytesAt1250k)
    assert(fullBoxBytes(48, 1000L) == 1_739 && fullBoxBytes(48, 1000L) > Layer1BreakGlassModel.IntMaxSafeRentBytesAt1250k)
    // At 2,500,000 nanoERG/B governance max (858 B limit): 22 tokens (2-byte amt) = 855 B <= 858 B; 23 = 889 B > 858 B
    assert(fullBoxBytes(22, 1000L) == 855 && fullBoxBytes(22, 1000L) <= Layer1BreakGlassModel.IntMaxSafeRentBytesAt2500k)
    assert(fullBoxBytes(23, 1000L) == 889 && fullBoxBytes(23, 1000L) > Layer1BreakGlassModel.IntMaxSafeRentBytesAt2500k)
  }

  test("6. SlhDsaSpendVectors.verifyJsBundle verifies verbatim external proofBytes, asserts expectedTxId, and rejects tampered or ambiguous bundles") {
    val (hybStubTree, hybStubBytes, hybAst, _) = buildHybridStubVault(classicalGe, hybridPrimaryKp.pkBytes, hybridEscapeColdPkHash, mainnet = true)
    val box0 = makeBox(10 * ERG, hybStubTree, H - 10, "ext_proof_hyb_0")
    val box1 = makeBox(15 * ERG, hybStubTree, H - 5, "ext_proof_hyb_1")
    val payOut = new ErgoBoxCandidate(25 * ERG - 2000000L, payTree, H)
    val ins = Vector(box0, box1)
    val outs = Vector(payOut, feeOut)

    val dig = computeTxDigest(HybridDomainMainnet, 0.toByte, box0, ins, Vector.empty, outs)
    val sig = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(hybridPrimaryKp, dig)
    val exts = Vector(extHyb(sig, hybAst), extDel(hybAst))

    val (utxMsg, txId, proof0Hex) = VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val utx = new UnsignedErgoLikeTransaction(
        ins.zip(exts).map { case (b, e) => new UnsignedInput(b.id, e) },
        IndexedSeq.empty,
        outs
      )
      val p0 = dlogProof(classicalKey, utx.messageToSign)
      val stx = utx.toSigned(IndexedSeq(ProverResult(p0, exts(0)), ProverResult(Array.emptyByteArray, exts(1))))
      (utx.messageToSign, stx.id, Base16.encode(p0))
    }
    assert(utxMsg.nonEmpty && proof0Hex.length == 112) // 56 B Schnorr proof

    def serValHex(v: EvaluatedValue[SType]): String = {
      val w = sigma.serialization.SigmaSerializer.startWriter()
      VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
        sigma.serialization.ValueSerializer.serialize(v, w)
      }
      Base16.encode(w.toBytes)
    }

    def extJson(e: ContextExtension): String =
      e.values.toSeq.sortBy(_._1).map { case (k, v) => s""""$k":"${serValHex(v)}"""" }.mkString("{", ",", "}")

    def boxJson(b: ErgoBox): String =
      s"""{"boxId":"${Base16.encode(b.id)}","transactionId":"${b.transactionId}","index":${b.index},"value":"${b.value}","ergoTree":"${Base16.encode(b.ergoTree.bytes)}","creationHeight":${b.creationHeight},"assets":[],"additionalRegisters":{}}"""

    def outJson(c: ErgoBoxCandidate): String =
      s"""{"value":"${c.value}","ergoTree":"${Base16.encode(c.ergoTree.bytes)}","creationHeight":${c.creationHeight},"assets":[],"additionalRegisters":{}}"""

    def renderBundle(
        p0FieldJson: String,
        expectedValid: Boolean,
        coSign0: Boolean,
        expectedTxIdField: Option[String],
        txIdField: Option[String]
    ): String = {
      val expField = expectedTxIdField.map(v => s""""expectedTxId": $v,""").getOrElse("")
      val txIdLine = txIdField.map(v => s""""id": $v,""").getOrElse("")
      s"""{
         |  "cases": [
         |    {
         |      "id": "external-hybrid-mode0-batch",
         |      "height": $H,
         |      "expectedValid": $expectedValid,
         |      "coSignClassicalInput0": $coSign0,
         |      $expField
         |      "domainTagAscii": "ergo-slhdsa-hybrid-vault/v1/mainnet",
         |      "mode": 0,
         |      "txDigestHex": "${Base16.encode(dig)}",
         |      "inputBoxes": [${boxJson(box0)}, ${boxJson(box1)}],
         |      "dataInputBoxes": [],
         |      "tx": {
         |        $txIdLine
         |        "inputs": [
         |          {"boxId": "${Base16.encode(box0.id)}", "spendingProof": {"proofBytes": $p0FieldJson, "extension": ${extJson(exts(0))}}},
         |          {"boxId": "${Base16.encode(box1.id)}", "spendingProof": {"proofBytes": "", "extension": ${extJson(exts(1))}}}
         |        ],
         |        "dataInputs": [],
         |        "outputs": [${outJson(payOut)}, ${outJson(feeOut)}]
         |      }
         |    }
         |  ]
         |}""".stripMargin
    }

    def withBundleFile(content: String)(fn: String => Unit): Unit = {
      val tmp = java.nio.file.Files.createTempFile("slhdsa-ext-proof-", ".json")
      try {
        java.nio.file.Files.writeString(tmp, content, StandardCharsets.UTF_8)
        fn(tmp.toAbsolutePath.toString)
      } finally {
        java.nio.file.Files.deleteIfExists(tmp)
      }
    }

    // 1. Positive: valid verbatim external 56 B Schnorr proof + Mode 2 batch + exact txId match
    withBundleFile(renderBundle(s""""$proof0Hex"""", expectedValid = true, coSign0 = false, Some(s""""$txId""""), Some(s""""$txId""""))) { p =>
      SlhDsaSpendVectors.verifyJsBundle(p)
    }

    // 2. Negative: 1-bit flip in external Schnorr proofBytes -> rejected (expectedValid=false passes; expectedValid=true throws)
    val badBytes = Base16.decode(proof0Hex).get
    badBytes(0) = (badBytes(0) ^ 0x01).toByte
    val badHex = Base16.encode(badBytes)
    withBundleFile(renderBundle(s""""$badHex"""", expectedValid = false, coSign0 = false, Some(s""""$txId""""), Some(s""""$txId""""))) { p =>
      SlhDsaSpendVectors.verifyJsBundle(p)
    }
    withBundleFile(renderBundle(s""""$badHex"""", expectedValid = true, coSign0 = false, Some(s""""$txId""""), Some(s""""$txId""""))) { p =>
      val ex = intercept[IllegalArgumentException](SlhDsaSpendVectors.verifyJsBundle(p))
      assert(ex.getMessage.contains("Expected SigmaPropVerifier=true, got false"))
    }

    // 3. Negative: mismatched expectedTxId, empty expectedTxId shadowing wrong tx.id, null expectedTxId with wrong tx.id, or unbound external-proof txId -> all fail closed
    val wrongTxId = "00" * 32
    withBundleFile(renderBundle(s""""$proof0Hex"""", expectedValid = true, coSign0 = false, Some(s""""$wrongTxId""""), Some(s""""$txId""""))) { p =>
      val ex = intercept[IllegalArgumentException](SlhDsaSpendVectors.verifyJsBundle(p))
      assert(ex.getMessage.contains("expectedTxId mismatch"))
    }
    withBundleFile(renderBundle(s""""$proof0Hex"""", expectedValid = true, coSign0 = false, Some("\"\""), Some(s""""$wrongTxId""""))) { p =>
      val ex = intercept[IllegalArgumentException](SlhDsaSpendVectors.verifyJsBundle(p))
      assert(ex.getMessage.contains("expectedTxId must be a non-empty hex string"))
    }
    withBundleFile(renderBundle(s""""$proof0Hex"""", expectedValid = true, coSign0 = false, Some("null"), Some(s""""$wrongTxId""""))) { p =>
      val ex = intercept[IllegalArgumentException](SlhDsaSpendVectors.verifyJsBundle(p))
      assert(ex.getMessage.contains("tx.id mismatch"))
    }
    withBundleFile(renderBundle(s""""$proof0Hex"""", expectedValid = true, coSign0 = false, None, None)) { p =>
      val ex = intercept[IllegalArgumentException](SlhDsaSpendVectors.verifyJsBundle(p))
      assert(ex.getMessage.contains("External-proof bundle must bind expectedTxId or tx.id"))
    }

    // 4. Negative: absent proofBytes on input 0 with expectedValid=true, and malformed non-string proofBytes -> fail closed
    withBundleFile(renderBundle("\"\"", expectedValid = true, coSign0 = false, Some(s""""$txId""""), None)) { p =>
      val ex = intercept[IllegalArgumentException](SlhDsaSpendVectors.verifyJsBundle(p))
      assert(ex.getMessage.contains("Expected SigmaPropVerifier=true, got false"))
    }
    withBundleFile(renderBundle("12345", expectedValid = true, coSign0 = false, Some(s""""$txId""""), None)) { p =>
      val ex = intercept[IllegalArgumentException](SlhDsaSpendVectors.verifyJsBundle(p))
      assert(ex.getMessage.contains("proofBytes must be a hex string"))
    }

    // 5. Negative: ambiguous coSignClassicalInput0=true combined with non-empty external proofBytes on input 0 -> fail closed
    withBundleFile(renderBundle(s""""$proof0Hex"""", expectedValid = true, coSign0 = true, Some(s""""$txId""""), Some(s""""$txId""""))) { p =>
      val ex = intercept[IllegalArgumentException](SlhDsaSpendVectors.verifyJsBundle(p))
      assert(ex.getMessage.contains("Cannot set both coSignClassicalInput0=true and external proofBytes on input 0"))
    }

    // 6. Real third-party interop: replay committed unmodified upstream sigma-rust (develop@e8689340) signed bundle verbatim
    val upstreamBundle = java.nio.file.Paths.get("docs", "upstream-sigma-rust-hybrid-cosign-bundle-v1.json")
    assert(java.nio.file.Files.exists(upstreamBundle), s"Missing committed upstream sigma-rust bundle: $upstreamBundle")
    SlhDsaSpendVectors.verifyJsBundle(upstreamBundle.toString)
  }

  test("7. Third-party R4..R9 on a vault input never bricks it: Mode 0, Mode 2 (anchor & delegated) and Mode 3 strip to empty registers") {
    val (stubTree, _, ast, _) = buildPureStubVault(primaryKp.pkBytes, mainnet = true)
    val strangerRegs: Map[NonMandatoryRegisterId, EvaluatedValue[SType]] = Map(
      R4 -> IntConstant(1),
      R5 -> LongConstant(2L),
      R6 -> ByteArrayConstant("third-party-blob".getBytes(StandardCharsets.US_ASCII)),
      R7 -> BooleanConstant(true),
      R8 -> ByteConstant(0.toByte),
      R9 -> IntConstant(3)
    )
    def regBox(value: Long, tree: ErgoTree, created: Int, label: String, tokens: Seq[(Array[Byte], Long)] = Seq.empty): ErgoBox = {
      val assets = Colls.fromItems(tokens.map { case (id, amt) => (Digest32Coll @@ id.toColl, amt) }: _*)
      new ErgoBoxCandidate(value, tree, created, assets, strangerRegs)
        .toBox(bytesToId(Blake2b256.hash(label.getBytes(StandardCharsets.US_ASCII))), 0.toShort)
    }

    // Mode 0: solo spend of a register-stuffed Pure box
    val stuffed = regBox(10 * ERG, stubTree, H - 10, "reg_pure_m0", Seq(userTok -> 5L))
    assert(stuffed.additionalRegisters.size == 6)
    val outs0 = Vector(new ErgoBoxCandidate(10 * ERG - 2000000L, payTree, H, stuffed.additionalTokens, Map.empty), feeOut)
    val dig0  = computeTxDigest(PureDomainMainnet, 0.toByte, stuffed, Vector(stuffed), Vector.empty, outs0)
    val sig0  = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(primaryKp, dig0)
    assert(verifyTx(H, Vector(stuffed), Vector.empty, outs0, Vector(extPure(sig0, ast)))._1, "Mode 0 must spend a box carrying R4..R9")

    // Mode 2: register-stuffed box as delegated input AND as INPUTS(0) anchor
    val clean    = makeBox(5 * ERG, stubTree, H - 4, "reg_pure_clean")
    val stuffed2 = regBox(7 * ERG, stubTree, H - 6, "reg_pure_m2")
    val outs2    = Vector(new ErgoBoxCandidate(12 * ERG - 2000000L, payTree, H), feeOut)
    val digDel   = computeTxDigest(PureDomainMainnet, 0.toByte, clean, Vector(clean, stuffed2), Vector.empty, outs2)
    val sigDel   = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(primaryKp, digDel)
    assert(verifyTx(H, Vector(clean, stuffed2), Vector.empty, outs2, Vector(extPure(sigDel, ast), extDel(ast)))._1,
      "Mode 2 must accept a register-stuffed delegated input")
    val digAnc = computeTxDigest(PureDomainMainnet, 0.toByte, stuffed2, Vector(stuffed2, clean), Vector.empty, outs2)
    val sigAnc = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(primaryKp, digAnc)
    assert(verifyTx(H, Vector(stuffed2, clean), Vector.empty, outs2, Vector(extPure(sigAnc, ast), extDel(ast)))._1,
      "Mode 2 must accept a register-stuffed INPUTS(0) anchor")

    // Mode 3: aged register-stuffed box refreshes into a clean empty-register successor; copying R4..R9 is rejected
    val aged     = regBox(10 * ERG, stubTree, H - StatelessSlhDsaVaults.DefaultStorageRentAge, "reg_pure_m3", Seq(userTok -> 9L))
    val stripped = new ErgoBoxCandidate(10 * ERG - 2000000L, stubTree, H, aged.additionalTokens, Map.empty)
    assert(stripped.additionalRegisters.isEmpty)
    assert(stripped.bytesWithNoRef.length < aged.bytesWithNoRef.length, "Stripping R4..R9 must shrink the successor")
    assert(verifyTx(H, Vector(aged), Vector.empty, Vector(stripped, feeOut), Vector(extRef(ast)))._1,
      "Mode 3 must refresh a register-stuffed box into an empty-register successor")
    val copied = new ErgoBoxCandidate(10 * ERG - 2000000L, stubTree, H, aged.additionalTokens, strangerRegs)
    assert(!verifyTx(H, Vector(aged), Vector.empty, Vector(copied, feeOut), Vector(extRef(ast)))._1,
      "Mode 3 must reject a successor that keeps R4..R9")

    // Hybrid: Mode 3 strip and Mode 1 cold escape on register-stuffed boxes
    val (hStub, _, hAst, _) = buildHybridStubVault(classicalGe, hybridPrimaryKp.pkBytes, hybridEscapeColdPkHash, mainnet = true)
    val hAged     = regBox(10 * ERG, hStub, H - StatelessSlhDsaVaults.DefaultStorageRentAge, "reg_hyb_m3")
    val hStripped = new ErgoBoxCandidate(10 * ERG - 1000000L, hStub, H, hAged.additionalTokens, Map.empty)
    assert(verifyTx(H, Vector(hAged), Vector.empty, Vector(hStripped, new ErgoBoxCandidate(1000000L, CanonicalMinerFeeErgoTree, H)), Vector(extRef(hAst)))._1,
      "Hybrid Mode 3 must strip R4..R9")
    val hStuffed = regBox(10 * ERG, hStub, H - 3, "reg_hyb_m1")
    val hOuts    = Vector(new ErgoBoxCandidate(10 * ERG - 2000000L, payTree, H), feeOut)
    val hDig     = computeTxDigest(HybridDomainMainnet, 1.toByte, hStuffed, Vector(hStuffed), Vector.empty, hOuts)
    val hSig     = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(hybridEscapeColdKp, hDig)
    assert(verifyTx(H, Vector(hStuffed), Vector.empty, hOuts, Vector(extEsc(hSig, hybridEscapeColdKp.pkBytes, hAst)))._1,
      "Hybrid Mode 1 must spend a box carrying R4..R9")
  }
}
