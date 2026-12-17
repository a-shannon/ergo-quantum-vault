package ergo.quantum

import org.ergoplatform._
import org.ergoplatform.ErgoBox.{NonMandatoryRegisterId, R4, R5, R6, R7}
import org.scalatest.funsuite.AnyFunSuite
import scorex.crypto.hash.Blake2b256
import scorex.util.bytesToId
import scorex.util.encode.Base16
import sigma.Extensions.ArrayOps
import sigma.ast._
import sigma.ast.syntax.SValue
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CGroupElement, CTHRESHOLD, Digest32Coll, SigmaBoolean}
import sigma.interpreter.ProverResult
import sigma.serialization.ValueSerializer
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
  * `ZeroForkPqShortcuts` on sigma-state 6.0.3 (`SigmaPropVerifier`, ErgoTree v3, activated script version 3):
  *   1. Variant B hoisted SLH-DSA core: exact 4-edit derivation, AST sizes, NIST ACVP, deterministic and
  *      randomized-R signatures, bit flips, cost, and the FIPS 205 workload oracle (481 checksums).
  *   2. Family 1: W_v2 resting bytes and peacetime unlinkability, cross-address batching, isolated negative
  *      controls N1..N7 and the X3 contrast, W_pure batching, Rosen 6-of-10 20-box sweep, GuardBox + anchor-index
  *      delegation, and the cross-version lazy `executeFromVar` follower check.
  *   3. Family 2: hardened Quantum Airlock (solo, O(1) fold-free batch, isolated negatives).
  *   4. Family 3: arm-then-finalize timelock with bounded R5, 4,000,000 nanoERG / 825 B arm budget and instant veto
  *      (airlock and SLH-DSA) restricted to the precommitted pure PQ vault `D_A`.
  * Each rejection fixture asserts the exact set of failing inputs and the rejection kind (`VerifiedFalse`: verification
  * completed and returned false, either because the script reduced to `FalseProp` or because the reduced sigma
  * proposition's proof failed to verify; `EvalException`: evaluation raised), so a negative control fails on the
  * guard it names.
  * Helpers default to the portable `var(7) = d10100` filler; dummy-free variants are measured explicitly.
  *   5. Wave 2: Armed Box late-finalize window (`ArmFinalizeMaxDelay = 21,600`) and the Variant C SLH-DSA core.
  */
class ZeroForkPqShortcutsSpec extends AnyFunSuite {
  import ZeroForkPqShortcuts._

  private val H         = 2000000
  private val ERG       = 1000000000L
  private val Fee       = 2000000L
  private val CostLimit = 8001091L
  private val FeeTree   = QuantumVaultContracts.CanonicalMinerFeeErgoTree

  // ---------------------------------------------------------------------------------------------- keys
  private val primaryMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
  private val coldMnemonic    = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"
  private type Kp = NativePqBenchmarks.SlhDsaSha2_128s.KeyPair
  private def slhKey(mnemonic: String, index: Int): Kp = NativePqBenchmarks.SlhDsaSha2_128s.keygenFromSeed48(
    RuleBKeyDerivation.expand(RuleBKeyDerivation.deriveLeaf(RuleBKeyDerivation.bip39Seed(mnemonic, ""), 0, 2, 0, index), "slh-dsa-sha2-128s", 48))
  private def sign(kp: Kp, msg: Array[Byte]): Array[Byte] = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(kp, msg)
  /** Valid FIPS 205 signature with a randomized R (fresh PRF key; verification never sees SK.prf), like a hedged signature. */
  private def signRandomized(kp: Kp, msg: Array[Byte], seed: String): Array[Byte] =
    sign(kp.copy(skPrf = Arrays.copyOf(h(ascii(s"randomized-R/$seed")), 16)), msg)

  private lazy val kp: Kp   = slhKey(primaryMnemonic, 0)
  private lazy val V        = accountPqVerifierAst(kp.pkBytes)
  private lazy val HV       = h(V)
  private lazy val dAStub   = StatelessSlhDsaVaults.buildPureStubVault(kp.pkBytes)
  private lazy val dATree   = dAStub._1
  private lazy val dAHash   = h(dAStub._2)

  private def ecKey(tag: String, i: Int): DLogProverInput =
    DLogProverInput(new BigInteger(1, h(ascii(s"ec/$tag"), int4(i))).mod(CryptoConstants.groupOrder))
  private def ge(k: DLogProverInput): sigma.GroupElement = CGroupElement(k.publicImage.value)
  private def p2pk(k: DLogProverInput): ErgoTree = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(0.toByte), k.publicImage)
  private lazy val payTree = p2pk(ecKey("payee", 0))
  private lazy val attTree = p2pk(ecKey("attacker", 666))
  private lazy val trueTree = QuantumVaultContracts.compileV6("{ sigmaProp(true) }")._1
  private val tok = h(ascii("zero-fork-shortcuts-user-token"))

  // ---------------------------------------------------------------------------------------------- tx harness
  private def preHeader(height: Int): CPreHeader = CPreHeader(4.toByte, Colls.fromArray(new Array[Byte](32)), 1796801771591L,
    104407069L, height, CGroupElement(CryptoConstants.dlogGroup.generator), Colls.fromArray(Array[Byte](0, 0, 0)))

  private def makeBox(value: Long, tree: ErgoTree, created: Int, label: String, tokens: Seq[(Array[Byte], Long)] = Seq.empty,
                      regs: Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]] = Map.empty): ErgoBox = {
    val assets = Colls.fromItems(tokens.map { case (id, amt) => (Digest32Coll @@ id.toColl, amt) }: _*)
    new ErgoBoxCandidate(value, tree, created, assets, regs).toBox(bytesToId(h(ascii(label))), 0.toShort)
  }
  private def cand(value: Long, tree: ErgoTree, created: Int = H, tokens: Seq[(Array[Byte], Long)] = Seq.empty,
                   regs: Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]] = Map.empty): ErgoBoxCandidate =
    new ErgoBoxCandidate(value, tree, created, Colls.fromItems(tokens.map { case (id, amt) => (Digest32Coll @@ id.toColl, amt) }: _*), regs)
  private def feeOut(v: Long = Fee, created: Int = H): ErgoBoxCandidate = new ErgoBoxCandidate(v, FeeTree, created)
  private def tokensOf(b: ErgoBox): Seq[(Array[Byte], Long)] = b.additionalTokens.toArray.map { case (id, a) => (id.toArray, a) }.toSeq

  private def dlogProof(key: DLogProverInput, msg: Array[Byte]): Array[Byte] = {
    val g     = CryptoConstants.dlogGroup
    val nonce = new BigInteger(1, Blake2b256.hash(key.w.toByteArray ++ msg)).mod(g.order.subtract(BigInteger.ONE)).add(BigInteger.ONE)
    val first = FirstDLogProverMessage(g.exponentiate(g.generator, nonce))
    val hints = HintsBag(Seq(OwnCommitment(key.publicImage, nonce, first, NodePosition.CryptoTreePrefix)))
    new SigmaPropProver(Seq(key)).signMessage(key.publicImage, msg, hints).get
  }
  private def schnorr(k: DLogProverInput): Array[Byte] => Array[Byte] = m => dlogProof(k, m)
  private def threshold(keys: Seq[DLogProverInput], prop: SigmaBoolean): Array[Byte] => Array[Byte] =
    m => new SigmaPropProver(keys).signMessage(prop, m, HintsBag.empty).get

  /**
    * Per-input verdict: accepted; `VerifiedFalse` when `verify` returns `(false, cost)` without raising, which covers
    * both a script reducing to `TrivialProp.FalseProp` and a reduced sigma proposition whose proof fails to verify (the
    * two are not distinguished here); or `EvalException` when evaluation raises.
    */
  private sealed trait Verdict
  private case object Accepted      extends Verdict
  private case object VerifiedFalse extends Verdict
  private case object EvalException extends Verdict

  /** Per-input verdicts plus the signed transaction that was verified (its outputs carry the real txId and index). */
  private case class TxRes(perInput: Vector[(Verdict, Long, String)], tx: ErgoLikeTransaction) {
    def ok: Boolean                     = perInput.forall(_._1 == Accepted)
    def failing: Set[Int]               = perInput.indices.filterNot(i => perInput(i)._1 == Accepted).toSet
    def kinds: Map[Int, Verdict]        = failing.map(i => i -> perInput(i)._1).toMap
    def cost: Long                      = perInput.map(_._2).sum
    def anchorCost: Long                = perInput.head._2
  }

  private def verifyTx(height: Int, inputs: IndexedSeq[ErgoBox], dataInputs: IndexedSeq[ErgoBox], outputs: IndexedSeq[ErgoBoxCandidate],
                       vars: IndexedSeq[Map[Byte, Any]], provers: Map[Int, Array[Byte] => Array[Byte]] = Map.empty): TxRes =
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      require(inputs.size == vars.size, "one var map per input")
      require(inputs.map(_.value).sum == outputs.map(_.value).sum, "fixture must conserve ERG")
      require(inputs.map(_.id.toSeq).distinct.size == inputs.size, "duplicate input ids")
      val exts = vars.map(contextExtension)
      val utx = new UnsignedErgoLikeTransaction(inputs.zip(exts).map { case (b, e) => new UnsignedInput(b.id, e) },
        dataInputs.map(b => DataInput(b.id)), outputs)
      val proofs = inputs.indices.map(i => ProverResult(provers.get(i).map(_(utx.messageToSign)).getOrElse(Array.emptyByteArray), exts(i)))
      val stx = utx.toSigned(proofs)
      val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      TxRes(inputs.indices.map { i =>
        val ctx = new ErgoLikeContext(AvlTreeData.dummy, Colls.emptyColl[Header], preHeader(height), dataInputs, inputs, stx, i, exts(i),
          org.ergoplatform.validation.ValidationRules.currentSettings, CostLimit, 0L, VersionContext.V6SoftForkVersion)
        Try(verifier.verify(inputs(i).ergoTree, ctx, proofs(i), stx.messageToSign).get).toEither match {
          case Right((true, cost))  => (Accepted, cost, "")
          case Right((false, cost)) => (VerifiedFalse, cost, "")
          case Left(e)              => (EvalException, -1L, s"${e.getClass.getSimpleName}: ${String.valueOf(e.getMessage).take(140)}")
        }
      }.toVector, stx)
    }

  private def accepts(r: TxRes, label: String): TxRes = { assert(r.ok, s"$label expected ACCEPT, failing=${r.failing} ${r.perInput}"); r }
  /** Exactly `failing` inputs must fail, each with the expected rejection `kind` (clean `VerifiedFalse` unless stated). */
  private def rejects(r: TxRes, failing: Set[Int], label: String, kind: Verdict = VerifiedFalse): TxRes = {
    assert(!r.ok && r.failing == failing, s"$label expected exactly inputs $failing to fail, got ${r.failing} ${r.perInput}")
    assert(r.kinds.values.forall(_ == kind), s"$label expected rejection kind $kind on $failing, got ${r.kinds} ${r.perInput}"); r
  }

  // ---------------------------------------------------------------------------------------------- AST helpers
  private def countNodes(expr: SValue, p: Any => Boolean): Int = {
    var n = 0
    def walk(x: Any): Unit = {
      if (p(x)) n += 1
      x match {
        case f: FuncValue    => walk(f.body)
        case v: Value[_]     => v.asInstanceOf[Product].productIterator.foreach(walk)
        case t: Tuple2[_, _] => walk(t._1); walk(t._2)
        case o: Option[_]    => o.foreach(walk)
        case s: Seq[_]       => s.foreach(walk)
        case _               =>
      }
    }
    walk(expr); n
  }
  private def parseStandalone(ast: Array[Byte]): SValue =
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion)(ValueSerializer.deserialize(ast))
  private def innermostWotsAppends(oracleTree: ErgoTree): Int = {
    // the WOTS chain step is the only lambda whose body is `sha256(... ++ s.toBytes ++ x).slice(0, 16)` over (Coll[Byte], Int)
    var res = -1
    def walk(x: Any): Unit = x match {
      case f: FuncValue =>
        val isStep = f.args.map(_._2) == Seq(STuple(SCollection(SByte), SInt)) && countNodes(f.body, _.isInstanceOf[FuncValue]) == 0 &&
          countNodes(f.body, _.isInstanceOf[CalcSha256]) == 1 && countNodes(f.body, _.isInstanceOf[If[_]]) == 0
        if (isStep) res = countNodes(f.body, _.isInstanceOf[Append[_]])
        walk(f.body)
      case v: Value[_]     => v.asInstanceOf[Product].productIterator.foreach(walk)
      case t: Tuple2[_, _] => walk(t._1); walk(t._2)
      case o: Option[_]    => o.foreach(walk)
      case s: Seq[_]       => s.foreach(walk)
      case _               =>
    }
    walk(oracleTree.toProposition(replaceConstants = true)); res
  }

  /** Baseline core rewritten by exactly the four documented Variant B edits. */
  private def variantBFromBaseline(base: String): String = base
    .replace("val idx15 = idx35.slice(0, 15)\n", "")
    .replace("val idx9  = idx35.slice(0, 9)\n", "")
    .replace("  val layerOff = 2928 + layer * 704\n", "")
    .replace("  val allDigits = digRes._1 ++ Coll((csum / 256) % 16, (csum / 16) % 16, csum % 16)\n",
             "  val allDigits = digRes._1 ++ Coll((csum / 256) % 16, (csum / 16) % 16, csum % 16)\n" +
             "  val layerOff  = 2928 + layer * 704 + (whPrefix.size - 78) + (allDigits.size - 35)\n")
    .replace("    val sigC    = sig.slice(sOff, sOff + 16)\n    val cPrefix = whPrefix ++ cIdx.toBytes\n",
             "    val cPrefix = whPrefix ++ cIdx.toBytes\n    val sigC    = sig.slice(sOff, sOff + cPrefix.size - 66)\n")
    .replace("    val endC    = idx15.slice(d, 15).fold(sigC,", "    val endC    = idx35.slice(d, 15).fold(sigC,")
    .replace("  val xmssRes = idx9.fold((wotsPk, curLeaf),", "  val xmssRes = idx35.slice(0, xtPrefix.size - 69).fold((wotsPk, curLeaf),")

  // ================================================================================================ 1. Variant B
  test("1. Variant B hoisted SLH-DSA core: exact 4-edit port, +36 B AST, ACVP, det + randomized-R, bit flips, lower cost") {
    val base = StatelessSlhDsaVaults.slhDsaSha2_128sCoreExpr("")
    assert(variantBFromBaseline(base) == slhDsaSha2_128sHoistedCoreExpr(""), "hoisted core is not the exact 4-edit Variant B rewrite")
    assert(slhDsaSha2_128sHoistedCoreExpr("") != base)

    // AST sizes: frozen 1,660 B Pure template vs Variant B; account V
    val pureBase = StatelessSlhDsaVaults.instantiatePureVerifierAst(kp.pkBytes)
    val pureScriptB = StatelessSlhDsaVaults.StatelessSlhDsaPureScript.replace(
      StatelessSlhDsaVaults.slhDsaSha2_128sCoreExpr("        "), slhDsaSha2_128sHoistedCoreExpr("        "))
    assert(pureScriptB != StatelessSlhDsaVaults.StatelessSlhDsaPureScript)
    val pureB = QuantumVaultContracts.serializeStandaloneVerifier(
      QuantumVaultContracts.compileV6(pureScriptB, StatelessSlhDsaVaults.pureEnv(kp.pkBytes, mainnet = true))._1)
    val vBase = accountPqVerifierAst(kp.pkBytes, core = StatelessSlhDsaVaults.slhDsaSha2_128sCoreExpr)
    assert(pureBase.length == 1660 && pureB.length == 1696, s"pure AST ${pureBase.length} -> ${pureB.length}")
    assert(vBase.length == 1339 && V.length == 1375, s"account V ${vBase.length} -> ${V.length}")

    val (oBaseTree, _) = QuantumVaultContracts.compileV6(rawSlhDsaOracleScript(StatelessSlhDsaVaults.slhDsaSha2_128sCoreExpr), cryptoEnv)
    val (oBTree, _)    = QuantumVaultContracts.compileV6(rawSlhDsaOracleScript(), cryptoEnv)
    val (ctlTree, _)   = QuantumVaultContracts.compileV6(rawSlhDsaOracleScript(_ => "true"), cryptoEnv)
    assert(innermostWotsAppends(oBaseTree) == 5 && innermostWotsAppends(oBTree) == 2,
      s"inner WOTS appends ${innermostWotsAppends(oBaseTree)} -> ${innermostWotsAppends(oBTree)}")

    val boxes = Seq(oBaseTree, oBTree, ctlTree).zipWithIndex.map { case (t, i) => makeBox(10 * ERG, t, H - 10, s"oracle-$i") }
    val outs  = Vector(cand(10 * ERG - Fee, payTree), feeOut())
    def run(i: Int, pk: Array[Byte], msg: Array[Byte], sig: Array[Byte]): TxRes =
      verifyTx(H, Vector(boxes(i)), Vector.empty, outs, Vector(Map(0.toByte -> pk, 1.toByte -> sig, 2.toByte -> msg)))

    // NIST ACVP c719d09b pure external subset
    val stream = getClass.getResourceAsStream("/nist-acvp-slhdsa-pure-subset.json")
    val raw = try Source.fromInputStream(stream, StandardCharsets.UTF_8.name()).mkString finally stream.close()
    assert(raw.contains("c719d09ba78c58c8a2083f0967c23fafb2e088bc"))
    val caseRe = """"tcId"\s*:\s*(\d+),\s*"pk"\s*:\s*"([0-9A-Fa-f]+)",\s*"message"\s*:\s*"([0-9A-Fa-f]*)",\s*"context"\s*:\s*"([0-9A-Fa-f]*)",\s*"signature"\s*:\s*"([0-9A-Fa-f]+)",\s*"testPassed"\s*:\s*(true|false)""".r
    def hx(s: String) = if (s.isEmpty) Array.emptyByteArray else Base16.decode(s).get
    val acvp = caseRe.findAllMatchIn(raw).toVector
    assert(acvp.size == 4)
    var acvpAccepted = 0
    acvp.foreach { m =>
      val (pk, msg, ctx, sig) = (hx(m.group(2)), hx(m.group(3)), hx(m.group(4)), hx(m.group(5)))
      val expect = m.group(6).toBoolean && ctx.isEmpty
      Seq(0, 1).foreach(i => assert(run(i, pk, msg, sig).ok == expect, s"ACVP tc${m.group(1)} core $i"))
      if (pk.length == 32 && sig.length == SlhSigBytes)
        assert(computeSlhDsa128sWorkloads(sig, pk, msg).ok == expect, s"ACVP tc${m.group(1)} off-chain mirror")
      if (expect) acvpAccepted += 1
    }
    assert(acvpAccepted == 2)

    // deterministic and randomized-R signatures, bit flips, cost
    val deltas = (0 until 2).flatMap { i =>
      val msg = h(ascii(s"variant-b-msg-$i"))
      Seq("det" -> sign(kp, msg), "rand" -> signRandomized(kp, msg, s"$i")).map { case (kind, sig) =>
        val (rb, rh, rc) = (run(0, kp.pkBytes, msg, sig), run(1, kp.pkBytes, msg, sig), run(2, kp.pkBytes, msg, sig))
        assert(rb.ok && rh.ok && rc.ok, s"$kind $i")
        val w = computeSlhDsa128sWorkloads(sig, kp.pkBytes, msg)
        val (refOk, refCalls) = NativePqBenchmarks.SlhDsaSha2_128s.verify(kp.pkBytes, msg, sig)
        assert(w.ok && refOk && w.sha256Calls.toLong == refCalls, s"workload mirror ${w.sha256Calls} vs reference $refCalls")
        assert(w.wotsSteps == w.checksums.map(wotsChainStepsForChecksum))
        val flip = sig.clone(); flip(100 + 1777 * (i + 1)) = (flip(100 + 1777 * (i + 1)) ^ 0x01).toByte
        assert(!run(0, kp.pkBytes, msg, flip).ok && !run(1, kp.pkBytes, msg, flip).ok && !computeSlhDsa128sWorkloads(flip, kp.pkBytes, msg).ok)
        (rb.cost - rc.cost, rh.cost - rc.cost)
      }
    }
    val meanBase = deltas.map(_._1).sum.toDouble / deltas.size
    val meanB    = deltas.map(_._2).sum.toDouble / deltas.size
    info(f"sigma-state 6.0.3 mean script cost over ${deltas.size} signatures: baseline=$meanBase%.1f variantB=$meanB%.1f (${(meanB - meanBase) * 100 / meanBase}%+.2f%%)")
    assert(deltas.forall { case (b, o) => o < b } && meanB <= 0.85 * meanBase, "Variant B must cut the script cost by at least 15%")
  }

  test("2. FIPS 205 SLH-DSA-SHA2-128s workload oracle: 481 checksums -> 31 workloads, 285 impossible, mod-15 ranges") {
    val steps = (0 to 480).map(wotsChainStepsForChecksum)
    assert(steps.size == 481 && FeasibleWotsSteps.size == 31 && steps.distinct.size == 31)
    assert(FeasibleWotsSteps.head == 45 && FeasibleWotsSteps.last == 510 && !FeasibleWotsSteps.contains(285))
    assert(FeasibleWotsSteps == ((0 to 31).filter(_ != 16).map(k => 45 + 15 * k)).toVector)
    // direct check of the closed form against the chain-by-chain sum
    (0 to 480).foreach { c => assert(wotsChainStepsForChecksum(c) == c + 45 - ((c / 256) % 16 + (c / 16) % 16 + c % 16)) }
    assert(Try(wotsChainStepsForChecksum(481)).isFailure && Try(wotsChainStepsForChecksum(-1)).isFailure)
    // seven layers: every per-signature total is 568 + 15K, K in 0..217
    var sums = Set(0)
    for (_ <- 0 until 7) sums = for (s <- sums; w <- FeasibleWotsSteps) yield s + w
    val tweakable = sums.map(_ + ForsTweakableHashes + 7 * PerLayerFixedHashes)
    val shaCalls  = tweakable.map(_ + HMsgSha256Calls)
    assert(tweakable.min == 568 && tweakable.max == 3823 && tweakable.forall(_ % 15 == 13) && tweakable.size == 218)
    assert(shaCalls.min == 570 && shaCalls.max == 3825 && shaCalls.forall(_ % 15 == 0))
    val w = SlhDsaWorkload(ok = true, Vector.fill(7)(0), Vector.fill(7)(45))
    assert(w.tweakableHashes == 568 && w.sha256Calls == 570)
  }

  // ================================================================================================ 2. Family 1
  private case class Acct(i: Int, key: DLogProverInput, a: P2mrAddress)
  private def salt(kind: String, seed: String, i: Int) = h(ascii(s"p2mr-pq-v2/salt-$kind/$seed"), int4(i))
  private def mkAddr(i: Int, c: Array[Byte], hv: Array[Byte], seed: String, sQ: Option[Array[Byte]] = None): P2mrAddress =
    P2mrAddress(c, salt("C", seed, i), sQ.getOrElse(salt("Q", seed, i)), hv)
  private val acctCache = scala.collection.mutable.Map.empty[Int, Acct]
  private def acct(i: Int): Acct = acctCache.getOrElseUpdate(i, {
    val k = ecKey("hd", i); Acct(i, k, mkAddr(i, proveDlogLeafAst(ge(k)), HV, "acct0"))
  })
  private def wv2Box(a: P2mrAddress, label: String, created: Int = H - 100, value: Long = ERG,
                     t: RootTemplate = Wv2Template): ErgoBox = makeBox(value, t.tree(a.root), created, s"wv2/$label")
  private def anchorVars(a: P2mrAddress, sig: Array[Byte]) = pqAnchorVars(a, V, Map(1.toByte -> sig))
  private lazy val destTree = Wv2Template.tree(acct(1000000).a.root)

  test("3. W_v2 / W_pure templates, resting bytes, peacetime mode 10 and L_Q unlinkability") {
    info(s"W_v2 ${Wv2Template.bytes.length} B (rootOff ${Wv2Template.rootOff}), W_pure ${WpureTemplate.bytes.length} B, " +
      s"W_v2a ${Wv2AnchorIdxTemplate.bytes.length} B, V ${V.length} B")
    assert(Wv2Template.bytes.length == 459 && WpureTemplate.bytes.length == 363)
    val (a0, a1) = (acct(0), acct(1))
    val rest = wv2Box(a0.a, "rest0")
    assert(rest.bytes.length == 502)
    val sec1 = Base16.encode(ge(a0.key).getEncoded.toArray)
    assert(!Base16.encode(Wv2Template.treeBytes(a0.a.root)).contains(sec1.drop(2)), "no EC key at rest")
    assert(!Arrays.equals(a0.a.lQ, a1.a.lQ) && !Arrays.equals(a0.a.root, a1.a.root), "same V, independent s_Q => unlinkable L_Q")
    for (x <- Seq(a0, a1)) {
      val bx = wv2Box(x.a, s"peace-${x.i}")
      accepts(verifyTx(H, Vector(bx), Vector.empty, Vector(cand(bx.value - Fee, payTree), feeOut()), Vector(classicalSpendVars(x.a)),
        Map(0 -> schnorr(x.key))), s"mode 10 addr ${x.i}")
      rejects(verifyTx(H, Vector(bx), Vector.empty, Vector(cand(bx.value - Fee, payTree), feeOut()), Vector(classicalSpendVars(x.a)),
        Map(0 -> schnorr(ecKey("hd", 99)))), Set(0), s"mode 10 wrong key addr ${x.i}")
    }
  }

  private def sweep(n: Int, dummy: Boolean, label: String): TxRes = {
    val ins  = (0 until n).map(i => wv2Box(acct(i).a, s"$label-$i", created = H - 100 - (i % 50))).toVector
    val fee  = 10000000L
    val outs = Vector(cand(n * ERG - fee, destTree), feeOut(fee))
    val sig  = sign(kp, accountTxDigest(AccountDomainMainnet, ins.head, ins, Vector.empty, outs))
    verifyTx(H, ins, Vector.empty, outs, anchorVars(acct(0).a, sig) +: (1 until n).map(i => followerVars(acct(i).a, dummy)))
  }

  test("4. W_v2 cross-address batching (N = 2, 10) with one SLH-DSA signature; portable var(7) = d10100 default, lazy dummy-free control") {
    assert(followerVars(acct(1).a).get(7.toByte).exists(v => Arrays.equals(v.asInstanceOf[Array[Byte]], FalsePropDummy)), "dummy must be the default")
    assert(pureFollowerVars(pSalt(1)).get(7.toByte).exists(v => Arrays.equals(v.asInstanceOf[Array[Byte]], FalsePropDummy)))
    assert(armFinalizeVars().contains(7.toByte) && armAirlockVetoVars(new Array[Byte](32)).contains(7.toByte))
    val r2d  = accepts(sweep(2, dummy = true, "sw2d"), "sweep N=2 portable default (3 B dummy var(7))")
    val r10d = accepts(sweep(10, dummy = true, "sw10d"), "sweep N=10 portable default")
    val r2   = accepts(sweep(2, dummy = false, "sw2"), "sweep N=2 dummy-free (lazy sigma-state only)")
    info(s"sigma-state 6.0.3: portable N=2 anchor cost ${r2d.anchorCost}, follower cost ${r2d.perInput(1)._2}; N=10 total ${r10d.cost}; " +
      s"dummy-free follower (accepted only by the lazy sigma-state evaluator, rejected by sigma-rust e8689340) cost ${r2.perInput(1)._2}")
  }

  test("5. W_v2 isolated negative controls N1..N7 and the X3 var(9)-only contrast") {
    val (a0, vic) = (acct(0), acct(1))
    def outsFor(ins: Seq[ErgoBox], to: ErgoTree = attTree) = Vector(cand(ins.map(_.value).sum - Fee, to), feeOut())
    def honest(label: String, anchor: ErgoBox, extra0: Map[Byte, Any] = Map.empty, f: Map[Byte, Any] = followerVars(vic.a)): TxRes = {
      val ins = Vector(anchor, wv2Box(vic.a, s"$label-f")); val outs = outsFor(ins, destTree)
      val sig = sign(kp, accountTxDigest(AccountDomainMainnet, anchor, ins, Vector.empty, outs))
      verifyTx(H, ins, Vector.empty, outs, Vector(anchorVars(a0.a, sig) ++ extra0, f))
    }
    accepts(honest("p0", wv2Box(a0.a, "p0")), "P0 honest anchor + follower")

    // N1: non-matching sigmaProp(true) wrapper as INPUTS(0) carrying the victim V
    locally {
      val ins = Vector(makeBox(ERG, trueTree, H - 100, "n1-true"), wv2Box(vic.a, "n1-f"))
      rejects(verifyTx(H, ins, Vector.empty, outsFor(ins), Vector(Map(0.toByte -> ModeAnchor, 7.toByte -> V), followerVars(vic.a))), Set(1), "N1")
    }
    // N2: attacker W_v2 root over attacker V (sigmaProp(true)); spends alone, cannot anchor the victim follower
    locally {
      val vA = Base16.decode("d10101").get
      val att = mkAddr(77, proveDlogLeafAst(ge(ecKey("attacker", 77))), h(vA), "attacker")
      val attBox = wv2Box(att, "n2-att")
      val extAtt = pqAnchorVars(att, vA, Map.empty)
      accepts(verifyTx(H, Vector(attBox), Vector.empty, outsFor(Vector(attBox)), Vector(extAtt)), "N2 control: attacker spends own box")
      val ins = Vector(attBox, wv2Box(vic.a, "n2-f"))
      rejects(verifyTx(H, ins, Vector.empty, outsFor(ins), Vector(extAtt, followerVars(vic.a))), Set(1), "N2 attacker anchor")
    }
    // N3 (isolated): the follower's PQ leaf is the anchor's classical leaf C_a, so only the mode-0 guard separates the cases
    locally {
      val ka = ecKey("n3-anchor", 0); val ca = proveDlogLeafAst(ge(ka))
      val anc = mkAddr(30, ca, h(ca), "n3-anchor"); val fol = mkAddr(31, proveDlogLeafAst(ge(ecKey("n3-f", 0))), h(ca), "n3-f")
      val ins = Vector(wv2Box(anc, "n3-a"), wv2Box(fol, "n3-f")); val outs = outsFor(ins)
      accepts(verifyTx(H, ins, Vector.empty, outs, Vector(pqAnchorVars(anc, ca, Map.empty), followerVars(fol)), Map(0 -> schnorr(ka))),
        "N3 control: mode-0 anchor executing C_a")
      rejects(verifyTx(H, ins, Vector.empty, outs, Vector(classicalSpendVars(anc), followerVars(fol)), Map(0 -> schnorr(ka))), Set(1),
        "N3 isolated mode-10 anchor")
    }
    // N4b (isolated): aged honest anchor, age bound only; boundary control at 1,051,199
    rejects(honest("n4b", wv2Box(a0.a, "n4b", created = H - StoragePeriod)), Set(1), "N4b age 1,051,200")
    accepts(honest("n4c", wv2Box(a0.a, "n4c", created = H - StoragePeriod + 1)), "N4c control age 1,051,199")
    // N5 (isolated): fresh honest anchor carrying var(127)
    rejects(honest("n5", wv2Box(a0.a, "n5"), extra0 = Map(127.toByte -> 0.toShort)), Set(1), "N5 var(127)")
    // N6: follower salt 31 / 33 B (root built with that salt, so only the size check rejects)
    for (len <- Seq(31, 33)) {
      val bad = P2mrAddress(vic.a.c, vic.a.sC, h(ascii(s"bad-salt-$len")).padTo(len, 7.toByte).take(len), HV)
      val ins = Vector(wv2Box(a0.a, s"n6-$len"), makeBox(ERG, Wv2Template.tree(bad.root), H - 100, s"n6-f-$len")); val outs = outsFor(ins, destTree)
      val sig = sign(kp, accountTxDigest(AccountDomainMainnet, ins(0), ins, Vector.empty, outs))
      rejects(verifyTx(H, ins, Vector.empty, outs, Vector(anchorVars(a0.a, sig), followerVars(bad))), Set(1), s"N6 salt $len B")
    }
    // N7: flipped L_C / wrong s_Q
    val flipped = vic.a.lC.clone(); flipped(5) = (flipped(5) ^ 0x01).toByte
    rejects(honest("n7a", wv2Box(a0.a, "n7a"), f = followerVars(vic.a) + (8.toByte -> flipped)), Set(1), "N7a flipped L_C")
    rejects(honest("n7b", wv2Box(a0.a, "n7b"), f = followerVars(vic.a) + (10.toByte -> acct(2).a.sQ)), Set(1), "N7b wrong s_Q")

    // X3 contrast: a follower that trusts a var(9)-declared root instead of W_v2's template equality
    locally {
      val templateEq =
        "        p0.size == s0.size &&\n" +
        "        p0.slice(0, rootOff) == s0.slice(0, rootOff) &&\n" +
        "        p0.slice(rootEnd, s0.size) == s0.slice(rootEnd, s0.size) &&\n"
      val wv2Lf = Wv2Script.replace("\r\n", "\n") // newline-independent on CRLF checkouts
      assert(wv2Lf.contains(templateEq))
      val x3 = buildRootTemplate("X3", wv2Lf.replace(templateEq,
        "        CONTEXT.getVarFromInput[Coll[Byte]](0.toShort, 9.toByte).isDefined &&\n" +
        "        CONTEXT.getVarFromInput[Coll[Byte]](0.toShort, 9.toByte).get == merkleRoot &&\n"))
      // attacker slices the victim's public root out of its propositionBytes and replays it from a sigmaProp(true) box
      val sliced = Arrays.copyOfRange(Wv2Template.treeBytes(vic.a.root), Wv2Template.rootOff, Wv2Template.rootOff + 32)
      assert(Arrays.equals(sliced, vic.a.root))
      val attackVars = Map(0.toByte -> ModeAnchor, 7.toByte -> V, 9.toByte -> sliced)
      val insX3 = Vector(makeBox(ERG, trueTree, H - 100, "x3-true"), makeBox(ERG, x3.tree(vic.a.root), H - 100, "x3-victim"))
      accepts(verifyTx(H, insX3, Vector.empty, outsFor(insX3), Vector(attackVars, followerVars(vic.a))),
        "X3: var(9)-only follower is STOLEN by a sliced-root replay (expected attack success)")
      val insW = Vector(makeBox(ERG, trueTree, H - 100, "x3w-true"), wv2Box(vic.a, "x3w-victim"))
      rejects(verifyTx(H, insW, Vector.empty, outsFor(insW), Vector(attackVars, followerVars(vic.a))), Set(1), "X3 vs W_v2: same replay rejected")
    }
  }

  private def pSalt(i: Int) = h(ascii("p2mr-pq-pure/salt"), int4(i))
  private def pRoot(i: Int) = wpureRoot(pSalt(i), HV)
  private def pBox(i: Int, label: String) = makeBox(ERG, WpureTemplate.tree(pRoot(i)), H - 100 - (i % 50), s"wpure-$i-$label")

  test("6. W_pure(r_i = H(0x03 || s_i || H(V))) cross-address batching and negatives") {
    def pureSweep(n: Int, label: String): TxRes = {
      val ins = (0 until n).map(i => pBox(i, label)).toVector
      val outs = Vector(cand(n * ERG - Fee, WpureTemplate.tree(pRoot(999999))), feeOut())
      val sig = sign(kp, accountTxDigest(AccountDomainMainnet, ins.head, ins, Vector.empty, outs))
      verifyTx(H, ins, Vector.empty, outs, pureAnchorVars(pSalt(0), V, Map(1.toByte -> sig)) +: (1 until n).map(i => pureFollowerVars(pSalt(i))))
    }
    accepts(pureSweep(1, "solo"), "W_pure solo")
    accepts(pureSweep(2, "n2"), "W_pure N=2")
    accepts(pureSweep(10, "n10"), "W_pure N=10")
    val ins = Vector(pBox(0, "neg"), pBox(1, "neg")); val outs = Vector(cand(2 * ERG - Fee, attTree), feeOut())
    val sig = sign(kp, accountTxDigest(AccountDomainMainnet, ins.head, ins, Vector.empty, outs))
    rejects(verifyTx(H, ins, Vector.empty, outs, Vector(pureAnchorVars(pSalt(0), V, Map(1.toByte -> sig)), pureFollowerVars(pSalt(2)))),
      Set(1), "W_pure follower wrong salt")
    val ins2 = Vector(makeBox(ERG, trueTree, H - 100, "e-true"), pBox(1, "neg2"))
    rejects(verifyTx(H, ins2, Vector.empty, Vector(cand(2 * ERG - Fee, attTree), feeOut()),
      Vector(Map(0.toByte -> ModeAnchor, 7.toByte -> V), pureFollowerVars(pSalt(1)))), Set(1), "W_pure sigmaProp(true) anchor")
  }

  // Rosen material (derived test keys; not Rosen-owned)
  private lazy val rosenEc  = (0 until 10).map(i => ecKey("rosen-ec", i))
  private lazy val rosenPq  = (0 until 10).map(i => slhKey(coldMnemonic, 100 + i))
  private lazy val rosenPks = rosenPq.flatMap(_.pkBytes).toArray
  private lazy val cR       = rosenClassicalLeafAst(rosenEc.map(ge))
  private val signerIdx     = Seq(0, 2, 3, 5, 7, 9)

  test("7. Rosen 6-of-10 dual-PQ vault on W_v2: 20-box sweep, rotated s_Q change output, negatives, peacetime leaf 0") {
    val vR = rosenPqLeafAst(rosenPks)
    def rAddr(j: Int, epoch: String = "e0") = mkAddr(j, cR, h(vR), s"rosen-$epoch")
    val fresh = rAddr(0, "e1-rotated")
    assert(!Arrays.equals(fresh.sQ, rAddr(0).sQ) && !Arrays.equals(fresh.root, rAddr(0).root))
    val ins  = (0 until 20).map(j => makeBox(1000 * ERG, Wv2Template.tree(rAddr(j).root), H - 200 - j, s"rosen-$j")).toVector
    val outs = Vector(cand(20 * 1000 * ERG - 10000000L, Wv2Template.tree(fresh.root)), feeOut(10000000L))
    val dig  = accountTxDigest(RosenDomainMainnet, ins.head, ins, Vector.empty, outs)
    val sigs = signerIdx.map(i => sign(rosenPq(i), dig))
    def run(idxs: Seq[Int], ss: Seq[Array[Byte]]): TxRes =
      verifyTx(H, ins, Vector.empty, outs, pqAnchorVars(rAddr(0), vR, rosenPqVars(ss, idxs)) +: (1 until 20).map(j => followerVars(rAddr(j))))
    val ok = accepts(run(signerIdx, sigs), "Rosen 20-box sweep, 6 sigs, change to rotated s_Q root")
    info(s"V_R ${vR.length} B, C_R ${cR.length} B; 20-box sweep anchor cost ${ok.anchorCost}, total ${ok.cost} (sigma-state 6.0.3 script cost)")
    rejects(run(signerIdx.take(5), sigs.take(5)), Set(0), "Rosen only 5 sigs")
    rejects(run(signerIdx.updated(1, signerIdx(0)), sigs.updated(1, sigs(0))), Set(0), "Rosen duplicate signer index")
    val f = sigs(3).clone(); f(5000) = (f(5000) ^ 0x02).toByte
    rejects(run(signerIdx, sigs.updated(3, f)), Set(0), "Rosen one signature bit flip")
    rejects(run(signerIdx.updated(5, 8), sigs), Set(0), "Rosen signature under wrong index")
    // peacetime leaf 0: atLeast(6, 10 EC keys)
    val a = rAddr(5); val bx = ins(5); val pOuts = Vector(cand(bx.value - Fee, payTree), feeOut())
    val six = signerIdx.map(rosenEc)
    val thr: SigmaBoolean = CTHRESHOLD(6, rosenEc.map(_.publicImage))
    accepts(verifyTx(H, Vector(bx), Vector.empty, pOuts, Vector(classicalSpendVars(a)), Map(0 -> threshold(six, thr))), "Rosen peacetime atLeast(6,10)")
    rejects(verifyTx(H, Vector(bx), Vector.empty, pOuts, Vector(classicalSpendVars(a)),
      Map(0 -> threshold(six.take(5), CTHRESHOLD(5, rosenEc.map(_.publicImage))))), Set(0), "Rosen peacetime 5 keys")
  }

  test("8. Rosen 7.2.0-compatible dataInputs(0) GuardBox + anchor-index Lock delegation (INPUTS(0) EventTrigger, OUTPUTS(0) Permit)") {
    val guardNft = h(ascii("rosen-guard-nft/test-only"))
    val vRG = rosenGuardPqLeafAst(guardNft)
    def gAddr(j: Int, epoch: String = "g0") = mkAddr(j, cR, h(vRG), s"rosen-guard-$epoch")
    val t = Wv2AnchorIdxTemplate
    def guardBox(nft: Array[Byte], pks: Array[Byte], label: String, tokens: Option[Seq[(Array[Byte], Long)]] = None) =
      makeBox(ERG, trueTree, H - 5000, label, tokens.getOrElse(Seq(nft -> 1L)), Map(
      R4 -> Constant[SType](Colls.fromItems(rosenEc.map(k => ge(k).getEncoded): _*).asInstanceOf[SType#WrappedType], SCollection(SCollection(SByte))),
      R5 -> Constant[SType](Colls.fromArray(Array(6)).asInstanceOf[SType#WrappedType], SCollection(SInt)),
      R6 -> ByteArrayConstant(pks)))
    val gb = guardBox(guardNft, rosenPks, "guard-box")
    val trigger = makeBox(ERG, trueTree, H - 10, "event-trigger-stand-in")
    val locks = (0 until 20).map(j => makeBox(1000 * ERG, t.tree(gAddr(j).root), H - 300 - j, s"lock-$j")).toVector
    val ins = trigger +: locks
    val outs = Vector(cand(ERG, attTree), cand(20 * 1000 * ERG - 10000000L, t.tree(gAddr(0, "g1-rotated").root)), feeOut(10000000L))
    // every fixture is signed over ITS OWN digest (the data input id is part of it), so a GuardBox rejection never
    // comes from a stale signature
    val sigCache = scala.collection.mutable.Map.empty[Seq[Byte], Seq[Array[Byte]]]
    def sigsFor(data: IndexedSeq[ErgoBox]): Seq[Array[Byte]] = {
      val dig = accountTxDigest(RosenDomainMainnet, ins(1), ins, data, outs)
      sigCache.getOrElseUpdate(dig.toSeq, signerIdx.map(i => sign(rosenPq(i), dig)))
    }
    def run(data: IndexedSeq[ErgoBox], followerIdx: Int => Map[Byte, Any]): TxRes =
      verifyTx(H, ins, data, outs, Map.empty[Byte, Any] +: pqAnchorVars(gAddr(0), vRG, rosenPqVars(sigsFor(data), signerIdx)) +: (1 until 20).map(followerIdx))
    val dflt: Int => Map[Byte, Any] = j => followerVars(gAddr(j), anchorIdx = Some(1.toShort))
    val ok = accepts(run(Vector(gb), dflt), "GuardBox + anchorIdx = 1 delegation")
    info(s"V_RG ${vRG.length} B, W_v2a ${t.bytes.length} B; anchor (INPUTS(1)) cost ${ok.perInput(1)._2}, follower cost ${ok.perInput(2)._2}")
    rejects(run(Vector(gb), j => followerVars(gAddr(j), anchorIdx = Some(0.toShort))), (2 to 20).toSet, "followers pointing at the EventTrigger")
    rejects(run(Vector(gb), j => followerVars(gAddr(j), anchorIdx = Some(if (j == 1) 2.toShort else 1.toShort))), Set(2), "follower pointing at itself")
    rejects(run(Vector(gb), j => if (j == 1) followerVars(gAddr(j)) else dflt(j)), Set(2), "follower without anchorIdx (aIdx = -1)")
    // M1: out-of-range anchor indices reduce cleanly to false (no INPUTS(anchorIdx) index exception)
    rejects(run(Vector(gb), j => if (j == 1) followerVars(gAddr(j), anchorIdx = Some((-1).toShort)) else dflt(j)), Set(2), "anchorIdx = -1")
    rejects(run(Vector(gb), j => if (j == 1) followerVars(gAddr(j), anchorIdx = Some(ins.size.toShort)) else dflt(j)), Set(2), "anchorIdx = INPUTS.size")
    rejects(run(Vector(gb), j => if (j == 1) followerVars(gAddr(j), anchorIdx = Some(Short.MaxValue)) else dflt(j)), Set(2), "anchorIdx = Short.MaxValue")
    // I2: GuardBox anchor isolation, each fixture re-signed over its own data input id
    accepts(run(Vector(guardBox(guardNft, rosenPks, "guard-box-2")), dflt), "control: a different GuardBox id with the same NFT, re-signed")
    val attPks = (0 until 10).map(i => slhKey(primaryMnemonic, 200 + i)).flatMap(_.pkBytes).toArray
    rejects(run(Vector(guardBox(h(ascii("fake-guard-nft")), rosenPks, "fake-guard")), dflt), Set(1), "GuardBox with wrong NFT id (re-signed)")
    rejects(run(Vector(guardBox(guardNft, rosenPks, "nft-amount-2", Some(Seq(guardNft -> 2L)))), dflt), Set(1), "GuardBox NFT amount 2 (re-signed)")
    rejects(run(Vector(guardBox(guardNft, rosenPks, "nft-second", Some(Seq(h(ascii("other-token")) -> 1L, guardNft -> 1L)))), dflt), Set(1),
      "GuardBox NFT not the first token (re-signed)")
    rejects(run(Vector(guardBox(guardNft, attPks, "swapped-pks-guard")), dflt), Set(1), "GuardBox whose R6 keys did not sign (re-signed)")
    // I2: the inline builder refuses duplicated guard keys
    assert(Try(rosenPqLeafAst(rosenPks.take(288) ++ rosenPks.take(32))).isFailure, "10 distinct guard keys required")
    assert(Try(rosenPqLeafAstFromKeys(rosenPq.map(_.pkBytes).updated(9, rosenPq(0).pkBytes))).isFailure)
    assert(Arrays.equals(rosenPqLeafAstFromKeys(rosenPq.map(_.pkBytes)), rosenPqLeafAst(rosenPks)))
  }

  // ================================================================================================ 3. Family 2
  private def rescueSecret(i: Int) = h(ascii("airlock/watchtower-secret/r_i"), int4(i))
  private lazy val rLeafCache = scala.collection.mutable.Map.empty[Int, Array[Byte]]
  private def rLeaf(i: Int) = rLeafCache.getOrElseUpdate(i, rescueLeafAst(h(rescueSecret(i)), dAHash))
  private def aAddr(i: Int) = mkAddr(i, proveDlogLeafAst(ge(ecKey("airlock", i))), h(rLeaf(i)), "airlock")
  private def aBox(i: Int, value: Long = 5 * ERG, tokens: Seq[(Array[Byte], Long)] = Seq.empty, label: String = "") =
    makeBox(value, Wv2Template.tree(aAddr(i).root), H - 100 - (i % 50), s"airlock-$i-$label", tokens)
  private def rescue(i: Int, r: Array[Byte] = null) = pqAnchorVars(aAddr(i), rLeaf(i), rescueVars(if (r == null) rescueSecret(i) else r))

  test("9. Quantum Airlock: solo (ERG + tokens), O(1) fold-free multi-address batch, isolated negatives") {
    val leafExpr = parseStandalone(rLeaf(0))
    assert(countNodes(leafExpr, _.isInstanceOf[Fold[_, _]]) == 0 && countNodes(leafExpr, _.isInstanceOf[ForAll[_]]) == 1,
      "rescue leaf must be fold-free (one token forall only)")
    info(s"rescue leaf ${rLeaf(0).length} B (fold-free), D_A ${dAStub._2.length} B")
    // solo
    val bt = aBox(1, tokens = Seq(tok -> 1000L), label = "solo-tok")
    accepts(verifyTx(H, Vector(bt), Vector.empty, Vector(cand(bt.value - Fee, dATree, tokens = tokensOf(bt)), feeOut()), Vector(rescue(1))), "solo with tokens")
    val be = aBox(2, label = "solo-erg")
    accepts(verifyTx(H, Vector(be), Vector.empty, Vector(cand(be.value - Fee, dATree), feeOut()), Vector(rescue(2))), "solo ERG only")
    // batch over distinct addresses
    for (n <- Seq(2, 10)) {
      val ins = (0 until n).map(i => aBox(10 + i, value = ERG, label = s"batch$n")).toVector
      val r = accepts(verifyTx(H, ins, Vector.empty, Vector(cand(n * ERG - Fee, dATree), feeOut()), ins.indices.map(i => rescue(10 + i))), s"batch N=$n")
      info(s"airlock batch N=$n script cost per input ${r.perInput.map(_._2).distinct.mkString(",")}")
    }
    // negatives (single change each)
    val b = aBox(3, label = "neg")
    def solo(outs: IndexedSeq[ErgoBoxCandidate], vars: Map[Byte, Any] = rescue(3), in: ErgoBox = b) = verifyTx(H, Vector(in), Vector.empty, outs, Vector(vars))
    accepts(solo(Vector(cand(b.value - Fee, dATree), feeOut())), "control honest solo")
    rejects(solo(Vector(cand(b.value - Fee, attTree), feeOut())), Set(0), "wrong D_A")
    rejects(solo(Vector(cand(b.value - 3000000L, dATree), feeOut(3000000L))), Set(0), "fee > 2,000,000")
    rejects(solo(Vector(cand(b.value - Fee - ERG, dATree), feeOut(), cand(ERG, attTree))), Set(0), "3rd output skim")
    rejects(solo(Vector(cand(b.value - Fee, dATree), feeOut()), rescue(3, rescueSecret(4))), Set(0), "wrong r_i")
    // M2: secret length isolated. The leaf commits to blake2b256 of a 31 / 33 B secret, so only `size == 32` rejects.
    for (len <- Seq(31, 33)) {
      val sec = h(ascii(s"airlock/odd-length/$len")).padTo(len, 9.toByte).take(len)
      val leaf = rescueLeafAst(h(sec), dAHash)
      val addr = mkAddr(500 + len, proveDlogLeafAst(ge(ecKey("airlock-len", len))), h(leaf), "airlock-len")
      val bx = makeBox(5 * ERG, Wv2Template.tree(addr.root), H - 100, s"airlock-len-$len")
      rejects(solo(Vector(cand(bx.value - Fee, dATree), feeOut()), pqAnchorVars(addr, leaf, rescueVars(sec)), bx), Set(0), s"r_i of $len B (hash matches)")
    }
    rejects(solo(Vector(cand(b.value - Fee, dATree, regs = Map(R4 -> IntConstant(1))), feeOut())), Set(0), "OUTPUTS(0) R4 Int stuffing")
    // a Coll[Byte] R4 read as R4[Int] raises InvalidType in sigma-state 6.0.x: rejected, but as an evaluation exception
    rejects(solo(Vector(cand(b.value - Fee, dATree, regs = Map(R4 -> ByteArrayConstant(Array[Byte](1)))), feeOut())), Set(0), "OUTPUTS(0) R4 bytes stuffing",
      kind = EvalException)
    rejects(solo(Vector(cand(b.value - Fee, dATree, created = H - 6), feeOut())), Set(0), "stale OUTPUTS(0) creationHeight")
    rejects(solo(Vector(cand(b.value - Fee, dATree), new ErgoBoxCandidate(Fee, FeeTree, H, Colls.emptyColl, Map(R4 -> ByteArrayConstant(new Array[Byte](64)))))),
      Set(0), "fee output register stuffing > 120 B")
    // M2: fee output R4[Int] isolated (the stuffed fee output still fits 120 B)
    locally {
      val feeR4 = new ErgoBoxCandidate(Fee, FeeTree, H, Colls.emptyColl, Map(R4 -> IntConstant(1)))
      assert(feeR4.bytesWithNoRef.length <= 120, s"fee R4[Int] fixture ${feeR4.bytesWithNoRef.length} B")
      rejects(solo(Vector(cand(b.value - Fee, dATree), feeR4)), Set(0), "fee output R4[Int] stuffing within 120 B")
    }
    val small = aBox(4, value = 4000000L, label = "small")
    accepts(solo(Vector(cand(2000000L, dATree), feeOut()), rescue(4), small), "control OUTPUTS(0) = 2,000,000")
    // M2: minimum value isolated (fee stays exactly 2,000,000)
    val small1 = aBox(4, value = 3999999L, label = "small-1")
    rejects(solo(Vector(cand(1999999L, dATree), feeOut()), rescue(4), small1), Set(0), "OUTPUTS(0) = 1,999,999 with fee 2,000,000")
    // ergo#2251 size boundary: OUTPUTS(0).bytesWithoutRef 825 accepted, 826 rejected (solo, tokens forced equal to SELF)
    def sizedTokens(target: Int): Seq[(Array[Byte], Long)] = (for { n <- (1 to 30).iterator; e <- (0 to 4 * n).iterator } yield
      (0 until n).map { k => h(ascii(s"t$k")) -> (1L << (7 * math.max(0, math.min(4, e - 4 * k)))) })
      .find(ts => cand(5 * ERG - Fee, dATree, tokens = ts).bytesWithNoRef.length == target).get
    for ((size, expect) <- Seq(825 -> true, 826 -> false)) {
      val ts = sizedTokens(size); val bx = aBox(5, tokens = ts, label = s"size-$size")
      val outs = Vector(cand(bx.value - Fee, dATree, tokens = ts), feeOut())
      assert(outs(0).bytesWithNoRef.length == size)
      val r = solo(outs, rescue(5), bx)
      if (expect) accepts(r, s"OUTPUTS(0) $size B") else rejects(r, Set(0), s"OUTPUTS(0) $size B")
    }
    // multi-input token safety
    val m1 = aBox(6, value = ERG, label = "m1"); val m2 = aBox(7, value = ERG, label = "m2"); val m2t = aBox(7, value = ERG, tokens = Seq(tok -> 5L), label = "m2t")
    val mOut = Vector(cand(2 * ERG - Fee, dATree), feeOut())
    accepts(verifyTx(H, Vector(m1, m2), Vector.empty, mOut, Vector(rescue(6), rescue(7))), "control multi-in ERG only")
    rejects(verifyTx(H, Vector(m1, m2t), Vector.empty, Vector(cand(2 * ERG - Fee, dATree, tokens = tokensOf(m2t)), feeOut()),
      Vector(rescue(6), rescue(7))), Set(0, 1), "multi-in with tokens on SELF (carried)")
    rejects(verifyTx(H, Vector(m1, m2t), Vector.empty, mOut, Vector(rescue(6), rescue(7))), Set(0, 1), "multi-in with tokens on SELF (burned)")
    val coll0 = makeBox(ERG, trueTree, H - 10, "collateral-erg"); val collT = makeBox(ERG, trueTree, H - 10, "collateral-tok", Seq(tok -> 9L))
    val m3Out = Vector(cand(3 * ERG - Fee, dATree), feeOut())
    accepts(verifyTx(H, Vector(m1, m2, coll0), Vector.empty, m3Out, Vector(rescue(6), rescue(7), Map.empty)), "control token-free collateral input")
    rejects(verifyTx(H, Vector(m1, m2, collT), Vector.empty, m3Out, Vector(rescue(6), rescue(7), Map.empty)), Set(0, 1),
      "multi-in with collateral tokens on another input")
    rejects(verifyTx(H, Vector(m1, m2), Vector.empty, Vector(cand(2 * ERG - Fee - 1, dATree), feeOut(Fee + 1)), Vector(rescue(6), rescue(7))),
      Set(0, 1), "batch short by 1 nanoERG (fee 2,000,001)")
    // builder guards
    assert(Try(rescueLeafAst(h(rescueSecret(0)), QuantumVaultContracts.CanonicalMinerFeePropHash)).isFailure, "destPropHash == minerFeePropHash")
    assert(Try(rescueLeafAst(h(rescueSecret(0)).take(31), dAHash)).isFailure, "rescueSecretHash must be 32 B")
  }

  // ================================================================================================ 4. Family 3
  test("10. Arm-then-finalize timelock: bounded R5, origin-bound R4, 4,000,000 / 825 B arm budget, finalize, vetoes only to D_A") {
    val owner = ecKey("arm-owner", 0)
    val r = h(ascii("arm-vault/watchtower-secret"))
    val armed = armedBoxTree(h(r), dAHash, HV)
    val armLeaf = armLeafAst(ge(owner), armed.propHash)
    val restAddr = mkAddr(0, armLeaf, HV, "arm-vault")
    val rest = makeBox(1000 * ERG, Wv2Template.tree(restAddr.root), H - 1000, "whale-rest", Seq(tok -> 1000000L))
    val aValue = rest.value - Fee
    val deadline = H.toLong + 722
    val finalOuts = Vector(cand(aValue - Fee, payTree, tokens = tokensOf(rest)), feeOut())
    val digest = armOutputsDigest(rest.id, deadline, finalOuts)
    def armedOut(created: Int = H, r5: Long = deadline, r6: Array[Byte] = rest.id, tokens: Seq[(Array[Byte], Long)] = tokensOf(rest), tree: ErgoTree = armed.tree) =
      cand(aValue, tree, created, tokens, Map(R4 -> ByteArrayConstant(digest), R5 -> LongConstant(r5), R6 -> ByteArrayConstant(r6)))
    def arm(out0: ErgoBoxCandidate, provers: Map[Int, Array[Byte] => Array[Byte]] = Map(0 -> schnorr(owner))) =
      verifyTx(H, Vector(rest), Vector.empty, Vector(out0, feeOut()), Vector(classicalSpendVars(restAddr)), provers)
    val armRes = accepts(arm(armedOut()), "arm PASS")
    info(s"arm leaf ${armLeaf.length} B, Armed Box tree ${armed.treeBytes.length} B, arm cost ${armRes.cost}")
    accepts(arm(armedOut(r5 = H + 720L)), "arm R5 = HEIGHT + 720 boundary")
    accepts(arm(armedOut(r5 = H + 725L)), "arm R5 = HEIGHT + 725 boundary")
    rejects(arm(armedOut(r5 = H + 719L)), Set(0), "arm R5 = HEIGHT + 719")
    rejects(arm(armedOut(r5 = H + 726L)), Set(0), "arm R5 = HEIGHT + 726")
    rejects(arm(armedOut(r5 = Long.MaxValue)), Set(0), "arm R5 = Long.MaxValue")
    rejects(arm(armedOut(created = H - 10)), Set(0), "backdated creationHeight HEIGHT - 10")
    accepts(arm(armedOut(created = H - 2)), "creationHeight HEIGHT - 2 control")
    rejects(arm(armedOut(r6 = h(ascii("other-origin")))), Set(0), "R6 not the origin box id")
    rejects(arm(armedOut(tokens = Seq.empty)), Set(0), "arm dropping tokens")
    rejects(arm(armedOut(tree = attTree)), Set(0), "leaf 0 paying an arbitrary destination")
    rejects(arm(armedOut(), Map.empty), Set(0), "arm without owner Schnorr proof")

    // I1: value floor and token budget, end to end (arm -> immediate veto)
    def regsFor(box: ErgoBox, r4: Array[Byte], r5: Long = deadline) =
      Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]](R4 -> ByteArrayConstant(r4), R5 -> LongConstant(r5), R6 -> ByteArrayConstant(box.id))
    def restWith(value: Long, tokens: Seq[(Array[Byte], Long)], label: String) =
      makeBox(value, Wv2Template.tree(restAddr.root), H - 1000, label, tokens)
    def armTx(src: ErgoBox, outValue: Long, fee: Long = Fee): (TxRes, ErgoBoxCandidate) = {
      val out = cand(outValue, armed.tree, H, tokensOf(src), regsFor(src, digest))
      (verifyTx(H, Vector(src), Vector.empty, Vector(out, feeOut(fee)), Vector(classicalSpendVars(restAddr)), Map(0 -> schnorr(owner))), out)
    }
    /** R1A-I3: the Armed Box a veto spends is the real OUTPUTS(0) of the accepted signed Arm transaction (its txId, index 0). */
    def armedOutput(res: TxRes, out: ErgoBoxCandidate): ErgoBox = {
      assert(res.ok, s"arm transaction must be accepted before its Armed Box is spent: ${res.perInput}")
      val ab = res.tx.outputs(0)
      assert(ab.transactionId == res.tx.id && ab.index == 0.toShort, "Armed Box must carry the signed Arm txId and output index 0")
      assert(Arrays.equals(ab.id, out.toBox(res.tx.id, 0.toShort).id), "armedBox.id == armSignedTx.outputs(0).id (recomputed from txId, index 0)")
      assert(Arrays.equals(ab.bytesWithNoRef, out.bytesWithNoRef), "Armed Box content must equal the Arm OUTPUTS(0) candidate")
      ab
    }
    def airlockVeto(ab: ErgoBox, toDest: Long, fee: Long) =
      verifyTx(H, Vector(ab), Vector.empty, Vector(cand(toDest, dATree, tokens = tokensOf(ab)), feeOut(fee)), Vector(armAirlockVetoVars(r)))
    def slhVeto(ab: ErgoBox, toDest: Long, fee: Long) = {
      val outs = Vector(cand(toDest, dATree, tokens = tokensOf(ab)), feeOut(fee))
      verifyTx(H, Vector(ab), Vector.empty, outs, Vector(armSlhDsaVetoVars(sign(kp, accountTxDigest(AccountDomainMainnet, ab, Vector(ab), Vector.empty, outs)), V)))
    }
    locally {
      val src = restWith(6000000L, Seq(tok -> 7L), "rest-4m")
      val (res, out) = armTx(src, 4000000L)
      accepts(res, "arm at exactly 4,000,000 nanoERG")
      val ab = armedOutput(res, out)
      accepts(airlockVeto(ab, 2000000L, 2000000L), "immediate airlock veto from 4,000,000: 2,000,000 to D_A + 2,000,000 fee")
      accepts(airlockVeto(ab, 2900000L, 1100000L), "immediate airlock veto from 4,000,000: 2,900,000 to D_A + 1,100,000 fee")
      accepts(slhVeto(ab, 2000000L, 2000000L), "immediate SLH-DSA veto from 4,000,000: 2,000,000 to D_A + 2,000,000 fee")
      val src1 = restWith(5999999L, Seq(tok -> 7L), "rest-4m-minus-1")
      rejects(armTx(src1, 3999999L)._1, Set(0), "arm at 3,999,999 nanoERG")
    }
    locally {
      // Armed Box candidate size boundary: 825 B accepted (and immediately vetoable to D_A), 826 B rejected
      val values = Seq(4000000L, ERG, 1000 * ERG, 5000 * ERG)
      val sized = (for { v <- values.iterator; n <- (1 to 8).iterator; e <- (0 to 8 * n).iterator } yield {
        val ts = (0 until n).map { k => h(ascii(s"arm-t$k")) -> (1L << (7 * math.max(0, math.min(8, e - 8 * k)))) }
        (v, ts, cand(v, armed.tree, H, ts, regsFor(rest, digest)).bytesWithNoRef.length)
      }).toVector
      val fit  = sized.filter(_._3 <= 825).maxBy(_._3)
      val over = sized.filter(_._3 > 825).minBy(_._3)
      info(s"Armed Box candidate token budget: largest reachable <= 825 B is ${fit._3} B (${fit._2.size} tokens), smallest > 825 B is ${over._3} B (${over._2.size} tokens)")
      val srcFit = restWith(fit._1 + Fee, fit._2, s"rest-fit-${fit._3}")
      val (fitRes, fitOut) = armTx(srcFit, fit._1)
      assert(fitOut.bytesWithNoRef.length == fit._3)
      accepts(fitRes, s"arm with ${fit._3} B Armed Box candidate")
      val abFit = armedOutput(fitRes, fitOut)
      assert(cand(fit._1 - Fee, dATree, tokens = fit._2).bytesWithNoRef.length <= 825)
      accepts(airlockVeto(abFit, fit._1 - Fee, Fee), s"airlock veto of the ${fit._3} B Armed Box fits the 825 B D_A bound")
      val srcOver = restWith(over._1 + Fee, over._2, s"rest-over-${over._3}")
      val (overRes, overOut) = armTx(srcOver, over._1)
      assert(overOut.bytesWithNoRef.length == over._3)
      rejects(overRes, Set(0), s"arm with oversized ${over._3} B Armed Box candidate (token set too large)")
      // exact 825 / 826 boundary: one token, an unconstrained R7 pad sets the candidate size byte for byte
      for ((size, expect) <- Seq(825 -> true, 826 -> false)) {
        val src = restWith(ERG + Fee, Seq(tok -> 7L), s"rest-pad-$size")
        def padRegs(k: Int) = regsFor(src, digest) + (R7 -> ByteArrayConstant(new Array[Byte](k)))
        def padded(k: Int) = cand(ERG, armed.tree, H, tokensOf(src), padRegs(k))
        val kPad = (0 to 300).find(k => padded(k).bytesWithNoRef.length == size).get
        val out = padded(kPad)
        val res = verifyTx(H, Vector(src), Vector.empty, Vector(out, feeOut()), Vector(classicalSpendVars(restAddr)), Map(0 -> schnorr(owner)))
        if (expect) {
          accepts(res, "arm with an exactly 825 B Armed Box candidate")
          val ab = armedOutput(res, out)
          accepts(airlockVeto(ab, ERG - Fee, Fee), "airlock veto of the 825 B Armed Box to D_A")
        } else rejects(res, Set(0), "arm with an 826 B Armed Box candidate")
      }
    }

    // R1A-I3: the Armed Box spent by finalize and both vetoes is the real OUTPUTS(0) of the accepted "arm PASS" transaction
    val aBoxA = armedOutput(armRes, armedOut())
    val fin = armFinalizeVars()
    rejects(verifyTx(deadline.toInt - 1, Vector(aBoxA), Vector.empty, finalOuts, Vector(fin)), Set(0), "early finalize r5 - 1")
    val tampered = Vector(cand(aValue - Fee, attTree, tokens = tokensOf(rest)), feeOut())
    rejects(verifyTx(deadline.toInt, Vector(aBoxA), Vector.empty, tampered, Vector(fin)), Set(0), "tampered final outputs")
    val finRes = accepts(verifyTx(deadline.toInt, Vector(aBoxA), Vector.empty, finalOuts, Vector(fin)), "honest finalize at r5, 0 signatures (portable var(7))")
    accepts(verifyTx(deadline.toInt, Vector(aBoxA), Vector.empty, finalOuts, Vector(armFinalizeVars(dummy = false))), "finalize without var(7) (lazy sigma-state only)")
    // piggyback: outputs committed for an extra 1 ERG, so only INPUTS.size == 1 rejects
    locally {
      val pigOuts = Vector(cand(aValue - Fee + ERG, payTree, tokens = tokensOf(rest)), feeOut())
      val pigA = makeBox(aValue, armed.tree, H, "armed-A-pig", tokensOf(rest), Map(R4 -> ByteArrayConstant(armOutputsDigest(rest.id, deadline, pigOuts)),
        R5 -> LongConstant(deadline), R6 -> ByteArrayConstant(rest.id)))
      rejects(verifyTx(deadline.toInt, Vector(pigA, makeBox(ERG, trueTree, H, "piggy")), Vector.empty, pigOuts, Vector(fin, Map.empty)), Set(0),
        "multi-input finalize piggyback")
    }
    // instant airlock veto at +0 (same height as arm)
    val vetoOuts = Vector(cand(aValue - Fee, dATree, tokens = tokensOf(rest)), feeOut())
    val vetoVars = armAirlockVetoVars(r)
    val vetoA = accepts(verifyTx(H, Vector(aBoxA), Vector.empty, vetoOuts, Vector(vetoVars)), "instant airlock veto at +0 (portable var(7))")
    accepts(verifyTx(H, Vector(aBoxA), Vector.empty, vetoOuts, Vector(armAirlockVetoVars(r, dummy = false))), "airlock veto without var(7) (lazy sigma-state only)")
    rejects(verifyTx(H, Vector(aBoxA), Vector.empty, vetoOuts, Vector(armAirlockVetoVars(h(ascii("guess"))))), Set(0), "veto wrong r")
    rejects(verifyTx(H, Vector(aBoxA), Vector.empty, Vector(cand(aValue - Fee, attTree, tokens = tokensOf(rest)), feeOut()), Vector(vetoVars)), Set(0),
      "veto to attacker")
    // R1A-M3 (B1 symmetry): each airlock veto below reveals the correct r, so only the destPropHash guard rejects
    val fresh = mkAddr(0, armLeaf, HV, "arm-vault", sQ = Some(h(ascii("arm-vault/salt-Q/rotated"))))
    assert(Arrays.equals(fresh.lC, restAddr.lC) && !Arrays.equals(fresh.root, restAddr.root), "rotated root keeps armLeaf, changes only s_Q")
    rejects(verifyTx(H, Vector(aBoxA), Vector.empty, Vector(cand(aValue - Fee, Wv2Template.tree(restAddr.root), tokens = tokensOf(rest)), feeOut()),
      Vector(vetoVars)), Set(0), "airlock veto back to the original resting root (classical arm leaf alive)")
    rejects(verifyTx(H, Vector(aBoxA), Vector.empty, Vector(cand(aValue - Fee, Wv2Template.tree(fresh.root), tokens = tokensOf(rest)), feeOut()),
      Vector(vetoVars)), Set(0), "airlock veto to a rotated root retaining armLeaf")
    // B1: instant SLH-DSA veto at +0, only to the precommitted pure PQ vault D_A (destPropHash)
    def pqVeto(outs: IndexedSeq[ErgoBoxCandidate], sigMut: Array[Byte] => Array[Byte] = identity): TxRes =
      verifyTx(H, Vector(aBoxA), Vector.empty, outs,
        Vector(armSlhDsaVetoVars(sigMut(sign(kp, accountTxDigest(AccountDomainMainnet, aBoxA, Vector(aBoxA), Vector.empty, outs))), V)))
    val pqOuts = Vector(cand(aValue - Fee, dATree, tokens = tokensOf(rest)), feeOut())
    val vetoQ = accepts(pqVeto(pqOuts), "instant SLH-DSA veto at +0 to D_A (64 B pure PQ vault)")
    rejects(pqVeto(pqOuts, s => { val f = s.clone(); f(3000) = (f(3000) ^ 0x04).toByte; f }), Set(0), "SLH-DSA veto bit flip")
    // isolated: each destination below is correctly signed by V, so only the destPropHash guard rejects
    rejects(pqVeto(Vector(cand(aValue - Fee, Wv2Template.tree(restAddr.root), tokens = tokensOf(rest)), feeOut())), Set(0),
      "SLH-DSA veto back to the original resting root (classical arm leaf alive)")
    rejects(pqVeto(Vector(cand(aValue - Fee, Wv2Template.tree(fresh.root), tokens = tokensOf(rest)), feeOut())), Set(0),
      "SLH-DSA veto to a rotated root retaining armLeaf")
    rejects(pqVeto(Vector(cand(aValue - Fee, armed.tree, tokens = tokensOf(rest), regs = Map(R4 -> ByteArrayConstant(digest), R5 -> LongConstant(deadline),
      R6 -> ByteArrayConstant(rest.id))), feeOut())), Set(0), "SLH-DSA veto re-creating the Armed Box")
    rejects(pqVeto(Vector(cand(aValue - Fee, dATree), feeOut())), Set(0), "SLH-DSA veto to D_A burning SELF.tokens")
    rejects(pqVeto(Vector(cand(aValue - Fee, dATree, tokens = tokensOf(rest)), feeOut(1000000L), cand(1000000L, attTree))), Set(0),
      "SLH-DSA veto to D_A with a third skim output (conservation and fee bounds still met)")
    info(s"finalize cost ${finRes.cost}, airlock veto cost ${vetoA.cost}, SLH-DSA veto cost ${vetoQ.cost}")
    assert(Try(armedBoxTree(h(r), QuantumVaultContracts.CanonicalMinerFeePropHash, HV)).isFailure, "destPropHash == minerFeePropHash")
  }

  // ================================================================================================ 5. Wave 2
  private final class ArmFixture(label: String) {
    val owner    = ecKey("arm-owner", 0)
    val r        = h(ascii("arm-vault/watchtower-secret"))
    val armed    = armedBoxTree(h(r), dAHash, HV)
    val armLeaf  = armLeafAst(ge(owner), armed.propHash)
    val restAddr = mkAddr(0, armLeaf, HV, "arm-vault")
    val rest     = makeBox(1000 * ERG, Wv2Template.tree(restAddr.root), H - 1000, s"whale-rest-$label", Seq(tok -> 1000000L))
    val aValue   = rest.value - Fee
    val deadline = H.toLong + 722
    val finalOuts = Vector(cand(aValue - Fee, payTree, tokens = tokensOf(rest)), feeOut())
    val digest   = armOutputsDigest(rest.id, deadline, finalOuts)
    val armOut   = cand(aValue, armed.tree, H, tokensOf(rest),
      Map(R4 -> ByteArrayConstant(digest), R5 -> LongConstant(deadline), R6 -> ByteArrayConstant(rest.id)))
  }

  test("12. Armed Box late-finalize window: finalize at R5 + 21,599 passes, R5 + 21,600 rejected, both vetoes still pass at R5 + 21,600") {
    assert(ArmFinalizeMaxDelay == 21600 && ArmFinalizeMaxDelay.toLong * 48 < StoragePeriod, "window must stay far below the storage period")
    val f = new ArmFixture("late")
    import f._
    val armRes = accepts(verifyTx(H, Vector(rest), Vector.empty, Vector(armOut, feeOut()), Vector(classicalSpendVars(restAddr)), Map(0 -> schnorr(owner))),
      "arm PASS")
    val ab = armRes.tx.outputs(0)
    assert(ab.transactionId == armRes.tx.id && Arrays.equals(ab.bytesWithNoRef, armOut.bytesWithNoRef))
    val fin = armFinalizeVars()
    val last = deadline.toInt + ArmFinalizeMaxDelay - 1
    val expired = deadline.toInt + ArmFinalizeMaxDelay
    accepts(verifyTx(deadline.toInt, Vector(ab), Vector.empty, finalOuts, Vector(fin)), "finalize at R5")
    accepts(verifyTx(last, Vector(ab), Vector.empty, finalOuts, Vector(fin)), "finalize at R5 + 21,599 (last valid height)")
    rejects(verifyTx(expired, Vector(ab), Vector.empty, finalOuts, Vector(fin)), Set(0), "finalize at R5 + 21,600 (window closed)")
    rejects(verifyTx(deadline.toInt + StoragePeriod, Vector(ab), Vector.empty, finalOuts, Vector(fin)), Set(0), "finalize after a full storage period")
    rejects(verifyTx(expired, Vector(ab), Vector.empty, finalOuts, Vector(armFinalizeVars(dummy = false))), Set(0),
      "finalize at R5 + 21,600 without var(7) (lazy sigma-state only)")
    // expired Armed Boxes route to D_A through either veto; destination outputs are created at the spending height
    for (vh <- Seq(expired, deadline.toInt + StoragePeriod - 1)) {
      val outs = Vector(cand(aValue - Fee, dATree, vh, tokensOf(rest)), feeOut(created = vh))
      accepts(verifyTx(vh, Vector(ab), Vector.empty, outs, Vector(armAirlockVetoVars(r))), s"airlock veto at height R5 + ${vh - deadline}")
      accepts(verifyTx(vh, Vector(ab), Vector.empty, outs,
        Vector(armSlhDsaVetoVars(sign(kp, accountTxDigest(AccountDomainMainnet, ab, Vector(ab), Vector.empty, outs)), V))),
        s"SLH-DSA veto at height R5 + ${vh - deadline}")
    }
    // a veto still cannot pay anyone else after the window closes
    val bad = Vector(cand(aValue - Fee, payTree, expired, tokensOf(rest)), feeOut(created = expired))
    rejects(verifyTx(expired, Vector(ab), Vector.empty, bad, Vector(armAirlockVetoVars(r))), Set(0), "expired airlock veto to a non-D_A destination")
    info(s"Armed Box tree ${armed.treeBytes.length} B with the finalize window, arm leaf ${armLeaf.length} B")
  }

  /** Variant B rewritten by exactly the documented Variant C edits. */
  private def variantCFromB(b: String): String = {
    var c = b
    for (v <- Seq("b28", "b29", "raw1", "raw0", "raw2", "raw")) c = c.replace(s"if ($v < 0) $v.toInt + 256 else $v.toInt", s"$v.toInt.bitwiseAnd(255)")
    c.replace("idx35.slice(d, 15).fold(sigC, { (x: Coll[Byte], s: Int) =>", "stepBe4.slice(d, 15).fold(sigC, { (x: Coll[Byte], sb: Coll[Byte]) =>")
      .replace("sha256(cPrefix ++ s.toBytes ++ x)", "sha256(cPrefix ++ sb ++ x)")
  }

  test("13. Variant C SLH-DSA core: exact edit set over B, ACVP, bit-for-bit agreement with B, strictly lower script cost") {
    assert(variantCFromB(slhDsaSha2_128sHoistedCoreExpr("")) == slhDsaSha2_128sVariantCCoreExpr(""), "Variant C is not the exact documented rewrite of B")
    assert(!slhDsaSha2_128sVariantCCoreExpr("").contains("+ 256") && !slhDsaSha2_128sVariantCCoreExpr("").contains("s.toBytes"))
    assert(StepBe4.size == 15 && StepBe4.zipWithIndex.forall { case (b, i) => b.length == 4 && BigInt(1, b).toInt == i })
    // Variant B source stays exactly the documented 4-edit port of the frozen baseline
    assert(variantBFromBaseline(StatelessSlhDsaVaults.slhDsaSha2_128sCoreExpr("")) == slhDsaSha2_128sHoistedCoreExpr(""))

    def pureWith(core: String => String) = standalone(StatelessSlhDsaVaults.StatelessSlhDsaPureScript.replace(
      StatelessSlhDsaVaults.slhDsaSha2_128sCoreExpr("        "), core("        ")), StatelessSlhDsaVaults.pureEnv(kp.pkBytes, mainnet = true) ++ VariantCEnv)
    val pureB = pureWith(slhDsaSha2_128sHoistedCoreExpr)
    val pureC = pureWith(slhDsaSha2_128sVariantCCoreExpr)
    val vC = accountPqVerifierAst(kp.pkBytes, core = slhDsaSha2_128sVariantCCoreExpr)
    val (oBTree, oBBytes) = QuantumVaultContracts.compileV6(rawSlhDsaOracleScript(slhDsaSha2_128sHoistedCoreExpr), cryptoEnv)
    val (oCTree, oCBytes) = QuantumVaultContracts.compileV6(rawSlhDsaOracleScript(slhDsaSha2_128sVariantCCoreExpr), cryptoEnv)
    val (ctlTree, _)      = QuantumVaultContracts.compileV6(rawSlhDsaOracleScript(_ => "true"), cryptoEnv)
    val oracleBStandalone = QuantumVaultContracts.serializeStandaloneVerifier(oBTree)
    val oracleCStandalone = QuantumVaultContracts.serializeStandaloneVerifier(oCTree)
    assert(pureB.length == 1696 && V.length == 1375, "Variant B pins must not move")
    info(s"standalone AST: pure template B ${pureB.length} B -> C ${pureC.length} B; account V B ${V.length} B -> C ${vC.length} B; " +
      s"raw oracle B ${oracleBStandalone.length} B -> C ${oracleCStandalone.length} B (ErgoTree ${oBBytes.length} B -> ${oCBytes.length} B)")
    info(s"Variant C pins (sigma-state 6.0.3): pureC ${pureC.length} B ${Base16.encode(h(pureC))}, vC ${vC.length} B ${Base16.encode(h(vC))}")
    assert(pureC.length == 1711 && Base16.encode(h(pureC)) == "6ebe42046eeedafdf08ae78d9d4dfc8a05b40634ff99a4572313a97c9c8190a8", "pure template C pin")
    assert(vC.length == 1390 && Base16.encode(h(vC)) == "30426035f1fc9f423dcb198f11577383470f3b8e721ca8381b0b0eece90ee0dd", "account V C pin")
    // the Variant C step lambda folds over (Coll[Byte], Coll[Byte]): 2 appends, one sha256, no method call (no toBytes) and no index
    val cSteps = scala.collection.mutable.ArrayBuffer.empty[FuncValue]
    def findSteps(x: Any): Unit = x match {
      case f: FuncValue =>
        if (f.args.map(_._2) == Seq(STuple(SCollection(SByte), SCollection(SByte))) && countNodes(f.body, _.isInstanceOf[CalcSha256]) == 1) cSteps += f
        findSteps(f.body)
      case v: Value[_]     => v.asInstanceOf[Product].productIterator.foreach(findSteps)
      case t: Tuple2[_, _] => findSteps(t._1); findSteps(t._2)
      case o: Option[_]    => o.foreach(findSteps)
      case q: Seq[_]       => q.foreach(findSteps)
      case _               =>
    }
    findSteps(oCTree.toProposition(replaceConstants = true))
    assert(cSteps.size == 1, s"expected one Variant C step lambda, found ${cSteps.size}")
    val stepBody = cSteps.head.body
    assert(countNodes(stepBody, _.isInstanceOf[Append[_]]) == 2 && countNodes(stepBody, _.isInstanceOf[MethodCall]) == 0 &&
      countNodes(stepBody, _.isInstanceOf[ByIndex[_]]) == 0 && countNodes(stepBody, _.isInstanceOf[If[_]]) == 0, s"Variant C step body: $stepBody")

    val boxes = Seq(oBTree, oCTree, ctlTree).zipWithIndex.map { case (t, i) => makeBox(10 * ERG, t, H - 10, s"oracle-c-$i") }
    val outs  = Vector(cand(10 * ERG - Fee, payTree), feeOut())
    def run(i: Int, pk: Array[Byte], msg: Array[Byte], sig: Array[Byte]): TxRes =
      verifyTx(H, Vector(boxes(i)), Vector.empty, outs, Vector(Map(0.toByte -> pk, 1.toByte -> sig, 2.toByte -> msg)))
    def agree(pk: Array[Byte], msg: Array[Byte], sig: Array[Byte], expect: Boolean, label: String): (TxRes, TxRes) = {
      val (rb, rc) = (run(0, pk, msg, sig), run(1, pk, msg, sig))
      assert(rb.ok == expect && rc.ok == expect, s"$label: expected $expect, B=${rb.ok} C=${rc.ok}")
      assert(rb.perInput.map(_._1) == rc.perInput.map(_._1), s"$label: B and C verdict kinds differ ${rb.perInput} ${rc.perInput}")
      (rb, rc)
    }

    // NIST ACVP c719d09b pure external subset (every SLH-DSA-SHA2-128s case in the bundled resource)
    val stream = getClass.getResourceAsStream("/nist-acvp-slhdsa-pure-subset.json")
    val raw = try Source.fromInputStream(stream, StandardCharsets.UTF_8.name()).mkString finally stream.close()
    val caseRe = """"tcId"\s*:\s*(\d+),\s*"pk"\s*:\s*"([0-9A-Fa-f]+)",\s*"message"\s*:\s*"([0-9A-Fa-f]*)",\s*"context"\s*:\s*"([0-9A-Fa-f]*)",\s*"signature"\s*:\s*"([0-9A-Fa-f]+)",\s*"testPassed"\s*:\s*(true|false)""".r
    def hx(x: String) = if (x.isEmpty) Array.emptyByteArray else Base16.decode(x).get
    val acvp = caseRe.findAllMatchIn(raw).toVector
    assert(acvp.size == 4)
    var acvpValid, acvpFlipRejected = 0
    acvp.foreach { m =>
      val (pk, msg, ctx, sig) = (hx(m.group(2)), hx(m.group(3)), hx(m.group(4)), hx(m.group(5)))
      val expect = m.group(6).toBoolean && ctx.isEmpty
      agree(pk, msg, sig, expect, s"ACVP tc${m.group(1)}")
      if (expect) {
        acvpValid += 1
        for (off <- Seq(0, 16, 2928, 7855)) {
          val f = sig.clone(); f(off) = (f(off) ^ 0x80).toByte
          agree(pk, msg, f, expect = false, s"ACVP tc${m.group(1)} bit flip at $off"); acvpFlipRejected += 1
        }
      }
    }
    assert(acvpValid == 2 && acvpFlipRejected == 8)

    // deterministic and randomized-R signatures, negatives, cost
    val deltas = (0 until 3).flatMap { i =>
      val msg = h(ascii(s"variant-c-msg-$i"))
      Seq("det" -> sign(kp, msg), "rand" -> signRandomized(kp, msg, s"c$i")).map { case (kind, sig) =>
        val (rb, rc) = agree(kp.pkBytes, msg, sig, expect = true, s"$kind $i")
        val ctl = run(2, kp.pkBytes, msg, sig); assert(ctl.ok)
        for (off <- Seq(1, 100 + 997 * (i + 1), 2928 + 704 * i + 33, 7000 + i)) {
          val f = sig.clone(); f(off) = (f(off) ^ (1 << (off % 8))).toByte
          agree(kp.pkBytes, msg, f, expect = false, s"$kind $i flip $off")
        }
        val msg2 = msg.clone(); msg2(0) = (msg2(0) ^ 1).toByte
        agree(kp.pkBytes, msg2, sig, expect = false, s"$kind $i wrong message")
        val pk2 = kp.pkBytes.clone(); pk2(31) = (pk2(31) ^ 1).toByte
        agree(pk2, msg, sig, expect = false, s"$kind $i wrong pk root")
        (rb.cost - ctl.cost, rc.cost - ctl.cost)
      }
    }
    val meanB = deltas.map(_._1).sum.toDouble / deltas.size
    val meanC = deltas.map(_._2).sum.toDouble / deltas.size
    info(f"sigma-state 6.0.3 core script cost over ${deltas.size} signatures (minus the true-core control): " +
      f"B min/mean/max ${deltas.map(_._1).min}/$meanB%.1f/${deltas.map(_._1).max}, C min/mean/max ${deltas.map(_._2).min}/$meanC%.1f/${deltas.map(_._2).max} " +
      f"(${(meanC - meanB) * 100 / meanB}%+.2f%%)")
    assert(deltas.forall { case (b, c) => c < b }, s"Variant C must be strictly cheaper than B on every signature: $deltas")
  }

  // ================================================================================================ cross-version parity
  test("11. Cross-version byte parity: sigma-state 6.0.3 artifacts == ergo-6.0.8.jar (sigma-state 6.0.7) artifacts") {
    // blake2b256 values from promoted-hardened-608.log (unmodified ergo-6.0.8.jar compiling this exact source)
    val pinned = Seq(
      "pureAstB"    -> (1696, "629f07225d18f9141a20172bcaa66a793bcd160d2d0a6d8852ccf510e8b87edc"),
      "V"           -> (1375, "6f98ef381d0cea7e28e2a2a07cca2b85b1194d8e3025ebee382c24687b8adbb1"),
      "W_v2"        -> (459,  "7b4368d2fcf34372db3221a18c8bd7a945816b3d1ed02f207d2517b855ffb9f0"),
      "W_pure"      -> (363,  "3f6b633c1997cb20ced6d55f50ba3694b15fe25977e231c45fe7c52c03444e49"),
      "W_v2a"       -> (494,  "01ae3db27668b2ccee040e6dba2564ce357cf9af31ae1605761145b608380d9a"),
      "rescueLeaf0" -> (298,  "4a9e8f48468d95e50be57b466efaae2af373ca945b4ab498b299f350fc013763"),
      // armedTree / armLeaf: re-pinned after adding ArmFinalizeMaxDelay = 21600 (615 B -> 630 B)
      // and verified 13/13 byte-identical on unmodified ergo-6.0.8.jar (promoted-wire-608.log)
      "armedTree"   -> (630,  "f939d8da37357dd93e032a84f75a103834e6afbac1164db923593e5425580a46"),
      "armLeaf"     -> (304,  "8cf3f2daef16a5ffdf6ee9a44a2dfe20ec01170d7338ce0e9e0840d3d71a2810"),
      "C_R"         -> (356,  "a4a715cb61437c371afb0c8932cc70d3fa2659abb1287f88202ee7d5b05a5cfc"),
      "V_R"         -> (1797, "7f5f61ea1401e4b24d303cb7e956e0cb3d84e7213d59f51e17116ac001dfcec3"),
      "V_RG"        -> (1581, "be679c8c44ddbd646f055f76009c11b0b7bb075251ea0856443d7e259cd36ab0"))
    val pureScriptB = StatelessSlhDsaVaults.StatelessSlhDsaPureScript.replace(
      StatelessSlhDsaVaults.slhDsaSha2_128sCoreExpr("        "), slhDsaSha2_128sHoistedCoreExpr("        "))
    val armR = h(ascii("arm-vault/watchtower-secret"))
    val armed = armedBoxTree(h(armR), dAHash, HV)
    val zero = new Array[Byte](32)
    val local = Map(
      "pureAstB"    -> standalone(pureScriptB, StatelessSlhDsaVaults.pureEnv(kp.pkBytes, mainnet = true)),
      "V"           -> V,
      "W_v2"        -> Wv2Template.treeBytes(zero),
      "W_pure"      -> WpureTemplate.treeBytes(zero),
      "W_v2a"       -> Wv2AnchorIdxTemplate.treeBytes(zero),
      "rescueLeaf0" -> rLeaf(0),
      "armedTree"   -> armed.treeBytes,
      "armLeaf"     -> armLeafAst(ge(ecKey("arm-owner", 0)), armed.propHash),
      "C_R"         -> cR,
      "V_R"         -> rosenPqLeafAst(rosenPks),
      "V_RG"        -> rosenGuardPqLeafAst(h(ascii("rosen-guard-nft/test-only"))))
    val mismatches = pinned.collect { case (name, (len, hash)) if local(name).length != len || Base16.encode(h(local(name))) != hash =>
      s"$name: ${local(name).length} B ${Base16.encode(h(local(name)))} != pinned $len B $hash"
    }
    assert(mismatches.isEmpty, mismatches.mkString("; "))
    assert(Wv2Template.rootOff == 11 && WpureTemplate.rootOff == 11 && Wv2AnchorIdxTemplate.rootOff == 11)
  }
}
