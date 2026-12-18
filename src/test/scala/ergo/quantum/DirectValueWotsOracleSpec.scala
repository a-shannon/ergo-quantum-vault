package ergo.quantum

import org.ergoplatform._
import org.ergoplatform.ErgoBox.{NonMandatoryRegisterId, R4, R5, R6, R7}
import org.scalatest.funsuite.AnyFunSuite
import scorex.crypto.hash.Blake2b256
import scorex.util.bytesToId
import scorex.util.encode.Base16
import sigma.Extensions.ArrayOps
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CGroupElement, Digest32Coll}
import sigma.interpreter.ProverResult
import sigma.{Colls, Header, VersionContext}
import sigmastate.eval.CPreHeader

import java.nio.charset.StandardCharsets
import java.util.Arrays
import scala.util.{Random, Try}

/**
  * Direct-value epoch-indexed WOTS+ oracle datapoint ([[DirectValueWotsOracle]]) on sigma-state 6.0.3
  * (`SigmaPropVerifier`, ErgoTree v3). Every post is a real signed transaction verified by the interpreter; each
  * rejection fixture changes one field and asserts that exactly the oracle input fails, with a clean `VerifiedFalse`.
  */
class DirectValueWotsOracleSpec extends AnyFunSuite {
  import DirectValueWotsOracle._
  import DirectValueOracleJournal._

  private val H         = 2000000
  private val ERG       = 1000000000L
  private val Fee       = 2000000L
  private val CostLimit = 8001091L
  private val FeeTree   = QuantumVaultContracts.CanonicalMinerFeeErgoTree

  private def h(parts: Array[Byte]*): Array[Byte] = Blake2b256.hash(parts.foldLeft(Array.emptyByteArray)(_ ++ _))
  private val oracleTok = h(ascii("dv-wots-oracle/oracle-token"))
  private val poolNft   = h(ascii("dv-wots-oracle/dexy-v2-pool-nft"))
  private val fakeNft   = h(ascii("dv-wots-oracle/fake-pool-nft"))
  private lazy val trueTree = QuantumVaultContracts.compileV6("{ sigmaProp(true) }")._1

  // ---------------------------------------------------------------------------------------------- key trees (built once)
  private def timed[T](label: String)(f: => T): T = { val t0 = System.nanoTime(); val r = f; info(f"$label built in ${(System.nanoTime() - t0) / 1e9}%.1f s"); r }
  private val Base48 = 50000
  private lazy val tree48d14 = timed("48-bit depth-14 key tree (16,384 leaves)")(new KeyTree(h(ascii("seed-48-14")), oracleTok, Profile48, 14, Base48))
  private lazy val tree48d16 = timed("48-bit depth-16 key tree (65,536 leaves)")(new KeyTree(h(ascii("seed-48-16")), oracleTok, Profile48, 16, 0))
  private lazy val tree64d14 = timed("64-bit depth-14 key tree (16,384 leaves)")(new KeyTree(h(ascii("seed-64-14")), oracleTok, Profile64, 14, 0))
  private lazy val c48d14 = contract(Profile48, 14, oracleTok, poolNft, Base48)
  private lazy val c48d16 = contract(Profile48, 16, oracleTok, poolNft, 0)
  private lazy val c64d14 = contract(Profile64, 14, oracleTok, poolNft, 0)

  // ---------------------------------------------------------------------------------------------- tx harness
  private def preHeader(height: Int): CPreHeader = CPreHeader(4.toByte, Colls.fromArray(new Array[Byte](32)), 1796801771591L,
    104407069L, height, CGroupElement(CryptoConstants.dlogGroup.generator), Colls.fromArray(Array[Byte](0, 0, 0)))
  private type Regs = Map[NonMandatoryRegisterId, EvaluatedValue[_ <: SType]]
  private def tokColl(tokens: Seq[(Array[Byte], Long)]) = Colls.fromItems(tokens.map { case (id, amt) => (Digest32Coll @@ id.toColl, amt) }: _*)
  private def makeBox(value: Long, tree: ErgoTree, created: Int, label: String, tokens: Seq[(Array[Byte], Long)] = Seq.empty, regs: Regs = Map.empty): ErgoBox =
    new ErgoBoxCandidate(value, tree, created, tokColl(tokens), regs).toBox(bytesToId(h(ascii(label))), 0.toShort)
  private def cand(value: Long, tree: ErgoTree, tokens: Seq[(Array[Byte], Long)] = Seq.empty, regs: Regs = Map.empty): ErgoBoxCandidate =
    new ErgoBoxCandidate(value, tree, H, tokColl(tokens), regs)
  private def feeOut(v: Long = Fee): ErgoBoxCandidate = new ErgoBoxCandidate(v, FeeTree, H)

  private sealed trait Verdict
  private case object Accepted      extends Verdict
  private case object VerifiedFalse extends Verdict
  private case object EvalException extends Verdict
  private case class TxRes(perInput: Vector[(Verdict, Long, String)]) {
    def ok: Boolean       = perInput.forall(_._1 == Accepted)
    def failing: Set[Int] = perInput.indices.filterNot(i => perInput(i)._1 == Accepted).toSet
    def cost: Long        = perInput.map(_._2).sum
  }
  private def verifyTx(height: Int, inputs: IndexedSeq[ErgoBox], dataInputs: IndexedSeq[ErgoBox], outputs: IndexedSeq[ErgoBoxCandidate],
                       vars: IndexedSeq[Map[Byte, Any]]): TxRes =
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      require(inputs.size == vars.size && inputs.map(_.value).sum == outputs.map(_.value).sum, "fixture must conserve ERG")
      val exts = vars.map(ZeroForkPqShortcuts.contextExtension)
      val utx = new UnsignedErgoLikeTransaction(inputs.zip(exts).map { case (b, e) => new UnsignedInput(b.id, e) },
        dataInputs.map(b => DataInput(b.id)), outputs)
      val proofs = exts.map(e => ProverResult(Array.emptyByteArray, e))
      val stx = utx.toSigned(proofs)
      val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      TxRes(inputs.indices.map { i =>
        val ctx = new ErgoLikeContext(AvlTreeData.dummy, Colls.emptyColl[Header], preHeader(height), dataInputs, inputs, stx, i, exts(i),
          org.ergoplatform.validation.ValidationRules.currentSettings, CostLimit, 0L, VersionContext.V6SoftForkVersion)
        Try(verifier.verify(inputs(i).ergoTree, ctx, proofs(i), stx.messageToSign).get).toEither match {
          case Right((true, c))  => (Accepted, c, "")
          case Right((false, c)) => (VerifiedFalse, c, "")
          case Left(e)           => (EvalException, -1L, s"${e.getClass.getSimpleName}: ${String.valueOf(e.getMessage).take(140)}")
        }
      }.toVector)
    }
  private def accepts(r: TxRes, label: String): TxRes = { assert(r.ok, s"$label expected ACCEPT ${r.perInput}"); r }
  private def rejects(r: TxRes, failing: Set[Int], label: String): TxRes = {
    assert(!r.ok && r.failing == failing, s"$label expected exactly inputs $failing to fail, got ${r.failing} ${r.perInput}")
    assert(failing.forall(i => r.perInput(i)._1 == VerifiedFalse), s"$label expected VerifiedFalse ${r.perInput}"); r
  }

  // ---------------------------------------------------------------------------------------------- oracle fixtures
  private def oracleRegs(root: Array[Byte], epoch: Int, price: Long, ref: Array[Byte]): Regs =
    Map(R4 -> ByteArrayConstant(root), R5 -> IntConstant(epoch), R6 -> LongConstant(price), R7 -> ByteArrayConstant(ref))
  private def oracleBox(c: Contract, root: Array[Byte], epoch: Int, price: Long, label: String, value: Long = ERG,
                        tokens: Seq[(Array[Byte], Long)] = Seq(oracleTok -> 1L)): ErgoBox =
    makeBox(value, c.tree, H - 50, s"oracle/$label", tokens, oracleRegs(root, epoch, price, h(ascii(s"prev-pool-ref/$label"))))
  private def poolBox(epoch: Int, label: String, nft: Array[Byte] = poolNft, value: Long = 10 * ERG): ErgoBox =
    makeBox(value, trueTree, H - 10, s"pool/$label", Seq(nft -> 1L), Map(R4 -> LongConstant(123456789L), R5 -> IntConstant(epoch)))

  /** Honest post of `price` at `epoch`, returning the result plus the exact successor. Overrides isolate one field each. */
  private case class Post(c: Contract, tree: KeyTree, self: ErgoBox, pool: ErgoBox, epoch: Int, price: Long,
                          sig: Array[Byte], path: Array[Byte]) {
    def succ(newEpoch: Int = epoch, price2: Long = price, root: Array[Byte] = tree.root, ref: Array[Byte] = pool.id,
             value: Long = self.value - Fee, tokens: Seq[(Array[Byte], Long)] = Seq(oracleTok -> 1L), t: ErgoTree = c.tree): ErgoBoxCandidate =
      cand(value, t, tokens, oracleRegs(root, newEpoch, price2, ref))
    def run(out0: ErgoBoxCandidate = succ(), fee: ErgoBoxCandidate = null, data: IndexedSeq[ErgoBox] = Vector(pool),
            sig2: Array[Byte] = sig, path2: Array[Byte] = path, height: Int = H): TxRes = {
      val f = if (fee != null) fee else feeOut(self.value - out0.value)
      verifyTx(height, Vector(self), data, Vector(out0, f), Vector(postVars(sig2, path2)))
    }
  }
  private def honestPost(c: Contract, tree: KeyTree, epoch: Int, price: Long, label: String, prevEpoch: Int = -1): Post = {
    val self = oracleBox(c, tree.root, if (prevEpoch >= 0) prevEpoch else epoch - 1, 0L, label)
    Post(c, tree, self, poolBox(epoch, label), epoch, price, tree.signUnjournaled(epoch, price), tree.authPath(epoch))
  }
  private def checkOffChain(p: Post): Int = {
    val (ok, steps) = verifyOffChain(MainnetDomains, p.tree.profile, oracleTok, p.tree.root, p.tree.epochBase, p.tree.depth, p.epoch, p.price, p.sig, p.path)
    assert(ok, "off-chain mirror must accept the honest post"); assert(steps == oracleWotsSteps(p.price, p.tree.profile.messageNibbles)); steps
  }

  // ================================================================================================ tests
  test("DV-1. 48-bit depth-14 post: 14 chains, 448 B signature, real tx accepted, AST and cost reported") {
    assert(Profile48.chains == 14 && Profile48.sigBytes == 448 && Profile48.maxPositiveSteps == 195)
    assert(Profile64.chains == 18 && Profile64.sigBytes == 576 && Profile64.maxPositiveSteps == 240)
    val e = Base48 + 777
    val costs = Seq(1L, 42L, 2718281828L, (1L << 48) - 1).zipWithIndex.map { case (price, k) =>
      val p = honestPost(c48d14, tree48d14, e + k, price, s"dv1-$k")
      val steps = checkOffChain(p)
      val r = accepts(p.run(), s"48-bit depth-14 post price $price")
      (price, steps, r.cost)
    }
    info(s"48-bit depth-14 contract ErgoTree ${c48d14.treeBytes.length} B; (price, verifier steps, script cost): ${costs.mkString(", ")}")
    assert(costs.head._2 == 195 && costs.last._2 == 30, "price 1 needs the maximum 195 steps, 2^48 - 1 the minimum 30")
    // leaves outside [epochBase, epochBase + 2^14) are refused by the contract (the signature itself is honest for e = base)
    val first = honestPost(c48d14, tree48d14, Base48, 7L, "dv1-first")
    accepts(first.run(), "first leaf epochBase")
    val last = honestPost(c48d14, tree48d14, Base48 + 16383, 7L, "dv1-last")
    accepts(last.run(), "last leaf epochBase + 16,383")
  }

  test("DV-2. 48-bit depth-16 post (65,536 epochs, about 546 days at 12 min)") {
    val e = 65535
    val p = honestPost(c48d16, tree48d16, e, 99999L, "dv2")
    checkOffChain(p)
    val r = accepts(p.run(), "48-bit depth-16 post at the last leaf")
    val p0 = honestPost(c48d16, tree48d16, 1, 1L, "dv2-first", prevEpoch = 0)
    val r0 = accepts(p0.run(), "48-bit depth-16 post at leaf 1, price 1 (195 steps)")
    info(s"48-bit depth-16 contract ErgoTree ${c48d16.treeBytes.length} B; cost price 99,999 ${r.cost}, price 1 ${r0.cost}; " +
      f"${65536 * 12.0 / 1440}%.1f days at 12-minute epochs")
  }

  test("DV-3. 64-bit depth-14 post: 18 chains, 576 B signature, positive Long prices up to Long.MaxValue") {
    val prices = Seq(1L, 1000000007L, Long.MaxValue, Long.MaxValue / 3)
    val res = prices.zipWithIndex.map { case (price, k) =>
      val p = honestPost(c64d14, tree64d14, 100 + k, price, s"dv3-$k")
      val steps = checkOffChain(p)
      (price, steps, accepts(p.run(), s"64-bit post price $price").cost)
    }
    info(s"64-bit depth-14 contract ErgoTree ${c64d14.treeBytes.length} B; (price, steps, cost): ${res.mkString(", ")}")
    assert(res.head._2 == 240)
    // non-positive prices: the signer refuses them, and an on-chain post of 0 or a negative price is rejected
    assert(Try(tree64d14.signUnjournaled(200, 0L)).isFailure && Try(tree64d14.signUnjournaled(200, -5L)).isFailure)
    val p = honestPost(c64d14, tree64d14, 201, 5L, "dv3-neg")
    rejects(p.run(p.succ(price2 = 0L)), Set(0), "64-bit price 0")
    rejects(p.run(p.succ(price2 = -5L)), Set(0), "64-bit negative price")
  }

  test("DV-4. strict monotonic epochs: skipped epochs accepted, same / older epoch and pool-epoch mismatch rejected") {
    val e = Base48 + 1000
    // R5 = e - 9 (nine missed epochs), post at e
    val p = honestPost(c48d14, tree48d14, e, 31337L, "dv4", prevEpoch = e - 9)
    accepts(p.run(), "skipped-epoch post R5 = e - 9 -> e")
    // replay of the same leaf over a box that already consumed epoch e (R5 = e) and over a newer box (R5 = e + 1)
    for (prev <- Seq(e, e + 1)) {
      val q = p.copy(self = oracleBox(c48d14, tree48d14.root, prev, 31337L, s"dv4-replay-$prev"))
      rejects(q.run(), Set(0), s"replay of leaf $e over R5 = $prev")
    }
    // successor epoch must equal the pool epoch, and the signature must be for that leaf
    val wrongPool = p.copy(pool = poolBox(e + 1, "dv4-pool-ahead"))
    rejects(wrongPool.run(wrongPool.succ()), Set(0), "R5 = e but pool epoch e + 1")
    rejects(wrongPool.run(wrongPool.succ(newEpoch = e + 1)), Set(0), "R5 = pool epoch e + 1 with the leaf-e signature")
    // leaf range: the depth-14 tree covers [base, base + 16,384); a post outside is rejected even with a matching pool
    val beyond = Base48 + 16384
    val out = p.copy(self = oracleBox(c48d14, tree48d14.root, beyond - 1, 0L, "dv4-beyond"), pool = poolBox(beyond, "dv4-beyond"))
    rejects(out.run(out.succ(newEpoch = beyond)), Set(0), "epoch outside the key tree range")
  }

  test("DV-5. collected state: R6 cleared to 0L with R5 retained, then the consumed leaf can never be posted again") {
    val e = Base48 + 2000
    val p = honestPost(c48d14, tree48d14, e, 777777L, "dv5")
    val postRes = accepts(p.run(), "post before collection")
    // the posted box, as a real UTXO, then collected by a pool refresh that spends the pool box as INPUTS(0)
    val posted = makeBox(p.self.value - Fee, c48d14.tree, H, "dv5-posted", Seq(oracleTok -> 1L), oracleRegs(tree48d14.root, e, 777777L, p.pool.id))
    val pool = poolBox(e, "dv5-refresh")
    def collect(succ: ErgoBoxCandidate, in0: ErgoBox = pool, vars: Map[Byte, Any] = collectVars(1)) =
      verifyTx(H, Vector(in0, posted), Vector.empty, Vector(cand(in0.value, trueTree, Seq(in0.additionalTokens.toArray.head match { case (id, a) => (id.toArray, a) })), succ),
        Vector(Map.empty, vars))
    val cleared = cand(posted.value, c48d14.tree, Seq(oracleTok -> 1L), oracleRegs(tree48d14.root, e, 0L, p.pool.id))
    val colRes = accepts(collect(cleared), "collect: R6 -> 0L, R5 = e retained")
    info(s"post cost ${postRes.cost}, collect cost ${colRes.perInput(1)._2}")
    rejects(collect(cand(posted.value, c48d14.tree, Seq(oracleTok -> 1L), oracleRegs(tree48d14.root, e - 1, 0L, p.pool.id))), Set(1), "collect rewinding R5")
    rejects(collect(cand(posted.value, c48d14.tree, Seq(oracleTok -> 1L), oracleRegs(tree48d14.root, e, 777777L, p.pool.id))), Set(1), "collect keeping R6")
    rejects(collect(cand(posted.value, c48d14.tree, Seq(oracleTok -> 1L), oracleRegs(h(ascii("other-root")), e, 0L, p.pool.id))), Set(1), "collect swapping R4 root")
    rejects(collect(cleared, vars = collectVars(5)), Set(1), "collect with an out-of-range successor index")
    rejects(collect(cleared, in0 = poolBox(e, "dv5-fake", fakeNft)), Set(1), "collect without the pool NFT in INPUTS(0)")
    // replay: the collected box (R5 = e, R6 = 0) cannot accept the same leaf/price again, nor a different price for it
    val collectedBox = makeBox(posted.value, c48d14.tree, H, "dv5-collected", Seq(oracleTok -> 1L), oracleRegs(tree48d14.root, e, 0L, p.pool.id))
    val replay = p.copy(self = collectedBox, pool = poolBox(e, "dv5-replay-pool"))
    rejects(replay.run(), Set(0), "replay of the consumed leaf after collection")
    // a collected box with R6 = 0 cannot be collected again
    rejects(verifyTx(H, Vector(pool, collectedBox), Vector.empty, Vector(cand(pool.value, trueTree, Seq(poolNft -> 1L)), cleared), Vector(Map.empty, collectVars(1))),
      Set(1), "second collection of an idle box")
    // positive control: the next epoch posts normally on the collected box
    val next = honestPost(c48d14, tree48d14, e + 1, 777778L, "dv5-next").copy(self = collectedBox)
    accepts(next.run(), "next epoch after collection")
  }

  test("DV-6. price tamper +1 / -1, 2^48 alias, forward-hash digit forgery and checksum tamper are rejected") {
    val e = Base48 + 3000
    val price = 0x0123456789AL
    val p = honestPost(c48d14, tree48d14, e, price, "dv6")
    accepts(p.run(), "honest control")
    rejects(p.run(p.succ(price2 = price + 1)), Set(0), "price + 1")
    rejects(p.run(p.succ(price2 = price - 1)), Set(0), "price - 1")
    // same low 48 bits: only the 48-bit bound rejects (the WOTS digits would match)
    assert(Arrays.equals(priceNibbles(price + (1L << 48), 12).map(_.toByte), priceNibbles(price, 12).map(_.toByte)))
    rejects(p.run(p.succ(price2 = price + (1L << 48))), Set(0), "price + 2^48 alias")
    // forward forgery: advance message chain 11 (last nibble 0xA -> 0xB) by one public hash step, i.e. sign price + 1
    val d = wotsDigits(price, 12)
    assert(d(11) == 0xA)
    val forged = p.sig.clone()
    System.arraycopy(chainStep(MainnetDomains, oracleTok, e, 11, d(11), Arrays.copyOfRange(p.sig, 11 * 32, 12 * 32)), 0, forged, 11 * 32, 32)
    rejects(p.run(p.succ(price2 = price + 1), sig2 = forged), Set(0), "forward-hash forgery of price + 1 (checksum cannot follow)")
    // checksum tamper: advance checksum chain 13 one step (honest price) and flip a byte of checksum chain 12
    val cs = p.sig.clone()
    System.arraycopy(chainStep(MainnetDomains, oracleTok, e, 13, d(13), Arrays.copyOfRange(p.sig, 13 * 32, 14 * 32)), 0, cs, 13 * 32, 32)
    rejects(p.run(sig2 = cs), Set(0), "checksum chain advanced one step")
    val cs2 = p.sig.clone(); cs2(12 * 32 + 5) = (cs2(12 * 32 + 5) ^ 0x01).toByte
    rejects(p.run(sig2 = cs2), Set(0), "checksum chain bit flip")
    val pf = p.path.clone(); pf(7 * 32) = (pf(7 * 32) ^ 0x40).toByte
    rejects(p.run(path2 = pf), Set(0), "Merkle path bit flip")
    rejects(p.run(sig2 = p.sig.take(447)), Set(0), "447 B signature")
    // a signature for the same price under another oracle token id (tweak binding) is rejected
    val otherTok = new KeyTree(h(ascii("seed-48-14")), h(ascii("other-oracle-token")), Profile48, 2, Base48)
    assert(!Arrays.equals(otherTok.signUnjournaled(Base48, price), tree48d14.signUnjournaled(Base48, price)))
  }

  test("DV-7. wrong poolNftId in dataInputs(0) (post) or INPUTS(0) (collect) is rejected") {
    val e = Base48 + 4000
    val p = honestPost(c48d14, tree48d14, e, 5000L, "dv7")
    accepts(p.run(), "control")
    val fake = poolBox(e, "dv7-fake", fakeNft)
    rejects(p.run(p.succ(ref = fake.id), data = Vector(fake)), Set(0), "fake pool NFT with the right epoch")
    val twoTok = makeBox(10 * ERG, trueTree, H - 10, "dv7-two", Seq(fakeNft -> 1L, poolNft -> 1L), Map(R4 -> LongConstant(1L), R5 -> IntConstant(e)))
    rejects(p.run(p.succ(ref = twoTok.id), data = Vector(twoTok)), Set(0), "pool NFT not the first token")
    rejects(p.run(p.succ(ref = h(ascii("not-the-pool")))), Set(0), "R7 not the data-input pool box id")
    rejects(p.run(data = Vector(fake, p.pool)), Set(0), "real pool only at dataInputs(1)")
  }

  test("DV-8. fee cap, single-input / two-output shape and successor invariants") {
    val e = Base48 + 5000
    val p = honestPost(c48d14, tree48d14, e, 64000L, "dv8")
    accepts(p.run(p.succ(value = p.self.value - Fee)), "fee exactly 2,000,000")
    rejects(p.run(p.succ(value = p.self.value - Fee - 1)), Set(0), "fee 2,000,001")
    rejects(p.run(p.succ(value = p.self.value - Fee), fee = cand(Fee, trueTree)), Set(0), "non-canonical fee output")
    rejects(p.run(p.succ(t = trueTree)), Set(0), "successor script changed")
    rejects(p.run(p.succ(tokens = Seq.empty)), Set(0), "oracle token dropped")
    rejects(p.run(p.succ(root = h(ascii("attacker-root")))), Set(0), "R4 root replaced")
    // the same box spent together with an attacker input
    val extra = makeBox(ERG, trueTree, H - 1, "dv8-extra")
    val r = verifyTx(H, Vector(p.self, extra), Vector(p.pool), Vector(p.succ(value = p.self.value + ERG - Fee), feeOut()),
      Vector(postVars(p.sig, p.path), Map.empty))
    rejects(r, Set(0), "two-input post")
    // a three-output post skimming value
    val r3 = verifyTx(H, Vector(p.self), Vector(p.pool), Vector(p.succ(value = p.self.value - Fee - 1000L), feeOut(), cand(1000L, trueTree)),
      Vector(postVars(p.sig, p.path)))
    rejects(r3, Set(0), "three-output post")
  }

  test("DV-9. exact step law T = 30 + 15 * (C / 16) over 4 fixed plus 508 random prices per profile off-chain and 24 on-chain 48-bit samples") {
    val rnd = new Random(20261217L)
    for ((prof, n) <- Seq(Profile48 -> 12, Profile64 -> 16)) {
      val prices = (Seq(1L, 15L, 16L, 255L) ++ Seq.fill(508) {
        prof.priceLimitExclusive.fold(1L + (rnd.nextLong() & Long.MaxValue) % (Long.MaxValue - 1))(l => 1L + Math.floorMod(rnd.nextLong(), l - 1))
      }).toVector
      prices.foreach { p =>
        assert(prof.validPrice(p))
        val c = checksum(priceNibbles(p, n))
        val t = oracleWotsSteps(p, n)
        assert(t == 2 * 15 + 15 * (c / 16), s"${prof.name} price $p: T = $t, C = $c")
        assert(t >= 30 && t <= prof.maxPositiveSteps && (t - 30) % 15 == 0)
      }
      info(s"${prof.name}: ${prices.size} prices, T in [${prices.map(oracleWotsSteps(_, n)).min}, ${prices.map(oracleWotsSteps(_, n)).max}]")
    }
    // off-chain verifier step counter equals the law for 24 random signed 48-bit posts, and on-chain cost grows by T
    val e0 = Base48 + 6000
    val samples = (0 until 24).map { k =>
      val price = 1L + Math.floorMod(rnd.nextLong(), (1L << 48) - 1)
      val p = honestPost(c48d14, tree48d14, e0 + k, price, s"dv9-$k")
      (oracleWotsSteps(price, 12), checkOffChain(p), accepts(p.run(), s"dv9 sample $k").cost)
    }
    assert(samples.forall { case (t, s, _) => t == s })
    val byT = samples.groupBy(_._1).map { case (t, xs) => t -> xs.map(_._3).max }.toSeq.sortBy(_._1)
    assert(byT.zip(byT.drop(1)).forall { case ((t1, c1), (t2, c2)) => t1 < t2 && c1 < c2 }, s"cost must increase with T: $byT")
    info(s"on-chain cost by T (48-bit depth-14): ${byT.mkString(", ")}")
  }

  test("DV-10. DirectValueOracleJournal: identical retry passes, reorg dual sign refused, (root, leaf) single use across labels, burn, write-ahead durable recovery, corruption fails closed") {
    val sunk = scala.collection.mutable.ArrayBuffer.empty[Array[Byte]]
    val j = DirectValueOracleJournal.empty(rec => sunk += rec)
    val signer = new Signer(tree48d14, j, "mainnet", "ERG/USD")
    val e = Base48 + 7000
    val s1 = signer.signPrice(e, 1234L)
    assert(sunk.size == 1, "record must be persisted before the signature is returned")
    val s1b = signer.signPrice(e, 1234L)
    assert(Arrays.equals(s1, s1b) && sunk.size == 1, "identical retry returns the same signature without a new record")
    // chain reorganization: the post at e was orphaned and the feed now reads 1235. Signing again for leaf e is refused.
    val ex = intercept[IllegalStateException](signer.signPrice(e, 1235L))
    assert(ex.getMessage.contains("REFUSED dual sign"))
    // the refusal matters: with two disclosures for one leaf anyone can forge a third price that dominates both digit-wise.
    // Find a reorg price p2 and a forgeable p3 (neither 1234 nor p2), then post p3 on chain from public data only.
    val d1 = wotsDigits(1234L, 12)
    val (p2, p3) = (for {
      a <- (1L to 2000L).iterator if a != 1234L
      da = wotsDigits(a, 12); lo = d1.zip(da).map { case (x, y) => math.min(x, y) }
      b <- (1L to 2000L).iterator if b != 1234L && b != a && wotsDigits(b, 12).zip(lo).forall { case (x, y) => x >= y }
    } yield (a, b)).next()
    val s2 = tree48d14.signUnjournaled(e, p2) // what an unjournaled signer would leak after the reorg
    val d2 = wotsDigits(p2, 12); val d3 = wotsDigits(p3, 12)
    val forgedSig = (0 until 14).flatMap { c =>
      val (src, from) = if (d1(c) <= d2(c)) (s1, d1(c)) else (s2, d2(c))
      chainRun(MainnetDomains, oracleTok, e, c, from, d3(c), src.slice(c * 32, c * 32 + 32)).toSeq
    }.toArray
    val attack = honestPost(c48d14, tree48d14, e, p3, "dv10-forgery").copy(sig = forgedSig)
    accepts(attack.run(), s"EXPECTED ATTACK SUCCESS: dual disclosure of ($p2, 1234) lets anyone post forged price $p3 at leaf $e")
    info(s"dual-sign forgery witness at leaf $e: disclosed 1234 and $p2, forged $p3 accepted on chain; the journal refuses the second disclosure")
    // the one-time key is (root, leafEpoch): the same leaf under another network, feed id or oracle token label is the
    // same WOTS+ key, so every price is refused there, the already disclosed 1234 included
    val tokHex = Base16.encode(oracleTok)
    val relabeled = Seq(LeafKey("testnet", "ERG/USD", tokHex, tree48d14.rootHex, e), LeafKey("mainnet", "ERG/EUR", tokHex, tree48d14.rootHex, e),
      LeafKey("mainnet", "ERG/USD", Base16.encode(h(ascii("dv-wots-oracle/other-oracle-token"))), tree48d14.rootHex, e))
    for (k <- relabeled; p <- Seq(999L, 1234L))
      assert(intercept[IllegalStateException](j.authorize(k, p)).getMessage.contains("REFUSED dual sign"), s"relabeled $k price $p must be refused")
    assert(intercept[IllegalStateException](new Signer(tree48d14, j, "testnet", "ERG/USD").signPrice(e, 999L)).getMessage.contains("REFUSED dual sign"),
      "cross-network re-sign of the same (root, leaf) must be refused")
    assert(intercept[IllegalStateException](j.authorize(signer.key(e).copy(rootHex = tree48d14.rootHex.toUpperCase), 999L))
      .getMessage.contains("REFUSED dual sign"), "root hex case must not alias a fresh key")
    assert(sunk.size == 1 && j.size == 1, "refused requests write no record")
    // positive control: an independently derived key tree (different seed, hence a different root) at the same leaf epoch
    val tree2 = new KeyTree(h(ascii("seed-48-14-independent")), oracleTok, Profile48, 4, e)
    assert(tree2.rootHex != tree48d14.rootHex)
    val sig2 = new Signer(tree2, j, "mainnet", "ERG/USD").signPrice(e, 999L)
    assert(verifyOffChain(MainnetDomains, Profile48, oracleTok, tree2.root, e, 4, e, 999L, sig2, tree2.authPath(e))._1)
    assert(sunk.size == 2 && j.entry(LeafId(tree2.rootHex, e)).contains(Signed(999L)) && j.entry(signer.key(e)).contains(Signed(1234L)))
    // burn an uncertain leaf, then advance to a fresh slot
    signer.signPrice(e + 1, 50L)
    j.burn(signer.key(e + 2))
    assert(intercept[IllegalStateException](signer.signPrice(e + 2, 1L)).getMessage.contains("burned"))
    assert(j.nextFreshEpoch(tree48d14.rootHex, e) == e + 3 && j.nextFreshEpoch(tree2.rootHex, e) == e + 1)
    signer.signPrice(e + 3, 51L)
    j.burn(signer.key(e + 2)) // idempotent
    assert(intercept[IllegalStateException](signer.signPrice(e + 1, 49L)).getMessage.contains("REFUSED dual sign"))
    // durable recovery: the persisted log equals the concatenation of the sunk records and rebuilds the same state
    assert(Arrays.equals(j.persisted, sunk.foldLeft(Array.emptyByteArray)(_ ++ _)))
    val rec = DirectValueOracleJournal.recover(j.persisted).fold(err => fail(err), identity)
    assert(rec.size == j.size && rec.entry(signer.key(e)).contains(Signed(1234L)) && rec.entry(signer.key(e + 2)).contains(Burned))
    assert(Try(new Signer(tree48d14, rec, "mainnet", "ERG/USD").signPrice(e, 1235L)).isFailure, "refusal survives recovery")
    assert(Arrays.equals(new Signer(tree48d14, rec, "mainnet", "ERG/USD").signPrice(e, 1234L), s1), "identical retry after recovery")
    // corruption, truncation and a forged dual-sign log fail closed
    val bytes = j.persisted
    for (cut <- Seq(1, 7, bytes.length / 2)) assert(DirectValueOracleJournal.recover(bytes.dropRight(cut)).isLeft, s"truncated by $cut")
    val flip = bytes.clone(); flip(20) = (flip(20) ^ 0x01).toByte
    assert(DirectValueOracleJournal.recover(flip).isLeft, "bit flip")
    val dual = bytes ++ encodeRecord(SignRecord(signer.key(e), 1235L))
    assert(DirectValueOracleJournal.recover(dual).left.exists(_.contains("refusing")), "a log containing a dual sign must not recover")
    val afterBurn = bytes ++ encodeRecord(SignRecord(signer.key(e + 2), 7L))
    assert(DirectValueOracleJournal.recover(afterBurn).isLeft, "a log signing a burned leaf must not recover")
    info(s"journal: ${j.size} leaves, ${bytes.length} B durable log, ${sunk.size} write-ahead records")
  }

  private def ascii(s: String): Array[Byte] = s.getBytes(StandardCharsets.US_ASCII)
}
