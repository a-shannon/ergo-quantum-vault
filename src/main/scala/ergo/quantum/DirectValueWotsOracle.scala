package ergo.quantum

import org.bouncycastle.crypto.digests.Blake2bDigest
import scorex.crypto.hash.Blake2b256
import scorex.util.encode.Base16
import sigma.Colls
import sigma.Extensions.ArrayOps
import sigma.ast.ErgoTree
import sigma.data.CAnyValue
import sigmastate.interpreter.Interpreter.ScriptEnv

import java.nio.charset.StandardCharsets
import java.util.{Arrays, Locale}
import java.util.stream.IntStream
import scala.collection.mutable

/**
  * Zero-fork (`ErgoTree` v3, no consensus change) direct-value oracle datapoint authenticated by an epoch-indexed
  * one-time `WOTS+` signature over Blake2b-256.
  *
  * Parameters: `n = 32 B` (full Blake2b-256, `2^256` classical / `2^128` Grover preimage work per chain), `w = 16`. The
  * signed message is the price itself, not a hash of it: its big-endian base-16 nibbles are the WOTS+ message digits,
  * followed by a 2-nibble base-16 checksum `C = sum(15 - d_i)`.
  *   - [[Profile48]]: `12` message + `2` checksum nibbles = `14` chains, `448 B` signature, price in `[1, 2^48)`,
  *     at most `195` verifier steps for a positive price.
  *   - [[Profile64]]: `16` message + `2` checksum nibbles = `18` chains, `576 B` signature, any positive `Long`
  *     price, at most `240` verifier steps.
  * The verifier performs exactly `T = 2 * 15 + 15 * (C / 16)` chain steps ([[oracleWotsSteps]]).
  *
  * Each oracle owns one Merkle tree of `2^depth` one-time WOTS+ keys, one leaf per pool epoch (`depth = 14`:
  * `16,384` epochs, about `136.5` days at 12 minutes per epoch; `depth = 16`: `65,536` epochs, about `546` days).
  * Every chain hash binds `(chainDomain || oracleTokenId || leafEpoch || chainIdx || step)`, the leaf binds
  * `(leafDomain || oracleTokenId || leafEpoch || endpoints)`, and internal nodes are `blake2b256(nodeDomain || l || r)`.
  *
  * Dexy-v2-aware register layout of the oracle box: `R4 = root (Coll[Byte], 32 B)`, `R5 = lastConsumedEpoch (Int)`,
  * `R6 = postedPrice (Long, 0L when collected or idle)`, `R7 = poolBoxIdRef (Coll[Byte], 32 B)`.
  *
  * Contract (one template per profile and depth):
  *   - Mode 0 (post, permissionless relay): one input, two outputs. `dataInputs(0)` holds `poolNftId` as its first
  *     token and its `R5[Int]` is the current pool epoch. The successor `OUTPUTS(0)` keeps the script, the token
  *     list (first and only token `oracleTokenId`) and the `R4` root, sets `R5 = poolEpoch` with
  *     `poolEpoch > SELF.R5` (skipped epochs allowed, replay blocked), sets `R6 = price` within the profile bounds and
  *     `R7 = dataInputs(0).id`, and loses at most `0.002 ERG`. `OUTPUTS(1)` is a token-free canonical miner fee of at
  *     most `2,000,000` nanoERG. The WOTS+ signature (var 1) and Merkle path (var 2) must authenticate `price` under
  *     the leaf `poolEpoch - epochBase` of `R4`.
  *   - Mode 1 (collect): `INPUTS(0)` holds `poolNftId` (the pool contract authorizes its own refresh); the successor
  *     `OUTPUTS(var 1: Short)` keeps script, tokens, `R4`, `R5` and `R7`, clears `R6 = 0L` and keeps at least the value.
  *     `SELF.R6` must be positive. Because `R5` keeps the consumed epoch, the same leaf can never be posted again.
  *
  * Off-chain obligation: a WOTS+ key is one-time. Signing two different prices under the same `(root, leafEpoch)`
  * (for example after a chain reorganization) lets anyone forge every price whose digits dominate both. The signer
  * must go through [[DirectValueOracleJournal]], which refuses that second disclosure.
  */
object DirectValueWotsOracle {

  val N: Int        = 32
  val W: Int        = 16
  val MaxStep: Int  = W - 1
  val MaxFee: Long  = 2000000L

  sealed abstract class Profile(val name: String, val messageNibbles: Int) {
    val checksumNibbles: Int = 2
    val chains: Int          = messageNibbles + checksumNibbles
    val sigBytes: Int        = chains * N
    val priceBytes: Int      = messageNibbles / 2
    /** Exclusive upper bound enforced on chain, `None` for the full positive `Long` range. */
    val priceLimitExclusive: Option[Long]
    def validPrice(price: Long): Boolean = price > 0L && priceLimitExclusive.forall(price < _)
    /** Largest verifier step count over all valid prices (`C` max at price 1). */
    lazy val maxPositiveSteps: Int = oracleWotsSteps(1L, messageNibbles)
  }
  case object Profile48 extends Profile("price48", 12) { val priceLimitExclusive: Option[Long] = Some(1L << 48) }
  case object Profile64 extends Profile("price64", 16) { val priceLimitExclusive: Option[Long] = None }

  final case class Domains(chain: Array[Byte], leaf: Array[Byte], node: Array[Byte], secret: Array[Byte])
  def domains(prefix: String): Domains =
    Domains(ascii(s"$prefix/chain"), ascii(s"$prefix/leaf"), ascii(s"$prefix/node"), ascii(s"$prefix/secret"))
  val MainnetDomains: Domains = domains("ergo-dv-wots-oracle/v1/mainnet")

  // ------------------------------------------------------------------------------------------------------------
  // WOTS+ digits, checksum and step law
  // ------------------------------------------------------------------------------------------------------------

  /** Big-endian base-16 nibbles of the low `numMessageNibbles * 4` bits of `price`. */
  def priceNibbles(price: Long, numMessageNibbles: Int): Array[Int] = {
    require(numMessageNibbles > 0 && numMessageNibbles <= 16 && numMessageNibbles % 2 == 0, "nibble count must be even, 2..16")
    Array.tabulate(numMessageNibbles)(i => ((price >>> (4 * (numMessageNibbles - 1 - i))) & 0xf).toInt)
  }

  def checksum(nibbles: Array[Int]): Int = nibbles.map(MaxStep - _).sum

  /** Message nibbles followed by the 2-nibble base-16 checksum. */
  def wotsDigits(price: Long, numMessageNibbles: Int): Array[Int] = {
    val m = priceNibbles(price, numMessageNibbles)
    val c = checksum(m)
    require(c < 256, s"checksum $c does not fit 2 nibbles")
    m ++ Array(c / 16, c % 16)
  }

  /** Exact number of verifier chain steps, summed chain by chain (`= 30 + 15 * (C / 16)`). */
  def oracleWotsSteps(price: Long, numMessageNibbles: Int): Int = wotsDigits(price, numMessageNibbles).map(MaxStep - _).sum

  // ------------------------------------------------------------------------------------------------------------
  // Hashing (off-chain mirror; per-thread reusable Blake2b-256)
  // ------------------------------------------------------------------------------------------------------------

  private val digestTl = new ThreadLocal[Blake2bDigest] { override def initialValue(): Blake2bDigest = new Blake2bDigest(256) }
  private def blake(parts: Array[Byte]*): Array[Byte] = {
    val d = digestTl.get(); d.reset()
    parts.foreach(p => d.update(p, 0, p.length))
    val out = new Array[Byte](32); d.doFinal(out, 0); out
  }

  def chainStep(dom: Domains, tokenId: Array[Byte], epoch: Int, chainIdx: Int, step: Int, x: Array[Byte]): Array[Byte] =
    blake(dom.chain, tokenId, int4(epoch), int4(chainIdx), int4(step), x)

  def secretKey(dom: Domains, seed: Array[Byte], tokenId: Array[Byte], epoch: Int, chainIdx: Int): Array[Byte] =
    blake(dom.secret, seed, tokenId, int4(epoch), int4(chainIdx))

  /** Applies steps `from until to` to `x`. */
  def chainRun(dom: Domains, tokenId: Array[Byte], epoch: Int, chainIdx: Int, from: Int, to: Int, x: Array[Byte]): Array[Byte] = {
    var cur = x; var s = from
    while (s < to) { cur = chainStep(dom, tokenId, epoch, chainIdx, s, cur); s += 1 }
    cur
  }

  def leafHash(dom: Domains, tokenId: Array[Byte], epoch: Int, endpoints: Array[Byte]): Array[Byte] =
    blake(dom.leaf, tokenId, int4(epoch), endpoints)

  def nodeHash(dom: Domains, l: Array[Byte], r: Array[Byte]): Array[Byte] = blake(dom.node, l, r)

  // ------------------------------------------------------------------------------------------------------------
  // Key tree, signing and off-chain verification
  // ------------------------------------------------------------------------------------------------------------

  /** Full Merkle tree over the `2^depth` epoch leaves `epochBase .. epochBase + 2^depth - 1`. */
  final class KeyTree(val seed: Array[Byte], val tokenId: Array[Byte], val profile: Profile, val depth: Int, val epochBase: Int,
                      val dom: Domains = MainnetDomains) {
    require(tokenId.length == 32 && depth >= 1 && depth <= 20 && epochBase >= 0, "bad key tree parameters")
    val leafCount: Int = 1 << depth
    require(epochBase.toLong + leafCount <= Int.MaxValue, "epoch range overflows Int")

    private val levels: Array[Array[Array[Byte]]] = {
      val leaves = new Array[Array[Byte]](leafCount)
      IntStream.range(0, leafCount).parallel().forEach { i =>
        val e = epochBase + i
        val ends = (0 until profile.chains).flatMap { c => chainRun(dom, tokenId, e, c, 0, MaxStep, secretKey(dom, seed, tokenId, e, c)).toSeq }.toArray
        leaves(i) = leafHash(dom, tokenId, e, ends)
      }
      val lv = new Array[Array[Array[Byte]]](depth + 1)
      lv(0) = leaves
      for (l <- 1 to depth) lv(l) = Array.tabulate(lv(l - 1).length / 2)(k => nodeHash(dom, lv(l - 1)(2 * k), lv(l - 1)(2 * k + 1)))
      lv
    }
    val root: Array[Byte] = levels(depth)(0)
    def rootHex: String = Base16.encode(root)

    def leafIndex(epoch: Int): Int = {
      val i = epoch.toLong - epochBase
      require(i >= 0 && i < leafCount, s"epoch $epoch outside [$epochBase, ${epochBase.toLong + leafCount})")
      i.toInt
    }
    def leaf(epoch: Int): Array[Byte] = levels(0)(leafIndex(epoch)).clone()
    def authPath(epoch: Int): Array[Byte] = {
      var idx = leafIndex(epoch)
      (0 until depth).flatMap { l => val sib = levels(l)(idx ^ 1); idx >>>= 1; sib.toSeq }.toArray
    }

    /**
      * Raw one-time signature. Use [[Signer]] in production: this method does not consult the journal and signing two
      * different prices for one epoch breaks the scheme.
      */
    def signUnjournaled(epoch: Int, price: Long): Array[Byte] = {
      leafIndex(epoch)
      require(profile.validPrice(price), s"price $price outside ${profile.name}")
      val d = wotsDigits(price, profile.messageNibbles)
      (0 until profile.chains).flatMap { c => chainRun(dom, tokenId, epoch, c, 0, d(c), secretKey(dom, seed, tokenId, epoch, c)).toSeq }.toArray
    }
  }

  /** Off-chain verifier mirroring the contract; returns the verdict and the exact number of chain steps performed. */
  def verifyOffChain(dom: Domains, profile: Profile, tokenId: Array[Byte], root: Array[Byte], epochBase: Int, depth: Int,
                     epoch: Int, price: Long, sig: Array[Byte], path: Array[Byte]): (Boolean, Int) = {
    val leafIdx = epoch.toLong - epochBase
    if (!profile.validPrice(price) || sig.length != profile.sigBytes || path.length != depth * N || leafIdx < 0 || leafIdx >= (1L << depth))
      return (false, 0)
    val d = wotsDigits(price, profile.messageNibbles)
    var steps = 0
    val ends = (0 until profile.chains).flatMap { c =>
      steps += MaxStep - d(c)
      chainRun(dom, tokenId, epoch, c, d(c), MaxStep, Arrays.copyOfRange(sig, c * N, c * N + N)).toSeq
    }.toArray
    var node = leafHash(dom, tokenId, epoch, ends)
    var idx = leafIdx.toInt
    for (j <- 0 until depth) {
      val sib = Arrays.copyOfRange(path, j * N, j * N + N)
      node = if (idx % 2 == 0) nodeHash(dom, node, sib) else nodeHash(dom, sib, node)
      idx /= 2
    }
    (Arrays.equals(node, root), steps)
  }

  /** Journaled signer: every signature is recorded (write-ahead) before it is released. */
  final class Signer(tree: KeyTree, journal: DirectValueOracleJournal, network: String, feedId: String) {
    def key(epoch: Int): DirectValueOracleJournal.LeafKey =
      DirectValueOracleJournal.LeafKey(network, feedId, Base16.encode(tree.tokenId), tree.rootHex, epoch)
    /** Throws `IllegalStateException` when the journal refuses (a different price, or a burned leaf). */
    def signPrice(epoch: Int, price: Long): Array[Byte] = {
      tree.leafIndex(epoch)
      require(tree.profile.validPrice(price), s"price $price outside ${tree.profile.name}")
      journal.authorize(key(epoch), price)
      tree.signUnjournaled(epoch, price)
    }
  }

  // ------------------------------------------------------------------------------------------------------------
  // Contract
  // ------------------------------------------------------------------------------------------------------------

  def contractScript(profile: Profile, depth: Int, dom: Domains = MainnetDomains): String = {
    require(depth >= 1 && depth <= 20)
    val cPrefixLen = dom.chain.length + 32 + 4 + 4
    val priceBound = profile.priceLimitExclusive.fold("")(l => s" && price < ${l}L")
    s"""{
       |  val modeOpt = getVar[Byte](0)
       |  val mode = if (modeOpt.isDefined) modeOpt.get else (-1).toByte
       |  val selfRoot  = SELF.R4[Coll[Byte]].get
       |  val selfEpoch = SELF.R5[Int].get
       |  val selfTokOk = SELF.tokens.size == 1 && SELF.tokens(0)._1 == oracleTokenId
       |  if (mode == 0.toByte) {
       |    val sigOpt  = getVar[Coll[Byte]](1)
       |    val pathOpt = getVar[Coll[Byte]](2)
       |    if (INPUTS.size == 1 && OUTPUTS.size == 2 && CONTEXT.dataInputs.size >= 1 && sigOpt.isDefined && pathOpt.isDefined &&
       |        sigOpt.get.size == ${profile.sigBytes} && pathOpt.get.size == ${depth * N}) {
       |      val sig      = sigOpt.get
       |      val path     = pathOpt.get
       |      val pool     = CONTEXT.dataInputs(0)
       |      val succ     = OUTPUTS(0)
       |      val feeBox   = OUTPUTS(1)
       |      val newEpoch = succ.R5[Int].getOrElse(-1)
       |      val price    = succ.R6[Long].getOrElse(0L)
       |      val leafIdx  = newEpoch - epochBase
       |      val shapeOk  = selfTokOk &&
       |        pool.tokens.size >= 1 && pool.tokens(0)._1 == poolNftId &&
       |        newEpoch == pool.R5[Int].getOrElse(-1) && newEpoch > selfEpoch &&
       |        leafIdx >= 0 && leafIdx < leafCount &&
       |        price > 0L$priceBound &&
       |        succ.propositionBytes == SELF.propositionBytes &&
       |        succ.tokens == SELF.tokens &&
       |        succ.R4[Coll[Byte]].getOrElse(emptyBytes) == selfRoot &&
       |        succ.R7[Coll[Byte]].getOrElse(emptyBytes) == pool.id &&
       |        succ.value >= SELF.value - 2000000L &&
       |        blake2b256(feeBox.propositionBytes) == minerFeePropHash &&
       |        feeBox.tokens.size == 0 && feeBox.value <= 2000000L
       |      val pBytes = longToByteArray(price).slice(${8 - profile.priceBytes}, 8)
       |      val digRes = idxBytes.slice(0, pBytes.size).fold((emptyInts, 0), { (st: (Coll[Int], Int), bi: Int) =>
       |        val u  = pBytes(bi).toInt.bitwiseAnd(255)
       |        val hi = u / 16
       |        val lo = u % 16
       |        (st._1 ++ Coll(hi, lo), st._2 + (30 - hi - lo))
       |      })
       |      val csum   = digRes._2
       |      val digits = digRes._1 ++ Coll(csum / 16, csum % 16)
       |      val epochB = newEpoch.toBytes
       |      val chainPrefix = chainDomain ++ oracleTokenId ++ epochB
       |      val endpoints = idxChains.fold(emptyBytes, { (acc: Coll[Byte], c: Int) =>
       |        val cPrefix = chainPrefix ++ c.toBytes
       |        val sOff    = c * 32 + (digits.size - ${profile.chains})
       |        val start   = sig.slice(sOff, sOff + cPrefix.size - ${cPrefixLen - N})
       |        val endC    = stepBe4.slice(digits(c), 15).fold(start, { (x: Coll[Byte], sb: Coll[Byte]) =>
       |          blake2b256(cPrefix ++ sb ++ x)
       |        })
       |        acc ++ endC
       |      })
       |      val leaf = blake2b256(leafDomain ++ oracleTokenId ++ epochB ++ endpoints)
       |      val rootRes = idxDepth.fold((leaf, leafIdx), { (st: (Coll[Byte], Int), j: Int) =>
       |        val sib  = path.slice(j * 32, j * 32 + 32)
       |        val pair = if ((st._2 % 2) == 0) st._1 ++ sib else sib ++ st._1
       |        (blake2b256(nodeDomain ++ pair), st._2 / 2)
       |      })
       |      sigmaProp(shapeOk && rootRes._1 == selfRoot)
       |    } else {
       |      sigmaProp(false)
       |    }
       |  } else if (mode == 1.toByte) {
       |    val oiOpt = getVar[Short](1)
       |    val oi = if (oiOpt.isDefined) oiOpt.get.toInt else -1
       |    if (oi >= 0 && oi < OUTPUTS.size) {
       |      val succ = OUTPUTS(oi)
       |      val in0  = INPUTS(0)
       |      sigmaProp(selfTokOk &&
       |        in0.tokens.size >= 1 && in0.tokens(0)._1 == poolNftId &&
       |        SELF.R6[Long].getOrElse(0L) > 0L &&
       |        succ.propositionBytes == SELF.propositionBytes &&
       |        succ.tokens == SELF.tokens &&
       |        succ.R4[Coll[Byte]].getOrElse(emptyBytes) == selfRoot &&
       |        succ.R5[Int].getOrElse(-1) == selfEpoch &&
       |        succ.R6[Long].getOrElse(-1L) == 0L &&
       |        succ.R7[Coll[Byte]].getOrElse(emptyBytes) == SELF.R7[Coll[Byte]].getOrElse(emptyBytes) &&
       |        succ.value >= SELF.value)
       |    } else {
       |      sigmaProp(false)
       |    }
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin
  }

  final case class Contract(profile: Profile, depth: Int, epochBase: Int, tree: ErgoTree, treeBytes: Array[Byte])

  def contract(profile: Profile, depth: Int, oracleTokenId: Array[Byte], poolNftId: Array[Byte], epochBase: Int = 0,
               dom: Domains = MainnetDomains,
               minerFeePropHash: Array[Byte] = QuantumVaultContracts.CanonicalMinerFeePropHash): Contract = {
    require(oracleTokenId.length == 32 && poolNftId.length == 32 && minerFeePropHash.length == 32, "ids must be 32 B")
    require(!Arrays.equals(oracleTokenId, poolNftId), "oracleTokenId must differ from poolNftId")
    require(epochBase >= 0 && epochBase.toLong + (1L << depth) <= Int.MaxValue, "epoch range overflows Int")
    val env: ScriptEnv = Map(
      "oracleTokenId" -> coll(oracleTokenId), "poolNftId" -> coll(poolNftId), "minerFeePropHash" -> coll(minerFeePropHash),
      "chainDomain" -> coll(dom.chain), "leafDomain" -> coll(dom.leaf), "nodeDomain" -> coll(dom.node),
      "epochBase" -> CAnyValue(epochBase), "leafCount" -> CAnyValue(1 << depth),
      "emptyBytes" -> coll(Array.emptyByteArray), "emptyInts" -> CAnyValue(Array.empty[Int].toColl),
      "idxBytes" -> CAnyValue((0 until profile.priceBytes).toArray.toColl),
      "idxChains" -> CAnyValue((0 until profile.chains).toArray.toColl),
      "idxDepth" -> CAnyValue((0 until depth).toArray.toColl),
      "stepBe4" -> CAnyValue(Colls.fromItems((0 until MaxStep).map(i => int4(i).toColl): _*)))
    val (t, b) = QuantumVaultContracts.compileV6(contractScript(profile, depth, dom), env)
    Contract(profile, depth, epochBase, t, b)
  }

  /** Post vars: var(0) = 0, var(1) = WOTS+ signature, var(2) = Merkle path. */
  def postVars(sig: Array[Byte], path: Array[Byte]): Map[Byte, Any] = Map(0.toByte -> 0.toByte, 1.toByte -> sig, 2.toByte -> path)
  /** Collect vars: var(0) = 1, var(1) = successor output index. */
  def collectVars(outIdx: Short): Map[Byte, Any] = Map(0.toByte -> 1.toByte, 1.toByte -> outIdx)

  private def coll(a: Array[Byte]): CAnyValue[_] = CAnyValue(a.toColl)
  def ascii(s: String): Array[Byte] = s.getBytes(StandardCharsets.US_ASCII)
  def int4(v: Int): Array[Byte]     = Array((v >>> 24).toByte, (v >>> 16).toByte, (v >>> 8).toByte, v.toByte)
}

/**
  * Irreversible per-leaf signer journal for [[DirectValueWotsOracle]].
  *
  * Key identity: a WOTS+ one-time keypair is fixed by its key tree and leaf alone. The Merkle root commits to every
  * leaf, so `(root, leafEpoch)` identifies the one-time key whatever `network`, `feedId` or `oracleTokenId` label a
  * caller attaches to it. Single use is therefore enforced per [[DirectValueOracleJournal.LeafId]]
  * `(rootHex.toLowerCase, leafEpoch)`, so that `|disclosed(root, leafEpoch)| <= 1`:
  *   - retrying the identical `(leafEpoch, price)` under the identical metadata is allowed (re-broadcast after a
  *     dropped or reorganized post);
  *   - any different price for the same leaf is refused with `IllegalStateException`, so a reorganization can never
  *     make the signer disclose a second WOTS+ message under one one-time key;
  *   - any request for the same leaf under a different `network`, `feedId` or `oracleTokenId` label is refused as
  *     well, whatever the price, so a key tree reused by a second feed or network fails closed instead of signing;
  *   - a leaf whose disclosure state is uncertain can be burned (whatever label the burn carries), after which every
  *     signature on it is refused and [[nextFreshEpoch]] skips it.
  * `network`, `feedId` and `oracleTokenId` are kept in every record as audit metadata only; they never separate two
  * leaves of the same root.
  *
  * Durability boundary: this class keeps its state in memory and enforces write-before-release ordering for
  * sequential callers. Every accepted transition is passed to `sink` and appended to [[persisted]] BEFORE
  * [[authorize]] returns, so the caller can release a signature only after its record was handed to the sink. The
  * default `sink` is a no-op meant for unit tests. A production signer MUST supply a sink that writes each record
  * to serialized, fsynced, rollback-resistant storage and returns only once the record is durable, and MUST be the
  * only writer for its key tree: concurrent writers (two processes or two journal instances over one log) and the
  * rollback of complete records (restoring an older but well-formed log) both re-open disclosed leaves, and neither
  * can be detected by this class or by [[DirectValueOracleJournal.recover]].
  *
  * Record = `magic "DVJ1" || kind (0x01 sign, 0x02 burn) || payloadLen (2 B) || payload || first 8 B of
  * blake2b256(magic..payload)`; payload = `len(network) || network || len(feedId) || feedId || oracleTokenId (32 B) ||
  * root (32 B) || leafEpoch (4 B) [|| price (8 B) for sign]`. Truncated, corrupted or rule-violating logs fail closed
  * on recovery.
  */
final class DirectValueOracleJournal private (initialLog: Array[Byte], sink: Array[Byte] => Unit) {
  import DirectValueOracleJournal._

  private var log: Array[Byte] = initialLog.clone()
  /** One entry per one-time key, with the metadata of the record that first used it. */
  private val state = mutable.Map.empty[LeafId, (LeafKey, Entry)]

  def persisted: Array[Byte] = synchronized(log.clone())
  def entry(key: LeafKey): Option[Entry] = entry(key.id)
  def entry(id: LeafId): Option[Entry] = synchronized(state.get(id).map(_._2))
  def size: Int = synchronized(state.size)

  /** Why signing `price` under `key` must be refused, or `None` when it is new or an identical retry. */
  private def refusal(key: LeafKey, price: Long): Option[String] = state.get(key.id) match {
    case None => None
    case Some((_, Burned)) =>
      Some(s"REFUSED: leaf ${key.leafEpoch} of root ${key.id.rootHex.take(16)} is burned")
    case Some((_, Signed(p))) if p != price =>
      Some(s"REFUSED dual sign: (${key.id.rootHex.take(16)}, leaf ${key.leafEpoch}) already disclosed price $p, requested $price")
    case Some((first, Signed(_))) if !first.sameMetadata(key) =>
      Some(s"REFUSED dual sign: (${key.id.rootHex.take(16)}, leaf ${key.leafEpoch}) already disclosed under ${first.label}, " +
        s"requested under ${key.label}")
    case Some(_) => None
  }

  private[quantum] def applyRecord(r: Record): Either[String, Unit] = r match {
    case SignRecord(k, p) => refusal(k, p) match {
      case Some(why) => Left(s"$why: refusing record")
      case None      => if (!state.contains(k.id)) state(k.id) = (k, Signed(p)); Right(())
    }
    case BurnRecord(k) => state(k.id) = (state.get(k.id).fold(k)(_._1), Burned); Right(())
  }

  private def commit(r: Record): Unit = {
    val enc = encodeRecord(r)
    sink(enc)
    log = log ++ enc
    applyRecord(r).fold(e => throw new IllegalStateException(e), identity)
  }

  /**
    * Authorizes one signature. An identical retry passes without a new record; a different price, a different
    * label for the same `(root, leafEpoch)` and a burned leaf throw `IllegalStateException`.
    */
  def authorize(key: LeafKey, price: Long): Unit = synchronized {
    refusal(key, price).foreach(why => throw new IllegalStateException(why))
    if (!state.contains(key.id)) commit(SignRecord(key, price))
  }

  /** Permanently retires the one-time key `(key.rootHex, key.leafEpoch)`. Idempotent. */
  def burn(key: LeafKey): Unit = synchronized {
    if (!state.get(key.id).exists(_._2 == Burned)) commit(BurnRecord(key))
  }

  /** Smallest epoch `>= from` with no journal entry for this root. */
  def nextFreshEpoch(rootHex: String, from: Int): Int = synchronized {
    var e = from
    while (state.contains(LeafId.of(rootHex, e))) e += 1
    e
  }
}

object DirectValueOracleJournal {
  /** Identity of one WOTS+ one-time key: its tree root (lowercase hex) and leaf epoch. */
  final case class LeafId(rootHex: String, leafEpoch: Int) {
    require(rootHex.length == 64 && rootHex == rootHex.toLowerCase(Locale.ROOT), "root must be 32 B lowercase hex")
  }
  object LeafId {
    def of(rootHex: String, leafEpoch: Int): LeafId = LeafId(rootHex.toLowerCase(Locale.ROOT), leafEpoch)
  }

  /** A signing request: the one-time key `(rootHex, leafEpoch)` plus audit metadata recorded with it. */
  final case class LeafKey(network: String, feedId: String, oracleTokenIdHex: String, rootHex: String, leafEpoch: Int) {
    require(oracleTokenIdHex.length == 64 && rootHex.length == 64, "token id and root must be 32 B hex")
    require(network.nonEmpty && network.length < 256 && feedId.nonEmpty && feedId.length < 256, "network and feedId must be 1..255 chars")
    def id: LeafId = LeafId.of(rootHex, leafEpoch)
    def sameMetadata(o: LeafKey): Boolean = network == o.network && feedId == o.feedId &&
      oracleTokenIdHex.toLowerCase(Locale.ROOT) == o.oracleTokenIdHex.toLowerCase(Locale.ROOT)
    def label: String = s"($network, $feedId, ${oracleTokenIdHex.take(16)})"
  }
  sealed trait Entry
  final case class Signed(price: Long) extends Entry
  case object Burned extends Entry

  sealed trait Record { def key: LeafKey }
  final case class SignRecord(key: LeafKey, price: Long) extends Record
  final case class BurnRecord(key: LeafKey) extends Record

  val Magic: Array[Byte]  = "DVJ1".getBytes(StandardCharsets.US_ASCII)
  val KindSign: Byte      = 0x01
  val KindBurn: Byte      = 0x02
  val ChecksumBytes: Int  = 8
  private val HeaderBytes = Magic.length + 1 + 2

  def empty(sink: Array[Byte] => Unit = _ => ()): DirectValueOracleJournal = new DirectValueOracleJournal(Array.emptyByteArray, sink)

  private def checksum(b: Array[Byte]): Array[Byte] = Arrays.copyOf(Blake2b256.hash(b), ChecksumBytes)
  private def str(s: String): Array[Byte] = { val b = s.getBytes(StandardCharsets.UTF_8); require(b.length < 256); Array(b.length.toByte) ++ b }

  def encodeRecord(r: Record): Array[Byte] = {
    val k = r.key
    val keyBytes = str(k.network) ++ str(k.feedId) ++ Base16.decode(k.oracleTokenIdHex).get ++ Base16.decode(k.rootHex).get ++
      DirectValueWotsOracle.int4(k.leafEpoch)
    val (kind, payload) = r match {
      case SignRecord(_, p) => (KindSign, keyBytes ++ (0 until 8).map(i => (p >>> (56 - 8 * i)).toByte).toArray[Byte])
      case BurnRecord(_)    => (KindBurn, keyBytes)
    }
    val body = Magic ++ Array(kind, (payload.length >>> 8).toByte, payload.length.toByte) ++ payload
    body ++ checksum(body)
  }

  def decode(bytes: Array[Byte]): Either[String, Vector[Record]] = {
    val out = Vector.newBuilder[Record]
    var off = 0
    while (off < bytes.length) {
      if (bytes.length - off < HeaderBytes) return Left(s"truncated record header at $off: fail closed")
      if (!Arrays.equals(Arrays.copyOfRange(bytes, off, off + 4), Magic)) return Left(s"bad record magic at $off: fail closed")
      val kind = bytes(off + 4)
      if (kind != KindSign && kind != KindBurn) return Left(s"unknown record kind $kind at $off: fail closed")
      val len = ((bytes(off + 5) & 0xff) << 8) | (bytes(off + 6) & 0xff)
      val end = off + HeaderBytes + len + ChecksumBytes
      if (end > bytes.length) return Left(s"truncated record at $off: fail closed")
      val body = Arrays.copyOfRange(bytes, off, off + HeaderBytes + len)
      if (!Arrays.equals(Arrays.copyOfRange(bytes, off + HeaderBytes + len, end), checksum(body))) return Left(s"record checksum mismatch at $off: fail closed")
      val p = Arrays.copyOfRange(body, HeaderBytes, body.length)
      val parsed = scala.util.Try {
        var i = 0
        def take(n: Int): Array[Byte] = { require(i + n <= p.length, "short payload"); val r = Arrays.copyOfRange(p, i, i + n); i += n; r }
        def s(): String = new String(take(take(1)(0) & 0xff), StandardCharsets.UTF_8)
        val network = s(); val feed = s()
        val tok = Base16.encode(take(32)); val root = Base16.encode(take(32))
        val epoch = BigInt(take(4)).toInt
        val key = LeafKey(network, feed, tok, root, epoch)
        val rec = if (kind == KindSign) SignRecord(key, BigInt(take(8)).toLong) else BurnRecord(key)
        require(i == p.length, "trailing payload bytes")
        rec
      }
      parsed match {
        case scala.util.Success(rec) => out += rec
        case scala.util.Failure(e)   => return Left(s"malformed payload at $off (${e.getMessage}): fail closed")
      }
      off = end
    }
    Right(out.result())
  }

  /** Rebuilds a journal from persisted bytes; any decoding or rule violation (e.g. a dual sign) fails closed. */
  def recover(bytes: Array[Byte], sink: Array[Byte] => Unit = _ => ()): Either[String, DirectValueOracleJournal] =
    decode(bytes).flatMap { recs =>
      val j = new DirectValueOracleJournal(bytes, sink)
      recs.foldLeft[Either[String, Unit]](Right(()))((acc, r) => acc.flatMap(_ => j.applyRecord(r))).map(_ => j)
    }
}
