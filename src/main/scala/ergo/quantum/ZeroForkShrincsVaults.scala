package ergo.quantum

import org.bouncycastle.crypto.digests.Blake2bDigest
import org.ergoplatform.{ErgoAddressEncoder, ErgoBox, ErgoBoxCandidate}
import scorex.crypto.hash.Blake2b256
import scorex.util.encode.Base16
import sigma.{Colls, VersionContext}
import sigma.Extensions.ArrayOps
import sigma.ast._
import sigma.ast.syntax._
import sigma.compiler.SigmaCompiler
import sigma.compiler.ir.CompiletimeIRContext
import sigma.data.CAnyValue
import sigma.interpreter.ContextExtension
import sigma.serialization.{ErgoTreeSerializer, ValueSerializer}
import sigmastate.interpreter.Interpreter.ScriptEnv

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Arrays
import java.util.function.IntConsumer
import java.util.stream.IntStream
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import scala.collection.mutable

/**
  * Hardened Zero-Fork Ergo SHRINCS vaults and multisig custody for Sigma v6 (`ErgoTree v3`),
  * engineered for clean compilation on both Scala 2.13 (`sigma-state 6.0.3`) and Scala 2.12
  * (`ergo-6.0.8.jar` / `sigma-state 6.0.7`) with zero consensus fork and zero `secp256k1` keys at rest.
  *
  * Architecture overview:
  *   - **Stub wrappers:**
  *       * Canonical `64 B` 1-leaf hash-pinned stub (`executeFromVar[SigmaProp](7)`).
  *       * Canonical `138 B` 2-leaf domain-separated P2MR stub (`0 B` EC key at rest, single
  *         `executeFromVar[SigmaProp](7)`): `leafHash = blake2b256(0x00 || leafAst)`,
  *         `merkleRoot = blake2b256(0x01 || leaf0Hash || leaf1Hash)`, with context extension
  *         `var(7) = leafAst`, `var(8) = 32 B sibling`, `var(9) = isRight: Boolean`.
  *         (Two-level nested `executeFromVar` is rejected by Sigma v6, so P2MR routing stays at depth 1.)
  *   - **Family 1 (`W_1shot`):** Hedged FIPS 205 `WOTS+` (`SHA-256`, `n=16, w=16, len=35`, `576 B` sig)
  *     on Leaf 0 alongside Leaf 1 `Variant C` FIPS 205 `SLH-DSA-SHA2-128s` (`7,856 B` sig) inside the
  *     `138 B` P2MR stub, plus `64 B` 1-leaf stub and Direct Inline P2S variants.
  *   - **Family 2 (`W_1shot-C`):** Checksum-free `R*`-folded `WOTS+C` (`n=16, w=16, len=32`,
  *     `16 B R* || 32*16 B = 528 B` sig, folding the grinding counter `ctr` directly into
  *     `R* = R_0 XOR ctr` to drop the separate 4 B counter). Supports both `Blake2b-256` and `SHA-256`,
  *     default target sum `S = 320` (`160` verifier steps, `7,666.86` expected trials) plus
  *     `S in {240, 280, 300, 320}`, wrapped in `138 B` P2MR (with Leaf 1 `SLH-DSA`), `64 B` stub,
  *     and Direct Inline P2S variants.
  *   - **Signer address-reuse warning (`W_1shot` / `W_1shot-C`):** Because `spendDigest` binds
  *     `SELF.id`, any second deposit sent to the same `W_1shot` or `W_1shot-C` address produces a
  *     distinct message digest. A WOTS+ / WOTS+C keypair is strictly one-time: any second deposit
  *     sent to an already-used `W_1shot` / `W_1shot-C` P2MR address MUST be spent via Leaf 1
  *     (`SLH-DSA-SHA2-128s`), never twice via Leaf 0, to avoid one-time key reuse. (Direct Inline
  *     P2S and `64 B` 1-leaf stub variants have no Leaf 1 fallback and MUST never reuse addresses.)
  *   - **Family 3 (`W_Kshot` / `W_Kshot-C`):** Full `h = 10` (`1,024`-spend) XMSS trees with
  *     `SHA-256` `WOTS+` (`576 B` + `160 B` path) or `Blake2b-256` / `SHA-256` `R*`-folded `WOTS+C`
  *     (`528 B` + `160 B` path) on Leaf 0 alongside Leaf 1 `Variant C` `SLH-DSA-SHA2-128s` in one
  *     `138 B` P2MR stub, plus `64 B` stub and Direct Inline P2S variants.
  *   - **Family 4 (Hardened `138 B` P2MR Per-Guard `R4: Coll[Int]` `6-of-10` Singleton Multisig):**
  *       * Both Leaf 0 (`6-of-10` `h = 16` `528 B` `Blake2b WOTS+C S=320` fast path, or conservative
  *         `576 B` `SHA-256 WOTS+` alternative) AND Leaf 1 (`6-of-10` `Variant C SLH-DSA-SHA2-128s`
  *         emergency recovery and root-rotation path) sit inside the `138 B` 2-leaf P2MR stub,
  *         keeping the resting singleton box well below `ergo#2251`'s `1,717 B` threshold.
  *       * Singleton registers: `R4: Coll[Int]` (`10` independent per-guard monotonic leaf counters),
  *         `R5: Coll[Byte]` (`320 B` = `10 * 32 B` `h = 16` XMSS public keys),
  *         `R6: Coll[Byte]` (`320 B` = `10 * 32 B` `SLH-DSA-SHA2-128s` recovery public keys).
  *       * Setup hygiene: all 10 `R5` XMSS keys/roots and all 10 `R6` SLH-DSA recovery keys MUST
  *         be distinct in a valid 10-guard deployment (enforced by [[validateMultisigGuardKeys]],
  *         [[packMultisigR5]], and [[packMultisigR6]]).
  *       * Leaf 0 enforces singleton NFT, script, `R5`, and `R6` preservation, `6` strictly ascending
  *         guard indices, per-signing-guard strict monotonic progress `inR4(g) < outR4(g) <= inR4(g) + 256`
  *         with `0 <= outR4(g) < 65536` (signing guard `g` authenticates full `spendDigest` at
  *         `leafIdx = outR4(g)`), and exact invariance `outR4(h) == inR4(h)` for non-signing guards.
  *       * Leaf 1 enforces singleton NFT and script preservation, `outR4.size == 10`, `outR5.size == 320`,
  *         `outR6.size == 320`, per-guard WOTS non-reuse
  *         `outR4(g) >= -1 && outR4(g) <= 65535 && ((outR5(g) != inR5(g)) || (outR4(g) >= inR4(g)))`
  *         for every guard `g in 0 until 10`, and `6` strictly ascending `Variant C SLH-DSA-SHA2-128s`
  *         signatures verified against `SELF.R6`. Leaf 1 therefore cannot lower or reset guard `g`'s
  *         `R4` counter unless guard `g`'s `outR5(g)` XMSS key is simultaneously rotated to a fresh
  *         root; keeping `outR5(g)` unchanged allows only `outR4(g) >= inR4(g)`, while rotating
  *         `outR5(g)` unlocks resetting `outR4(g) = -1`.
  *
  * Cross-implementation `var(7) = d10100` convention:
  *   The JVM `sigma-state` interpreter only deserializes `executeFromVar[SigmaProp](7)`
  *   (`DeserializeContext(7, SSigmaProp)`) when control flow enters the branch containing it, whereas
  *   `sigma-rust` parses every `DeserializeContext` variable referenced in the `ErgoTree` prior to
  *   branch evaluation. Populating `var(7)` with [[FalsePropDummy]] (`d10100`, 3-byte `sigmaProp(false)`)
  *   on untaken `executeFromVar(7)` branches is therefore a cross-implementation portability convention;
  *   its `sigma-rust` acceptance behavior is verified by the external `sigma-rust` probe, while JVM
  *   `sigma-state` tests confirm only that the JVM verifier accepts the `d10100` filler and evaluates
  *   the untaken path cleanly to `false`.
  */
object ZeroForkShrincsVaults {

  // ===============================================================================================
  // 1. Constants, Domain Tags, and Hash Families
  // ===============================================================================================

  val N: Int            = 16
  val W: Int            = 16
  val MaxStep: Int      = 15
  val WotsLen1: Int     = 32
  val WotsLen2: Int     = 3
  val WotsLen: Int      = 35
  val WotsSigBytes: Int  = N + WotsLen * N  // 576 B (16 B R || 35 * 16 B)
  val WotsCSigBytes: Int = N + WotsLen1 * N // 528 B (16 B R* || 32 * 16 B, ctr folded into R*)
  val SlhPkBytes: Int   = 32
  val SlhSigBytes: Int  = 7856
  val DefaultTargetSum: Int = 320           // 160 verifier steps, E[trials] = 7,666.86
  val SupportedTargetSums: Seq[Int] = Seq(240, 280, 300, 320)
  val DefaultMaxGrindAttempts: Int = 1 << 24
  val MultisigGuardCount: Int   = 10
  val MultisigQuorum: Int       = 6
  val MultisigTreeHeight: Int   = 16
  val MultisigLeafLimit: Int    = 65536
  val MultisigMaxSkipDelta: Int = 256
  val VerifierVarId: Byte       = 7.toByte

  /**
    * Portable 3-byte `sigmaProp(false)` filler (`d10100`) for untaken `executeFromVar(7)` branches.
    * Cross-implementation `sigma-rust` parity for this convention is verified by the external
    * `sigma-rust` probe.
    */
  val FalsePropDummy: Array[Byte] = Base16.decode("d10100").get

  // Exact NIST FIPS 205 Table 1 ADRS type codes (TypeWotsPrf = 0x05, TypeForsPrf = 0x06).
  val TypeWotsHash: Byte  = 0x00.toByte
  val TypeWotsPk: Byte    = 0x01.toByte
  val TypeTree: Byte      = 0x02.toByte
  val TypeForsTree: Byte  = 0x03.toByte
  val TypeForsRoots: Byte = 0x04.toByte
  val TypeWotsPrf: Byte   = 0x05.toByte
  val TypeForsPrf: Byte   = 0x06.toByte

  val DomainW1Shot: Array[Byte]            = ascii("ergo-shrincs-w1shot/v1/mainnet")
  val DomainW1ShotC: Array[Byte]           = ascii("ergo-shrincs-w1shotc/v1/mainnet")
  val DomainWKShot: Array[Byte]            = ascii("ergo-shrincs-wkshot/v1/mainnet")
  val DomainSlhFall: Array[Byte]           = ascii("ergo-shrincs-slhfallback/v1/mainnet")
  val DomainMultisig: Array[Byte]          = ascii("ergo-shrincs-multisig6of10/v1/mainnet")
  val DomainMultisigRecovery: Array[Byte]  = ascii("ergo-shrincs-multisig6of10-recovery/v1/mainnet")

  private val Pad48: Array[Byte] = new Array[Byte](48)
  private val Z4: Array[Byte]    = new Array[Byte](4)
  private val Z9: Array[Byte]    = new Array[Byte](9)

  sealed trait HashFamily { def name: String }
  case object Sha256Family extends HashFamily { val name = "SHA-256" }
  case object Blake2bFamily extends HashFamily { val name = "Blake2b-256" }

  // ===============================================================================================
  // 2. Low-Level Byte, Hash, Compiler, and ContextExtension Helpers (Scala 2.12 & 2.13 Safe)
  // ===============================================================================================

  def ascii(s: String): Array[Byte] = s.getBytes(StandardCharsets.US_ASCII)

  def int4(v: Int): Array[Byte] = Array(
    ((v >>> 24) & 0xff).toByte,
    ((v >>> 16) & 0xff).toByte,
    ((v >>> 8) & 0xff).toByte,
    (v & 0xff).toByte
  )

  def slice(a: Array[Byte], off: Int, len: Int): Array[Byte] =
    Arrays.copyOfRange(a, off, off + len)

  private val shaTl = new ThreadLocal[MessageDigest] {
    override def initialValue(): MessageDigest = MessageDigest.getInstance("SHA-256")
  }
  private val b2bTl = new ThreadLocal[Blake2bDigest] {
    override def initialValue(): Blake2bDigest = new Blake2bDigest(256)
  }

  def sha256(parts: Array[Byte]*): Array[Byte] = {
    val md = shaTl.get()
    md.reset()
    parts.foreach(p => md.update(p))
    md.digest()
  }

  def blake2b(parts: Array[Byte]*): Array[Byte] = {
    val d = b2bTl.get()
    d.reset()
    parts.foreach(p => d.update(p, 0, p.length))
    val out = new Array[Byte](32)
    d.doFinal(out, 0)
    out
  }

  def hash32(hf: HashFamily, parts: Array[Byte]*): Array[Byte] = hf match {
    case Sha256Family  => sha256(parts: _*)
    case Blake2bFamily => blake2b(parts: _*)
  }

  def hash16(hf: HashFamily, parts: Array[Byte]*): Array[Byte] =
    Arrays.copyOf(hash32(hf, parts: _*), N)

  /** Deterministic SHA-256 counter-mode byte stream for reproducible fixtures and keys. */
  def detBytes(label: String, len: Int): Array[Byte] = {
    val out = new Array[Byte](len)
    var pos = 0
    var ctr = 0
    while (pos < len) {
      val block = sha256(ascii(label), int4(ctr))
      val take  = math.min(block.length, len - pos)
      System.arraycopy(block, 0, out, pos, take)
      pos += take
      ctr += 1
    }
    out
  }

  private def coll(a: Array[Byte]): CAnyValue[_] = CAnyValue(a.toColl)

  def compileV6(source: String, env: ScriptEnv = Map.empty): (ErgoTree, Array[Byte]) = this.synchronized {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      implicit val ir: CompiletimeIRContext = new CompiletimeIRContext
      val prop   = SigmaCompiler(ErgoAddressEncoder.MainnetNetworkPrefix).compile(env, source).buildTree.asSigmaProp
      val header = ErgoTree.headerWithVersion(ErgoTree.ConstantSegregationHeader, VersionContext.V6SoftForkVersion)
      val tree   = ErgoTree.fromProposition(header, prop)
      (tree, ErgoTreeSerializer.DefaultSerializer.serializeErgoTree(tree))
    }
  }

  def serializeStandalone(tree: ErgoTree): Array[Byte] =
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      ValueSerializer.serialize(tree.toProposition(replaceConstants = true))
    }

  def compileStandalone(source: String, env: ScriptEnv = Map.empty): Array[Byte] =
    serializeStandalone(compileV6(source, env)._1)

  def p2sAddress(tree: ErgoTree, mainnet: Boolean = true): String = {
    val prefix = if (mainnet) ErgoAddressEncoder.MainnetNetworkPrefix else ErgoAddressEncoder.TestnetNetworkPrefix
    ErgoAddressEncoder(prefix).fromProposition(tree).get.toString
  }

  def boolConst(x: Boolean): EvaluatedValue[SType] = BooleanConstant(x).asInstanceOf[EvaluatedValue[SType]]
  def intConst(x: Int): EvaluatedValue[SType]      = IntConstant(x).asInstanceOf[EvaluatedValue[SType]]
  def bytesConst(a: Array[Byte]): EvaluatedValue[SType] = ByteArrayConstant(a).asInstanceOf[EvaluatedValue[SType]]
  def collBytesConst(xs: Seq[Array[Byte]]): EvaluatedValue[SType] =
    Constant[SType](Colls.fromItems(xs.map(_.toColl): _*).asInstanceOf[SType#WrappedType], SCollection(SCollection(SByte)))
  def intCollConst(xs: Seq[Int]): EvaluatedValue[SType] =
    Constant[SType](Colls.fromArray(xs.toArray[Int]).asInstanceOf[SType#WrappedType], SCollection(SInt))

  def contextExt(entries: (Int, EvaluatedValue[SType])*): ContextExtension =
    ContextExtension(entries.map { case (k, v) => k.toByte -> v }.toMap)

  // ===============================================================================================
  // 3. Canonical ErgoScript Spend Commitment (`spendDigest`)
  // ===============================================================================================

  /**
    * Canonical injective ErgoScript spend commitment bound by every PQ signature:
    *   `domainInit = blake2b256(domainTag || modeByte || SELF.id || SELF.propositionBytes || |INPUTS| || |dataInputs| || |OUTPUTS|)`
    *   folded with `blake2b256(acc || bx.id)` over `INPUTS` and `dataInputs`,
    *   and `blake2b256(acc || bx.bytesWithNoRef)` over `OUTPUTS`.
    */
  def spendDigest(
      domainTag: Array[Byte],
      modeByte: Byte,
      selfBox: ErgoBox,
      inputs: IndexedSeq[ErgoBox],
      dataInputs: IndexedSeq[ErgoBox],
      outputs: IndexedSeq[ErgoBoxCandidate]
  ): Array[Byte] = {
    var acc = Blake2b256.hash(
      domainTag ++ Array(modeByte) ++ selfBox.id ++ selfBox.propositionBytes ++
        int4(inputs.size) ++ int4(dataInputs.size) ++ int4(outputs.size)
    )
    inputs.foreach { b => acc = Blake2b256.hash(acc ++ b.id) }
    dataInputs.foreach { b => acc = Blake2b256.hash(acc ++ b.id) }
    outputs.foreach { o => acc = Blake2b256.hash(acc ++ o.bytesWithNoRef) }
    acc
  }

  // ===============================================================================================
  // 4. Pure-JVM Parallel FIPS 205 SLH-DSA-SHA2-128s Engine (Empty Context Pure Mode)
  // ===============================================================================================

  /**
    * Self-contained pure-JVM NIST FIPS 205 `SLH-DSA-SHA2-128s` Pure Mode (empty context
    * `0x00 || 0x00 || M`) key generator and parallel deterministic signer (`n=16, h=63, d=7,
    * h'=9, a=12, k=14, w=16, len=35, m=30`, `32 B` pk, `7,856 B` sig).
    *
    * Uses only standard JDK `MessageDigest("SHA-256")` and `Mac("HmacSHA256")`, guaranteeing
    * bit-for-bit FIPS 205 parity on both `sigma-state 6.0.3` and `ergo-6.0.8.jar`.
    */
  object SlhDsaEngine {
    val H: Int      = 63
    val D: Int      = 7
    val HPrime: Int = 9
    val A: Int      = 12
    val K: Int      = 14
    val M: Int      = 30

    final case class SlhKeyPair(skSeed: Array[Byte], skPrf: Array[Byte], pkSeed: Array[Byte], pkRoot: Array[Byte]) {
      val pkBytes: Array[Byte] = pkSeed ++ pkRoot
      require(pkBytes.length == SlhPkBytes)

      def sign(msg: Array[Byte]): Array[Byte] = SlhDsaEngine.signDeterministic(this, msg)
    }

    private def newAdrs(): Array[Byte] = new Array[Byte](22)

    private def setLayer(adrs: Array[Byte], layer: Int): Unit = adrs(0) = layer.toByte

    private def setTree(adrs: Array[Byte], tree: Long): Unit = {
      var i = 0
      while (i < 8) {
        adrs(1 + i) = ((tree >>> (56 - 8 * i)) & 0xffL).toByte
        i += 1
      }
    }

    private def setTypeAndClear(adrs: Array[Byte], t: Byte): Unit = {
      adrs(9) = t
      var i = 10
      while (i < 22) { adrs(i) = 0; i += 1 }
    }

    private def putBe32(dst: Array[Byte], off: Int, v: Int): Unit = {
      dst(off)     = ((v >>> 24) & 0xff).toByte
      dst(off + 1) = ((v >>> 16) & 0xff).toByte
      dst(off + 2) = ((v >>> 8) & 0xff).toByte
      dst(off + 3) = (v & 0xff).toByte
    }

    private def tweak1(md: MessageDigest, pkSeed: Array[Byte], adrs: Array[Byte], body: Array[Byte]): Array[Byte] = {
      md.reset()
      md.update(pkSeed)
      md.update(Pad48)
      md.update(adrs)
      md.update(body)
      Arrays.copyOf(md.digest(), N)
    }

    private def tweak2(md: MessageDigest, pkSeed: Array[Byte], adrs: Array[Byte], a: Array[Byte], b: Array[Byte]): Array[Byte] = {
      md.reset()
      md.update(pkSeed)
      md.update(Pad48)
      md.update(adrs)
      md.update(a)
      md.update(b)
      Arrays.copyOf(md.digest(), N)
    }

    private def prfMsg(skPrf: Array[Byte], optRand: Array[Byte], msgPrefixed: Array[Byte]): Array[Byte] = {
      val mac = Mac.getInstance("HmacSHA256")
      mac.init(new SecretKeySpec(skPrf, "HmacSHA256"))
      mac.update(optRand)
      mac.update(msgPrefixed)
      Arrays.copyOf(mac.doFinal(), N)
    }

    private def hMsg(md: MessageDigest, r: Array[Byte], pkSeed: Array[Byte], pkRoot: Array[Byte], msgPrefixed: Array[Byte]): Array[Byte] = {
      md.reset()
      md.update(r)
      md.update(pkSeed)
      md.update(pkRoot)
      md.update(msgPrefixed)
      val inner = md.digest()
      md.reset()
      md.update(r)
      md.update(pkSeed)
      md.update(inner)
      md.update(Z4)
      Arrays.copyOf(md.digest(), M)
    }

    private def wotsChain(md: MessageDigest, x: Array[Byte], start: Int, steps: Int, pkSeed: Array[Byte], adrs: Array[Byte]): Array[Byte] = {
      var cur = x
      var s   = start
      val end = start + steps
      while (s < end) {
        putBe32(adrs, 18, s)
        cur = tweak1(md, pkSeed, adrs, cur)
        s += 1
      }
      cur
    }

    private def wotsLeafPkAt(
        md: MessageDigest,
        skSeed: Array[Byte],
        pkSeed: Array[Byte],
        layer: Int,
        tree: Long,
        leafIdx: Int
    ): Array[Byte] = {
      val skAdrs = newAdrs()
      setLayer(skAdrs, layer)
      setTree(skAdrs, tree)
      setTypeAndClear(skAdrs, TypeWotsPrf)
      putBe32(skAdrs, 10, leafIdx)

      val hashAdrs = newAdrs()
      setLayer(hashAdrs, layer)
      setTree(hashAdrs, tree)
      setTypeAndClear(hashAdrs, TypeWotsHash)
      putBe32(hashAdrs, 10, leafIdx)

      val pkParts = new Array[Byte](WotsLen * N)
      var c = 0
      while (c < WotsLen) {
        putBe32(skAdrs, 14, c)
        val sk = tweak1(md, pkSeed, skAdrs, skSeed)
        putBe32(hashAdrs, 14, c)
        val ep = wotsChain(md, sk, 0, MaxStep, pkSeed, hashAdrs)
        System.arraycopy(ep, 0, pkParts, c * N, N)
        c += 1
      }

      val pkAdrs = newAdrs()
      setLayer(pkAdrs, layer)
      setTree(pkAdrs, tree)
      setTypeAndClear(pkAdrs, TypeWotsPk)
      putBe32(pkAdrs, 10, leafIdx)
      tweak1(md, pkSeed, pkAdrs, pkParts)
    }

    private def wotsSignAt(
        md: MessageDigest,
        msg16: Array[Byte],
        skSeed: Array[Byte],
        pkSeed: Array[Byte],
        layer: Int,
        tree: Long,
        leafIdx: Int
    ): Array[Byte] = {
      val (digits, _) = wotsPlusDigits(msg16)
      val skAdrs = newAdrs()
      setLayer(skAdrs, layer)
      setTree(skAdrs, tree)
      setTypeAndClear(skAdrs, TypeWotsPrf)
      putBe32(skAdrs, 10, leafIdx)

      val hashAdrs = newAdrs()
      setLayer(hashAdrs, layer)
      setTree(hashAdrs, tree)
      setTypeAndClear(hashAdrs, TypeWotsHash)
      putBe32(hashAdrs, 10, leafIdx)

      val sig = new Array[Byte](WotsLen * N)
      var c = 0
      while (c < WotsLen) {
        putBe32(skAdrs, 14, c)
        val sk = tweak1(md, pkSeed, skAdrs, skSeed)
        putBe32(hashAdrs, 14, c)
        val part = wotsChain(md, sk, 0, digits(c), pkSeed, hashAdrs)
        System.arraycopy(part, 0, sig, c * N, N)
        c += 1
      }
      sig
    }

    private def buildXmssLayerTree(
        leaves: Array[Array[Byte]],
        pkSeed: Array[Byte],
        layer: Int,
        tree: Long
    ): Array[Array[Array[Byte]]] = {
      val md = shaTl.get()
      val adrs = newAdrs()
      setLayer(adrs, layer)
      setTree(adrs, tree)
      setTypeAndClear(adrs, TypeTree)

      val levels = new Array[Array[Array[Byte]]](HPrime + 1)
      levels(0) = leaves
      var z = 1
      while (z <= HPrime) {
        val prev = levels(z - 1)
        val cur  = new Array[Array[Byte]](prev.length / 2)
        putBe32(adrs, 14, z)
        var idx = 0
        while (idx < cur.length) {
          putBe32(adrs, 18, idx)
          cur(idx) = tweak2(md, pkSeed, adrs, prev(2 * idx), prev(2 * idx + 1))
          idx += 1
        }
        levels(z) = cur
        z += 1
      }
      levels
    }

    private def bytesToLong(src: Array[Byte], off: Int, len: Int): Long = {
      var v = 0L
      var i = 0
      while (i < len) {
        v = (v << 8) | (src(off + i) & 0xffL)
        i += 1
      }
      v
    }

    private def bytesToInt(src: Array[Byte], off: Int, len: Int): Int = {
      var v = 0
      var i = 0
      while (i < len) {
        v = (v << 8) | (src(off + i) & 0xff)
        i += 1
      }
      v
    }

    private def forsIndices(mdBytes: Array[Byte]): Array[Int] = {
      val out = new Array[Int](K)
      var bitPos = 0
      var i = 0
      while (i < K) {
        var v = 0
        var b = 0
        while (b < A) {
          val byteIdx   = bitPos >>> 3
          val bitInByte = 7 - (bitPos & 7)
          v = (v << 1) | ((mdBytes(byteIdx) >>> bitInByte) & 1)
          bitPos += 1
          b += 1
        }
        out(i) = v
        i += 1
      }
      out
    }

    def keygenFromSeed48(seed48: Array[Byte]): SlhKeyPair = {
      require(seed48.length == 48, s"seed48 must be 48 bytes, got ${seed48.length}")
      val skSeed = Arrays.copyOfRange(seed48, 0, 16)
      val skPrf  = Arrays.copyOfRange(seed48, 16, 32)
      val pkSeed = Arrays.copyOfRange(seed48, 32, 48)
      val leaves = new Array[Array[Byte]](1 << HPrime)
      IntStream.range(0, 1 << HPrime).parallel().forEach(new IntConsumer {
        override def accept(leafIdx: Int): Unit = {
          leaves(leafIdx) = wotsLeafPkAt(shaTl.get(), skSeed, pkSeed, D - 1, 0L, leafIdx)
        }
      })
      val levels = buildXmssLayerTree(leaves, pkSeed, D - 1, 0L)
      SlhKeyPair(skSeed, skPrf, pkSeed, levels(HPrime)(0))
    }

    def keygen(label: String): SlhKeyPair = {
      val skSeed = detBytes(s"$label/skSeed", 16)
      val skPrf  = detBytes(s"$label/skPrf", 16)
      val pkSeed = detBytes(s"$label/pkSeed", 16)
      keygenFromSeed48(skSeed ++ skPrf ++ pkSeed)
    }

    def signDeterministic(kp: SlhKeyPair, msg: Array[Byte]): Array[Byte] = {
      val md     = shaTl.get()
      val mPrime = Array[Byte](0.toByte, 0.toByte) ++ msg
      val r      = prfMsg(kp.skPrf, kp.pkSeed, mPrime)
      val digest = hMsg(md, r, kp.pkSeed, kp.pkRoot, mPrime)

      val mdBytes = Arrays.copyOfRange(digest, 0, 21)
      val idxTree = bytesToLong(digest, 21, 7) & ((1L << 54) - 1L)
      val idxLeaf = bytesToInt(digest, 28, 2) & ((1 << HPrime) - 1)

      // 1. Parallel FORS (14 independent height-12 trees)
      val fIndices  = forsIndices(mdBytes)
      val forsRoots = new Array[Array[Byte]](K)
      val forsParts = new Array[Array[Byte]](K)
      IntStream.range(0, K).parallel().forEach(new IntConsumer {
        override def accept(i: Int): Unit = {
          val localMd = shaTl.get()
          val base    = i << A
          val count   = 1 << A
          val leaves  = new Array[Array[Byte]](count)
          val skAdrs  = newAdrs()
          setLayer(skAdrs, 0)
          setTree(skAdrs, idxTree)
          setTypeAndClear(skAdrs, TypeForsPrf)
          putBe32(skAdrs, 10, idxLeaf)

          val trAdrs = newAdrs()
          setLayer(trAdrs, 0)
          setTree(trAdrs, idxTree)
          setTypeAndClear(trAdrs, TypeForsTree)
          putBe32(trAdrs, 10, idxLeaf)

          var chosenSk: Array[Byte] = null
          val targetIdx = fIndices(i)
          var leaf = 0
          while (leaf < count) {
            val gIdx = base + leaf
            putBe32(skAdrs, 18, gIdx)
            val sk = tweak1(localMd, kp.pkSeed, skAdrs, kp.skSeed)
            if (leaf == targetIdx) chosenSk = sk
            putBe32(trAdrs, 14, 0)
            putBe32(trAdrs, 18, gIdx)
            leaves(leaf) = tweak1(localMd, kp.pkSeed, trAdrs, sk)
            leaf += 1
          }

          val part = new Array[Byte]((1 + A) * N)
          System.arraycopy(chosenSk, 0, part, 0, N)

          var levelNodes = leaves
          var curLocal   = targetIdx
          var z = 0
          while (z < A) {
            System.arraycopy(levelNodes(curLocal ^ 1), 0, part, (1 + z) * N, N)
            val nextLen = levelNodes.length / 2
            val next    = new Array[Array[Byte]](nextLen)
            putBe32(trAdrs, 14, z + 1)
            val baseNext = base >>> (z + 1)
            var idx = 0
            while (idx < nextLen) {
              putBe32(trAdrs, 18, baseNext + idx)
              next(idx) = tweak2(localMd, kp.pkSeed, trAdrs, levelNodes(2 * idx), levelNodes(2 * idx + 1))
              idx += 1
            }
            levelNodes = next
            curLocal >>>= 1
            z += 1
          }
          forsRoots(i) = levelNodes(0)
          forsParts(i) = part
        }
      })

      val forsRootsFlat = new Array[Byte](K * N)
      var fi = 0
      while (fi < K) {
        System.arraycopy(forsRoots(fi), 0, forsRootsFlat, fi * N, N)
        fi += 1
      }
      val forsPkAdrs = newAdrs()
      setLayer(forsPkAdrs, 0)
      setTree(forsPkAdrs, idxTree)
      setTypeAndClear(forsPkAdrs, TypeForsRoots)
      putBe32(forsPkAdrs, 10, idxLeaf)
      val forsPk = tweak1(md, kp.pkSeed, forsPkAdrs, forsRootsFlat)

      // 2. Parallel Hypertree: precompute all 7 layer trees (7 * 512 leaves in parallel)
      val layerTrees  = new Array[Long](D)
      val layerLeaves = new Array[Int](D)
      var curTree     = idxTree
      var curLeaf     = idxLeaf
      var l = 0
      while (l < D) {
        layerTrees(l)  = curTree
        layerLeaves(l) = curLeaf
        curLeaf = (curTree & ((1L << HPrime) - 1L)).toInt
        curTree = curTree >>> HPrime
        l += 1
      }

      val leafSpan     = 1 << HPrime
      val allHtLeaves  = Array.ofDim[Array[Byte]](D, leafSpan)
      IntStream.range(0, D * leafSpan).parallel().forEach(new IntConsumer {
        override def accept(flat: Int): Unit = {
          val layer   = flat / leafSpan
          val leafIdx = flat % leafSpan
          allHtLeaves(layer)(leafIdx) =
            wotsLeafPkAt(shaTl.get(), kp.skSeed, kp.pkSeed, layer, layerTrees(layer), leafIdx)
        }
      })

      val layerLevels = new Array[Array[Array[Array[Byte]]]](D)
      IntStream.range(0, D).parallel().forEach(new IntConsumer {
        override def accept(layer: Int): Unit = {
          layerLevels(layer) = buildXmssLayerTree(allHtLeaves(layer), kp.pkSeed, layer, layerTrees(layer))
        }
      })

      val out = new Array[Byte](SlhSigBytes)
      System.arraycopy(r, 0, out, 0, N)
      var pos = N
      var i = 0
      while (i < K) {
        System.arraycopy(forsParts(i), 0, out, pos, forsParts(i).length)
        pos += forsParts(i).length
        i += 1
      }

      var curMsg = forsPk
      var layer  = 0
      while (layer < D) {
        val wSig = wotsSignAt(md, curMsg, kp.skSeed, kp.pkSeed, layer, layerTrees(layer), layerLeaves(layer))
        System.arraycopy(wSig, 0, out, pos, WotsLen * N)
        pos += WotsLen * N
        var k   = 0
        var idx = layerLeaves(layer)
        while (k < HPrime) {
          System.arraycopy(layerLevels(layer)(k)(idx ^ 1), 0, out, pos, N)
          pos += N
          idx >>>= 1
          k += 1
        }
        curMsg = layerLevels(layer)(HPrime)(0)
        layer += 1
      }
      require(pos == SlhSigBytes, s"SLH-DSA signature length mismatch: $pos != $SlhSigBytes")
      require(Arrays.equals(curMsg, kp.pkRoot), "SLH-DSA internal hypertree root self-check failed")
      out
    }
  }

  // ===============================================================================================
  // 5. WOTS+ (576 B), R*-Folded WOTS+C (528 B), Exact DP Trials, Full XMSS, and Benchmark-Only h=16
  // ===============================================================================================

  def chainF(hf: HashFamily, pkSeed: Array[Byte], leafIdx: Int, chainIdx: Int, step: Int, x: Array[Byte]): Array[Byte] = hf match {
    case Sha256Family =>
      hash16(Sha256Family, pkSeed, Pad48, Z9, Array(TypeWotsHash), int4(leafIdx), int4(chainIdx), int4(step), x)
    case Blake2bFamily =>
      hash16(Blake2bFamily, pkSeed, Array(TypeWotsHash), int4(leafIdx), int4(chainIdx), int4(step), x)
  }

  def wotsPkCompress(hf: HashFamily, pkSeed: Array[Byte], leafIdx: Int, endpoints: Array[Byte]): Array[Byte] = hf match {
    case Sha256Family =>
      hash16(Sha256Family, pkSeed, Pad48, Z9, Array(TypeWotsPk), int4(leafIdx), Z4, Z4, endpoints)
    case Blake2bFamily =>
      hash16(Blake2bFamily, pkSeed, Array(TypeWotsPk), int4(leafIdx), endpoints)
  }

  def treeNodeH(hf: HashFamily, pkSeed: Array[Byte], treeHeight: Int, treeIndex: Int, left: Array[Byte], right: Array[Byte]): Array[Byte] = hf match {
    case Sha256Family =>
      hash16(Sha256Family, pkSeed, Pad48, Z9, Array(TypeTree), Z4, int4(treeHeight), int4(treeIndex), left, right)
    case Blake2bFamily =>
      hash16(Blake2bFamily, pkSeed, Array(TypeTree), int4(treeHeight), int4(treeIndex), left, right)
  }

  /** WOTS+ secret chain element derivation using exact FIPS 205 `TypeWotsPrf = 0x05`. */
  def wotsSkElem(hf: HashFamily, pkSeed: Array[Byte], skSeed: Array[Byte], leafIdx: Int, chainIdx: Int): Array[Byte] = hf match {
    case Sha256Family =>
      hash16(Sha256Family, pkSeed, Pad48, Z9, Array(TypeWotsPrf), int4(leafIdx), int4(chainIdx), Z4, skSeed)
    case Blake2bFamily =>
      hash16(Blake2bFamily, pkSeed, Array(TypeWotsPrf), int4(leafIdx), int4(chainIdx), skSeed)
  }

  def chainWalk(hf: HashFamily, pkSeed: Array[Byte], leafIdx: Int, chainIdx: Int, from: Int, to: Int, start: Array[Byte]): Array[Byte] = {
    var cur = start
    var s   = from
    while (s < to) {
      cur = chainF(hf, pkSeed, leafIdx, chainIdx, s, cur)
      s += 1
    }
    cur
  }

  def wotsLeafPk(hf: HashFamily, pkSeed: Array[Byte], skSeed: Array[Byte], leafIdx: Int, numChains: Int): Array[Byte] = {
    val ends = new Array[Byte](numChains * N)
    var c = 0
    while (c < numChains) {
      val sk = wotsSkElem(hf, pkSeed, skSeed, leafIdx, c)
      val ep = chainWalk(hf, pkSeed, leafIdx, c, 0, MaxStep, sk)
      System.arraycopy(ep, 0, ends, c * N, N)
      c += 1
    }
    wotsPkCompress(hf, pkSeed, leafIdx, ends)
  }

  def nibbles16(digest: Array[Byte]): Array[Int] = {
    val d = new Array[Int](32)
    var i = 0
    while (i < 16) {
      val u = digest(i) & 0xff
      d(2 * i)     = u >>> 4
      d(2 * i + 1) = u & 0x0f
      i += 1
    }
    d
  }

  def wotsPlusDigits(digest: Array[Byte]): (Array[Int], Int) = {
    val m = nibbles16(digest)
    var csum = 0
    var i = 0
    while (i < 32) { csum += (MaxStep - m(i)); i += 1 }
    val all = new Array[Int](35)
    System.arraycopy(m, 0, all, 0, 32)
    all(32) = (csum >>> 8) & 0x0f
    all(33) = (csum >>> 4) & 0x0f
    all(34) = csum & 0x0f
    (all, csum)
  }

  /** Fold 32-bit grinding counter `ctr` directly into `R* = R_0 XOR (0^12 || be32(ctr))`. */
  def foldCtrIntoR(r0Bytes: Array[Byte], ctr: Int): Array[Byte] = {
    require(r0Bytes.length == N, s"r0Bytes must be $N bytes, got ${r0Bytes.length}")
    val rStar = r0Bytes.clone()
    rStar(12) = (rStar(12) ^ ((ctr >>> 24) & 0xff)).toByte
    rStar(13) = (rStar(13) ^ ((ctr >>> 16) & 0xff)).toByte
    rStar(14) = (rStar(14) ^ ((ctr >>> 8) & 0xff)).toByte
    rStar(15) = (rStar(15) ^ (ctr & 0xff)).toByte
    rStar
  }

  /** Exact BigInt DP counts of 32 base-16 nibbles summing to `s in 0..480`. */
  lazy val wotsCExactCounts: Array[BigInt] = {
    var dp = Array.fill[BigInt](481)(BigInt(0))
    dp(0) = BigInt(1)
    var k = 0
    while (k < 32) {
      val next = Array.fill[BigInt](481)(BigInt(0))
      var s = 0
      while (s <= 480) {
        val v = dp(s)
        if (v > 0) {
          var d = 0
          while (d < 16 && s + d <= 480) {
            next(s + d) += v
            d += 1
          }
        }
        s += 1
      }
      dp = next
      k += 1
    }
    dp
  }

  val TotalNibbleSpace: BigInt = BigInt(16).pow(32)

  /** Exact expected grinding trials `1 / P(sum = targetSum)` for 32 uniform hex nibbles. */
  def wotsCExpectedTrials(targetSum: Int): Double = {
    require(targetSum >= 0 && targetSum <= 480, s"targetSum out of range: $targetSum")
    val cnt = wotsCExactCounts(targetSum)
    require(cnt > 0, s"unreachable sum $targetSum")
    (BigDecimal(TotalNibbleSpace) / BigDecimal(cnt)).toDouble
  }

  // ---- Family 1: Hedged WOTS+ (SHA-256, len=35, 576 B sig) ----
  final case class Wots1ShotKey(pkSeed: Array[Byte], skSeed: Array[Byte], pkRoot: Array[Byte]) {
    val pkBytes: Array[Byte] = pkSeed ++ pkRoot
  }

  def wots1ShotKeygen(label: String): Wots1ShotKey = {
    val pkSeed = detBytes(s"$label/pkSeed", N)
    val skSeed = detBytes(s"$label/skSeed", N)
    val pkRoot = wotsLeafPk(Sha256Family, pkSeed, skSeed, 0, WotsLen)
    Wots1ShotKey(pkSeed, skSeed, pkRoot)
  }

  final case class WotsPlusSig(bytes: Array[Byte], r: Array[Byte], digits: Array[Int], csum: Int, verifierSteps: Int)

  def signWotsPlus(
      pkSeed: Array[Byte],
      skSeed: Array[Byte],
      pkRoot: Array[Byte],
      leafIdx: Int,
      spendDig: Array[Byte],
      rBytes: Array[Byte]
  ): WotsPlusSig = {
    require(rBytes.length == N && pkSeed.length == N && pkRoot.length == N && spendDig.length == 32)
    val dig = sha256(rBytes, pkSeed, pkRoot, spendDig)
    val (digits, csum) = wotsPlusDigits(dig)
    val sig = new Array[Byte](WotsSigBytes)
    System.arraycopy(rBytes, 0, sig, 0, N)
    var vSteps = 0
    var c = 0
    while (c < WotsLen) {
      val sk = wotsSkElem(Sha256Family, pkSeed, skSeed, leafIdx, c)
      val sc = chainWalk(Sha256Family, pkSeed, leafIdx, c, 0, digits(c), sk)
      System.arraycopy(sc, 0, sig, N + c * N, N)
      vSteps += (MaxStep - digits(c))
      c += 1
    }
    WotsPlusSig(sig, rBytes, digits, csum, vSteps)
  }

  // ---- Family 2: R*-Folded Checksum-Free WOTS+C (len=32, 528 B sig, Blake2b & SHA-256) ----
  final case class WotsCKey(hf: HashFamily, pkSeed: Array[Byte], skSeed: Array[Byte], pkRoot: Array[Byte]) {
    val pkBytes: Array[Byte] = pkSeed ++ pkRoot
  }

  def wotsCKeygen(hf: HashFamily, label: String): WotsCKey = {
    val pkSeed = detBytes(s"$label/${hf.name}/pkSeed", N)
    val skSeed = detBytes(s"$label/${hf.name}/skSeed", N)
    val pkRoot = wotsLeafPk(hf, pkSeed, skSeed, 0, WotsLen1)
    WotsCKey(hf, pkSeed, skSeed, pkRoot)
  }

  final case class WotsCSig(
      bytes: Array[Byte],
      r0: Array[Byte],
      rStar: Array[Byte],
      ctr: Int,
      trials: Int,
      digits: Array[Int],
      verifierSteps: Int
  )

  /**
    * Grind `ctr` folded directly into `R* = R_0 XOR (0^12 || be32(ctr))` until the 32 nibbles of
    * `H(R* || pkSeed || pkRoot || spendDig)[0..15]` sum to `targetSum`.
    *
    * Rejects unsupported or unreachable target sums (outside [[SupportedTargetSums]]) and
    * non-positive `maxAttempts` with `IllegalArgumentException`, and fails cleanly with
    * `IllegalStateException` if `maxAttempts` is exhausted without hitting `targetSum`.
    */
  def grindWotsC(
      hf: HashFamily,
      pkSeed: Array[Byte],
      pkRoot: Array[Byte],
      spendDig: Array[Byte],
      r0Bytes: Array[Byte],
      targetSum: Int = DefaultTargetSum,
      maxAttempts: Int = DefaultMaxGrindAttempts
  ): (Int, Array[Byte], Array[Int]) = {
    require(r0Bytes.length == N && pkSeed.length == N && pkRoot.length == N && spendDig.length == 32)
    require(
      SupportedTargetSums.contains(targetSum),
      s"unsupported WOTS+C targetSum $targetSum; expected one of ${SupportedTargetSums.mkString(", ")}"
    )
    require(maxAttempts > 0, s"maxAttempts must be positive, got $maxAttempts")
    // Reusable 80 B buffer: R*(16) || pkSeed(16) || pkRoot(16) || spendDig(32)
    val buf = new Array[Byte](80)
    System.arraycopy(r0Bytes, 0, buf, 0, 16)
    System.arraycopy(pkSeed, 0, buf, 16, 16)
    System.arraycopy(pkRoot, 0, buf, 32, 16)
    System.arraycopy(spendDig, 0, buf, 48, 32)
    val base12 = r0Bytes(12)
    val base13 = r0Bytes(13)
    val base14 = r0Bytes(14)
    val base15 = r0Bytes(15)
    val out32  = new Array[Byte](32)
    var ctr    = 0
    hf match {
      case Sha256Family =>
        val md = shaTl.get()
        while (ctr < maxAttempts) {
          buf(12) = (base12 ^ ((ctr >>> 24) & 0xff)).toByte
          buf(13) = (base13 ^ ((ctr >>> 16) & 0xff)).toByte
          buf(14) = (base14 ^ ((ctr >>> 8) & 0xff)).toByte
          buf(15) = (base15 ^ (ctr & 0xff)).toByte
          md.reset()
          md.update(buf)
          val d = md.digest()
          var sum = 0
          var i = 0
          while (i < 16) { val u = d(i) & 0xff; sum += (u >>> 4) + (u & 0x0f); i += 1 }
          if (sum == targetSum) return (ctr, Arrays.copyOfRange(buf, 0, 16), nibbles16(d))
          ctr += 1
        }
      case Blake2bFamily =>
        val b = b2bTl.get()
        while (ctr < maxAttempts) {
          buf(12) = (base12 ^ ((ctr >>> 24) & 0xff)).toByte
          buf(13) = (base13 ^ ((ctr >>> 16) & 0xff)).toByte
          buf(14) = (base14 ^ ((ctr >>> 8) & 0xff)).toByte
          buf(15) = (base15 ^ (ctr & 0xff)).toByte
          b.reset()
          b.update(buf, 0, 80)
          b.doFinal(out32, 0)
          var sum = 0
          var i = 0
          while (i < 16) { val u = out32(i) & 0xff; sum += (u >>> 4) + (u & 0x0f); i += 1 }
          if (sum == targetSum) return (ctr, Arrays.copyOfRange(buf, 0, 16), nibbles16(out32))
          ctr += 1
        }
    }
    throw new IllegalStateException(
      s"grindWotsC exhausted maxAttempts=$maxAttempts without reaching targetSum=$targetSum for ${hf.name}"
    )
  }

  def signWotsC(
      hf: HashFamily,
      pkSeed: Array[Byte],
      skSeed: Array[Byte],
      pkRoot: Array[Byte],
      leafIdx: Int,
      spendDig: Array[Byte],
      r0Bytes: Array[Byte],
      targetSum: Int = DefaultTargetSum,
      maxAttempts: Int = DefaultMaxGrindAttempts
  ): WotsCSig = {
    val (ctr, rStar, digits) = grindWotsC(hf, pkSeed, pkRoot, spendDig, r0Bytes, targetSum, maxAttempts)
    val sig = new Array[Byte](WotsCSigBytes)
    System.arraycopy(rStar, 0, sig, 0, N)
    var vSteps = 0
    var c = 0
    while (c < WotsLen1) {
      val sk = wotsSkElem(hf, pkSeed, skSeed, leafIdx, c)
      val sc = chainWalk(hf, pkSeed, leafIdx, c, 0, digits(c), sk)
      System.arraycopy(sc, 0, sig, N + c * N, N)
      vSteps += (MaxStep - digits(c))
      c += 1
    }
    require(vSteps == 480 - targetSum, s"verifier steps mismatch: $vSteps != ${480 - targetSum}")
    WotsCSig(sig, r0Bytes, rStar, ctr, ctr + 1, digits, vSteps)
  }

  // ---- Family 3: Full Materialized XMSS Tree (h = 10 -> 1,024 leaves) ----
  final class FullXmssTree(
      val hf: HashFamily,
      val numChains: Int,
      val height: Int,
      val pkSeed: Array[Byte],
      val skSeed: Array[Byte]
  ) {
    require(height >= 1 && height <= 14)
    val leafCount: Int = 1 << height
    private val levels: Array[Array[Array[Byte]]] = {
      val leaves = new Array[Array[Byte]](leafCount)
      IntStream.range(0, leafCount).parallel().forEach(new IntConsumer {
        override def accept(idx: Int): Unit = {
          leaves(idx) = wotsLeafPk(hf, pkSeed, skSeed, idx, numChains)
        }
      })
      val lv = new Array[Array[Array[Byte]]](height + 1)
      lv(0) = leaves
      var h = 1
      while (h <= height) {
        val prev = lv(h - 1)
        val cur  = new Array[Array[Byte]](prev.length / 2)
        var i = 0
        while (i < cur.length) {
          cur(i) = treeNodeH(hf, pkSeed, h, i, prev(2 * i), prev(2 * i + 1))
          i += 1
        }
        lv(h) = cur
        h += 1
      }
      lv
    }
    val pkRoot: Array[Byte]  = levels(height)(0)
    val pkBytes: Array[Byte] = pkSeed ++ pkRoot

    def authPath(leafIdx: Int): Array[Byte] = {
      require(leafIdx >= 0 && leafIdx < leafCount)
      val out = new Array[Byte](height * N)
      var idx = leafIdx
      var h   = 0
      while (h < height) {
        System.arraycopy(levels(h)(idx ^ 1), 0, out, h * N, N)
        idx >>>= 1
        h += 1
      }
      out
    }

    def signLeafWotsPlus(leafIdx: Int, spendDig: Array[Byte], rBytes: Array[Byte]): (WotsPlusSig, Array[Byte]) = {
      require(hf == Sha256Family && numChains == WotsLen)
      (signWotsPlus(pkSeed, skSeed, pkRoot, leafIdx, spendDig, rBytes), authPath(leafIdx))
    }

    def signLeafWotsC(
        leafIdx: Int,
        spendDig: Array[Byte],
        r0Bytes: Array[Byte],
        targetSum: Int = DefaultTargetSum,
        maxAttempts: Int = DefaultMaxGrindAttempts
    ): (WotsCSig, Array[Byte]) = {
      require(numChains == WotsLen1)
      (signWotsC(hf, pkSeed, skSeed, pkRoot, leafIdx, spendDig, r0Bytes, targetSum, maxAttempts), authPath(leafIdx))
    }
  }

  // ---- Family 4: BENCHMARK-ONLY Sparse-Exact h = 16 XMSS Helper (Fix F6) ----
  /**
    * **BENCHMARK-ONLY** sparse-exact XMSS tree helper for testing and benchmarking active leaves
    * in large trees (such as `h = 16`, `65,536` leaves) without running full production keygen.
    *
    * Computes genuine full `WOTS+` / `WOTS+C` leaf public keys for every leaf in `activeLeaves`,
    * and substitutes deterministic domain-separated 16 B placeholder roots for untouched power-of-2
    * subtrees containing no active leaf.
    *
    * **PRODUCTION WARNING:** Do NOT use this class for production key generation. Production
    * `h = 16` keygen MUST materialize all `65,536` leaves (`65,536 * 32 * 15 = 31,457,280` WOTS+C
    * chain hashes plus leaf/internal compressions, or `65,536 * 35 * 15 = 34,406,400` WOTS+ chain
    * hashes) so every leaf `0..65535` is genuinely spendable.
    */
  final class BenchmarkOnlySparseExactXmssTree(
      val hf: HashFamily,
      val numChains: Int,
      val height: Int,
      val pkSeed: Array[Byte],
      val skSeed: Array[Byte],
      val activeLeaves: Set[Int]
  ) {
    require(height >= 1 && height <= 20)
    val leafCount: Int = 1 << height
    require(activeLeaves.forall(i => i >= 0 && i < leafCount))

    private val nodeCache    = mutable.HashMap.empty[(Int, Int), Array[Byte]]
    private val activeSorted = activeLeaves.toArray[Int].sorted

    private def hasActiveInRange(lo: Int, hiExclusive: Int): Boolean = {
      val pos = Arrays.binarySearch(activeSorted, lo)
      val ins = if (pos >= 0) pos else -(pos + 1)
      ins < activeSorted.length && activeSorted(ins) < hiExclusive
    }

    private def placeholderNode(level: Int, idx: Int): Array[Byte] =
      hash16(hf, ascii("benchmark-only-sparse-subtree-placeholder"), pkSeed, skSeed, int4(level), int4(idx))

    private def computeNode(level: Int, idx: Int): Array[Byte] = nodeCache.getOrElseUpdate((level, idx), {
      val span = 1 << level
      val lo   = idx * span
      if (!hasActiveInRange(lo, lo + span)) {
        placeholderNode(level, idx)
      } else if (level == 0) {
        wotsLeafPk(hf, pkSeed, skSeed, idx, numChains)
      } else {
        val left  = computeNode(level - 1, idx * 2)
        val right = computeNode(level - 1, idx * 2 + 1)
        treeNodeH(hf, pkSeed, level, idx, left, right)
      }
    })

    val pkRoot: Array[Byte]  = computeNode(height, 0)
    val pkBytes: Array[Byte] = pkSeed ++ pkRoot

    def authPath(leafIdx: Int): Array[Byte] = {
      require(activeLeaves.contains(leafIdx), s"leaf $leafIdx was not materialized in benchmark activeLeaves")
      val out = new Array[Byte](height * N)
      var idx = leafIdx
      var h   = 0
      while (h < height) {
        System.arraycopy(computeNode(h, idx ^ 1), 0, out, h * N, N)
        idx >>>= 1
        h += 1
      }
      out
    }

    def signLeafWotsPlus(leafIdx: Int, spendDig: Array[Byte], rBytes: Array[Byte]): (WotsPlusSig, Array[Byte]) = {
      require(hf == Sha256Family && numChains == WotsLen)
      (signWotsPlus(pkSeed, skSeed, pkRoot, leafIdx, spendDig, rBytes), authPath(leafIdx))
    }

    def signLeafWotsC(
        leafIdx: Int,
        spendDig: Array[Byte],
        r0Bytes: Array[Byte],
        targetSum: Int = DefaultTargetSum,
        maxAttempts: Int = DefaultMaxGrindAttempts
    ): (WotsCSig, Array[Byte]) = {
      require(numChains == WotsLen1)
      (signWotsC(hf, pkSeed, skSeed, pkRoot, leafIdx, spendDig, r0Bytes, targetSum, maxAttempts), authPath(leafIdx))
    }
  }

  // ===============================================================================================
  // 6. ErgoScript v6 Contracts: Stubs, Leaf 1 SLH-DSA, and Families 1..4
  // ===============================================================================================

  val StepBe4: Seq[Array[Byte]] = (0 until 15).map(int4)

  val BaseEnv: ScriptEnv = Map(
    "pad48"       -> coll(new Array[Byte](48)),
    "z2"          -> coll(new Array[Byte](2)),
    "z4"          -> coll(new Array[Byte](4)),
    "z9"          -> coll(new Array[Byte](9)),
    "z14"         -> coll(new Array[Byte](14)),
    "wotsPkAdrs0" -> coll(new Array[Byte](9) ++ Array(TypeWotsPk) ++ new Array[Byte](12)),
    "b2bChain0"   -> coll(Array(TypeWotsHash) ++ new Array[Byte](4)),
    "b2bPk0"      -> coll(Array(TypeWotsPk) ++ new Array[Byte](4)),
    "emptyBytes"  -> coll(Array.emptyByteArray),
    "emptyInts"   -> CAnyValue(Array.empty[Int].toColl),
    "idx35"       -> CAnyValue((0 until 35).toArray[Int].toColl),
    "idx32"       -> CAnyValue((0 until 32).toArray[Int].toColl),
    "idx16"       -> CAnyValue((0 until 16).toArray[Int].toColl),
    "idx10"       -> CAnyValue((0 until 10).toArray[Int].toColl),
    "idx6"        -> CAnyValue((0 until 6).toArray[Int].toColl),
    "idx5"        -> CAnyValue((0 until 5).toArray[Int].toColl),
    "stepBe4"     -> CAnyValue(Colls.fromItems(StepBe4.map(_.toColl): _*))
  )

  // ---- Stub Wrappers (64 B 1-leaf and 138 B 2-leaf domain-separated P2MR) ----

  /** Canonical `64 B` 1-leaf hash-pinned EIP-0055 Section 7 Rule 2 stub (single `executeFromVar(7)`). */
  val Stub64Script: String =
    """{
      |  val s = getVar[Coll[Byte]](7)
      |  if (s.isDefined && blake2b256(s.get) == verifierHash) {
      |    executeFromVar[SigmaProp](7)
      |  } else {
      |    sigmaProp(false)
      |  }
      |}""".stripMargin

  def compileStub64(leafAst: Array[Byte]): (ErgoTree, Array[Byte]) = {
    val (t, b) = compileV6(Stub64Script, Map("verifierHash" -> coll(Blake2b256.hash(leafAst))))
    require(b.length == 64, s"expected 64 B stub, got ${b.length}")
    (t, b)
  }

  /**
    * Direct 3-var `138 B` 2-leaf domain-separated P2MR stub (`0 B` EC key at rest, single `executeFromVar(7)`).
    * Leaf hash = `blake2b256(0x00 || leafAst)`; Merkle root = `blake2b256(0x01 || leaf0Hash || leaf1Hash)`.
    * Context extension: `var(7) = leafAst`, `var(8) = 32 B sibling`, `var(9) = isRight: Boolean`.
    */
  val P2mr2LeafStubScript: String =
    """{
      |  val scriptOpt  = getVar[Coll[Byte]](7)
      |  val siblingOpt = getVar[Coll[Byte]](8)
      |  val isRightOpt = getVar[Boolean](9)
      |  if (scriptOpt.isDefined && siblingOpt.isDefined && isRightOpt.isDefined && siblingOpt.get.size == 32) {
      |    val lh   = blake2b256(Coll(0.toByte) ++ scriptOpt.get)
      |    val s    = siblingOpt.get
      |    val pair = if (isRightOpt.get) s ++ lh else lh ++ s
      |    if (blake2b256(Coll(1.toByte) ++ pair) == merkleRoot) {
      |      executeFromVar[SigmaProp](7)
      |    } else {
      |      sigmaProp(false)
      |    }
      |  } else {
      |    sigmaProp(false)
      |  }
      |}""".stripMargin

  final case class P2mr2LeafVault(
      leaf0Ast: Array[Byte],
      leaf1Ast: Array[Byte],
      leaf0Hash: Array[Byte],
      leaf1Hash: Array[Byte],
      merkleRoot: Array[Byte],
      tree: ErgoTree,
      treeBytes: Array[Byte]
  )

  def buildP2mr2LeafVault(leaf0Ast: Array[Byte], leaf1Ast: Array[Byte]): P2mr2LeafVault = {
    val l0h    = Blake2b256.hash(Array(0.toByte) ++ leaf0Ast)
    val l1h    = Blake2b256.hash(Array(0.toByte) ++ leaf1Ast)
    val root   = Blake2b256.hash(Array(1.toByte) ++ l0h ++ l1h)
    val (t, b) = compileV6(P2mr2LeafStubScript, Map("merkleRoot" -> coll(root)))
    require(b.length == 138, s"expected 138 B P2MR stub, got ${b.length}")
    P2mr2LeafVault(leaf0Ast, leaf1Ast, l0h, l1h, root, t, b)
  }

  // ---- Shared Canonical spendDigest Block ----

  def spendDigestBlock(indent: String, outVar: String = "spendDigest"): String = Seq(
    "val domainInit = blake2b256(vaultDomainTag ++ Coll(0.toByte) ++ SELF.id ++ SELF.propositionBytes ++ INPUTS.size.toBytes ++ CONTEXT.dataInputs.size.toBytes ++ OUTPUTS.size.toBytes)",
    "val inputsDig  = INPUTS.fold(domainInit, { (acc: Coll[Byte], bx: Box) => blake2b256(acc ++ bx.id) })",
    "val dataDig    = CONTEXT.dataInputs.fold(inputsDig, { (acc: Coll[Byte], bx: Box) => blake2b256(acc ++ bx.id) })",
    s"val $outVar    = OUTPUTS.fold(dataDig, { (acc: Coll[Byte], bx: Box) => blake2b256(acc ++ bx.bytesWithoutRef) })"
  ).map(indent + _).mkString("\n")

  // ---- Shared Variant C FIPS 205 SLH-DSA-SHA2-128s Core Expression ----

  def slhDsaVariantCCoreExpr(indent: String): String = Seq(
    "val pkSeed = activePk.slice(0, 16)",
    "val pkRoot = activePk.slice(16, 32)",
    "val r      = sig.slice(0, 16)",
    "val inner  = sha256(r ++ pkSeed ++ pkRoot ++ z2 ++ msgBytes)",
    "val digest = sha256(r ++ pkSeed ++ inner ++ z4)",
    "val idxTree = byteArrayToLong(Coll(0.toByte) ++ digest.slice(21, 28)).bitwiseAnd(18014398509481983L)",
    "val b28 = digest(28)",
    "val u28 = b28.toInt.bitwiseAnd(255)",
    "val b29 = digest(29)",
    "val u29 = b29.toInt.bitwiseAnd(255)",
    "val idxLeaf = (u28 % 2) * 256 + u29",
    "val pkPad = pkSeed ++ pad48",
    "val idx14 = idx35.slice(0, 14)",
    "val idx12 = idx35.slice(0, 12)",
    "val idx7  = idx35.slice(0, 7)",
    "val tree0Bytes = longToByteArray(idxTree)",
    "val leaf0Bytes = idxLeaf.toBytes",
    "val forsTreePrefix = pkPad ++ Coll(0.toByte) ++ tree0Bytes ++ Coll(3.toByte) ++ leaf0Bytes",
    "val forsRoots = idx14.fold(emptyBytes, { (rootsAcc: Coll[Byte], i: Int) =>",
    "  val bOff = (i / 2) * 3",
    "  val raw1 = digest(bOff + 1)",
    "  val u1   = raw1.toInt.bitwiseAnd(255)",
    "  val fIdx = if ((i % 2) == 0) {",
    "    val raw0 = digest(bOff)",
    "    val u0   = raw0.toInt.bitwiseAnd(255)",
    "    u0 * 16 + (u1 / 16)",
    "  } else {",
    "    val raw2 = digest(bOff + 2)",
    "    val u2   = raw2.toInt.bitwiseAnd(255)",
    "    (u1 % 16) * 256 + u2",
    "  }",
    "  val baseIdx = i * 4096 + fIdx",
    "  val tOff    = 16 + i * 208",
    "  val sk      = sig.slice(tOff, tOff + 16)",
    "  val leafN   = sha256(forsTreePrefix ++ z4 ++ baseIdx.toBytes ++ sk).slice(0, 16)",
    "  val treeRes = idx12.fold((leafN, baseIdx), { (st: (Coll[Byte], Int), j: Int) =>",
    "    val curN    = st._1",
    "    val curIdx  = st._2",
    "    val aOff    = tOff + 16 + j * 16",
    "    val auth    = sig.slice(aOff, aOff + 16)",
    "    val nextIdx = curIdx / 2",
    "    val pair    = if ((curIdx % 2) == 0) curN ++ auth else auth ++ curN",
    "    val nextN   = sha256(forsTreePrefix ++ (j + 1).toBytes ++ nextIdx.toBytes ++ pair).slice(0, 16)",
    "    (nextN, nextIdx)",
    "  })",
    "  rootsAcc ++ treeRes._1",
    "})",
    "val forsPk = sha256(pkPad ++ Coll(0.toByte) ++ tree0Bytes ++ Coll(4.toByte) ++ leaf0Bytes ++ z4 ++ z4 ++ forsRoots).slice(0, 16)",
    "val initFullIdx = idxTree.shiftLeft(9).bitwiseOr(idxLeaf.toLong)",
    "val htRes = idx7.fold((forsPk, initFullIdx), { (htSt: (Coll[Byte], Long), layer: Int) =>",
    "  val curNode  = htSt._1",
    "  val curFull  = htSt._2",
    "  val curLeaf  = curFull.bitwiseAnd(511L).toInt",
    "  val curTree  = curFull.shiftRight(9)",
    "  val ltPrefix = pkPad ++ Coll(layer.toByte) ++ longToByteArray(curTree)",
    "  val leafB    = curLeaf.toBytes",
    "  val whPrefix = ltPrefix ++ Coll(0.toByte) ++ leafB",
    "  val digRes = idx16.fold((emptyInts, 0), { (dSt: (Coll[Int], Int), bi: Int) =>",
    "    val raw = curNode(bi)",
    "    val u   = raw.toInt.bitwiseAnd(255)",
    "    val hi  = u / 16",
    "    val lo  = u % 16",
    "    (dSt._1 ++ Coll(hi, lo), dSt._2 + (30 - hi - lo))",
    "  })",
    "  val csum = digRes._2",
    "  val allDigits = digRes._1 ++ Coll((csum / 256) % 16, (csum / 16) % 16, csum % 16)",
    "  val layerOff  = 2928 + layer * 704 + (whPrefix.size - 78) + (allDigits.size - 35)",
    "  val wotsPkParts = idx35.fold(emptyBytes, { (pAcc: Coll[Byte], cIdx: Int) =>",
    "    val d       = allDigits(cIdx)",
    "    val sOff    = layerOff + cIdx * 16",
    "    val cPrefix = whPrefix ++ cIdx.toBytes",
    "    val sigC    = sig.slice(sOff, sOff + cPrefix.size - 66)",
    "    val endC    = stepBe4.slice(d, 15).fold(sigC, { (x: Coll[Byte], sb: Coll[Byte]) =>",
    "      sha256(cPrefix ++ sb ++ x).slice(0, 16)",
    "    })",
    "    pAcc ++ endC",
    "  })",
    "  val wotsPk = sha256(ltPrefix ++ Coll(1.toByte) ++ leafB ++ z4 ++ z4 ++ wotsPkParts).slice(0, 16)",
    "  val xtPrefix = ltPrefix ++ Coll(2.toByte) ++ z4",
    "  val xmssRes = idx35.slice(0, xtPrefix.size - 69).fold((wotsPk, curLeaf), { (xSt: (Coll[Byte], Int), k: Int) =>",
    "    val nCur    = xSt._1",
    "    val lCur    = xSt._2",
    "    val aOff    = layerOff + 560 + k * 16",
    "    val auth    = sig.slice(aOff, aOff + 16)",
    "    val nextIdx = lCur / 2",
    "    val pair    = if ((lCur % 2) == 0) nCur ++ auth else auth ++ nCur",
    "    val nextN   = sha256(xtPrefix ++ (k + 1).toBytes ++ nextIdx.toBytes ++ pair).slice(0, 16)",
    "    (nextN, nextIdx)",
    "  })",
    "  (xmssRes._1, curTree)",
    "})",
    "htRes._1 == pkRoot"
  ).map(indent + _).mkString("\n")

  // ---- Leaf 1 (Single-Key Variant C SLH-DSA-SHA2-128s Fallback for Families 1, 2, 3) ----

  val SlhFallbackLeafScript: String =
    s"""{
       |  val sigOpt = getVar[Coll[Byte]](1)
       |  if (primaryPqPk.size == 32 && sigOpt.isDefined && sigOpt.get.size == 7856) {
       |    val activePk = primaryPqPk
       |    val sig      = sigOpt.get
       |${spendDigestBlock("    ", "msgBytes")}
       |    val slhOk = {
       |${slhDsaVariantCCoreExpr("      ")}
       |    }
       |    sigmaProp(slhOk)
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin

  def slhFallbackAst(slhPk: Array[Byte], domain: Array[Byte] = DomainSlhFall): Array[Byte] = {
    require(slhPk.length == SlhPkBytes, s"slhPk must be $SlhPkBytes bytes")
    compileStandalone(SlhFallbackLeafScript, BaseEnv ++ Map("primaryPqPk" -> coll(slhPk), "vaultDomainTag" -> coll(domain)))
  }

  // ---- Family 1: W_1shot (Hedged FIPS 205 WOTS+, SHA-256, 576 B sig) ----

  /**
    * Family 1 (`W_1shot`) Leaf 0 / inline P2S verifier for hedged FIPS 205 `WOTS+` (`SHA-256`, `576 B` sig).
    *
    * **Signer address-reuse warning:** Because `spendDigest` binds `SELF.id`, any second deposit
    * sent to the same `W_1shot` address hashes to a distinct message digest. A WOTS+ keypair is
    * strictly one-time: any second deposit sent to an already-used `W_1shot` P2MR address MUST be
    * spent via Leaf 1 (`SLH-DSA-SHA2-128s`), never twice via Leaf 0, to avoid one-time key reuse.
    */
  val W1ShotScript: String =
    s"""{
       |  val sigOpt = getVar[Coll[Byte]](1)
       |  if (wotsPk.size == 32 && sigOpt.isDefined && sigOpt.get.size == 576) {
       |    val sig    = sigOpt.get
       |    val pkSeed = wotsPk.slice(0, 16)
       |    val pkRoot = wotsPk.slice(16, 32)
       |    val r      = sig.slice(0, 16)
       |${spendDigestBlock("    ", "spendDigest")}
       |    val digest = sha256(r ++ pkSeed ++ pkRoot ++ spendDigest)
       |    val digRes = idx16.fold((emptyInts, 0), { (dSt: (Coll[Int], Int), bi: Int) =>
       |      val u  = digest(bi).toInt.bitwiseAnd(255)
       |      val hi = u / 16
       |      val lo = u % 16
       |      (dSt._1 ++ Coll(hi, lo), dSt._2 + (30 - hi - lo))
       |    })
       |    val csum = digRes._2
       |    val allDigits = digRes._1 ++ Coll((csum / 256) % 16, (csum / 16) % 16, csum % 16)
       |    val pkPad     = pkSeed ++ pad48
       |    val whPrefix  = pkPad ++ z14
       |    val sigBase   = 16 + (whPrefix.size - 78) + (allDigits.size - 35)
       |    val wotsPkParts = idx35.fold(emptyBytes, { (pAcc: Coll[Byte], cIdx: Int) =>
       |      val d       = allDigits(cIdx)
       |      val sOff    = sigBase + cIdx * 16
       |      val cPrefix = whPrefix ++ cIdx.toBytes
       |      val sigC    = sig.slice(sOff, sOff + cPrefix.size - 66)
       |      val endC    = stepBe4.slice(d, 15).fold(sigC, { (x: Coll[Byte], sb: Coll[Byte]) =>
       |        sha256(cPrefix ++ sb ++ x).slice(0, 16)
       |      })
       |      pAcc ++ endC
       |    })
       |    val wotsPkOut = sha256(pkPad ++ wotsPkAdrs0 ++ wotsPkParts).slice(0, 16)
       |    sigmaProp(wotsPkOut == pkRoot)
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin

  def w1ShotEnv(pkBytes: Array[Byte], domain: Array[Byte] = DomainW1Shot): ScriptEnv = {
    require(pkBytes.length == 32, s"wotsPk must be 32 bytes")
    BaseEnv ++ Map("wotsPk" -> coll(pkBytes), "vaultDomainTag" -> coll(domain))
  }

  /**
    * Compiles Family 1 (`W_1shot`) Leaf 0 AST.
    *
    * **Signer address-reuse warning:** Because `spendDigest` binds `SELF.id`, any second deposit
    * sent to the same `W_1shot` P2MR address MUST be spent via Leaf 1 (`SLH-DSA-SHA2-128s`), never
    * twice via Leaf 0, to avoid one-time key reuse.
    */
  def w1ShotLeafAst(pkBytes: Array[Byte], domain: Array[Byte] = DomainW1Shot): Array[Byte] =
    compileStandalone(W1ShotScript, w1ShotEnv(pkBytes, domain))

  /**
    * Compiles Family 1 (`W_1shot`) Direct Inline P2S tree. Because Direct Inline P2S has no Leaf 1
    * SLH-DSA fallback and `spendDigest` binds `SELF.id`, never send more than one deposit to this
    * address.
    */
  def w1ShotInlineTree(pkBytes: Array[Byte], domain: Array[Byte] = DomainW1Shot): (ErgoTree, Array[Byte]) =
    compileV6(W1ShotScript, w1ShotEnv(pkBytes, domain))

  // ---- Family 2: W_1shot-C (R*-Folded Checksum-Free WOTS+C, 528 B sig, Blake2b & SHA-256) ----

  /**
    * Family 2 (`W_1shot-C`) Leaf 0 / inline P2S verifier for `R*`-folded checksum-free `WOTS+C`
    * (`528 B` sig, `Blake2b-256` or `SHA-256`).
    *
    * **Signer address-reuse warning:** Because `spendDigest` binds `SELF.id`, any second deposit
    * sent to the same `W_1shot-C` address hashes to a distinct message digest. A WOTS+C keypair is
    * strictly one-time: any second deposit sent to an already-used `W_1shot-C` P2MR address MUST
    * be spent via Leaf 1 (`SLH-DSA-SHA2-128s`), never twice via Leaf 0, to avoid one-time key reuse.
    */
  def w1ShotCScript(hf: HashFamily): String = {
    val hashOp = if (hf == Sha256Family) "sha256" else "blake2b256"
    val (prefixSetup, whLen, cSub, pkCompressLine) = hf match {
      case Sha256Family =>
        (
          "      val pkPad    = pkSeed ++ pad48\n      val whPrefix = pkPad ++ z14",
          78,
          66,
          "      val wotsPkOut = sha256(pkPad ++ wotsPkAdrs0 ++ wotsPkParts).slice(0, 16)"
        )
      case Blake2bFamily =>
        (
          "      val whPrefix = pkSeed ++ b2bChain0",
          21,
          9,
          "      val wotsPkOut = blake2b256(pkSeed ++ b2bPk0 ++ wotsPkParts).slice(0, 16)"
        )
    }
    s"""{
       |  val sigOpt = getVar[Coll[Byte]](1)
       |  if (wotsPk.size == 32 && sigOpt.isDefined && sigOpt.get.size == 528) {
       |    val sig    = sigOpt.get
       |    val pkSeed = wotsPk.slice(0, 16)
       |    val pkRoot = wotsPk.slice(16, 32)
       |    val rStar  = sig.slice(0, 16)
       |${spendDigestBlock("    ", "spendDigest")}
       |    val digest = $hashOp(rStar ++ pkSeed ++ pkRoot ++ spendDigest)
       |    val digRes = idx16.fold((emptyInts, 0), { (dSt: (Coll[Int], Int), bi: Int) =>
       |      val u  = digest(bi).toInt.bitwiseAnd(255)
       |      val hi = u / 16
       |      val lo = u % 16
       |      (dSt._1 ++ Coll(hi, lo), dSt._2 + hi + lo)
       |    })
       |    if (digRes._2 == targetSum) {
       |      val allDigits = digRes._1
       |$prefixSetup
       |      val sigBase   = 16 + (whPrefix.size - $whLen) + (allDigits.size - 32)
       |      val wotsPkParts = idx32.fold(emptyBytes, { (pAcc: Coll[Byte], cIdx: Int) =>
       |        val d       = allDigits(cIdx)
       |        val sOff    = sigBase + cIdx * 16
       |        val cPrefix = whPrefix ++ cIdx.toBytes
       |        val sigC    = sig.slice(sOff, sOff + cPrefix.size - $cSub)
       |        val endC    = stepBe4.slice(d, 15).fold(sigC, { (x: Coll[Byte], sb: Coll[Byte]) =>
       |          $hashOp(cPrefix ++ sb ++ x).slice(0, 16)
       |        })
       |        pAcc ++ endC
       |      })
       |$pkCompressLine
       |      sigmaProp(wotsPkOut == pkRoot)
       |    } else {
       |      sigmaProp(false)
       |    }
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin
  }

  def w1ShotCEnv(
      pkBytes: Array[Byte],
      targetSum: Int = DefaultTargetSum,
      domain: Array[Byte] = DomainW1ShotC
  ): ScriptEnv = {
    require(pkBytes.length == 32, "wotsPk must be 32 bytes")
    require(
      SupportedTargetSums.contains(targetSum),
      s"unsupported WOTS+C targetSum $targetSum; expected one of ${SupportedTargetSums.mkString(", ")}"
    )
    BaseEnv ++ Map("wotsPk" -> coll(pkBytes), "targetSum" -> CAnyValue(targetSum), "vaultDomainTag" -> coll(domain))
  }

  /**
    * Compiles Family 2 (`W_1shot-C`) Leaf 0 AST.
    *
    * **Signer address-reuse warning:** Because `spendDigest` binds `SELF.id`, any second deposit
    * sent to the same `W_1shot-C` P2MR address MUST be spent via Leaf 1 (`SLH-DSA-SHA2-128s`),
    * never twice via Leaf 0, to avoid one-time key reuse.
    */
  def w1ShotCLeafAst(
      hf: HashFamily,
      pkBytes: Array[Byte],
      targetSum: Int = DefaultTargetSum,
      domain: Array[Byte] = DomainW1ShotC
  ): Array[Byte] =
    compileStandalone(w1ShotCScript(hf), w1ShotCEnv(pkBytes, targetSum, domain))

  /**
    * Compiles Family 2 (`W_1shot-C`) Direct Inline P2S tree. Because Direct Inline P2S has no
    * Leaf 1 SLH-DSA fallback and `spendDigest` binds `SELF.id`, never send more than one deposit
    * to this address.
    */
  def w1ShotCInlineTree(
      hf: HashFamily,
      pkBytes: Array[Byte],
      targetSum: Int = DefaultTargetSum,
      domain: Array[Byte] = DomainW1ShotC
  ): (ErgoTree, Array[Byte]) =
    compileV6(w1ShotCScript(hf), w1ShotCEnv(pkBytes, targetSum, domain))

  // ---- Family 3: W_Kshot / W_Kshot-C (h = 10 XMSS = 1,024 Fast Spends) ----

  /** 3A: `W_Kshot` with `SHA-256` Hedged `WOTS+` (`576 B` sig + `160 B` auth path + `4 B` leafIdx). */
  val WKShotWotsPlusSha256Script: String =
    s"""{
       |  val sigOpt  = getVar[Coll[Byte]](1)
       |  val pathOpt = getVar[Coll[Byte]](2)
       |  val idxOpt  = getVar[Int](3)
       |  if (xmssPk.size == 32 && sigOpt.isDefined && pathOpt.isDefined && idxOpt.isDefined &&
       |      sigOpt.get.size == 576 && pathOpt.get.size == 160 && idxOpt.get >= 0 && idxOpt.get < 1024) {
       |    val sig     = sigOpt.get
       |    val path    = pathOpt.get
       |    val leafIdx = idxOpt.get
       |    val pkSeed  = xmssPk.slice(0, 16)
       |    val pkRoot  = xmssPk.slice(16, 32)
       |    val r       = sig.slice(0, 16)
       |${spendDigestBlock("    ", "spendDigest")}
       |    val digest = sha256(r ++ pkSeed ++ pkRoot ++ spendDigest)
       |    val digRes = idx16.fold((emptyInts, 0), { (dSt: (Coll[Int], Int), bi: Int) =>
       |      val u  = digest(bi).toInt.bitwiseAnd(255)
       |      val hi = u / 16
       |      val lo = u % 16
       |      (dSt._1 ++ Coll(hi, lo), dSt._2 + (30 - hi - lo))
       |    })
       |    val csum = digRes._2
       |    val allDigits = digRes._1 ++ Coll((csum / 256) % 16, (csum / 16) % 16, csum % 16)
       |    val ltPrefix  = pkSeed ++ pad48 ++ z9
       |    val leafB     = leafIdx.toBytes
       |    val whPrefix  = ltPrefix ++ Coll(0.toByte) ++ leafB
       |    val sigBase   = 16 + (whPrefix.size - 78) + (allDigits.size - 35)
       |    val wotsPkParts = idx35.fold(emptyBytes, { (pAcc: Coll[Byte], cIdx: Int) =>
       |      val d       = allDigits(cIdx)
       |      val sOff    = sigBase + cIdx * 16
       |      val cPrefix = whPrefix ++ cIdx.toBytes
       |      val sigC    = sig.slice(sOff, sOff + cPrefix.size - 66)
       |      val endC    = stepBe4.slice(d, 15).fold(sigC, { (x: Coll[Byte], sb: Coll[Byte]) =>
       |        sha256(cPrefix ++ sb ++ x).slice(0, 16)
       |      })
       |      pAcc ++ endC
       |    })
       |    val wotsPk   = sha256(ltPrefix ++ Coll(1.toByte) ++ leafB ++ z4 ++ z4 ++ wotsPkParts).slice(0, 16)
       |    val xtPrefix = ltPrefix ++ Coll(2.toByte) ++ z4
       |    val xmssRes  = idx35.slice(0, xtPrefix.size - 68).fold((wotsPk, leafIdx), { (xSt: (Coll[Byte], Int), k: Int) =>
       |      val nCur    = xSt._1
       |      val lCur    = xSt._2
       |      val aOff    = k * 16
       |      val auth    = path.slice(aOff, aOff + 16)
       |      val nextIdx = lCur / 2
       |      val pair    = if ((lCur % 2) == 0) nCur ++ auth else auth ++ nCur
       |      val nextN   = sha256(xtPrefix ++ (k + 1).toBytes ++ nextIdx.toBytes ++ pair).slice(0, 16)
       |      (nextN, nextIdx)
       |    })
       |    sigmaProp(xmssRes._1 == pkRoot)
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin

  /** 3B: `W_Kshot-C` with `R*`-folded `WOTS+C` (`528 B` sig + `160 B` auth path + `4 B` leafIdx, `Blake2b-256` or `SHA-256`). */
  def wkShotCScript(hf: HashFamily): String = {
    val hashOp = if (hf == Sha256Family) "sha256" else "blake2b256"
    val (prefixSetup, whLen, cSub, wotsPkLine, xtPrefixLine, xtSub) = hf match {
      case Sha256Family =>
        (
          "      val ltPrefix = pkSeed ++ pad48 ++ z9\n      val whPrefix = ltPrefix ++ Coll(0.toByte) ++ leafB",
          78,
          66,
          "      val wotsPk   = sha256(ltPrefix ++ Coll(1.toByte) ++ leafB ++ z4 ++ z4 ++ wotsPkParts).slice(0, 16)",
          "      val xtPrefix = ltPrefix ++ Coll(2.toByte) ++ z4",
          68
        )
      case Blake2bFamily =>
        (
          "      val whPrefix = pkSeed ++ Coll(0.toByte) ++ leafB",
          21,
          9,
          "      val wotsPk   = blake2b256(pkSeed ++ Coll(1.toByte) ++ leafB ++ wotsPkParts).slice(0, 16)",
          "      val xtPrefix = pkSeed ++ Coll(2.toByte)",
          7
        )
    }
    s"""{
       |  val sigOpt  = getVar[Coll[Byte]](1)
       |  val pathOpt = getVar[Coll[Byte]](2)
       |  val idxOpt  = getVar[Int](3)
       |  if (xmssPk.size == 32 && sigOpt.isDefined && pathOpt.isDefined && idxOpt.isDefined &&
       |      sigOpt.get.size == 528 && pathOpt.get.size == 160 && idxOpt.get >= 0 && idxOpt.get < 1024) {
       |    val sig     = sigOpt.get
       |    val path    = pathOpt.get
       |    val leafIdx = idxOpt.get
       |    val pkSeed  = xmssPk.slice(0, 16)
       |    val pkRoot  = xmssPk.slice(16, 32)
       |    val rStar   = sig.slice(0, 16)
       |${spendDigestBlock("    ", "spendDigest")}
       |    val digest = $hashOp(rStar ++ pkSeed ++ pkRoot ++ spendDigest)
       |    val digRes = idx16.fold((emptyInts, 0), { (dSt: (Coll[Int], Int), bi: Int) =>
       |      val u  = digest(bi).toInt.bitwiseAnd(255)
       |      val hi = u / 16
       |      val lo = u % 16
       |      (dSt._1 ++ Coll(hi, lo), dSt._2 + hi + lo)
       |    })
       |    if (digRes._2 == targetSum) {
       |      val allDigits = digRes._1
       |      val leafB     = leafIdx.toBytes
       |$prefixSetup
       |      val sigBase   = 16 + (whPrefix.size - $whLen) + (allDigits.size - 32)
       |      val wotsPkParts = idx32.fold(emptyBytes, { (pAcc: Coll[Byte], cIdx: Int) =>
       |        val d       = allDigits(cIdx)
       |        val sOff    = sigBase + cIdx * 16
       |        val cPrefix = whPrefix ++ cIdx.toBytes
       |        val sigC    = sig.slice(sOff, sOff + cPrefix.size - $cSub)
       |        val endC    = stepBe4.slice(d, 15).fold(sigC, { (x: Coll[Byte], sb: Coll[Byte]) =>
       |          $hashOp(cPrefix ++ sb ++ x).slice(0, 16)
       |        })
       |        pAcc ++ endC
       |      })
       |$wotsPkLine
       |$xtPrefixLine
       |      val xmssRes  = idx32.slice(0, xtPrefix.size - $xtSub).fold((wotsPk, leafIdx), { (xSt: (Coll[Byte], Int), k: Int) =>
       |        val nCur    = xSt._1
       |        val lCur    = xSt._2
       |        val aOff    = k * 16
       |        val auth    = path.slice(aOff, aOff + 16)
       |        val nextIdx = lCur / 2
       |        val pair    = if ((lCur % 2) == 0) nCur ++ auth else auth ++ nCur
       |        val nextN   = $hashOp(xtPrefix ++ (k + 1).toBytes ++ nextIdx.toBytes ++ pair).slice(0, 16)
       |        (nextN, nextIdx)
       |      })
       |      sigmaProp(xmssRes._1 == pkRoot)
       |    } else {
       |      sigmaProp(false)
       |    }
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin
  }

  def wkShotSha256Env(pkBytes: Array[Byte], domain: Array[Byte] = DomainWKShot): ScriptEnv = {
    require(pkBytes.length == 32, "xmssPk must be 32 bytes")
    BaseEnv ++ Map("xmssPk" -> coll(pkBytes), "vaultDomainTag" -> coll(domain))
  }

  def wkShotSha256Ast(pkBytes: Array[Byte], domain: Array[Byte] = DomainWKShot): Array[Byte] =
    compileStandalone(WKShotWotsPlusSha256Script, wkShotSha256Env(pkBytes, domain))

  def wkShotSha256InlineTree(pkBytes: Array[Byte], domain: Array[Byte] = DomainWKShot): (ErgoTree, Array[Byte]) =
    compileV6(WKShotWotsPlusSha256Script, wkShotSha256Env(pkBytes, domain))

  def wkShotCEnv(
      pkBytes: Array[Byte],
      targetSum: Int = DefaultTargetSum,
      domain: Array[Byte] = DomainWKShot
  ): ScriptEnv = {
    require(pkBytes.length == 32, "xmssPk must be 32 bytes")
    require(
      SupportedTargetSums.contains(targetSum),
      s"unsupported WOTS+C targetSum $targetSum; expected one of ${SupportedTargetSums.mkString(", ")}"
    )
    BaseEnv ++ Map("xmssPk" -> coll(pkBytes), "targetSum" -> CAnyValue(targetSum), "vaultDomainTag" -> coll(domain))
  }

  def wkShotCAst(
      hf: HashFamily,
      pkBytes: Array[Byte],
      targetSum: Int = DefaultTargetSum,
      domain: Array[Byte] = DomainWKShot
  ): Array[Byte] =
    compileStandalone(wkShotCScript(hf), wkShotCEnv(pkBytes, targetSum, domain))

  def wkShotCInlineTree(
      hf: HashFamily,
      pkBytes: Array[Byte],
      targetSum: Int = DefaultTargetSum,
      domain: Array[Byte] = DomainWKShot
  ): (ErgoTree, Array[Byte]) =
    compileV6(wkShotCScript(hf), wkShotCEnv(pkBytes, targetSum, domain))

  // ---- Family 4: Hardened 138 B P2MR Per-Guard R4: Coll[Int] 6-of-10 Singleton Multisig ----

  /**
    * Leaf 0 fast path for the hardened `138 B` P2MR `6-of-10` singleton custody box (`h = 16`):
    *   - `SELF.tokens(0) == (singletonNftId, 1L)` and `OUTPUTS(0).tokens(0) == SELF.tokens(0)`
    *   - `OUTPUTS(0).propositionBytes == SELF.propositionBytes`
    *   - `SELF.R4[Coll[Int]].size == 10` and `OUTPUTS(0).R4[Coll[Int]].size == 10`
    *   - `OUTPUTS(0).R5 == SELF.R5` (`320 B`, 10 x 32 B XMSS pks)
    *   - `OUTPUTS(0).R6 == SELF.R6` (`320 B`, 10 x 32 B SLH-DSA recovery pks)
    *   - `6` strictly ascending guard indices `0 <= idx_0 < ... < idx_5 <= 9`
    *   - For each signing guard `g`: `inR4(g) >= -1 && inR4(g) < 65535`,
    *     `inR4(g) < outR4(g) <= inR4(g) + 256`, `0 <= outR4(g) < 65536`, and `g`'s
    *     `528 B` `Blake2b WOTS+C` (or `576 B` `SHA-256 WOTS+`) signature + `256 B` `h = 16` auth path
    *     verifies over full `spendDigest` (binding `OUTPUTS(0)` including `outR4`) at `leafIdx = outR4(g)`.
    *   - For each non-signing guard `h`: `outR4(h) == inR4(h)`.
    */
  def multisig6of10Leaf0Script(useWotsCBlake2b: Boolean): String = {
    val sigLen = if (useWotsCBlake2b) WotsCSigBytes else WotsSigBytes
    val perSignerBody = if (useWotsCBlake2b) {
      """              val rStar  = sig.slice(0, 16)
        |              val digest = blake2b256(rStar ++ pkSeed ++ pkRoot ++ spendDigest)
        |              val digRes = idx16.fold((emptyInts, 0), { (dSt: (Coll[Int], Int), bi: Int) =>
        |                val u  = digest(bi).toInt.bitwiseAnd(255)
        |                val hi = u / 16
        |                val lo = u % 16
        |                (dSt._1 ++ Coll(hi, lo), dSt._2 + hi + lo)
        |              })
        |              if (digRes._2 == targetSum) {
        |                val allDigits = digRes._1
        |                val whPrefix  = pkSeed ++ Coll(0.toByte) ++ leafB
        |                val sigBase   = 16 + (whPrefix.size - 21) + (allDigits.size - 32)
        |                val wotsPkParts = idx32.fold(emptyBytes, { (pAcc: Coll[Byte], cIdx: Int) =>
        |                  val d       = allDigits(cIdx)
        |                  val sOff    = sigBase + cIdx * 16
        |                  val cPrefix = whPrefix ++ cIdx.toBytes
        |                  val sigC    = sig.slice(sOff, sOff + cPrefix.size - 9)
        |                  val endC    = stepBe4.slice(d, 15).fold(sigC, { (x: Coll[Byte], sb: Coll[Byte]) =>
        |                    blake2b256(cPrefix ++ sb ++ x).slice(0, 16)
        |                  })
        |                  pAcc ++ endC
        |                })
        |                val wotsPk   = blake2b256(pkSeed ++ Coll(1.toByte) ++ leafB ++ wotsPkParts).slice(0, 16)
        |                val xtPrefix = pkSeed ++ Coll(2.toByte)
        |                val xmssRes  = idx32.slice(0, xtPrefix.size - 1).fold((wotsPk, usedIdx), { (xSt: (Coll[Byte], Int), k: Int) =>
        |                  val nCur    = xSt._1
        |                  val lCur    = xSt._2
        |                  val aOff    = k * 16
        |                  val auth    = path.slice(aOff, aOff + 16)
        |                  val nextIdx = lCur / 2
        |                  val pair    = if ((lCur % 2) == 0) nCur ++ auth else auth ++ nCur
        |                  val nextN   = blake2b256(xtPrefix ++ (k + 1).toBytes ++ nextIdx.toBytes ++ pair).slice(0, 16)
        |                  (nextN, nextIdx)
        |                })
        |                xmssRes._1 == pkRoot
        |              } else {
        |                false
        |              }""".stripMargin
    } else {
      """              val r      = sig.slice(0, 16)
        |              val digest = sha256(r ++ pkSeed ++ pkRoot ++ spendDigest)
        |              val digRes = idx16.fold((emptyInts, 0), { (dSt: (Coll[Int], Int), bi: Int) =>
        |                val u  = digest(bi).toInt.bitwiseAnd(255)
        |                val hi = u / 16
        |                val lo = u % 16
        |                (dSt._1 ++ Coll(hi, lo), dSt._2 + (30 - hi - lo))
        |              })
        |              val csum = digRes._2
        |              val allDigits = digRes._1 ++ Coll((csum / 256) % 16, (csum / 16) % 16, csum % 16)
        |              val ltPrefix  = pkSeed ++ pad48 ++ z9
        |              val whPrefix  = ltPrefix ++ Coll(0.toByte) ++ leafB
        |              val sigBase   = 16 + (whPrefix.size - 78) + (allDigits.size - 35)
        |              val wotsPkParts = idx35.fold(emptyBytes, { (pAcc: Coll[Byte], cIdx: Int) =>
        |                val d       = allDigits(cIdx)
        |                val sOff    = sigBase + cIdx * 16
        |                val cPrefix = whPrefix ++ cIdx.toBytes
        |                val sigC    = sig.slice(sOff, sOff + cPrefix.size - 66)
        |                val endC    = stepBe4.slice(d, 15).fold(sigC, { (x: Coll[Byte], sb: Coll[Byte]) =>
        |                  sha256(cPrefix ++ sb ++ x).slice(0, 16)
        |                })
        |                pAcc ++ endC
        |              })
        |              val wotsPk   = sha256(ltPrefix ++ Coll(1.toByte) ++ leafB ++ z4 ++ z4 ++ wotsPkParts).slice(0, 16)
        |              val xtPrefix = ltPrefix ++ Coll(2.toByte) ++ z4
        |              val xmssRes  = idx35.slice(0, xtPrefix.size - 62).fold((wotsPk, usedIdx), { (xSt: (Coll[Byte], Int), k: Int) =>
        |                val nCur    = xSt._1
        |                val lCur    = xSt._2
        |                val aOff    = k * 16
        |                val auth    = path.slice(aOff, aOff + 16)
        |                val nextIdx = lCur / 2
        |                val pair    = if ((lCur % 2) == 0) nCur ++ auth else auth ++ nCur
        |                val nextN   = sha256(xtPrefix ++ (k + 1).toBytes ++ nextIdx.toBytes ++ pair).slice(0, 16)
        |                (nextN, nextIdx)
        |              })
        |              xmssRes._1 == pkRoot""".stripMargin
    }

    s"""{
       |  val inR4Opt  = SELF.R4[Coll[Int]]
       |  val inR5Opt  = SELF.R5[Coll[Byte]]
       |  val inR6Opt  = SELF.R6[Coll[Byte]]
       |  val sigsOpt  = getVar[Coll[Coll[Byte]]](1)
       |  val pathsOpt = getVar[Coll[Coll[Byte]]](2)
       |  val idxsOpt  = getVar[Coll[Int]](3)
       |  val selfTokOk = SELF.tokens.size >= 1 && SELF.tokens(0)._1 == singletonNftId && SELF.tokens(0)._2 == 1L
       |  if (selfTokOk && OUTPUTS.size >= 1 &&
       |      inR4Opt.isDefined && inR4Opt.get.size == 10 &&
       |      inR5Opt.isDefined && inR5Opt.get.size == 320 &&
       |      inR6Opt.isDefined && inR6Opt.get.size == 320 &&
       |      sigsOpt.isDefined && pathsOpt.isDefined && idxsOpt.isDefined &&
       |      sigsOpt.get.size == 6 && pathsOpt.get.size == 6 && idxsOpt.get.size == 6) {
       |    val succ     = OUTPUTS(0)
       |    val outR4Opt = succ.R4[Coll[Int]]
       |    val outR5Opt = succ.R5[Coll[Byte]]
       |    val outR6Opt = succ.R6[Coll[Byte]]
       |    val inR4     = inR4Opt.get
       |    val inR5     = inR5Opt.get
       |    val inR6     = inR6Opt.get
       |    val sigs     = sigsOpt.get
       |    val paths    = pathsOpt.get
       |    val idxs     = idxsOpt.get
       |    val idxsOrdered = idxs(0) >= 0 && idxs(5) <= 9 && idx5.forall({ (j: Int) => idxs(j) < idxs(j + 1) })
       |    val succBaseOk =
       |      outR4Opt.isDefined && outR4Opt.get.size == 10 &&
       |      outR5Opt.isDefined && outR5Opt.get == inR5 &&
       |      outR6Opt.isDefined && outR6Opt.get == inR6 &&
       |      succ.propositionBytes == SELF.propositionBytes &&
       |      succ.tokens.size >= 1 && succ.tokens(0) == SELF.tokens(0)
       |    if (succBaseOk && idxsOrdered) {
       |      val outR4 = outR4Opt.get
       |      val r4Ok = idx10.forall({ (g: Int) =>
       |        val isSigner = idxs.exists({ (k: Int) => k == g })
       |        val iv       = inR4(g)
       |        val ov       = outR4(g)
       |        if (isSigner) {
       |          iv >= -1 && iv < 65535 && ov > iv && ov <= iv + 256 && ov >= 0 && ov < 65536
       |        } else {
       |          ov == iv
       |        }
       |      })
       |      if (r4Ok) {
       |${spendDigestBlock("        ", "spendDigest")}
       |        sigmaProp(spendDigest.size == 32 && idx6.forall({ (j: Int) =>
       |          val g       = idxs(j)
       |          val usedIdx = outR4(g)
       |          val leafB   = usedIdx.toBytes
       |          val sig     = sigs(j)
       |          val path    = paths(j)
       |          val pkOff   = g * 32
       |          val pkSeed  = inR5.slice(pkOff, pkOff + 16)
       |          val pkRoot  = inR5.slice(pkOff + 16, pkOff + 32)
       |          if (sig.size == $sigLen && path.size == 256 && leafB.size == 4) {
       |$perSignerBody
       |          } else {
       |            false
       |          }
       |        }))
       |      } else {
       |        sigmaProp(false)
       |      }
       |    } else {
       |      sigmaProp(false)
       |    }
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin
  }

  /**
    * Leaf 1 emergency recovery and root-rotation path for the `138 B` P2MR `6-of-10` singleton:
    *   - Preserves singleton NFT and `SELF.propositionBytes`.
    *   - Enforces `OUTPUTS(0).R4.size == 10`, `OUTPUTS(0).R5.size == 320`, and `OUTPUTS(0).R6.size == 320`.
    *   - Enforces per-guard WOTS non-reuse for every guard `g in 0 until 10`:
    *     `outR4(g) >= -1 && outR4(g) <= 65535 && ((outR5(g) != inR5(g)) || (outR4(g) >= inR4(g)))`,
    *     where `inR5(g)` and `outR5(g)` are guard `g`'s 32 B XMSS public key slices in `R5`.
    *     Leaf 1 CANNOT lower or reset guard `g`'s `R4` counter unless guard `g`'s `outR5(g)` XMSS
    *     key is simultaneously rotated to a fresh root; keeping `outR5(g)` unchanged allows only
    *     `outR4(g) >= inR4(g)`, while rotating `outR5(g)` unlocks resetting `outR4(g) = -1`.
    *   - Allows rotating `R5` (new `h = 16` XMSS keys) and `R6` if needed when `6` strictly
    *     ascending guards authenticate full `spendDigest` using FIPS 205 `Variant C SLH-DSA-SHA2-128s`
    *     against `SELF.R6`.
    *   - Setup hygiene: all 10 `R5` XMSS keys/roots and all 10 `R6` SLH-DSA recovery keys MUST be
    *     distinct in a valid 10-guard deployment (see [[validateMultisigGuardKeys]]).
    */
  val Multisig6of10Leaf1SlhRecoveryScript: String =
    s"""{
       |  val inR4Opt = SELF.R4[Coll[Int]]
       |  val inR5Opt = SELF.R5[Coll[Byte]]
       |  val inR6Opt = SELF.R6[Coll[Byte]]
       |  val sigsOpt = getVar[Coll[Coll[Byte]]](1)
       |  val idxsOpt = getVar[Coll[Int]](3)
       |  val selfTokOk = SELF.tokens.size >= 1 && SELF.tokens(0)._1 == singletonNftId && SELF.tokens(0)._2 == 1L
       |  if (selfTokOk && OUTPUTS.size >= 1 &&
       |      inR4Opt.isDefined && inR4Opt.get.size == 10 &&
       |      inR5Opt.isDefined && inR5Opt.get.size == 320 &&
       |      inR6Opt.isDefined && inR6Opt.get.size == 320 &&
       |      sigsOpt.isDefined && idxsOpt.isDefined &&
       |      sigsOpt.get.size == 6 && idxsOpt.get.size == 6) {
       |    val succ     = OUTPUTS(0)
       |    val outR4Opt = succ.R4[Coll[Int]]
       |    val outR5Opt = succ.R5[Coll[Byte]]
       |    val outR6Opt = succ.R6[Coll[Byte]]
       |    val inR4     = inR4Opt.get
       |    val inR5     = inR5Opt.get
       |    val inR6     = inR6Opt.get
       |    val sigs     = sigsOpt.get
       |    val idxs     = idxsOpt.get
       |    val idxsOrdered = idxs(0) >= 0 && idxs(5) <= 9 && idx5.forall({ (j: Int) => idxs(j) < idxs(j + 1) })
       |    val succShapeOk =
       |      outR4Opt.isDefined && outR4Opt.get.size == 10 &&
       |      outR5Opt.isDefined && outR5Opt.get.size == 320 &&
       |      outR6Opt.isDefined && outR6Opt.get.size == 320 &&
       |      succ.propositionBytes == SELF.propositionBytes &&
       |      succ.tokens.size >= 1 && succ.tokens(0) == SELF.tokens(0)
       |    if (succShapeOk && idxsOrdered) {
       |      val outR4 = outR4Opt.get
       |      val outR5 = outR5Opt.get
       |      val r4r5Ok = idx10.forall({ (g: Int) =>
       |        val iv    = inR4(g)
       |        val ov    = outR4(g)
       |        val pkOff = g * 32
       |        val inPk  = inR5.slice(pkOff, pkOff + 32)
       |        val outPk = outR5.slice(pkOff, pkOff + 32)
       |        ov >= -1 && ov <= 65535 && (outPk != inPk || ov >= iv)
       |      })
       |      if (r4r5Ok) {
       |${spendDigestBlock("        ", "msgBytes")}
       |        sigmaProp(msgBytes.size == 32 && idx6.forall({ (j: Int) =>
       |          val g        = idxs(j)
       |          val sig      = sigs(j)
       |          val pkOff    = g * 32
       |          val activePk = inR6.slice(pkOff, pkOff + 32)
       |          if (sig.size == 7856) {
       |${slhDsaVariantCCoreExpr("            ")}
       |          } else {
       |            false
       |          }
       |        }))
       |      } else {
       |        sigmaProp(false)
       |      }
       |    } else {
       |      sigmaProp(false)
       |    }
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin

  def multisig6of10Leaf0Ast(
      singletonNftId: Array[Byte],
      useWotsCBlake2b: Boolean,
      targetSum: Int = DefaultTargetSum,
      domain: Array[Byte] = DomainMultisig
  ): Array[Byte] = {
    require(singletonNftId.length == 32, "singletonNftId must be 32 bytes")
    require(
      SupportedTargetSums.contains(targetSum),
      s"unsupported WOTS+C targetSum $targetSum; expected one of ${SupportedTargetSums.mkString(", ")}"
    )
    val env = BaseEnv ++ Map(
      "singletonNftId" -> coll(singletonNftId),
      "vaultDomainTag" -> coll(domain),
      "targetSum"      -> CAnyValue(targetSum)
    )
    compileStandalone(multisig6of10Leaf0Script(useWotsCBlake2b), env)
  }

  def multisig6of10Leaf1SlhRecoveryAst(
      singletonNftId: Array[Byte],
      domain: Array[Byte] = DomainMultisigRecovery
  ): Array[Byte] = {
    require(singletonNftId.length == 32, "singletonNftId must be 32 bytes")
    val env = BaseEnv ++ Map(
      "singletonNftId" -> coll(singletonNftId),
      "vaultDomainTag" -> coll(domain)
    )
    compileStandalone(Multisig6of10Leaf1SlhRecoveryScript, env)
  }

  /**
    * Setup-hygiene validator for Family 4 10-guard `R5` (XMSS public keys) and `R6` (SLH-DSA
    * recovery public keys). In a valid 6-of-10 deployment, all 10 `R5` 32 B XMSS keys (and their
    * 16 B roots) and all 10 `R6` 32 B SLH-DSA keys MUST be distinct; otherwise a single guard
    * holding a duplicated key could satisfy multiple distinct ascending indices in `idxs`.
    */
  def validateMultisigGuardKeys(r5Bytes: Array[Byte], r6Bytes: Array[Byte]): Unit = {
    require(r5Bytes.length == MultisigGuardCount * 32, s"R5 must be ${MultisigGuardCount * 32} bytes, got ${r5Bytes.length}")
    require(r6Bytes.length == MultisigGuardCount * SlhPkBytes, s"R6 must be ${MultisigGuardCount * SlhPkBytes} bytes, got ${r6Bytes.length}")
    val r5Pks   = (0 until MultisigGuardCount).map(g => Base16.encode(slice(r5Bytes, g * 32, 32)))
    val r5Roots = (0 until MultisigGuardCount).map(g => Base16.encode(slice(r5Bytes, g * 32 + N, N)))
    val r6Pks   = (0 until MultisigGuardCount).map(g => Base16.encode(slice(r6Bytes, g * SlhPkBytes, SlhPkBytes)))
    require(r5Pks.distinct.size == MultisigGuardCount, "all 10 R5 guard XMSS public keys must be distinct")
    require(r5Roots.distinct.size == MultisigGuardCount, "all 10 R5 guard XMSS roots must be distinct")
    require(r6Pks.distinct.size == MultisigGuardCount, "all 10 R6 guard SLH-DSA public keys must be distinct")
  }

  /** Packs 10 distinct 32 B guard XMSS public keys (`pkSeed || pkRoot`) into the 320 B `R5` payload. */
  def packMultisigR5(guardXmssPks: Seq[Array[Byte]]): Array[Byte] = {
    require(guardXmssPks.size == MultisigGuardCount, s"expected $MultisigGuardCount R5 guard keys, got ${guardXmssPks.size}")
    require(guardXmssPks.forall(_.length == 32), "every R5 guard XMSS public key must be 32 bytes")
    val out = new Array[Byte](MultisigGuardCount * 32)
    var g = 0
    while (g < MultisigGuardCount) {
      System.arraycopy(guardXmssPks(g), 0, out, g * 32, 32)
      g += 1
    }
    val r5Pks   = guardXmssPks.map(Base16.encode)
    val r5Roots = guardXmssPks.map(pk => Base16.encode(slice(pk, N, N)))
    require(r5Pks.distinct.size == MultisigGuardCount, "all 10 R5 guard XMSS public keys must be distinct")
    require(r5Roots.distinct.size == MultisigGuardCount, "all 10 R5 guard XMSS roots must be distinct")
    out
  }

  /** Packs 10 distinct 32 B guard SLH-DSA recovery public keys into the 320 B `R6` payload. */
  def packMultisigR6(guardSlhPks: Seq[Array[Byte]]): Array[Byte] = {
    require(guardSlhPks.size == MultisigGuardCount, s"expected $MultisigGuardCount R6 guard keys, got ${guardSlhPks.size}")
    require(guardSlhPks.forall(_.length == SlhPkBytes), s"every R6 guard SLH-DSA public key must be $SlhPkBytes bytes")
    val out = new Array[Byte](MultisigGuardCount * SlhPkBytes)
    var g = 0
    while (g < MultisigGuardCount) {
      System.arraycopy(guardSlhPks(g), 0, out, g * SlhPkBytes, SlhPkBytes)
      g += 1
    }
    require(guardSlhPks.map(Base16.encode).distinct.size == MultisigGuardCount, "all 10 R6 guard SLH-DSA public keys must be distinct")
    out
  }

  /**
    * Builds the hardened `138 B` 2-leaf P2MR `6-of-10` singleton multisig wrapping:
    *   - Leaf 0: `6-of-10` `h = 16` per-guard `R4: Coll[Int]` fast path (`528 B` `Blake2b WOTS+C S=320`
    *     when `useWotsCBlake2b = true`, or `576 B` `SHA-256 WOTS+` when `false`).
    *   - Leaf 1: `6-of-10` `Variant C SLH-DSA-SHA2-128s` emergency recovery and root-rotation path
    *     with per-guard `R4`/`R5` WOTS non-reuse enforcement.
    *
    * Setup hygiene: callers creating or rotating singleton boxes MUST ensure all 10 `R5` XMSS
    * keys/roots and all 10 `R6` SLH-DSA recovery keys are distinct (see [[validateMultisigGuardKeys]]).
    */
  def buildMultisig6of10P2mr(
      singletonNftId: Array[Byte],
      useWotsCBlake2b: Boolean,
      targetSum: Int = DefaultTargetSum,
      leaf0Domain: Array[Byte] = DomainMultisig,
      leaf1Domain: Array[Byte] = DomainMultisigRecovery
  ): P2mr2LeafVault = {
    val l0Ast = multisig6of10Leaf0Ast(singletonNftId, useWotsCBlake2b, targetSum, leaf0Domain)
    val l1Ast = multisig6of10Leaf1SlhRecoveryAst(singletonNftId, leaf1Domain)
    buildP2mr2LeafVault(l0Ast, l1Ast)
  }
}
