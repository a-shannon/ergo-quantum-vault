package ergo.quantum

import org.ergoplatform.ErgoBoxCandidate
import scorex.crypto.hash.Blake2b256
import sigma.Extensions.ArrayOps
import sigma.ast.ErgoTree
import sigma.data.CAnyValue
import sigma.serialization.ErgoTreeSerializer
import sigmastate.interpreter.Interpreter.ScriptEnv

import java.util.Arrays

/**
  * Zero-fork Sigma v6 (`ErgoTree v3`) contracts for the Burn-On-Expire bonded commit-reveal vault and
  * PQ-ZeroJoin collaborative CoinJoin inputs. Both constructions compile with the stock compiler and run
  * on the unmodified interpreter; no consensus change is required.
  *
  * Construction A (Burn-On-Expire bonded commit-reveal vault, 32 B secret witness):
  *   - `V_unarmed`     = `138 B` 2-leaf P2MR stub: Leaf 0 = ArmLeaf (`297 B`), Leaf 1 = Variant C
  *                       `SLH-DSA-SHA2-128s` fallback leaf (`1,400 B`).
  *   - `V_armed`       = `138 B` 2-leaf P2MR stub: Leaf 0 = ArmedLeaf (`460 B`), Leaf 1 = the same SLH-DSA leaf.
  *                       Registers: `R4 = C = blake2b256(0x01 || s || intentHash)`, `R5 = armHeight`,
  *                       `R6 = blake2b256(bonderProp)`, `R7 = principal`.
  *   - `V_slhdsa_only` = `64 B` 1-leaf hash-pinned stub of the SLH-DSA leaf (the hash-lock leaf is burnt).
  *   - Phase 1 (arm, permissionless): `OUTPUTS(0)` is exactly `V_armed` with `R5 == HEIGHT ==
  *     creationHeight`, `R7 == SELF.value`, all tokens, and a bond `B_grief >= max(20 ERG, principal / 100)`.
  *   - Phase 2 (reveal): `armHeight + 30 <= HEIGHT < armHeight + 2160`, `blake2b256(0x00 || s) == lockHash`,
  *     `C` binds every output byte; `OUTPUTS(n-2)` refunds exactly `SELF.value - R7 - fee` to `R6`, and
  *     `OUTPUTS(n-1)` is the canonical miner fee output capped at `maxFee = 0.01 ERG`.
  *   - Phase 3 (burn-on-expire, permissionless): `HEIGHT >= armHeight + 2160`, `SELF == INPUTS(0)`,
  *     `OUTPUTS(0) = V_slhdsa_only` keeps all tokens and at least `SELF.value - maxFee` (the bond is slashed
  *     into the vault principal).
  *   - Variant A-inline: `V_armed` is a direct inline P2S (`2,115 B`) holding the ArmedLeaf logic and the
  *     SLH-DSA reclaim branch (selected by `var(1)`); the hash-pinned ArmLeaf (`191 B`) commits to
  *     `blake2b256(V_armed)`, so the reveal witness is only the `32 B` secret in `var(0)`.
  *
  * Construction B (PQ-ZeroJoin, `W_16shot` = Blake2b-256 WOTS+C, `S = 320`, `h = 4` XMSS, 16 leaves):
  *   - witness `var(0)` = sig `528 B` (`r 12 B || ctr 4 B || 32 x 16 B`) + auth path `64 B` + leafIdx `4 B` = `596 B`.
  *   - Mode J1 (private equal-denomination CoinJoin): `M` = chained `blake2b256` over the entire ordered
  *     `OUTPUTS` vector (`bytesWithoutRef`), seeded with `blake2b256(tagJ1 || SELF.id || |OUTPUTS|)`.
  *     Each input carries only the `596 B` witness in `var(0)` (zero per-participant output index or
  *     proposition hash published in context extension), providing equal-denomination on-chain
  *     input-output unlinkability (`k_max = 58` at 1M / `125` at 4.9M + `98,304 B`).
  *   - Mode J2 (non-anonymous `O(k)` collaborative batching / payout-index benchmark ONLY):
  *     `M = blake2b256(tagJ2 || SELF.id || myOutHash || denom || kMin || propLen)` plus an on-chain
  *     `O(k)` count of equal-denomination outputs, with `vars 1..5 = outIdx, myOutHash, denom, kMin, propLen`.
  *     Because Mode J2 publishes each participant's `(outputIndex, propHash)` in `var(1)`/`var(2)`, it
  *     exposes the full input-to-output permutation on chain (for example `[2,7,1,6,5,0,3,4]` in the
  *     8-party fixture) and therefore DOES NOT provide input-output unlinkability. Furthermore, J2 does
  *     not bind change/fee outputs or input tokens (up to `SELF.value - denom` per input is at
  *     coordinator discretion), so J2 signers MUST supply exact-denomination, token-free inputs.
  *   - Inline P2S trees: J1 `841 B`, J2 `998 B`; per-participant trees are exact `32 B` public-key
  *     substitutions of one compiled template and are re-parsed byte-identically.
  *
  * Signer warning: a `W_16shot` leaf is a one-time key. Production signers must never reuse a leaf across
  * distinct messages, and the Construction A secret `s` must be fresh uniform randomness per vault.
  */
object ZeroForkBurnAndZeroJoin {
  import ZeroForkShrincsVaults.{
    BaseEnv,
    Blake2bFamily,
    DomainSlhFall,
    FullXmssTree,
    P2mr2LeafStubScript,
    P2mr2LeafVault,
    SlhFallbackLeafScript,
    WotsLen1,
    ascii,
    blake2b,
    buildP2mr2LeafVault,
    chainWalk,
    compileStandalone,
    compileStub64,
    compileV6,
    int4,
    nibbles16,
    wotsSkElem
  }

  private def coll(a: Array[Byte]): CAnyValue[_] = CAnyValue(a.toColl)

  def parseTree(bytes: Array[Byte]): ErgoTree =
    ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(bytes)

  def long8(v: Long): Array[Byte] = {
    val out = new Array[Byte](8)
    var i = 0
    while (i < 8) {
      out(i) = ((v >>> (56 - 8 * i)) & 0xffL).toByte
      i += 1
    }
    out
  }

  // ===============================================================================================
  // Construction A: Burn-On-Expire Bonded Commit-Reveal vault
  // ===============================================================================================

  val Erg: Long          = 1000000000L
  val KMature: Int       = 30
  val TExpire: Int       = 2160
  val MinBondFloor: Long = 20L * Erg
  val MaxFeeA: Long      = 10000000L // 0.01 ERG cap on the Phase 2 miner fee output and on the Phase 3 haircut
  val SecretBytes: Int   = 32

  /**
    * Leaf 0 of `V_unarmed`: permissionless arm into the exact `V_armed` proposition, bonded, non-backdatable.
    *
    * SECURITY INVARIANT (SINGLE-DEPOSIT ADDRESS ONLY): Once Phase 2 reveals secret `s` on chain, anyone observing
    * `s` can arm and claim any subsequent deposit sent to the same `V_unarmed` address. Wallets MUST treat every
    * Burn-On-Expire vault address as strictly single-deposit (never reuse after reveal). If an accidental second
    * deposit ever arrives at a revealed address, the owner MUST immediately sweep it via Leaf 1 (`SLH-DSA`) before
    * `armH + kMature` (30 blocks) elapses.
    */
  val ArmLeafScript: String =
    """{
      |  val out       = OUTPUTS(0)
      |  val principal = SELF.value
      |  val pct       = principal / 100L
      |  val minBond   = if (pct > minBondFloor) pct else minBondFloor
      |  val r4 = out.R4[Coll[Byte]]
      |  val r5 = out.R5[Int]
      |  val r6 = out.R6[Coll[Byte]]
      |  val r7 = out.R7[Long]
      |  sigmaProp(
      |    INPUTS(0).id == SELF.id &&
      |    out.propositionBytes == armedProp &&
      |    r4.isDefined && r5.isDefined && r6.isDefined && r7.isDefined &&
      |    r4.get.size == 32 && r6.get.size == 32 &&
      |    r5.get == HEIGHT && out.creationInfo._1 == HEIGHT &&
      |    r7.get == principal &&
      |    out.value - principal >= minBond &&
      |    out.tokens == SELF.tokens
      |  )
      |}""".stripMargin

  /**
    * Leaf 0 of `V_armed`.
    *   Phase 2 (`var(0) = s` present): `R5 + k <= HEIGHT < R5 + T`, `blake2b256(0x00 || s) == lockHash`,
    *     `blake2b256(0x01 || s || blake2b256(concat ALL OUTPUTS.bytesWithoutRef)) == R4`,
    *     `OUTPUTS(n-1)` = canonical fee (`<= maxFee`, no tokens),
    *     `OUTPUTS(n-2)` = bond refund to `R6` of exactly `SELF.value - R7 - fee`.
    *   Phase 3 (`var(0)` absent): `HEIGHT >= R5 + T`, `SELF` is `INPUTS(0)`, `OUTPUTS(0) = V_slhdsa_only`
    *     with value `>= SELF.value - maxFee` and all tokens.
    */
  val ArmedLeafScript: String =
    """{
      |  val c     = SELF.R4[Coll[Byte]].get
      |  val armH  = SELF.R5[Int].get
      |  val bondH = SELF.R6[Coll[Byte]].get
      |  val princ = SELF.R7[Long].get
      |  val sOpt  = getVar[Coll[Byte]](0)
      |  if (sOpt.isDefined) {
      |    val n = OUTPUTS.size
      |    if (n >= 3 && HEIGHT >= armH + kMature && HEIGHT < armH + tExpire) {
      |      val s       = sOpt.get
      |      val feeOut  = OUTPUTS(n - 1)
      |      val bondOut = OUTPUTS(n - 2)
      |      val intentHash = blake2b256(OUTPUTS.fold(emptyBytes, { (acc: Coll[Byte], bx: Box) => acc ++ bx.bytesWithoutRef }))
      |      sigmaProp(
      |        s.size == 32 &&
      |        blake2b256(Coll(0.toByte) ++ s) == lockHash &&
      |        blake2b256(Coll(1.toByte) ++ s ++ intentHash) == c &&
      |        feeOut.propositionBytes == feeProp && feeOut.tokens.size == 0 && feeOut.value <= maxFee &&
      |        blake2b256(bondOut.propositionBytes) == bondH && bondOut.tokens.size == 0 &&
      |        bondOut.value == SELF.value - princ - feeOut.value
      |      )
      |    } else {
      |      sigmaProp(false)
      |    }
      |  } else {
      |    val out = OUTPUTS(0)
      |    sigmaProp(
      |      HEIGHT >= armH + tExpire &&
      |      INPUTS(0).id == SELF.id &&
      |      out.propositionBytes == slhOnlyProp &&
      |      out.value >= SELF.value - maxFee &&
      |      out.tokens == SELF.tokens
      |    )
      |  }
      |}""".stripMargin

  final case class BurnVault(
      s: Array[Byte],
      lockHash: Array[Byte],
      slhLeafAst: Array[Byte],
      slhOnlyTree: ErgoTree,
      slhOnlyBytes: Array[Byte],
      armedLeafAst: Array[Byte],
      armed: P2mr2LeafVault,
      armLeafAst: Array[Byte],
      unarmed: P2mr2LeafVault
  )

  def lockHashOf(s: Array[Byte]): Array[Byte] = Blake2b256.hash(Array(0.toByte) ++ s)

  private def armedEnv(s: Array[Byte], slhOnlyBytes: Array[Byte], feePropBytes: Array[Byte]): ScriptEnv =
    BaseEnv ++ Map(
      "lockHash"    -> coll(lockHashOf(s)),
      "slhOnlyProp" -> coll(slhOnlyBytes),
      "feeProp"     -> coll(feePropBytes),
      "maxFee"      -> CAnyValue(MaxFeeA),
      "kMature"     -> CAnyValue(KMature),
      "tExpire"     -> CAnyValue(TExpire)
    )

  /**
    * Builds the three Construction A propositions for one vault.
    * Strictly single-deposit per address: never reuse a `V_unarmed` address after `s` is revealed in Phase 2;
    * any accidental later deposit MUST be swept via Leaf 1 (`SLH-DSA`) within the 30-block `kMature` window.
    * @param s            32 B secret (fresh uniform randomness in production; unique per vault).
    * @param slhLeafAst   standalone Variant C SLH-DSA leaf AST (`ZeroForkShrincsVaults.slhFallbackAst`).
    * @param feePropBytes canonical miner fee proposition bytes.
    */
  def buildBurnVault(s: Array[Byte], slhLeafAst: Array[Byte], feePropBytes: Array[Byte]): BurnVault = {
    require(s.length == SecretBytes, s"secret must be $SecretBytes bytes, got ${s.length}")
    val (slhOnlyTree, slhOnlyBytes) = compileStub64(slhLeafAst)
    val armedLeafAst = compileStandalone(ArmedLeafScript, armedEnv(s, slhOnlyBytes, feePropBytes))
    val armed        = buildP2mr2LeafVault(armedLeafAst, slhLeafAst)
    val armLeafAst = compileStandalone(
      ArmLeafScript,
      BaseEnv ++ Map("armedProp" -> coll(armed.treeBytes), "minBondFloor" -> CAnyValue(MinBondFloor))
    )
    val unarmed = buildP2mr2LeafVault(armLeafAst, slhLeafAst)
    BurnVault(s, lockHashOf(s), slhLeafAst, slhOnlyTree, slhOnlyBytes, armedLeafAst, armed, armLeafAst, unarmed)
  }

  /** Minimum griefing bond: `max(20 ERG, principal / 100)`. */
  def minBondFor(principal: Long): Long = math.max(MinBondFloor, principal / 100L)

  /** `intentHash = blake2b256(concat of every output's bytesWithoutRef)`. */
  def intentHash(outs: IndexedSeq[ErgoBoxCandidate]): Array[Byte] = {
    require(outs.nonEmpty, "intentHash needs at least one output")
    Blake2b256.hash(outs.map(_.bytesWithNoRef).reduce(_ ++ _))
  }

  /** Phase 1 commitment `C = blake2b256(0x01 || s || intentHash(outs))` stored in `R4` of `V_armed`. */
  def commitC(s: Array[Byte], outs: IndexedSeq[ErgoBoxCandidate]): Array[Byte] =
    Blake2b256.hash(Array(1.toByte) ++ s ++ intentHash(outs))

  // ---- Variant A-inline: V_armed as a direct inline P2S

  /** Arm leaf that pins the armed proposition by its 32 B `blake2b256` hash (the inline `V_armed` is about 2 KB). */
  val ArmLeafHashedScript: String =
    ArmLeafScript.replace("out.propositionBytes == armedProp", "blake2b256(out.propositionBytes) == armedPropHash")

  /** Inline `V_armed`: `var(1)` present selects the SLH-DSA reclaim branch, otherwise the ArmedLeaf logic. */
  val ArmedInlineScript: String =
    "{\n  if (getVar[Coll[Byte]](1).isDefined) " + SlhFallbackLeafScript + " else " + ArmedLeafScript + "\n}"

  final case class InlineBurnVault(
      s: Array[Byte],
      slhOnlyTree: ErgoTree,
      armedTree: ErgoTree,
      armedBytes: Array[Byte],
      armLeafAst: Array[Byte],
      unarmed: P2mr2LeafVault
  )

  def buildInlineBurnVault(
      s: Array[Byte],
      slhPk: Array[Byte],
      slhLeafAst: Array[Byte],
      feePropBytes: Array[Byte]
  ): InlineBurnVault = {
    require(s.length == SecretBytes, s"secret must be $SecretBytes bytes, got ${s.length}")
    require(slhPk.length == 32, s"SLH-DSA public key must be 32 bytes, got ${slhPk.length}")
    val (slhOnlyTree, slhOnlyBytes) = compileStub64(slhLeafAst)
    val env = armedEnv(s, slhOnlyBytes, feePropBytes) ++ Map(
      "primaryPqPk"    -> coll(slhPk),
      "vaultDomainTag" -> coll(DomainSlhFall)
    )
    val (armedTree, armedBytes) = compileV6(ArmedInlineScript, env)
    val armLeafAst = compileStandalone(
      ArmLeafHashedScript,
      BaseEnv ++ Map("armedPropHash" -> coll(Blake2b256.hash(armedBytes)), "minBondFloor" -> CAnyValue(MinBondFloor))
    )
    val unarmed = buildP2mr2LeafVault(armLeafAst, slhLeafAst)
    InlineBurnVault(s, slhOnlyTree, armedTree, armedBytes, armLeafAst, unarmed)
  }

  // ===============================================================================================
  // Construction B: PQ-ZeroJoin (W_16shot inline P2S)
  // ===============================================================================================

  val W16Height: Int    = 4
  val W16Leaves: Int    = 1 << W16Height
  val W16SigBytes: Int  = 528
  val W16PathBytes: Int = 64
  val W16WitBytes: Int         = 596
  val W16TargetSum: Int        = 320
  val DefaultMaxGrindAttempts: Int = 1 << 24
  val ZjDomainJ1: Array[Byte]  = ascii("ergo-pq-zerojoin-j1/v1/mainnet")
  val ZjDomainJ2: Array[Byte]  = ascii("ergo-pq-zerojoin-j2/v1/mainnet")

  /** Shared `W_16shot` verifier body: needs `sig`, `path`, `leafIdx` (0..15), `msgDigest` in scope; ends in a SigmaProp. */
  def w16CoreBlock(indent: String): String = Seq(
    "val pkSeed = wotsPk.slice(0, 16)",
    "val pkRoot = wotsPk.slice(16, 32)",
    "val rCtr   = sig.slice(0, 16)",
    "val digest = blake2b256(rCtr ++ pkSeed ++ pkRoot ++ msgDigest)",
    "val digRes = idx16.fold((emptyInts, 0), { (dSt: (Coll[Int], Int), bi: Int) =>",
    "  val u  = digest(bi).toInt.bitwiseAnd(255)",
    "  val hi = u / 16",
    "  val lo = u % 16",
    "  (dSt._1 ++ Coll(hi, lo), dSt._2 + hi + lo)",
    "})",
    "if (digRes._2 == targetSum) {",
    "  val allDigits = digRes._1",
    "  val leafB     = leafIdx.toBytes",
    "  val whPrefix  = pkSeed ++ Coll(0.toByte) ++ leafB",
    "  val sigBase   = 16 + (whPrefix.size - 21) + (allDigits.size - 32)",
    "  val wotsPkParts = idx32.fold(emptyBytes, { (pAcc: Coll[Byte], cIdx: Int) =>",
    "    val d       = allDigits(cIdx)",
    "    val sOff    = sigBase + cIdx * 16",
    "    val cPrefix = whPrefix ++ cIdx.toBytes",
    "    val sigC    = sig.slice(sOff, sOff + cPrefix.size - 9)",
    "    val endC    = stepBe4.slice(d, 15).fold(sigC, { (x: Coll[Byte], sb: Coll[Byte]) =>",
    "      blake2b256(cPrefix ++ sb ++ x).slice(0, 16)",
    "    })",
    "    pAcc ++ endC",
    "  })",
    "  val leafPk   = blake2b256(pkSeed ++ Coll(1.toByte) ++ leafB ++ wotsPkParts).slice(0, 16)",
    "  val xtPrefix = pkSeed ++ Coll(2.toByte)",
    "  val xmssRes  = idx32.slice(0, xtPrefix.size - 13).fold((leafPk, leafIdx), { (xSt: (Coll[Byte], Int), k: Int) =>",
    "    val nCur    = xSt._1",
    "    val lCur    = xSt._2",
    "    val aOff    = k * 16",
    "    val auth    = path.slice(aOff, aOff + 16)",
    "    val nextIdx = lCur / 2",
    "    val pair    = if ((lCur % 2) == 0) nCur ++ auth else auth ++ nCur",
    "    val nextN   = blake2b256(xtPrefix ++ (k + 1).toBytes ++ nextIdx.toBytes ++ pair).slice(0, 16)",
    "    (nextN, nextIdx)",
    "  })",
    "  sigmaProp(xmssRes._1 == pkRoot)",
    "} else {",
    "  sigmaProp(false)",
    "}"
  ).map(indent + _).mkString("\n")

  /**
    * Mode J1: every input binds the entire ordered `OUTPUTS` vector via `var(0)` (`596 B` witness only,
    * zero per-participant output index or proposition hash published in context extension), providing
    * equal-denomination on-chain input-output unlinkability (`k_max = 58` at 1M / `125` at 4.9M + `98,304 B`).
    */
  val ZeroJoinJ1Script: String =
    s"""{
       |  val wOpt = getVar[Coll[Byte]](0)
       |  if (wotsPk.size == 32 && wOpt.isDefined && wOpt.get.size == 596) {
       |    val w       = wOpt.get
       |    val sig     = w.slice(0, 528)
       |    val path    = w.slice(528, 592)
       |    val leafIdx = byteArrayToLong(z4 ++ w.slice(592, 596)).toInt
       |    if (leafIdx >= 0 && leafIdx < 16) {
       |      val outsInit  = blake2b256(zjDomain ++ SELF.id ++ OUTPUTS.size.toBytes)
       |      val msgDigest = OUTPUTS.fold(outsInit, { (acc: Coll[Byte], bx: Box) => blake2b256(acc ++ bx.bytesWithoutRef) })
       |${w16CoreBlock("      ")}
       |    } else {
       |      sigmaProp(false)
       |    }
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin

  /**
    * Mode J2 (non-anonymous `O(k)` collaborative batching / payout-index benchmark ONLY): every input
    * signs `(SELF.id, myOutHash, denom, kMin, propLen)` and publishes `(outputIndex, propHash)` in
    * `var(1)`/`var(2)`, which exposes the full input-to-output permutation on chain and therefore DOES NOT
    * provide input-output unlinkability. J2 also does not bind change/fee outputs or input tokens (up to
    * `SELF.value - denom` per input is at coordinator discretion), so J2 signers MUST supply
    * exact-denomination, token-free inputs.
    */
  val ZeroJoinJ2Script: String =
    s"""{
       |  val wOpt = getVar[Coll[Byte]](0)
       |  val iOpt = getVar[Int](1)
       |  val hOpt = getVar[Coll[Byte]](2)
       |  val dOpt = getVar[Long](3)
       |  val kOpt = getVar[Int](4)
       |  val pOpt = getVar[Int](5)
       |  if (wotsPk.size == 32 && wOpt.isDefined && iOpt.isDefined && hOpt.isDefined && dOpt.isDefined && kOpt.isDefined && pOpt.isDefined &&
       |      wOpt.get.size == 596 && hOpt.get.size == 32 && iOpt.get >= 0 && iOpt.get < OUTPUTS.size) {
       |    val w         = wOpt.get
       |    val myOutHash = hOpt.get
       |    val denom     = dOpt.get
       |    val kMin      = kOpt.get
       |    val propLen   = pOpt.get
       |    val sig       = w.slice(0, 528)
       |    val path      = w.slice(528, 592)
       |    val leafIdx   = byteArrayToLong(z4 ++ w.slice(592, 596)).toInt
       |    val myOut     = OUTPUTS(iOpt.get)
       |    val mineOk    = myOut.value == denom && myOut.tokens.size == 0 && blake2b256(myOut.propositionBytes) == myOutHash
       |    val anonCount = OUTPUTS.filter({ (o: Box) => o.value == denom && o.tokens.size == 0 && o.propositionBytes.size == propLen }).size
       |    if (mineOk && anonCount >= kMin && leafIdx >= 0 && leafIdx < 16) {
       |      val msgDigest = blake2b256(zjDomain ++ SELF.id ++ myOutHash ++ longToByteArray(denom) ++ kMin.toBytes ++ propLen.toBytes)
       |${w16CoreBlock("      ")}
       |    } else {
       |      sigmaProp(false)
       |    }
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin

  /** Placeholder 32 B public key used to compile one template per mode; per-participant trees are exact byte substitutions. */
  val PkPlaceholder: Array[Byte] = ZeroForkShrincsVaults.detBytes("zerojoin/pk-placeholder", 32)

  def zjEnv(pk: Array[Byte], domain: Array[Byte]): ScriptEnv =
    BaseEnv ++ Map(
      "wotsPk"         -> coll(pk),
      "vaultDomainTag" -> coll(domain),
      "zjDomain"       -> coll(domain),
      "targetSum"      -> CAnyValue(W16TargetSum)
    )

  private lazy val j1Template: (ErgoTree, Array[Byte]) = compileV6(ZeroJoinJ1Script, zjEnv(PkPlaceholder, ZjDomainJ1))
  private lazy val j2Template: (ErgoTree, Array[Byte]) = compileV6(ZeroJoinJ2Script, zjEnv(PkPlaceholder, ZjDomainJ2))

  def j1TemplateBytes: Array[Byte] = j1Template._2.clone()
  def j2TemplateBytes: Array[Byte] = j2Template._2.clone()

  def indexOfUnique(hay: Array[Byte], needle: Array[Byte]): Int = {
    require(needle.nonEmpty, "empty needle")
    var found = -1
    var i = 0
    while (i <= hay.length - needle.length) {
      var j = 0
      while (j < needle.length && hay(i + j) == needle(j)) j += 1
      if (j == needle.length) {
        require(found < 0, "placeholder occurs more than once")
        found = i
      }
      i += 1
    }
    require(found >= 0, "placeholder not found")
    found
  }

  def substitute(template: Array[Byte], placeholder: Array[Byte], value: Array[Byte]): Array[Byte] = {
    require(placeholder.length == value.length, "placeholder and value lengths differ")
    val pos = indexOfUnique(template, placeholder)
    val out = template.clone()
    System.arraycopy(value, 0, out, pos, value.length)
    out
  }

  /** Per-participant inline P2S tree for mode 1 (J1) or 2 (J2): exact 32 B substitution, re-parsed byte-identically. */
  def zjTree(mode: Int, pk: Array[Byte]): (ErgoTree, Array[Byte]) = {
    require(mode == 1 || mode == 2, s"mode must be 1 or 2, got $mode")
    require(pk.length == 32, s"W_16shot public key must be 32 bytes, got ${pk.length}")
    val tmpl = if (mode == 1) j1Template._2 else j2Template._2
    val b    = substitute(tmpl, PkPlaceholder, pk)
    val t    = parseTree(b)
    require(Arrays.equals(ErgoTreeSerializer.DefaultSerializer.serializeErgoTree(t), b), "substituted tree does not round-trip")
    (t, b)
  }

  /** `138 B` P2MR stub template for fresh PQ destinations (exact byte substitution of the 32 B Merkle root). */
  val RootPlaceholder: Array[Byte] = ZeroForkShrincsVaults.detBytes("zerojoin/root-placeholder", 32)
  private lazy val stubTemplate: Array[Byte] =
    compileV6(P2mr2LeafStubScript, Map("merkleRoot" -> coll(RootPlaceholder)))._2
  def stubTemplateBytes: Array[Byte] = stubTemplate.clone()

  def stubTree(root: Array[Byte]): (ErgoTree, Array[Byte]) = {
    require(root.length == 32, s"Merkle root must be 32 bytes, got ${root.length}")
    val b = substitute(stubTemplate, RootPlaceholder, root)
    (parseTree(b), b)
  }

  /** J1 message: chained `blake2b256(acc || out.bytesWithoutRef)` from `blake2b256(tagJ1 || selfId || |outs|)`. */
  def j1Msg(selfId: Array[Byte], outs: IndexedSeq[ErgoBoxCandidate]): Array[Byte] = {
    var acc: Array[Byte] = Blake2b256.hash(ZjDomainJ1 ++ selfId ++ int4(outs.size))
    outs.foreach(o => acc = Blake2b256.hash(acc ++ o.bytesWithNoRef))
    acc
  }

  /** J2 message: `blake2b256(tagJ2 || selfId || myOutHash || denom || kMin || propLen)`. */
  def j2Msg(selfId: Array[Byte], outHash: Array[Byte], denom: Long, kMin: Int, propLen: Int): Array[Byte] =
    Blake2b256.hash(ZjDomainJ2 ++ selfId ++ outHash ++ long8(denom) ++ int4(kMin) ++ int4(propLen))

  // ---- W_16shot signer (Blake2b-256 WOTS+C, 16 B r || ctr)

  final case class W16Sig(witness: Array[Byte], ctr: Int, trials: Int, leafIdx: Int)

  /**
    * Grinds `ctr` until the nibble sum of `blake2b256(r12 || ctr4 || pkSeed || pkRoot || msg)[0..16)`
    * equals `targetSum`. Enforces `targetSum == W16TargetSum` (320) and `maxAttempts > 0`, and fails
    * cleanly with `IllegalStateException` on bounded counter exhaustion.
    */
  def grindW16(
      pkSeed: Array[Byte],
      pkRoot: Array[Byte],
      msg: Array[Byte],
      r12: Array[Byte],
      targetSum: Int = W16TargetSum,
      maxAttempts: Int = DefaultMaxGrindAttempts
  ): (Int, Array[Int]) = {
    require(r12.length == 12 && pkSeed.length == 16 && pkRoot.length == 16 && msg.length == 32, "bad grinding input lengths")
    require(targetSum == W16TargetSum, s"unsupported W16 targetSum $targetSum; expected $W16TargetSum")
    require(maxAttempts > 0, s"maxAttempts must be positive, got $maxAttempts")
    var ctr = 0
    while (ctr < maxAttempts) {
      val d = blake2b(r12, int4(ctr), pkSeed, pkRoot, msg)
      var sum = 0
      var i = 0
      while (i < 16) {
        val u = d(i) & 0xff
        sum += (u >>> 4) + (u & 0x0f)
        i += 1
      }
      if (sum == targetSum) return (ctr, nibbles16(d))
      ctr += 1
    }
    throw new IllegalStateException(
      s"grindW16 exhausted maxAttempts=$maxAttempts without reaching targetSum=$targetSum"
    )
  }

  /**
    * Signing core, independent of how the secret chain elements are derived: `skElem(chainIdx)` returns the
    * 16 B secret start of chain `chainIdx` for `leafIdx`. The on-chain verifier only sees public chain
    * values, the auth path and `leafIdx`, so any secret derivation that matches the committed public key works.
    */
  def signW16WithSecret(
      pkSeed: Array[Byte],
      pkRoot: Array[Byte],
      authPath: Array[Byte],
      leafIdx: Int,
      msg: Array[Byte],
      r12: Array[Byte],
      skElem: Int => Array[Byte],
      targetSum: Int = W16TargetSum,
      maxAttempts: Int = DefaultMaxGrindAttempts
  ): W16Sig = {
    require(leafIdx >= 0 && leafIdx < W16Leaves, s"leafIdx out of range: $leafIdx")
    require(authPath.length == W16PathBytes, s"auth path must be $W16PathBytes bytes, got ${authPath.length}")
    require(targetSum == W16TargetSum, s"unsupported W16 targetSum $targetSum; expected $W16TargetSum")
    require(maxAttempts > 0, s"maxAttempts must be positive, got $maxAttempts")
    val (ctr, digits) = grindW16(pkSeed, pkRoot, msg, r12, targetSum, maxAttempts)
    val w = new Array[Byte](W16WitBytes)
    System.arraycopy(r12, 0, w, 0, 12)
    System.arraycopy(int4(ctr), 0, w, 12, 4)
    var c = 0
    while (c < WotsLen1) {
      val sc = chainWalk(Blake2bFamily, pkSeed, leafIdx, c, 0, digits(c), skElem(c))
      System.arraycopy(sc, 0, w, 16 + c * 16, 16)
      c += 1
    }
    System.arraycopy(authPath, 0, w, W16SigBytes, W16PathBytes)
    System.arraycopy(int4(leafIdx), 0, w, W16SigBytes + W16PathBytes, 4)
    W16Sig(w, ctr, ctr + 1, leafIdx)
  }

  /**
    * Signs `msg` with one leaf of an `h = 4` Blake2b WOTS+C XMSS tree (secret chain elements derived with the
    * FIPS 205 `WOTS_PRF` address type `0x05`) and returns the 596 B witness.
    */
  def signW16(
      tree: FullXmssTree,
      leafIdx: Int,
      msg: Array[Byte],
      r12: Array[Byte],
      targetSum: Int = W16TargetSum,
      maxAttempts: Int = DefaultMaxGrindAttempts
  ): W16Sig = {
    require(tree.hf == Blake2bFamily && tree.numChains == WotsLen1 && tree.height == W16Height, "tree must be h = 4 Blake2b WOTS+C")
    require(leafIdx >= 0 && leafIdx < W16Leaves, s"leafIdx out of range: $leafIdx")
    require(targetSum == W16TargetSum, s"unsupported W16 targetSum $targetSum; expected $W16TargetSum")
    require(maxAttempts > 0, s"maxAttempts must be positive, got $maxAttempts")
    signW16WithSecret(
      tree.pkSeed,
      tree.pkRoot,
      tree.authPath(leafIdx),
      leafIdx,
      msg,
      r12,
      (c: Int) => wotsSkElem(Blake2bFamily, tree.pkSeed, tree.skSeed, leafIdx, c),
      targetSum,
      maxAttempts
    )
  }
}
