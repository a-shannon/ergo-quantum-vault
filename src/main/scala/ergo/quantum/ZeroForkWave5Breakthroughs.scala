package ergo.quantum

import org.bouncycastle.crypto.digests.Blake2bDigest
import org.ergoplatform.ErgoBox.R4
import org.ergoplatform.{ErgoBox, ErgoBoxCandidate}
import scorex.crypto.hash.Blake2b256
import sigma.Colls
import sigma.Extensions.ArrayOps
import sigma.ast._
import sigma.data.CAnyValue
import sigma.interpreter.ContextExtension
import sigma.serialization.{ConstantSerializer, ErgoTreeSerializer, SigmaSerializer}
import sigmastate.interpreter.Interpreter.ScriptEnv

import java.util.Arrays
import scala.collection.mutable

/**
  * Zero-fork Sigma v6 (`ErgoTree v3`) Wave 5 breakthroughs for post-quantum Ergo vaults,
  * engineered for zero-warning compilation on both Scala 2.13 (`sigma-state 6.0.3`) and
  * Scala 2.12 (`ergo-6.0.8.jar` / `sigma-state 6.0.7`):
  *
  *   1. **Zero-Copy WOTS+C ErgoScript Verifiers & Full Winternitz `(w, S)` Pareto Family (`n = 16`,
  *      NIST Category 1):**
  *      - Linear `digest.slice(0, 16).flatMap` + `allDigits.fold` + `idx32.flatMap` eliminates the
  *        `ValDef` hoisting leak and quadratic `++` copies while keeping 100% wire compatibility
  *        with existing `528 B` `WOTS+C` signatures and keys (`W_1shot-C`, `W_Kshot-C h=10`,
  *        `6-of-10 Per-Guard R4 h=16`).
  *      - Full Winternitz Pareto frontier at `n = 16`: `(w=16, len1=32, S in {320, 344, 352})`,
  *        `(w=8, len1=43, S=205)`, `(w=4, len1=64, S=128)`, and `(w=32, len1=26, S=570)`
  *        (both fast-JIT and ultra-compact P2MR AST variants), with exact BigInt DP trial counts
  *        and strict `(w, len1, S)` + bounded `maxAttempts > 0` enforcement on every signer.
  *   2. **Hardened `W_v2-C` Single-Signature Cross-Address HD Consolidation:**
  *      - `138 B` 2-leaf P2MR Master Anchor (Leaf 0 = `528 B` `WOTS+C` Baseline or Zero-Copy;
  *        Leaf 1 = Variant C `SLH-DSA-SHA2-128s`; `var(7) = d10100` filler on untaken branches).
  *      - `120 B` Delegated HD Address Box (`163 B` resting box, `0 B` EC key at rest, unlinkable
  *        commitment `C_i = blake2b256(salt_i || blake2b256(masterPropBytes))`, `32 B` `var(0)`
  *        spend witness) enforcing the mandatory defensive Leader-age guard
  *        `c0 >= 0 && HEIGHT >= c0 && (HEIGHT - c0) < 1051200` to block expired `INPUTS(0)`
  *        storage-rent `var(127)` bypass.
  *   3. **PQ-ZeroJoin Mode J3 (True `O(k)` Cryptographically Unlinkable Zero-Fork PQ CoinJoin):**
  *      - `1,137 B` inline P2S template (`pkOffset = 40` strictly inside the `0x0e 0x20 <32 B>`
  *        segregated constant pool). Every participant input witness uses `var(0)` (`596 B`
  *        `W_16shot` witness; zero output index, propHash, or permutation metadata).
  *      - Leader `INPUTS(0)` computes `H_outputs` once in `O(k)` and locks every byte of the
  *        carrier output via `H_outputs` (prefix hash, zero tokens, and exact `36 B` carrier tail
  *        `0x00 0x01 0x0e 0x20 || H_outputs` with `R4 == H_outputs`). Using canonical
  *        `ErgoTreePredef.feeProposition(720)` for the carrier and single-variable `var(0)`
  *        context extensions are transaction-builder conventions verified across the generated
  *        fixtures (the script does not independently require `feeProposition` or reject unrelated
  *        unread extension keys).
  *      - Followers `INPUTS(1..k-1)` run in `O(1)`: verify template-slice equality outside
  *        `[40, 72)`, enforce `(HEIGHT - INPUTS(0).creationInfo._1) < 1051200`, and read
  *        `H_outputs` from `carrier.R4`.
  *   4. **Hardware-Wallet (`< 4 KB` RAM) Split-R* Host/Device Signing Protocol:**
  *      - Device generates `12 B` `R_dev` (CSPRNG or device-side
  *        `PRF(sk_prf, spendDig || leafIdx || deviceRetryCtr)`), host grinds `ctr in [0, C_max - 1]`
  *        for `R* = R_dev || u32be(ctr)` with enforced `1 <= cMax <= DefaultCMax = 131072` (`2^17`)
  *        and `1 <= rMax <= DefaultRMax = 4`.
  *      - Device enforces `0 <= ctr < cMax` before hashing, verifies `sum == 320` in 1
  *        Blake2b-256 call before walking any WOTS chain (immediately invalidating the active
  *        challenge on `InvalidDigitSum` without consuming the leaf or advancing `leafIdx`, so
  *        a second `ctr` for that `R_dev` is rejected before hashing and requires a fresh
  *        challenge counted against `rMax <= 4`), marks the leaf consumed and invokes the
  *        pluggable durability hook before releasing the `528 B` signature (`321` digest+chain
  *        Blake2b-256 calls = `1` sum check + `320` WOTS chain steps, `23.9x` cut vs `7,666.86`
  *        expected grind trials; `+ 32` secret-element PRF derivations = `353` total calls,
  *        `21.7x` cut; or `354` including `1` deterministic `R_dev` PRF derivation), refuses a
  *        second `ctr` for a consumed leaf, and changes only `R_dev` on retry without ever
  *        advancing `leafIdx`.
  */
object ZeroForkWave5Breakthroughs {
  import ZeroForkBurnAndZeroJoin.{
    W16Sig,
    W16TargetSum,
    grindW16,
    indexOfUnique,
    parseTree,
    signW16,
    substitute,
    w16CoreBlock
  }
  import ZeroForkShrincsVaults.{
    BaseEnv,
    Blake2bFamily,
    DefaultTargetSum,
    DomainMultisig,
    DomainMultisigRecovery,
    DomainW1ShotC,
    DomainWKShot,
    FalsePropDummy,
    FullXmssTree,
    N,
    P2mr2LeafStubScript,
    P2mr2LeafVault,
    SupportedTargetSums,
    TypeWotsHash,
    TypeWotsPk,
    WotsCSigBytes,
    WotsLen1,
    ascii,
    blake2b,
    boolConst,
    buildP2mr2LeafVault,
    bytesConst,
    chainWalk,
    compileStandalone,
    compileV6,
    contextExt,
    detBytes,
    int4,
    multisig6of10Leaf1SlhRecoveryAst,
    nibbles16,
    serializeStandalone,
    slice,
    spendDigestBlock,
    w1ShotCLeafAst,
    wkShotCEnv,
    wotsPkCompress,
    wotsSkElem
  }

  // ===============================================================================================
  // 1. Constants, Domain Tags, and Profile Validation
  // ===============================================================================================

  val StoragePeriod: Int                 = 1051200
  val HdSaltBytes: Int                   = 32
  val DefaultMaxParetoGrindAttempts: Int = 1 << 27

  val DomainW1ShotCW8: Array[Byte]  = ascii("ergo-shrincs-w1shotc-w8/v1/mainnet")
  val DomainW1ShotCW4: Array[Byte]  = ascii("ergo-shrincs-w1shotc-w4/v1/mainnet")
  val DomainW1ShotCW32: Array[Byte] = ascii("ergo-shrincs-w1shotc-w32/v1/mainnet")

  val ZjDomainJ3: Array[Byte]     = ascii("ergo-pq-zerojoin-j3/v1/mainnet")
  val CarrierTailHdr: Array[Byte] = Array(0.toByte, 1.toByte, 14.toByte, 32.toByte) // 0x00 0x01 0x0e 0x20

  /** Supported `(w, len1)` Winternitz geometry pairs at `n = 16` (`>= 128` digest bits). */
  val SupportedWinternitzGeometries: Set[(Int, Int)] = Set(
    (4, 64),
    (8, 43),
    (16, 32),
    (32, 26)
  )

  /** Supported `(w, len1) -> allowed targetSum S` profiles for WOTS+C signing and compilation. */
  val SupportedParetoTargets: Map[(Int, Int), Set[Int]] = Map(
    (4, 64)  -> Set(128),
    (8, 43)  -> Set(205),
    (16, 32) -> Set(240, 280, 300, 320, 344, 352),
    (32, 26) -> Set(570)
  )

  def validateWinternitzGeometry(w: Int, len1: Int): Unit = {
    require(
      SupportedWinternitzGeometries.contains((w, len1)),
      s"unsupported Winternitz geometry (w=$w, len1=$len1); expected one of (4,64), (8,43), (16,32), (32,26)"
    )
  }

  def validateParetoProfile(w: Int, len1: Int, targetSum: Int): Unit = {
    validateWinternitzGeometry(w, len1)
    val allowed = SupportedParetoTargets((w, len1))
    require(
      allowed.contains(targetSum),
      s"unsupported WOTS+C targetSum $targetSum for (w=$w, len1=$len1); expected one of ${allowed.toSeq.sorted.mkString(", ")}"
    )
  }

  private def coll(a: Array[Byte]): CAnyValue[_] = CAnyValue(a.toColl)

  private def spliceBytes(template: Array[Byte], off: Int, replacement: Array[Byte]): Array[Byte] = {
    require(off >= 0 && off + replacement.length <= template.length, s"splice out of bounds: off=$off len=${replacement.length} total=${template.length}")
    val out = template.clone()
    System.arraycopy(replacement, 0, out, off, replacement.length)
    out
  }

  // ===============================================================================================
  // 2. Zero-Copy WOTS+C ErgoScript Verifiers (100% Drop-In Compatible with 528 B Signatures)
  // ===============================================================================================

  /** Pre-folded `spendDigest` block using `domPre = domain || 0x00` to avoid runtime prefix concatenation. */
  def spendDigestFast(indent: String, outVar: String = "spendDigest"): String = Seq(
    "val domainInit = blake2b256(domPre ++ SELF.id ++ SELF.propositionBytes ++ INPUTS.size.toBytes ++ CONTEXT.dataInputs.size.toBytes ++ OUTPUTS.size.toBytes)",
    "val inputsDig  = INPUTS.fold(domainInit, { (acc: Coll[Byte], bx: Box) => blake2b256(acc ++ bx.id) })",
    "val dataDig    = CONTEXT.dataInputs.fold(inputsDig, { (acc: Coll[Byte], bx: Box) => blake2b256(acc ++ bx.id) })",
    s"val $outVar    = OUTPUTS.fold(dataDig, { (acc: Coll[Byte], bx: Box) => blake2b256(acc ++ bx.bytesWithoutRef) })"
  ).map(indent + _).mkString("\n")

  /**
    * Unified zero-copy `W_1shot-C` (`w = 16`, `n = 16`, `528 B` Blake2b-256 WOTS+C) verifier:
    *   - Linear `digest.slice(0, 16).flatMap` -> `allDigits` fixes single-use `ValDef` hoisting
    *     and eliminates quadratic `++` copies during digit extraction.
    *   - Fast digit-sum check on `allDigits` preserves low-cost rejection (`< 2,000` block cost
    *     units) on malformed signatures before any WOTS chain hashing.
    *   - Linear `idx32.flatMap` -> `wotsPkParts` eliminates quadratic `pAcc ++ endC` accumulation.
    *   - `533 B` standalone AST (`1,304 B` P2MR wire), `591 B` inline P2S tree (`729 B` wire).
    *
    * **Signer address-reuse warning:** Because `spendDigest` binds `SELF.id`, any second deposit
    * sent to an already-used `W_1shot-C` P2MR address MUST be spent via Leaf 1 (`SLH-DSA-SHA2-128s`),
    * never twice via Leaf 0. Direct Inline P2S has no Leaf 1 fallback and MUST never reuse addresses.
    */
  val Opt3_ZeroCopyWinnerScript: String =
    s"""{
       |  val sigOpt = getVar[Coll[Byte]](1)
       |  if (sigOpt.isDefined && sigOpt.get.size == 528) {
       |    val sig   = sigOpt.get
       |    val rStar = sig.slice(0, 16)
       |${spendDigestFast("    ", "spendDigest")}
       |    val digest    = blake2b256(rStar ++ wotsPk ++ spendDigest)
       |    val allDigits = digest.slice(0, 16).flatMap({ (b: Byte) =>
       |      val u = b.toInt.bitwiseAnd(255)
       |      Coll(u.shiftRight(4), u.bitwiseAnd(15))
       |    })
       |    val digSum = allDigits.fold(0, { (a: Int, d: Int) => a + d })
       |    if (digSum == targetSum) {
       |      val wotsPkParts = idx32.flatMap({ (cIdx: Int) =>
       |        val d       = allDigits(cIdx)
       |        val sOff    = 16 + cIdx * 16
       |        val cPrefix = whPreC ++ cIdx.toBytes
       |        val sigC    = sig.slice(sOff, sOff + cPrefix.size - 9)
       |        stepBe4.slice(d, 15).fold(sigC, { (x: Coll[Byte], sb: Coll[Byte]) =>
       |          blake2b256(cPrefix ++ sb ++ x).slice(0, 16)
       |        })
       |      })
       |      val wotsPkOut = blake2b256(pkPreC ++ wotsPkParts).slice(0, 16)
       |      sigmaProp(wotsPkOut == pkRootC)
       |    } else { sigmaProp(false) }
       |  } else { sigmaProp(false) }
       |}""".stripMargin

  /**
    * Ultra-compact AST variant of [[Opt3_ZeroCopyWinnerScript]] (`464 B` AST / `520 B` inline tree,
    * `1,235 B` P2MR wire): replaces the `80 B` `stepBe4` constant table with `idx32.slice(d, 15)`
    * and `s.toBytes`.
    */
  val Opt3b_ZeroCopyCompactAstScript: String =
    s"""{
       |  val sigOpt = getVar[Coll[Byte]](1)
       |  if (sigOpt.isDefined && sigOpt.get.size == 528) {
       |    val sig   = sigOpt.get
       |    val rStar = sig.slice(0, 16)
       |${spendDigestFast("    ", "spendDigest")}
       |    val digest    = blake2b256(rStar ++ wotsPk ++ spendDigest)
       |    val allDigits = digest.slice(0, 16).flatMap({ (b: Byte) =>
       |      val u = b.toInt.bitwiseAnd(255)
       |      Coll(u.shiftRight(4), u.bitwiseAnd(15))
       |    })
       |    val digSum = allDigits.fold(0, { (a: Int, d: Int) => a + d })
       |    if (digSum == targetSum) {
       |      val wotsPkParts = idx32.flatMap({ (cIdx: Int) =>
       |        val d       = allDigits(cIdx)
       |        val sOff    = 16 + cIdx * 16
       |        val cPrefix = whPreC ++ cIdx.toBytes
       |        val sigC    = sig.slice(sOff, sOff + cPrefix.size - 9)
       |        idx32.slice(d, 15).fold(sigC, { (x: Coll[Byte], s: Int) =>
       |          blake2b256(cPrefix ++ s.toBytes ++ x).slice(0, 16)
       |        })
       |      })
       |      val wotsPkOut = blake2b256(pkPreC ++ wotsPkParts).slice(0, 16)
       |      sigmaProp(wotsPkOut == pkRootC)
       |    } else { sigmaProp(false) }
       |  } else { sigmaProp(false) }
       |}""".stripMargin

  /**
    * Drop-in zero-copy rewrite of `W_Kshot-C` (`h = 10`, `1,024` spends, Blake2b-256 `528 B` WOTS+C
    * + `160 B` Merkle auth path + `4 B` `leafIdx`): `736 B` AST (`1,674 B` P2MR wire), `834 B`
    * inline P2S tree. 100% compatible with existing `FullXmssTree` signatures.
    */
  val WKShotCZeroCopyScript: String =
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
       |    val digest    = blake2b256(rStar ++ xmssPk ++ spendDigest)
       |    val allDigits = digest.slice(0, 16).flatMap({ (b: Byte) =>
       |      val u = b.toInt.bitwiseAnd(255)
       |      Coll(u.shiftRight(4), u.bitwiseAnd(15))
       |    })
       |    val digSum   = allDigits.fold(0, { (a: Int, d: Int) => a + d })
       |    val leafB    = leafIdx.toBytes
       |    val whPrefix = pkSeed ++ Coll(0.toByte) ++ leafB
       |    if (digSum == targetSum && whPrefix.size == 21) {
       |      val wotsPkParts = idx32.flatMap({ (cIdx: Int) =>
       |        val d       = allDigits(cIdx)
       |        val sOff    = 16 + cIdx * 16
       |        val cPrefix = whPrefix ++ cIdx.toBytes
       |        val sigC    = sig.slice(sOff, sOff + cPrefix.size - 9)
       |        stepBe4.slice(d, 15).fold(sigC, { (x: Coll[Byte], sb: Coll[Byte]) =>
       |          blake2b256(cPrefix ++ sb ++ x).slice(0, 16)
       |        })
       |      })
       |      val wotsPk   = blake2b256(pkSeed ++ Coll(1.toByte) ++ leafB ++ wotsPkParts).slice(0, 16)
       |      val xtPrefix = pkSeed ++ Coll(2.toByte)
       |      val xmssRes  = idx16.slice(0, xtPrefix.size - 7).fold((wotsPk, leafIdx), { (xSt: (Coll[Byte], Int), k: Int) =>
       |        val nCur    = xSt._1
       |        val lCur    = xSt._2
       |        val aOff    = k * 16
       |        val auth    = path.slice(aOff, aOff + 16)
       |        val nextIdx = lCur / 2
       |        val pair    = if ((lCur % 2) == 0) nCur ++ auth else auth ++ nCur
       |        val nextN   = blake2b256(xtPrefix ++ (k + 1).toBytes ++ nextIdx.toBytes ++ pair).slice(0, 16)
       |        (nextN, nextIdx)
       |      })
       |      sigmaProp(xmssRes._1 == pkRoot)
       |    } else { sigmaProp(false) }
       |  } else { sigmaProp(false) }
       |}""".stripMargin

  /**
    * Drop-in zero-copy rewrite of `6-of-10` Per-Guard `R4` Leaf 0 (`h = 16`, Blake2b-256 `528 B`
    * `WOTS+C`, `1,189 B` AST, `7,012 B` P2MR wire). Preserves exact per-guard monotonic `R4`
    * progress (`inR4(g) < outR4(g) <= inR4(g) + 256` for signing guards, `outR4(h) == inR4(h)`
    * for non-signing guards) and pairs with [[ZeroForkShrincsVaults.multisig6of10Leaf1SlhRecoveryAst]]
    * (`outPk != inPk || ov >= iv` per-guard WOTS non-reuse rule).
    */
  val Multisig6of10ZeroCopyLeaf0Script: String =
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
       |          val guardPk = inR5.slice(pkOff, pkOff + 32)
       |          val pkSeed  = guardPk.slice(0, 16)
       |          val pkRoot  = guardPk.slice(16, 32)
       |          if (sig.size == 528 && path.size == 256 && leafB.size == 4) {
       |            val rStar     = sig.slice(0, 16)
       |            val digest    = blake2b256(rStar ++ guardPk ++ spendDigest)
       |            val allDigits = digest.slice(0, 16).flatMap({ (b: Byte) =>
       |              val u = b.toInt.bitwiseAnd(255)
       |              Coll(u.shiftRight(4), u.bitwiseAnd(15))
       |            })
       |            val digSum   = allDigits.fold(0, { (a: Int, d: Int) => a + d })
       |            val whPrefix = pkSeed ++ Coll(0.toByte) ++ leafB
       |            if (digSum == targetSum && whPrefix.size == 21) {
       |              val wotsPkParts = idx32.flatMap({ (cIdx: Int) =>
       |                val d       = allDigits(cIdx)
       |                val sOff    = 16 + cIdx * 16
       |                val cPrefix = whPrefix ++ cIdx.toBytes
       |                val sigC    = sig.slice(sOff, sOff + cPrefix.size - 9)
       |                stepBe4.slice(d, 15).fold(sigC, { (x: Coll[Byte], sb: Coll[Byte]) =>
       |                  blake2b256(cPrefix ++ sb ++ x).slice(0, 16)
       |                })
       |              })
       |              val wotsPk   = blake2b256(pkSeed ++ Coll(1.toByte) ++ leafB ++ wotsPkParts).slice(0, 16)
       |              val xtPrefix = pkSeed ++ Coll(2.toByte)
       |              val xmssRes  = idx16.slice(0, xtPrefix.size - 1).fold((wotsPk, usedIdx), { (xSt: (Coll[Byte], Int), k: Int) =>
       |                val nCur    = xSt._1
       |                val lCur    = xSt._2
       |                val aOff    = k * 16
       |                val auth    = path.slice(aOff, aOff + 16)
       |                val nextIdx = lCur / 2
       |                val pair    = if ((lCur % 2) == 0) nCur ++ auth else auth ++ nCur
       |                val nextN   = blake2b256(xtPrefix ++ (k + 1).toBytes ++ nextIdx.toBytes ++ pair).slice(0, 16)
       |                (nextN, nextIdx)
       |              })
       |              xmssRes._1 == pkRoot
       |            } else { false }
       |          } else { false }
       |        }))
       |      } else { sigmaProp(false) }
       |    } else { sigmaProp(false) }
       |  } else { sigmaProp(false) }
       |}""".stripMargin

  def w1ShotCZeroCopyEnv(
      pkBytes: Array[Byte],
      targetSum: Int = DefaultTargetSum,
      domain: Array[Byte] = DomainW1ShotC
  ): ScriptEnv = {
    require(pkBytes.length == 32, s"wotsPk must be 32 bytes, got ${pkBytes.length}")
    validateParetoProfile(16, 32, targetSum)
    val pkSeed = slice(pkBytes, 0, 16)
    val pkRoot = slice(pkBytes, 16, 16)
    BaseEnv ++ Map(
      "wotsPk"         -> coll(pkBytes),
      "vaultDomainTag" -> coll(domain),
      "domPre"         -> coll(domain ++ Array(0.toByte)),
      "pkRootC"        -> coll(pkRoot),
      "whPreC"         -> coll(pkSeed ++ Array(TypeWotsHash) ++ new Array[Byte](4)),
      "pkPreC"         -> coll(pkSeed ++ Array(TypeWotsPk) ++ new Array[Byte](4)),
      "targetSum"      -> CAnyValue(targetSum)
    )
  }

  def w1ShotCZeroCopyLeafAst(
      pkBytes: Array[Byte],
      targetSum: Int = DefaultTargetSum,
      domain: Array[Byte] = DomainW1ShotC
  ): Array[Byte] =
    compileStandalone(Opt3_ZeroCopyWinnerScript, w1ShotCZeroCopyEnv(pkBytes, targetSum, domain))

  def w1ShotCZeroCopyInlineTree(
      pkBytes: Array[Byte],
      targetSum: Int = DefaultTargetSum,
      domain: Array[Byte] = DomainW1ShotC
  ): (ErgoTree, Array[Byte]) =
    compileV6(Opt3_ZeroCopyWinnerScript, w1ShotCZeroCopyEnv(pkBytes, targetSum, domain))

  def w1ShotCZeroCopyCompactLeafAst(
      pkBytes: Array[Byte],
      targetSum: Int = DefaultTargetSum,
      domain: Array[Byte] = DomainW1ShotC
  ): Array[Byte] =
    compileStandalone(Opt3b_ZeroCopyCompactAstScript, w1ShotCZeroCopyEnv(pkBytes, targetSum, domain))

  def w1ShotCZeroCopyCompactInlineTree(
      pkBytes: Array[Byte],
      targetSum: Int = DefaultTargetSum,
      domain: Array[Byte] = DomainW1ShotC
  ): (ErgoTree, Array[Byte]) =
    compileV6(Opt3b_ZeroCopyCompactAstScript, w1ShotCZeroCopyEnv(pkBytes, targetSum, domain))

  def wkShotCZeroCopyLeafAst(
      pkBytes: Array[Byte],
      targetSum: Int = DefaultTargetSum,
      domain: Array[Byte] = DomainWKShot
  ): Array[Byte] =
    compileStandalone(WKShotCZeroCopyScript, wkShotCEnv(pkBytes, targetSum, domain))

  def wkShotCZeroCopyInlineTree(
      pkBytes: Array[Byte],
      targetSum: Int = DefaultTargetSum,
      domain: Array[Byte] = DomainWKShot
  ): (ErgoTree, Array[Byte]) =
    compileV6(WKShotCZeroCopyScript, wkShotCEnv(pkBytes, targetSum, domain))

  def multisig6of10ZeroCopyLeaf0Ast(
      singletonNftId: Array[Byte],
      targetSum: Int = DefaultTargetSum,
      domain: Array[Byte] = DomainMultisig
  ): Array[Byte] = {
    require(singletonNftId.length == 32, s"singletonNftId must be 32 bytes, got ${singletonNftId.length}")
    require(
      SupportedTargetSums.contains(targetSum),
      s"unsupported WOTS+C targetSum $targetSum; expected one of ${SupportedTargetSums.mkString(", ")}"
    )
    val env = BaseEnv ++ Map(
      "singletonNftId" -> coll(singletonNftId),
      "vaultDomainTag" -> coll(domain),
      "targetSum"      -> CAnyValue(targetSum)
    )
    compileStandalone(Multisig6of10ZeroCopyLeaf0Script, env)
  }

  /**
    * Builds the `138 B` 2-leaf P2MR `6-of-10` singleton multisig combining:
    *   - Leaf 0: Zero-copy `h = 16` per-guard `R4: Coll[Int]` `528 B` Blake2b `WOTS+C` fast path.
    *   - Leaf 1: Hardened `6-of-10` Variant C `SLH-DSA-SHA2-128s` recovery/rotation leaf enforcing
    *     `outPk != inPk || ov >= iv` per guard.
    */
  def buildMultisig6of10ZeroCopyP2mr(
      singletonNftId: Array[Byte],
      targetSum: Int = DefaultTargetSum,
      leaf0Domain: Array[Byte] = DomainMultisig,
      leaf1Domain: Array[Byte] = DomainMultisigRecovery
  ): P2mr2LeafVault = {
    val l0Ast = multisig6of10ZeroCopyLeaf0Ast(singletonNftId, targetSum, leaf0Domain)
    val l1Ast = multisig6of10Leaf1SlhRecoveryAst(singletonNftId, leaf1Domain)
    buildP2mr2LeafVault(l0Ast, l1Ast)
  }

  // ===============================================================================================
  // 3. Full Winternitz (w, len1, S) Pareto Family at Full n = 16 (NIST Category 1)
  // ===============================================================================================

  final case class ParetoSpec(
      key: String,
      label: String,
      w: Int,
      len1: Int,
      targetSum: Int,
      domain: Array[Byte]
  ) {
    validateParetoProfile(w, len1, targetSum)
    val log2W: Int     = w match {
      case 4  => 2
      case 8  => 3
      case 16 => 4
      case 32 => 5
      case _  => throw new IllegalArgumentException(s"unsupported w=$w")
    }
    val maxStep: Int   = w - 1
    val totalBits: Int = len1 * log2W
    val maxSum: Int    = len1 * maxStep
    val hashes: Int    = maxSum - targetSum
    val sigBytes: Int  = N + len1 * N
    require(totalBits >= 128, s"$key covers only $totalBits bits (< 128)")
    require(hashes >= 0 && targetSum > 0 && targetSum < maxSum)
  }

  val ParetoW16_S320: ParetoSpec =
    ParetoSpec("w16_320", "Zero-Copy WOTS+C (w=16, S=320)", 16, 32, 320, DomainW1ShotC)
  val ParetoW16_S344: ParetoSpec =
    ParetoSpec("w16_344", "Zero-Copy WOTS+C (w=16, S=344)", 16, 32, 344, DomainW1ShotC)
  val ParetoW16_S352: ParetoSpec =
    ParetoSpec("w16_352", "Zero-Copy WOTS+C (w=16, S=352)", 16, 32, 352, DomainW1ShotC)
  val ParetoW8_S205: ParetoSpec =
    ParetoSpec("w8_205", "Zero-Copy WOTS+C (w=8, S=205, 129b)", 8, 43, 205, DomainW1ShotCW8)
  val ParetoW4_S128: ParetoSpec =
    ParetoSpec("w4_128", "Zero-Copy WOTS+C (w=4, S=128, 128b)", 4, 64, 128, DomainW1ShotCW4)
  val ParetoW32_S570: ParetoSpec =
    ParetoSpec("w32_570", "Zero-Copy WOTS+C (w=32, S=570, 130b)", 32, 26, 570, DomainW1ShotCW32)

  val AllParetoSpecs: Seq[ParetoSpec] = Seq(
    ParetoW16_S320,
    ParetoW16_S344,
    ParetoW16_S352,
    ParetoW8_S205,
    ParetoW4_S128,
    ParetoW32_S570
  )

  /** Exact BigInt DP count of `len1` uniform base-`w` digits summing to `targetSum`. */
  def exactDpCount(w: Int, len1: Int, targetSum: Int): BigInt = {
    validateWinternitzGeometry(w, len1)
    val maxS = len1 * (w - 1)
    require(targetSum >= 0 && targetSum <= maxS, s"targetSum $targetSum out of [0, $maxS]")
    var dp = Array.fill[BigInt](maxS + 1)(BigInt(0))
    dp(0) = BigInt(1)
    var k = 0
    while (k < len1) {
      val next = Array.fill[BigInt](maxS + 1)(BigInt(0))
      var s = 0
      while (s <= k * (w - 1)) {
        val v = dp(s)
        if (v > 0) {
          var d = 0
          while (d < w) {
            next(s + d) += v
            d += 1
          }
        }
        s += 1
      }
      dp = next
      k += 1
    }
    dp(targetSum)
  }

  /** Exact BigInt DP expected grinding trials `1 / P(sum of len1 uniform digits in [0, w-1] == targetSum)`. */
  def exactDpExpectedTrials(w: Int, len1: Int, targetSum: Int): Double = {
    val cnt = exactDpCount(w, len1, targetSum)
    require(cnt > 0, s"unreachable targetSum=$targetSum for w=$w len1=$len1")
    val total = BigInt(w).pow(len1)
    (BigDecimal(total) / BigDecimal(cnt)).toDouble
  }

  def extractDigits(w: Int, len1: Int, digest: Array[Byte]): Array[Int] = {
    validateWinternitzGeometry(w, len1)
    require(digest.length >= 18, s"digest must be at least 18 bytes, got ${digest.length}")
    val bits = w match {
      case 4  => 2
      case 8  => 3
      case 16 => 4
      case 32 => 5
      case _  => throw new IllegalArgumentException(s"unsupported w=$w")
    }
    val mask = w - 1
    val out  = new Array[Int](len1)
    var i    = 0
    while (i < len1) {
      val bp  = i * bits
      val bi  = bp >>> 3
      val sh  = bp & 7
      val w16 = ((digest(bi) & 0xff) << 8) | (digest(bi + 1) & 0xff)
      out(i) = (w16 >>> (16 - bits - sh)) & mask
      i += 1
    }
    out
  }

  final case class GeneralWotsCKey(w: Int, len1: Int, pkSeed: Array[Byte], skSeed: Array[Byte], pkRoot: Array[Byte]) {
    validateWinternitzGeometry(w, len1)
    require(pkSeed.length == N && skSeed.length == N && pkRoot.length == N)
    val pkBytes: Array[Byte] = pkSeed ++ pkRoot
  }

  final case class GeneralWotsCSig(
      bytes: Array[Byte],
      rStar: Array[Byte],
      ctr: Int,
      trials: Int,
      digits: Array[Int],
      verifierSteps: Int
  )

  def keygenGeneralWotsC(w: Int, len1: Int, label: String): GeneralWotsCKey = {
    validateWinternitzGeometry(w, len1)
    val pkSeed = detBytes(s"$label/w$w/pkSeed", N)
    val skSeed = detBytes(s"$label/w$w/skSeed", N)
    val maxS   = w - 1
    val ends   = new Array[Byte](len1 * N)
    var c      = 0
    while (c < len1) {
      val sk = wotsSkElem(Blake2bFamily, pkSeed, skSeed, 0, c)
      val ep = chainWalk(Blake2bFamily, pkSeed, 0, c, 0, maxS, sk)
      System.arraycopy(ep, 0, ends, c * N, N)
      c += 1
    }
    val pkRoot = wotsPkCompress(Blake2bFamily, pkSeed, 0, ends)
    GeneralWotsCKey(w, len1, pkSeed, skSeed, pkRoot)
  }

  private val grindB2bTl = new ThreadLocal[Blake2bDigest] {
    override def initialValue(): Blake2bDigest = new Blake2bDigest(256)
  }

  /**
    * Bounded general Winternitz `WOTS+C` counter grinder (`w in {4, 8, 16, 32}`, `n = 16`).
    * Enforces supported `(w, len1, targetSum)` profiles and `maxAttempts > 0`, throwing
    * `IllegalArgumentException` on invalid inputs and `IllegalStateException` on exhaustion.
    */
  def grindGeneralWotsC(
      w: Int,
      len1: Int,
      targetSum: Int,
      pkSeed: Array[Byte],
      pkRoot: Array[Byte],
      spendDig: Array[Byte],
      r0: Array[Byte],
      maxAttempts: Int = DefaultMaxParetoGrindAttempts
  ): (Int, Array[Byte], Array[Int]) = {
    validateParetoProfile(w, len1, targetSum)
    require(maxAttempts > 0, s"maxAttempts must be positive, got $maxAttempts")
    require(r0.length == N && pkSeed.length == N && pkRoot.length == N && spendDig.length == 32, "bad grinding input lengths")
    val buf = new Array[Byte](80)
    System.arraycopy(r0, 0, buf, 0, 16)
    System.arraycopy(pkSeed, 0, buf, 16, 16)
    System.arraycopy(pkRoot, 0, buf, 32, 16)
    System.arraycopy(spendDig, 0, buf, 48, 32)
    val b12   = r0(12)
    val b13   = r0(13)
    val b14   = r0(14)
    val b15   = r0(15)
    val b     = grindB2bTl.get()
    val out32 = new Array[Byte](32)
    var ctr   = 0
    while (ctr < maxAttempts) {
      buf(12) = (b12 ^ ((ctr >>> 24) & 0xff)).toByte
      buf(13) = (b13 ^ ((ctr >>> 16) & 0xff)).toByte
      buf(14) = (b14 ^ ((ctr >>> 8) & 0xff)).toByte
      buf(15) = (b15 ^ (ctr & 0xff)).toByte
      b.reset()
      b.update(buf, 0, 80)
      b.doFinal(out32, 0)
      var sum = 0
      w match {
        case 16 =>
          var i = 0
          while (i < 16) {
            val u = out32(i) & 0xff
            sum += (u >>> 4) + (u & 0x0f)
            i += 1
          }
        case 4 =>
          var i = 0
          while (i < 16) {
            val u = out32(i) & 0xff
            sum += (u >>> 6) + ((u >>> 4) & 3) + ((u >>> 2) & 3) + (u & 3)
            i += 1
          }
        case 8 =>
          var g = 0
          while (g < 5) {
            val off = g * 3
            val v   = ((out32(off) & 0xff) << 16) | ((out32(off + 1) & 0xff) << 8) | (out32(off + 2) & 0xff)
            sum += ((v >>> 21) & 7) + ((v >>> 18) & 7) + ((v >>> 15) & 7) + ((v >>> 12) & 7) +
              ((v >>> 9) & 7) + ((v >>> 6) & 7) + ((v >>> 3) & 7) + (v & 7)
            g += 1
          }
          val vt = ((out32(15) & 0xff) << 1) | ((out32(16) & 0xff) >>> 7)
          sum += ((vt >>> 6) & 7) + ((vt >>> 3) & 7) + (vt & 7)
        case 32 =>
          var g = 0
          while (g < 3) {
            val off = g * 5
            val v   = ((out32(off) & 0xffL) << 32) | ((out32(off + 1) & 0xffL) << 24) |
              ((out32(off + 2) & 0xffL) << 16) | ((out32(off + 3) & 0xffL) << 8) | (out32(off + 4) & 0xffL)
            sum += (((v >>> 35) & 31L) + ((v >>> 30) & 31L) + ((v >>> 25) & 31L) + ((v >>> 20) & 31L) +
              ((v >>> 15) & 31L) + ((v >>> 10) & 31L) + ((v >>> 5) & 31L) + (v & 31L)).toInt
            g += 1
          }
          val vt = ((out32(15) & 0xff) << 2) | ((out32(16) & 0xff) >>> 6)
          sum += ((vt >>> 5) & 31) + (vt & 31)
        case other =>
          throw new IllegalArgumentException(s"unsupported w=$other")
      }
      if (sum == targetSum) {
        return (ctr, Arrays.copyOfRange(buf, 0, 16), extractDigits(w, len1, out32))
      }
      ctr += 1
    }
    throw new IllegalStateException(
      s"grindGeneralWotsC exhausted maxAttempts=$maxAttempts for w=$w len1=$len1 S=$targetSum"
    )
  }

  def signGeneralWotsC(
      spec: ParetoSpec,
      key: GeneralWotsCKey,
      spendDig: Array[Byte],
      r0: Array[Byte],
      maxAttempts: Int = DefaultMaxParetoGrindAttempts
  ): GeneralWotsCSig = {
    require(key.w == spec.w && key.len1 == spec.len1, s"key geometry (${key.w},${key.len1}) != spec (${spec.w},${spec.len1})")
    val (ctr, rStar, digits) =
      grindGeneralWotsC(spec.w, spec.len1, spec.targetSum, key.pkSeed, key.pkRoot, spendDig, r0, maxAttempts)
    val sig = new Array[Byte](spec.sigBytes)
    System.arraycopy(rStar, 0, sig, 0, N)
    var vSteps = 0
    var c      = 0
    while (c < spec.len1) {
      val sk = wotsSkElem(Blake2bFamily, key.pkSeed, key.skSeed, 0, c)
      val sc = chainWalk(Blake2bFamily, key.pkSeed, 0, c, 0, digits(c), sk)
      System.arraycopy(sc, 0, sig, N + c * N, N)
      vSteps += (spec.maxStep - digits(c))
      c += 1
    }
    require(vSteps == spec.hashes, s"verifier steps $vSteps != expected ${spec.hashes}")
    GeneralWotsCSig(sig, rStar, ctr, ctr + 1, digits, vSteps)
  }

  /** Zero-copy `w = 8` (`len1 = 43`, `129` bits, `704 B` sig, `S = 205`, `96` hashes). */
  val W8_ZeroCopyScript: String =
    s"""{
       |  val sigOpt = getVar[Coll[Byte]](1)
       |  if (sigOpt.isDefined && sigOpt.get.size == 704) {
       |    val sig   = sigOpt.get
       |    val rStar = sig.slice(0, 16)
       |${spendDigestFast("    ", "spendDigest")}
       |    val digest = blake2b256(rStar ++ wotsPk ++ spendDigest)
       |    val d40    = idx5.flatMap({ (g: Int) =>
       |      val off = g * 3
       |      val v   = digest(off).toInt.bitwiseAnd(255) * 65536 +
       |                digest(off + 1).toInt.bitwiseAnd(255) * 256 +
       |                digest(off + 2).toInt.bitwiseAnd(255)
       |      Coll(
       |        v.shiftRight(21).bitwiseAnd(7), v.shiftRight(18).bitwiseAnd(7),
       |        v.shiftRight(15).bitwiseAnd(7), v.shiftRight(12).bitwiseAnd(7),
       |        v.shiftRight(9).bitwiseAnd(7),  v.shiftRight(6).bitwiseAnd(7),
       |        v.shiftRight(3).bitwiseAnd(7),  v.bitwiseAnd(7)
       |      )
       |    })
       |    val vTail     = digest(15).toInt.bitwiseAnd(255) * 2 + digest(16).toInt.bitwiseAnd(255).shiftRight(7)
       |    val allDigits = d40 ++ Coll(vTail.shiftRight(6).bitwiseAnd(7), vTail.shiftRight(3).bitwiseAnd(7), vTail.bitwiseAnd(7))
       |    val digSum    = allDigits.fold(0, { (a: Int, d: Int) => a + d })
       |    if (digSum == targetSum) {
       |      val wotsPkParts = idxLen.flatMap({ (cIdx: Int) =>
       |        val d       = allDigits(cIdx)
       |        val sOff    = 16 + cIdx * 16
       |        val cPrefix = whPreC ++ cIdx.toBytes
       |        val sigC    = sig.slice(sOff, sOff + cPrefix.size - 9)
       |        stepBe4.slice(d, 7).fold(sigC, { (x: Coll[Byte], sb: Coll[Byte]) =>
       |          blake2b256(cPrefix ++ sb ++ x).slice(0, 16)
       |        })
       |      })
       |      val wotsPkOut = blake2b256(pkPreC ++ wotsPkParts).slice(0, 16)
       |      sigmaProp(wotsPkOut == pkRootC)
       |    } else { sigmaProp(false) }
       |  } else { sigmaProp(false) }
       |}""".stripMargin

  /** Zero-copy `w = 4` (`len1 = 64`, `128` bits, `1,040 B` sig, `S = 128`, `64` hashes). */
  val W4_ZeroCopyScript: String =
    s"""{
       |  val sigOpt = getVar[Coll[Byte]](1)
       |  if (sigOpt.isDefined && sigOpt.get.size == 1040) {
       |    val sig   = sigOpt.get
       |    val rStar = sig.slice(0, 16)
       |${spendDigestFast("    ", "spendDigest")}
       |    val digest    = blake2b256(rStar ++ wotsPk ++ spendDigest)
       |    val allDigits = digest.slice(0, 16).flatMap({ (b: Byte) =>
       |      val u = b.toInt.bitwiseAnd(255)
       |      Coll(u.shiftRight(6), u.shiftRight(4).bitwiseAnd(3), u.shiftRight(2).bitwiseAnd(3), u.bitwiseAnd(3))
       |    })
       |    val digSum = allDigits.fold(0, { (a: Int, d: Int) => a + d })
       |    if (digSum == targetSum) {
       |      val wotsPkParts = idxLen.flatMap({ (cIdx: Int) =>
       |        val d       = allDigits(cIdx)
       |        val sOff    = 16 + cIdx * 16
       |        val cPrefix = whPreC ++ cIdx.toBytes
       |        val sigC    = sig.slice(sOff, sOff + cPrefix.size - 9)
       |        stepBe4.slice(d, 3).fold(sigC, { (x: Coll[Byte], sb: Coll[Byte]) =>
       |          blake2b256(cPrefix ++ sb ++ x).slice(0, 16)
       |        })
       |      })
       |      val wotsPkOut = blake2b256(pkPreC ++ wotsPkParts).slice(0, 16)
       |      sigmaProp(wotsPkOut == pkRootC)
       |    } else { sigmaProp(false) }
       |  } else { sigmaProp(false) }
       |}""".stripMargin

  /** Zero-copy `w = 32` (`len1 = 26`, `130` bits, `432 B` sig, `S = 570`, `236` hashes, `633 B` inline wire). */
  val W32_ZeroCopyGrp3Script: String =
    s"""{
       |  val sigOpt = getVar[Coll[Byte]](1)
       |  if (sigOpt.isDefined && sigOpt.get.size == 432) {
       |    val sig   = sigOpt.get
       |    val rStar = sig.slice(0, 16)
       |${spendDigestFast("    ", "spendDigest")}
       |    val digest = blake2b256(rStar ++ wotsPk ++ spendDigest)
       |    val d24    = idx3.flatMap({ (g: Int) =>
       |      val off = g * 5
       |      val v   = byteArrayToLong(z3 ++ digest.slice(off, off + 5))
       |      Coll(
       |        v.shiftRight(35).bitwiseAnd(31L).toInt, v.shiftRight(30).bitwiseAnd(31L).toInt,
       |        v.shiftRight(25).bitwiseAnd(31L).toInt, v.shiftRight(20).bitwiseAnd(31L).toInt,
       |        v.shiftRight(15).bitwiseAnd(31L).toInt, v.shiftRight(10).bitwiseAnd(31L).toInt,
       |        v.shiftRight(5).bitwiseAnd(31L).toInt,  v.bitwiseAnd(31L).toInt
       |      )
       |    })
       |    val vTail     = digest(15).toInt.bitwiseAnd(255) * 4 + digest(16).toInt.bitwiseAnd(255).shiftRight(6)
       |    val allDigits = d24 ++ Coll(vTail.shiftRight(5).bitwiseAnd(31), vTail.bitwiseAnd(31))
       |    val digSum    = allDigits.fold(0, { (a: Int, d: Int) => a + d })
       |    if (digSum == targetSum) {
       |      val wotsPkParts = idxLen.flatMap({ (cIdx: Int) =>
       |        val d       = allDigits(cIdx)
       |        val sOff    = 16 + cIdx * 16
       |        val cPrefix = whPreC ++ cIdx.toBytes
       |        val sigC    = sig.slice(sOff, sOff + cPrefix.size - 9)
       |        idxStep.slice(d, 31).fold(sigC, { (x: Coll[Byte], s: Int) =>
       |          blake2b256(cPrefix ++ s.toBytes ++ x).slice(0, 16)
       |        })
       |      })
       |      val wotsPkOut = blake2b256(pkPreC ++ wotsPkParts).slice(0, 16)
       |      sigmaProp(wotsPkOut == pkRootC)
       |    } else { sigmaProp(false) }
       |  } else { sigmaProp(false) }
       |}""".stripMargin

  /** Ultra-compact P2MR AST twin for `w = 32` (`532 B` AST / `1,207 B` P2MR wire). */
  val W32_CompactAstScript: String =
    s"""{
       |  val sigOpt = getVar[Coll[Byte]](1)
       |  if (sigOpt.isDefined && sigOpt.get.size == 432) {
       |    val sig   = sigOpt.get
       |    val rStar = sig.slice(0, 16)
       |${spendDigestFast("    ", "spendDigest")}
       |    val digest    = blake2b256(rStar ++ wotsPk ++ spendDigest)
       |    val d17       = digest.slice(0, 17)
       |    val allDigits = idxLen.map({ (i: Int) =>
       |      val bp  = i * 5
       |      val bi  = bp / 8
       |      val w16 = d17(bi).toInt.bitwiseAnd(255) * 256 + d17(bi + 1).toInt.bitwiseAnd(255)
       |      w16.shiftRight(11 - (bp % 8)).bitwiseAnd(31)
       |    })
       |    val digSum = allDigits.fold(0, { (a: Int, d: Int) => a + d })
       |    if (digSum == targetSum) {
       |      val wotsPkParts = idxLen.flatMap({ (cIdx: Int) =>
       |        val d       = allDigits(cIdx)
       |        val sOff    = 16 + cIdx * 16
       |        val cPrefix = whPreC ++ cIdx.toBytes
       |        val sigC    = sig.slice(sOff, sOff + cPrefix.size - 9)
       |        idxStep.slice(d, 31).fold(sigC, { (x: Coll[Byte], s: Int) =>
       |          blake2b256(cPrefix ++ s.toBytes ++ x).slice(0, 16)
       |        })
       |      })
       |      val wotsPkOut = blake2b256(pkPreC ++ wotsPkParts).slice(0, 16)
       |      sigmaProp(wotsPkOut == pkRootC)
       |    } else { sigmaProp(false) }
       |  } else { sigmaProp(false) }
       |}""".stripMargin

  def paretoScript(spec: ParetoSpec): String = spec.w match {
    case 16 => Opt3_ZeroCopyWinnerScript
    case 8  => W8_ZeroCopyScript
    case 4  => W4_ZeroCopyScript
    case 32 => W32_ZeroCopyGrp3Script
    case _  => throw new IllegalArgumentException(s"unsupported w=${spec.w}")
  }

  def paretoEnv(spec: ParetoSpec, key: GeneralWotsCKey): ScriptEnv = {
    require(key.w == spec.w && key.len1 == spec.len1, s"key geometry (${key.w},${key.len1}) != spec (${spec.w},${spec.len1})")
    Map(
      "domPre"    -> coll(spec.domain ++ Array(0.toByte)),
      "wotsPk"    -> coll(key.pkBytes),
      "pkRootC"   -> coll(key.pkRoot),
      "whPreC"    -> coll(key.pkSeed ++ Array(TypeWotsHash) ++ new Array[Byte](4)),
      "pkPreC"    -> coll(key.pkSeed ++ Array(TypeWotsPk) ++ new Array[Byte](4)),
      "targetSum" -> CAnyValue(spec.targetSum),
      "idx32"     -> CAnyValue((0 until 32).toArray[Int].toColl),
      "idxLen"    -> CAnyValue((0 until spec.len1).toArray[Int].toColl),
      "idx5"      -> CAnyValue((0 until 5).toArray[Int].toColl),
      "idx3"      -> CAnyValue((0 until 3).toArray[Int].toColl),
      "z3"        -> coll(new Array[Byte](3)),
      "idxStep"   -> CAnyValue((0 until spec.maxStep).toArray[Int].toColl),
      "stepBe4"   -> CAnyValue(Colls.fromItems((0 until spec.maxStep).map(s => int4(s).toColl): _*))
    )
  }

  def paretoInlineTree(spec: ParetoSpec, key: GeneralWotsCKey): (ErgoTree, Array[Byte]) =
    compileV6(paretoScript(spec), paretoEnv(spec, key))

  def paretoLeafAst(spec: ParetoSpec, key: GeneralWotsCKey): Array[Byte] =
    serializeStandalone(paretoInlineTree(spec, key)._1)

  def w32CompactInlineTree(key: GeneralWotsCKey, spec: ParetoSpec = ParetoW32_S570): (ErgoTree, Array[Byte]) = {
    require(spec.w == 32 && spec.len1 == 26, s"w32Compact requires (w=32, len1=26), got (${spec.w}, ${spec.len1})")
    compileV6(W32_CompactAstScript, paretoEnv(spec, key))
  }

  def w32CompactLeafAst(key: GeneralWotsCKey, spec: ParetoSpec = ParetoW32_S570): Array[Byte] =
    serializeStandalone(w32CompactInlineTree(key, spec)._1)

  // ===============================================================================================
  // 4. Hardened W_v2-C Single-Signature Cross-Address HD Consolidation
  // ===============================================================================================

  /**
    * Hardened Delegated HD Address Box script (`120 B` ErgoTree / `163 B` resting box, `0 B` EC key
    * at rest):
    *   - Unique `32 B` commitment `C_i = blake2b256(salt_i || blake2b256(masterPropBytes))` inlined
    *     per HD address; unlinkable at rest to the Master Anchor or sibling HD addresses.
    *   - Mandatory defensive Leader-age guard `c0 >= 0 && HEIGHT >= c0 && (HEIGHT - c0) < 1051200`
    *     ensures `INPUTS(0)` cannot be spent via expired storage-rent `var(127)` bypass without
    *     running its PQ spend script.
    *   - Spend witness carries only `32 B` `var(0) = salt_i` (`62` block cost units for script
    *     verification, `69 B/in` wire).
    *
    * **Direct `var(127)` storage-rent confiscation notice:** The delegation age guard
    * `(HEIGHT - c0) < 1051200` rejects an expired `INPUTS(0)` Master Anchor while Follower HD
    * scripts execute, blocking delegated sweep bypasses, but does NOT prevent direct `var(127)`
    * storage-rent confiscation of any underfunded box (`value <= storageFeeFactor * serializedBoxBytes`)
    * once its age reaches `>= 1,051,200` blocks. Durable Master Anchor and HD boxes must carry
    * `value >= F*s0 + F*s1 + m*s2` nanoERG (`F = 2,500,000`, `m = minValuePerByte`, on actual
    * successor sizes `s0`, `s1`, `s2` with each intermediate output meeting `m*s1`; see the
    * Maintainer Decision Guide Appendix) or be refreshed well before `1,051,200` blocks.
    */
  val HdDelegatedHardenedScript: String =
    """{
      |  val saltOpt = getVar[Coll[Byte]](0)
      |  val in0     = INPUTS(0)
      |  val c0      = in0.creationInfo._1
      |  sigmaProp(
      |    saltOpt.isDefined &&
      |    saltOpt.get.size == 32 &&
      |    in0.id != SELF.id &&
      |    c0 >= 0 && HEIGHT >= c0 && (HEIGHT - c0) < 1051200 &&
      |    blake2b256(saltOpt.get ++ blake2b256(in0.propositionBytes)) == commitC
      |  )
      |}""".stripMargin

  final case class HdTemplate(name: String, templateBytes: Array[Byte], commitOff: Int) {
    def treeBytes(commitC: Array[Byte]): Array[Byte] = {
      require(commitC.length == 32, s"commitC must be 32 B, got ${commitC.length}")
      spliceBytes(templateBytes, commitOff, commitC)
    }

    def tree(commitC: Array[Byte]): (ErgoTree, Array[Byte]) = {
      val b = treeBytes(commitC)
      val t = parseTree(b)
      require(Arrays.equals(ErgoTreeSerializer.DefaultSerializer.serializeErgoTree(t), b), s"$name roundtrip mismatch")
      (t, b)
    }
  }

  /** Precompiled `120 B` template for [[HdDelegatedHardenedScript]] (`commitOff = 16`), verified against fresh compiles. */
  lazy val hdHardenedTemplate: HdTemplate = {
    val name    = "HD_hardened"
    val probe   = Blake2b256.hash(ascii(s"hd-template-probe-$name"))
    val (_, tb) = compileV6(HdDelegatedHardenedScript, Map("commitC" -> coll(probe)))
    val off     = indexOfUnique(tb, probe)
    val tpl     = HdTemplate(name, tb, off)
    var k       = 1
    while (k <= 5) {
      val c          = Blake2b256.hash(ascii(s"hd-template-check-$name-$k"))
      val (_, fresh) = compileV6(HdDelegatedHardenedScript, Map("commitC" -> coll(c)))
      require(Arrays.equals(fresh, tpl.treeBytes(c)), s"$name splice parity failed at check $k")
      k += 1
    }
    tpl
  }

  /** Unlinkable per-address commitment `C_i = blake2b256(salt_i || blake2b256(masterPropBytes))`. */
  def hdCommitment(salt32: Array[Byte], masterPropBytes: Array[Byte]): Array[Byte] = {
    require(salt32.length == HdSaltBytes, s"salt must be $HdSaltBytes B, got ${salt32.length}")
    require(masterPropBytes.nonEmpty, "masterPropBytes must be non-empty")
    Blake2b256.hash(salt32 ++ Blake2b256.hash(masterPropBytes))
  }

  def hdHardenedTree(commitC: Array[Byte]): (ErgoTree, Array[Byte]) =
    hdHardenedTemplate.tree(commitC)

  def hdHardenedTreeForMaster(salt32: Array[Byte], masterPropBytes: Array[Byte]): (ErgoTree, Array[Byte]) =
    hdHardenedTemplate.tree(hdCommitment(salt32, masterPropBytes))

  /** Builds a `138 B` 2-leaf P2MR Master Anchor (Leaf 0 = Zero-Copy or Baseline `W_1shot-C`, Leaf 1 = SLH-DSA). */
  def buildWv2cMasterVault(
      wotsPkBytes: Array[Byte],
      slhLeafAst: Array[Byte],
      zeroCopy: Boolean = true,
      targetSum: Int = DefaultTargetSum,
      domain: Array[Byte] = DomainW1ShotC
  ): P2mr2LeafVault = {
    val l0Ast =
      if (zeroCopy) w1ShotCZeroCopyLeafAst(wotsPkBytes, targetSum, domain)
      else w1ShotCLeafAst(Blake2bFamily, wotsPkBytes, targetSum, domain)
    buildP2mr2LeafVault(l0Ast, slhLeafAst)
  }

  /** Context extension for a delegated HD box (`var(0) = 32 B salt_i`). */
  def hdInputExt(salt32: Array[Byte]): ContextExtension = {
    require(salt32.length == HdSaltBytes, s"salt must be $HdSaltBytes B, got ${salt32.length}")
    contextExt(0 -> bytesConst(salt32))
  }

  /**
    * Portable Master Anchor context extension carrying `var(7) = d10100` ([[FalsePropDummy]]) on an
    * untaken `executeFromVar(7)` branch for cross-implementation `sigma-rust` parity.
    */
  def masterAnchorUntakenExt(siblingHash: Array[Byte], isRight: Boolean): ContextExtension = {
    require(siblingHash.length == 32, s"siblingHash must be 32 B, got ${siblingHash.length}")
    contextExt(7 -> bytesConst(FalsePropDummy), 8 -> bytesConst(siblingHash), 9 -> boolConst(isRight))
  }

  // ===============================================================================================
  // 5. PQ-ZeroJoin Mode J3 (True O(k) Cryptographically Unlinkable Zero-Fork PQ CoinJoin)
  // ===============================================================================================

  /**
    * Mode J3 inline P2S ErgoScript (`1,137 B` tree, `pkOffset = 40` in segregated constant pool):
    *   - Reads `var(0)` (`596 B` `W_16shot` witness) on every input.
    *   - Leader (`SELF.id == INPUTS(0).id`) computes `H_outputs` once in `O(k)` over
    *     `OUTPUTS.slice(0, lastIdx)` + carrier prefix and locks every byte of the carrier output
    *     via `H_outputs` (enforcing zero carrier tokens, exact `36 B` carrier suffix
    *     `0x00 0x01 0x0e 0x20 || H_outputs`, and `carrier.R4 == H_outputs`).
    *   - Builder convention: canonical `ErgoTreePredef.feeProposition(720)` on the carrier output
    *     and single-variable `var(0)` context extensions are transaction-builder conventions
    *     verified across the generated fixtures; the on-chain script locks the carrier bytes via
    *     `H_outputs` rather than independently requiring `feeProposition` or rejecting unrelated
    *     unread extension keys.
    *   - Follower (`SELF.id != INPUTS(0).id`) verifies template equality outside `[pkOffset, pkOffset + 32)`,
    *     enforces `(HEIGHT - INPUTS(0).creationInfo._1) < 1051200`, and reads `H_outputs` from
    *     `carrier.R4` in strict `O(1)`.
    *   - **Direct `var(127)` storage-rent confiscation notice:** The Leader-age guard
    *     `(HEIGHT - INPUTS(0).creationInfo._1) < 1051200` rejects an expired `INPUTS(0)` Leader
    *     while Follower scripts execute, but does NOT prevent direct `var(127)` storage-rent
    *     confiscation of any underfunded box (`value <= storageFeeFactor * serializedBoxBytes`) at
    *     age `>= 1,051,200` blocks. Durable boxes must carry `value >= F*s0 + F*s1 + m*s2`
    *     nanoERG (`F = 2,500,000`, `m = minValuePerByte`, on actual successor sizes `s0`, `s1`,
    *     `s2` with each intermediate output meeting `m*s1`; see the Maintainer Decision Guide
    *     Appendix) or be refreshed well before `1,051,200` blocks.
    *   - Both verify `W_16shot` over `msgDigest = blake2b256(zjDomain || SELF.id || H_outputs)`.
    */
  val ZeroJoinJ3Script: String =
    s"""{
       |  val dom  = zjDomain
       |  val wOpt = getVar[Coll[Byte]](0)
       |  if (wotsPk.size == 32 && wOpt.isDefined && wOpt.get.size == 596) {
       |    val w       = wOpt.get
       |    val leafIdx = byteArrayToLong(z4 ++ w.slice(592, 596)).toInt
       |    val lastIdx = OUTPUTS.size - 1
       |    val carrier = OUTPUTS(lastIdx)
       |    val r4Opt   = carrier.R4[Coll[Byte]]
       |    val in0     = INPUTS(0)
       |    val hOutsRes: (Boolean, Coll[Byte]) = if (SELF.id == in0.id) {
       |      val cBytes = carrier.bytesWithoutRef
       |      if (carrier.tokens.size == 0 && cBytes.size > 36 && r4Opt.isDefined) {
       |        val prefixH = OUTPUTS.slice(0, lastIdx).fold(
       |          blake2b256(dom ++ OUTPUTS.size.toBytes),
       |          { (acc: Coll[Byte], bx: Box) => blake2b256(acc ++ bx.bytesWithoutRef) }
       |        )
       |        val cut   = cBytes.size - 36
       |        val hOuts = blake2b256(prefixH ++ cBytes.slice(0, cut))
       |        val ok    = cBytes.slice(cut, cBytes.size) == carrierTailHdr ++ hOuts && r4Opt.get == hOuts
       |        (ok, hOuts)
       |      } else {
       |        (false, emptyBytes)
       |      }
       |    } else {
       |      val p0 = in0.propositionBytes
       |      val ps = SELF.propositionBytes
       |      val sameTemplate =
       |        if (p0.size == ps.size) {
       |          p0.slice(0, pkOffset) == ps.slice(0, pkOffset) &&
       |          p0.slice(pkOffset + 32, ps.size) == ps.slice(pkOffset + 32, ps.size)
       |        } else {
       |          false
       |        }
       |      if (sameTemplate && (HEIGHT - in0.creationInfo._1) < 1051200 && r4Opt.isDefined) {
       |        val r4 = r4Opt.get
       |        (r4.size == 32, r4)
       |      } else {
       |        (false, emptyBytes)
       |      }
       |    }
       |    if (hOutsRes._1 && leafIdx >= 0 && leafIdx < 16) {
       |      val sig       = w.slice(0, 528)
       |      val path      = w.slice(528, 592)
       |      val msgDigest = blake2b256(dom ++ SELF.id ++ hOutsRes._2)
       |${w16CoreBlock("      ")}
       |    } else {
       |      sigmaProp(false)
       |    }
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin

  val J3PkPlaceholder: Array[Byte]   = detBytes("zerojoin-j3/pk-placeholder", 32)
  val J3RootPlaceholder: Array[Byte] = detBytes("zerojoin-j3/root-placeholder", 32)

  def j3Env(pk: Array[Byte], pkOffset: Int): ScriptEnv = {
    require(pk.length == 32, s"wotsPk must be 32 B, got ${pk.length}")
    BaseEnv ++ Map(
      "wotsPk"         -> coll(pk),
      "zjDomain"       -> coll(ZjDomainJ3),
      "carrierTailHdr" -> coll(CarrierTailHdr),
      "targetSum"      -> CAnyValue(W16TargetSum),
      "pkOffset"       -> CAnyValue(pkOffset)
    )
  }

  final case class ConstSpan(index: Int, start: Int, end: Int, tpe: String, len: Int)

  final case class ConstantPoolReport(
      headerByte: Byte,
      treeLen: Int,
      constCount: Int,
      constPoolStart: Int,
      constPoolEnd: Int,
      spans: IndexedSeq[ConstSpan],
      wotsPkConstIndex: Int,
      pkOffset: Int
  )

  /**
    * Parses the serialized `ErgoTree` header and segregated constant pool directly from wire bytes
    * to prove that `pkOffset` sits strictly inside `0x0e 0x20 <32 B>` within the segregated constant
    * pool before the AST root.
    */
  def inspectConstantPool(treeBytes: Array[Byte], expectedPkBytes: Array[Byte]): ConstantPoolReport = {
    require(expectedPkBytes.length == 32, s"expectedPkBytes must be 32 B, got ${expectedPkBytes.length}")
    val r      = SigmaSerializer.startReader(treeBytes)
    val header = ErgoTree.HeaderType @@ r.getByte()
    require(ErgoTree.isConstantSegregation(header), s"constant segregation bit not set: 0x${header & 0xff}")
    if (ErgoTree.hasSize(header)) {
      val declaredSize = r.getUInt().toInt
      require(
        r.position + declaredSize == treeBytes.length,
        s"declared ErgoTree size mismatch: pos=${r.position} decl=$declaredSize total=${treeBytes.length}"
      )
    }
    val constCount     = r.getUInt().toInt
    val constPoolStart = r.position
    val spans          = mutable.ArrayBuffer.empty[ConstSpan]
    var wotsIdx        = -1
    var wotsPayloadOff = -1
    var idx            = 0
    while (idx < constCount) {
      val start = r.position
      val c     = ConstantSerializer(TransformingSigmaBuilder).deserialize(r)
      val end   = r.position
      spans += ConstSpan(idx, start, end, c.tpe.toString, end - start)
      if (end - start == 34 && treeBytes(start) == 0x0e.toByte && treeBytes(start + 1) == 0x20.toByte) {
        val payload = Arrays.copyOfRange(treeBytes, start + 2, end)
        if (Arrays.equals(payload, expectedPkBytes)) {
          require(wotsIdx < 0, "wotsPk matched more than one constant")
          wotsIdx = idx
          wotsPayloadOff = start + 2
        }
      }
      idx += 1
    }
    val constPoolEnd = r.position
    require(wotsIdx >= 0, "wotsPk 0x0e 0x20 <32 B> constant not found in segregated constant pool")
    require(wotsPayloadOff + 32 <= constPoolEnd, "wotsPk payload extends past segregated constant pool")
    ConstantPoolReport(header, treeBytes.length, constCount, constPoolStart, constPoolEnd, spans.toIndexedSeq, wotsIdx, wotsPayloadOff)
  }

  private lazy val j3Compiled: (Int, ErgoTree, Array[Byte], ConstantPoolReport) = {
    var guess     = 40
    var converged = false
    var finalTree: ErgoTree    = null
    var finalBytes: Array[Byte] = null
    var iter      = 0
    while (!converged && iter < 8) {
      val (t, b) = compileV6(ZeroJoinJ3Script, j3Env(J3PkPlaceholder, guess))
      val actual = indexOfUnique(b, J3PkPlaceholder)
      if (actual == guess) {
        converged = true
        finalTree = t
        finalBytes = b
      } else {
        guess = actual
      }
      iter += 1
    }
    require(converged, s"pkOffset fixed-point did not converge after $iter iterations (last guess=$guess)")
    val rep = inspectConstantPool(finalBytes, J3PkPlaceholder)
    require(rep.pkOffset == guess, s"ConstantPoolReport pkOffset ${rep.pkOffset} != indexOfUnique $guess")
    require(
      finalBytes(guess - 2) == 0x0e.toByte && finalBytes(guess - 1) == 0x20.toByte,
      "wotsPk prefix bytes are not 0x0e 0x20"
    )
    (guess, finalTree, finalBytes, rep)
  }

  def j3PkOffset: Int                  = j3Compiled._1
  def j3TemplateTree: ErgoTree         = j3Compiled._2
  def j3TemplateBytes: Array[Byte]     = j3Compiled._3.clone()
  def j3PoolReport: ConstantPoolReport = j3Compiled._4

  def j3Tree(pk: Array[Byte]): (ErgoTree, Array[Byte]) = {
    require(pk.length == 32, s"W_16shot public key must be 32 B, got ${pk.length}")
    val b = substitute(j3Compiled._3, J3PkPlaceholder, pk)
    val t = parseTree(b)
    require(Arrays.equals(ErgoTreeSerializer.DefaultSerializer.serializeErgoTree(t), b), "J3 tree roundtrip mismatch")
    (t, b)
  }

  /** Compiles a fresh Mode J3 tree directly from source (used for independent two-key byte-diff verification). */
  def compileJ3FromSource(pk: Array[Byte]): (ErgoTree, Array[Byte]) =
    compileV6(ZeroJoinJ3Script, j3Env(pk, j3PkOffset))

  private lazy val j3StubTemplateRaw: Array[Byte] =
    compileV6(P2mr2LeafStubScript, Map("merkleRoot" -> coll(J3RootPlaceholder)))._2

  def j3StubTemplateBytes: Array[Byte] = j3StubTemplateRaw.clone()

  def j3StubTree(root: Array[Byte]): (ErgoTree, Array[Byte]) = {
    require(root.length == 32, s"Merkle root must be 32 B, got ${root.length}")
    val b = substitute(j3StubTemplateRaw, J3RootPlaceholder, root)
    val t = parseTree(b)
    require(Arrays.equals(ErgoTreeSerializer.DefaultSerializer.serializeErgoTree(t), b), "J3 stub roundtrip mismatch")
    (t, b)
  }

  /**
    * Computes `H_outputs` and builds the canonical zero-token `R4`-carrying fee carrier output
    * whose serialized `bytesWithoutRef` ends in `0x00 0x01 0x0e 0x20 || H_outputs`.
    */
  def computeJ3HOutputs(
      nonCarrierOuts: IndexedSeq[ErgoBoxCandidate],
      carrierValue: Long,
      carrierTree: ErgoTree,
      carrierHeight: Int
  ): (Array[Byte], ErgoBoxCandidate) = {
    val totalOuts = nonCarrierOuts.size + 1
    val emptyToks = Colls.emptyColl[(sigma.data.Digest32Coll, Long)]
    val dummyCarrier = new ErgoBoxCandidate(
      carrierValue,
      carrierTree,
      carrierHeight,
      emptyToks,
      Map(R4 -> ByteArrayConstant(new Array[Byte](32)))
    )
    val dummyBytes = dummyCarrier.bytesWithNoRef
    require(dummyBytes.length > 36, s"carrier bytesWithNoRef too short: ${dummyBytes.length}")
    val cut     = dummyBytes.length - 36
    val cPrefix = Arrays.copyOfRange(dummyBytes, 0, cut)
    require(Arrays.equals(Arrays.copyOfRange(dummyBytes, cut, cut + 4), CarrierTailHdr), "unexpected carrier tail header")
    var acc: Array[Byte] = Blake2b256.hash(ZjDomainJ3 ++ int4(totalOuts))
    nonCarrierOuts.foreach(o => acc = Blake2b256.hash(acc ++ o.bytesWithNoRef))
    val hOuts = Blake2b256.hash(acc ++ cPrefix)
    val carrier = new ErgoBoxCandidate(
      carrierValue,
      carrierTree,
      carrierHeight,
      emptyToks,
      Map(R4 -> ByteArrayConstant(hOuts))
    )
    val cBytes = carrier.bytesWithNoRef
    require(cBytes.length == cut + 36, s"carrier byte length shifted: ${cBytes.length} != ${cut + 36}")
    require(Arrays.equals(Arrays.copyOfRange(cBytes, 0, cut), cPrefix), "carrier prefix mismatch")
    require(Arrays.equals(Arrays.copyOfRange(cBytes, cut, cBytes.length), CarrierTailHdr ++ hOuts), "carrier 36 B suffix mismatch")
    (hOuts, carrier)
  }

  def j3Msg(selfId: Array[Byte], hOuts: Array[Byte]): Array[Byte] = {
    require(selfId.length == 32 && hOuts.length == 32, "j3Msg requires 32 B selfId and 32 B hOuts")
    Blake2b256.hash(ZjDomainJ3 ++ selfId ++ hOuts)
  }

  def j3Msg(selfBox: ErgoBox, hOuts: Array[Byte]): Array[Byte] =
    j3Msg(selfBox.id, hOuts)

  /** Bounded Mode J3 `W_16shot` grinder (`targetSum == 320`, `maxAttempts > 0`). */
  def grindW16J3(
      pkSeed: Array[Byte],
      pkRoot: Array[Byte],
      msg: Array[Byte],
      r12: Array[Byte],
      targetSum: Int = W16TargetSum,
      maxAttempts: Int = ZeroForkBurnAndZeroJoin.DefaultMaxGrindAttempts
  ): (Int, Array[Int]) =
    grindW16(pkSeed, pkRoot, msg, r12, targetSum, maxAttempts)

  /** Bounded Mode J3 `W_16shot` signer producing the exact `596 B` `var(0)` witness (`TypeWotsPrf = 0x05`). */
  def signW16J3(
      tree: FullXmssTree,
      leafIdx: Int,
      msg: Array[Byte],
      r12: Array[Byte],
      targetSum: Int = W16TargetSum,
      maxAttempts: Int = ZeroForkBurnAndZeroJoin.DefaultMaxGrindAttempts
  ): W16Sig =
    signW16(tree, leafIdx, msg, r12, targetSum, maxAttempts)

  // ===============================================================================================
  // 6. Hardware-Wallet (< 4 KB RAM) Split-R* Host/Device Signing Protocol
  // ===============================================================================================

  /**
    * Fail-closed Split-R* host/device signing protocol for `<= 4 KB` RAM signing devices:
    *   - Device samples `12 B` `R_dev` (CSPRNG or device-side
    *     `PRF(sk_prf, spendDig || leafIdx || deviceRetryCtr)`), tracking per-leaf consumed state
    *     and retry count `<= R_max` (`DefaultRMax = 4`).
    *   - Untrusted host searches `ctr in [0, cMax - 1]` (`1 <= cMax <= DefaultCMax = 131072 = 2^17`,
    *     enforced on both device and host) such that
    *     `digits(Blake2b256(R_dev || u32be(ctr) || pkSeed || pkRoot || spendDig))` sums to `320`.
    *   - Device enforces `0 <= ctr < cMax` BEFORE hashing, checks `sum == 320` in 1 Blake2b-256
    *     call BEFORE touching secret chain keys or walking any WOTS chain (immediately clearing the
    *     active challenge on `InvalidDigitSum` without consuming the leaf or advancing `leafIdx`,
    *     so any second `ctr` for that `R_dev` is rejected with `NoActiveSession` before hashing
    *     and forces a fresh `requestChallenge` with a fresh `R_dev` counted against `rMax <= 4`),
    *     marks the leaf consumed and invokes `onPersistConsumed` BEFORE walking chains or releasing
    *     the `528 B` signature, refuses any second `ctr` or session on a consumed leaf, and changes
    *     ONLY `R_dev` on retry (never increments `leafIdx` on retry).
    *   - Device Blake2b-256 hash accounting per successful signature:
    *     `321` digest+chain calls (`1` digit-sum check + `320` WOTS chain steps, `23.9x` cut vs
    *     `7,666.86` expected grind trials) plus `32` secret-element PRF derivations (`wotsSkElem`)
    *     = `353` total Blake2b-256 calls (`21.7x` cut), or `354` total calls including `1`
    *     deterministic `R_dev` PRF derivation (`deriveDeterministicRDev`) when no hardware CSPRNG
    *     is supplied.
    *   - Output is a standard `528 B` `WOTS+C` signature (`R* || 32 * 16 B`) with 100% drop-in
    *     compatibility on unmodified `W_1shot-C` and `W_Kshot-C` contracts.
    */
  object SplitRStar {
    val DefaultCMax: Int  = 131072 // 2^17
    val DefaultRMax: Int  = 4
    val RDevBytes: Int    = 12
    val HostCtrBytes: Int = 4
    val TargetSum: Int    = DefaultTargetSum // 320

    val RDevPrfDomain: Array[Byte] = ascii("ergo-pq-split-rstar-rdev/v1")

    sealed trait DeviceError {
      def message: String
    }
    final case class LeafOutOfRange(leafIdx: Int, maxLeaves: Int) extends DeviceError {
      def message: String = s"leafIdx $leafIdx out of range [0, $maxLeaves)"
    }
    final case class LeafAlreadyConsumed(leafIdx: Int) extends DeviceError {
      def message: String = s"leafIdx $leafIdx already consumed"
    }
    final case class RetryLimitExceeded(leafIdx: Int, challengesUsed: Int, rMax: Int) extends DeviceError {
      def message: String = s"leafIdx $leafIdx exceeded retry cap ($challengesUsed >= $rMax)"
    }
    final case class NoActiveSession(leafIdx: Int) extends DeviceError {
      def message: String = s"no active Split-R* session for leafIdx $leafIdx"
    }
    final case class SpendDigestMismatch(leafIdx: Int) extends DeviceError {
      def message: String = s"spendDig mismatch for active session on leafIdx $leafIdx"
    }
    final case class CounterOutOfBounds(ctr: Int, cMax: Int) extends DeviceError {
      def message: String = s"host counter $ctr out of allowed range [0, $cMax)"
    }
    final case class InvalidDigitSum(actualSum: Int, expectedSum: Int) extends DeviceError {
      def message: String = s"digit sum $actualSum != required $expectedSum"
    }
    final case class InvalidRDevLength(actualLen: Int) extends DeviceError {
      def message: String = s"R_dev generator returned $actualLen bytes, expected $RDevBytes"
    }

    final case class SessionChallenge(
        leafIdx: Int,
        spendDig: Array[Byte],
        rDev: Array[Byte],
        attempt: Int,
        cMax: Int
    )

    /**
      * Completed Split-R* device signature result.
      *
      * `deviceHashCalls` records the `321` digest+chain Blake2b-256 calls (`1` digit-sum check +
      * `320` WOTS chain steps, `23.9x` cut vs `7,666.86` expected grind trials). Including the `32`
      * secret-element PRF derivations (`wotsSkElem`) gives `353` total Blake2b-256 calls (`21.7x`
      * cut), or `354` when also counting `1` deterministic `R_dev` PRF derivation.
      */
    final case class DeviceSignature(
        leafIdx: Int,
        ctr: Int,
        rStar: Array[Byte],
        sigBytes: Array[Byte],
        digits: Array[Int],
        deviceHashCalls: Int
    )

    /** Deterministic device-side `12 B` `R_dev = Blake2b256(RDevPrfDomain || skPrf || spendDig || leafIdx || retryCtr)[0..12)`. */
    def deriveDeterministicRDev(
        skPrf: Array[Byte],
        spendDig: Array[Byte],
        leafIdx: Int,
        deviceRetryCtr: Int
    ): Array[Byte] = {
      require(skPrf.length >= 16, s"skPrf must be at least 16 bytes, got ${skPrf.length}")
      require(spendDig.length == 32, s"spendDig must be 32 bytes, got ${spendDig.length}")
      require(leafIdx >= 0 && deviceRetryCtr >= 0)
      Arrays.copyOf(blake2b(RDevPrfDomain, skPrf, spendDig, int4(leafIdx), int4(deviceRetryCtr)), RDevBytes)
    }

    /** Rebuilds the `16 B` `R* = R_dev(12 B) || u32be(ctr)(4 B)`. */
    def buildRStar(rDev: Array[Byte], ctr: Int): Array[Byte] = {
      require(rDev.length == RDevBytes, s"rDev must be $RDevBytes B, got ${rDev.length}")
      val out = new Array[Byte](N)
      System.arraycopy(rDev, 0, out, 0, RDevBytes)
      System.arraycopy(int4(ctr), 0, out, RDevBytes, HostCtrBytes)
      out
    }

    private final case class ActiveSession(
        leafIdx: Int,
        spendDig: Array[Byte],
        rDev: Array[Byte],
        attempt: Int
    )

    /**
      * In-memory reference device model enforcing every Split-R* fail-closed invariant, with a
      * pluggable durability hook (`onPersistConsumed`) and consumed-leaf restore parameter
      * (`initialConsumedLeaves`).
      *
      * **Custody and persistence notice:** By itself this class holds consumed-leaf and retry
      * state only in RAM (`onPersistConsumed` defaults to a no-op for unit tests). Real hardware
      * custody MUST bind `onPersistConsumed` to atomic, fsynced/flash-committed, rollback-resistant
      * durable storage and MUST reload all persisted consumed leaf indices via
      * `initialConsumedLeaves` on every restart before accepting any signing request. Note that
      * `rMax` is an in-memory DoS cap that resets on reboot; only durable consumed-leaf
      * persistence enforces one-time-key safety across restarts.
      *
      * **Crash-window leaf burn warning:** Because `finalizeSignature` marks `leafIdx` consumed
      * and invokes `onPersistConsumed(leafIdx)` strictly before running the WOTS chain walk, a
      * crash or power loss between `onPersistConsumed(leafIdx)` and signature delivery burns that
      * one-time leaf without a recoverable signature. For P2MR vaults (`W_1shot-C` P2MR,
      * `W_Kshot-C`, `W_v2-C`), Leaf 1 `SLH-DSA` recovers funds. For inline `W_1shot-C` (which has
      * no Leaf 1 fallback), production firmware must either atomically persist
      * `(leafIdx, spendDigest, R_dev, ctr)` in the same NV commit for idempotent re-derivation of
      * the exact same `(leafIdx, spendDigest)` or restrict inline `W_1shot-C` to ephemeral or
      * P2MR-backed custody.
      *
      * @param pkSeed                16 B public seed.
      * @param skSeed                16 B secret seed (never leaves the device).
      * @param skPrf                 device-side PRF secret (`>= 16 B`, never leaves the device).
      * @param pkRoot                16 B public root (`W_1shot-C` or `W_Kshot-C` XMSS root).
      * @param maxLeaves             total leaves (`1` for `W_1shot-C`, `1024` for `W_Kshot-C h=10`, etc.).
      * @param cMax                  per-attempt host counter ceiling (`1 <= cMax <= DefaultCMax`, enforced).
      * @param rMax                  maximum `R_dev` challenges per leaf (`1 <= rMax <= DefaultRMax`).
      * @param rDevSource            optional CSPRNG supplier returning `12 B`; defaults to deterministic device PRF.
      * @param onPersistConsumed     pluggable durable-storage hook invoked strictly BEFORE WOTS chain computation.
      * @param initialConsumedLeaves previously persisted consumed leaf indices restored on device restart.
      */
    final class DeviceState(
        val pkSeed: Array[Byte],
        private val skSeed: Array[Byte],
        private val skPrf: Array[Byte],
        val pkRoot: Array[Byte],
        val maxLeaves: Int,
        val cMax: Int = DefaultCMax,
        val rMax: Int = DefaultRMax,
        private val rDevSource: Option[() => Array[Byte]] = None,
        private val onPersistConsumed: Int => Unit = _ => (),
        initialConsumedLeaves: Set[Int] = Set.empty
    ) {
      require(pkSeed.length == N && skSeed.length == N && pkRoot.length == N, "pkSeed/skSeed/pkRoot must be 16 B")
      require(skPrf.length >= 16, s"skPrf must be at least 16 B, got ${skPrf.length}")
      require(maxLeaves >= 1, s"maxLeaves must be positive, got $maxLeaves")
      require(cMax > 0 && cMax <= DefaultCMax, s"cMax must be in [1, $DefaultCMax], got $cMax")
      require(rMax >= 1 && rMax <= DefaultRMax, s"rMax must be in [1, $DefaultRMax], got $rMax")
      require(
        initialConsumedLeaves.forall(l => l >= 0 && l < maxLeaves),
        s"initialConsumedLeaves must be in [0, $maxLeaves), got $initialConsumedLeaves"
      )

      private val consumedLeaves: mutable.HashSet[Int] = {
        val s  = mutable.HashSet.empty[Int]
        val it = initialConsumedLeaves.iterator
        while (it.hasNext) {
          val _ = s.add(it.next())
        }
        s
      }
      private val attemptsPerLeaf = mutable.HashMap.empty[Int, Int]
      private var activeOpt: Option[ActiveSession] = None
      private var hashChecks: Long = 0L
      private var chainHashes: Long = 0L

      def isConsumed(leafIdx: Int): Boolean     = consumedLeaves.contains(leafIdx)
      def consumedCount: Int                    = consumedLeaves.size
      def attemptsUsed(leafIdx: Int): Int       = attemptsPerLeaf.getOrElse(leafIdx, 0)
      def activeLeafIdx: Option[Int]            = activeOpt.map(_.leafIdx)
      def hashCheckCount: Long                  = hashChecks
      def chainWalkHashCount: Long              = chainHashes

      /**
        * Starts a Split-R* session or issues a retry challenge for `leafIdx` on `spendDig`.
        * Retries change ONLY `R_dev` while keeping `leafIdx` strictly fixed and capped by `rMax`.
        */
      def requestChallenge(leafIdx: Int, spendDig: Array[Byte]): Either[DeviceError, SessionChallenge] = {
        require(spendDig.length == 32, s"spendDig must be 32 B, got ${spendDig.length}")
        if (leafIdx < 0 || leafIdx >= maxLeaves) {
          Left(LeafOutOfRange(leafIdx, maxLeaves))
        } else if (consumedLeaves.contains(leafIdx)) {
          Left(LeafAlreadyConsumed(leafIdx))
        } else {
          val used = attemptsPerLeaf.getOrElse(leafIdx, 0)
          if (used >= rMax) {
            if (activeOpt.exists(_.leafIdx == leafIdx)) activeOpt = None
            Left(RetryLimitExceeded(leafIdx, used, rMax))
          } else {
            val rDev = rDevSource match {
              case Some(gen) => gen().clone()
              case None      => deriveDeterministicRDev(skPrf, spendDig, leafIdx, used)
            }
            if (rDev.length != RDevBytes) {
              Left(InvalidRDevLength(rDev.length))
            } else {
              val attempt = used + 1
              attemptsPerLeaf.update(leafIdx, attempt)
              val digCopy = spendDig.clone()
              activeOpt = Some(ActiveSession(leafIdx, digCopy, rDev, attempt))
              Right(SessionChallenge(leafIdx, digCopy.clone(), rDev.clone(), attempt, cMax))
            }
          }
        }
      }

      /**
        * Requests a fresh `R_dev` retry for the currently active session without ever advancing
        * `leafIdx` or touching secret chain keys. Fails closed once `rMax` challenges have been issued.
        */
      def retryActiveSession(): Either[DeviceError, SessionChallenge] = activeOpt match {
        case None => Left(NoActiveSession(-1))
        case Some(sess) =>
          requestChallenge(sess.leafIdx, sess.spendDig)
      }

      /**
        * Validates the host-supplied `ctr` for `leafIdx` and releases the `528 B` `WOTS+C` signature:
        *   1. Rejects consumed leaf, missing session, or `ctr < 0 || ctr >= cMax` BEFORE hashing.
        *   2. Verifies `sum(digits(Blake2b256(R_dev || u32be(ctr) || pkSeed || pkRoot || spendDig))) == 320`
        *      in 1 Blake2b-256 call BEFORE walking any WOTS chain. On `InvalidDigitSum`, immediately
        *      invalidates the active challenge (`activeOpt = None`) WITHOUT consuming `leafIdx` and
        *      WITHOUT advancing `leafIdx`, so a second `ctr` against the same `R_dev` fails closed
        *      with `NoActiveSession` BEFORE hashing and forces a fresh `requestChallenge` (counted
        *      against `rMax <= 4`).
        *   3. Marks `leafIdx` consumed, clears the active session, and runs `onPersistConsumed(leafIdx)`
        *      BEFORE computing/releasing any WOTS chain preimages (`321` digest+chain Blake2b-256 calls
        *      = `1` sum check + `320` chain steps, plus `32` `wotsSkElem` PRF derivations = `353` total,
        *      or `354` including `1` deterministic `R_dev` PRF derivation).
        *
        * **Crash-window leaf burn warning:** A crash or power loss after `onPersistConsumed(leafIdx)`
        * and before signature delivery burns `leafIdx` without a recoverable signature. P2MR vaults
        * (`W_1shot-C` P2MR, `W_Kshot-C`, `W_v2-C`) recover via Leaf 1 `SLH-DSA`; inline `W_1shot-C`
        * (no Leaf 1) requires either atomic NV persistence of `(leafIdx, spendDigest, R_dev, ctr)`
        * in the same commit for idempotent re-derivation of the exact same `(leafIdx, spendDigest)`
        * or restriction to ephemeral/P2MR-backed custody. `rMax` is an in-memory DoS cap that resets
        * on reboot; only durable consumed-leaf persistence enforces one-time-key safety.
        */
      def finalizeSignature(
          leafIdx: Int,
          ctr: Int,
          expectedSpendDig: Option[Array[Byte]] = None
      ): Either[DeviceError, DeviceSignature] = {
        if (leafIdx < 0 || leafIdx >= maxLeaves) {
          return Left(LeafOutOfRange(leafIdx, maxLeaves))
        }
        if (consumedLeaves.contains(leafIdx)) {
          return Left(LeafAlreadyConsumed(leafIdx))
        }
        val sess = activeOpt match {
          case Some(s) if s.leafIdx == leafIdx => s
          case _                               => return Left(NoActiveSession(leafIdx))
        }
        expectedSpendDig match {
          case Some(dig) if dig.length != 32 || !Arrays.equals(dig, sess.spendDig) =>
            return Left(SpendDigestMismatch(leafIdx))
          case _ => ()
        }
        if (ctr < 0 || ctr >= cMax) {
          return Left(CounterOutOfBounds(ctr, cMax))
        }

        // Single Blake2b-256 verification BEFORE touching skSeed or any WOTS chain.
        val rStar  = buildRStar(sess.rDev, ctr)
        val digest = blake2b(rStar, pkSeed, pkRoot, sess.spendDig)
        hashChecks += 1L
        val digits = nibbles16(digest)
        var sum    = 0
        var i      = 0
        while (i < WotsLen1) {
          sum += digits(i)
          i += 1
        }
        if (sum != TargetSum) {
          // Immediately invalidate the active challenge without consuming or advancing leafIdx,
          // blocking repeated counter probes against the same R_dev before any further hashing.
          activeOpt = None
          return Left(InvalidDigitSum(sum, TargetSum))
        }

        // Persist leaf consumption BEFORE computing or releasing WOTS chain elements.
        consumedLeaves += leafIdx
        activeOpt = None
        onPersistConsumed(leafIdx)

        val sig = new Array[Byte](WotsCSigBytes)
        System.arraycopy(rStar, 0, sig, 0, N)
        var walkCount = 0
        var c         = 0
        while (c < WotsLen1) {
          val sk = wotsSkElem(Blake2bFamily, pkSeed, skSeed, leafIdx, c)
          val sc = chainWalk(Blake2bFamily, pkSeed, leafIdx, c, 0, digits(c), sk)
          System.arraycopy(sc, 0, sig, N + c * N, N)
          walkCount += digits(c)
          c += 1
        }
        require(walkCount == TargetSum, s"internal WOTS walk count $walkCount != $TargetSum")
        chainHashes += walkCount.toLong
        Right(DeviceSignature(leafIdx, ctr, rStar, sig, digits, 1 + walkCount))
      }
    }

    /** Untrusted host-side bounded counter grinder (never sees `skSeed` or `skPrf`). */
    object HostGrinder {
      def grind(
          rDev: Array[Byte],
          pkSeed: Array[Byte],
          pkRoot: Array[Byte],
          spendDig: Array[Byte],
          cMax: Int = DefaultCMax
      ): Option[Int] = {
        require(rDev.length == RDevBytes, s"rDev must be $RDevBytes B, got ${rDev.length}")
        require(pkSeed.length == N && pkRoot.length == N && spendDig.length == 32, "bad host grinder input lengths")
        require(cMax > 0 && cMax <= DefaultCMax, s"cMax must be in [1, $DefaultCMax], got $cMax")
        val buf = new Array[Byte](80)
        System.arraycopy(rDev, 0, buf, 0, RDevBytes)
        System.arraycopy(pkSeed, 0, buf, 16, 16)
        System.arraycopy(pkRoot, 0, buf, 32, 16)
        System.arraycopy(spendDig, 0, buf, 48, 32)
        val b     = grindB2bTl.get()
        val out32 = new Array[Byte](32)
        var ctr   = 0
        while (ctr < cMax) {
          buf(12) = ((ctr >>> 24) & 0xff).toByte
          buf(13) = ((ctr >>> 16) & 0xff).toByte
          buf(14) = ((ctr >>> 8) & 0xff).toByte
          buf(15) = (ctr & 0xff).toByte
          b.reset()
          b.update(buf, 0, 80)
          b.doFinal(out32, 0)
          var sum = 0
          var i   = 0
          while (i < 16) {
            val u = out32(i) & 0xff
            sum += (u >>> 4) + (u & 0x0f)
            i += 1
          }
          if (sum == TargetSum) return Some(ctr)
          ctr += 1
        }
        None
      }

      def grindForChallenge(
          challenge: SessionChallenge,
          pkSeed: Array[Byte],
          pkRoot: Array[Byte]
      ): Option[Int] =
        grind(challenge.rDev, pkSeed, pkRoot, challenge.spendDig, challenge.cMax)
    }

    /** Executes the full bounded Split-R* host/device signing handshake for `leafIdx` on `spendDig`. */
    def signWithSplitRStar(
        device: DeviceState,
        leafIdx: Int,
        spendDig: Array[Byte]
    ): Either[DeviceError, DeviceSignature] = {
      var res: Either[DeviceError, DeviceSignature] = null
      while (res == null) {
        device.requestChallenge(leafIdx, spendDig) match {
          case Left(err) =>
            res = Left(err)
          case Right(ch) =>
            HostGrinder.grindForChallenge(ch, device.pkSeed, device.pkRoot) match {
              case Some(ctr) =>
                res = device.finalizeSignature(leafIdx, ctr, Some(spendDig))
              case None =>
                // Retry loop asks device for a fresh R_dev without advancing leafIdx; terminates at rMax.
                ()
            }
        }
      }
      res
    }
  }
}
