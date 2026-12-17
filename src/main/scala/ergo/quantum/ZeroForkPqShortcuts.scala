package ergo.quantum

import org.ergoplatform.{ErgoBox, ErgoBoxCandidate}
import scorex.crypto.hash.Blake2b256
import scorex.util.encode.Base16
import sigma.Colls
import sigma.Extensions.ArrayOps
import sigma.ast.{ByteArrayConstant, ByteConstant, Constant, ErgoTree, EvaluatedValue, SByte, SCollection, SInt, SType, ShortConstant}
import sigma.data.CAnyValue
import sigma.interpreter.ContextExtension
import sigma.serialization.ErgoTreeSerializer
import sigmastate.interpreter.Interpreter.ScriptEnv

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Arrays

/**
  * Zero-fork Layer 0 post-quantum shortcuts for Ergo Sigma v6 (ErgoTree v3). No consensus change.
  *
  *   1. `slhDsaSha2_128sHoistedCoreExpr` (Variant B): the FIPS 205 `SLH-DSA-SHA2-128s` Pure Mode core of
  *      `StatelessSlhDsaVaults.slhDsaSha2_128sCoreExpr` with four ValDef-forcing edits. `TreeBuilding` emits a
  *      `ValDef` only for values used more than once, so a single-use outer prefix is otherwise rebuilt inside the
  *      inner folds. Giving `whPrefix`, `cPrefix`, `xtPrefix` and `allDigits` a second, constant-valued use
  *      (`x.size - k` with a fixed size) hoists them. Same inputs, same boolean result; the innermost WOTS step
  *      drops from 5 to 2 appends. The frozen `1,660 B` / `1,799 B` templates of `StatelessSlhDsaVaults` are
  *      unchanged; adopting this core means freezing new templates.
  *      `computeSlhDsa128sWorkloads` is an off-chain mirror of the same core that also returns the exact hash
  *      workload (WOTS steps per layer, tweakable hashes, SHA-256 calls).
  *
  *   2. Family 1, single-copy P2MR-PQ: `W_v2(merkleRoot)` with independent 32 B per-leaf salts
  *      (`L_C = H(0x00 || s_C || C_i)`, `L_Q = H(0x01 || s_Q || H(V))`, `root = H(0x02 || L_C || L_Q)`), the pure
  *      variant `W_pure(r_i = H(0x03 || s_i || H(V)))`, the Rosen 6-of-10 SLH-DSA leaf (inline keys or keys read
  *      from a `dataInputs(0)` GuardBox) and `W_v2a`, an anchor-index variant whose followers delegate to any
  *      `INPUTS(anchorIdx)` so that `INPUTS(0)` and `OUTPUTS(0)` stay free for Rosen's EventTrigger and Permit.
  *
  *   3. Family 2, Quantum Airlock rescue leaf: anyone holding the per-address watchtower secret `r_i` can push
  *      the funds, but only to the owner's pre-committed pure PQ vault `D_A`. Conservation is `O(1)`: with
  *      exactly two outputs and a fee output capped at `0.002 ERG`, the consensus rule `sum(in) == sum(out)`
  *      already forces `OUTPUTS(0).value >= sum(INPUTS.value) - 2,000,000`.
  *
  *   4. Family 3, arm-then-finalize timelock: the classical leaf can only create an Armed Box whose `R5: Long`
  *      deadline lies in `[HEIGHT + 720, HEIGHT + 725]`, whose `R4` commits the final outputs (domain, origin box
  *      id from `R6`, deadline, output count, length-framed output bytes), whose `R6` is the origin box id, whose
  *      value is at least `4,000,000` nanoERG and whose serialized candidate fits `825 B`. Finalize is
  *      permissionless for `R5 <= HEIGHT < R5 + 21,600` (`ArmFinalizeMaxDelay`) with a single input, so committed
  *      outputs are never born rent-eligible. Veto works at any height through the airlock secret
  *      or through the account SLH-DSA verifier `V`; both veto paths can only move the box to the precommitted
  *      pure PQ vault `D_A` (`destPropHash`), so a veto permanently retires the classical arm leaf.
  *
  * Cross-runtime portability (default `var(7) = d10100`): unmodified upstream sigma-rust `e8689340`
  * (`ergotree-ir/src/mir/expr.rs:408-425`) substitutes every `DeserializeContext` node of a tree eagerly, before any
  * branch is evaluated, and fails with `ExtensionKeyNotFound(7)` when `var(7)` is absent. sigma-state 6.0.3 and
  * 6.0.7 evaluate `executeFromVar` lazily and accept without it. Every helper here that spends a tree containing
  * `executeFromVar[SigmaProp](7)` through a branch that does not use `var(7)` (W_v2 / W_pure / W_v2a followers,
  * Armed Box finalize and airlock veto) therefore defaults to the 3 B `sigmaProp(false)` filler `d10100`. The filler
  * costs 6 B of extension per such input and keeps both runtimes on the same verdict.
  *
  * Operational limits: every follower relies on the anchor's `V` signing a digest over all input ids, data input
  * ids and outputs. Airlock and veto paths need an online watchtower inside the 720-block window. Rosen keys,
  * GuardBox register layout (`R6`) and leaves here are a proposal and test material, not Rosen-owned contracts.
  */
object ZeroForkPqShortcuts {

  val SlhSigBytes: Int    = 7856
  val MaxFee: Long        = 2000000L
  val ArmDelay: Int       = 720
  val ArmWindow: Int      = 5
  val StoragePeriod: Int  = 1051200
  /**
    * Late-finalize window of the Armed Box (about 30 days at 2-minute blocks, far below `StoragePeriod`): mode 0
    * finalize is valid only for `R5 <= HEIGHT < R5 + ArmFinalizeMaxDelay`. The finalize outputs are committed in `R4`
    * at arm time, creation heights included, so a bounded window guarantees they are never born rent-eligible. An
    * Armed Box left past the window can only leave through the airlock or SLH-DSA veto to `D_A`.
    */
  val ArmFinalizeMaxDelay: Int = 21600

  val ModeAnchor: Byte    = 0.toByte
  val ModeFollower: Byte  = 2.toByte
  val ModeClassical: Byte = 10.toByte

  /** Armed Box modes. */
  val ArmModeFinalize: Byte     = 0.toByte
  val ArmModeAirlockVeto: Byte  = 1.toByte
  val ArmModeSlhDsaVeto: Byte   = 2.toByte

  val AccountDomainMainnet: Array[Byte] = ascii("ergo-p2mr-pq-v2/v1/mainnet")
  val RosenDomainMainnet: Array[Byte]   = ascii("ergo-rosen-pq-6of10/v1/mainnet")
  val ArmDomainMainnet: Array[Byte]     = ascii("ergo-arm-timelock-veto/v1/mainnet")

  /** `sigmaProp(false)` standalone expression (3 B), the default portable `var(7)` filler (see the portability note). */
  val FalsePropDummy: Array[Byte] = Base16.decode("d10100").get

  /** Fixed byte lengths used by the Variant B ValDef-forcing second uses. */
  val HoistedFixedSizes: Map[String, Int] = Map("whPrefix" -> 78, "cPrefix" -> 82, "xtPrefix" -> 78, "allDigits" -> 35)

  // ------------------------------------------------------------------------------------------------------------
  // 1. Variant B compiler-hoisted SLH-DSA-SHA2-128s core
  // ------------------------------------------------------------------------------------------------------------

  /** Boolean FIPS 205 Pure Mode verifier over `activePk` (32 B), `sig` (7,856 B) and `msgBytes`. */
  def slhDsaSha2_128sHoistedCoreExpr(indent: String): String = {
    val lines = Seq(
      "val pkSeed = activePk.slice(0, 16)",
      "val pkRoot = activePk.slice(16, 32)",
      "val r      = sig.slice(0, 16)",
      "val inner  = sha256(r ++ pkSeed ++ pkRoot ++ z2 ++ msgBytes)",
      "val digest = sha256(r ++ pkSeed ++ inner ++ z4)",
      "val idxTree = byteArrayToLong(Coll(0.toByte) ++ digest.slice(21, 28)).bitwiseAnd(18014398509481983L)",
      "val b28 = digest(28)",
      "val u28 = if (b28 < 0) b28.toInt + 256 else b28.toInt",
      "val b29 = digest(29)",
      "val u29 = if (b29 < 0) b29.toInt + 256 else b29.toInt",
      "val idxLeaf = (u28 % 2) * 256 + u29",
      "val pkPad = pkSeed ++ pad48",
      "val emptyBytes = z4.slice(0, 0)",
      "val emptyInts  = idx35.slice(0, 0)",
      "val idx14 = idx35.slice(0, 14)",
      "val idx12 = idx35.slice(0, 12)",
      "val idx16 = idx35.slice(0, 16)",
      "val idx7  = idx35.slice(0, 7)",
      "val tree0Bytes = longToByteArray(idxTree)",
      "val leaf0Bytes = idxLeaf.toBytes",
      "val forsTreePrefix = pkPad ++ Coll(0.toByte) ++ tree0Bytes ++ Coll(3.toByte) ++ leaf0Bytes",
      "val forsRoots = idx14.fold(emptyBytes, { (rootsAcc: Coll[Byte], i: Int) =>",
      "  val bOff = (i / 2) * 3",
      "  val raw1 = digest(bOff + 1)",
      "  val u1   = if (raw1 < 0) raw1.toInt + 256 else raw1.toInt",
      "  val fIdx = if ((i % 2) == 0) {",
      "    val raw0 = digest(bOff)",
      "    val u0   = if (raw0 < 0) raw0.toInt + 256 else raw0.toInt",
      "    u0 * 16 + (u1 / 16)",
      "  } else {",
      "    val raw2 = digest(bOff + 2)",
      "    val u2   = if (raw2 < 0) raw2.toInt + 256 else raw2.toInt",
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
      "    val u   = if (raw < 0) raw.toInt + 256 else raw.toInt",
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
      "    val endC    = idx35.slice(d, 15).fold(sigC, { (x: Coll[Byte], s: Int) =>",
      "      sha256(cPrefix ++ s.toBytes ++ x).slice(0, 16)",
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
    )
    lines.map(indent + _).mkString("\n")
  }

  /**
    * Variant C: Variant B plus two cost edits, same inputs and same boolean result. Compile it with
    * [[VariantCEnv]] (or [[cryptoEnv]], which includes it).
    *   - Inner WOTS+ fold: it iterates directly over `stepBe4.slice(d, 15)`, where the constant `stepBe4` holds the
    *     precomputed 4 B big-endian encodings of the steps `0..14`, so the hot loop neither calls `s.toBytes` nor
    *     indexes a table. (Indexing a precomputed table with `stepTbl(s)` was measured more expensive than
    *     `s.toBytes` under the sigma-state 6.0.3 cost model, so the table is consumed as the fold domain.)
    *   - Unsigned byte decoding is the branch-free `raw.toInt.bitwiseAnd(255)` instead of
    *     `if (raw < 0) raw.toInt + 256 else raw.toInt` (six sites: `u28`, `u29`, FORS `u0`/`u1`/`u2`, WOTS digits).
    * Variant B ([[slhDsaSha2_128sHoistedCoreExpr]]) stays untouched and pinned; adopting Variant C means freezing new
    * templates.
    */
  def slhDsaSha2_128sVariantCCoreExpr(indent: String): String = {
    val lines = Seq(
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
      "val emptyBytes = z4.slice(0, 0)",
      "val emptyInts  = idx35.slice(0, 0)",
      "val idx14 = idx35.slice(0, 14)",
      "val idx12 = idx35.slice(0, 12)",
      "val idx16 = idx35.slice(0, 16)",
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
    )
    lines.map(indent + _).mkString("\n")
  }

  /** Raw `(pk = var 0, sig = var 1, msg = var 2)` oracle around any core, for ACVP and differential tests. */
  def rawSlhDsaOracleScript(core: String => String = slhDsaSha2_128sHoistedCoreExpr): String =
    s"""{
       |  val pkOpt  = getVar[Coll[Byte]](0)
       |  val sigOpt = getVar[Coll[Byte]](1)
       |  val msgOpt = getVar[Coll[Byte]](2)
       |  if (pkOpt.isDefined && sigOpt.isDefined && msgOpt.isDefined && pkOpt.get.size == 32 && sigOpt.get.size == 7856) {
       |    val activePk = pkOpt.get
       |    val sig      = sigOpt.get
       |    val msgBytes = msgOpt.get
       |    val slhOk = {
       |${core("      ")}
       |    }
       |    sigmaProp(slhOk)
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin

  // ------------------------------------------------------------------------------------------------------------
  // 1b. FIPS 205 SLH-DSA-SHA2-128s workload oracle (off-chain mirror of the on-chain core)
  // ------------------------------------------------------------------------------------------------------------

  /**
    * WOTS+ verification steps of one hypertree layer as a function of its message checksum
    * `c = sum(15 - d_i)` over the 32 message digits (`0 <= c <= 480`). The 32 message chains take `c` steps and
    * the three checksum chains take `45 - digitsum(c)`, which simplifies to `45 + 15 * (c / 16 + c / 256)`.
    */
  def wotsChainStepsForChecksum(c: Int): Int = {
    require(c >= 0 && c <= 480, s"WOTS checksum must be in 0..480, got $c")
    45 + 15 * (c / 16 + c / 256)
  }

  /** All feasible per-layer WOTS step counts (31 values; 285 is the only gap in 45..510). */
  lazy val FeasibleWotsSteps: Vector[Int] = (0 to 480).map(wotsChainStepsForChecksum).distinct.sorted.toVector

  val ForsTweakableHashes: Int = 14 * 13 + 1 // 14 leaves + 14 * 12 auth nodes + FORS pk compression
  val PerLayerFixedHashes: Int = 1 + 9       // WOTS pk compression + 9 XMSS auth nodes
  val HMsgSha256Calls: Int     = 2           // SHA-256 inner hash + one MGF1 block

  /** Exact workload of one verification. `ok` is the FIPS 205 verdict; counts are valid only when inputs are well formed. */
  final case class SlhDsaWorkload(ok: Boolean, checksums: Vector[Int], wotsSteps: Vector[Int]) {
    def tweakableHashes: Int = ForsTweakableHashes + 7 * PerLayerFixedHashes + wotsSteps.sum
    def sha256Calls: Int     = tweakableHashes + HMsgSha256Calls
  }

  def computeSlhDsa128sWorkloads(sigBytes: Array[Byte], pkBytes: Array[Byte], msgBytes: Array[Byte]): SlhDsaWorkload = {
    require(pkBytes.length == 32 && sigBytes.length == SlhSigBytes, "pk must be 32 B and sig 7,856 B")
    val md = MessageDigest.getInstance("SHA-256")
    def sha(parts: Array[Byte]*): Array[Byte] = { md.reset(); parts.foreach(p => md.update(p)); md.digest() }
    def n16(parts: Array[Byte]*): Array[Byte] = Arrays.copyOf(sha(parts: _*), 16)
    def sl(a: Array[Byte], off: Int, len: Int): Array[Byte] = Arrays.copyOfRange(a, off, off + len)
    def u(b: Byte): Int = b & 0xff
    val z4 = new Array[Byte](4)
    val pkSeed = sl(pkBytes, 0, 16); val pkRoot = sl(pkBytes, 16, 16); val r = sl(sigBytes, 0, 16)
    val digest = sha(r, pkSeed, sha(r, pkSeed, pkRoot, new Array[Byte](2), msgBytes), z4)
    val idxTree = BigInt(1, sl(digest, 21, 7)).toLong & ((1L << 54) - 1L)
    val idxLeaf = (u(digest(28)) % 2) * 256 + u(digest(29))
    val pkPad = pkSeed ++ new Array[Byte](48)
    val forsPrefix = pkPad ++ Array(0.toByte) ++ long8(idxTree) ++ Array(3.toByte) ++ int4(idxLeaf)
    val roots = (0 until 14).flatMap { i =>
      val bOff = (i / 2) * 3
      val fIdx = if (i % 2 == 0) u(digest(bOff)) * 16 + u(digest(bOff + 1)) / 16 else (u(digest(bOff + 1)) % 16) * 256 + u(digest(bOff + 2))
      val tOff = 16 + i * 208
      var idx = i * 4096 + fIdx
      var node = n16(forsPrefix, z4, int4(idx), sl(sigBytes, tOff, 16))
      for (j <- 0 until 12) {
        val auth = sl(sigBytes, tOff + 16 + j * 16, 16)
        val pair = if (idx % 2 == 0) node ++ auth else auth ++ node
        idx = idx / 2
        node = n16(forsPrefix, int4(j + 1), int4(idx), pair)
      }
      node.toSeq
    }.toArray
    var node = n16(pkPad, Array(0.toByte), long8(idxTree), Array(4.toByte), int4(idxLeaf), z4, z4, roots)
    var full = (idxTree << 9) | idxLeaf.toLong
    val checksums = Vector.newBuilder[Int]; val steps = Vector.newBuilder[Int]
    for (layer <- 0 until 7) {
      val leaf = (full & 511L).toInt; val tree = full >>> 9
      val layerOff = 2928 + layer * 704
      val lt = pkPad ++ Array(layer.toByte) ++ long8(tree)
      val msgDigits = node.flatMap(b => Array(u(b) / 16, u(b) % 16))
      val c = msgDigits.map(15 - _).sum
      val digits = msgDigits ++ Array((c / 256) % 16, (c / 16) % 16, c % 16)
      var layerSteps = 0
      val parts = (0 until 35).flatMap { ci =>
        var x = sl(sigBytes, layerOff + ci * 16, 16)
        for (s <- digits(ci) until 15) { x = n16(lt, Array(0.toByte), int4(leaf), int4(ci), int4(s), x); layerSteps += 1 }
        x.toSeq
      }.toArray
      checksums += c; steps += layerSteps
      var xn = n16(lt, Array(1.toByte), int4(leaf), z4, z4, parts)
      var li = leaf
      for (k <- 0 until 9) {
        val auth = sl(sigBytes, layerOff + 560 + k * 16, 16)
        val pair = if (li % 2 == 0) xn ++ auth else auth ++ xn
        li = li / 2
        xn = n16(lt, Array(2.toByte), z4, int4(k + 1), int4(li), pair)
      }
      node = xn; full = tree
    }
    SlhDsaWorkload(Arrays.equals(node, pkRoot), checksums.result(), steps.result())
  }

  // ------------------------------------------------------------------------------------------------------------
  // Account-level SLH-DSA verifier V (Mode 2 / Mode 3 stripped; executed from var(7) by the wrappers below)
  // ------------------------------------------------------------------------------------------------------------

  val TxDigestBlock: String =
    """    val domainInit = blake2b256(vaultDomainTag ++ Coll(0.toByte) ++ SELF.id ++ SELF.propositionBytes ++
      |      INPUTS.size.toBytes ++ CONTEXT.dataInputs.size.toBytes ++ OUTPUTS.size.toBytes)
      |    val inputsDig = INPUTS.fold(domainInit, { (acc: Coll[Byte], bx: Box) => blake2b256(acc ++ bx.id) })
      |    val dataDig   = CONTEXT.dataInputs.fold(inputsDig, { (acc: Coll[Byte], bx: Box) => blake2b256(acc ++ bx.id) })
      |    val msgBytes  = OUTPUTS.fold(dataDig, { (acc: Coll[Byte], bx: Box) => blake2b256(acc ++ bx.bytesWithoutRef) })""".stripMargin

  def accountPqVerifierScript(core: String => String = slhDsaSha2_128sHoistedCoreExpr): String =
    s"""{
       |  val sigOpt = getVar[Coll[Byte]](1)
       |  if (primaryPqPk.size == 32 && sigOpt.isDefined && sigOpt.get.size == 7856) {
       |    val activePk = primaryPqPk
       |    val sig = sigOpt.get
       |$TxDigestBlock
       |    val slhOk = {
       |${core("      ")}
       |    }
       |    sigmaProp(slhOk)
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin

  def accountPqVerifierAst(pk: Array[Byte], domain: Array[Byte] = AccountDomainMainnet,
                           core: String => String = slhDsaSha2_128sHoistedCoreExpr): Array[Byte] = {
    require(pk.length == 32, "SLH-DSA pk must be 32 B")
    standalone(accountPqVerifierScript(core), cryptoEnv ++ Map("primaryPqPk" -> coll(pk), "vaultDomainTag" -> coll(domain)))
  }

  /** The 32 B digest every account verifier signs (mode byte fixed to 0). */
  def accountTxDigest(domain: Array[Byte], self: ErgoBox, inputs: IndexedSeq[ErgoBox], dataInputs: IndexedSeq[ErgoBox],
                      outputs: IndexedSeq[ErgoBoxCandidate]): Array[Byte] =
    StatelessSlhDsaVaults.computeTxDigest(domain, 0.toByte, self, inputs, dataInputs, outputs)

  // ------------------------------------------------------------------------------------------------------------
  // 2. Family 1: P2MR-PQ single-copy vault (W_v2, W_pure, W_v2a) and Rosen 6-of-10 dual-PQ leaves
  // ------------------------------------------------------------------------------------------------------------

  private def followerGuards(inputIdx: String, varIdx: String, rootCheck: String): String =
    s"""      val in0 = INPUTS($inputIdx)
       |      val p0  = in0.propositionBytes
       |      val s0  = SELF.propositionBytes
       |      val c0  = in0.creationInfo._1
       |      val in0ModeOpt = CONTEXT.getVarFromInput[Byte]($varIdx, 0.toByte)
       |      val in0Var7Opt = CONTEXT.getVarFromInput[Coll[Byte]]($varIdx, 7.toByte)
       |      sigmaProp(
       |        INPUTS.size >= 2 && in0.id != SELF.id &&
       |        p0.size == s0.size &&
       |        p0.slice(0, rootOff) == s0.slice(0, rootOff) &&
       |        p0.slice(rootEnd, s0.size) == s0.slice(rootEnd, s0.size) &&
       |        c0 >= 0 && HEIGHT >= c0 && HEIGHT - c0 < 1051200 &&
       |        CONTEXT.getVarFromInput[Short]($varIdx, 127.toByte).isEmpty &&
       |        in0ModeOpt.isDefined && in0Var7Opt.isDefined && in0ModeOpt.get == 0.toByte &&
       |        $rootCheck
       |      )""".stripMargin

  private def p2mrWrapper(followerBlock: String): String =
    s"""{
       |  val modeOpt = getVar[Byte](0)
       |  val mode = if (modeOpt.isDefined) modeOpt.get else (-1).toByte
       |  val sibOpt  = getVar[Coll[Byte]](8)
       |  val saltOpt = getVar[Coll[Byte]](10)
       |  if (sibOpt.isDefined && saltOpt.isDefined && sibOpt.get.size == 32 && saltOpt.get.size == 32) {
       |    val sib  = sibOpt.get
       |    val salt = saltOpt.get
       |    if (mode == 10.toByte) {
       |      val leafOpt = getVar[Coll[Byte]](7)
       |      if (leafOpt.isDefined && blake2b256(tag2 ++ blake2b256(tag0 ++ salt ++ leafOpt.get) ++ sib) == merkleRoot) {
       |        executeFromVar[SigmaProp](7)
       |      } else {
       |        sigmaProp(false)
       |      }
       |    } else if (mode == 0.toByte) {
       |      val leafOpt = getVar[Coll[Byte]](7)
       |      if (leafOpt.isDefined && blake2b256(tag2 ++ sib ++ blake2b256(tag1 ++ salt ++ blake2b256(leafOpt.get))) == merkleRoot) {
       |        executeFromVar[SigmaProp](7)
       |      } else {
       |        sigmaProp(false)
       |      }
       |    } else if (mode == 2.toByte) {
       |$followerBlock
       |    } else {
       |      sigmaProp(false)
       |    }
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin

  private val Wv2RootCheck = "blake2b256(tag2 ++ sib ++ blake2b256(tag1 ++ salt ++ blake2b256(in0Var7Opt.get))) == merkleRoot"

  /**
    * W_v2: var(0) mode 10 = classical leaf, 0 = PQ anchor, 2 = follower delegating to `INPUTS(0)`.
    *
    * Mode 10 fresh-root rollover rule (wallet obligation, not enforceable by the template): a mode 10 spend reveals
    * `C_i`, `s_C` and the sibling `L_Q` on chain, and the classical leaf usually exposes an EC public key. Every
    * output that the wallet keeps after a mode 10 spend (change included) MUST go to a fresh root with fresh,
    * independent `s_C` and `s_Q`, never back to the spent root or to any root that reuses the revealed `(C_i, s_C)`
    * leaf. Otherwise a quantum adversary who recovers the exposed key can spend every later box under that root
    * through the same mode 10 branch, and the reused `L_Q` links the boxes.
    */
  val Wv2Script: String = p2mrWrapper(followerGuards("0", "0.toShort", Wv2RootCheck))

  /**
    * W_v2a (Rosen helper): followers read `anchorIdx: Short` from var(12) and delegate to `INPUTS(anchorIdx)`.
    * The index is range checked (`0 <= anchorIdx < INPUTS.size`) before `INPUTS(anchorIdx)` is read, so a bad index
    * reduces cleanly to `false` instead of raising an index exception.
    */
  val Wv2AnchorIdxScript: String = p2mrWrapper(
    "      val aIdxOpt = getVar[Short](12)\n" +
    "      val aIdx = if (aIdxOpt.isDefined) aIdxOpt.get else (-1).toShort\n" +
    "      if (aIdx >= 0.toShort && aIdx.toInt < INPUTS.size) {\n" +
    followerGuards("aIdx.toInt", "aIdx", Wv2RootCheck).split("\n").map("  " + _).mkString("\n") + "\n" +
    "      } else {\n" +
    "        sigmaProp(false)\n" +
    "      }")

  /** W_pure: r_i = H(0x03 || s_i || H(V)); mode 0 = PQ anchor, 2 = follower. No classical leaf. */
  val WpureScript: String =
    s"""{
       |  val modeOpt = getVar[Byte](0)
       |  val mode = if (modeOpt.isDefined) modeOpt.get else (-1).toByte
       |  val saltOpt = getVar[Coll[Byte]](10)
       |  if (saltOpt.isDefined && saltOpt.get.size == 32) {
       |    val salt = saltOpt.get
       |    if (mode == 0.toByte) {
       |      val leafOpt = getVar[Coll[Byte]](7)
       |      if (leafOpt.isDefined && blake2b256(tag3 ++ salt ++ blake2b256(leafOpt.get)) == merkleRoot) {
       |        executeFromVar[SigmaProp](7)
       |      } else {
       |        sigmaProp(false)
       |      }
       |    } else if (mode == 2.toByte) {
       |${followerGuards("0", "0.toShort", "blake2b256(tag3 ++ salt ++ blake2b256(in0Var7Opt.get)) == merkleRoot")}
       |    } else {
       |      sigmaProp(false)
       |    }
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin

  /** ErgoTree template with a 32 B root constant spliced at `rootOff` (fix-point: `rootOff` is itself a constant). */
  final case class RootTemplate(name: String, bytes: Array[Byte], rootOff: Int) {
    def treeBytes(root: Array[Byte]): Array[Byte] = {
      require(root.length == 32, "root must be 32 B")
      val o = bytes.clone(); System.arraycopy(root, 0, o, rootOff, 32); o
    }
    def tree(root: Array[Byte]): ErgoTree = ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(treeBytes(root))
    def hex: String = Base16.encode(treeBytes(new Array[Byte](32)))
  }

  private val TagsEnv: ScriptEnv = Map("tag0" -> coll(Array(0.toByte)), "tag1" -> coll(Array(1.toByte)),
    "tag2" -> coll(Array(2.toByte)), "tag3" -> coll(Array(3.toByte)))

  def buildRootTemplate(name: String, script: String): RootTemplate = {
    val probe = Blake2b256.hash(ascii(s"probe-root-$name"))
    def compileAt(root: Array[Byte], off: Int): Array[Byte] =
      QuantumVaultContracts.compileV6(script, TagsEnv ++ Map("merkleRoot" -> coll(root), "rootOff" -> CAnyValue(off), "rootEnd" -> CAnyValue(off + 32)))._2
    var off = 0; var it = 0; var tb = compileAt(probe, off)
    while (findUnique(tb, probe) != off && it < 8) { off = findUnique(tb, probe); tb = compileAt(probe, off); it += 1 }
    require(findUnique(tb, probe) == off, s"$name rootOff fix-point failed")
    val t = RootTemplate(name, tb, off)
    for (k <- 1 to 3) {
      val rr = Blake2b256.hash(ascii(s"rand-root-$name-$k"))
      require(Arrays.equals(compileAt(rr, off), t.treeBytes(rr)), s"$name splice parity failed")
    }
    t
  }

  lazy val Wv2Template: RootTemplate         = buildRootTemplate("W_v2", Wv2Script)
  lazy val WpureTemplate: RootTemplate       = buildRootTemplate("W_pure", WpureScript)
  lazy val Wv2AnchorIdxTemplate: RootTemplate = buildRootTemplate("W_v2a", Wv2AnchorIdxScript)

  def leafC(sC: Array[Byte], c: Array[Byte]): Array[Byte]   = h(Array(0.toByte), salt32(sC), c)
  def leafQ(sQ: Array[Byte], hv: Array[Byte]): Array[Byte]  = h(Array(1.toByte), salt32(sQ), hv)
  def wv2Root(lC: Array[Byte], lQ: Array[Byte]): Array[Byte] = h(Array(2.toByte), lC, lQ)
  def wpureRoot(s: Array[Byte], hv: Array[Byte]): Array[Byte] = h(Array(3.toByte), salt32(s), hv)

  /** One W_v2 address: classical leaf `c`, PQ leaf hash `hv = H(V)`, independent salts. No size check on salts (tests build bad ones). */
  final case class P2mrAddress(c: Array[Byte], sC: Array[Byte], sQ: Array[Byte], hv: Array[Byte]) {
    lazy val lC: Array[Byte]   = h(Array(0.toByte), sC, c)
    lazy val lQ: Array[Byte]   = h(Array(1.toByte), sQ, hv)
    lazy val root: Array[Byte] = wv2Root(lC, lQ)
  }

  /** Context-extension maps (var id -> value). `classicalSpend` needs the leaf's own proof (e.g. Schnorr) on top. */
  def classicalSpendVars(a: P2mrAddress): Map[Byte, Any] =
    Map(0.toByte -> ModeClassical, 7.toByte -> a.c, 8.toByte -> a.lQ, 10.toByte -> a.sC)
  def pqAnchorVars(a: P2mrAddress, v: Array[Byte], leafVars: Map[Byte, Any]): Map[Byte, Any] =
    leafVars ++ Map(0.toByte -> ModeAnchor, 7.toByte -> v, 8.toByte -> a.lC, 10.toByte -> a.sQ)
  /**
    * Follower vars. The default `dummy = true` adds the 3 B `sigmaProp(false)` var(7) required by unmodified
    * sigma-rust `e8689340` (eager `DeserializeContext` substitution); `dummy = false` is accepted only by the lazy
    * sigma-state 6.0.3 / 6.0.7 evaluators and is kept for measurements.
    */
  def followerVars(a: P2mrAddress, dummy: Boolean = true, anchorIdx: Option[Short] = None): Map[Byte, Any] =
    Map[Byte, Any](0.toByte -> ModeFollower, 8.toByte -> a.lC, 10.toByte -> a.sQ) ++
      (if (dummy) Map(7.toByte -> FalsePropDummy) else Map.empty) ++ anchorIdx.map(i => 12.toByte -> i)
  def pureAnchorVars(salt: Array[Byte], v: Array[Byte], leafVars: Map[Byte, Any]): Map[Byte, Any] =
    leafVars ++ Map(0.toByte -> ModeAnchor, 7.toByte -> v, 10.toByte -> salt)
  /** W_pure follower vars; `dummy` defaults to the portable 3 B var(7) filler as in [[followerVars]]. */
  def pureFollowerVars(salt: Array[Byte], dummy: Boolean = true): Map[Byte, Any] =
    Map[Byte, Any](0.toByte -> ModeFollower, 10.toByte -> salt) ++ (if (dummy) Map(7.toByte -> FalsePropDummy) else Map.empty)

  def proveDlogLeafAst(pk: sigma.GroupElement): Array[Byte] =
    standalone("{ proveDlog(pk) }", Map("pk" -> CAnyValue[sigma.GroupElement](pk)))

  def rosenClassicalLeafAst(keys: Seq[sigma.GroupElement]): Array[Byte] = {
    require(keys.size == 10, "Rosen classical leaf takes 10 keys")
    standalone(s"{ atLeast(6, Coll(${(0 until 10).map(i => s"proveDlog(g$i)").mkString(", ")})) }",
      keys.zipWithIndex.map { case (k, i) => s"g$i" -> CAnyValue[sigma.GroupElement](k) }.toMap)
  }

  private def rosenPqBody(pksSource: String, guard: String): String =
    s"""{
       |  val sigsOpt = getVar[Coll[Coll[Byte]]](1)
       |  val idxsOpt = getVar[Coll[Int]](2)
       |  $pksSource
       |  if ($guard && pqPks.size == 320 && sigsOpt.isDefined && idxsOpt.isDefined && sigsOpt.get.size == 6 && idxsOpt.get.size == 6) {
       |    val sigs = sigsOpt.get
       |    val idxs = idxsOpt.get
       |$TxDigestBlock
       |    val ordered = idxs(0) >= 0 && idxs(5) <= 9 && idx35.slice(0, 5).forall({ (j: Int) => idxs(j) < idxs(j + 1) })
       |    sigmaProp(msgBytes.size == 32 && ordered && idx35.slice(0, 6).forall({ (j: Int) =>
       |      val sig = sigs(j)
       |      val activePk = pqPks.slice(idxs(j) * 32, idxs(j) * 32 + 32)
       |      val slhOk = {
       |${slhDsaSha2_128sHoistedCoreExpr("        ")}
       |      }
       |      sig.size == 7856 && slhOk
       |    }))
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin

  /** Rosen 6-of-10 SLH-DSA leaf V_R, keys inline: var(1) = 6 sigs, var(2) = 6 strictly ascending key indices. */
  val RosenPqLeafScript: String = rosenPqBody("", "true")

  /**
    * Rosen 6-of-10 SLH-DSA leaf V_RG reading its 10 keys (320 B) from `dataInputs(0).R6` of the box holding exactly
    * one unit of `guardNftId` as its first token (`tokens(0) == (guardNftId, 1L)`). Proposed register layout;
    * Rosen's GuardBox R4/R5 are left untouched.
    *
    * External dependency (stand-in status): V_RG is only as strong as the GuardBox lifecycle it reads. The singleton
    * issuance of `guardNftId`, the GuardBox contract that guards updates of `R6` (10 distinct 32 B SLH-DSA keys) and
    * its key-rotation ceremony are Rosen-owned and do not exist yet; the GuardBox used by the tests is a
    * `sigmaProp(true)` stand-in carrying the NFT. On-chain V_RG cannot check key distinctness inside `R6`; the
    * off-chain inline builder [[rosenPqLeafAst]] does.
    */
  val RosenGuardPqLeafScript: String = rosenPqBody(
    "val gbPksOpt = CONTEXT.dataInputs(0).R6[Coll[Byte]]\n  val pqPks = if (gbPksOpt.isDefined) gbPksOpt.get else z4.slice(0, 0)",
    "CONTEXT.dataInputs(0).tokens.size >= 1 && CONTEXT.dataInputs(0).tokens(0)._1 == guardNftId && CONTEXT.dataInputs(0).tokens(0)._2 == 1L")

  /** Inline Rosen 6-of-10 leaf V_R. The 10 guard keys (`pqPks`, 10 x 32 B) must be pairwise distinct. */
  def rosenPqLeafAst(pqPks: Array[Byte], domain: Array[Byte] = RosenDomainMainnet): Array[Byte] = {
    require(pqPks.length == 320, "10 SLH-DSA pks (320 B) required")
    val guardPks = pqPks.grouped(32).toSeq
    require(guardPks.map(_.toSeq).distinct.size == 10, "the 10 Rosen guard SLH-DSA public keys must be distinct")
    standalone(RosenPqLeafScript, cryptoEnv ++ Map("pqPks" -> coll(pqPks), "vaultDomainTag" -> coll(domain)))
  }

  /** V_R from 10 separate 32 B guard keys (same distinctness check). */
  def rosenPqLeafAstFromKeys(guardPks: Seq[Array[Byte]], domain: Array[Byte] = RosenDomainMainnet): Array[Byte] = {
    require(guardPks.size == 10 && guardPks.forall(_.length == 32), "10 x 32 B guard public keys required")
    rosenPqLeafAst(guardPks.flatten.toArray, domain)
  }

  def rosenGuardPqLeafAst(guardNftId: Array[Byte], domain: Array[Byte] = RosenDomainMainnet): Array[Byte] = {
    require(guardNftId.length == 32, "guardNftId must be 32 B")
    standalone(RosenGuardPqLeafScript, cryptoEnv ++ Map("guardNftId" -> coll(guardNftId), "vaultDomainTag" -> coll(domain)))
  }

  // ------------------------------------------------------------------------------------------------------------
  // 3. Family 2: Quantum Airlock (hardened O(1) fold-free push-to-own-PQ-vault rescue leaf)
  // ------------------------------------------------------------------------------------------------------------

  private val AirlockOutputGuards: String =
    """    OUTPUTS.size == 2 &&
      |    blake2b256(OUTPUTS(0).propositionBytes) == destPropHash &&
      |    OUTPUTS(0).value >= 2000000L &&
      |    OUTPUTS(0).bytesWithoutRef.size <= 825 &&
      |    OUTPUTS(0).R4[Int].isEmpty &&
      |    OUTPUTS(0).creationInfo._1 >= HEIGHT - 5 &&
      |    blake2b256(OUTPUTS(1).propositionBytes) == minerFeePropHash &&
      |    OUTPUTS(1).tokens.size == 0 &&
      |    OUTPUTS(1).value <= 2000000L &&
      |    OUTPUTS(1).bytesWithoutRef.size <= 120 &&
      |    OUTPUTS(1).R4[Int].isEmpty""".stripMargin

  val RescueLeafScript: String =
    s"""{
       |  val rOpt = getVar[Coll[Byte]](11)
       |  sigmaProp(
       |    rOpt.isDefined && rOpt.get.size == 32 && blake2b256(rOpt.get) == rescueSecretHash &&
       |$AirlockOutputGuards &&
       |    (if (INPUTS.size == 1) {
       |      OUTPUTS(0).tokens == SELF.tokens
       |    } else {
       |      INPUTS.forall({ (b: Box) => b.tokens.size == 0 }) && OUTPUTS(0).tokens.size == 0
       |    })
       |  )
       |}""".stripMargin

  def rescueLeafAst(rescueSecretHash: Array[Byte], destPropHash: Array[Byte],
                    minerFeePropHash: Array[Byte] = QuantumVaultContracts.CanonicalMinerFeePropHash): Array[Byte] = {
    require(rescueSecretHash.length == 32 && destPropHash.length == 32 && minerFeePropHash.length == 32, "hashes must be 32 B")
    require(!Arrays.equals(destPropHash, minerFeePropHash), "destPropHash must differ from minerFeePropHash")
    standalone(RescueLeafScript, Map("rescueSecretHash" -> coll(rescueSecretHash), "destPropHash" -> coll(destPropHash),
      "minerFeePropHash" -> coll(minerFeePropHash)))
  }

  def rescueVars(rescueSecret: Array[Byte]): Map[Byte, Any] = Map(11.toByte -> rescueSecret)

  // ------------------------------------------------------------------------------------------------------------
  // 4. Family 3: arm-then-finalize timelock with bounded R5 deadline and instant veto
  // ------------------------------------------------------------------------------------------------------------

  /**
    * Classical arm leaf. The Armed Box must hold at least `4,000,000` nanoERG (`>= 2,000,000` destination floor plus up
    * to `2,000,000` veto fee), so a solo airlock or SLH-DSA veto can always be funded, and its serialized candidate
    * must fit `825 B`. The pure PQ destination `D_A` has a much smaller tree than the Armed Box and carries no
    * registers, so the same tokens then always fit the `825 B` veto destination bound. Tokens beyond that budget
    * must be moved before arming.
    */
  val ArmLeafScript: String =
    """{
      |  val out0 = OUTPUTS(0)
      |  val feeOk = OUTPUTS.size == 1 || (OUTPUTS.size == 2 &&
      |    blake2b256(OUTPUTS(1).propositionBytes) == minerFeePropHash && OUTPUTS(1).tokens.size == 0 && OUTPUTS(1).value <= 2000000L)
      |  val r4 = out0.R4[Coll[Byte]]
      |  val r5 = out0.R5[Long]
      |  val r6 = out0.R6[Coll[Byte]]
      |  val armOk = INPUTS.size == 1 && feeOk &&
      |    blake2b256(out0.propositionBytes) == armedPropHash &&
      |    out0.tokens == SELF.tokens &&
      |    out0.value >= SELF.value - 2000000L && out0.value >= 4000000L &&
      |    out0.bytesWithoutRef.size <= 825 &&
      |    out0.creationInfo._1 >= HEIGHT - 2 &&
      |    r4.isDefined && r4.get.size == 32 &&
      |    r5.isDefined && HEIGHT.toLong + 720L <= r5.get && r5.get <= HEIGHT.toLong + 725L &&
      |    r6.isDefined && r6.get == SELF.id
      |  if (armOk) proveDlog(ownerPk) else sigmaProp(false)
      |}""".stripMargin

  /**
    * Armed Box. Mode 0: permissionless finalize for `R5 <= HEIGHT < R5 + ArmFinalizeMaxDelay` (`21,600` blocks) to the
    * outputs committed in `R4`; past that window the box can only be vetoed to `D_A`. Modes 1 (airlock
    * secret) and 2 (account SLH-DSA verifier `V` from var(7)) are vetoes with one shared output policy: a single
    * input, exactly two outputs, `OUTPUTS(0)` paying the precommitted pure PQ vault `destPropHash` with `SELF.tokens`,
    * `value >= SELF.value - 2,000,000` and `>= 2,000,000`, `<= 825 B`, no `R4[Int]`, fresh creation height, and
    * `OUTPUTS(1)` a canonical token-free miner fee `<= 2,000,000` without `R4[Int]` and `<= 120 B`. A veto can never
    * re-create the Armed Box, return to the resting root or keep the classical arm leaf alive under a rotated root.
    */
  val ArmedBoxScript: String =
    s"""{
       |  val modeOpt = getVar[Byte](0)
       |  val mode = if (modeOpt.isDefined) modeOpt.get else (-1).toByte
       |  if (mode == 0.toByte) {
       |    val r4 = SELF.R4[Coll[Byte]]
       |    val r5 = SELF.R5[Long]
       |    val r6 = SELF.R6[Coll[Byte]]
       |    if (INPUTS.size == 1 && r4.isDefined && r5.isDefined && r6.isDefined && HEIGHT.toLong >= r5.get && HEIGHT.toLong < r5.get + 21600L) {
       |      val outBytes = OUTPUTS.fold(emptyBytes, { (acc: Coll[Byte], bx: Box) => acc ++ bx.bytesWithoutRef.size.toBytes ++ bx.bytesWithoutRef })
       |      sigmaProp(blake2b256(armDomainTag ++ r6.get ++ longToByteArray(r5.get) ++ OUTPUTS.size.toBytes ++ outBytes) == r4.get)
       |    } else {
       |      sigmaProp(false)
       |    }
       |  } else if (mode == 1.toByte || mode == 2.toByte) {
       |    val vetoOk = INPUTS.size == 1 &&
       |  $AirlockOutputGuards &&
       |      OUTPUTS(0).value >= SELF.value - 2000000L &&
       |      OUTPUTS(0).tokens == SELF.tokens
       |    if (mode == 1.toByte) {
       |      val rOpt = getVar[Coll[Byte]](11)
       |      sigmaProp(rOpt.isDefined && rOpt.get.size == 32 && blake2b256(rOpt.get) == rescueSecretHash && vetoOk)
       |    } else {
       |      val vOpt = getVar[Coll[Byte]](7)
       |      if (vOpt.isDefined && blake2b256(vOpt.get) == pqVerifierHash && vetoOk) {
       |        executeFromVar[SigmaProp](7)
       |      } else {
       |        sigmaProp(false)
       |      }
       |    }
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin

  final case class ArmedBox(tree: ErgoTree, treeBytes: Array[Byte]) {
    lazy val propHash: Array[Byte] = Blake2b256.hash(treeBytes)
  }

  def armedBoxTree(rescueSecretHash: Array[Byte], destPropHash: Array[Byte], pqVerifierHash: Array[Byte],
                   armDomain: Array[Byte] = ArmDomainMainnet,
                   minerFeePropHash: Array[Byte] = QuantumVaultContracts.CanonicalMinerFeePropHash): ArmedBox = {
    require(Seq(rescueSecretHash, destPropHash, pqVerifierHash, minerFeePropHash).forall(_.length == 32), "hashes must be 32 B")
    require(!Arrays.equals(destPropHash, minerFeePropHash), "destPropHash must differ from minerFeePropHash")
    val (t, b) = QuantumVaultContracts.compileV6(ArmedBoxScript, Map(
      "emptyBytes" -> coll(Array.emptyByteArray), "armDomainTag" -> coll(armDomain),
      "rescueSecretHash" -> coll(rescueSecretHash), "destPropHash" -> coll(destPropHash),
      "pqVerifierHash" -> coll(pqVerifierHash), "minerFeePropHash" -> coll(minerFeePropHash)))
    ArmedBox(t, b)
  }

  def armLeafAst(ownerPk: sigma.GroupElement, armedPropHash: Array[Byte],
                 minerFeePropHash: Array[Byte] = QuantumVaultContracts.CanonicalMinerFeePropHash): Array[Byte] =
    standalone(ArmLeafScript, Map("ownerPk" -> CAnyValue[sigma.GroupElement](ownerPk),
      "armedPropHash" -> coll(armedPropHash), "minerFeePropHash" -> coll(minerFeePropHash)))

  /** Armed Box finalize vars (mode 0); `dummy` defaults to the portable 3 B var(7) filler. */
  def armFinalizeVars(dummy: Boolean = true): Map[Byte, Any] =
    Map[Byte, Any](0.toByte -> ArmModeFinalize) ++ (if (dummy) Map(7.toByte -> FalsePropDummy) else Map.empty)

  /** Armed Box airlock veto vars (mode 1, var(11) = r); `dummy` defaults to the portable 3 B var(7) filler. */
  def armAirlockVetoVars(rescueSecret: Array[Byte], dummy: Boolean = true): Map[Byte, Any] =
    Map[Byte, Any](0.toByte -> ArmModeAirlockVeto) ++ rescueVars(rescueSecret) ++ (if (dummy) Map(7.toByte -> FalsePropDummy) else Map.empty)

  /** Armed Box SLH-DSA veto vars (mode 2): var(1) = signature, var(7) = account verifier `V`. */
  def armSlhDsaVetoVars(sig: Array[Byte], v: Array[Byte]): Map[Byte, Any] =
    Map[Byte, Any](0.toByte -> ArmModeSlhDsaVeto, 1.toByte -> sig, 7.toByte -> v)

  /** R4 of the Armed Box: commitment to the exact final outputs, domain separated per origin box and deadline. */
  def armOutputsDigest(originBoxId: Array[Byte], deadline: Long, outputs: Seq[ErgoBoxCandidate],
                       armDomain: Array[Byte] = ArmDomainMainnet): Array[Byte] = {
    require(originBoxId.length == 32, "originBoxId must be 32 B")
    val framed = outputs.map { o => val b = o.bytesWithNoRef; int4(b.length) ++ b }.foldLeft(Array.emptyByteArray)(_ ++ _)
    Blake2b256.hash(armDomain ++ originBoxId ++ long8(deadline) ++ int4(outputs.size) ++ framed)
  }

  // ------------------------------------------------------------------------------------------------------------
  // helpers
  // ------------------------------------------------------------------------------------------------------------

  /** Rosen PQ leaf vars: var(1) = signatures, var(2) = strictly ascending key indices. */
  def rosenPqVars(sigs: Seq[Array[Byte]], idxs: Seq[Int]): Map[Byte, Any] = Map(1.toByte -> sigs, 2.toByte -> idxs.toArray)

  /** Byte, Short, Coll[Byte], Coll[Coll[Byte]] (Seq of byte arrays) and Coll[Int] (Array[Int]) values. */
  def contextExtension(vars: Map[Byte, Any]): ContextExtension = ContextExtension(vars.map { case (k, v) =>
    val c: EvaluatedValue[SType] = (v match {
      case b: Byte        => ByteConstant(b)
      case s: Short       => ShortConstant(s)
      case a: Array[Byte] => ByteArrayConstant(a)
      case a: Array[Int]  => Constant[SType](Colls.fromArray(a).asInstanceOf[SType#WrappedType], SCollection(SInt))
      case xs: Seq[_]     => Constant[SType](Colls.fromItems(xs.map(_.asInstanceOf[Array[Byte]].toColl): _*).asInstanceOf[SType#WrappedType],
                               SCollection(SCollection(SByte)))
      case other          => throw new IllegalArgumentException(s"unsupported context var type: ${other.getClass}")
    }).asInstanceOf[EvaluatedValue[SType]]
    k -> c
  })

  /** Big-endian 4 B encodings of the WOTS+ steps `0..14` (the `stepBe4` constant of the Variant C core). */
  val StepBe4: Seq[Array[Byte]] = (0 until 15).map(int4)

  /** Extra environment required by [[slhDsaSha2_128sVariantCCoreExpr]]; unused by Variant B and the frozen templates. */
  def VariantCEnv: ScriptEnv = Map("stepBe4" -> CAnyValue(Colls.fromItems(StepBe4.map(_.toColl): _*)))

  /** Base SLH-DSA environment plus [[VariantCEnv]]; unused entries do not change any compiled tree. */
  def cryptoEnv: ScriptEnv = StatelessSlhDsaVaults.baseCryptoEnv ++ VariantCEnv

  def standalone(script: String, env: ScriptEnv): Array[Byte] =
    QuantumVaultContracts.serializeStandaloneVerifier(QuantumVaultContracts.compileV6(script, env)._1)

  def h(parts: Array[Byte]*): Array[Byte] = Blake2b256.hash(parts.foldLeft(Array.emptyByteArray)(_ ++ _))
  def ascii(s: String): Array[Byte]       = s.getBytes(StandardCharsets.US_ASCII)
  def int4(v: Int): Array[Byte]           = Array((v >>> 24).toByte, (v >>> 16).toByte, (v >>> 8).toByte, v.toByte)
  def long8(v: Long): Array[Byte]         = (0 until 8).map(i => (v >>> (56 - 8 * i)).toByte).toArray

  private def coll(a: Array[Byte]): CAnyValue[_] = CAnyValue(a.toColl)
  private def salt32(s: Array[Byte]): Array[Byte] = { require(s.length == 32, "salt must be 32 B"); s }

  private def findUnique(hay: Array[Byte], needle: Array[Byte]): Int = {
    val hits = (0 to hay.length - needle.length).filter(i => Arrays.equals(Arrays.copyOfRange(hay, i, i + needle.length), needle))
    require(hits.size == 1, s"expected a unique root constant, found ${hits.size}")
    hits.head
  }
}
