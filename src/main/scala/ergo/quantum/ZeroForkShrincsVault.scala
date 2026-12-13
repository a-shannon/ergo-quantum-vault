package ergo.quantum

import org.ergoplatform.{ErgoBox, ErgoBoxCandidate}
import scorex.crypto.hash.Blake2b256
import sigma.Extensions.ArrayOps
import sigma.ast.ErgoTree
import sigma.data.CAnyValue
import sigmastate.interpreter.Interpreter.ScriptEnv

import java.nio.charset.StandardCharsets

/**
  * Zero-fork, dual-path `SHRINCS-SHA256` (`SHRINCS/shrincs-bip@aba7b302fbd97059a52f06c3feb2acde9d3f56e0`,
  * Pure Mode with empty context `0x00 || 0x00`) vault for Ergo Sigma v6 (`treeVersion = 3`),
  * designed to sit behind the canonical `64 B` EIP-0055 Section 7 Rule 2 hash-pinned stub-tree
  * (`executeFromVar[SigmaProp](7)`):
  *
  *   - **Single `48 B` SHRINCS Public Key (`pk_seed[16] || sl_root[16] || sf_root[16]`):**
  *       * Zero `secp256k1`, zero Schnorr proof (`0 B`), zero NFT, zero registers, zero on-chain
  *         leaf-state box. Resting UTXO is a `64 B` stub ErgoTree (`107 B` box, `94`-char Mainnet
  *         P2S address), staying well below `ergo#2251`'s `1,717 B` 32-bit storage-rent overflow.
  *       * **Mode `0` (Dual-Path SHRINCS Spend):** Dispatches on `sig(0)` (`indicator`):
  *           - `indicator in 0..254`: **Stateful FXMSS** (`leafDepth = 255 - indicator`, verifier-agnostic
  *             over FXMSS leaf depths `1..255`, covering `UXMSS` depths `1..255` and `BXMSS` depths
  *             `1..64`, e.g., `548 B` `UXMSS ctr=0`, `693 B` `BXMSS-10`, up to `4,619 B` `UXMSS depth 255`). Enforces exact signature
  *             length (`531 + idxLen + 16 * leafDepth`), unsigned 64-bit `leafIndex < 2^leafDepth`
  *             for `leafDepth < 64`, `H_msg_sf` cross-binding `sl_root`, `WOTS+C` constant-sum
  *             `sum == 240` gate prior to chain hashing, 32 `WOTS+C` chains + `T_32`, and full
  *             `leafDepth`-level FXMSS Merkle climb `== sf_root`.
  *           - `indicator == 255`: **Stateless SLH-DSA Fallback** (exact `5,777 B` signature,
  *             `n=16, h=45, d=5, h'=9, a=13, k=10, w=16, len=35, m=24`). Enforces exact length,
  *             `H_msg_sl` cross-binding `sf_root`, 13-bit FORS (`k=10, a=13`) root reconstruction,
  *             and 5-layer `h'=9` `WOTS-TW` hypertree climb `== sl_root`.
  *       * **Mode `2` (Multi-UTXO Batch Delegation):** Delegates additional UTXOs sharing
  *         `SELF.propositionBytes` to non-expired `INPUTS(0)` (`HEIGHT - creationHeight < 1,051,200`)
  *         so consolidating N UTXOs consumes only ONE stateful FXMSS leaf counter (or one stateless
  *         fallback signature) and `0 B` Schnorr across all inputs.
  *       * **Mode `3` (Solo 3-Year Storage-Rent Refresh):** `INPUTS.size == 1`, `OUTPUTS.size <= 2`,
  *         `succ.R4[Int].isEmpty`, canonical miner fee `<= 0.002 ERG` with `tokens.size == 0`,
  *         zero signatures (permissionless once the refresher holds the standalone verifier AST).
  *
  *   - **Security & Operational Boundaries:**
  *       1. **Stateful OTS Non-Reuse & Single Mode `0` Input Rule (CRITICAL):** Reusing a stateful
  *          FXMSS counter under the same keypair on two distinct transactions (or across two Mode `0`
  *          inputs in the same transaction, which produce distinct `txDigest`s because `SELF.id` is
  *          bound) leaks overlapping `WOTS+C` chain preimages and enables forgery. Wallets MUST
  *          place at most one Mode `0` input per transaction per keypair (delegating extra inputs at
  *          the same address via Mode `2`), apply store-then-sign rollback-resistant counter storage,
  *          and fail closed permanently to the `5,777 B` stateless fallback on restore or conflict.
  *       2. **Transaction ID Malleability (`M1`):** Because no input requires a classical Schnorr
  *          signature authenticating full `messageToSign`, unused `ContextExtension` vars can alter
  *          `tx.id` without altering outputs or `txDigest`. Do not pre-sign unconfirmed child txs
  *          chained off non-Schnorr `tx.id`s; track outputs by content until confirmed.
  *       3. **NIST Category 1 & Pre-Standardization Scope:** SHRINCS targets NIST Category 1
  *          (`n = 16` bytes) and upstream standardization / formal proof (`SHRINCS/Security-Analysis`)
  *          remains in progress. Experimental research implementation; NOT an audit substitute.
  */
object ZeroForkShrincsVault {

  val VerifierVarId: Byte         = StatelessSlhDsaVaults.VerifierVarId // 7
  val ConsensusStoragePeriod: Int = QuantumVaultContracts.ConsensusStoragePeriod
  val DefaultStorageRentAge: Int  = QuantumVaultContracts.DefaultStorageRentAge

  val TemplateId: String = "ergo-shrincs-pure-v1"

  val DomainMainnet: Array[Byte] = "ergo-shrincs-pure-vault/v1/mainnet".getBytes(StandardCharsets.US_ASCII)
  val DomainTestnet: Array[Byte] = "ergo-shrincs-pure-vault/v1/testnet".getBytes(StandardCharsets.US_ASCII)

  /**
    * Single shared exact dual-path `SHRINCS-SHA256` (`SHRINCS/shrincs-bip@aba7b302`,
    * Pure Mode with empty context `0x00 || 0x00`) ErgoScript v6 boolean verifier expression.
    *
    * Expects in scope:
    *   - `activePk: Coll[Byte]` (`48 B`: `pk_seed[16] || sl_root[16] || sf_root[16]`)
    *   - `sig: Coll[Byte]` (`>= 548 B`)
    *   - `msgBytes: Coll[Byte]`
    *   - `pad48`, `z8`, `z4`, `z2`, `idx35` from `baseCryptoEnv`
    */
  def shrincsSha256CoreExpr(indent: String): String = {
    val lines = Seq(
      "val pkSeed     = activePk.slice(0, 16)",
      "val slRoot     = activePk.slice(16, 32)",
      "val sfRoot     = activePk.slice(32, 48)",
      "val pkPad      = pkSeed ++ pad48",
      "val emptyBytes = z4.slice(0, 0)",
      "val emptyInts  = idx35.slice(0, 0)",
      "val idx5       = idx35.slice(0, 5)",
      "val idx9       = idx35.slice(0, 9)",
      "val idx10      = idx35.slice(0, 10)",
      "val idx13      = idx35.slice(0, 13)",
      "val idx15      = idx35.slice(0, 15)",
      "val idx16      = idx35.slice(0, 16)",
      "val idx32      = idx35.slice(0, 32)",
      "val indRaw     = sig(0)",
      "val indicator  = if (indRaw < 0) indRaw.toInt + 256 else indRaw.toInt",
      "if (indicator == 255) {",
      "  if (sig.size == 5777) {",
      "    val r      = sig.slice(1, 17)",
      "    val inner  = sha256(r ++ pkSeed ++ slRoot ++ z2 ++ sfRoot ++ msgBytes)",
      "    val digest = sha256(r ++ pkSeed ++ inner ++ z4)",
      "    val idxTree = byteArrayToLong(z4.slice(0, 3) ++ digest.slice(17, 22)).bitwiseAnd(68719476735L)",
      "    val b22 = digest(22)",
      "    val u22 = if (b22 < 0) b22.toInt + 256 else b22.toInt",
      "    val b23 = digest(23)",
      "    val u23 = if (b23 < 0) b23.toInt + 256 else b23.toInt",
      "    val idxLeaf = (u22 % 2) * 256 + u23",
      "    val tree0Bytes = longToByteArray(idxTree)",
      "    val leaf0Bytes = idxLeaf.toBytes",
      "    val forsTreePrefix = pkPad ++ Coll(0.toByte) ++ tree0Bytes ++ Coll(3.toByte) ++ leaf0Bytes",
      "    val forsRoots = idx10.fold(emptyBytes, { (rootsAcc: Coll[Byte], i: Int) =>",
      "      val bitStart = i * 13",
      "      val bOff     = bitStart / 8",
      "      val shiftR   = 11 - (bitStart % 8)",
      "      val raw0 = digest(bOff)",
      "      val raw1 = digest(bOff + 1)",
      "      val raw2 = digest(bOff + 2)",
      "      val u0   = if (raw0 < 0) raw0.toInt + 256 else raw0.toInt",
      "      val u1   = if (raw1 < 0) raw1.toInt + 256 else raw1.toInt",
      "      val u2   = if (raw2 < 0) raw2.toInt + 256 else raw2.toInt",
      "      val fIdx = (u0 * 65536 + u1 * 256 + u2).shiftRight(shiftR).bitwiseAnd(8191)",
      "      val baseIdx = i * 8192 + fIdx",
      "      val tOff    = 17 + i * 224",
      "      val sk      = sig.slice(tOff, tOff + 16)",
      "      val leafN   = sha256(forsTreePrefix ++ z4 ++ baseIdx.toBytes ++ sk).slice(0, 16)",
      "      val treeRes = idx13.fold((leafN, baseIdx), { (st: (Coll[Byte], Int), j: Int) =>",
      "        val curN    = st._1",
      "        val curIdx  = st._2",
      "        val aOff    = tOff + 16 + j * 16",
      "        val auth    = sig.slice(aOff, aOff + 16)",
      "        val nextIdx = curIdx / 2",
      "        val pair    = if ((curIdx % 2) == 0) curN ++ auth else auth ++ curN",
      "        val nextN   = sha256(forsTreePrefix ++ (j + 1).toBytes ++ nextIdx.toBytes ++ pair).slice(0, 16)",
      "        (nextN, nextIdx)",
      "      })",
      "      rootsAcc ++ treeRes._1",
      "    })",
      "    val forsPk = sha256(pkPad ++ Coll(0.toByte) ++ tree0Bytes ++ Coll(4.toByte) ++ leaf0Bytes ++ z4 ++ z4 ++ forsRoots).slice(0, 16)",
      "    val initFullIdx = idxTree.shiftLeft(9).bitwiseOr(idxLeaf.toLong)",
      "    val htRes = idx5.fold((forsPk, initFullIdx), { (htSt: (Coll[Byte], Long), layer: Int) =>",
      "      val curNode  = htSt._1",
      "      val curFull  = htSt._2",
      "      val curLeaf  = curFull.bitwiseAnd(511L).toInt",
      "      val curTree  = curFull.shiftRight(9)",
      "      val layerOff = 2257 + layer * 704",
      "      val ltPrefix = pkPad ++ Coll(layer.toByte) ++ longToByteArray(curTree)",
      "      val leafB    = curLeaf.toBytes",
      "      val whPrefix = ltPrefix ++ Coll(0.toByte) ++ leafB",
      "      val digRes = idx16.fold((emptyInts, 0), { (dSt: (Coll[Int], Int), bi: Int) =>",
      "        val raw = curNode(bi)",
      "        val u   = if (raw < 0) raw.toInt + 256 else raw.toInt",
      "        val hi  = u / 16",
      "        val lo  = u % 16",
      "        (dSt._1 ++ Coll(hi, lo), dSt._2 + (30 - hi - lo))",
      "      })",
      "      val csum = digRes._2",
      "      val allDigits = digRes._1 ++ Coll((csum / 256) % 16, (csum / 16) % 16, csum % 16)",
      "      val wotsPkParts = idx35.fold(emptyBytes, { (pAcc: Coll[Byte], cIdx: Int) =>",
      "        val d       = allDigits(cIdx)",
      "        val sOff    = layerOff + cIdx * 16",
      "        val sigC    = sig.slice(sOff, sOff + 16)",
      "        val cPrefix = whPrefix ++ cIdx.toBytes",
      "        val endC    = idx15.slice(d, 15).fold(sigC, { (x: Coll[Byte], s: Int) =>",
      "          sha256(cPrefix ++ s.toBytes ++ x).slice(0, 16)",
      "        })",
      "        pAcc ++ endC",
      "      })",
      "      val wotsPk = sha256(ltPrefix ++ Coll(1.toByte) ++ leafB ++ z4 ++ z4 ++ wotsPkParts).slice(0, 16)",
      "      val xtPrefix = ltPrefix ++ Coll(2.toByte) ++ z4",
      "      val xmssRes = idx9.fold((wotsPk, curLeaf), { (xSt: (Coll[Byte], Int), k: Int) =>",
      "        val nCur    = xSt._1",
      "        val lCur    = xSt._2",
      "        val aOff    = layerOff + 560 + k * 16",
      "        val auth    = sig.slice(aOff, aOff + 16)",
      "        val nextIdx = lCur / 2",
      "        val pair    = if ((lCur % 2) == 0) nCur ++ auth else auth ++ nCur",
      "        val nextN   = sha256(xtPrefix ++ (k + 1).toBytes ++ nextIdx.toBytes ++ pair).slice(0, 16)",
      "        (nextN, nextIdx)",
      "      })",
      "      (xmssRes._1, curTree)",
      "    })",
      "    htRes._1 == slRoot",
      "  } else {",
      "    false",
      "  }",
      "} else {",
      "  val leafHeight  = indicator",
      "  val leafDepth   = 255 - leafHeight",
      "  val idxBits     = if (leafDepth < 64) leafDepth else 64",
      "  val idxLen      = (idxBits + 7) / 8",
      "  val expectedLen = 531 + idxLen + leafDepth * 16",
      "  if (sig.size == expectedLen) {",
      "    val leafIdx8 = z8.slice(0, 8 - idxLen) ++ sig.slice(17, 17 + idxLen)",
      "    val leafIdx  = byteArrayToLong(leafIdx8)",
      "    val idxOk    = if (leafDepth >= 64) true else if (leafDepth == 63) leafIdx >= 0L else leafIdx >= 0L && leafIdx < 1L.shiftLeft(leafDepth)",
      "    if (idxOk) {",
      "      val r        = sig.slice(1, 17)",
      "      val leaf9    = sig.slice(0, 1) ++ leafIdx8",
      "      val inner    = sha256(r ++ pkSeed ++ sfRoot ++ leaf9 ++ z2 ++ slRoot ++ msgBytes)",
      "      val hmsg32   = sha256(r ++ pkSeed ++ inner ++ leaf9)",
      "      val fxmssOff = 17 + idxLen",
      "      val counter2 = sig.slice(fxmssOff, fxmssOff + 2)",
      "      val grind16  = sha256(pkPad ++ leaf9 ++ Coll(22.toByte) ++ hmsg32 ++ z8 ++ counter2).slice(0, 16)",
      "      val digRes   = idx16.fold((emptyInts, 0), { (dSt: (Coll[Int], Int), bi: Int) =>",
      "        val raw = grind16(bi)",
      "        val u   = if (raw < 0) raw.toInt + 256 else raw.toInt",
      "        val hi  = u / 16",
      "        val lo  = u % 16",
      "        (dSt._1 ++ Coll(hi, lo), dSt._2 + hi + lo)",
      "      })",
      "      if (digRes._2 == 240) {",
      "        val wotsDigits  = digRes._1",
      "        val sigBase     = fxmssOff + 2",
      "        val whPrefix    = pkPad ++ leaf9 ++ Coll(16.toByte) ++ z4",
      "        val wotsPkParts = idx32.fold(emptyBytes, { (pAcc: Coll[Byte], cIdx: Int) =>",
      "          val d       = wotsDigits(cIdx)",
      "          val sOff    = sigBase + cIdx * 16",
      "          val sigC    = sig.slice(sOff, sOff + 16)",
      "          val cPrefix = whPrefix ++ cIdx.toBytes",
      "          val endC    = idx15.slice(d, 15).fold(sigC, { (x: Coll[Byte], s: Int) =>",
      "            sha256(cPrefix ++ s.toBytes ++ x).slice(0, 16)",
      "          })",
      "          pAcc ++ endC",
      "        })",
      "        val z12      = z8 ++ z4",
      "        val wotsPk   = sha256(pkPad ++ leaf9 ++ Coll(17.toByte) ++ z12 ++ wotsPkParts).slice(0, 16)",
      "        val authBase = sigBase + 512",
      "        val levels   = if (leafDepth <= 35) idx35.slice(0, leafDepth) else idx16.flatMap { (a: Int) => idx16.map { (b: Int) => a * 16 + b } }.slice(0, leafDepth)",
      "        val fxmssRes = levels.fold((wotsPk, leafIdx), { (st: (Coll[Byte], Long), lvl: Int) =>",
      "          val curN    = st._1",
      "          val curIdx  = st._2",
      "          val aOff    = authBase + lvl * 16",
      "          val auth    = sig.slice(aOff, aOff + 16)",
      "          val nextIdx = curIdx.shiftRight(1).bitwiseAnd(9223372036854775807L)",
      "          val pair    = if (curIdx.bitwiseAnd(1L) == 0L) curN ++ auth else auth ++ curN",
      "          val nextH   = (leafHeight + lvl + 1).toBytes.slice(3, 4)",
      "          val nextN   = sha256(pkPad ++ nextH ++ longToByteArray(nextIdx) ++ Coll(18.toByte) ++ z12 ++ pair).slice(0, 16)",
      "          (nextN, nextIdx)",
      "        })",
      "        fxmssRes._1 == sfRoot",
      "      } else {",
      "        false",
      "      }",
      "    } else {",
      "      false",
      "    }",
      "  } else {",
      "    false",
      "  }",
      "}"
    )
    lines.map(indent + _).mkString("\n")
  }

  private val CommonRefreshAndBatchBlock: String =
    """  val modeOpt = getVar[Byte](0)
      |  val mode = if (modeOpt.isDefined) modeOpt.get else (-1).toByte
      |
      |  // Mode 3: Permissionless SOLO Storage-Rent Refresh (strictly INPUTS.size == 1, R4 locked empty)
      |  val isSoloRentRefresh = if (mode == 3.toByte) {
      |    val hasSucc = OUTPUTS.size >= 1 && OUTPUTS.size <= 2
      |    if (hasSucc && INPUTS.size == 1 && SELF.creationInfo._1 >= 0 && HEIGHT - SELF.creationInfo._1 >= storageRentRefreshAge) {
      |      val succ = OUTPUTS(0)
      |      val feeOk = OUTPUTS.size == 1 || (blake2b256(OUTPUTS(1).propositionBytes) == minerFeePropHash && OUTPUTS(1).tokens.size == 0)
      |      feeOk &&
      |      succ.propositionBytes == SELF.propositionBytes &&
      |      succ.tokens == SELF.tokens &&
      |      succ.R4[Int].isEmpty &&
      |      succ.creationInfo._1 >= HEIGHT - 5 &&
      |      succ.value >= SELF.value - 2000000L &&
      |      succ.value <= SELF.value &&
      |      succ.value >= 2000000L &&
      |      succ.bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1
      |    } else {
      |      false
      |    }
      |  } else {
      |    false
      |  }
      |
      |  // Mode 2: Multi-UTXO Batch Delegation to non-expired INPUTS(0) sharing SELF.propositionBytes
      |  val isBatchDelegated = if (mode == 2.toByte) {
      |    INPUTS.size >= 2 &&
      |    INPUTS(0).id != SELF.id &&
      |    INPUTS(0).propositionBytes == SELF.propositionBytes &&
      |    INPUTS(0).creationInfo._1 >= 0 &&
      |    HEIGHT >= INPUTS(0).creationInfo._1 &&
      |    HEIGHT - INPUTS(0).creationInfo._1 < 1051200
      |  } else {
      |    false
      |  }""".stripMargin

  private val CommonTxDigestBlock: String =
    """      val domainInit = blake2b256(
      |        vaultDomainTag ++
      |        Coll(mode) ++
      |        SELF.id ++
      |        SELF.propositionBytes ++
      |        INPUTS.size.toBytes ++
      |        CONTEXT.dataInputs.size.toBytes ++
      |        OUTPUTS.size.toBytes
      |      )
      |      val inputsDig = INPUTS.fold(domainInit, { (acc: Coll[Byte], b: Box) =>
      |        blake2b256(acc ++ b.id)
      |      })
      |      val dataDig = CONTEXT.dataInputs.fold(inputsDig, { (acc: Coll[Byte], b: Box) =>
      |        blake2b256(acc ++ b.id)
      |      })
      |      val msgBytes = OUTPUTS.fold(dataDig, { (acc: Coll[Byte], b: Box) =>
      |        blake2b256(acc ++ b.bytesWithoutRef)
      |      })""".stripMargin

  /** Dual-path Zero-Fork Pure SHRINCS Vault (`0 B` Schnorr, `48 B` PK, Mode 0 / 2 / 3). */
  val ShrincsPureVaultScript: String =
    s"""{
       |$CommonRefreshAndBatchBlock
       |
       |  if (isSoloRentRefresh || isBatchDelegated) {
       |    sigmaProp(true)
       |  } else if (mode == 0.toByte) {
       |    val sigOpt = getVar[Coll[Byte]](1)
       |    if (shrincsPk.size == 48 && sigOpt.isDefined && sigOpt.get.size >= 548) {
       |      val activePk = shrincsPk
       |      val sig = sigOpt.get
       |$CommonTxDigestBlock
       |      val shrincsOk = {
       |${shrincsSha256CoreExpr("        ")}
       |      }
       |      sigmaProp(shrincsOk)
       |    } else {
       |      sigmaProp(false)
       |    }
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin

  /** Test-only raw `(pk48, sig, msg)` verifier sharing the exact `shrincsSha256CoreExpr` for upstream vector cross-checks. */
  private[quantum] val TestOnlyRawShrincsVerifierScript: String =
    s"""{
       |  val pkOpt  = getVar[Coll[Byte]](0)
       |  val sigOpt = getVar[Coll[Byte]](1)
       |  val msgOpt = getVar[Coll[Byte]](2)
       |  if (pkOpt.isDefined && sigOpt.isDefined && msgOpt.isDefined &&
       |      pkOpt.get.size == 48 && sigOpt.get.size >= 548) {
       |    val activePk = pkOpt.get
       |    val sig      = sigOpt.get
       |    val msgBytes = msgOpt.get
       |    val shrincsOk = {
       |${shrincsSha256CoreExpr("      ")}
       |    }
       |    sigmaProp(shrincsOk)
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin

  def baseCryptoEnv: ScriptEnv = Map(
    "pad48" -> CAnyValue(new Array[Byte](48).toColl),
    "z8"    -> CAnyValue(new Array[Byte](8).toColl),
    "z4"    -> CAnyValue(new Array[Byte](4).toColl),
    "z2"    -> CAnyValue(new Array[Byte](2).toColl),
    "idx35" -> CAnyValue((0 until 35).toArray.toColl)
  )

  def domainTag(mainnet: Boolean): Array[Byte] =
    (if (mainnet) DomainMainnet else DomainTestnet).clone()

  def vaultEnv(shrincsPk: Array[Byte], mainnet: Boolean = true): ScriptEnv = {
    require(shrincsPk != null && shrincsPk.length == ShrincsSha256.PkBytes, s"shrincsPk must be ${ShrincsSha256.PkBytes} bytes")
    baseCryptoEnv ++ Map(
      "shrincsPk"             -> CAnyValue(shrincsPk.toColl),
      "vaultDomainTag"        -> CAnyValue(domainTag(mainnet).toColl),
      "minerFeePropHash"      -> CAnyValue(QuantumVaultContracts.CanonicalMinerFeePropHash.toColl),
      "storageRentRefreshAge" -> CAnyValue(DefaultStorageRentAge)
    )
  }

  /**
    * Compiles the dual-path SHRINCS verifier AST (`treeVersion = 3`) and wraps it behind
    * the canonical `64 B` EIP-0055 Section 7 Rule 2 hash-pinned stub ErgoTree (`var(7)`).
    *
    * Returns `(stubTree, stubBytes64, standaloneVerifierAstBytes, p2sAddress)`.
    */
  def buildStubVault(shrincsPk: Array[Byte], mainnet: Boolean = true): (ErgoTree, Array[Byte], Array[Byte], String) = {
    val (inlineTree, _)          = QuantumVaultContracts.compileV6(ShrincsPureVaultScript, vaultEnv(shrincsPk, mainnet))
    val verifierAst              = QuantumVaultContracts.serializeStandaloneVerifier(inlineTree)
    val (stubTree, stubBytes, _) = StatelessSlhDsaVaults.buildStubTreeForAst(verifierAst, VerifierVarId.toInt)
    val addr                     = QuantumVaultContracts.p2sAddress(stubTree, mainnet)
    (stubTree, stubBytes, verifierAst, addr)
  }

  /** Computes the exact injective 32-byte `txDigest` signed by `SHRINCS-SHA256` Mode 0. */
  def computeTxDigest(
      domainTagBytes: Array[Byte],
      mode: Byte,
      selfBox: ErgoBox,
      inputs: IndexedSeq[ErgoBox],
      dataInputs: IndexedSeq[ErgoBox],
      outputs: IndexedSeq[ErgoBoxCandidate]
  ): Array[Byte] =
    StatelessSlhDsaVaults.computeTxDigest(domainTagBytes, mode, selfBox, inputs, dataInputs, outputs)
}
