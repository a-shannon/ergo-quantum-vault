package ergo.quantum

import org.ergoplatform.ErgoAddressEncoder
import sigma.VersionContext
import sigma.ast.ErgoTree
import sigma.ast.syntax._
import sigma.compiler.SigmaCompiler
import sigma.compiler.ir.CompiletimeIRContext
import sigma.data.CAnyValue
import sigma.serialization.ErgoTreeSerializer
import sigmastate.interpreter.Interpreter.ScriptEnv

/**
  * Four zero-fork post-quantum / hash-protected ErgoScript v6 vault contracts.
  *
  * All four compile and execute natively on Ergo mainnet Sigma v6 (ErgoTree version 3)
  * with ZERO consensus fork:
  *   1. Vault A: Consensus-Height Commit-Reveal ("Guy Fawkes") Hash Vault with Anti-Griefing Bond + Storage-Rent Refresh
  *   2. Vault B: Consensus-Enforced Stateful Randomized WOTS+ / XMSS 1-Tx Vault (L1-128 / L3-192 / L5-256) + Storage-Rent Refresh
  *   3. Vault C: Timelocked proveDlog + Instant Stateful WOTS+ PQ Veto Hybrid Vault + Storage-Rent Refresh
  *   4. Vault D: 2-of-3 Post-Quantum Threshold DAO / Bridge Treasury (Independent Per-Guardian XMSS Counters) + Storage-Rent Refresh
  */
object QuantumVaultContracts {

  val DefaultMinTopUpErg: Long       = 100_000_000L // 0.1 ERG anti-spam top-up floor
  val DefaultStorageRentAge: Int     = 788_400      // ~3 years at 2-min blocks (1-year buffer before 4-year Ergo storage rent)
  val DefaultRefreshMaxBackdate: Int = 5            // Prevents creationHeight backdating loop while avoiding 1-block mempool expiry

  /**
    * Compile ErgoScript under Sigma v6 (treeVersion = 3, size bit + segregated constants).
    */
  def compileV6(source: String, env: ScriptEnv = Map.empty): (ErgoTree, Array[Byte]) = {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      implicit val IR: CompiletimeIRContext = new CompiletimeIRContext
      val compiler = SigmaCompiler(ErgoAddressEncoder.MainnetNetworkPrefix)
      val compiled = compiler.compile(env, source)
      val prop     = compiled.buildTree.asSigmaProp
      val header   = ErgoTree.headerWithVersion(ErgoTree.ConstantSegregationHeader, VersionContext.V6SoftForkVersion)
      val tree     = ErgoTree.fromProposition(header, prop)
      val bytes    = ErgoTreeSerializer.DefaultSerializer.serializeErgoTree(tree)
      (tree, bytes)
    }
  }

  def p2sAddress(tree: ErgoTree, mainnet: Boolean): String = {
    val prefix = if (mainnet) ErgoAddressEncoder.MainnetNetworkPrefix else ErgoAddressEncoder.TestnetNetworkPrefix
    val enc    = ErgoAddressEncoder(prefix)
    enc.fromProposition(tree).get.toString
  }

  /**
    * Inline ErgoScript expression verifying a randomized WOTS+ (w=16) + tweakable Merkle proof.
    * Expects in scope:
    *   wRAndSig: Coll[Byte], wPathFlat: Coll[Byte], wSignerSlot: Byte,
    *   wLeafIdx: Int, wExpectedRoot: Coll[Byte], outsDigest: Coll[Byte]
    */
  private def wotsCheckExpr(tier: WotsPlus.SecurityTier, indent: String): String = {
    val n          = tier.hashLen
    val msgChains  = tier.msgChains
    val rPlusSig   = tier.rPlusSigLen
    val byteIdxLit = (0 until n).mkString(", ")
    def h(expr: String): String =
      if (n == 32) s"blake2b256($expr)" else s"blake2b256($expr).slice(0, $n)"

    val lines = Seq(
      s"val sizesOk =",
      s"  wRAndSig.size == $rPlusSig &&",
      s"  wPathFlat.size == treeDepth * $n &&",
      s"  wExpectedRoot.size == $n &&",
      s"  wLeafIdx >= 0 &&",
      s"  wLeafIdx < maxLeaves",
      s"if (sizesOk) {",
      s"  val randR      = wRAndSig.slice(0, $n)",
      s"  val sigFlat    = wRAndSig.slice($n, $rPlusSig)",
      s"  val seedPrefix = vaultNftId ++ Coll(wSignerSlot) ++ longToByteArray(wLeafIdx.toLong)",
      s"  val msgDigest  = ${h("wotsDomainTag ++ randR ++ seedPrefix ++ outsDigest")}",
      s"  val byteIndices = Coll($byteIdxLit)",
      s"  val stepIndices = Coll(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14)",
      s"  val leafInit    = Coll(0.toByte) ++ seedPrefix",
      s"  val msgRes = byteIndices.fold((leafInit, 0), { (st: (Coll[Byte], Int), byteIdx: Int) =>",
      s"    val leafAcc0 = st._1",
      s"    val csum0    = st._2",
      s"    val rawB     = msgDigest(byteIdx)",
      s"    val u        = if (rawB < 0) rawB.toInt + 256 else rawB.toInt",
      s"    val hi       = u / 16",
      s"    val lo       = u % 16",
      s"    val cIdxHi   = byteIdx * 2",
      s"    val sigHi    = sigFlat.slice(cIdxHi * $n, (cIdxHi + 1) * $n)",
      s"    val pkHi     = stepIndices.fold(sigHi, { (cur: Coll[Byte], s: Int) =>",
      s"      if (s >= hi) ${h("seedPrefix ++ Coll(cIdxHi.toByte, s.toByte) ++ cur")} else cur",
      s"    })",
      s"    val leafAcc1 = ${h("leafAcc0 ++ pkHi")}",
      s"    val cIdxLo   = cIdxHi + 1",
      s"    val sigLo    = sigFlat.slice(cIdxLo * $n, (cIdxLo + 1) * $n)",
      s"    val pkLo     = stepIndices.fold(sigLo, { (cur: Coll[Byte], s: Int) =>",
      s"      if (s >= lo) ${h("seedPrefix ++ Coll(cIdxLo.toByte, s.toByte) ++ cur")} else cur",
      s"    })",
      s"    val leafAcc2 = ${h("leafAcc1 ++ pkLo")}",
      s"    (leafAcc2, csum0 + (15 - hi) + (15 - lo))",
      s"  })",
      s"  val leafAccAfterMsg = msgRes._1",
      s"  val csum            = msgRes._2",
      s"  val csDigits        = Coll((csum / 256) % 16, (csum / 16) % 16, csum % 16)",
      s"  val csPositions     = Coll(0, 1, 2)",
      s"  val leafHash = csPositions.fold(leafAccAfterMsg, { (acc: Coll[Byte], pos: Int) =>",
      s"    val d    = csDigits(pos)",
      s"    val cIdx = $msgChains + pos",
      s"    val sigC = sigFlat.slice(cIdx * $n, (cIdx + 1) * $n)",
      s"    val pkC  = stepIndices.fold(sigC, { (cur: Coll[Byte], s: Int) =>",
      s"      if (s >= d) ${h("seedPrefix ++ Coll(cIdx.toByte, s.toByte) ++ cur")} else cur",
      s"    })",
      s"    ${h("acc ++ pkC")}",
      s"  })",
      s"  val merkleRes = treeLevels.fold((leafHash, wLeafIdx), { (st: (Coll[Byte], Int), lvl: Int) =>",
      s"    val curH      = st._1",
      s"    val curIdx    = st._2",
      s"    val sib       = wPathFlat.slice(lvl * $n, (lvl + 1) * $n)",
      s"    val isRight   = (curIdx % 2) == 1",
      s"    val parentIdx = curIdx / 2",
      s"    val nodeTweak = Coll(1.toByte) ++ vaultNftId ++ Coll(wSignerSlot, lvl.toByte) ++ longToByteArray(parentIdx.toLong)",
      s"    val nextH     = if (isRight) ${h("nodeTweak ++ sib ++ curH")}",
      s"                    else ${h("nodeTweak ++ curH ++ sib")}",
      s"    (nextH, parentIdx)",
      s"  })",
      s"  merkleRes._1 == wExpectedRoot",
      s"} else {",
      s"  false",
      s"}"
    )
    lines.map(indent + _).mkString("\n")
  }

  // =================================================================================================
  // VAULT A: Consensus-Height Commit-Reveal ("Guy Fawkes") Hash Vault with Anti-Griefing Bond
  // =================================================================================================
  val CommitRevealVaultScript: String =
    """{
      |  val hasSelfNft =
      |    SELF.tokens.size > 0 &&
      |    SELF.tokens(0)._1 == vaultNftId &&
      |    SELF.tokens(0)._2 == 1L
      |
      |  val secretHash        = SELF.R4[Coll[Byte]].get
      |  val state             = SELF.R5[Int].get
      |  val armedCommitment   = SELF.R6[Coll[Byte]].get
      |  val revealAfterHeight = SELF.R7[Int].get
      |  val spendNonce        = SELF.R8[Int].get
      |
      |  val hasSuccessor = OUTPUTS.size > 0
      |  val succ = if (hasSuccessor) OUTPUTS(0) else SELF
      |
      |  val succSchemaDefined =
      |    hasSuccessor &&
      |    succ.propositionBytes == SELF.propositionBytes &&
      |    succ.tokens.size > 0 &&
      |    succ.tokens(0)._1 == vaultNftId &&
      |    succ.tokens(0)._2 == 1L &&
      |    succ.R4[Coll[Byte]].isDefined &&
      |    succ.R5[Int].isDefined &&
      |    succ.R6[Coll[Byte]].isDefined &&
      |    succ.R7[Int].isDefined &&
      |    succ.R8[Int].isDefined &&
      |    succ.R9[Long].isDefined
      |
      |  // Transition 1: Idle (0) -> Armed (1) with non-backdatable HEIGHT + minDelay and anti-grief bond
      |  val isArm =
      |    hasSelfNft &&
      |    state == 0 &&
      |    succSchemaDefined &&
      |    succ.tokens == SELF.tokens &&
      |    succ.value >= SELF.value + antiGriefBond &&
      |    succ.R4[Coll[Byte]].get == secretHash &&
      |    succ.R5[Int].get == 1 &&
      |    succ.R6[Coll[Byte]].get.size == 32 &&
      |    succ.R7[Int].get >= HEIGHT + minDelay &&
      |    succ.R8[Int].get == spendNonce &&
      |    succ.R9[Long].get == SELF.value
      |
      |  // Transition 2: Armed (1) -> Reveal & Execute after HEIGHT >= revealAfterHeight
      |  val hasRevealVars =
      |    getVar[Coll[Byte]](0).isDefined &&
      |    getVar[Byte](1).isDefined
      |
      |  val isReveal = if (hasSelfNft && state == 1 && HEIGHT >= revealAfterHeight && hasRevealVars) {
      |    val secretS    = getVar[Coll[Byte]](0).get
      |    val isTerminal = getVar[Byte](1).get
      |
      |    val secretOk = secretS.size == 32 && blake2b256(secretS) == secretHash
      |
      |    val outsDigest = OUTPUTS.fold(outputsInitSeed, { (acc: Coll[Byte], b: Box) =>
      |      blake2b256(acc ++ b.bytesWithoutRef)
      |    })
      |
      |    val expectedCommit = blake2b256(
      |      commitDomainTag ++ secretS ++ vaultNftId ++ longToByteArray(spendNonce.toLong) ++ outsDigest
      |    )
      |    val commitOk = expectedCommit == armedCommitment
      |
      |    val modeOk = if (isTerminal == 1.toByte) {
      |      true
      |    } else if (isTerminal == 0.toByte) {
      |      succSchemaDefined &&
      |      succ.R4[Coll[Byte]].get.size == 32 &&
      |      succ.R4[Coll[Byte]].get != secretHash &&
      |      succ.R5[Int].get == 0 &&
      |      succ.R6[Coll[Byte]].get.size == 0 &&
      |      succ.R7[Int].get == 0 &&
      |      succ.R8[Int].get == spendNonce + 1 &&
      |      succ.R9[Long].get == 0L
      |    } else {
      |      false
      |    }
      |
      |    secretOk && commitOk && modeOk
      |  } else {
      |    false
      |  }
      |
      |  // Transition 3: Armed (1) -> Timeout Slash back to Idle (0); vault captures unrevealed bond
      |  val isTimeoutSlash =
      |    hasSelfNft &&
      |    state == 1 &&
      |    HEIGHT >= revealAfterHeight + revealWindow &&
      |    succSchemaDefined &&
      |    succ.tokens == SELF.tokens &&
      |    succ.value >= SELF.value &&
      |    succ.R4[Coll[Byte]].get == secretHash &&
      |    succ.R5[Int].get == 0 &&
      |    succ.R6[Coll[Byte]].get.size == 0 &&
      |    succ.R7[Int].get == 0 &&
      |    succ.R8[Int].get == spendNonce + 1 &&
      |    succ.R9[Long].get == 0L
      |
      |  // Transition 4: Permissionless Storage-Rent Refresh / Top-Up (Idle only, non-backdatable creationHeight)
      |  val isRefreshOrTopUp =
      |    hasSelfNft &&
      |    state == 0 &&
      |    succSchemaDefined &&
      |    succ.tokens == SELF.tokens &&
      |    succ.creationInfo._1 >= HEIGHT - 5 &&
      |    succ.R4[Coll[Byte]].get == secretHash &&
      |    succ.R5[Int].get == 0 &&
      |    succ.R6[Coll[Byte]].get.size == 0 &&
      |    succ.R7[Int].get == 0 &&
      |    succ.R8[Int].get == spendNonce &&
      |    succ.R9[Long].get == 0L &&
      |    (
      |      succ.value >= SELF.value + minTopUp ||
      |      (HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge && succ.value >= SELF.value)
      |    )
      |
      |  sigmaProp(isArm || isReveal || isTimeoutSlash || isRefreshOrTopUp)
      |}""".stripMargin

  // =================================================================================================
  // VAULT B: Consensus-Enforced Stateful Randomized WOTS+ / XMSS 1-Tx Vault + Storage-Rent Refresh
  // =================================================================================================
  def statefulWotsVaultScript(tier: WotsPlus.SecurityTier): String =
    s"""{
       |  val hasSelfNft =
       |    SELF.tokens.size > 0 &&
       |    SELF.tokens(0)._1 == vaultNftId &&
       |    SELF.tokens(0)._2 == 1L
       |
       |  val leafIndex  = SELF.R4[Int].get
       |  val merkleRoot = SELF.R5[Coll[Byte]].get
       |
       |  val hasSucc = OUTPUTS.size > 0
       |  val succ    = if (hasSucc) OUTPUTS(0) else SELF
       |
       |  val succCoreOk =
       |    hasSucc &&
       |    succ.propositionBytes == SELF.propositionBytes &&
       |    succ.tokens.size > 0 &&
       |    succ.tokens(0)._1 == vaultNftId &&
       |    succ.tokens(0)._2 == 1L &&
       |    succ.R4[Int].isDefined &&
       |    succ.R5[Coll[Byte]].isDefined
       |
       |  // Branch 1: Permissionless Storage-Rent Refresh / Top-Up (zero key burned, anti-backdating guard)
       |  val isRefreshOrTopUp =
       |    hasSelfNft &&
       |    succCoreOk &&
       |    succ.tokens == SELF.tokens &&
       |    succ.creationInfo._1 >= HEIGHT - 5 &&
       |    succ.R4[Int].get == leafIndex &&
       |    succ.R5[Coll[Byte]].get == merkleRoot &&
       |    (
       |      succ.value >= SELF.value + minTopUp ||
       |      (HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge && succ.value >= SELF.value)
       |    )
       |
       |  // Branch 2: 1-Tx Atomic Stateful WOTS+ / XMSS Spend
       |  val hasVars =
       |    getVar[Coll[Byte]](0).isDefined &&
       |    getVar[Coll[Byte]](1).isDefined &&
       |    getVar[Byte](2).isDefined
       |
       |  val isWotsSpend = if (!isRefreshOrTopUp && hasSelfNft && hasVars) {
       |    val isTerminal = getVar[Byte](2).get
       |    val continuationOk = if (isTerminal == 1.toByte) {
       |      true
       |    } else if (isTerminal == 0.toByte) {
       |      leafIndex + 1 < maxLeaves &&
       |      succCoreOk &&
       |      succ.R4[Int].get == leafIndex + 1 &&
       |      succ.R5[Coll[Byte]].get == merkleRoot
       |    } else {
       |      false
       |    }
       |
       |    if (continuationOk) {
       |      val outsDigest = OUTPUTS.fold(outputsInitSeed, { (acc: Coll[Byte], b: Box) =>
       |        blake2b256(acc ++ b.bytesWithoutRef)
       |      })
       |      val wRAndSig      = getVar[Coll[Byte]](0).get
       |      val wPathFlat     = getVar[Coll[Byte]](1).get
       |      val wSignerSlot   = 0.toByte
       |      val wLeafIdx      = leafIndex
       |      val wExpectedRoot = merkleRoot
       |${wotsCheckExpr(tier, "      ")}
       |    } else {
       |      false
       |    }
       |  } else {
       |    false
       |  }
       |
       |  sigmaProp(isRefreshOrTopUp || isWotsSpend)
       |}""".stripMargin

  // =================================================================================================
  // VAULT C: Timelocked proveDlog + Instant Stateful WOTS+ PQ Veto Hybrid Vault + Storage-Rent Refresh
  // =================================================================================================
  def hybridTimelockVetoVaultScript(tier: WotsPlus.SecurityTier): String =
    s"""{
       |  val hasSelfNft =
       |    SELF.tokens.size > 0 &&
       |    SELF.tokens(0)._1 == vaultNftId &&
       |    SELF.tokens(0)._2 == 1L
       |
       |  val hotOwnerPk           = SELF.R4[GroupElement].get
       |  val state                = SELF.R5[Int].get
       |  val leafIndex            = SELF.R6[Int].get
       |  val merkleRoot           = SELF.R7[Coll[Byte]].get
       |  val unlockHeight         = SELF.R8[Int].get
       |  val pendingOutputsDigest = SELF.R9[Coll[Byte]].get
       |
       |  val nonInfinityPk = hotOwnerPk != groupGenerator.exp(0.toBigInt)
       |
       |  val hasSucc = OUTPUTS.size > 0
       |  val succ    = if (hasSucc) OUTPUTS(0) else SELF
       |
       |  val succCoreOk =
       |    hasSucc &&
       |    succ.propositionBytes == SELF.propositionBytes &&
       |    succ.tokens.size > 0 &&
       |    succ.tokens(0)._1 == vaultNftId &&
       |    succ.tokens(0)._2 == 1L &&
       |    succ.R4[GroupElement].isDefined &&
       |    succ.R5[Int].isDefined &&
       |    succ.R6[Int].isDefined &&
       |    succ.R7[Coll[Byte]].isDefined &&
       |    succ.R8[Int].isDefined &&
       |    succ.R9[Coll[Byte]].isDefined
       |
       |  // Branch 0: Permissionless Storage-Rent Refresh / Top-Up (Resting state only)
       |  val isRefreshOrTopUp =
       |    hasSelfNft &&
       |    state == 0 &&
       |    succCoreOk &&
       |    succ.tokens == SELF.tokens &&
       |    succ.creationInfo._1 >= HEIGHT - 5 &&
       |    succ.R4[GroupElement].get == hotOwnerPk &&
       |    succ.R5[Int].get == 0 &&
       |    succ.R6[Int].get == leafIndex &&
       |    succ.R7[Coll[Byte]].get == merkleRoot &&
       |    succ.R8[Int].get == 0 &&
       |    succ.R9[Coll[Byte]].get.size == 0 &&
       |    (
       |      succ.value >= SELF.value + minTopUp ||
       |      (HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge && succ.value >= SELF.value)
       |    )
       |
       |  // Branch 1: Everyday Arm (Resting 0 -> TimelockedWithdrawal 1) via proveDlog(hotOwnerPk)
       |  val isHotArm =
       |    hasSelfNft &&
       |    nonInfinityPk &&
       |    state == 0 &&
       |    succCoreOk &&
       |    succ.tokens == SELF.tokens &&
       |    succ.value >= SELF.value &&
       |    succ.R4[GroupElement].get == hotOwnerPk &&
       |    succ.R5[Int].get == 1 &&
       |    succ.R6[Int].get == leafIndex &&
       |    succ.R7[Coll[Byte]].get == merkleRoot &&
       |    succ.R8[Int].get >= HEIGHT + timelockDelay &&
       |    succ.R9[Coll[Byte]].get.size == 32
       |
       |  // Branch 2: Complete Timelocked Withdrawal after HEIGHT >= unlockHeight via proveDlog(hotOwnerPk)
       |  val isHotExecute = if (hasSelfNft && nonInfinityPk && state == 1 && HEIGHT >= unlockHeight) {
       |    val outsDigest = OUTPUTS.fold(outputsInitSeed, { (acc: Coll[Byte], b: Box) =>
       |      blake2b256(acc ++ b.bytesWithoutRef)
       |    })
       |    val digestOk = outsDigest == pendingOutputsDigest
       |    val succValidIfPresent = if (hasSucc && succ.tokens.size > 0 && succ.tokens(0)._1 == vaultNftId) {
       |      succCoreOk &&
       |      succ.R4[GroupElement].get == hotOwnerPk &&
       |      succ.R5[Int].get == 0 &&
       |      succ.R6[Int].get == leafIndex &&
       |      succ.R7[Coll[Byte]].get == merkleRoot &&
       |      succ.R8[Int].get == 0 &&
       |      succ.R9[Coll[Byte]].get.size == 0
       |    } else {
       |      true
       |    }
       |    digestOk && succValidIfPresent
       |  } else {
       |    false
       |  }
       |
       |  // Branch 3: INSTANT Post-Quantum Hash Veto / Escape Pod (works from state 0 OR 1, zero proveDlog!)
       |  val hasPqVars =
       |    getVar[Coll[Byte]](0).isDefined &&
       |    getVar[Coll[Byte]](1).isDefined &&
       |    getVar[Byte](2).isDefined
       |
       |  val isPqVeto = if (hasSelfNft && hasPqVars) {
       |    val isTerminal = getVar[Byte](2).get
       |    val vetoModeOk = if (isTerminal == 1.toByte) {
       |      true
       |    } else if (isTerminal == 0.toByte) {
       |      leafIndex + 1 < maxLeaves &&
       |      succCoreOk &&
       |      succ.R4[GroupElement].get != groupGenerator.exp(0.toBigInt) &&
       |      succ.R5[Int].get == 0 &&
       |      succ.R6[Int].get == leafIndex + 1 &&
       |      succ.R7[Coll[Byte]].get == merkleRoot &&
       |      succ.R8[Int].get == 0 &&
       |      succ.R9[Coll[Byte]].get.size == 0
       |    } else {
       |      false
       |    }
       |
       |    if (vetoModeOk) {
       |      val outsDigest = OUTPUTS.fold(outputsInitSeed, { (acc: Coll[Byte], b: Box) =>
       |        blake2b256(acc ++ b.bytesWithoutRef)
       |      })
       |      val wRAndSig      = getVar[Coll[Byte]](0).get
       |      val wPathFlat     = getVar[Coll[Byte]](1).get
       |      val wSignerSlot   = 0.toByte
       |      val wLeafIdx      = leafIndex
       |      val wExpectedRoot = merkleRoot
       |${wotsCheckExpr(tier, "      ")}
       |    } else {
       |      false
       |    }
       |  } else {
       |    false
       |  }
       |
       |  (sigmaProp(isHotArm || isHotExecute) && proveDlog(hotOwnerPk)) || sigmaProp(isRefreshOrTopUp || isPqVeto)
       |}""".stripMargin

  // =================================================================================================
  // VAULT D: 2-of-3 Post-Quantum Threshold DAO / Bridge Treasury (Single-Copy Verifier via forall!)
  // =================================================================================================
  def thresholdDaoVaultScript(tier: WotsPlus.SecurityTier): String = {
    val n        = tier.hashLen
    val rPlusSig = tier.rPlusSigLen

    s"""{
       |  val hasSelfNft =
       |    SELF.tokens.size > 0 &&
       |    SELF.tokens(0)._1 == vaultNftId &&
       |    SELF.tokens(0)._2 == 1L
       |
       |  val roots   = SELF.R4[Coll[Coll[Byte]]].get
       |  val indices = SELF.R5[Coll[Int]].get
       |  val stateShapeOk = roots.size == 3 && indices.size == 3
       |
       |  val hasSucc = OUTPUTS.size > 0
       |  val succ    = if (hasSucc) OUTPUTS(0) else SELF
       |
       |  val succCoreOk =
       |    hasSucc &&
       |    succ.propositionBytes == SELF.propositionBytes &&
       |    succ.tokens.size > 0 &&
       |    succ.tokens(0)._1 == vaultNftId &&
       |    succ.tokens(0)._2 == 1L &&
       |    succ.R4[Coll[Coll[Byte]]].isDefined &&
       |    succ.R5[Coll[Int]].isDefined
       |
       |  // Branch 1: Permissionless Storage-Rent Refresh / Top-Up (zero guardian keys burned)
       |  val isRefreshOrTopUp =
       |    hasSelfNft &&
       |    stateShapeOk &&
       |    succCoreOk &&
       |    succ.tokens == SELF.tokens &&
       |    succ.creationInfo._1 >= HEIGHT - 5 &&
       |    succ.R4[Coll[Coll[Byte]]].get == roots &&
       |    succ.R5[Coll[Int]].get == indices &&
       |    (
       |      succ.value >= SELF.value + minTopUp ||
       |      (HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge && succ.value >= SELF.value)
       |    )
       |
       |  // Branch 2: 2-of-3 Post-Quantum Threshold Spend (two strictly distinct guardians!)
       |  val hasVars =
       |    getVar[Coll[Byte]](0).isDefined &&
       |    getVar[Coll[Byte]](1).isDefined &&
       |    getVar[Coll[Byte]](2).isDefined
       |
       |  val isThresholdSpend = if (!isRefreshOrTopUp && hasSelfNft && stateShapeOk && hasVars) {
       |    val wA   = getVar[Coll[Byte]](0).get
       |    val wB   = getVar[Coll[Byte]](1).get
       |    val meta = getVar[Coll[Byte]](2).get
       |
       |    val expectedPackedLen = $rPlusSig + treeDepth * $n
       |    val metaShapeOk =
       |      meta.size == 3 &&
       |      wA.size == expectedPackedLen &&
       |      wB.size == expectedPackedLen
       |
       |    if (metaShapeOk) {
       |      val gA         = meta(0).toInt
       |      val gB         = meta(1).toInt
       |      val isTerminal = meta(2)
       |
       |      val guardiansValid =
       |        gA >= 0 && gA < 3 &&
       |        gB >= 0 && gB < 3 &&
       |        gA != gB
       |
       |      if (guardiansValid) {
       |        val idxA   = indices(gA)
       |        val idxB   = indices(gB)
       |        val gOther = 3 - gA - gB // exact non-participating guardian slot in {0, 1, 2}
       |
       |        val continuationOk = if (isTerminal == 1.toByte) {
       |          true
       |        } else if (isTerminal == 0.toByte) {
       |          val nextIndices = if (succCoreOk) succ.R5[Coll[Int]].get else Coll[Int]()
       |          succCoreOk &&
       |          succ.R4[Coll[Coll[Byte]]].get == roots &&
       |          nextIndices.size == 3 &&
       |          idxA + 1 < maxLeaves &&
       |          idxB + 1 < maxLeaves &&
       |          nextIndices(gA) == idxA + 1 &&
       |          nextIndices(gB) == idxB + 1 &&
       |          nextIndices(gOther) == indices(gOther)
       |        } else {
       |          false
       |        }
       |
       |        if (continuationOk) {
       |          val outsDigest = OUTPUTS.fold(outputsInitSeed, { (acc: Coll[Byte], b: Box) =>
       |            blake2b256(acc ++ b.bytesWithoutRef)
       |          })
       |
       |          // Verify BOTH distinct guardians through ONE compact ErgoTree verifier loop!
       |          Coll(0, 1).forall({ (which: Int) =>
       |            val packed        = if (which == 0) wA else wB
       |            val gId           = if (which == 0) gA else gB
       |            val wRAndSig      = packed.slice(0, $rPlusSig)
       |            val wPathFlat     = packed.slice($rPlusSig, expectedPackedLen)
       |            val wSignerSlot   = gId.toByte
       |            val wLeafIdx      = indices(gId)
       |            val wExpectedRoot = roots(gId)
       |${wotsCheckExpr(tier, "            ")}
       |          })
       |        } else {
       |          false
       |        }
       |      } else {
       |        false
       |      }
       |    } else {
       |      false
       |    }
       |  } else {
       |    false
       |  }
       |
       |  sigmaProp(isRefreshOrTopUp || isThresholdSpend)
       |}""".stripMargin
  }

  // =================================================================================================
  // VAULT E: 3-of-5 Post-Quantum Bridge Guard Sign Box + Rosen-Style NFT-Gated Treasury Lock Box
  // =================================================================================================
  // Demonstrates how an existing NFT-gated bridge treasury Lock Box can be upgraded to a pure
  // hash-only 3-of-5 post-quantum Guard quorum with ZERO consensus fork and ZERO changes to the
  // Lock Box contract itself!
  //
  // Two cooperating scripts verified together in a 2-input transaction:
  //   INPUTS(0): BridgeGuardQuorum3of5Script (carries guardNftId in tokens(0))
  //     R4: Coll[Coll[Byte]] guardianRoots       = [root_0 .. root_4] (5 roots, each n bytes)
  //     R5: Coll[Int]        guardianLeafIndices = [idx_0  .. idx_4]  (5 monotonic counters)
  //     Context vars (<= 4 vars):
  //       var 0: Coll[Byte] packedWitnessA
  //       var 1: Coll[Byte] packedWitnessB
  //       var 2: Coll[Byte] packedWitnessC
  //       var 3: Coll[Byte] meta = Coll(gA.toByte, gB.toByte, gC.toByte, isTerminal)
  //   INPUTS(1): NftGatedTreasuryLockScript (pure asset vault — zero hardcoded keys!)
  // =================================================================================================
  val NftGatedTreasuryLockScript: String =
    """{
      |  val guardAuthorized = INPUTS.exists({ (b: Box) =>
      |    b.tokens.size > 0 &&
      |    b.tokens(0)._1 == guardNftId &&
      |    b.tokens(0)._2 == 1L
      |  })
      |  sigmaProp(guardAuthorized)
      |}""".stripMargin

  def bridgeGuardQuorum3of5Script(tier: WotsPlus.SecurityTier): String = {
    val n        = tier.hashLen
    val rPlusSig = tier.rPlusSigLen

    s"""{
       |  val hasSelfNft =
       |    SELF.tokens.size > 0 &&
       |    SELF.tokens(0)._1 == vaultNftId &&
       |    SELF.tokens(0)._2 == 1L
       |
       |  val roots        = SELF.R4[Coll[Coll[Byte]]].get
       |  val indices      = SELF.R5[Coll[Int]].get
       |  val stateShapeOk = roots.size == 5 && indices.size == 5
       |
       |  val hasSucc = OUTPUTS.size > 0
       |  val succ    = if (hasSucc) OUTPUTS(0) else SELF
       |
       |  val succCoreOk =
       |    hasSucc &&
       |    succ.propositionBytes == SELF.propositionBytes &&
       |    succ.tokens.size > 0 &&
       |    succ.tokens(0)._1 == vaultNftId &&
       |    succ.tokens(0)._2 == 1L &&
       |    succ.R4[Coll[Coll[Byte]]].isDefined &&
       |    succ.R5[Coll[Int]].isDefined
       |
       |  // Branch 1: Permissionless Storage-Rent Refresh / Top-Up (zero guardian keys burned)
       |  val isRefreshOrTopUp =
       |    hasSelfNft &&
       |    stateShapeOk &&
       |    succCoreOk &&
       |    succ.tokens == SELF.tokens &&
       |    succ.creationInfo._1 >= HEIGHT - 5 &&
       |    succ.R4[Coll[Coll[Byte]]].get == roots &&
       |    succ.R5[Coll[Int]].get == indices &&
       |    (
       |      succ.value >= SELF.value + minTopUp ||
       |      (HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge && succ.value >= SELF.value)
       |    )
       |
       |  // Branch 2: 3-of-5 Post-Quantum Bridge Guard Quorum Spend (3 strictly distinct guardians!)
       |  val hasVars =
       |    getVar[Coll[Byte]](0).isDefined &&
       |    getVar[Coll[Byte]](1).isDefined &&
       |    getVar[Coll[Byte]](2).isDefined &&
       |    getVar[Coll[Byte]](3).isDefined
       |
       |  val isQuorumSpend = if (!isRefreshOrTopUp && hasSelfNft && stateShapeOk && hasVars) {
       |    val wA   = getVar[Coll[Byte]](0).get
       |    val wB   = getVar[Coll[Byte]](1).get
       |    val wC   = getVar[Coll[Byte]](2).get
       |    val meta = getVar[Coll[Byte]](3).get
       |
       |    val expectedPackedLen = $rPlusSig + treeDepth * $n
       |    val shapeOk =
       |      meta.size == 4 &&
       |      wA.size == expectedPackedLen &&
       |      wB.size == expectedPackedLen &&
       |      wC.size == expectedPackedLen
       |
       |    if (shapeOk) {
       |      val gA         = meta(0).toInt
       |      val gB         = meta(1).toInt
       |      val gC         = meta(2).toInt
       |      val isTerminal = meta(3)
       |
       |      val guardiansValid =
       |        gA >= 0 && gA < 5 &&
       |        gB >= 0 && gB < 5 &&
       |        gC >= 0 && gC < 5 &&
       |        gA != gB && gA != gC && gB != gC
       |
       |      if (guardiansValid) {
       |        val continuationOk = if (isTerminal == 1.toByte) {
       |          true
       |        } else if (isTerminal == 0.toByte) {
       |          val nextIndices = if (succCoreOk) succ.R5[Coll[Int]].get else Coll[Int]()
       |          val slots       = Coll(0, 1, 2, 3, 4)
       |          succCoreOk &&
       |          succ.R4[Coll[Coll[Byte]]].get == roots &&
       |          nextIndices.size == 5 &&
       |          slots.forall({ (slot: Int) =>
       |            val participating = slot == gA || slot == gB || slot == gC
       |            if (participating) {
       |              indices(slot) + 1 < maxLeaves && nextIndices(slot) == indices(slot) + 1
       |            } else {
       |              nextIndices(slot) == indices(slot)
       |            }
       |          })
       |        } else {
       |          false
       |        }
       |
       |        if (continuationOk) {
       |          // Locks ALL outputs of the multi-input transaction (Guard successor + Lock Box change + payout!)
       |          val outsDigest = OUTPUTS.fold(outputsInitSeed, { (acc: Coll[Byte], b: Box) =>
       |            blake2b256(acc ++ b.bytesWithoutRef)
       |          })
       |
       |          Coll(0, 1, 2).forall({ (which: Int) =>
       |            val packed        = if (which == 0) wA else if (which == 1) wB else wC
       |            val gId           = if (which == 0) gA else if (which == 1) gB else gC
       |            val wRAndSig      = packed.slice(0, $rPlusSig)
       |            val wPathFlat     = packed.slice($rPlusSig, expectedPackedLen)
       |            val wSignerSlot   = gId.toByte
       |            val wLeafIdx      = indices(gId)
       |            val wExpectedRoot = roots(gId)
       |${wotsCheckExpr(tier, "            ")}
       |          })
       |        } else {
       |          false
       |        }
       |      } else {
       |        false
       |      }
       |    } else {
       |      false
       |    }
       |  } else {
       |    false
       |  }
       |
       |  sigmaProp(isRefreshOrTopUp || isQuorumSpend)
       |}""".stripMargin
  }

  // =================================================================================================
  // VAULT F: AVL+ Out-of-Order Multi-Device Stateful WOTS+ / XMSS Vault
  // =================================================================================================
  // Solves XMSS's classic sequential-signing bottleneck using Ergo's native consensus AvlTree!
  // Multiple independent devices (e.g., Laptop: leaves 0..255, Hardware Safe: 256..511,
  // Watchtower: 512..1023) can spend in ANY order with ZERO off-chain state sync!
  //
  // Registers on Vault Box (carries singleton NFT in tokens(0)):
  //   R4: Coll[Byte] merkleRoot      (n-byte XMSS Merkle root of 2^treeDepth WOTS+ keys)
  //   R5: AvlTree    usedLeavesTree  (InsertOnly 0x01, keyLength = 32, valueLengthOpt = Some(1))
  //   R6: Int        usedCount       (total consumed leaves; enforces usedCount + 1 < maxLeaves)
  //
  // Context extension vars (strictly <= 4 vars):
  //   var 0: Coll[Byte] rAndSig       (n-byte randomizer R ++ sigFlat)
  //   var 1: Coll[Byte] pathFlat      (treeDepth * n bytes Merkle authentication path)
  //   var 2: Coll[Byte] avlProof      (BatchAVLProver serialized insert proof)
  //   var 3: Long       packedMeta    = leafIdx.toLong * 2L + isTerminal.toLong
  // =================================================================================================
  def avlNullifierWotsVaultScript(tier: WotsPlus.SecurityTier): String =
    s"""{
       |  val hasSelfNft =
       |    SELF.tokens.size > 0 &&
       |    SELF.tokens(0)._1 == vaultNftId &&
       |    SELF.tokens(0)._2 == 1L
       |
       |  val merkleRoot     = SELF.R4[Coll[Byte]].get
       |  val usedLeavesTree = SELF.R5[AvlTree].get
       |  val usedCount      = SELF.R6[Int].get
       |
       |  val hasSucc = OUTPUTS.size > 0
       |  val succ    = if (hasSucc) OUTPUTS(0) else SELF
       |
       |  val succCoreOk =
       |    hasSucc &&
       |    succ.propositionBytes == SELF.propositionBytes &&
       |    succ.tokens.size > 0 &&
       |    succ.tokens(0)._1 == vaultNftId &&
       |    succ.tokens(0)._2 == 1L &&
       |    succ.R4[Coll[Byte]].isDefined &&
       |    succ.R5[AvlTree].isDefined &&
       |    succ.R6[Int].isDefined
       |
       |  // Branch 1: Permissionless Storage-Rent Refresh / Top-Up (preserves exact AvlTree & usedCount!)
       |  val isRefreshOrTopUp =
       |    hasSelfNft &&
       |    succCoreOk &&
       |    succ.tokens == SELF.tokens &&
       |    succ.creationInfo._1 >= HEIGHT - 5 &&
       |    succ.R4[Coll[Byte]].get == merkleRoot &&
       |    succ.R5[AvlTree].get == usedLeavesTree &&
       |    succ.R6[Int].get == usedCount &&
       |    (
       |      succ.value >= SELF.value + minTopUp ||
       |      (HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge && succ.value >= SELF.value)
       |    )
       |
       |  // Branch 2: Out-of-Order Multi-Device WOTS+ Spend with Consensus AVL+ Nullifier Insertion
       |  val hasVars =
       |    getVar[Coll[Byte]](0).isDefined &&
       |    getVar[Coll[Byte]](1).isDefined &&
       |    getVar[Coll[Byte]](2).isDefined &&
       |    getVar[Long](3).isDefined
       |
       |  val isAvlWotsSpend = if (!isRefreshOrTopUp && hasSelfNft && hasVars) {
       |    val packedMeta = getVar[Long](3).get
       |    val metaValid  = packedMeta >= 0L
       |    val leafIdx    = (packedMeta / 2L).toInt
       |    val isTerminal = (packedMeta % 2L).toByte
       |
       |    if (metaValid && leafIdx >= 0 && leafIdx < maxLeaves) {
       |      val avlProof     = getVar[Coll[Byte]](2).get
       |      val nullifierKey = blake2b256(vaultNftId ++ longToByteArray(leafIdx.toLong))
       |      // Consensus AVL+ insert: FAILS (returns None) if leafIdx was EVER used before!
       |      val nextTreeOpt  = usedLeavesTree.insert(Coll((nullifierKey, Coll(1.toByte))), avlProof)
       |
       |      if (nextTreeOpt.isDefined) {
       |        val nextTree = nextTreeOpt.get
       |        val continuationOk = if (isTerminal == 1.toByte) {
       |          true
       |        } else if (isTerminal == 0.toByte) {
       |          usedCount + 1 < maxLeaves &&
       |          succCoreOk &&
       |          succ.R4[Coll[Byte]].get == merkleRoot &&
       |          succ.R5[AvlTree].get == nextTree &&
       |          succ.R6[Int].get == usedCount + 1
       |        } else {
       |          false
       |        }
       |
       |        if (continuationOk) {
       |          val outsDigest = OUTPUTS.fold(outputsInitSeed, { (acc: Coll[Byte], b: Box) =>
       |            blake2b256(acc ++ b.bytesWithoutRef)
       |          })
       |          val wRAndSig      = getVar[Coll[Byte]](0).get
       |          val wPathFlat     = getVar[Coll[Byte]](1).get
       |          val wSignerSlot   = 0.toByte
       |          val wLeafIdx      = leafIdx
       |          val wExpectedRoot = merkleRoot
       |${wotsCheckExpr(tier, "          ")}
       |        } else {
       |          false
       |        }
       |      } else {
       |        false
       |      }
       |    } else {
       |      false
       |    }
       |  } else {
       |    false
       |  }
       |
       |  sigmaProp(isRefreshOrTopUp || isAvlWotsSpend)
       |}""".stripMargin

  // =================================================================================================
  // VAULT G: Pure Hash-Only Post-Quantum Atomic Swap (PQ-HTLC — Zero secp256k1, Zero Merkle Tree!)
  // =================================================================================================
  // Single-use cross-chain or on-chain atomic swap box protected strictly by Blake2b-256 WOTS+.
  // Registers:
  //   R4: Coll[Byte] swapHash           = blake2b256(swapPreimage) (32 bytes)
  //   R5: Coll[Byte] receiverWotsPkLeaf = n-byte 1-time WOTS+ public key (roleSlot = 0)
  //   R6: Coll[Byte] senderWotsPkLeaf   = n-byte 1-time WOTS+ public key (roleSlot = 1)
  //   R7: Int        refundDeadline     = block height after which sender can reclaim
  // Context extension vars (only 2 vars!):
  //   var 0: Coll[Byte] rAndSig      (n-byte randomizer R ++ sigFlat)
  //   var 1: Coll[Byte] swapPreimage (32 bytes for Claim; empty Coll[Byte]() for Refund)
  // =================================================================================================
  def pqHtlcSwapScript(tier: WotsPlus.SecurityTier): String = {
    val n          = tier.hashLen
    val msgChains  = tier.msgChains
    val rPlusSig   = tier.rPlusSigLen
    val byteIdxLit = (0 until n).mkString(", ")
    def h(expr: String): String =
      if (n == 32) s"blake2b256($expr)" else s"blake2b256($expr).slice(0, $n)"

    s"""{
       |  val swapHash           = SELF.R4[Coll[Byte]].get
       |  val receiverWotsPkLeaf = SELF.R5[Coll[Byte]].get
       |  val senderWotsPkLeaf   = SELF.R6[Coll[Byte]].get
       |  val refundDeadline     = SELF.R7[Int].get
       |
       |  val hasVars =
       |    getVar[Coll[Byte]](0).isDefined &&
       |    getVar[Coll[Byte]](1).isDefined
       |
       |  val validSwap = if (hasVars) {
       |    val rAndSig      = getVar[Coll[Byte]](0).get
       |    val swapPreimage = getVar[Coll[Byte]](1).get
       |
       |    val isClaim  = swapPreimage.size == 32 && blake2b256(swapPreimage) == swapHash
       |    val isRefund = swapPreimage.size == 0 && HEIGHT >= refundDeadline
       |
       |    if ((isClaim || isRefund) && rAndSig.size == $rPlusSig) {
       |      val roleSlot   = if (isClaim) 0.toByte else 1.toByte
       |      val expectedPk = if (isClaim) receiverWotsPkLeaf else senderWotsPkLeaf
       |
       |      if (expectedPk.size == $n) {
       |        val outsDigest = OUTPUTS.fold(outputsInitSeed, { (acc: Coll[Byte], b: Box) =>
       |          blake2b256(acc ++ b.bytesWithoutRef)
       |        })
       |
       |        // Key derivation anchors to swapHash (known pre-funding); msgDigest binds SELF.id (prevents cross-HTLC replay!)
       |        val randR      = rAndSig.slice(0, $n)
       |        val sigFlat    = rAndSig.slice($n, $rPlusSig)
       |        val seedPrefix = swapHash ++ Coll(roleSlot) ++ longToByteArray(0L)
       |        val msgDigest  = ${h("wotsDomainTag ++ randR ++ SELF.id ++ seedPrefix ++ outsDigest")}
       |
       |        val byteIndices = Coll($byteIdxLit)
       |        val stepIndices = Coll(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14)
       |        val leafInit    = Coll(0.toByte) ++ seedPrefix
       |
       |        val msgRes = byteIndices.fold((leafInit, 0), { (st: (Coll[Byte], Int), byteIdx: Int) =>
       |          val leafAcc0 = st._1
       |          val csum0    = st._2
       |          val rawB     = msgDigest(byteIdx)
       |          val u        = if (rawB < 0) rawB.toInt + 256 else rawB.toInt
       |          val hi       = u / 16
       |          val lo       = u % 16
       |          val cIdxHi   = byteIdx * 2
       |          val sigHi    = sigFlat.slice(cIdxHi * $n, (cIdxHi + 1) * $n)
       |          val pkHi     = stepIndices.fold(sigHi, { (cur: Coll[Byte], s: Int) =>
       |            if (s >= hi) ${h("seedPrefix ++ Coll(cIdxHi.toByte, s.toByte) ++ cur")} else cur
       |          })
       |          val leafAcc1 = ${h("leafAcc0 ++ pkHi")}
       |          val cIdxLo   = cIdxHi + 1
       |          val sigLo    = sigFlat.slice(cIdxLo * $n, (cIdxLo + 1) * $n)
       |          val pkLo     = stepIndices.fold(sigLo, { (cur: Coll[Byte], s: Int) =>
       |            if (s >= lo) ${h("seedPrefix ++ Coll(cIdxLo.toByte, s.toByte) ++ cur")} else cur
       |          })
       |          val leafAcc2 = ${h("leafAcc1 ++ pkLo")}
       |          (leafAcc2, csum0 + (15 - hi) + (15 - lo))
       |        })
       |
       |        val leafAccAfterMsg = msgRes._1
       |        val csum            = msgRes._2
       |        val csDigits        = Coll((csum / 256) % 16, (csum / 16) % 16, csum % 16)
       |        val csPositions     = Coll(0, 1, 2)
       |
       |        val leafHash = csPositions.fold(leafAccAfterMsg, { (acc: Coll[Byte], pos: Int) =>
       |          val d    = csDigits(pos)
       |          val cIdx = $msgChains + pos
       |          val sigC = sigFlat.slice(cIdx * $n, (cIdx + 1) * $n)
       |          val pkC  = stepIndices.fold(sigC, { (cur: Coll[Byte], s: Int) =>
       |            if (s >= d) ${h("seedPrefix ++ Coll(cIdx.toByte, s.toByte) ++ cur")} else cur
       |          })
       |          ${h("acc ++ pkC")}
       |        })
       |
       |        leafHash == expectedPk
       |      } else {
       |        false
       |      }
       |    } else {
       |      false
       |    }
       |  } else {
       |    false
       |  }
       |
       |  sigmaProp(validSwap)
       |}""".stripMargin
  }

  def pqHtlcEnv(): ScriptEnv = {
    import sigma.Extensions.ArrayOps
    Map(
      "outputsInitSeed" -> CAnyValue(WotsPlus.OutputsInitSeed.toColl),
      "wotsDomainTag"   -> CAnyValue(WotsPlus.WotsDomainTag.toColl)
    )
  }

  def nftGatedLockEnv(guardNftId: Array[Byte]): ScriptEnv = {
    import sigma.Extensions.ArrayOps
    Map("guardNftId" -> CAnyValue(guardNftId.toColl))
  }

  def commitRevealEnv(
      vaultNftId: Array[Byte],
      minDelay: Int = 10,
      revealWindow: Int = 50,
      antiGriefBond: Long = 10_000_000_000L,
      minTopUp: Long = DefaultMinTopUpErg,
      storageRentRefreshAge: Int = DefaultStorageRentAge
  ): ScriptEnv = {
    import sigma.Extensions.ArrayOps
    Map(
      "vaultNftId"            -> CAnyValue(vaultNftId.toColl),
      "minDelay"              -> CAnyValue(minDelay),
      "revealWindow"          -> CAnyValue(revealWindow),
      "antiGriefBond"         -> CAnyValue(antiGriefBond),
      "minTopUp"              -> CAnyValue(minTopUp),
      "storageRentRefreshAge" -> CAnyValue(storageRentRefreshAge),
      "outputsInitSeed"       -> CAnyValue(WotsPlus.OutputsInitSeed.toColl),
      "commitDomainTag"       -> CAnyValue(WotsPlus.CommitDomainTag.toColl)
    )
  }

  def wotsEnv(
      vaultNftId: Array[Byte],
      treeDepth: Int,
      minTopUp: Long = DefaultMinTopUpErg,
      storageRentRefreshAge: Int = DefaultStorageRentAge
  ): ScriptEnv = {
    import sigma.Extensions.ArrayOps
    val levels = (0 until treeDepth).toArray
    Map(
      "vaultNftId"            -> CAnyValue(vaultNftId.toColl),
      "treeDepth"             -> CAnyValue(treeDepth),
      "maxLeaves"             -> CAnyValue(1 << treeDepth),
      "treeLevels"            -> CAnyValue(levels.toColl),
      "minTopUp"              -> CAnyValue(minTopUp),
      "storageRentRefreshAge" -> CAnyValue(storageRentRefreshAge),
      "outputsInitSeed"       -> CAnyValue(WotsPlus.OutputsInitSeed.toColl),
      "wotsDomainTag"         -> CAnyValue(WotsPlus.WotsDomainTag.toColl)
    )
  }

  def hybridVaultEnv(
      vaultNftId: Array[Byte],
      treeDepth: Int,
      timelockDelay: Int = 720,
      minTopUp: Long = DefaultMinTopUpErg,
      storageRentRefreshAge: Int = DefaultStorageRentAge
  ): ScriptEnv =
    wotsEnv(vaultNftId, treeDepth, minTopUp, storageRentRefreshAge) + ("timelockDelay" -> CAnyValue(timelockDelay))
}
