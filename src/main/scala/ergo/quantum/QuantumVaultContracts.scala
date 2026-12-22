package ergo.quantum

import org.ergoplatform.ErgoAddressEncoder
import scorex.crypto.hash.Blake2b256
import scorex.util.encode.Base16
import sigma.VersionContext
import sigma.ast.ErgoTree
import sigma.ast.syntax._
import sigma.compiler.SigmaCompiler
import sigma.compiler.ir.CompiletimeIRContext
import sigma.data.CAnyValue
import sigma.serialization.ErgoTreeSerializer
import sigmastate.interpreter.Interpreter.ScriptEnv

/**
  * Ten zero-fork post-quantum / hash-protected ErgoScript v6 architectures.
  *
  * All ten compile and execute natively on Ergo mainnet Sigma v6 (ErgoTree version 3)
  * with ZERO consensus fork:
  *   Personal Custody:
  *     1. Commit-Reveal Vault: Consensus-height Commit-Reveal ("Guy Fawkes") + Anti-Griefing Bond + Rent Refresh
  *     2. Single-Device Hash Vault: Sequential Randomized WOTS+ / XMSS 1-Tx Vault (L1-128 / L3-192 / L5-256)
  *     3. Hybrid Escape Vault: Timelocked proveDlog + Instant Stateful WOTS+ PQ Veto
  *     4. Multi-Device Hash Vault: AVL+ Out-of-Order Multi-Device XMSS (`AvlTree InsertOnly 0x01`)
  *     5. Inheritance Vault: Sovereign PQ Dead-Man's Switch (heartbeat, will rotation, 1-block veto, 0-sig finalize)
  *   DAOs & Bridges:
  *     6. Fixed 2-of-3 DAO Vault: Independent per-guardian XMSS counters
  *     7. Dynamic Unlimited DAO: Unlimited rotatable committee in a 33-byte `AvlTree (0x07)` (Spend/Add/Revoke/Rotate)
  *     8. 3-of-5 Bridge Guard + NFT-Gated Lock Box: Zero-downtime PQ guard quorum over untouched Lock Box
  *   Payments & Swaps:
  *     9. Atomic Swap Escrow: Pure-hash 1-time WOTS+ HTLC (`swapHash` keygen + `SELF.id` spend binding)
  *    10. Eltoo Payment Channel: Pure-hash bidirectional L2 channel (1,023 off-chain updates, 0-sig timeout finalize)
  */
object QuantumVaultContracts {

  val DefaultStorageRentAge: Int     = 788_400 // ~3 years at 2-min blocks (1-year buffer before 4-year Ergo storage rent)
  val DefaultRefreshMaxBackdate: Int = 5       // Prevents creationHeight backdating loop while avoiding 1-block mempool expiry
  val ConsensusStoragePeriod: Int    = 1_051_200

  /** Official Ergo consensus miner fee ErgoTree (mainnet and testnet, 720-block reward delay). */
  val CanonicalMinerFeeErgoTreeHex: String =
    "1005040004000e36100204a00b08cd0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ea02d192a39a8cc7a701730073011001020402d19683030193a38cc7b2a57300000193c2b2a57301007473027303830108cdeeac93b1a57304"
  val CanonicalMinerFeeErgoTreeBytes: Array[Byte] = Base16.decode(CanonicalMinerFeeErgoTreeHex).get
  val CanonicalMinerFeePropHash: Array[Byte]      = Blake2b256.hash(CanonicalMinerFeeErgoTreeBytes)
  val CanonicalMinerFeeErgoTree: ErgoTree =
    ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(CanonicalMinerFeeErgoTreeBytes)

  /**
    * Compile ErgoScript under Sigma v6 (treeVersion = 3, size bit + segregated constants).
    */
  def compileV6(source: String, env: ScriptEnv = Map.empty): (ErgoTree, Array[Byte]) = this.synchronized {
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
    *   wLeafIdx: Int, wExpectedRoot: Coll[Byte], outsDigest: Coll[Byte],
    *   and the domain identifier `domainVar` (defaults to `vaultNftId`).
    */
  private def wotsCheckExpr(
      tier: WotsPlus.SecurityTier,
      indent: String,
      domainVar: String = "vaultNftId",
      digestVar: String = "outsDigest"
  ): String = {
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
      s"  val seedPrefix = $domainVar ++ Coll(wSignerSlot) ++ longToByteArray(wLeafIdx.toLong)",
      s"  val msgDigest  = ${h(s"wotsDomainTag ++ randR ++ seedPrefix ++ $digestVar")}",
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
      s"    val nodeTweak = Coll(1.toByte) ++ $domainVar ++ Coll(wSignerSlot, lvl.toByte) ++ longToByteArray(parentIdx.toLong)",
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
  // 1. COMMIT-REVEAL VAULT: Consensus-Height Commit-Reveal ("Guy Fawkes") + Anti-Griefing Bond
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
      |  val bonded = SELF.R9[Long].isDefined && SELF.R9[Long].get >= 0L && SELF.value - SELF.R9[Long].get >= antiGriefBond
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
      |    succ.creationInfo._1 >= HEIGHT - 5 &&
      |    succ.value - SELF.value >= antiGriefBond &&
      |    succ.R4[Coll[Byte]].get == secretHash &&
      |    succ.R5[Int].get == 1 &&
      |    succ.R6[Coll[Byte]].get.size == 32 &&
      |    succ.R7[Int].get >= HEIGHT.toLong + minDelay &&
      |    succ.R7[Int].get <= HEIGHT.toLong + minDelay + 5 &&
      |    succ.R8[Int].get == spendNonce &&
      |    succ.R9[Long].get == SELF.value
      |
      |  // Transition 2: Armed (1) -> Reveal & Execute after HEIGHT >= revealAfterHeight
      |  val hasRevealVars =
      |    getVar[Coll[Byte]](0).isDefined &&
      |    getVar[Byte](1).isDefined
      |
      |  val isReveal = if (hasSelfNft && state == 1 && bonded && HEIGHT >= revealAfterHeight && HEIGHT.toLong < revealAfterHeight.toLong + revealWindow && hasRevealVars) {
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
      |    state == 1 && bonded &&
      |    HEIGHT.toLong >= revealAfterHeight.toLong + revealWindow + 10L &&
      |    succ.creationInfo._1 >= HEIGHT - 5 &&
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
      |  // Transition 4: Permissionless SOLO Storage-Rent Refresh (Idle only, >= 3yr age, INPUTS.size == 1, canonical fee output)
      |  val isSoloRentRefresh =
      |    hasSelfNft &&
      |    state == 0 &&
      |    INPUTS.size == 1 &&
      |    OUTPUTS.size <= 2 &&
      |    (OUTPUTS.size == 1 || blake2b256(OUTPUTS(1).propositionBytes) == minerFeePropHash) &&
      |    HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge &&
      |    succSchemaDefined &&
      |    succ.tokens == SELF.tokens &&
      |    succ.creationInfo._1 >= HEIGHT - 5 &&
      |    succ.value >= SELF.value - 2000000L &&
      |    succ.value <= SELF.value &&
      |    succ.value >= 2000000L &&
      |    succ.bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1 &&
      |    succ.R4[Coll[Byte]].get == secretHash &&
      |    succ.R5[Int].get == 0 &&
      |    succ.R6[Coll[Byte]].get.size == 0 &&
      |    succ.R7[Int].get == 0 &&
      |    succ.R8[Int].get == spendNonce &&
      |    succ.R9[Long].get == 0L
      |
      |  sigmaProp(isArm || isReveal || isTimeoutSlash || isSoloRentRefresh)
      |}""".stripMargin

  // =================================================================================================
  // 2. SINGLE-DEVICE HASH VAULT: Consensus-Enforced Sequential WOTS+ / XMSS 1-Tx Vault + Rent Refresh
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
       |  // Branch 1: Permissionless SOLO Storage-Rent Refresh (>= 3yr age, INPUTS.size == 1, canonical fee output)
       |  // Any-height permissionless singleton top-ups are intentionally disallowed to prevent
       |  // arbitrary-height mempool races against owner WOTS+ spends. Once a box reaches 3-year
       |  // refresh maturity, wallets must wait for a refresh to confirm before signing a spend.
       |  // Deposits belong in separate hash-and-root-pinned VaultDepositBox UTXOs merged by the owner.
       |  val isSoloRentRefresh =
       |    hasSelfNft &&
       |    INPUTS.size == 1 &&
       |    OUTPUTS.size <= 2 &&
       |    (OUTPUTS.size == 1 || blake2b256(OUTPUTS(1).propositionBytes) == minerFeePropHash) &&
       |    HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge &&
       |    succCoreOk &&
       |    succ.tokens == SELF.tokens &&
       |    succ.creationInfo._1 >= HEIGHT - 5 &&
       |    succ.value >= SELF.value - 2000000L &&
       |    succ.value <= SELF.value &&
       |    succ.value >= 2000000L &&
       |    succ.bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1 &&
       |    succ.R4[Int].get == leafIndex &&
       |    succ.R5[Coll[Byte]].get == merkleRoot
       |
       |  // Branch 2: 1-Tx Atomic Stateful WOTS+ / XMSS Spend
       |  val hasVars =
       |    getVar[Coll[Byte]](0).isDefined &&
       |    getVar[Coll[Byte]](1).isDefined &&
       |    getVar[Byte](2).isDefined
       |
       |  val isWotsSpend = if (!isSoloRentRefresh && hasSelfNft && hasVars) {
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
       |  sigmaProp(isSoloRentRefresh || isWotsSpend)
       |}""".stripMargin

  // =================================================================================================
  // 3. HYBRID ESCAPE VAULT: Timelocked proveDlog + Instant Stateful WOTS+ PQ Veto + Rent Refresh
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
       |  // Branch 0: Permissionless SOLO Storage-Rent Refresh (Resting state only, >= 3yr age, INPUTS.size == 1, canonical fee output)
       |  val isSoloRentRefresh =
       |    hasSelfNft &&
       |    state == 0 &&
       |    INPUTS.size == 1 &&
       |    OUTPUTS.size <= 2 &&
       |    (OUTPUTS.size == 1 || blake2b256(OUTPUTS(1).propositionBytes) == minerFeePropHash) &&
       |    HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge &&
       |    succCoreOk &&
       |    succ.tokens == SELF.tokens &&
       |    succ.creationInfo._1 >= HEIGHT - 5 &&
       |    succ.value >= SELF.value - 2000000L &&
       |    succ.value <= SELF.value &&
       |    succ.value >= 2000000L &&
       |    succ.bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1 &&
       |    succ.R4[GroupElement].get == hotOwnerPk &&
       |    succ.R5[Int].get == 0 &&
       |    succ.R6[Int].get == leafIndex &&
       |    succ.R7[Coll[Byte]].get == merkleRoot &&
       |    succ.R8[Int].get == 0 &&
       |    succ.R9[Coll[Byte]].get.size == 0
       |
       |  // Branch 1: Everyday Arm (Resting 0 -> TimelockedWithdrawal 1) via proveDlog(hotOwnerPk)
       |  val isHotArm =
       |    succ.creationInfo._1 >= HEIGHT - 5 &&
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
       |    succ.R8[Int].get >= HEIGHT.toLong + timelockDelay &&
       |    succ.R8[Int].get <= HEIGHT.toLong + timelockDelay + 5 &&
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
       |      OUTPUTS.forall({ (b: Box) => b.tokens.forall({ (t: (Coll[Byte], Long)) => t._1 != vaultNftId }) })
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
       |  val isPqVeto = if (!isSoloRentRefresh && hasSelfNft && hasPqVars) {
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
       |  (sigmaProp(isHotArm || isHotExecute) && proveDlog(hotOwnerPk)) || sigmaProp(isSoloRentRefresh || isPqVeto)
       |}""".stripMargin

  // =================================================================================================
  // 4. FIXED 2-OF-3 DAO VAULT: Post-Quantum Threshold Treasury (Single-Copy Verifier via forall!)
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
       |  // Branch 1: Permissionless SOLO Storage-Rent Refresh (>= 3yr age, INPUTS.size == 1, canonical fee output)
       |  val isSoloRentRefresh =
       |    hasSelfNft &&
       |    stateShapeOk &&
       |    INPUTS.size == 1 &&
       |    OUTPUTS.size <= 2 &&
       |    (OUTPUTS.size == 1 || blake2b256(OUTPUTS(1).propositionBytes) == minerFeePropHash) &&
       |    HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge &&
       |    succCoreOk &&
       |    succ.tokens == SELF.tokens &&
       |    succ.creationInfo._1 >= HEIGHT - 5 &&
       |    succ.value >= SELF.value - 2000000L &&
       |    succ.value <= SELF.value &&
       |    succ.value >= 2000000L &&
       |    succ.bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1 &&
       |    succ.R4[Coll[Coll[Byte]]].get == roots &&
       |    succ.R5[Coll[Int]].get == indices
       |
       |  // Branch 2: 2-of-3 Post-Quantum Threshold Spend (two strictly distinct guardians!)
       |  val hasVars =
       |    getVar[Coll[Byte]](0).isDefined &&
       |    getVar[Coll[Byte]](1).isDefined &&
       |    getVar[Coll[Byte]](2).isDefined
       |
       |  val isThresholdSpend = if (!isSoloRentRefresh && hasSelfNft && stateShapeOk && hasVars) {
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
       |  sigmaProp(isSoloRentRefresh || isThresholdSpend)
       |}""".stripMargin
  }

  // =================================================================================================
  // 5. 3-OF-5 BRIDGE GUARD + ROSEN-STYLE NFT-GATED TREASURY LOCK BOX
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
  //   INPUTS(1): NftGatedTreasuryLockScript (pure asset vault - zero hardcoded keys!)
  //
  //   The guard's permissionless refresh requires a single input. The treasury separately
  //   checks guard age because consensus can collect storage rent independently.
  // =================================================================================================
  val NftGatedTreasuryLockScript: String = nftGatedTreasuryLockScript(pinGuardScript = false)

  def nftGatedTreasuryLockScript(pinGuardScript: Boolean): String = {
    val scriptCheck = if (pinGuardScript) "blake2b256(b.propositionBytes) == guardScriptHash &&" else ""
    s"""{
       |  val guardAuthorized = INPUTS.exists({ (b: Box) =>
       |    b.tokens.size > 0 &&
       |    HEIGHT - b.creationInfo._1 < 1051200 &&
       |    $scriptCheck b.tokens(0)._1 == guardNftId &&
       |    b.tokens(0)._2 == 1L
       |  })
       |  sigmaProp(guardAuthorized)
       |}""".stripMargin
  }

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
       |  // Branch 1: Permissionless SOLO Storage-Rent Refresh (strictly INPUTS.size == 1!)
       |  // The solo refresh checks input count. The treasury separately enforces guard age.
       |  // Self-funds <= 0.002 ERG miner fee once every ~3 years (788,400 blocks) with zero keys burned.
       |  val isSoloRentRefresh =
       |    hasSelfNft &&
       |    stateShapeOk &&
       |    INPUTS.size == 1 &&
       |    OUTPUTS.size <= 2 &&
       |    (OUTPUTS.size == 1 || blake2b256(OUTPUTS(1).propositionBytes) == minerFeePropHash) &&
       |    HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge &&
       |    succCoreOk &&
       |    succ.tokens == SELF.tokens &&
       |    succ.creationInfo._1 >= HEIGHT - 5 &&
       |    succ.value >= SELF.value - 2000000L &&
       |    succ.value <= SELF.value &&
       |    succ.value >= 2000000L &&
       |    succ.bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1 &&
       |    succ.R4[Coll[Coll[Byte]]].get == roots &&
       |    succ.R5[Coll[Int]].get == indices
       |
       |  // Branch 2: 3-of-5 Post-Quantum Bridge Guard Quorum Spend (3 strictly distinct guardians!)
       |  val hasVars =
       |    getVar[Coll[Byte]](0).isDefined &&
       |    getVar[Coll[Byte]](1).isDefined &&
       |    getVar[Coll[Byte]](2).isDefined &&
       |    getVar[Coll[Byte]](3).isDefined
       |
       |  val isQuorumSpend = if (!isSoloRentRefresh && hasSelfNft && stateShapeOk && hasVars) {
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
       |          // Locks ALL inputs (by boxId) AND ALL outputs of the multi-input transaction (Guard successor +
       |          // Lock Box change + payout!) so a 3-of-5 signature cannot be replayed against a different treasury box.
       |          val inDigest = INPUTS.fold(outputsInitSeed, { (acc: Coll[Byte], b: Box) =>
       |            blake2b256(acc ++ b.id)
       |          })
       |          val outsDigest = OUTPUTS.fold(inDigest, { (acc: Coll[Byte], b: Box) =>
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
       |  sigmaProp(isSoloRentRefresh || isQuorumSpend)
       |}""".stripMargin
  }

  // =================================================================================================
  // 6. MULTI-DEVICE HASH VAULT: AVL+ Out-of-Order Stateful WOTS+ / XMSS (`InsertOnly 0x01`)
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
       |  // Branch 1: Permissionless SOLO Storage-Rent Refresh (>= 3yr age, INPUTS.size == 1, canonical fee output)
       |  val isSoloRentRefresh =
       |    hasSelfNft &&
       |    INPUTS.size == 1 &&
       |    OUTPUTS.size <= 2 &&
       |    (OUTPUTS.size == 1 || blake2b256(OUTPUTS(1).propositionBytes) == minerFeePropHash) &&
       |    HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge &&
       |    succCoreOk &&
       |    succ.tokens == SELF.tokens &&
       |    succ.creationInfo._1 >= HEIGHT - 5 &&
       |    succ.value >= SELF.value - 2000000L &&
       |    succ.value <= SELF.value &&
       |    succ.value >= 2000000L &&
       |    succ.bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1 &&
       |    succ.R4[Coll[Byte]].get == merkleRoot &&
       |    succ.R5[AvlTree].get == usedLeavesTree &&
       |    succ.R6[Int].get == usedCount
       |
       |  // Branch 2: Out-of-Order Multi-Device WOTS+ Spend with Consensus AVL+ Nullifier Insertion
       |  val hasVars =
       |    getVar[Coll[Byte]](0).isDefined &&
       |    getVar[Coll[Byte]](1).isDefined &&
       |    getVar[Coll[Byte]](2).isDefined &&
       |    getVar[Long](3).isDefined
       |
       |  val isAvlWotsSpend = if (!isSoloRentRefresh && hasSelfNft && hasVars) {
       |    val packedMeta = getVar[Long](3).get
       |    val metaValid  = packedMeta >= 0L && packedMeta < maxLeaves.toLong * 2L
       |
       |    if (metaValid) {
       |      val leafIdx      = (packedMeta / 2L).toInt
       |      val isTerminal   = (packedMeta % 2L).toByte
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
       |  sigmaProp(isSoloRentRefresh || isAvlWotsSpend)
       |}""".stripMargin

  // =================================================================================================
  // 7. ATOMIC SWAP ESCROW: Pure Hash-Only Post-Quantum HTLC (Zero secp256k1, Zero Merkle Tree!)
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

  // =================================================================================================
  // 8. DYNAMIC UNLIMITED DAO: Unlimited-Committee Post-Quantum DAO (`AvlTree 0x07`)
  // =================================================================================================
  // Stores an unlimited, dynamically rotatable committee of post-quantum guardians inside a constant
  // 33-byte on-chain AvlTree register! Each entry maps:
  //   key   (32 bytes)   = blake2b256(vaultNftId ++ longToByteArray(guardianId))
  //   value (n + 8 bytes)= merkleRoot(n bytes) ++ longToByteArray(leafIndex)
  //
  // Supports 4 consensus-verified 2-of-N governance actions + permissionless storage-rent refresh:
  //   Action 0: 2-of-N Treasury Spend (advances both signers' leaf counters, or terminal sweep)
  //   Action 1: Add Guardian (`AvlTree.insert` new guardian at leafIndex 0; `memberCount + 1`)
  //   Action 2: Revoke Compromised Guardian (`AvlTree.remove` target; enforces `memberCount > 2`)
  //   Action 3: Rotate Guardian Root (`AvlTree.update` target to distinct fresh root + leafIndex 0)
  // =================================================================================================
  def dynamicAvlDaoVaultScript(tier: WotsPlus.SecurityTier): String = {
    val n        = tier.hashLen
    val rPlusSig = tier.rPlusSigLen
    val valLen   = n + 8

    s"""{
       |  val hasSelfNft =
       |    SELF.tokens.size > 0 &&
       |    SELF.tokens(0)._1 == vaultNftId &&
       |    SELF.tokens(0)._2 == 1L
       |
       |  val committeeTree = SELF.R4[AvlTree].get
       |  val memberCount   = SELF.R5[Int].get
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
       |    succ.R4[AvlTree].isDefined &&
       |    succ.R5[Int].isDefined
       |
       |  // Branch 1: Permissionless SOLO Storage-Rent Refresh (>= 3yr age, INPUTS.size == 1, canonical fee output)
       |  val isSoloRentRefresh =
       |    hasSelfNft &&
       |    memberCount >= 2 &&
       |    INPUTS.size == 1 &&
       |    OUTPUTS.size <= 2 &&
       |    (OUTPUTS.size == 1 || blake2b256(OUTPUTS(1).propositionBytes) == minerFeePropHash) &&
       |    HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge &&
       |    succCoreOk &&
       |    succ.tokens == SELF.tokens &&
       |    succ.creationInfo._1 >= HEIGHT - 5 &&
       |    succ.value >= SELF.value - 2000000L &&
       |    succ.value <= SELF.value &&
       |    succ.value >= 2000000L &&
       |    succ.bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1 &&
       |    succ.R4[AvlTree].get == committeeTree &&
       |    succ.R5[Int].get == memberCount
       |
       |  // Branch 2: Dynamic 2-of-N Governance / Treasury Action via AvlTree (0x07)
       |  val hasVars =
       |    getVar[Coll[Byte]](0).isDefined &&
       |    getVar[Coll[Byte]](1).isDefined &&
       |    getVar[Coll[Byte]](2).isDefined &&
       |    getVar[Coll[Byte]](3).isDefined
       |
       |  val isDynamicDaoAction = if (!isSoloRentRefresh && hasSelfNft && memberCount >= 2 && hasVars) {
       |    val wA        = getVar[Coll[Byte]](0).get
       |    val wB        = getVar[Coll[Byte]](1).get
       |    val avlPacked = getVar[Coll[Byte]](2).get
       |    val meta      = getVar[Coll[Byte]](3).get
       |
       |    val expectedPackedLen = $rPlusSig + treeDepth * $n
       |    val basicShapeOk =
       |      wA.size == expectedPackedLen &&
       |      wB.size == expectedPackedLen &&
       |      avlPacked.size >= 4 &&
       |      meta.size >= 26
       |
       |    if (basicShapeOk) {
       |      val action     = meta(0)
       |      val isTerminal = meta(1)
       |      val gA         = byteArrayToLong(meta.slice(2, 10))
       |      val gB         = byteArrayToLong(meta.slice(10, 18))
       |      val targetG    = byteArrayToLong(meta.slice(18, 26))
       |
       |      val b0 = avlPacked(0)
       |      val b1 = avlPacked(1)
       |      val u0 = if (b0 < 0) b0.toInt + 256 else b0.toInt
       |      val u1 = if (b1 < 0) b1.toInt + 256 else b1.toInt
       |      val lookupLen = u0 * 256 + u1
       |
       |      val lookupBoundsOk = 2 + lookupLen + 2 <= avlPacked.size
       |      val idsValid       = gA >= 0L && gB >= 0L && gA != gB && targetG >= 0L
       |
       |      if (lookupBoundsOk && idsValid) {
       |        val lookupProof = avlPacked.slice(2, 2 + lookupLen)
       |        val upOff       = 2 + lookupLen
       |        val b2          = avlPacked(upOff)
       |        val b3          = avlPacked(upOff + 1)
       |        val u2          = if (b2 < 0) b2.toInt + 256 else b2.toInt
       |        val u3          = if (b3 < 0) b3.toInt + 256 else b3.toInt
       |        val updateLen   = u2 * 256 + u3
       |        val mutOff      = upOff + 2 + updateLen
       |
       |        if (mutOff <= avlPacked.size) {
       |          val updateProof = avlPacked.slice(upOff + 2, mutOff)
       |          val mutProof    = avlPacked.slice(mutOff, avlPacked.size)
       |
       |          val keyA      = blake2b256(vaultNftId ++ longToByteArray(gA))
       |          val keyB      = blake2b256(vaultNftId ++ longToByteArray(gB))
       |          val targetKey = blake2b256(vaultNftId ++ longToByteArray(targetG))
       |
       |          val lookupKeys = if (action == 3.toByte) Coll(keyA, keyB, targetKey) else Coll(keyA, keyB)
       |          val lookedUp   = committeeTree.getMany(lookupKeys, lookupProof)
       |
       |          if (lookedUp.size == lookupKeys.size && lookedUp(0).isDefined && lookedUp(1).isDefined) {
       |            val valA = lookedUp(0).get
       |            val valB = lookedUp(1).get
       |            if (valA.size == $valLen && valB.size == $valLen) {
       |              val rootA    = valA.slice(0, $n)
       |              val idxALong = byteArrayToLong(valA.slice($n, $valLen))
       |              val rootB    = valB.slice(0, $n)
       |              val idxBLong = byteArrayToLong(valB.slice($n, $valLen))
       |
       |              val leafBoundsOk = idxALong >= 0L && idxALong < maxLeaves.toLong && idxBLong >= 0L && idxBLong < maxLeaves.toLong
       |              if (leafBoundsOk) {
       |                val idxA = idxALong.toInt
       |                val idxB = idxBLong.toInt
       |                val stateTransitionOk = if (action == 0.toByte && isTerminal == 1.toByte && meta.size == 26) {
       |                  true
       |                } else if (isTerminal == 0.toByte) {
       |                  val aRotated   = action == 3.toByte && targetG == gA
       |                  val bRotated   = action == 3.toByte && targetG == gB
       |                  val idxGuardOk = (aRotated || idxA + 1 < maxLeaves) && (bRotated || idxB + 1 < maxLeaves)
       |
       |                  if (idxGuardOk) {
       |                    val nextValA = rootA ++ longToByteArray((idxA + 1).toLong)
       |                    val nextValB = rootB ++ longToByteArray((idxB + 1).toLong)
       |                    val t1Opt    = committeeTree.update(Coll((keyA, nextValA), (keyB, nextValB)), updateProof)
       |
       |                    if (t1Opt.isDefined) {
       |                      val t1 = t1Opt.get
       |                      if (action == 0.toByte && meta.size == 26) {
       |                        // Action 0: Treasury Spend (continue DAO with incremented signer counters)
       |                        succCoreOk &&
       |                        succ.R4[AvlTree].get == t1 &&
       |                        succ.R5[Int].get == memberCount
       |                      } else if (action == 1.toByte && meta.size == 26 + $n) {
       |                        // Action 1: Add Guardian (insert new key at leafIndex 0; memberCount + 1)
       |                        val newRoot = meta.slice(26, 26 + $n)
       |                        val t2Opt   = t1.insert(Coll((targetKey, newRoot ++ longToByteArray(0L))), mutProof)
       |                        t2Opt.isDefined &&
       |                        succCoreOk &&
       |                        succ.tokens == SELF.tokens &&
       |                        succ.value >= SELF.value &&
       |                        succ.R4[AvlTree].get == t2Opt.get &&
       |                        succ.R5[Int].get == memberCount + 1
       |                      } else if (action == 2.toByte && meta.size == 26 && memberCount > 2 && targetG != gA && targetG != gB) {
       |                        // Action 2: Revoke Compromised Guardian (remove target; never drop below 2!)
       |                        val t2Opt = t1.remove(Coll(targetKey), mutProof)
       |                        t2Opt.isDefined &&
       |                        succCoreOk &&
       |                        succ.tokens == SELF.tokens &&
       |                        succ.value >= SELF.value &&
       |                        succ.R4[AvlTree].get == t2Opt.get &&
       |                        succ.R5[Int].get == memberCount - 1
       |                      } else if (action == 3.toByte && meta.size == 26 + $n && lookedUp(2).isDefined) {
       |                        // Action 3: Rotate Guardian Root (distinct new root + reset counter to 0!)
       |                        val oldTargetVal = lookedUp(2).get
       |                        val newRoot      = meta.slice(26, 26 + $n)
       |                        if (oldTargetVal.size == $valLen && newRoot != oldTargetVal.slice(0, $n)) {
       |                          val t2Opt = t1.update(Coll((targetKey, newRoot ++ longToByteArray(0L))), mutProof)
       |                          t2Opt.isDefined &&
       |                          succCoreOk &&
       |                          succ.tokens == SELF.tokens &&
       |                          succ.value >= SELF.value &&
       |                          succ.R4[AvlTree].get == t2Opt.get &&
       |                          succ.R5[Int].get == memberCount
       |                        } else {
       |                          false
       |                        }
       |                      } else {
       |                        false
       |                      }
       |                    } else {
       |                      false
       |                    }
       |                  } else {
       |                    false
       |                  }
       |                } else {
       |                  false
       |                }
       |
       |                if (stateTransitionOk) {
       |                  val outsDigest = OUTPUTS.fold(outputsInitSeed, { (acc: Coll[Byte], b: Box) =>
       |                    blake2b256(acc ++ b.bytesWithoutRef)
       |                  })
       |
       |                  // Verify BOTH distinct AVL-authenticated guardians via ONE compact WOTS+ verifier!
       |                  Coll(0, 1).forall({ (which: Int) =>
       |                    val packed        = if (which == 0) wA else wB
       |                    val wDomainId     = if (which == 0) keyA else keyB
       |                    val wRAndSig      = packed.slice(0, $rPlusSig)
       |                    val wPathFlat     = packed.slice($rPlusSig, expectedPackedLen)
       |                    val wSignerSlot   = 0.toByte
       |                    val wLeafIdx      = if (which == 0) idxA else idxB
       |                    val wExpectedRoot = if (which == 0) rootA else rootB
       |${wotsCheckExpr(tier, "                    ", domainVar = "wDomainId")}
       |                  })
       |                } else {
       |                  false
       |                }
       |              } else {
       |                false
       |              }
       |            } else {
       |              false
       |            }
       |          } else {
       |            false
       |          }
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
       |  sigmaProp(isSoloRentRefresh || isDynamicDaoAction)
       |}""".stripMargin
  }

  // =================================================================================================
  // 9. ELTOO PAYMENT CHANNEL: Post-Quantum Bidirectional L2 Channel (Zero-Fork, Pure Blake2b-256!)
  // =================================================================================================
  // Two parties (Alice slot 0, Bob slot 1) exchange up to `maxLeaves - 1` (1,023) instant off-chain
  // micropayments with ZERO secp256k1, ZERO toxic revocation state, and O(1) watchtower storage!
  // Leaf `maxLeaves - 1` (1023) is reserved strictly for 1-tx Instant Cooperative Close.
  //
  // Registers on Channel Box (carries singleton Channel NFT in tokens(0)):
  //   R4: Coll[Byte] aliceRoot           (n-byte XMSS Merkle root, signerSlot = 0)
  //   R5: Coll[Byte] bobRoot             (n-byte XMSS Merkle root, signerSlot = 1)
  //   R6: Coll[Byte] alicePayoutPropHash (32-byte blake2b256(alicePayoutPropositionBytes))
  //   R7: Coll[Byte] bobPayoutPropHash   (32-byte blake2b256(bobPayoutPropositionBytes))
  //   R8: Coll[Int]  channelState        = Coll(status, claimedSeq, disputeDeadline)
  //   R9: Coll[Long] balances            = Coll(claimedAliceBal, claimedBobBal)
  //
  // Context extension vars (only 3 vars on signed paths; 0 vars on Timeout Finalize & Rent Refresh!):
  //   var 0: Coll[Byte] packedAlice (rPlusSig + treeDepth * n)
  //   var 1: Coll[Byte] packedBob   (rPlusSig + treeDepth * n)
  //   var 2: Coll[Long] meta        = Coll(mode, seq, aliceBal, bobBal)
  //     mode 0: Cooperative Close (instant 1-tx settlement; leaf = maxLeaves - 1; signs outsDigest)
  //     mode 1: Unilateral Close (status 0 -> 1; 0 <= seq < maxLeaves - 1; signs channelStateDigest)
  //     mode 2: Eltoo Challenge / Supersede (status 1 -> 1 while HEIGHT < deadline; seq > claimedSeq)
  // =================================================================================================
  def pqEltooChannelScript(tier: WotsPlus.SecurityTier): String = {
    val n        = tier.hashLen
    val rPlusSig = tier.rPlusSigLen

    s"""{
       |  val hasSelfNft =
       |    SELF.tokens.size == 1 &&
       |    SELF.tokens(0)._1 == vaultNftId &&
       |    SELF.tokens(0)._2 == 1L
       |
       |  val aliceRoot     = SELF.R4[Coll[Byte]].get
       |  val bobRoot       = SELF.R5[Coll[Byte]].get
       |  val alicePropHash = SELF.R6[Coll[Byte]].get
       |  val bobPropHash   = SELF.R7[Coll[Byte]].get
       |  val chState       = SELF.R8[Coll[Int]].get
       |  val chBals        = SELF.R9[Coll[Long]].get
       |
       |  val stateShapeOk = chState.size == 3 && chBals.size == 2
       |  val status       = if (stateShapeOk) chState(0) else -1
       |  val claimedSeq   = if (stateShapeOk) chState(1) else -1
       |  val deadline     = if (stateShapeOk) chState(2) else 0
       |  val claimedA     = if (stateShapeOk) chBals(0) else 0L
       |  val claimedB     = if (stateShapeOk) chBals(1) else 0L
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
       |    succ.R5[Coll[Byte]].isDefined &&
       |    succ.R6[Coll[Byte]].isDefined &&
       |    succ.R7[Coll[Byte]].isDefined &&
       |    succ.R8[Coll[Int]].isDefined &&
       |    succ.R9[Coll[Long]].isDefined
       |
       |  val succIdentityPreserved =
       |    succCoreOk &&
       |    succ.tokens == SELF.tokens &&
       |    succ.R4[Coll[Byte]].get == aliceRoot &&
       |    succ.R5[Coll[Byte]].get == bobRoot &&
       |    succ.R6[Coll[Byte]].get == alicePropHash &&
       |    succ.R7[Coll[Byte]].get == bobPropHash
       |
       |  // Branch 0: Value-Neutral Storage-Rent Refresh (Open status == 0 only, >= 3yr age, succ.value == SELF.value)
       |  // An optional bare P2PK input pays the fee and receives its own change.
       |  val isBareP2PK = { (p: Coll[Byte]) =>
       |    (p.size == 36 && p(0) >= 0 && p(0) <= 3 && p(1) == 8 && p(2) == -51) ||
       |    (p.size == 37 && p(0) >= 8 && p(0) <= 11 && p(1) == 35 && p(2) == 8 && p(3) == -51)
       |  }
       |  val isSoloRentRefresh =
       |    hasSelfNft &&
       |    stateShapeOk &&
       |    status == 0 &&
       |    INPUTS(0).id == SELF.id &&
       |    (INPUTS.size == 1 || (INPUTS.size == 2 && isBareP2PK(INPUTS(1).propositionBytes))) &&
       |    OUTPUTS.size <= 3 &&
       |    (OUTPUTS.size < 2 || blake2b256(OUTPUTS(1).propositionBytes) == minerFeePropHash) &&
       |    (OUTPUTS.size < 3 || (INPUTS.size == 2 && OUTPUTS(2).propositionBytes == INPUTS(1).propositionBytes)) &&
       |    HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge &&
       |    succIdentityPreserved &&
       |    succ.creationInfo._1 >= HEIGHT - 5 &&
       |    succ.value == SELF.value &&
       |    succ.bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1 &&
       |    succ.R8[Coll[Int]].get == chState &&
       |    succ.R9[Coll[Long]].get == chBals
       |
       |  // Branch 1: Permissionless Timeout Finalize (Contested status == 1 && HEIGHT >= deadline, ZERO sigs!)
       |  val isTimeoutFinalize = if (hasSelfNft && stateShapeOk && status == 1 && HEIGHT >= deadline && INPUTS(0).id == SELF.id && hasSucc &&
       |      succ.R4[Coll[Byte]].isDefined && succ.R4[Coll[Byte]].get == SELF.id &&
       |      OUTPUTS.forall({ (b: Box) => b.tokens.forall({ (t: (Coll[Byte], Long)) => t._1 != vaultNftId }) })) {
       |    val exactAllocation = claimedA >= 0L && claimedA <= SELF.value && claimedB == SELF.value - claimedA
       |    val alicePaid = claimedA == 0L || (blake2b256(succ.propositionBytes) == alicePropHash && succ.value >= claimedA)
       |    val bobPaid = if (claimedB == 0L) true else if (claimedA == 0L || OUTPUTS.size >= 2) {
       |      val bobOut = if (claimedA > 0L) OUTPUTS(1) else succ
       |      bobOut.R4[Coll[Byte]].isDefined && bobOut.R4[Coll[Byte]].get == SELF.id &&
       |      blake2b256(bobOut.propositionBytes) == bobPropHash && bobOut.value >= claimedB
       |    } else false
       |    exactAllocation && alicePaid && bobPaid
       |  } else {
       |    false
       |  }
       |
       |  // Branch 2/3/4: Co-Signed Cooperative Close (0), Unilateral Close (1), or Eltoo Supersede (2)
       |  val hasVars =
       |    getVar[Coll[Byte]](0).isDefined &&
       |    getVar[Coll[Byte]](1).isDefined &&
       |    getVar[Coll[Long]](2).isDefined
       |
       |  val isSignedChannelTx = if (!isSoloRentRefresh && !isTimeoutFinalize && hasSelfNft && stateShapeOk && hasVars) {
       |    val wAlice = getVar[Coll[Byte]](0).get
       |    val wBob   = getVar[Coll[Byte]](1).get
       |    val meta   = getVar[Coll[Long]](2).get
       |
       |    val expectedPackedLen = $rPlusSig + treeDepth * $n
       |    val shapeOk =
       |      meta.size == 4 &&
       |      wAlice.size == expectedPackedLen &&
       |      wBob.size == expectedPackedLen
       |
       |    if (shapeOk) {
       |      val mode     = meta(0)
       |      val seqLong  = meta(1)
       |      val aliceBal = meta(2)
       |      val bobBal   = meta(3)
       |
       |      val isCoopClose   = mode == 0L && (status == 0 || status == 1)
       |      val isUnilatClose = mode == 1L && status == 0 && seqLong >= 0L && seqLong < (maxLeaves - 1).toLong
       |      val isSupersede   = mode == 2L && status == 1 && HEIGHT < deadline && seqLong > claimedSeq.toLong && seqLong < (maxLeaves - 1).toLong
       |
       |      val transitionOk = if (isCoopClose) {
       |        true
       |      } else if (isUnilatClose || isSupersede) {
       |        val nextState = if (succCoreOk) succ.R8[Coll[Int]].get else Coll[Int]()
       |        val nextBals  = if (succCoreOk) succ.R9[Coll[Long]].get else Coll[Long]()
       |        val balsValid =
       |          aliceBal >= 0L &&
       |          bobBal >= 0L &&
       |          aliceBal <= SELF.value &&
       |          bobBal == SELF.value - aliceBal
       |        succIdentityPreserved &&
       |        succ.value == SELF.value &&
       |        succ.creationInfo._1 >= HEIGHT - 5 &&
       |        balsValid &&
       |        nextState.size == 3 &&
       |        nextBals.size == 2 &&
       |        nextState(0) == 1 &&
       |        nextState(1) == seqLong.toInt &&
       |        nextState(2) >= HEIGHT.toLong + contestPeriod &&
       |        nextState(2) <= HEIGHT.toLong + contestPeriod + 5 &&
       |        nextBals(0) == aliceBal &&
       |        nextBals(1) == bobBal
       |      } else {
       |        false
       |      }
       |
       |      if (transitionOk) {
       |        val targetDigest = if (isCoopClose) {
       |          OUTPUTS.fold(outputsInitSeed, { (acc: Coll[Byte], b: Box) =>
       |            blake2b256(acc ++ b.bytesWithoutRef)
       |          })
       |        } else {
       |          blake2b256(
       |            channelStateTag ++
       |            vaultNftId ++
       |            longToByteArray(seqLong) ++
       |            longToByteArray(aliceBal) ++
       |            longToByteArray(bobBal)
       |          )
       |        }
       |        val targetLeafIdx = if (isCoopClose) maxLeaves - 1 else seqLong.toInt
       |
       |        // Verify BOTH Alice (slot 0) and Bob (slot 1) via ONE compact WOTS+ verifier!
       |        Coll(0, 1).forall({ (which: Int) =>
       |          val packed        = if (which == 0) wAlice else wBob
       |          val wRAndSig      = packed.slice(0, $rPlusSig)
       |          val wPathFlat     = packed.slice($rPlusSig, expectedPackedLen)
       |          val wSignerSlot   = which.toByte
       |          val wLeafIdx      = targetLeafIdx
       |          val wExpectedRoot = if (which == 0) aliceRoot else bobRoot
       |${wotsCheckExpr(tier, "          ", digestVar = "targetDigest")}
       |        })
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
       |  sigmaProp(isSoloRentRefresh || isTimeoutFinalize || isSignedChannelTx)
       |}""".stripMargin
  }

  // =================================================================================================
  // 10. INHERITANCE VAULT: Post-Quantum Sovereign Dead-Man's Switch (Pure Blake2b-256!)
  // =================================================================================================
  // Sovereign, lawyer-free post-quantum inheritance vault with heartbeat liveness + 30-day grace veto:
  //   - Owner (signerSlot = 0) can spend, check-in (reset heartbeat), update will (`heirRoot`), or
  //     INSTANTLY veto any premature heir claim in 1 block!
  //   - Permissionless storage-rent refresh preserves `lastCheckInHeight` verbatim so third-party
  //     rent refreshers can NEVER accidentally or maliciously block legitimate heirs!
  //   - After `inactivityTimeout` blocks of owner silence (e.g., ~1 year = 262,800 blocks), the
  //     designated PQ heir (signerSlot = 1) initiates a Claim entering a `gracePeriod` veto window
  //     (e.g., ~30 days = 21,600 blocks, tightly bounded `[HEIGHT.toLong + gracePeriod, HEIGHT.toLong + gracePeriod + 5]`).
  //   - Once `HEIGHT >= claimUnlockHeight` with no owner veto, ANYONE finalizes the committed
  //     inheritance distribution (`outsDigest == pendingHeirOutputsDigest`) with ZERO signatures!
  //
  // Registers on Inheritance Vault Box (singleton `vaultNftId` in tokens(0)):
  //   R4: Coll[Byte] ownerRoot                (n-byte XMSS root, signerSlot = 0)
  //   R5: Coll[Byte] heirRoot                 (n-byte XMSS root, signerSlot = 1)
  //   R6: Coll[Int]  vaultState               = Coll(status, ownerLeafIdx, heirLeafIdx, lastCheckInHeight, claimUnlockHeight)
  //   R7: Coll[Byte] pendingHeirOutputsDigest (0 B while Active; 32 B while Claim Pending)
  //
  // Context extension vars (only 3 vars on signed paths; 0 vars on Rent Refresh & Timeout Finalize!):
  //   var 0: Coll[Byte] rAndSig  (n-byte randomizer R ++ sigFlat)
  //   var 1: Coll[Byte] pathFlat (treeDepth * n bytes Merkle path)
  //   var 2: Coll[Byte] meta     = Coll(roleMode, isTerminal)
  //     roleMode 0: Owner Spend / Heartbeat / Will Update / Instant Heir-Claim Veto (from status 0 OR 1!)
  //     roleMode 1: Heir Initiate Claim (status 0 -> 1 after HEIGHT.toLong >= lastCheckInHeight.toLong + inactivityTimeout)
  // =================================================================================================
  def pqInheritanceVaultScript(tier: WotsPlus.SecurityTier): String = {
    val n        = tier.hashLen
    val rPlusSig = tier.rPlusSigLen

    s"""{
       |  val hasSelfNft =
       |    SELF.tokens.size > 0 &&
       |    SELF.tokens(0)._1 == vaultNftId &&
       |    SELF.tokens(0)._2 == 1L
       |
       |  val ownerRoot        = SELF.R4[Coll[Byte]].get
       |  val heirRoot         = SELF.R5[Coll[Byte]].get
       |  val st               = SELF.R6[Coll[Int]].get
       |  val pendingHeirDig   = SELF.R7[Coll[Byte]].get
       |
       |  val stateShapeOk      = st.size == 5 && ownerRoot.size == $n && heirRoot.size == $n
       |  val status            = if (stateShapeOk) st(0) else -1
       |  val ownerLeafIdx      = if (stateShapeOk) st(1) else -1
       |  val heirLeafIdx       = if (stateShapeOk) st(2) else -1
       |  val lastCheckInHeight = if (stateShapeOk) st(3) else 0
       |  val claimUnlockHeight = if (stateShapeOk) st(4) else 0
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
       |    succ.R5[Coll[Byte]].isDefined &&
       |    succ.R6[Coll[Int]].isDefined &&
       |    succ.R7[Coll[Byte]].isDefined
       |
       |  // Branch 0: Permissionless SOLO Storage-Rent Refresh (Active status == 0 ONLY; >= 3yr age; INPUTS.size == 1; canonical fee output; NEVER alters lastCheckInHeight!)
       |  val isSoloRentRefresh =
       |    hasSelfNft &&
       |    stateShapeOk &&
       |    status == 0 &&
       |    INPUTS.size == 1 &&
       |    OUTPUTS.size <= 2 &&
       |    (OUTPUTS.size == 1 || blake2b256(OUTPUTS(1).propositionBytes) == minerFeePropHash) &&
       |    HEIGHT >= SELF.creationInfo._1 + storageRentRefreshAge &&
       |    succCoreOk &&
       |    succ.tokens == SELF.tokens &&
       |    succ.creationInfo._1 >= HEIGHT - 5 &&
       |    succ.value >= SELF.value - 2000000L &&
       |    succ.value <= SELF.value &&
       |    succ.value >= 2000000L &&
       |    succ.bytesWithoutRef.size <= SELF.bytesWithoutRef.size + 1 &&
       |    succ.R4[Coll[Byte]].get == ownerRoot &&
       |    succ.R5[Coll[Byte]].get == heirRoot &&
       |    succ.R6[Coll[Int]].get == st &&
       |    succ.R7[Coll[Byte]].get == pendingHeirDig
       |
       |  // Branch 1: Permissionless Heir Finalization after Grace Veto Window (ZERO WOTS+ signatures!)
       |  val isHeirFinalize = if (hasSelfNft && stateShapeOk && status == 1 && HEIGHT >= claimUnlockHeight && pendingHeirDig.size == 32) {
       |    val outsDigest = OUTPUTS.fold(outputsInitSeed, { (acc: Coll[Byte], b: Box) =>
       |      blake2b256(acc ++ b.bytesWithoutRef)
       |    })
       |    outsDigest == pendingHeirDig
       |  } else {
       |    false
       |  }
       |
       |  // Branch 2 & 3: Owner Spend/Heartbeat/Veto (roleMode = 0) OR Heir Initiate Claim (roleMode = 1)
       |  val hasVars =
       |    getVar[Coll[Byte]](0).isDefined &&
       |    getVar[Coll[Byte]](1).isDefined &&
       |    getVar[Coll[Byte]](2).isDefined
       |
       |  val isSignedAction = if (!isSoloRentRefresh && !isHeirFinalize && hasSelfNft && stateShapeOk && hasVars) {
       |    val wRAndSig  = getVar[Coll[Byte]](0).get
       |    val wPathFlat = getVar[Coll[Byte]](1).get
       |    val meta      = getVar[Coll[Byte]](2).get
       |
       |    if (meta.size == 2) {
       |      val roleMode   = meta(0)
       |      val isTerminal = meta(1)
       |
       |      val isOwnerAction = roleMode == 0.toByte && (status == 0 || status == 1)
       |      val isHeirClaim   = roleMode == 1.toByte && isTerminal == 0.toByte && status == 0 && HEIGHT.toLong >= lastCheckInHeight.toLong + inactivityTimeout
       |
       |      val continuationOk = if (isOwnerAction) {
       |        if (isTerminal == 1.toByte) {
       |          true
       |        } else if (isTerminal == 0.toByte) {
       |          val nextSt      = if (succCoreOk) succ.R6[Coll[Int]].get else Coll[Int]()
       |          val heirRotated = if (succCoreOk) succ.R5[Coll[Byte]].get != heirRoot else false
       |          succCoreOk &&
       |          ownerLeafIdx + 1 < maxLeaves &&
       |          succ.R4[Coll[Byte]].get == ownerRoot &&
       |          succ.R5[Coll[Byte]].get.size == $n && // owner may optionally rotate heirRoot (update will!)
       |          nextSt.size == 5 &&
       |          nextSt(0) == 0 &&
       |          nextSt(1) == ownerLeafIdx + 1 &&
       |          nextSt(2) == (if (heirRotated) 0 else heirLeafIdx) &&
       |          nextSt(3) >= lastCheckInHeight &&
       |          nextSt(3) <= HEIGHT &&
       |          nextSt(4) == 0 &&
       |          succ.R7[Coll[Byte]].get.size == 0
       |        } else {
       |          false
       |        }
       |      } else if (isHeirClaim) {
       |        val nextSt = if (succCoreOk) succ.R6[Coll[Int]].get else Coll[Int]()
       |        succCoreOk &&
       |        heirLeafIdx >= 0 && heirLeafIdx < maxLeaves &&
       |        succ.creationInfo._1 >= HEIGHT - 5 &&
       |        succ.tokens == SELF.tokens &&
       |        succ.value >= SELF.value &&
       |        succ.R4[Coll[Byte]].get == ownerRoot &&
       |        succ.R5[Coll[Byte]].get == heirRoot &&
       |        nextSt.size == 5 &&
       |        nextSt(0) == 1 &&
       |        nextSt(1) == ownerLeafIdx &&
       |        nextSt(2) == heirLeafIdx + 1 &&
       |        nextSt(3) == lastCheckInHeight &&
       |        nextSt(4) >= HEIGHT.toLong + gracePeriod &&
       |        nextSt(4) <= HEIGHT.toLong + gracePeriod + 5 &&
       |        succ.R7[Coll[Byte]].get.size == 32
       |      } else {
       |        false
       |      }
       |
       |      if (continuationOk) {
       |        val outsDigest = if (isHeirClaim) {
       |          blake2b256(heirClaimTag ++ vaultNftId ++ longToByteArray(heirLeafIdx.toLong) ++ succ.R7[Coll[Byte]].get)
       |        } else OUTPUTS.fold(outputsInitSeed, { (acc: Coll[Byte], b: Box) =>
       |          blake2b256(acc ++ b.bytesWithoutRef)
       |        })
       |        val wSignerSlot   = if (isOwnerAction) 0.toByte else 1.toByte
       |        val wLeafIdx      = if (isOwnerAction) ownerLeafIdx else heirLeafIdx
       |        val wExpectedRoot = if (isOwnerAction) ownerRoot else heirRoot
       |${wotsCheckExpr(tier, "        ")}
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
       |  sigmaProp(isSoloRentRefresh || isHeirFinalize || isSignedAction)
       |}""".stripMargin
  }

  // =================================================================================================
  // 11. SAFE SEPARATE MERGE-ONLY DEPOSIT BOX (For Single-Device Hash Vault, Inline or Stub-Wrapped!)
  // =================================================================================================
  // Anyone can deposit ERG to this P2S box keyed to (vaultNftId, vaultScriptHash, expectedRoot)
  // at any height without mutating the vault singleton or racing an active WOTS+ spend.
  //
  // Security invariants:
  //   - Scoped strictly to SingleDeviceHashVault (inline or stub-wrapped) where R5 holds the
  //     immutable XMSS Merkle root.
  //   - Pins ALL THREE: `vaultNftId` (amount 1L, supply-1 singleton assumed by depositor),
  //     `blake2b256(INPUTS(0).propositionBytes) == vaultScriptHash` (excludes P2PK, Hybrid,
  //     CommitReveal, Eltoo, and Inheritance carriers), and `INPUTS(0).R5 == expectedRoot`
  //     (defeats two-step rent-recreated vault hijacking under an attacker's root).
  //   - Enforces merge-only ERG conservation across ALL deposit boxes sharing `SELF.propositionBytes`
  //     (`totalDepErg`), defeating multi-deposit double-satisfaction, with any optional OUTPUTS(1)
  //     restricted strictly to Ergo's canonical miner fee proposition (`<= 0.002 ERG` deducted from
  //     the merged vault + deposits; any additional fee would have to come from an extra input).
  //   - Enforces `HEIGHT - INPUTS(0).creationInfo._1 < 1051200` (strictly below Ergo's 4-year
  //     `StoragePeriod`) so an expired singleton cannot be co-spent via the node rent path.
  //   - Operational rules:
  //       1. Sweep pending deposits before terminal NFT migration/burn (burning the NFT strands
  //          un-swept deposit boxes until 4-year storage-rent expiry).
  //       2. Sweep deposits before each deposit box's own 4-year rent expiry (`516 B` deposit box =>
  //          `0.645 ERG` 4-year rent at `1,250,000` nanoERG/B; keep practical deposits well above
  //          `0.645 ERG` if left un-swept near 4 years) and keep the vault singleton comfortably
  //          above its own 4-year rent fee.
  //       3. Leaf-index rollback defense: because `VaultDepositBox` pins `R5` (root) but not `R4`,
  //          a neglected singleton collected by 4-year rent could be recreated under the same NFT,
  //          script, and root with a rolled-back `R4`. Because Single-Device verifies exact `R4`,
  //          wallets must maintain a local next-safe-leaf high-water mark and STOP before signing
  //          if on-chain `R4` is below it or if an unresolved pending signature exists.
  // =================================================================================================
  val VaultDepositBoxScript: String =
    """{
      |  val hasVault =
      |    INPUTS.size >= 2 &&
      |    INPUTS(0).tokens.size > 0 &&
      |    INPUTS(0).tokens(0)._1 == vaultNftId &&
      |    INPUTS(0).tokens(0)._2 == 1L &&
      |    blake2b256(INPUTS(0).propositionBytes) == vaultScriptHash &&
      |    INPUTS(0).R5[Coll[Byte]].isDefined &&
      |    INPUTS(0).R5[Coll[Byte]].get == expectedRoot &&
      |    HEIGHT - INPUTS(0).creationInfo._1 < 1051200
      |
      |  val mergeOk = if (hasVault && OUTPUTS.size > 0 && OUTPUTS.size <= 2) {
      |    val inV  = INPUTS(0)
      |    val outV = OUTPUTS(0)
      |    val totalDepErg = INPUTS.fold(0L, { (acc: Long, b: Box) =>
      |      if (b.propositionBytes == SELF.propositionBytes) acc + b.value else acc
      |    })
      |    val feeOutOk =
      |      OUTPUTS.size == 1 ||
      |      blake2b256(OUTPUTS(1).propositionBytes) == minerFeePropHash
      |    outV.propositionBytes == inV.propositionBytes &&
      |    outV.tokens.size > 0 &&
      |    outV.tokens(0)._1 == vaultNftId &&
      |    outV.tokens(0)._2 == 1L &&
      |    outV.R5[Coll[Byte]].isDefined &&
      |    outV.R5[Coll[Byte]].get == expectedRoot &&
      |    outV.value >= inV.value + totalDepErg - 2000000L &&
      |    feeOutOk
      |  } else {
      |    false
      |  }
      |  sigmaProp(mergeOk)
      |}""".stripMargin

  def vaultDepositEnv(
      vaultNftId: Array[Byte],
      vaultScriptHash: Array[Byte],
      expectedRoot: Array[Byte]
  ): ScriptEnv = {
    import sigma.Extensions.ArrayOps
    require(vaultNftId.length == 32, s"vaultNftId must be 32 bytes, got ${vaultNftId.length}")
    require(vaultScriptHash.length == 32, s"vaultScriptHash must be 32 bytes, got ${vaultScriptHash.length}")
    require(expectedRoot.length == 16 || expectedRoot.length == 24 || expectedRoot.length == 32, s"Invalid expectedRoot length: ${expectedRoot.length}")
    Map(
      "vaultNftId"       -> CAnyValue(vaultNftId.toColl),
      "vaultScriptHash"  -> CAnyValue(vaultScriptHash.toColl),
      "expectedRoot"     -> CAnyValue(expectedRoot.toColl),
      "minerFeePropHash" -> CAnyValue(CanonicalMinerFeePropHash.toColl)
    )
  }

  // =================================================================================================
  // 12. ZERO-FORK HASH-PINNED STUB TREE (`executeFromVar`)
  // =================================================================================================
  // Moves the ~1.46 KiB WOTS+ verifier AST out of the resting UTXO into the transient spending
  // witness (`ContextExtension(verifierVarId)`), shrinking the resting box from 1,577 B to 177 B
  // and mainnet P2S address from 2,006 to 94 chars with zero consensus fork.
  //
  // Operational prerequisite: the serialized verifier AST bytes are NOT on chain before the first
  // spend. Owners and watchtowers MUST back up and hash-verify the exact standalone verifier AST
  // bytes alongside the vault descriptor before funding; recovery requires the exact AST or
  // sufficient authenticated information to reconstruct it.
  // =================================================================================================
  def stubHashPinnedVaultScript(verifierVarId: Int = 7, allowLegacyVerifierVarId: Boolean = false): String = {
    val maxVarId = if (allowLegacyVerifierVarId) 126 else 124
    require(
      verifierVarId >= 4 && verifierVarId <= maxVarId,
      if (allowLegacyVerifierVarId)
        s"verifierVarId must be in 4..126 for legacy stub reconstruction (reserves 0..3 for vault witnesses and 127 for Ergo storage rent), got $verifierVarId"
      else
        s"verifierVarId must be in 4..124 for new funding (reserves 0..3 for vault witnesses, 125..126 for Pay2SHAddress.scriptId (126) and any future v4 64-bit storage-rent slot (125 or 126), and 127 for legacy storage rent; pass allowLegacyVerifierVarId = true only to reconstruct legacy 125..126 descriptors), got $verifierVarId"
    )
    s"""{
       |  val verifierOpt = getVar[Coll[Byte]]($verifierVarId)
       |  if (verifierOpt.isDefined && blake2b256(verifierOpt.get) == verifierScriptHash) {
       |    executeFromVar[SigmaProp]($verifierVarId)
       |  } else {
       |    sigmaProp(false)
       |  }
       |}""".stripMargin
  }

  def stubHashPinnedEnv(verifierScriptHash: Array[Byte]): ScriptEnv = {
    import sigma.Extensions.ArrayOps
    require(verifierScriptHash.length == 32, s"verifierScriptHash must be 32 bytes, got ${verifierScriptHash.length}")
    Map("verifierScriptHash" -> CAnyValue(verifierScriptHash.toColl))
  }

  /**
    * Serialize a compiled `ErgoTree` as a self-contained `Value[SSigmaProp.type]` byte array
    * (with all constants inlined) suitable for `deserializeContext[SigmaProp]` / `executeFromVar`.
    */
  def serializeStandaloneVerifier(tree: ErgoTree): Array[Byte] = {
    import sigma.VersionContext
    import sigma.serialization.ValueSerializer
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val prop = tree.toProposition(replaceConstants = true)
      ValueSerializer.serialize(prop)
    }
  }

  def pqInheritanceEnv(
      vaultNftId: Array[Byte],
      treeDepth: Int,
      inactivityTimeout: Int = 262_800, // ~1 year at 2-min blocks
      gracePeriod: Int = 21_600,        // ~30 days owner veto grace window
      storageRentRefreshAge: Int = DefaultStorageRentAge
  ): ScriptEnv = {
    import sigma.Extensions.ArrayOps
    requireDelay(inactivityTimeout)
    requireDelay(gracePeriod)
    wotsEnv(vaultNftId, treeDepth, storageRentRefreshAge) ++ Map(
      "heirClaimTag"      -> CAnyValue(WotsPlus.HeirClaimTag.toColl),
      "inactivityTimeout" -> CAnyValue(inactivityTimeout),
      "gracePeriod"       -> CAnyValue(gracePeriod)
    )
  }

  def pqEltooChannelEnv(
      channelNftId: Array[Byte],
      treeDepth: Int,
      contestPeriod: Int = 144,
      storageRentRefreshAge: Int = DefaultStorageRentAge
  ): ScriptEnv = {
    import sigma.Extensions.ArrayOps
    requireDelay(contestPeriod)
    wotsEnv(channelNftId, treeDepth, storageRentRefreshAge) ++ Map(
      "contestPeriod"   -> CAnyValue(contestPeriod),
      "channelStateTag" -> CAnyValue(WotsPlus.ChannelStateTag.toColl)
    )
  }

  def pqHtlcEnv(): ScriptEnv = {
    import sigma.Extensions.ArrayOps
    Map(
      "outputsInitSeed" -> CAnyValue(WotsPlus.OutputsInitSeed.toColl),
      "wotsDomainTag"   -> CAnyValue(WotsPlus.WotsDomainTag.toColl)
    )
  }

  private def requireDelay(blocks: Int): Unit =
    require(blocks > 0 && blocks <= Int.MaxValue - 10, "Delay outside supported range")

  def nftGatedLockEnv(guardNftId: Array[Byte], guardScriptHash: Array[Byte]): ScriptEnv = {
    import sigma.Extensions.ArrayOps
    require(guardScriptHash.length == 32)
    nftGatedLockEnv(guardNftId) + ("guardScriptHash" -> CAnyValue(guardScriptHash.toColl))
  }

  def nftGatedLockEnv(guardNftId: Array[Byte]): ScriptEnv = {
    import sigma.Extensions.ArrayOps
    require(guardNftId.length == 32)
    Map("guardNftId" -> CAnyValue(guardNftId.toColl))
  }

  def commitRevealEnv(
      vaultNftId: Array[Byte],
      minDelay: Int = 10,
      revealWindow: Int = 50,
      antiGriefBond: Long = 10_000_000_000L,
      storageRentRefreshAge: Int = DefaultStorageRentAge
  ): ScriptEnv = {
    import sigma.Extensions.ArrayOps
    require(vaultNftId.length == 32)
    requireDelay(minDelay)
    requireDelay(revealWindow)
    require(antiGriefBond > 0L && antiGriefBond <= 97739925L * 1000000000L)
    require(
      storageRentRefreshAge > 0 && storageRentRefreshAge < ConsensusStoragePeriod,
      s"storageRentRefreshAge must be in 1..${ConsensusStoragePeriod - 1}, got $storageRentRefreshAge"
    )
    Map(
      "vaultNftId"            -> CAnyValue(vaultNftId.toColl),
      "minDelay"              -> CAnyValue(minDelay),
      "revealWindow"          -> CAnyValue(revealWindow),
      "antiGriefBond"         -> CAnyValue(antiGriefBond),
      "storageRentRefreshAge" -> CAnyValue(storageRentRefreshAge),
      "minerFeePropHash"      -> CAnyValue(CanonicalMinerFeePropHash.toColl),
      "outputsInitSeed"       -> CAnyValue(WotsPlus.OutputsInitSeed.toColl),
      "commitDomainTag"       -> CAnyValue(WotsPlus.CommitDomainTag.toColl)
    )
  }

  def wotsEnv(
      vaultNftId: Array[Byte],
      treeDepth: Int,
      storageRentRefreshAge: Int = DefaultStorageRentAge
  ): ScriptEnv = {
    import sigma.Extensions.ArrayOps
    require(
      storageRentRefreshAge > 0 && storageRentRefreshAge < ConsensusStoragePeriod,
      s"storageRentRefreshAge must be in 1..${ConsensusStoragePeriod - 1}, got $storageRentRefreshAge"
    )
    require(vaultNftId.length == 32)
    require(treeDepth >= 1 && treeDepth <= 16)
    val levels = (0 until treeDepth).toArray
    Map(
      "vaultNftId"            -> CAnyValue(vaultNftId.toColl),
      "treeDepth"             -> CAnyValue(treeDepth),
      "maxLeaves"             -> CAnyValue(1 << treeDepth),
      "treeLevels"            -> CAnyValue(levels.toColl),
      "storageRentRefreshAge" -> CAnyValue(storageRentRefreshAge),
      "minerFeePropHash"      -> CAnyValue(CanonicalMinerFeePropHash.toColl),
      "outputsInitSeed"       -> CAnyValue(WotsPlus.OutputsInitSeed.toColl),
      "wotsDomainTag"         -> CAnyValue(WotsPlus.WotsDomainTag.toColl)
    )
  }

  def hybridVaultEnv(
      vaultNftId: Array[Byte],
      treeDepth: Int,
      timelockDelay: Int = 720,
      storageRentRefreshAge: Int = DefaultStorageRentAge
  ): ScriptEnv = {
    requireDelay(timelockDelay)
    wotsEnv(vaultNftId, treeDepth, storageRentRefreshAge) + ("timelockDelay" -> CAnyValue(timelockDelay))
  }
}
