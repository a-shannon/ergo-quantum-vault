package ergo.quantum

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, R8, R9}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import scorex.util.encode.Base16
import sigma.Extensions.ArrayOps
import sigma.{Colls, Header, VersionContext}
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CGroupElement}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigmastate.eval.CPreHeader

import scala.util.Try

/**
  * Autonomous Hybrid Escape Vault Watchtower ("Escape Pod Controller").
  *
  * Continuously evaluates an on-chain Hybrid Escape Vault box against the owner's local allowlist
  * of authorized pending withdrawal digests:
  *   - State 0 (Resting) & young      -> SafeResting
  *   - State 0 (Resting) & >= 3 years -> StorageRentRefreshNeeded (builds zero-key refresh tx!)
  *   - State 1 (Timelocked) & digest in allowlist -> AuthorizedPendingWithdrawal
  *   - State 1 (Timelocked) & digest NOT in allowlist ->
  *       UNAUTHORIZED_SECP256K1_DRAIN_DETECTED!
  *       Automatically builds, signs via EncryptedXmssKeystore (pure WOTS+, 0 B Schnorr),
  *       verifies on Sigma v6, and exports a ready-to-broadcast Ergo Node REST JSON transaction
  *       sweeping 100% of ERG & native tokens straight into a pure hash-only Single-Device Hash Vault shelter!
  *
  * Operational constraint (RFC 10033): NEVER run a watchtower on a copy of a stateful XMSS keystore
  * while another wallet or signer can also sign with that tree. The watchtower must be the sole active
  * writer for its keystore and must verify an external freshness journal kept outside the keystore
  * directory (`journalDir`).
  */
object EscapeWatchtower {

  final case class TrustedVault(scriptHashHex: String, nftHex: String, rootHex: String,
      shelter: EncryptedXmssKeystore.WatchOnlyDescriptor, feeNanoErg: Long = 1000000L, minBoxValue: Long = 1000000L)

  sealed trait WatchtowerVerdict
  case class SafeResting(currentHeight: Int, blocksUntilRentRefresh: Int) extends WatchtowerVerdict
  case class StorageRentRefreshNeeded(
      currentHeight: Int,
      signedRefreshTx: ErgoLikeTransaction,
      verifyBlockCost: Long,
      nodeTxJson: String
  ) extends WatchtowerVerdict
  case class AuthorizedPendingWithdrawal(
      pendingDigestHex: String,
      unlockHeight: Int,
      blocksRemaining: Int
  ) extends WatchtowerVerdict
  case class UnauthorizedDrainRescued(
      rogueDigestHex: String,
      unlockHeight: Int,
      blocksRemainingBeforeTheft: Int,
      signedEscapeTx: ErgoLikeTransaction,
      updatedKeystore: EncryptedXmssKeystore.KeystoreEnvelope,
      verifyBlockCost: Long,
      nodeTxJson: String
  ) extends WatchtowerVerdict

  /** The least value which a node accepts for each byte of an output (`minValuePerByte`, 360 unless the miners vote another one) */
  private val MinValuePerByte = 360L

  /** A node refuses an output below this value. The value itself, the transaction id and the output index are part of the size. */
  private def leastValue(out: ErgoBoxCandidate, index: Short): Long =
    out.toBox(scorex.util.bytesToId(new Array[Byte](32)), index).bytes.length * MinValuePerByte

  private def makePreHeader(height: Int): CPreHeader =
    CPreHeader(
      version = 3.toByte,
      parentId = WotsPlus.randomBytes(32, height.toLong).toColl,
      timestamp = 1764200000000L + height.toLong * 120_000L,
      nBits = 19857408L,
      height = height,
      minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
      votes = Array[Byte](0, 0, 0).toColl
    )

  private def proveAndBuildTx(
      inputBox: ErgoBox,
      outputs: IndexedSeq[ErgoBoxCandidate],
      ext: ContextExtension,
      currentHeight: Int
  ): (ErgoLikeTransaction, Long) = {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val utx = new UnsignedErgoLikeTransaction(IndexedSeq(new UnsignedInput(inputBox.id, ext)), IndexedSeq.empty, outputs)
      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput]) =
        new ErgoLikeContext(
          AvlTreeData.dummy,
          Colls.emptyColl[Header],
          makePreHeader(currentHeight),
          IndexedSeq.empty,
          IndexedSeq(inputBox),
          tx,
          0,
          ext,
          ValidationRules.currentSettings,
          1_000_000L,
          0L,
          VersionContext.V6SoftForkVersion
        )
      val prover   = new SigmaPropProver(Seq.empty) // ZERO secp256k1 secrets needed!
      val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      val pres     = prover.prove(inputBox.ergoTree, ctxFor(utx), utx.messageToSign).get
      val pr       = ProverResult(pres.proof, ext)
      val stx      = utx.toSigned(IndexedSeq(pr))
      val (ok, cost) = verifier.verify(inputBox.ergoTree, ctxFor(stx), pr, stx.messageToSign).get
      require(ok, "Locally generated watchtower transaction failed Sigma v6 self-verification!")
      (stx, cost)
    }
  }

  /**
    * Inspect a live Hybrid Escape Vault box and take deterministic protective action.
    */
  def evaluateAndProtect(
      vaultBox: ErgoBox,
      currentHeight: Int,
      authorizedPendingDigestsHex: Set[String],
      keystorePath: java.nio.file.Path,
      journalDir: java.nio.file.Path,
      passphrase: Array[Char],
      config: TrustedVault,
      storageRentRefreshAge: Int = QuantumVaultContracts.DefaultStorageRentAge
  ): Try[WatchtowerVerdict] = Try {
    require(config.minBoxValue >= 1000000L && config.feeNanoErg > 0)
    val scriptHash = scorex.crypto.hash.Blake2b256.hash(vaultBox.ergoTree.bytes)
    require(Base16.encode(scriptHash).equalsIgnoreCase(config.scriptHashHex), "Unexpected watched script")
    // A stub reads its verifier from a context variable, which no transaction of the watchtower sends.
    require(!vaultBox.ergoTree.hasDeserialize, "The watched script is a stub, which the watchtower can not spend")
    require(vaultBox.additionalTokens.nonEmpty)
    val (nft, amount) = vaultBox.additionalTokens(0)
    require(amount == 1 && Base16.encode(nft.toArray).equalsIgnoreCase(config.nftHex), "Unexpected vault NFT")
    val root = vaultBox.additionalRegisters(R7).asInstanceOf[Constant[SCollection[SByte.type]]].value.toArray
    require(Base16.encode(root).equalsIgnoreCase(config.rootHex), "Unexpected vault root")
    val state = vaultBox.additionalRegisters(R5).asInstanceOf[Constant[SInt.type]].value

    if (state == 0) {
      val age = currentHeight - vaultBox.creationHeight
      if (age >= storageRentRefreshAge) {
        // Build zero-key permissionless SOLO Storage-Rent Refresh transaction self-funding 0.001 ERG canonical miner fee
        val minerFeeNano = 1_000_000L
        val refreshOuts: IndexedSeq[ErgoBoxCandidate] =
          if (vaultBox.value >= 3_000_000L) {
            IndexedSeq(
              new ErgoBoxCandidate(
                vaultBox.value - minerFeeNano,
                vaultBox.ergoTree,
                currentHeight,
                vaultBox.additionalTokens,
                vaultBox.additionalRegisters
              ),
              new ErgoBoxCandidate(
                minerFeeNano,
                QuantumVaultContracts.CanonicalMinerFeeErgoTree,
                currentHeight
              )
            )
          } else {
            IndexedSeq(
              new ErgoBoxCandidate(
                vaultBox.value,
                vaultBox.ergoTree,
                currentHeight,
                vaultBox.additionalTokens,
                vaultBox.additionalRegisters
              )
            )
          }
        val (stx, cost) = proveAndBuildTx(vaultBox, refreshOuts, ContextExtension.empty, currentHeight)
        StorageRentRefreshNeeded(
          currentHeight = currentHeight,
          signedRefreshTx = stx,
          verifyBlockCost = cost,
          nodeTxJson = NodeRestSerializer.signedTransactionToNodeJson(stx)
        )
      } else {
        SafeResting(currentHeight, storageRentRefreshAge - age)
      }
    } else if (state == 1) {
      val leafIndex  = vaultBox.additionalRegisters(R6).asInstanceOf[Constant[SInt.type]].value
      val unlockH    = vaultBox.additionalRegisters(R8).asInstanceOf[Constant[SInt.type]].value
      val pendingDig = vaultBox.additionalRegisters(R9).asInstanceOf[Constant[SCollection[SByte.type]]].value.toArray
      val pendingHex = Base16.encode(pendingDig)
      val remaining  = unlockH - currentHeight

      if (authorizedPendingDigestsHex.exists(_.equalsIgnoreCase(pendingHex))) {
        AuthorizedPendingWithdrawal(pendingHex, unlockH, remaining)
      } else {
        // ALERT: Unauthorized secp256k1 withdrawal detected! Fire Branch 3 Instant PQ WOTS+ Veto!
        val desc = config.shelter
        val tier = EncryptedXmssKeystore.parseTier(desc.tierName)
        val shelterVaultRoot = Base16.decode(desc.merkleRootHex).get
        require(
          !java.util.Arrays.equals(shelterVaultRoot, root),
          "Shelter vault must use a distinct XMSS Merkle root from the watched hybrid vault (reusing the same tree at R4=0 causes leaf-0 reuse)"
        )
        val expected = EncryptedXmssKeystore.hashVaultDescriptor(tier, desc.treeDepth, nft.toArray, shelterVaultRoot)
        require(desc == expected, "Shelter descriptor mismatch")
        val shelterVaultTree = sigma.serialization.ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(Base16.decode(desc.ergoTreeHex).get)
        val shelterValue = Math.subtractExact(vaultBox.value, config.feeNanoErg)
        require(shelterValue >= config.minBoxValue, "Insufficient value for rescue")

        // Durable idempotent retry sidecar: if a previous rescue attempt already reserved this (boxId, leafIndex),
        // reuse its original creationHeight so retries at later heights reproduce the exact signed rescue tx
        // instead of failing with "Leaf already reserved for another digest".
        val boxIdHex = Base16.encode(vaultBox.id).toLowerCase(java.util.Locale.ROOT)
        val sidecarPath = keystorePath.toAbsolutePath.resolveSibling(
          keystorePath.getFileName.toString + s".rescue-$boxIdHex-leaf-$leafIndex.json"
        )
        val (rescueCreationHeight: Int, expectedOutputsDigestOpt: Option[String]) =
          if (java.nio.file.Files.exists(sidecarPath)) {
            val raw = java.nio.file.Files.readString(sidecarPath, java.nio.charset.StandardCharsets.UTF_8)
            val obj = EncryptedXmssKeystore.strictJson(raw).asObject.getOrElse(
              throw new IllegalStateException("Corrupt rescue sidecar JSON")
            )
            val recBoxId = obj("vaultBoxIdHex").flatMap(_.asString).getOrElse("")
            val recLeaf  = obj("leafIndex").flatMap(_.asNumber).flatMap(_.toInt).getOrElse(-1)
            val recRoot  = obj("shelterRootHex").flatMap(_.asString).getOrElse("")
            val recFee   = obj("feeNanoErg").flatMap(_.asNumber).flatMap(_.toLong).getOrElse(-1L)
            val recH     = obj("creationHeight").flatMap(_.asNumber).flatMap(_.toInt).getOrElse(-1)
            val recDig   = obj("outputsDigestHex").flatMap(_.asString).getOrElse("")
            require(
              recBoxId.equalsIgnoreCase(boxIdHex) &&
                recLeaf == leafIndex &&
                recRoot.equalsIgnoreCase(desc.merkleRootHex) &&
                recFee == config.feeNanoErg &&
                recH >= vaultBox.creationHeight &&
                recH <= currentHeight &&
                recDig.matches("[a-fA-F0-9]{64}"),
              "Rescue retry sidecar does not match current vault box, shelter root, fee, height bounds, or digest format"
            )
            (recH, Some(recDig))
          } else {
            (currentHeight, None)
          }

        val shelterCand = new ErgoBoxCandidate(
          shelterValue,
          shelterVaultTree,
          rescueCreationHeight,
          vaultBox.additionalTokens,
          Map(
            R4 -> IntConstant(0),
            R5 -> ByteArrayConstant(shelterVaultRoot)
          )
        )
        val outs = IndexedSeq(shelterCand, new ErgoBoxCandidate(config.feeNanoErg, QuantumVaultContracts.CanonicalMinerFeeErgoTree, rescueCreationHeight))
        // A leaf signs once: refuse here what a node would refuse for the whole transaction.
        require(rescueCreationHeight >= vaultBox.creationHeight, "The current height is below the creation height of the vault box")
        outs.zipWithIndex.foreach { case (out, i) =>
          require(out.value >= leastValue(out, i.toShort), s"Rescue output $i is below the least value of a box of its size, ${leastValue(out, i.toShort)} nanoERG")
        }
        val dig  = WotsPlus.outputsDigest(outs)
        val digHex = Base16.encode(dig).toLowerCase(java.util.Locale.ROOT)
        expectedOutputsDigestOpt.foreach { recDig =>
          require(recDig.equalsIgnoreCase(digHex), "Rescue retry sidecar outputsDigestHex does not match recomputed rescue outputs digest")
        }
        val sidecarJson =
          s"""{"vaultBoxIdHex":"$boxIdHex","leafIndex":$leafIndex,"shelterRootHex":"${desc.merkleRootHex.toLowerCase(java.util.Locale.ROOT)}","feeNanoErg":${config.feeNanoErg},"creationHeight":$rescueCreationHeight,"outputsDigestHex":"$digHex"}"""
        val (bundle, updatedKeystore) =
          EncryptedXmssKeystore.signAndPersistWithReuseGuard(
            keystorePath,
            journalDir,
            passphrase,
            leafIndex,
            dig,
            checkIdentity = env => {
              require(env.vaultNftIdHex.equalsIgnoreCase(config.nftHex) && env.merkleRootHex.equalsIgnoreCase(config.rootHex) && env.signerSlot == 0,
                "Rescue keystore identity mismatch")
            },
            beforePersist = _ => {
              // Persist retry sidecar atomically under locks ONLY after identity, passphrase,
              // external freshness journal, and leaf availability have all been verified.
              if (!java.nio.file.Files.exists(sidecarPath)) {
                EncryptedXmssKeystore.writeAtomic(sidecarPath, sidecarJson)
              } else require(expectedOutputsDigestOpt.isDefined, "Rescue retry sidecar appeared concurrently; retry")
            },
            retireRemaining = true
          ).get

        val ext = ContextExtension(
          Map(
            0.toByte -> ByteArrayConstant(bundle.rAndSig),
            1.toByte -> ByteArrayConstant(bundle.authPathFlat),
            2.toByte -> ByteConstant(1.toByte) // Terminal escape into pure hash-only Single-Device Hash Vault
          )
        )
        val (stx, cost) = proveAndBuildTx(vaultBox, outs, ext, currentHeight)
        UnauthorizedDrainRescued(
          rogueDigestHex = pendingHex,
          unlockHeight = unlockH,
          blocksRemainingBeforeTheft = remaining,
          signedEscapeTx = stx,
          updatedKeystore = updatedKeystore,
          verifyBlockCost = cost,
          nodeTxJson = NodeRestSerializer.signedTransactionToNodeJson(stx)
        )
      }
    } else {
      throw new IllegalStateException(s"Unexpected Hybrid Escape Vault state: $state")
    }
  }
}
