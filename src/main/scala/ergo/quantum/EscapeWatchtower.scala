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
  */
object EscapeWatchtower {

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
      pqKeystore: EncryptedXmssKeystore.KeystoreEnvelope,
      passphrase: Array[Char],
      shelterVaultTree: ErgoTree,
      shelterVaultRoot: Array[Byte],
      storageRentRefreshAge: Int = QuantumVaultContracts.DefaultStorageRentAge
  ): Try[WatchtowerVerdict] = Try {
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

      if (authorizedPendingDigestsHex.contains(pendingHex)) {
        AuthorizedPendingWithdrawal(pendingHex, unlockH, remaining)
      } else {
        // ALERT: Unauthorized secp256k1 withdrawal detected! Fire Branch 3 Instant PQ WOTS+ Veto!
        val shelterCand = new ErgoBoxCandidate(
          vaultBox.value,
          shelterVaultTree,
          currentHeight,
          vaultBox.additionalTokens,
          Map(
            R4 -> IntConstant(0),
            R5 -> ByteArrayConstant(shelterVaultRoot)
          )
        )
        val outs = IndexedSeq(shelterCand)
        val dig  = WotsPlus.outputsDigest(outs)
        val (bundle, updatedKeystore) =
          EncryptedXmssKeystore.signWithReuseGuard(pqKeystore, passphrase, leafIndex, dig).get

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
