package ergo.quantum

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, R8, R9, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import scorex.util.{ModifierId, bytesToId}
import scorex.util.encode.Base16
import sigma.Extensions.ArrayOps
import sigma.{Colls, Header, VersionContext}
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CGroupElement, Digest32Coll}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigma.serialization.ValueSerializer
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.eval.CPreHeader

import java.nio.file.Files

/**
  * End-to-end operational hardening test suite proving:
  *   1. EncryptedXmssKeystore: AES-256-GCM + PBKDF2-SHA256 round-trip, AAD tamper rejection,
  *      wrong-passphrase rejection, and persistent same-leaf anti-double-signing lock.
  *   2. EscapeWatchtower: autonomous Hybrid Escape Vault protection (resting, storage-rent refresh,
  *      authorized withdrawal, and live secp256k1 compromise -> instant PQ WOTS+ rescue to Single-Device Hash Vault).
  *   3. Live Zero-Downtime Bridge Guard Rotation:
  *      Existing Secp256k1 2-of-3 Guard Sign Box -> rotates guardNftId into 3-of-5 Bridge Guard (pure WOTS+)
  *      -> immediately unlocks and disburses from the UNTOUCHED NFT-Gated Treasury Lock Box!
  *   4. NodeRestSerializer: exact Sigma v6 register/extension hex round-trip & Node REST API JSON output.
  */
class EndToEndHardeningSpec extends AnyFlatSpec with Matchers {

  private val TreeDepth: Int        = 10
  private val OneErg: Long          = 1_000_000_000L
  private val DummyTxId: ModifierId = bytesToId(WotsPlus.randomBytes(32, 4242L))
  private val FastTestKdfIters: Int = 100_000 // keeps unit tests snappy while exercising full PBKDF2-SHA256 + AES-256-GCM

  private def tok(nft: Array[Byte]): (TokenId, Long) = (Digest32Coll @@ nft.toColl, 1L)

  private def preHeader(h: Int): CPreHeader =
    CPreHeader(
      version = 3.toByte,
      parentId = WotsPlus.randomBytes(32, h.toLong).toColl,
      timestamp = 1764200000000L + h.toLong * 120_000L,
      nBits = 19857408L,
      height = h,
      minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
      votes = Array[Byte](0, 0, 0).toColl
    )

  private def proveAndVerifyMulti(
      inputs: IndexedSeq[ErgoBox],
      exts: IndexedSeq[ContextExtension],
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      secrets: Seq[DLogProverInput]
  ): (Boolean, IndexedSeq[Long], ErgoLikeTransaction) = {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val utx = new UnsignedErgoLikeTransaction(
        inputs.zip(exts).map { case (b, e) => new UnsignedInput(b.id, e) },
        IndexedSeq.empty,
        outputs
      )
      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput], idx: Int) =
        new ErgoLikeContext(
          AvlTreeData.dummy,
          Colls.emptyColl[Header],
          preHeader(height),
          IndexedSeq.empty,
          inputs,
          tx,
          idx,
          exts(idx),
          ValidationRules.currentSettings,
          1_000_000L,
          0L,
          VersionContext.V6SoftForkVersion
        )
      val prover   = new SigmaPropProver(secrets)
      val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      val prs = inputs.indices.map { i =>
        val res = prover.prove(inputs(i).ergoTree, ctxFor(utx, i), utx.messageToSign).get
        ProverResult(res.proof, exts(i))
      }
      val stx     = utx.toSigned(prs)
      val results = inputs.indices.map(i => verifier.verify(inputs(i).ergoTree, ctxFor(stx, i), prs(i), stx.messageToSign).get)
      (results.forall(_._1), results.map(_._2), stx)
    }
  }

  // =================================================================================================
  // 1. ENCRYPTED XMSS KEYSTORE & ANTI-DOUBLE-SIGNING GUARD
  // =================================================================================================
  "EncryptedXmssKeystore" should "encrypt/decrypt with AES-256-GCM AAD, persist atomically, and block same-leaf double-signing" in {
    val nft  = WotsPlus.randomBytes(32, 701L)
    val seed = WotsPlus.randomBytes(32, 702L)
    val pass = "correct-horse-quantum-staple".toCharArray

    val (env0, tree0) = EncryptedXmssKeystore.encryptSeed(seed, WotsPlus.L5_256, TreeDepth, nft, 0.toByte, pass, FastTestKdfIters)

    // Atomic save & reload round-trip
    val tmpDir = Files.createTempDirectory("ergo-pq-keystore-test-")
    val journalDir = Files.createTempDirectory("ergo-pq-journal-test-")
    try {
      val ksPath = tmpDir.resolve("vault-keystore.json")
      EncryptedXmssKeystore.saveEnvelope(ksPath, env0)
      EncryptedXmssKeystore.initExternalJournal(env0, pass, journalDir)
      val reloaded = EncryptedXmssKeystore.loadEnvelope(ksPath)
      reloaded shouldBe env0

      // Valid decryption succeeds and matches Merkle root
      val decOk = EncryptedXmssKeystore.decryptAndVerify(reloaded, pass)
      decOk.isSuccess shouldBe true
      java.util.Arrays.equals(decOk.get._2.root, tree0.root) shouldBe true

      // Wrong passphrase fails GCM authentication
      EncryptedXmssKeystore.decryptAndVerify(reloaded, "wrong-passphrase".toCharArray).isFailure shouldBe true

      // Tampering with AAD-bound public metadata (e.g., vaultNftId) fails GCM authentication!
      val tamperedEnv = reloaded.copy(vaultNftIdHex = Base16.encode(WotsPlus.randomBytes(32, 999L)))
      EncryptedXmssKeystore.decryptAndVerify(tamperedEnv, pass).isFailure shouldBe true

      // Same-leaf anti-double-signing guard with external freshness verification:
      val digestA = WotsPlus.randomBytes(32, 801L)
      val digestB = WotsPlus.randomBytes(32, 802L)
      val ledger0 = Map.empty[Int, String]
      val ledgerAfterLeaf0 = Map(0 -> Base16.encode(digestA))

      // Stale envelope against a newer external ledger MUST fail closed
      EncryptedXmssKeystore.signWithReuseGuard(reloaded, pass, leafIndex = 0, outsDigest = digestB, expectedLedger = ledgerAfterLeaf0)
        .failed.get shouldBe a[SecurityException]

      val sign1 = EncryptedXmssKeystore.signWithReuseGuard(reloaded, pass, leafIndex = 0, outsDigest = digestA, expectedLedger = ledger0)
      sign1.isSuccess shouldBe true
      val (bundle1, envAfterLeaf0) = sign1.get

      // Idempotent re-sign of the EXACT SAME digest at leaf 0 is allowed when external ledger agrees
      val retrySame = EncryptedXmssKeystore.signWithReuseGuard(envAfterLeaf0, pass, leafIndex = 0, outsDigest = digestA, expectedLedger = ledgerAfterLeaf0)
      retrySame.isSuccess shouldBe true
      java.util.Arrays.equals(retrySame.get._1.sigFlat, bundle1.sigFlat) shouldBe true

      // Conflicting digest at already-signed leaf 0 MUST BE REFUSED (prevents unconfirmed double-signing!)
      val doubleSignAttempt = EncryptedXmssKeystore.signWithReuseGuard(envAfterLeaf0, pass, leafIndex = 0, outsDigest = digestB, expectedLedger = ledgerAfterLeaf0)
      doubleSignAttempt.isFailure shouldBe true
      doubleSignAttempt.failed.get shouldBe a[SecurityException]

      // Next fresh leaf 1 succeeds normally
      val signLeaf1 = EncryptedXmssKeystore.signWithReuseGuard(envAfterLeaf0, pass, leafIndex = 1, outsDigest = digestB, expectedLedger = ledgerAfterLeaf0)
      signLeaf1.isSuccess shouldBe true
      EncryptedXmssKeystore.signedLeaves(signLeaf1.get._2, pass).keySet shouldBe Set(0, 1)

      // A failed save returns no signature. The reservation is passed to the save step before signing.
      var offered = Option.empty[EncryptedXmssKeystore.KeystoreEnvelope]
      val unsaved = EncryptedXmssKeystore.signWithReuseGuard(reloaded, pass, 0, digestA, ledger0,
        env => { offered = Some(env); throw new java.io.IOException("disk full") })
      unsaved.failed.get shouldBe a[java.io.IOException]
      EncryptedXmssKeystore.signedLeaves(offered.get, pass) shouldBe Map(0 -> Base16.encode(digestA))

      // A failure must prevent signer invocation, even if an earlier result would have been discarded.
      var calls = 0
      intercept[java.io.IOException] {
        EncryptedXmssKeystore.persistThenSign(reloaded, offered.get,
          _ => throw new java.io.IOException("save failed")) {
          calls += 1
          bundle1
        }
      }
      calls shouldBe 0

      // Mutating caller input buffer during save cannot alter the signed digest snapshot.
      val input = digestA.clone()
      val saved = EncryptedXmssKeystore.signWithReuseGuard(reloaded, pass, 0, input, ledger0,
        env => {
          EncryptedXmssKeystore.signedLeaves(env, pass) shouldBe Map(0 -> Base16.encode(digestA))
          java.util.Arrays.fill(input, 0.toByte)
        }).get
      saved._1.packedAll.sameElements(bundle1.packedAll) shouldBe true

      // An unchanged ledger is not written again, and the file path keeps one reservation per leaf.
      EncryptedXmssKeystore.signWithReuseGuard(envAfterLeaf0, pass, 0, digestA, ledgerAfterLeaf0,
        _ => fail("unexpected save")).isSuccess shouldBe true
      EncryptedXmssKeystore.signAndPersistWithReuseGuard(ksPath, journalDir, pass, 0, digestA).isSuccess shouldBe true
      EncryptedXmssKeystore.signAndPersistWithReuseGuard(ksPath, journalDir, pass, 0, digestB)
        .failed.get shouldBe a[SecurityException]
      EncryptedXmssKeystore.signedLeaves(EncryptedXmssKeystore.loadEnvelope(ksPath), pass) shouldBe
        Map(0 -> Base16.encode(digestA))
    } finally {
      for (dir <- Seq(tmpDir, journalDir)) {
        Files.walk(dir).sorted(java.util.Comparator.reverseOrder()).forEach(Files.deleteIfExists)
      }
    }
  }

  // =================================================================================================
  // 2. AUTONOMOUS ESCAPE WATCHTOWER (HYBRID ESCAPE VAULT -> SINGLE-DEVICE HASH VAULT)
  // =================================================================================================
  "EscapeWatchtower" should "handle resting, 3-year rent refresh, authorized pending spend, and rescue unauthorized secp256k1 drains" in {
    val nft      = WotsPlus.randomBytes(32, 811L)
    val seedC    = WotsPlus.randomBytes(32, 812L)
    val seedB    = WotsPlus.randomBytes(32, 813L)
    val pass     = "offline-watchtower-secret".toCharArray
    val hotSk    = DLogProverInput.random()
    val hotPkGE  = CGroupElement(hotSk.publicImage.value)
    val tier     = WotsPlus.L5_256

    val (ksC, treeC) = EncryptedXmssKeystore.encryptSeed(seedC, tier, TreeDepth, nft, 0.toByte, pass, FastTestKdfIters)
    val treeB        = WotsPlus.buildXmssTree(tier, TreeDepth, seedB, nft, 0.toByte)
    val (vaultCTree, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.hybridTimelockVetoVaultScript(tier),
      QuantumVaultContracts.hybridVaultEnv(nft, TreeDepth, 720)
    )
    val (vaultBTree, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.statefulWotsVaultScript(tier),
      QuantumVaultContracts.wotsEnv(nft, TreeDepth)
    )

    val ksDir = Files.createTempDirectory("watchtower-fixture-ks-")
    val journalDir = Files.createTempDirectory("watchtower-fixture-journal-")
    val path = ksDir.resolve("xmss-keystore.enc.json")
    EncryptedXmssKeystore.saveEnvelope(path, ksC)
    EncryptedXmssKeystore.initExternalJournal(ksC, pass, journalDir)
    val config = EscapeWatchtower.TrustedVault(Base16.encode(scorex.crypto.hash.Blake2b256.hash(vaultCTree.bytes)),
      Base16.encode(nft), Base16.encode(treeC.root), EncryptedXmssKeystore.hashVaultDescriptor(tier, TreeDepth, nft, treeB.root))
    try {
    val h0 = 1_200_000
    val restingC = new ErgoBox(
      500L * OneErg,
      vaultCTree,
      Colls.fromItems(tok(nft)),
      Map(R4 -> GroupElementConstant(hotPkGE), R5 -> IntConstant(0), R6 -> IntConstant(0), R7 -> ByteArrayConstant(treeC.root), R8 -> IntConstant(0), R9 -> ByteArrayConstant(Array.emptyByteArray)),
      DummyTxId,
      0.toShort,
      h0
    )

    // Case 1: Young resting box -> SafeResting
    val v1 = EscapeWatchtower.evaluateAndProtect(restingC, h0 + 100, Set.empty, path, journalDir, pass, config).get
    v1 shouldBe a[EscapeWatchtower.SafeResting]

    // Case 2: 3-year-old resting box -> StorageRentRefreshNeeded (zero-key refresh tx verified on Sigma v6!)
    val hOld = h0 + QuantumVaultContracts.DefaultStorageRentAge
    val v2   = EscapeWatchtower.evaluateAndProtect(restingC, hOld, Set.empty, path, journalDir, pass, config).get
    v2 shouldBe a[EscapeWatchtower.StorageRentRefreshNeeded]
    val refresh = v2.asInstanceOf[EscapeWatchtower.StorageRentRefreshNeeded]
    refresh.verifyBlockCost should be < 750L
    refresh.nodeTxJson should include("\"inputs\"")

    // Case 3: Authorized armed withdrawal -> AuthorizedPendingWithdrawal
    val authDigest = WotsPlus.randomBytes(32, 820L)
    val armedAuth = new ErgoBox(
      500L * OneErg,
      vaultCTree,
      Colls.fromItems(tok(nft)),
      Map(R4 -> GroupElementConstant(hotPkGE), R5 -> IntConstant(1), R6 -> IntConstant(0), R7 -> ByteArrayConstant(treeC.root), R8 -> IntConstant(h0 + 720), R9 -> ByteArrayConstant(authDigest)),
      DummyTxId,
      0.toShort,
      h0
    )
    val v3 = EscapeWatchtower.evaluateAndProtect(armedAuth, h0 + 10, Set(Base16.encode(authDigest)), path, journalDir, pass, config).get
    v3 shouldBe EscapeWatchtower.AuthorizedPendingWithdrawal(Base16.encode(authDigest), h0 + 720, 710)

    // Case 4: LIVE UNAUTHORIZED SECP256K1 DRAIN -> Watchtower rescues 100% into pure Vault B!
    val rogueDigest = WotsPlus.randomBytes(32, 666L)
    val armedRogue = new ErgoBox(
      500L * OneErg,
      vaultCTree,
      Colls.fromItems(tok(nft)),
      Map(R4 -> GroupElementConstant(hotPkGE), R5 -> IntConstant(1), R6 -> IntConstant(0), R7 -> ByteArrayConstant(treeC.root), R8 -> IntConstant(h0 + 720), R9 -> ByteArrayConstant(rogueDigest)),
      DummyTxId,
      0.toShort,
      h0
    )
    val v4 = EscapeWatchtower.evaluateAndProtect(armedRogue, h0 + 4, Set(Base16.encode(authDigest)), path, journalDir, pass, config).get
    v4 shouldBe a[EscapeWatchtower.UnauthorizedDrainRescued]
    val rescued = v4.asInstanceOf[EscapeWatchtower.UnauthorizedDrainRescued]
    rescued.blocksRemainingBeforeTheft shouldBe 716
    rescued.signedEscapeTx.inputs.head.spendingProof.proof.length shouldBe 0 // ZERO Schnorr proof!
    EncryptedXmssKeystore.signedLeaves(rescued.updatedKeystore, pass).keySet shouldBe Set(0, (1 << TreeDepth) - 1)
    // The rescue closes this vault: a later leaf of its tree is refused and leaves no retry sidecar.
    val lateBox = new ErgoBox(armedRogue.value, vaultCTree, armedRogue.additionalTokens,
      armedRogue.additionalRegisters ++ Map(R6 -> IntConstant(1)), DummyTxId, 1.toShort, h0)
    EscapeWatchtower.evaluateAndProtect(lateBox, h0 + 4, Set.empty, path, journalDir, pass, config).failed.get shouldBe a[SecurityException]
    Files.exists(path.toAbsolutePath.resolveSibling(
      path.getFileName.toString + s".rescue-${Base16.encode(lateBox.id)}-leaf-1.json")) shouldBe false
    // Restoring an older backup of the keystore file over `path` MUST fail closed and leave no sidecar.
    EncryptedXmssKeystore.saveEnvelope(path, ksC)
    EscapeWatchtower.evaluateAndProtect(lateBox, h0 + 5, Set.empty, path, journalDir, pass, config).failed.get shouldBe a[SecurityException]
    Files.exists(path.toAbsolutePath.resolveSibling(
      path.getFileName.toString + s".rescue-${Base16.encode(lateBox.id)}-leaf-1.json")) shouldBe false
    rescued.nodeTxJson should include(Base16.encode(vaultBTree.bytes))
    rescued.signedEscapeTx.outputCandidates.map(_.value).sum shouldBe armedRogue.value
    rescued.signedEscapeTx.outputCandidates.last.ergoTree shouldBe QuantumVaultContracts.CanonicalMinerFeeErgoTree
    } finally {
      for (dir <- Seq(ksDir, journalDir)) {
        Files.walk(dir).sorted(java.util.Comparator.reverseOrder()).forEach(Files.deleteIfExists)
      }
    }
  }

  // =================================================================================================
  // 3. LIVE ZERO-DOWNTIME BRIDGE GUARD MIGRATION (Old Secp256k1 2-of-3 -> 3-of-5 Bridge Guard PQ -> Lock Box)
  // =================================================================================================
  "Bridge zero-downtime migration" should "rotate a legacy secp256k1 Guard NFT into the 3-of-5 PQ Bridge Guard and spend an untouched Lock Box" in {
    val guardNft = WotsPlus.randomBytes(32, 901L)
    val h0       = 1_300_000

    // Legacy Rosen-style Guard Sign Box: 2-of-3 secp256k1 atLeast(2, Coll(pk0, pk1, pk2))
    val oldG0 = DLogProverInput.random()
    val oldG1 = DLogProverInput.random()
    val oldG2 = DLogProverInput.random()
    val legacyGuardScript =
      """{
        |  val pks = SELF.R4[Coll[SigmaProp]].get
        |  atLeast(2, pks)
        |}""".stripMargin
    val (legacyGuardTree, _) = QuantumVaultContracts.compileV6(legacyGuardScript)

    // Existing high-value NFT-gated Treasury Lock Box (NEVER modified or redeployed!)
    val (lockTree, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.NftGatedTreasuryLockScript,
      QuantumVaultContracts.nftGatedLockEnv(guardNft)
    )
    val treasuryLockBox = new ErgoBox(50_000L * OneErg, lockTree, Colls.emptyColl, Map.empty, DummyTxId, 1.toShort, h0 - 500)

    val pksColl = Colls.fromItems[sigma.SigmaProp](
      sigma.data.CSigmaProp(oldG0.publicImage),
      sigma.data.CSigmaProp(oldG1.publicImage),
      sigma.data.CSigmaProp(oldG2.publicImage)
    )
    val legacyGuardBox = new ErgoBox(
      OneErg,
      legacyGuardTree,
      Colls.fromItems(tok(guardNft)),
      Map(R4 -> CollectionConstant[SSigmaProp.type](pksColl, SSigmaProp)),
      DummyTxId,
      0.toShort,
      h0 - 500
    )

    // Step 1: Legacy 2-of-3 secp256k1 guards sign ONE rotation tx moving guardNft into Vault E (3-of-5 PQ L1-128)!
    val pqTier = WotsPlus.L1_128
    val (vaultETree, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.bridgeGuardQuorum3of5Script(pqTier),
      QuantumVaultContracts.wotsEnv(guardNft, TreeDepth)
    )
    val pqGuardians = (0 until 5).map { slot =>
      WotsPlus.buildXmssTree(pqTier, TreeDepth, WotsPlus.randomBytes(32, 9100L + slot), guardNft, slot.toByte)
    }
    val pqRoots = Colls.fromItems(pqGuardians.map(_.root.toColl): _*)
    val newPqGuardCand = new ErgoBoxCandidate(
      OneErg,
      vaultETree,
      h0,
      Colls.fromItems(tok(guardNft)),
      Map(R4 -> CollectionConstant[SCollection[SByte.type]](pqRoots, SCollection.SByteArray), R5 -> IntArrayConstant(Array(0, 0, 0, 0, 0)))
    )

    val (rotOk, rotCosts, _) = proveAndVerifyMulti(
      inputs = IndexedSeq(legacyGuardBox),
      exts = IndexedSeq(ContextExtension.empty),
      outputs = IndexedSeq(newPqGuardCand),
      height = h0,
      secrets = Seq(oldG0, oldG2) // 2 of 3 legacy secp256k1 guards authorize migration
    )
    rotOk shouldBe true
    rotCosts.head should be < 5000L

    // Step 2: Immediately authorize a 1,000 ERG release from the UNTOUCHED 50,000 ERG Lock Box
    //         using the NEW 3-of-5 Pure Hash-Only PQ Guard Sign Box (ZERO secp256k1 secrets!)
    val newPqGuardBox = newPqGuardCand.toBox(DummyTxId, 0.toShort)
    val recipTree = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion), DLogProverInput.random().publicImage)
    val nextPqGuard = new ErgoBoxCandidate(
      OneErg,
      vaultETree,
      h0 + 1,
      Colls.fromItems(tok(guardNft)),
      Map(R4 -> CollectionConstant[SCollection[SByte.type]](pqRoots, SCollection.SByteArray), R5 -> IntArrayConstant(Array(0, 1, 0, 1, 1))) // Guardians 1, 3, 4 sign!
    )
    val nextLock = new ErgoBoxCandidate(49_000L * OneErg, lockTree, h0 + 1)
    val payout   = new ErgoBoxCandidate(1_000L * OneErg, recipTree, h0 + 1)
    val relOuts  = IndexedSeq(nextPqGuard, nextLock, payout)
    val relDig   = WotsPlus.inputsAndOutputsDigest(IndexedSeq(newPqGuardBox, treasuryLockBox), relOuts)
    val pqExt = ContextExtension(
      Map(
        0.toByte -> ByteArrayConstant(pqGuardians(1).signOutputs(0, relDig).packedAll),
        1.toByte -> ByteArrayConstant(pqGuardians(3).signOutputs(0, relDig).packedAll),
        2.toByte -> ByteArrayConstant(pqGuardians(4).signOutputs(0, relDig).packedAll),
        3.toByte -> ByteArrayConstant(Array(1.toByte, 3.toByte, 4.toByte, 0.toByte))
      )
    )

    val (relOk, relCosts, relSignedTx) = proveAndVerifyMulti(
      inputs = IndexedSeq(newPqGuardBox, treasuryLockBox),
      exts = IndexedSeq(pqExt, ContextExtension.empty),
      outputs = relOuts,
      height = h0 + 1,
      secrets = Seq.empty // ZERO secp256k1 keys anywhere!
    )
    relOk shouldBe true
    relCosts(1) shouldBe 37L
    relCosts.sum should be < 45_000L

    // Step 3: Verify NodeRestSerializer produces valid round-trippable Sigma v6 hex for registers & extensions!
    val regMap = NodeRestSerializer.serializeRegistersMap(nextPqGuard.additionalRegisters)
    regMap.keySet shouldBe Set("R4", "R5")
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val decR5 = ValueSerializer.deserialize(Base16.decode(regMap("R5")).get)
      decR5 shouldBe IntArrayConstant(Array(0, 1, 0, 1, 1))
    }
    val extMap = NodeRestSerializer.serializeContextExtensionMap(pqExt)
    extMap.keySet shouldBe Set("0", "1", "2", "3")
    val nodeJson = NodeRestSerializer.signedTransactionToNodeJson(relSignedTx)
    nodeJson should include("\"spendingProof\"")
    nodeJson should include("\"extension\"")
    nodeJson should include(Base16.encode(lockTree.bytes))
  }
}
