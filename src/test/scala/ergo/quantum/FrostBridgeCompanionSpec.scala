package ergo.quantum

import org.ergoplatform.ErgoBox.{R4, R5, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import scorex.util.encode.Base16
import scorex.util.{ModifierId, bytesToId}
import sigma.Extensions.ArrayOps
import sigma.{Colls, Header, VersionContext}
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CGroupElement, Digest32Coll}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.eval.CPreHeader

/**
  * End-to-end verification for Track 2: Factoring-Free Cross-Chain Bridge Custody:
  *   - Official BIP-340 Schnorr Test Vectors 0 & 1 (exact Bitcoin Taproot consensus parity)
  *   - Cross-check of secp256k1 generator multiplication against Ergo `CryptoConstants.dlogGroup`
  *   - 3-of-5 Pedersen DKG + 2-round FROST BIP-340 threshold signing (ZERO Paillier, ZERO RSA!)
  *   - Fault attribution on corrupted partial signatures
  *   - Dual-chain settlement: Bitcoin Taproot 3-of-5 FROST paired with Ergo's 3-of-5 Bridge Guard
  *     unlocking an untouched 50,000 ERG Rosen-style NFT-Gated Treasury Lock Box!
  */
class FrostBridgeCompanionSpec extends AnyFlatSpec with Matchers {

  private val CostLimit: Long       = 1_000_000L
  private val TreeDepth: Int        = 10
  private val OneErg: Long          = 1_000_000_000L
  private val DummyTxId: ModifierId = bytesToId(WotsPlus.randomBytes(32, 7777L))

  "FactoringFreeFrost BIP-340 verifier" should "pass official Bitcoin BIP-340 Test Vectors 0 & 1 and match Ergo secp256k1 group math" in {
    // Official BIP-340 Test Vector 0
    val pk0  = Base16.decode("f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9").get
    val msg0 = Base16.decode("0000000000000000000000000000000000000000000000000000000000000000").get
    val sig0 = Base16.decode("e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0").get
    FactoringFreeFrost.verifyBip340(pk0, msg0, sig0) shouldBe true

    // Official BIP-340 Test Vector 1
    val pk1  = Base16.decode("dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659").get
    val msg1 = Base16.decode("243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89").get
    val sig1 = Base16.decode("6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de33418906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a").get
    FactoringFreeFrost.verifyBip340(pk1, msg1, sig1) shouldBe true

    // Tampered 1-bit signature MUST fail
    val badSig = sig1.clone()
    badSig(63) = (badSig(63) ^ 0x01).toByte
    FactoringFreeFrost.verifyBip340(pk1, msg1, badSig) shouldBe false

    // Cross-check secp256k1 point multiplication against Ergo sigma-state CryptoConstants.dlogGroup (33-byte SEC1 compressed)
    val testScalar = BigInt("123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0", 16)
    val ourPt      = (FactoringFreeFrost.G * testScalar).asInstanceOf[FactoringFreeFrost.Affine]
    val ergoPt     = CryptoConstants.dlogGroup.exponentiate(CryptoConstants.dlogGroup.generator, testScalar.bigInteger)
    val ergoEnc33  = CGroupElement(ergoPt).getEncoded.toArray
    ourPt.compressed33 shouldBe ergoEnc33
  }

  "3-of-5 Factoring-Free FROST + Ergo 3-of-5 Bridge Guard" should
    "run zero-Paillier DKG, sign valid BIP-340 Taproot signatures across multiple quorums, catch faulty guards, and co-settle with Ergo's 3-of-5 Bridge Guard" in {
      println("\n=== FACTORING-FREE BITCOIN TAPROOT FROST (3-of-5) + ERGO 3-OF-5 BRIDGE GUARD ===")

      // 1) 3-of-5 Pedersen DKG (ZERO Paillier, ZERO RSA, ZERO trusted dealer!)
      val seeds    = (1 to 5).map(i => WotsPlus.randomBytes(32, 5000L + i))
      val packages = FactoringFreeFrost.runPedersenDkg(threshold = 3, totalGuards = 5, seeds)
      packages.size shouldBe 5
      val groupPk      = packages.head.groupPublicKey
      val pubShareMap  = packages.map(p => p.participantId -> p.publicShare).toMap
      val btcTaprootPk = groupPk.xBytes32

      // Simulated Bitcoin Taproot peg-out sighash (32 bytes)
      val btcSighash = FactoringFreeFrost.sha256("BTC_TAPROOT_PEGOUT_TX_SIGHASH_001".getBytes("UTF-8"))

      // 2) Prove THREE different 3-of-5 quorums produce valid 64-byte BIP-340 Taproot signatures!
      val quorums = Seq(Seq(1, 2, 3), Seq(1, 3, 5), Seq(2, 4, 5))
      quorums.zipWithIndex.foreach { case (qIds, qIdx) =>
        val nonces = qIds.map(id => id -> FactoringFreeFrost.deterministicNonceForTest(id, WotsPlus.randomBytes(32, 6100L + qIdx * 10 + id))).toMap
        val comms  = qIds.map(id => FactoringFreeFrost.SigningCommitment(id, nonces(id).bigD, nonces(id).bigE))
        val partials = qIds.map { id =>
          FactoringFreeFrost.signPartial(packages(id - 1), nonces(id), btcSighash, comms)
        }
        val sig64 = FactoringFreeFrost.verifyAndAggregate(groupPk, pubShareMap, btcSighash, comms, partials)
        sig64.isRight shouldBe true
        sig64.toOption.get.length shouldBe 64
        FactoringFreeFrost.verifyBip340(btcTaprootPk, btcSighash, sig64.toOption.get) shouldBe true
      }

      // 3) Adversarial Test: Corrupt Guard #3's partial signature -> coordinator identifies Guard #3!
      val activeIds = Seq(1, 3, 5)
      val nonces    = activeIds.map(id => id -> FactoringFreeFrost.deterministicNonceForTest(id, WotsPlus.randomBytes(32, 6900L + id))).toMap
      val comms     = activeIds.map(id => FactoringFreeFrost.SigningCommitment(id, nonces(id).bigD, nonces(id).bigE))
      val goodParts = activeIds.map(id => FactoringFreeFrost.signPartial(packages(id - 1), nonces(id), btcSighash, comms))
      val tamperedParts = goodParts.map { p =>
        if (p.participantId == 3) p.copy(zShare = FactoringFreeFrost.modN(p.zShare + BigInt(1)))
        else p
      }
      val faultRes = FactoringFreeFrost.verifyAndAggregate(groupPk, pubShareMap, btcSighash, comms, tamperedParts)
      faultRes.isLeft shouldBe true
      faultRes.left.toOption.get should include("guard #3")

      // 4) Full Dual-Chain Settlement: Same 3-of-5 Committee (#1, #3, #5) settles BOTH:
      //    - Bitcoin Taproot Lock Box via 64-byte FROST BIP-340 Schnorr (0 Paillier / 0 RSA!)
      //    - Ergo NftGatedTreasuryLockScript (50,000 ERG) via Vault E 3-of-5 Pure-Hash PQ Guard Sign!
      val btcFinalSig = FactoringFreeFrost.verifyAndAggregate(groupPk, pubShareMap, btcSighash, comms, goodParts).toOption.get
      FactoringFreeFrost.verifyBip340(btcTaprootPk, btcSighash, btcFinalSig) shouldBe true

      val guardNft = WotsPlus.randomBytes(32, 7700L)
      val guardTok: (TokenId, Long) = (Digest32Coll @@ guardNft.toColl, 1L)
      val (guardTreeE, guardBytesE) = QuantumVaultContracts.compileV6(
        QuantumVaultContracts.bridgeGuardQuorum3of5Script(WotsPlus.L1_128),
        QuantumVaultContracts.wotsEnv(guardNft, TreeDepth)
      )
      val (lockTree, _) = QuantumVaultContracts.compileV6(
        QuantumVaultContracts.NftGatedTreasuryLockScript,
        QuantumVaultContracts.nftGatedLockEnv(guardNft)
      )
      val pqGuards = (0 until 5).map(slot => WotsPlus.buildXmssTree(WotsPlus.L1_128, TreeDepth, WotsPlus.randomBytes(32, 7800L + slot), guardNft, slot.toByte))
      val rootsColl = Colls.fromItems(pqGuards.map(_.root.toColl): _*)
      val h0        = 1_800_000

      val guardBox = new ErgoBox(
        10L * OneErg,
        guardTreeE,
        Colls.fromItems(guardTok),
        Map(R4 -> CollectionConstant[SCollection[SByte.type]](rootsColl, SCollection.SByteArray), R5 -> IntArrayConstant(Array(0, 0, 0, 0, 0))),
        DummyTxId,
        0.toShort,
        h0
      )
      val lockBox = new ErgoBox(50_000L * OneErg, lockTree, Colls.emptyColl[(TokenId, Long)], Map.empty, DummyTxId, 1.toShort, h0)
      val userTree = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion), DLogProverInput(new java.math.BigInteger("8080808080808080808080808080808080808080808080808080808080808088", 16)).publicImage)

      val guardNext = new ErgoBoxCandidate(
        10L * OneErg,
        guardTreeE,
        h0 + 1,
        Colls.fromItems(guardTok),
        Map(R4 -> CollectionConstant[SCollection[SByte.type]](rootsColl, SCollection.SByteArray), R5 -> IntArrayConstant(Array(1, 0, 1, 0, 1)))
      )
      val lockChange = new ErgoBoxCandidate(49_500L * OneErg, lockTree, h0 + 1)
      val payoutOut  = new ErgoBoxCandidate(500L * OneErg, userTree, h0 + 1)
      val outs       = IndexedSeq(guardNext, lockChange, payoutOut)
      val outsDig    = WotsPlus.inputsAndOutputsDigest(IndexedSeq(guardBox, lockBox), outs)

      // Guards 0, 2, 4 (corresponding to FROST guards #1, #3, #5) sign Ergo Vault E
      val guardExt = ContextExtension(
        Map(
          0.toByte -> ByteArrayConstant(pqGuards(0).signOutputs(0, outsDig).packedAll),
          1.toByte -> ByteArrayConstant(pqGuards(2).signOutputs(0, outsDig).packedAll),
          2.toByte -> ByteArrayConstant(pqGuards(4).signOutputs(0, outsDig).packedAll),
          3.toByte -> ByteArrayConstant(Array(0.toByte, 2.toByte, 4.toByte, 0.toByte))
        )
      )

      VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
        val inputs = IndexedSeq(guardBox, lockBox)
        val utx = new UnsignedErgoLikeTransaction(
          IndexedSeq(new UnsignedInput(guardBox.id, guardExt), new UnsignedInput(lockBox.id, ContextExtension.empty)),
          IndexedSeq.empty,
          outs
        )
        val hdr = CPreHeader(
          version = 3.toByte,
          parentId = WotsPlus.randomBytes(32, (h0 + 1).toLong).toColl,
          timestamp = 1764300000000L,
          nBits = 19857408L,
          height = h0 + 1,
          minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
          votes = Array[Byte](0, 0, 0).toColl
        )
        def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput], idx: Short, ext: ContextExtension) =
          new ErgoLikeContext(
            AvlTreeData.dummy,
            Colls.emptyColl[Header],
            hdr,
            IndexedSeq.empty,
            inputs,
            tx,
            idx,
            ext,
            ValidationRules.currentSettings,
            CostLimit,
            0L,
            VersionContext.V6SoftForkVersion
          )
        val prover   = new SigmaPropProver(Seq.empty)
        val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
        val p0       = ProverResult(prover.prove(guardBox.ergoTree, ctxFor(utx, 0, guardExt), utx.messageToSign).get.proof, guardExt)
        val p1       = ProverResult(prover.prove(lockBox.ergoTree, ctxFor(utx, 1, ContextExtension.empty), utx.messageToSign).get.proof, ContextExtension.empty)
        val stx      = utx.toSigned(IndexedSeq(p0, p1))
        val (ok0, c0) = verifier.verify(guardBox.ergoTree, ctxFor(stx, 0, guardExt), p0, stx.messageToSign).get
        val (ok1, c1) = verifier.verify(lockBox.ergoTree, ctxFor(stx, 1, ContextExtension.empty), p1, stx.messageToSign).get
        ok0 shouldBe true
        ok1 shouldBe true
        println(
          s"  BTC Taproot FROST (3-of-5): xOnlyPk=${Base16.encode(btcTaprootPk).take(16)}..., sig=64 B (BIP-340 verified, 0 Paillier / 0 RSA!)"
        )
        println(
          f"  Ergo 3-of-5 Bridge Guard PQ: ErgoTree=${guardBytesE.length} B, GuardCost=$c0, LockCost=$c1, Combined=${c0 + c1} (${(c0 + c1) / 10000.0}%.2f%% of 1M block)"
        )
      }
    }
}
