package ergo.quantum

import java.nio.file.{Files, Paths}
import org.ergoplatform._
import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, R8, R9}
import org.scalatest.funsuite.AnyFunSuite
import scorex.crypto.hash.Blake2b256
import scorex.util.encode.Base16
import sigma.Colls
import sigma.ast._
import sigma.interpreter.ContextExtension
import scala.util.Try

class TrackBHardeningSpec extends AnyFunSuite with VaultReductionFixture {
  import QuantumVaultContracts._

  private val nft = Array.tabulate[Byte](32)(_.toByte)
  private val tier = WotsPlus.L1_128
  private val height = 100000

  private def perInputVerdicts(
      inputs: IndexedSeq[ErgoBox],
      exts: IndexedSeq[ContextExtension],
      outputs: IndexedSeq[ErgoBoxCandidate],
      h: Int
  ): IndexedSeq[Boolean] =
    sigma.VersionContext.withVersions(sigma.VersionContext.V6SoftForkVersion, sigma.VersionContext.V6SoftForkVersion) {
      val utx = new UnsignedErgoLikeTransaction(
        inputs.zip(exts).map { case (b, e) => new UnsignedInput(b.id, e) },
        IndexedSeq.empty,
        outputs
      )
      val prs = exts.map(e => sigma.interpreter.ProverResult(Array.emptyByteArray, e))
      val stx = utx.toSigned(prs)
      val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      inputs.indices.map { i =>
        val ctx = new ErgoLikeContext(
          sigma.data.AvlTreeData.dummy,
          Colls.emptyColl[sigma.Header],
          preHeader(h),
          IndexedSeq.empty,
          inputs,
          stx,
          i,
          exts(i),
          org.ergoplatform.validation.ValidationRules.currentSettings,
          CostLimit,
          0L,
          sigma.VersionContext.V6SoftForkVersion
        )
        verifier.verify(inputs(i).ergoTree, ctx, prs(i), stx.messageToSign).get._1
      }
    }

  test("Compiled 64-byte wrappers preserve both context variable references") {
    for (id <- Seq(4, 7, 42, 124)) {
      val hex = f"$id%02x"
      val expected = "1b3e020e20" + Base16.encode(nft) + "0100d801d601e3" + hex +
        "0e95ede6720193cbe472017300d408" + hex + "d17301"
      assert(Base16.encode(compileV6(stubHashPinnedVaultScript(id), stubHashPinnedEnv(nft))._2) == expected)
    }
    for (legacyId <- Seq(125, 126)) {
      intercept[IllegalArgumentException](stubHashPinnedVaultScript(legacyId))
      val hex = f"$legacyId%02x"
      val expected = "1b3e020e20" + Base16.encode(nft) + "0100d801d601e3" + hex +
        "0e95ede6720193cbe472017300d408" + hex + "d17301"
      assert(
        Base16.encode(compileV6(stubHashPinnedVaultScript(legacyId, allowLegacyVerifierVarId = true), stubHashPinnedEnv(nft))._2) == expected
      )
    }
  }

  test("Scorex SInt sign-extends the signed ZigZag result before unsigned VLQ serialization") {
    val vectors = Seq(
      -2147483648 -> "04ffffffffffffffffff01",
      -1073741824 -> "04ffffffff07",
      -1073741823 -> "04fdffffff07",
      1073741823 -> "04feffffff07",
      1073741824 -> "0480808080f8ffffffff01",
      2147483647 -> "04feffffffffffffffff01")
    vectors.foreach { case (n, hex) => assert(NodeRestSerializer.serializeConstantHex(IntConstant(n)) == hex) }
    val ext = ContextExtension(Map((-1).toByte -> IntConstant(0)))
    assert(NodeRestSerializer.serializeContextExtensionMap(ext).keySet == Set("255"))
    assert(NodeRestSerializer.jsonString("\t\r\n" + 1.toChar) == "\"\\t\\r\\n\\u0001\"")
  }

  test("Deployable environments check both ends of each supported range") {
    for (n <- Seq(0, 17)) intercept[IllegalArgumentException](wotsEnv(nft, n))
    for (n <- Seq(1, 16)) wotsEnv(nft, n)
    for (bad <- Seq(nft.drop(1), nft ++ Array(0.toByte))) {
      intercept[IllegalArgumentException](nftGatedLockEnv(bad))
      intercept[IllegalArgumentException](commitRevealEnv(bad))
      intercept[IllegalArgumentException](wotsEnv(bad, 4))
      intercept[IllegalArgumentException](nftGatedLockEnv(nft, bad))
    }
    for (n <- Seq(0, Int.MaxValue)) {
      intercept[IllegalArgumentException](hybridVaultEnv(nft, 4, n))
      intercept[IllegalArgumentException](pqEltooChannelEnv(nft, 4, n))
      intercept[IllegalArgumentException](pqInheritanceEnv(nft, 4, gracePeriod = n))
      intercept[IllegalArgumentException](pqInheritanceEnv(nft, 4, inactivityTimeout = n))
      intercept[IllegalArgumentException](commitRevealEnv(nft, minDelay = n))
      intercept[IllegalArgumentException](commitRevealEnv(nft, revealWindow = n))
    }
    for (bond <- Seq(0L, Long.MaxValue)) intercept[IllegalArgumentException](commitRevealEnv(nft, antiGriefBond = bond))
  }

  test("Treasury authorizes the pinned guard through the last pre-rent block") {
    val sk = sigmastate.crypto.DLogProtocol.DLogProverInput.random()
    val guard = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(0.toByte), sk.publicImage)
    val input = new ErgoBox(OneErg, guard, Colls.fromItems(tok(nft)), Map.empty, DummyTxId, 0, height)
    val outs = IndexedSeq(new ErgoBoxCandidate(2 * OneErg, guard, height))
    def accepts(pin: Array[Byte], h: Int): Boolean = {
      val (lock, _) = compileV6(nftGatedTreasuryLockScript(true), nftGatedLockEnv(nft, pin))
      val treasury = new ErgoBox(OneErg, lock, Colls.emptyColl, Map.empty, DummyTxId, 1, height)
      assert(boxSerializedSize(treasury) <= 4096)
      verifyMulti(IndexedSeq(input, treasury), IndexedSeq.fill(2)(ContextExtension.empty), outs, h, Seq(sk)).map(_._1).getOrElse(false)
    }
    val pin = Blake2b256.hash(guard.bytes)
    assert(accepts(pin, height + ConsensusStoragePeriod - 1))
    assert(!accepts(pin, height + ConsensusStoragePeriod))
    assert(!accepts(nft, height))
  }

  test("An heir's last leaf authorizes a refreshed claim with the same payout and witness") {
    val depth = 1
    val owner = WotsPlus.buildXmssTree(tier, depth, nft, nft, 0)
    val heir = WotsPlus.buildXmssTree(tier, depth, nft, nft, 1)
    val tree = compileV6(pqInheritanceVaultScript(tier), pqInheritanceEnv(nft, depth, 20, 10))._1
    val assets = Colls.fromItems(tok(nft))
    def candidate(h: Int, state: Array[Int], payout: Array[Byte]) =
      new ErgoBoxCandidate(OneErg, tree, h, assets, Map(R4 -> ByteArrayConstant(owner.root),
        R5 -> ByteArrayConstant(heir.root), R6 -> IntArrayConstant(state), R7 -> ByteArrayConstant(payout)))
    val active = candidate(height, Array(0, 0, 1, height, 0), Array.emptyByteArray).toBox(DummyTxId, 0)
    val payout = Blake2b256.hash(nft)
    val sig = heir.signOutputs(1, WotsPlus.heirClaimDigest(nft, 1, payout))
    val ext = ContextExtension(Map(0.toByte -> ByteArrayConstant(sig.rAndSig), 1.toByte -> ByteArrayConstant(sig.authPathFlat),
      2.toByte -> ByteArrayConstant(Array[Byte](1, 0))))
    def claim(h: Int, p: Array[Byte]) = candidate(h, Array(1, 0, 2, height, h + 10), p)
    val h = height + 20
    assert(verifySingle(active, IndexedSeq(claim(h, payout)), h, ext).get._1)
    assertRejected(verifySingle(active, IndexedSeq(claim(h, payout)), h + 6, ext), "Stale claim candidate")
    assert(verifySingle(active, IndexedSeq(claim(h + 6, payout)), h + 6, ext).get._1)
    assertRejected(verifySingle(active, IndexedSeq(claim(h + 6, nft)), h + 6, ext), "Different payout")
    val heartbeat = candidate(height + 1, Array(0, 1, 1, height + 1, 0), Array.emptyByteArray)
    val hb = owner.signOutputs(0, WotsPlus.outputsDigest(IndexedSeq(heartbeat)))
    val hbExt = ContextExtension(Map(0.toByte -> ByteArrayConstant(hb.rAndSig), 1.toByte -> ByteArrayConstant(hb.authPathFlat),
      2.toByte -> ByteArrayConstant(Array[Byte](0, 0))))
    assert(verifySingle(active, IndexedSeq(heartbeat), height + 7, hbExt).get._1)
    val laterState = candidate(height + 2, Array(0, 0, 1, height + 2, 0), Array.emptyByteArray).toBox(DummyTxId, 0)
    assertRejected(verifySingle(laterState, IndexedSeq(heartbeat), height + 7, hbExt), "Regressing check-in height")
  }

  test("Commit-reveal separates execution and slash heights and dates both successors") {
    val tree = compileV6(CommitRevealVaultScript, commitRevealEnv(nft, minDelay = 2, revealWindow = 3, antiGriefBond = OneErg))._1
    val assets = Colls.fromItems(tok(nft))
    val secretHash = Blake2b256.hash(nft)
    val payout = IndexedSeq(new ErgoBoxCandidate(2 * OneErg, p2pkTree(), height))
    val commitment = WotsPlus.commitRevealDigest(nft, nft, 0, WotsPlus.outputsDigest(payout))
    def state(armed: Boolean, creation: Int, nonce: Int = 0, value: Long = OneErg) =
      new ErgoBoxCandidate(value, tree, creation, assets, Map(R4 -> ByteArrayConstant(secretHash),
        R5 -> IntConstant(if (armed) 1 else 0), R6 -> ByteArrayConstant(if (armed) commitment else Array.emptyByteArray),
        R7 -> IntConstant(if (armed) height + 2 else 0), R8 -> IntConstant(nonce),
        R9 -> LongConstant(if (armed) OneErg else 0L)))
    val idle = state(false, height - 10).toBox(DummyTxId, 0)
    val arm = state(true, height, value = 2 * OneErg)
    assert(verifySingle(idle, IndexedSeq(arm), height).get._1)
    assertRejected(verifySingle(idle, IndexedSeq(state(true, height - 6, value = 2 * OneErg)), height), "Stale arm")
    val box = arm.toBox(DummyTxId, 0)
    val ext = ContextExtension(Map(0.toByte -> ByteArrayConstant(nft), 1.toByte -> ByteConstant(1.toByte)))
    for (delta <- 1 to 5) assert(verifySingle(box, payout, height + delta, ext).map(_._1).getOrElse(false) == (delta >= 2 && delta < 5))
    val slashHeight = height + 15
    def slash(h: Int) = IndexedSeq(state(false, h, 1, 2 * OneErg))
    assertRejected(verifySingle(box, slash(slashHeight - 1), slashHeight - 1), "Before slash height")
    assertRejected(verifySingle(box, slash(slashHeight - 6), slashHeight), "Stale slash")
    assert(verifySingle(box, slash(slashHeight), slashHeight).get._1)
  }

  test("Channel transitions preserve capacity and timeout receipts identify their input") {
    val alice = WotsPlus.buildXmssTree(tier, 2, nft, nft, 0)
    val bob = WotsPlus.buildXmssTree(tier, 2, nft.reverse, nft, 1)
    val tree = compileV6(pqEltooChannelScript(tier), pqEltooChannelEnv(nft, 2, 20))._1
    val assets = Colls.fromItems(tok(nft))
    val payA = p2pkTree()
    val payB = p2pkTree()
    def state(mode: Int, seq: Int, deadline: Int, a: Long, b: Long, created: Int, value: Long = 2 * OneErg,
              inventory: sigma.Coll[(ErgoBox.TokenId, Long)] = assets) =
      new ErgoBoxCandidate(value, tree, created, inventory, Map(R4 -> ByteArrayConstant(alice.root),
        R5 -> ByteArrayConstant(bob.root), R6 -> ByteArrayConstant(Blake2b256.hash(payA.bytes)),
        R7 -> ByteArrayConstant(Blake2b256.hash(payB.bytes)), R8 -> IntArrayConstant(Array(mode, seq, deadline)),
        R9 -> LongArrayConstant(Array(a, b))))
    val open = state(0, -1, 0, 0, 0, height - 10).toBox(DummyTxId, 0)
    val next = state(1, 0, height + 20, OneErg, OneErg, height)
    val digest = WotsPlus.channelStateDigest(nft, 0, OneErg, OneErg)
    val ext = ContextExtension(Map(0.toByte -> ByteArrayConstant(alice.signOutputs(0, digest).packedAll),
      1.toByte -> ByteArrayConstant(bob.signOutputs(0, digest).packedAll),
      2.toByte -> LongArrayConstant(Array(1L, 0L, OneErg, OneErg))))
    assert(verifySingle(open, IndexedSeq(next), height, ext).get._1)
    val extra = Colls.fromItems(tok(nft), tok(nft.reverse))
    val extraOpen = state(0, -1, 0, 0, 0, height - 10, inventory = extra).toBox(DummyTxId, 0)
    val extraNext = state(1, 0, height + 20, OneErg, OneErg, height, inventory = extra)
    assertRejected(verifySingle(extraOpen, IndexedSeq(extraNext), height, ext), "Signed channel inventory")
    for (bad <- Seq(state(1, 0, height + 20, OneErg, OneErg, height - 6),
                    state(1, 0, height + 20, OneErg, OneErg, height, 2 * OneErg + 1)))
      assertRejected(verifySingle(open, IndexedSeq(bad), height, ext), "Invalid channel successor")
    val contested = next.toBox(DummyTxId, 0)
    val more = OneErg + 1000000
    val less = OneErg - 1000000
    val updated = WotsPlus.channelStateDigest(nft, 1, more, less)
    val replacement = ContextExtension(Map(0.toByte -> ByteArrayConstant(alice.signOutputs(1, updated).packedAll),
      1.toByte -> ByteArrayConstant(bob.signOutputs(1, updated).packedAll),
      2.toByte -> LongArrayConstant(Array(2L, 1L, more, less))))
    def supersede(h: Int) = IndexedSeq(state(1, 1, height + 21, more, less, h))
    assert(verifySingle(contested, supersede(height + 1), height + 1, replacement).get._1)
    assertRejected(verifySingle(contested, supersede(height - 5), height + 1, replacement), "Stale supersede")
    val under = WotsPlus.channelStateDigest(nft, 2, OneErg - 1, OneErg)
    val underExt = ContextExtension(Map(0.toByte -> ByteArrayConstant(alice.signOutputs(2, under).packedAll),
      1.toByte -> ByteArrayConstant(bob.signOutputs(2, under).packedAll),
      2.toByte -> LongArrayConstant(Array(1L, 2L, OneErg - 1, OneErg))))
    assertRejected(verifySingle(open, IndexedSeq(state(1, 2, height + 20, OneErg - 1, OneErg, height)), height, underExt),
      "Unallocated balance")
    def receipt(t: ErgoTree, id: Array[Byte]) = new ErgoBoxCandidate(OneErg, t, height + 20,
      additionalRegisters = Map(R4 -> ByteArrayConstant(id)))
    assert(verifySingle(contested, IndexedSeq(receipt(payA, contested.id), receipt(payB, contested.id)), height + 20).get._1)
    val unburned = new ErgoBoxCandidate(OneErg, payB, height + 20, assets, Map(R4 -> ByteArrayConstant(contested.id)))
    assertRejected(verifySingle(contested, IndexedSeq(receipt(payA, contested.id), unburned), height + 20), "Channel NFT must burn")
    for (ids <- Seq((nft, contested.id), (contested.id, nft)))
      assertRejected(verifySingle(contested, IndexedSeq(receipt(payA, ids._1), receipt(payB, ids._2)), height + 20), "Receipt ID mismatch")

    def bobReceipt(id: Array[Byte]) = new ErgoBoxCandidate(10 * OneErg, payB, height + 20,
      additionalRegisters = Map(R4 -> ByteArrayConstant(id)))
    val bobOnly = state(1, 0, height + 20, 0, 10 * OneErg, height, 10 * OneErg).toBox(DummyTxId, 0)
    assert(verifySingle(bobOnly, IndexedSeq(bobReceipt(bobOnly.id)), height + 20).get._1)
    assertRejected(verifySingle(bobOnly, IndexedSeq(bobReceipt(contested.id)), height + 20), "Bob receipt identifies another channel")
    val extraBob = state(1, 0, height + 20, 0, 10 * OneErg, height, 10 * OneErg, extra).toBox(DummyTxId, 0)
    assertRejected(verifySingle(extraBob, IndexedSeq(bobReceipt(extraBob.id)), height + 20), "Timeout channel inventory")

    val nft2 = nft.reverse
    val tree2 = compileV6(pqEltooChannelScript(tier), pqEltooChannelEnv(nft2, 2, 20))._1
    val chA = bobOnly
    val chB = new ErgoBoxCandidate(10 * OneErg, tree2, height, Colls.fromItems(tok(nft2)), Map(
      R4 -> ByteArrayConstant(alice.root), R5 -> ByteArrayConstant(bob.root),
      R6 -> ByteArrayConstant(Blake2b256.hash(payA.bytes)), R7 -> ByteArrayConstant(Blake2b256.hash(payB.bytes)),
      R8 -> IntArrayConstant(Array(1, 0, height + 20)), R9 -> LongArrayConstant(Array(0L, 10 * OneErg)))).toBox(DummyTxId, 1)
    assert(verifySingle(chB, IndexedSeq(bobReceipt(chB.id)), height + 20).get._1)
    val twoInputs = IndexedSeq(chA, chB)
    val twoExts = IndexedSeq.fill(2)(ContextExtension.empty)
    val sharedOuts = IndexedSeq(bobReceipt(chA.id), new ErgoBoxCandidate(10 * OneErg, payA, height + 20))
    assertRejected(verifyMulti(twoInputs, twoExts, sharedOuts, height + 20), "Two-channel shared receipt double satisfaction")
    assert(perInputVerdicts(twoInputs, twoExts, sharedOuts, height + 20) == IndexedSeq(true, false))
    val distinctOuts = IndexedSeq(bobReceipt(chA.id), bobReceipt(chB.id))
    assertRejected(verifyMulti(twoInputs, twoExts, distinctOuts, height + 20), "Two-channel distinct receipts co-spend")
    assert(perInputVerdicts(twoInputs, twoExts, distinctOuts, height + 20) == IndexedSeq(true, false))
  }

  test("Multi-device spend and rent refresh carry an ordinary token alongside the singleton") {
    val depth = 2
    val tree = compileV6(avlNullifierWotsVaultScript(tier), wotsEnv(nft, depth))._1
    val signer = WotsPlus.buildXmssTree(tier, depth, nft, nft, 0)
    val registry = new AvlNullifierProver(nft, depth)
    val assets = Colls.fromItems(tok(nft), tok(nft.reverse))
    def state(count: Int, h: Int) = new ErgoBoxCandidate(OneErg, tree, h, assets, Map(
      R4 -> ByteArrayConstant(signer.root), R5 -> AvlTreeConstant(registry.currentTreeData), R6 -> IntConstant(count)))
    val initial = state(0, height).toBox(DummyTxId, 0)
    val refreshHeight = height + DefaultStorageRentAge
    val refreshed = state(0, refreshHeight)
    assert(verifySingle(initial, IndexedSeq(refreshed), refreshHeight).get._1)
    val proof = registry.insertLeaf(1).get._2
    val outputs = IndexedSeq(state(1, refreshHeight + 1))
    val sig = signer.signOutputs(1, WotsPlus.outputsDigest(outputs))
    val ext = ContextExtension(Map(0.toByte -> ByteArrayConstant(sig.rAndSig), 1.toByte -> ByteArrayConstant(sig.authPathFlat),
      2.toByte -> ByteArrayConstant(proof), 3.toByte -> LongConstant(2L)))
    assert(verifySingle(refreshed.toBox(DummyTxId, 1), outputs, refreshHeight + 1, ext).get._1)
  }

  test("Eltoo rent refresh preserves capacity and binds the fee and change to a P2PK sponsor") {
    val tree = compileV6(pqEltooChannelScript(tier), pqEltooChannelEnv(nft, 2))._1
    val sk = sigmastate.crypto.DLogProtocol.DLogProverInput.random()
    val h = height + DefaultStorageRentAge
    val fee = 2000000L
    val capacity = 10 * OneErg
    def channel(value: Long, created: Int) = new ErgoBoxCandidate(value, tree, created, Colls.fromItems(tok(nft)), Map(
      R4 -> ByteArrayConstant(nft.take(tier.hashLen)), R5 -> ByteArrayConstant(nft.reverse.take(tier.hashLen)),
      R6 -> ByteArrayConstant(nft), R7 -> ByteArrayConstant(nft.reverse),
      R8 -> IntArrayConstant(Array(0, -1, 0)), R9 -> LongArrayConstant(Array(0L, 0L))))
    val open = channel(capacity, height).toBox(DummyTxId, 0)
    val canonicalFee = new ErgoBoxCandidate(fee, CanonicalMinerFeeErgoTree, h)
    val extensions = IndexedSeq.fill(2)(ContextExtension.empty)
    for (version <- Seq(0, 3)) {
      val sponsor = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(version.toByte), sk.publicImage)
      val funding = new ErgoBoxCandidate(2 * OneErg, sponsor, height).toBox(DummyTxId, 1)
      val change = new ErgoBoxCandidate(funding.value - fee, sponsor, h)
      val inputs = IndexedSeq(open, funding)
      val refresh = IndexedSeq(channel(capacity, h), canonicalFee, change)
      assert(verifyMulti(inputs, extensions, refresh, h, Seq(sk)).get._1)
      for (delta <- Seq(OneErg, -fee)) {
        val balanced = IndexedSeq(channel(capacity + delta, h), canonicalFee,
          new ErgoBoxCandidate(change.value - delta, sponsor, h))
        assertRejected(verifyMulti(inputs, extensions, balanced, h, Seq(sk)), "Changed channel capacity")
      }
      val other = p2pkTree()
      assertRejected(verifyMulti(inputs, extensions, refresh.updated(1, new ErgoBoxCandidate(fee, other, h)), h, Seq(sk)), "Fee destination")
      assertRejected(verifyMulti(inputs, extensions, refresh.updated(2, new ErgoBoxCandidate(change.value, other, h)), h, Seq(sk)), "Change destination")
    }
    val contract = compileV6("{ sigmaProp(HEIGHT > 0) }")._1
    val funding = new ErgoBoxCandidate(fee, contract, height).toBox(DummyTxId, 1)
    val outputs = IndexedSeq(channel(capacity, h), canonicalFee)
    assert(verifySingle(funding, outputs, h).get._1)
    assertRejected(verifyMulti(IndexedSeq(open, funding), extensions, outputs, h), "Contract sponsor")
  }

  test("An inheritance claim compares its inactivity deadline in Long arithmetic") {
    val delay = Int.MaxValue - 100
    val h = delay + 50
    val tree = compileV6(pqInheritanceVaultScript(tier), pqInheritanceEnv(nft, 2, delay, 10))._1
    val heir = WotsPlus.buildXmssTree(tier, 2, nft, nft, 1)
    val sig = heir.signOutputs(0, WotsPlus.heirClaimDigest(nft, 0, nft))
    val ext = ContextExtension(Map(0.toByte -> ByteArrayConstant(sig.rAndSig), 1.toByte -> ByteArrayConstant(sig.authPathFlat),
      2.toByte -> ByteArrayConstant(Array[Byte](1, 0))))
    def claim(lastCheckIn: Int) = {
      def state(mode: Int, created: Int, unlock: Int) = new ErgoBoxCandidate(OneErg, tree, created, Colls.fromItems(tok(nft)), Map(
        R4 -> ByteArrayConstant(nft.take(tier.hashLen)), R5 -> ByteArrayConstant(heir.root),
        R6 -> IntArrayConstant(Array(mode, 0, mode, lastCheckIn, unlock)),
        R7 -> ByteArrayConstant(if (mode == 0) Array.emptyByteArray else nft)))
      verifySingle(state(0, lastCheckIn, 0).toBox(DummyTxId, 0), IndexedSeq(state(1, h, h + 10)), h, ext)
    }
    assert(claim(50).get._1)
    val rejection = claim(51).failed.get
    assert(rejection.getMessage.toLowerCase(java.util.Locale.ROOT).contains("false"))
    assert(claim(101).failed.get.getMessage == rejection.getMessage)
  }

  test("Hybrid hot-arm dates its successor and hot execution commits to an NFT disposition") {
    val sk = sigmastate.crypto.DLogProtocol.DLogProverInput.random()
    val pk = sigma.data.CGroupElement(sk.publicImage.value)
    val assets = Colls.fromItems(tok(nft))
    val recipient = p2pkTree()
    for (t <- Seq(WotsPlus.L1_128, WotsPlus.L5_256)) {
      val tree = compileV6(hybridTimelockVetoVaultScript(t), hybridVaultEnv(nft, 2, 10))._1
      val root = Array.fill[Byte](t.hashLen)(1)
      def box(mode: Int, created: Int, pending: Array[Byte]) = new ErgoBoxCandidate(OneErg, tree, created, assets,
        Map(R4 -> GroupElementConstant(pk), R5 -> IntConstant(mode), R6 -> IntConstant(0), R7 -> ByteArrayConstant(root),
          R8 -> IntConstant(if (mode == 0) 0 else height + 10), R9 -> ByteArrayConstant(pending)))
      val resting = box(0, height - 10, Array.emptyByteArray).toBox(DummyTxId, 0)
      val burned = IndexedSeq(new ErgoBoxCandidate(OneErg, recipient, height + 10))
      val rolled = IndexedSeq(box(0, height + 10, Array.emptyByteArray))
      val missingState = IndexedSeq(new ErgoBoxCandidate(OneErg, recipient, height + 10, assets))
      val reordered = IndexedSeq(new ErgoBoxCandidate(OneErg, tree, height + 10,
        Colls.fromItems(tok(nft.reverse), tok(nft)), rolled.head.additionalRegisters))
      val displacedOut1P2pk = IndexedSeq(
        new ErgoBoxCandidate(OneErg / 2, recipient, height + 10),
        new ErgoBoxCandidate(OneErg / 2, recipient, height + 10, assets))
      val displacedOut1Vault = IndexedSeq(
        new ErgoBoxCandidate(OneErg / 2, recipient, height + 10),
        new ErgoBoxCandidate(OneErg / 2, tree, height + 10, assets, rolled.head.additionalRegisters))
      for ((outs, accepted) <- Seq(
          (burned, true),
          (rolled, true),
          (missingState, false),
          (reordered, false),
          (displacedOut1P2pk, false),
          (displacedOut1Vault, false))) {
        val digest = WotsPlus.outputsDigest(outs)
        val armed = box(1, height, digest)
        assert(verifySingle(resting, IndexedSeq(armed), height, secrets = Seq(sk)).get._1)
        assertRejected(verifySingle(resting, IndexedSeq(box(1, height - 6, digest)), height, secrets = Seq(sk)), "Stale hot arm")
        assert(verifySingle(armed.toBox(DummyTxId, 0), outs, height + 10, secrets = Seq(sk)).map(_._1).getOrElse(false) == accepted)
      }
    }
  }

  test("Watchtower checks both vault identities and fee before reserving a rescue leaf") {
    val ksDir = Files.createTempDirectory(Paths.get("target"), "rescue-ks-")
    val journalDir = Files.createTempDirectory(Paths.get("target"), "rescue-journal-")
    val path = ksDir.resolve("keystore.json")
    val pass = "fixture".toCharArray
    val (env, owner) = EncryptedXmssKeystore.encryptSeed(nft, tier, 1, nft, 0, pass, 100000)
    val shell = EncryptedXmssKeystore.hashVaultDescriptor(tier, 1, nft, nft.take(tier.hashLen))
    val tree = compileV6(hybridTimelockVetoVaultScript(tier), hybridVaultEnv(nft, 1))._1
    val config = EscapeWatchtower.TrustedVault(Base16.encode(Blake2b256.hash(tree.bytes)), Base16.encode(nft), Base16.encode(owner.root), shell)
    val pk = sigma.data.CGroupElement(sigmastate.crypto.DLogProtocol.DLogProverInput.random().publicImage.value)
    val box = new ErgoBox(OneErg, tree, Colls.fromItems(tok(nft)), Map(R4 -> GroupElementConstant(pk),
      R5 -> IntConstant(1), R6 -> IntConstant(0), R7 -> ByteArrayConstant(owner.root), R8 -> IntConstant(height + 720),
      R9 -> ByteArrayConstant(nft)), DummyTxId, 0, height)
    try {
      EncryptedXmssKeystore.saveEnvelope(path, env)
      EncryptedXmssKeystore.initExternalJournal(env, pass, journalDir)
      for (bad <- Seq(config.copy(nftHex = "00" * 32), config.copy(rootHex = "00" * 16),
        config.copy(scriptHashHex = "00" * 32), config.copy(shelter = shell.copy(ergoTreeHex = "00")),
        config.copy(shelter = shell.copy(merkleRootHex = "00")), config.copy(feeNanoErg = 0),
        config.copy(feeNanoErg = OneErg))) {
        assert(EscapeWatchtower.evaluateAndProtect(box, height, Set.empty, path, journalDir, pass, bad).isFailure)
        assert(EncryptedXmssKeystore.loadEnvelope(path) == env)
      }
      val allowed = Set(Base16.encode(nft).toUpperCase(java.util.Locale.ROOT))
      assert(EscapeWatchtower.evaluateAndProtect(box, height, allowed, path, journalDir, pass, config).get.isInstanceOf[EscapeWatchtower.AuthorizedPendingWithdrawal])
      // A wrong passphrase MUST leave neither a reservation nor a retry sidecar that pins fee and shelter
      assert(EscapeWatchtower.evaluateAndProtect(box, height, Set.empty, path, journalDir, "wrong".toCharArray, config.copy(feeNanoErg = 2000000L)).isFailure)
      assert(EncryptedXmssKeystore.loadEnvelope(path) == env)
      val rescue = EscapeWatchtower.evaluateAndProtect(box, height, Set.empty, path, journalDir, pass, config).get
        .asInstanceOf[EscapeWatchtower.UnauthorizedDrainRescued]
      val outputs = rescue.signedEscapeTx.outputCandidates
      assert(outputs.size == 2 && outputs.head.value == OneErg - config.feeNanoErg)
      assert(outputs(1).ergoTree == CanonicalMinerFeeErgoTree && outputs(1).value == config.feeNanoErg)
      assert(EncryptedXmssKeystore.signedLeaves(EncryptedXmssKeystore.loadEnvelope(path), pass).contains(0))

      // Retry 1 block and 500 blocks later MUST succeed idempotently with identical signed rescue tx (no leaf-conflict error)
      val retry = EscapeWatchtower.evaluateAndProtect(box, height + 1, Set.empty, path, journalDir, pass, config).get
        .asInstanceOf[EscapeWatchtower.UnauthorizedDrainRescued]
      assert(retry.signedEscapeTx.id == rescue.signedEscapeTx.id)
      assert(retry.blocksRemainingBeforeTheft == rescue.blocksRemainingBeforeTheft - 1)
      val retry500 = EscapeWatchtower.evaluateAndProtect(box, height + 500, Set.empty, path, journalDir, pass, config).get
        .asInstanceOf[EscapeWatchtower.UnauthorizedDrainRescued]
      assert(retry500.signedEscapeTx.id == rescue.signedEscapeTx.id)

      // Tampering with sidecar outputsDigestHex MUST fail closed on reload
      val boxIdHex = Base16.encode(box.id).toLowerCase(java.util.Locale.ROOT)
      val sidecarPath = path.toAbsolutePath.resolveSibling(path.getFileName.toString + s".rescue-$boxIdHex-leaf-0.json")
      val origSidecar = java.nio.file.Files.readString(sidecarPath, java.nio.charset.StandardCharsets.UTF_8)
      try {
        val badSidecar = origSidecar.replaceFirst(""""outputsDigestHex":"[0-9a-f]{64}"""", s""""outputsDigestHex":"${"00" * 32}"""")
        assert(badSidecar != origSidecar)
        EncryptedXmssKeystore.writeAtomic(sidecarPath, badSidecar)
        assert(EscapeWatchtower.evaluateAndProtect(box, height + 2, Set.empty, path, journalDir, pass, config).isFailure)
      } finally {
        EncryptedXmssKeystore.writeAtomic(sidecarPath, origSidecar)
      }

      // OneTimeLeafGuard MUST enforce 32-byte boxId and outsDigest widths
      val htlcWidthGuard = new WotsPlus.OneTimeLeafGuard()
      assertThrows[IllegalArgumentException](htlcWidthGuard.signGuarded(tier, WotsPlus.randomBytes(32, 77L), WotsPlus.randomBytes(32, 78L), new Array[Byte](31), 0.toByte, new Array[Byte](32)))
      assertThrows[IllegalArgumentException](htlcWidthGuard.signGuarded(tier, WotsPlus.randomBytes(32, 77L), WotsPlus.randomBytes(32, 78L), new Array[Byte](32), 0.toByte, new Array[Byte](31)))

      // Shelter reusing the watched hybrid vault's own XMSS root MUST be rejected (prevents R4=0 leaf-0 reuse)
      val sameRootShell = EncryptedXmssKeystore.hashVaultDescriptor(tier, 1, nft, owner.root)
      assert(EscapeWatchtower.evaluateAndProtect(box, height, Set.empty, path, journalDir, pass, config.copy(shelter = sameRootShell)).isFailure)

      // AvlCommitteeProver MUST reject rotating back to a previously retired root (C -> D -> C)
      val daoProver = new AvlCommitteeProver(nft, tier, treeDepth = 4)
      val rootC = WotsPlus.randomBytes(tier.hashLen, 9901L)
      val rootD = WotsPlus.randomBytes(tier.hashLen, 9902L)
      val rootG1 = WotsPlus.randomBytes(tier.hashLen, 9903L)
      daoProver.bootstrapMembers(Seq(0L -> rootC, 1L -> rootG1))
      assert(daoProver.proveRotateGuardian(0L, 1L, 0L, rootD).isSuccess)
      assert(daoProver.proveRotateGuardian(0L, 1L, 0L, rootC).isFailure)

      // OneTimeLeafGuard MUST reject signing two distinct HTLC boxes under the same one-time public key
      val htlcGuard = new WotsPlus.OneTimeLeafGuard()
      val htlcSeed  = WotsPlus.randomBytes(32, 9910L)
      val swapHash  = WotsPlus.randomBytes(32, 9911L)
      val boxId1    = WotsPlus.randomBytes(32, 9912L)
      val boxId2    = WotsPlus.randomBytes(32, 9913L)
      val dig1      = WotsPlus.randomBytes(32, 9914L)
      val sigFirst  = htlcGuard.signGuarded(tier, htlcSeed, swapHash, boxId1, 0.toByte, dig1)
      val sigSame   = htlcGuard.signGuarded(tier, htlcSeed, swapHash, boxId1, 0.toByte, dig1)
      assert(java.util.Arrays.equals(sigFirst, sigSame))
      intercept[SecurityException](htlcGuard.signGuarded(tier, htlcSeed, swapHash, boxId2, 0.toByte, dig1))
    } finally {
      for (dir <- Seq(ksDir, journalDir)) {
        dir.toFile.listFiles().foreach(_.delete())
        Files.deleteIfExists(dir)
      }
    }
  }

  test("Watchtower refuses a rescue which a node would not accept before it reserves the leaf") {
    val pass = "fixture".toCharArray
    val (env, owner) = EncryptedXmssKeystore.encryptSeed(nft, tier, 1, nft, 0, pass, 100000)
    val shell = EncryptedXmssKeystore.hashVaultDescriptor(tier, 1, nft, nft.take(tier.hashLen))
    val tree = compileV6(hybridTimelockVetoVaultScript(tier), hybridVaultEnv(nft, 1))._1
    val pk = sigma.data.CGroupElement(sigmastate.crypto.DLogProtocol.DLogProverInput.random().publicImage.value)
    // 45 more tokens make a shelter box of more than 2,777 bytes, whose least value is above the smallest `minBoxValue`
    val tokens = Colls.fromItems(tok(nft) +: (1 to 45).map(i => tok(Blake2b256.hash(Array(i.toByte))).copy(_2 = Long.MaxValue)): _*)
    /** The least value of a box with the other fields of `out`. A smaller value takes fewer bytes itself. */
    def leastValue(out: ErgoBoxCandidate, index: Short): Long = Iterator.iterate(out) { o =>
      new ErgoBoxCandidate(360L * o.toBox(DummyTxId, index).bytes.length, o.ergoTree, o.creationHeight, o.additionalTokens, o.additionalRegisters)
    }.drop(3).next().value

    /** The rescue of an armed vault of this value at `height`, and whether it left the keystore and its folder unchanged */
    def rescue(value: Long, fee: Long, created: Int = height, script: ErgoTree = tree): (Try[EscapeWatchtower.WatchtowerVerdict], Boolean) = {
      val dir = Files.createTempDirectory(Paths.get("target"), "rescue-limits-")
      val journalDir = Files.createTempDirectory(Paths.get("target"), "rescue-limits-journal-")
      val path = dir.resolve("keystore.json")
      def files = dir.toFile.list().toSet - "keystore.json.lock"
      try {
        EncryptedXmssKeystore.saveEnvelope(path, env)
        EncryptedXmssKeystore.initExternalJournal(env, pass, journalDir)
        val before = files
        val box = new ErgoBox(value, script, tokens, Map(R4 -> GroupElementConstant(pk), R5 -> IntConstant(1), R6 -> IntConstant(0),
          R7 -> ByteArrayConstant(owner.root), R8 -> IntConstant(height + 720), R9 -> ByteArrayConstant(nft)), DummyTxId, 0, created)
        assert(box.bytes.length <= ErgoBox.MaxBoxSize)
        val config = EscapeWatchtower.TrustedVault(Base16.encode(Blake2b256.hash(script.bytes)), Base16.encode(nft), Base16.encode(owner.root), shell, fee)
        val verdict = EscapeWatchtower.evaluateAndProtect(box, height, Set.empty, path, journalDir, pass, config)
        (verdict, files == before && EncryptedXmssKeystore.loadEnvelope(path) == env)
      } finally {
        for (d <- Seq(dir, journalDir)) {
          d.toFile.listFiles().foreach(_.delete())
          Files.deleteIfExists(d)
        }
      }
    }
    def outputsOf(value: Long, fee: Long, created: Int = height): IndexedSeq[ErgoBoxCandidate] = {
      val (verdict, unchanged) = rescue(value, fee, created)
      assert(!unchanged)
      verdict.get.asInstanceOf[EscapeWatchtower.UnauthorizedDrainRescued].signedEscapeTx.outputCandidates
    }
    def assertRefused(message: String, value: Long, fee: Long, created: Int = height, script: ErgoTree = tree): Unit = {
      val (verdict, unchanged) = rescue(value, fee, created, script)
      assert(verdict.failed.get.getMessage.contains(message) && unchanged)
    }

    val Seq(shelter, feeBox) = outputsOf(OneErg, 1000000L)
    val leastShelter = leastValue(shelter, 0)
    assert(leastShelter > 1000000L)
    val leastFee = leastValue(feeBox, 1)
    val atLimits = outputsOf(leastShelter + leastFee, leastFee)
    assert(atLimits.zipWithIndex.forall { case (out, i) => out.value == 360L * out.toBox(DummyTxId, i.toShort).bytes.length })
    assertRefused("Rescue output 0", leastShelter + leastFee - 1, leastFee)
    assertRefused("Rescue output 1", OneErg, leastFee - 1)
    assertRefused("creation height", OneErg, 1000000L, created = height + 1)
    assertRefused("is a stub", OneErg, 1000000L, script = StatelessSlhDsaVaults.buildStubTreeForAst(tree.bytes)._1)
  }

  test("Depth-16 deployed state boxes remain below 4096 serialized bytes at every WOTS tier") {
    val assets = Colls.fromItems(tok(nft))
    val height = 2000000
    val pk = sigma.data.CGroupElement(sigmastate.crypto.DLogProtocol.DLogProverInput.random().publicImage.value)
    for (t <- Seq(WotsPlus.L1_128, WotsPlus.L3_192, WotsPlus.L5_256)) {
      val root = ByteArrayConstant(nft.take(t.hashLen))
      val hybrid = compileV6(hybridTimelockVetoVaultScript(t), hybridVaultEnv(nft, 16))._1
      val channel = compileV6(pqEltooChannelScript(t), pqEltooChannelEnv(nft, 16))._1
      val inheritance = compileV6(pqInheritanceVaultScript(t), pqInheritanceEnv(nft, 16))._1
      val multiDevice = compileV6(avlNullifierWotsVaultScript(t), wotsEnv(nft, 16))._1
      val boxes = Seq("hybrid" -> new ErgoBox(OneErg, hybrid, assets, Map(R4 -> GroupElementConstant(pk),
        R5 -> IntConstant(1), R6 -> IntConstant(65535), R7 -> root, R8 -> IntConstant(height + 720),
        R9 -> ByteArrayConstant(nft)), DummyTxId, 0, height),
        "channel" -> new ErgoBox(2 * OneErg, channel, assets, Map(R4 -> root, R5 -> root, R6 -> ByteArrayConstant(nft),
          R7 -> ByteArrayConstant(nft), R8 -> IntArrayConstant(Array(1, 65534, height + 144)),
          R9 -> LongArrayConstant(Array(OneErg, OneErg))), DummyTxId, 0, height),
        "multi-device (one extra token)" -> new ErgoBox(OneErg, multiDevice, Colls.fromItems(tok(nft), tok(nft.reverse)),
          Map(R4 -> root, R5 -> AvlTreeConstant(new AvlNullifierProver(nft).currentTreeData),
            R6 -> IntConstant(65535)), DummyTxId, 0, height),
        "inheritance" -> new ErgoBox(OneErg, inheritance, assets, Map(R4 -> root, R5 -> root,
          R6 -> IntArrayConstant(Array(1, 65535, 65536, height, height + 21600)),
          R7 -> ByteArrayConstant(nft)), DummyTxId, 0, height))
      boxes.foreach { case (name, box) =>
        val size = boxSerializedSize(box)
        assert(size <= 4096)
        info(s"Depth 16 ${t.name} $name full box: $size B")
      }
    }
  }

  test("Failed AVL membership changes preserve the digest, counters and next proof") {
    val members = Seq(1L, 2L, 3L).map(id => id -> WotsPlus.randomBytes(16, id))
    val model = new AvlCommitteeProver(nft, tier)
    val ref = new AvlCommitteeProver(nft, tier)
    val empty = model.currentTreeData
    for (bad <- Seq(members.take(1), members :+ members.head, members :+ (-1L -> nft))) {
      assert(Try(model.bootstrapMembers(bad)).isFailure)
      assert(model.currentTreeData == empty && model.memberCount == 0)
    }
    val initial = model.bootstrapMembers(members)
    ref.bootstrapMembers(members)
    val root = Array.fill[Byte](16)(12)
    assert(model.proveAddGuardian(1, 2, 3, root).isFailure)
    assert(model.proveRevokeGuardian(1, 2, 77).isFailure)
    assert(model.proveRotateGuardian(1, 2, 3, Array.emptyByteArray).isFailure)
    assert(model.currentTreeData == initial && model.memberState(1).get._2 == 0L)
    val next = model.proveAddGuardian(1, 2, 4, root).get
    val clean = ref.proveAddGuardian(1, 2, 4, root).get
    assert(next.avlProofsPacked.sameElements(clean.avlProofsPacked) && next.nextTreeData == clean.nextTreeData)
    val nulls = new AvlNullifierProver(nft)
    val fresh = new AvlNullifierProver(nft)
    nulls.insertLeaf(2).get
    fresh.insertLeaf(2).get
    for (idx <- Seq(-1, 65536, 2)) assert(nulls.insertLeaf(idx).isFailure)
    assert(nulls.insertLeaf(3).get._2.sameElements(fresh.insertLeaf(3).get._2))
  }

  test("A committee signer on its final leaf can close or rotate its own root") {
    val members = Seq(1L, 2L, 3L).map(id => id -> WotsPlus.randomBytes(tier.hashLen, id))
    val newRoot = nft.take(tier.hashLen)
    for (reverse <- Seq(false, true)) {
      val registry = new AvlCommitteeProver(nft, tier, treeDepth = 1)
      registry.bootstrapMembers(members)
      registry.proveSpend(1, 2, isTerminal = false).get
      val before = registry.currentTreeData
      val (a, b) = if (reverse) (3L, 1L) else (1L, 3L)
      assert(registry.proveSpend(a, b, isTerminal = false).isFailure)
      assert(registry.proveAddGuardian(a, b, 4, newRoot).isFailure)
      assert(registry.proveRevokeGuardian(a, b, 2).isFailure)
      assert(registry.proveRotateGuardian(a, b, 3, newRoot).isFailure)
      assert(registry.proveSpend(a, b, isTerminal = true).get.nextTreeData == before)
      assert(registry.currentTreeData == before && registry.memberCount == 3)
      for ((id, root) <- members) {
        val (storedRoot, index) = registry.memberState(id).get
        assert(storedRoot.sameElements(root) && index == (if (id == 3) 0 else 1))
      }
      registry.proveRotateGuardian(a, b, 1, newRoot).get
      val (rotated, index) = registry.memberState(1).get
      assert(rotated.sameElements(newRoot) && index == 0 && registry.memberState(3).get._2 == 1)
    }
  }

  test("XMSS verification checks depth, index, root and digest widths") {
    val tree = WotsPlus.buildXmssTree(tier, 1, nft, nft, 0)
    val sig = tree.signOutputs(1, nft)
    def verify(depth: Int, index: Int, root: Array[Byte] = tree.root, digest: Array[Byte] = nft) =
      WotsPlus.verifyOffchain(tier, nft, 0, index, root, depth, digest, sig)
    assert(verify(1, 1))
    for ((d, i) <- Seq((0, 1), (17, 1), (1, -1), (1, 2))) assert(!verify(d, i))
    assert(!verify(1, 1, tree.root.drop(1)) && !verify(1, 1, digest = nft.drop(1)))
  }

  test("Keystore authenticates the ledger and persists a reservation before returning") {
    import EncryptedXmssKeystore._
    val pass = "test-passphrase".toCharArray
    val env = encryptSeed(nft, tier, 1, nft, 0, pass, 100000)._1
    for (changed <- Seq(env.toJson.dropRight(3), env.toJson.replaceFirst("\\{", "{\"version\":2,"),
      env.toJson.replace("\"AES-256-GCM\"", "\"AES-128-GCM\""), env.toJson.replace("100000", "2000001"),
      env.toJson.replaceFirst("\\{", "{\"signedLeaves\":{},"))) assert(Try(parseEnvelopeJson(changed)).isFailure)
    assert(decryptAndVerify(env.copy(nonceHex = env.nonceHex.drop(2)), pass).isFailure)
    assert(decryptAndVerify(env.copy(saltHex = env.saltHex + "00"), pass).isFailure)
    assert(decryptAndVerify(env.copy(ciphertextHex = env.ciphertextHex.dropRight(2)), pass).isFailure)
    val ksDir = Files.createTempDirectory(Paths.get("target"), "ledger-ks-")
    val copyDir = Files.createTempDirectory(Paths.get("target"), "ledger-copy-")
    val journalDir = Files.createTempDirectory(Paths.get("target"), "ledger-journal-")
    val emptyJournalDir = Files.createTempDirectory(Paths.get("target"), "ledger-empty-journal-")
    val nestedJournalDir = Files.createDirectories(ksDir.resolve("nested-journal"))
    val path = ksDir.resolve("xmss-keystore.enc.json")
    val copyPath = copyDir.resolve("xmss-keystore-copy.enc.json")
    try {
      saveEnvelope(path, env)
      saveEnvelope(copyPath, env)

      // Missing external journal refuses signing even for a brand-new empty keystore.
      assert(signAndPersistWithReuseGuard(path, journalDir, pass, 0, nft).failed.get.isInstanceOf[SecurityException])
      // Overlapping journal directories (same dir, child dir, or parent dir) are refused.
      assert(signAndPersistWithReuseGuard(path, ksDir, pass, 0, nft).failed.get.isInstanceOf[SecurityException])
      assert(signAndPersistWithReuseGuard(path, nestedJournalDir, pass, 0, nft).failed.get.isInstanceOf[SecurityException])
      assert(signAndPersistWithReuseGuard(path, ksDir.getParent, pass, 0, nft).failed.get.isInstanceOf[SecurityException])

      val jPath = initExternalJournal(env, pass, journalDir)
      val initialJournalJson = Files.readString(jPath, java.nio.charset.StandardCharsets.UTF_8)
      // Re-initializing an existing external journal MUST fail so history cannot be wiped.
      assert(Try(initExternalJournal(env, pass, journalDir)).isFailure)

      val first = signAndPersistWithReuseGuard(path, journalDir, pass, 0, nft).get
      assert(loadEnvelope(path) == first._2 && first._2.nonceHex != env.nonceHex)
      assert(!first._2.toJson.contains("signedLeaves"))
      assert(signedLeaves(loadEnvelope(path), pass).contains(0))
      assert(signAndPersistWithReuseGuard(path, journalDir, pass, 0, nft.reverse).failed.get.isInstanceOf[SecurityException])
      assert(signAndPersistWithReuseGuard(path, journalDir, pass, 0, nft).get._1.sigFlat.sameElements(first._1.sigFlat))

      // Copied keystore replay: copyPath still holds the pre-sign envelope `env`.
      // Against the shared external journal, it disagrees and fails closed (even on a fresh leaf 1).
      assert(signAndPersistWithReuseGuard(copyPath, journalDir, pass, 0, nft.reverse).failed.get.isInstanceOf[SecurityException])
      assert(signAndPersistWithReuseGuard(copyPath, journalDir, pass, 1, nft.reverse).failed.get.isInstanceOf[SecurityException])
      // Against an uninitialized external journal directory (e.g. second host), it also fails closed.
      assert(signAndPersistWithReuseGuard(copyPath, emptyJournalDir, pass, 0, nft.reverse).failed.get.isInstanceOf[SecurityException])

      // Backup restore replay: overwriting `path` with the older backup `env` fails closed for all leaves.
      saveEnvelope(path, env)
      assert(signAndPersistWithReuseGuard(path, journalDir, pass, 0, nft.reverse).failed.get.isInstanceOf[SecurityException])
      assert(signAndPersistWithReuseGuard(path, journalDir, pass, 0, nft).failed.get.isInstanceOf[SecurityException])
      assert(signAndPersistWithReuseGuard(path, journalDir, pass, 1, nft.reverse).failed.get.isInstanceOf[SecurityException])

      // Restore current keystore, then test rolled-back and tampered external journals.
      saveEnvelope(path, first._2)
      val currentJournalJson = Files.readString(jPath, java.nio.charset.StandardCharsets.UTF_8)
      writeAtomic(jPath, initialJournalJson)
      assert(signAndPersistWithReuseGuard(path, journalDir, pass, 1, nft.reverse).failed.get.isInstanceOf[SecurityException])
      val strippedLeaves = currentJournalJson.replaceFirst("""(?s)"signedLeaves"\s*:\s*\{[^}]*\}""", "\"signedLeaves\" : {}")
      assert(strippedLeaves != currentJournalJson)
      writeAtomic(jPath, strippedLeaves)
      assert(signAndPersistWithReuseGuard(path, journalDir, pass, 1, nft.reverse).failed.get.isInstanceOf[SecurityException])
      val flippedMac = currentJournalJson.replaceFirst(""""macHex"\s*:\s*"([0-9a-f])""",
        if (currentJournalJson.contains("\"macHex\" : \"0")) "\"macHex\" : \"1" else "\"macHex\" : \"0")
      assert(flippedMac != currentJournalJson)
      writeAtomic(jPath, flippedMac)
      assert(signAndPersistWithReuseGuard(path, journalDir, pass, 1, nft.reverse).failed.get.isInstanceOf[SecurityException])
      writeAtomic(jPath, currentJournalJson)
      // Once both match again, leaf 1 succeeds normally.
      assert(signAndPersistWithReuseGuard(path, journalDir, pass, 1, nft.reverse).isSuccess)

      // A leaf below the highest reserved one is refused, and a terminal spend retires all remaining leaves.
      val fresh = encryptSeed(nft, tier, 2, nft, 0, pass, 100000)._1
      val (digestA, digestB) = (nft, nft.reverse)
      def ledger(of: KeystoreEnvelope) = signedLeaves(of, pass)
      def sign(from: KeystoreEnvelope, leaf: Int, digest: Array[Byte], terminal: Boolean = false) =
        signWithReuseGuard(from, pass, leaf, digest, ledger(from), retireRemaining = terminal).map(_._2)
      def refused(attempt: Try[KeystoreEnvelope]) = assert(attempt.failed.get.isInstanceOf[SecurityException])
      val skipped = sign(fresh, 1, digestA).get
      refused(sign(skipped, 0, digestB))
      assert(ledger(sign(skipped, 2, digestB).get).keySet == Set(1, 2))
      val closed = sign(skipped, 1, digestA, terminal = true).get
      assert(ledger(closed) == Map(1 -> Base16.encode(digestA), 3 -> RetiredLeaf))
      for (leaf <- 0 to 3; digest <- Seq(digestB, digestA) if leaf != 1 || digest == digestB) refused(sign(closed, leaf, digest))
      assert(sign(closed, 1, digestA, terminal = true).get == closed)
      assert(sign(closed, 3, new Array[Byte](32)).isFailure)
      assert(ledger(sign(fresh, 3, digestA, terminal = true).get) == Map(3 -> Base16.encode(digestA)))
      // Stale envelope against a newer expectedLedger fails closed in signWithReuseGuard too.
      refused(signWithReuseGuard(fresh, pass, 0, digestB, ledger(skipped)).map(_._2))
    } finally {
      for (d <- Seq(ksDir, copyDir, journalDir, emptyJournalDir)) {
        Files.walk(d).sorted(java.util.Comparator.reverseOrder()).forEach(Files.deleteIfExists)
      }
    }
  }

  test("Backup verification rebuilds the public descriptor and refuses existing keygen destinations") {
    val dir = Files.createTempDirectory(Paths.get("target"), "backup-")
    val key = dir.resolve("xmss-keystore.enc.json")
    val public = dir.resolve("vault-descriptor.public.json")
    val pass = "backup-test"
    val (env, xmss) = EncryptedXmssKeystore.encryptSeed(nft, tier, 1, nft, 0, pass.toCharArray, 100000)
    try {
      EncryptedXmssKeystore.saveEnvelope(key, env)
      val desc = EncryptedXmssKeystore.hashVaultDescriptor(tier, 1, nft, xmss.root)
      def verify() = VaultDemoApp.main(Array("verify-backup", dir.toString, pass))
      Files.writeString(public, desc.toJson)
      verify()
      for (bad <- Seq(desc.copy(vaultNftIdHex = "00" * 32), desc.copy(tierName = "L5-256"),
        desc.copy(treeDepth = 2), desc.copy(merkleRootHex = "00" * 16), desc.copy(ergoTreeHex = "00"),
        desc.copy(mainnetP2s = desc.testnetP2s), desc.copy(testnetP2s = desc.mainnetP2s))) {
        Files.writeString(public, bad.toJson)
        intercept[IllegalArgumentException](verify())
      }
      for (id <- Seq(Base16.encode(nft), "a0")) intercept[IllegalArgumentException] {
        VaultDemoApp.main(Array("keygen", dir.toString, tier.name, pass, id))
      }
      assert(EncryptedXmssKeystore.loadEnvelope(key) == env)
    } finally {
      Files.deleteIfExists(key)
      Files.deleteIfExists(public)
      Files.deleteIfExists(dir)
    }
  }

  test("FROST binds the group and roster, verifies partials and consumes a signing nonce once") {
    import FactoringFreeFrost._
    intercept[IllegalArgumentException](Affine(0, 0))
    intercept[IllegalArgumentException](Affine(G.x + P, G.y))
    intercept[IllegalArgumentException](Infinity.finite)
    val pkgs = runPedersenDkg(2, 2, Seq(nft, nft.reverse))
    val nonces = pkgs.map(p => generateNonce(p.participantId))
    val cs = nonces.map(n => SigningCommitment(n.participantId, n.bigD, n.bigE))
    assert(bindingFactor(G, 1, nft, nft) != bindingFactor((G * 2).finite, 1, nft, nft))
    val p = pkgs.head
    val n = nonces.head
    intercept[IllegalArgumentException](signPartial(p, n, nft, Seq(cs.head, cs.head)))
    intercept[IllegalArgumentException](signPartial(p, n, nft, cs.updated(0, cs.head.copy(bigD = G))))
    val parts = pkgs.zip(nonces).map { case (k, nonce) => signPartial(k, nonce, nft, cs) }
    intercept[IllegalArgumentException](signPartial(p, n, nft, cs))
    val shares = pkgs.map(k => k.participantId -> k.publicShare).toMap
    def aggregate(xs: Seq[PartialSignature]) = verifyAndAggregate(p.groupPublicKey, shares, nft, cs, xs)
    assert(aggregate(parts).isRight)
    for (bad <- Seq(parts.tail, parts :+ parts.head, parts.updated(0, parts.head.copy(zShare = N)),
      parts.updated(0, parts.head.copy(participantId = 0)))) assert(aggregate(bad).isLeft)
    assert(verifyAndAggregate(G, shares, nft, cs, parts).isLeft)
  }

  test("Rule B rejects empty mnemonics and reserved vault schemes and compares key bytes") {
    import RuleBKeyDerivation._
    intercept[IllegalArgumentException](bip39Seed("  "))
    val seed = Array.fill[Byte](64)(1)
    for (s <- 1 to 3) intercept[IllegalArgumentException](deriveQuantumVaultSeed(seed, scheme = s))
    assert(deriveQuantumVaultSeed(seed).length == 32)
    assert(Set(deriveRoot(seed)).contains(deriveRoot(seed.clone())))
  }
}
