package ergo.quantum

import org.ergoplatform.{ErgoBox, ErgoBoxCandidate}
import scorex.crypto.hash.Blake2b256
import scorex.util.encode.Base16

import java.nio.ByteBuffer
import java.security.SecureRandom

/**
  * Multi-tier randomized hash-based post-quantum signature engine (WOTS+ w=16 + Tweakable Binary Merkle Tree / XMSS)
  * built strictly over Blake2b-256 for zero-fork ErgoScript v6 vault contracts.
  *
  * Cryptographic design (inspired by RFC 8391 / FIPS 205 principles; bespoke tweakable Blake2b WOTS+, not a NIST FIPS scheme):
  * - Three explicit security tiers parameterized by hash output length n in {16, 24, 32} bytes:
  *     * L5_256 (n = 32 B, RECOMMENDED DEFAULT): 64 msg + 3 csum = 67 chains -> 2,144 B signature (256-bit Blake2b; targets Category-5 preimage work factor: 2^256 classical / 2^128 Grover query scale; unreviewed custom construction)
  *     * L3_192 (n = 24 B): 48 msg + 3 csum = 51 chains -> 1,224 B signature (192-bit truncated Blake2b; 2^192 classical / 2^96 Grover query scale)
  *     * L1_128 (n = 16 B, cost-curve only): 32 msg + 3 csum = 35 chains -> 560 B signature (128-bit truncated Blake2b; 2^128 classical / ~2^64 Grover query scale; NOT recommended as default for long-term PQ custody)
  * - Per-signature message randomizer R (n bytes) mixed into the message hash so security reduces to
  *   second-preimage resistance rather than collision resistance.
  * - Tweakable domain separation on every chaining hash AND every Merkle internal node:
  *   binds (vaultNftId || signerSlot || leafIndex || chainIdx || stepIdx) and (vaultNftId || signerSlot || level || nodeIdx),
  *   defeating multi-target, cross-vault, cross-guardian, and second-preimage tree-extension attacks.
  */
object WotsPlus {

  sealed abstract class SecurityTier(
      val name: String,
      val hashLen: Int,
      val securityLabel: String
  ) {
    val w: Int           = 16
    val maxStep: Int     = w - 1 // 15
    val msgChains: Int   = hashLen * 2
    val csumChains: Int  = 3     // max csum <= 64*15 = 960 < 16^3 = 4096
    val totalChains: Int = msgChains + csumChains
    val sigBytesLen: Int = totalChains * hashLen
    val rPlusSigLen: Int = hashLen + sigBytesLen

    def fullWitnessLen(treeDepth: Int): Int = rPlusSigLen + treeDepth * hashLen

    /** Truncate Blake2b-256 to `hashLen` bytes (identity copy for L5_256). */
    def hashN(input: Array[Byte]): Array[Byte] = {
      val full = Blake2b256.hash(input)
      if (hashLen == 32) full else java.util.Arrays.copyOf(full, hashLen)
    }
  }

  case object L1_128 extends SecurityTier("L1-128", 16, "128-bit classical / ~64-bit Grover query (cost-curve only, bespoke Blake2b WOTS+)")
  case object L3_192 extends SecurityTier("L3-192", 24, "192-bit classical / 96-bit Grover query (bespoke Blake2b WOTS+)")
  case object L5_256 extends SecurityTier("L5-256", 32, "256-bit classical / 128-bit Grover query (recommended default, bespoke Blake2b WOTS+)")

  val DefaultTier: SecurityTier   = L5_256
  val AllTiers: Seq[SecurityTier] = Seq(L5_256, L3_192, L1_128)

  val OutputsInitSeed: Array[Byte]  = Blake2b256.hash("ERGO_PQ_VAULT_OUTS_V2".getBytes("UTF-8"))
  val WotsDomainTag: Array[Byte]    = "ERGO_PQ_WOTS_V2".getBytes("UTF-8")
  val HeirClaimTag: Array[Byte] = "ERGO_PQ_HEIR_CLAIM_V1".getBytes("UTF-8")
  def heirClaimDigest(nft: Array[Byte], leaf: Int, payout: Array[Byte]): Array[Byte] =
    Blake2b256.hash(HeirClaimTag ++ nft ++ longToBytes(leaf.toLong) ++ payout)

  val CommitDomainTag: Array[Byte]  = "ERGO_PQ_COMMIT_V2".getBytes("UTF-8")
  val ChannelStateTag: Array[Byte]  = "ERGO_PQ_ELTOO_STATE_V3".getBytes("UTF-8")
  val LeafPrefix: Byte              = 0x00.toByte
  val NodePrefix: Byte              = 0x01.toByte

  /**
    * Canonical off-chain channel state commitment for the Eltoo Payment Channel:
    *   blake2b256(ChannelStateTag ++ channelNftId ++ be64(seq) ++ be64(aliceBal) ++ be64(bobBal))
    */
  def channelStateDigest(
      channelNftId: Array[Byte],
      seq: Long,
      aliceBal: Long,
      bobBal: Long
  ): Array[Byte] =
    Blake2b256.hash(
      ChannelStateTag ++ channelNftId ++ longToBytes(seq) ++ longToBytes(aliceBal) ++ longToBytes(bobBal)
    )

  def longToBytes(v: Long): Array[Byte] =
    ByteBuffer.allocate(8).putLong(v).array()

  /**
    * Canonical fold over OUTPUTS matching ErgoScript:
    *   OUTPUTS.fold(outputsInitSeed, { (acc: Coll[Byte], b: Box) => blake2b256(acc ++ b.bytesWithoutRef) })
    */
  def outputsDigest(outputs: Seq[ErgoBoxCandidate]): Array[Byte] =
    outputs.foldLeft(OutputsInitSeed) { (acc, box) =>
      Blake2b256.hash(acc ++ box.bytesWithNoRef)
    }

  /**
    * Canonical fold over INPUTS (by boxId) followed by OUTPUTS (by bytesWithoutRef), matching
    * `bridgeGuardQuorum3of5Script` so a multi-input quorum signature cannot be replayed against a
    * substituted treasury lock box holding extra tokens.
    */
  def inputsAndOutputsDigest(inputs: Seq[ErgoBox], outputs: Seq[ErgoBoxCandidate]): Array[Byte] = {
    val inDig = inputs.foldLeft(OutputsInitSeed) { (acc, box) =>
      Blake2b256.hash(acc ++ box.id)
    }
    outputs.foldLeft(inDig) { (acc, box) =>
      Blake2b256.hash(acc ++ box.bytesWithNoRef)
    }
  }

  /**
    * Canonical randomized message digest signed by WOTS+ (truncated to tier.hashLen):
    *   hashN(WotsDomainTag ++ R ++ vaultNftId ++ Array(signerSlot) ++ longToBytes(leafIndex) ++ outsDigest)
    */
  def wotsMessageDigest(
      tier: SecurityTier,
      randomizerR: Array[Byte],
      vaultNftId: Array[Byte],
      signerSlot: Byte,
      leafIndex: Int,
      outsDigest: Array[Byte]
  ): Array[Byte] = {
    require(randomizerR.length == tier.hashLen, s"Expected ${tier.hashLen}-byte R, got ${randomizerR.length}")
    tier.hashN(
      WotsDomainTag ++ randomizerR ++ vaultNftId ++ Array(signerSlot) ++ longToBytes(leafIndex.toLong) ++ outsDigest
    )
  }

  /**
    * Canonical commitment digest for the Commit-Reveal Vault:
    *   blake2b256(CommitDomainTag ++ secretS ++ vaultNftId ++ longToBytes(spendNonce) ++ outsDigest)
    */
  def commitRevealDigest(
      secretS: Array[Byte],
      vaultNftId: Array[Byte],
      spendNonce: Int,
      outsDigest: Array[Byte]
  ): Array[Byte] =
    Blake2b256.hash(CommitDomainTag ++ secretS ++ vaultNftId ++ longToBytes(spendNonce.toLong) ++ outsDigest)

  /** Extract (2 * hashLen) message nibbles + 3 big-endian checksum nibbles in [0, 15]. */
  def digestToDigits(tier: SecurityTier, digestN: Array[Byte]): Array[Int] = {
    require(digestN.length == tier.hashLen, s"Expected ${tier.hashLen}-byte digest, got ${digestN.length}")
    val digits = new Array[Int](tier.totalChains)
    var csum   = 0
    var i      = 0
    while (i < tier.hashLen) {
      val u  = digestN(i) & 0xff
      val hi = u / 16
      val lo = u % 16
      digits(2 * i) = hi
      digits(2 * i + 1) = lo
      csum += (tier.maxStep - hi) + (tier.maxStep - lo)
      i += 1
    }
    val base = tier.msgChains
    digits(base) = (csum / 256) % 16
    digits(base + 1) = (csum / 16) % 16
    digits(base + 2) = csum % 16
    digits
  }

  def seedPrefixFor(vaultNftId: Array[Byte], signerSlot: Byte, leafIndex: Int): Array[Byte] =
    vaultNftId ++ Array(signerSlot) ++ longToBytes(leafIndex.toLong)

  /** Tweakable single WOTS+ chaining hash step. */
  def chainStep(
      tier: SecurityTier,
      seedPrefix: Array[Byte],
      chainIdx: Int,
      stepIdx: Int,
      value: Array[Byte]
  ): Array[Byte] = {
    val buf = new Array[Byte](seedPrefix.length + 2 + value.length)
    System.arraycopy(seedPrefix, 0, buf, 0, seedPrefix.length)
    buf(seedPrefix.length) = chainIdx.toByte
    buf(seedPrefix.length + 1) = stepIdx.toByte
    System.arraycopy(value, 0, buf, seedPrefix.length + 2, value.length)
    tier.hashN(buf)
  }

  def chainAdvance(
      tier: SecurityTier,
      seedPrefix: Array[Byte],
      chainIdx: Int,
      startStep: Int,
      endStepExclusive: Int,
      startVal: Array[Byte]
  ): Array[Byte] = {
    var acc = startVal
    var s   = startStep
    while (s < endStepExclusive) {
      acc = chainStep(tier, seedPrefix, chainIdx, s, acc)
      s += 1
    }
    acc
  }

  /** Deterministically derive all chain secrets for (signerSlot, leafIndex) from masterSeed. */
  def deriveLeafSecrets(
      tier: SecurityTier,
      masterSeed: Array[Byte],
      vaultNftId: Array[Byte],
      signerSlot: Byte,
      leafIndex: Int
  ): Array[Array[Byte]] = {
    val prefix = seedPrefixFor(vaultNftId, signerSlot, leafIndex)
    Array.tabulate(tier.totalChains) { chainIdx =>
      tier.hashN(masterSeed ++ prefix ++ Array(chainIdx.toByte))
    }
  }

  /** Compress all public-key chain endpoints into an n-byte Merkle leaf matching ErgoScript fold. */
  def compressLeafPk(tier: SecurityTier, seedPrefix: Array[Byte], pubEndpoints: Array[Array[Byte]]): Array[Byte] = {
    require(pubEndpoints.length == tier.totalChains)
    val init = Array(LeafPrefix) ++ seedPrefix
    pubEndpoints.foldLeft(init) { (acc, pkChunk) =>
      tier.hashN(acc ++ pkChunk)
    }
  }

  /** Tweakable Merkle internal node hash binding (vaultNftId || signerSlot || level || parentIdx). */
  def merkleParentHash(
      tier: SecurityTier,
      vaultNftId: Array[Byte],
      signerSlot: Byte,
      level: Int,
      parentIdx: Int,
      left: Array[Byte],
      right: Array[Byte]
  ): Array[Byte] =
    tier.hashN(
      Array(NodePrefix) ++ vaultNftId ++ Array(signerSlot, level.toByte) ++
        longToBytes(parentIdx.toLong) ++ left ++ right
    )

  def computeLeafHash(
      tier: SecurityTier,
      masterSeed: Array[Byte],
      vaultNftId: Array[Byte],
      signerSlot: Byte,
      leafIndex: Int
  ): Array[Byte] = {
    val prefix  = seedPrefixFor(vaultNftId, signerSlot, leafIndex)
    val secrets = deriveLeafSecrets(tier, masterSeed, vaultNftId, signerSlot, leafIndex)
    val pubEnds = Array.tabulate(tier.totalChains) { i =>
      chainAdvance(tier, prefix, i, 0, tier.maxStep, secrets(i))
    }
    compressLeafPk(tier, prefix, pubEnds)
  }

  /**
    * Single-use WOTS+ public key leaf for 1-time boxes (e.g., Atomic Swap Escrow)
    * where no Merkle tree is required. Anchors key derivation to `swapAnchor` (e.g., `swapHash`,
    * known before box creation) and `roleSlot` (0 = claim receiver, 1 = refund sender).
    *
    * SECURITY INVARIANT: Each HTLC MUST use a strictly unique one-time key (fresh `secretSeed`
    * or unique per-HTLC `swapAnchor`). Even though `signOneTimeLeaf` binds `boxId` into the
    * message digest, signing TWO distinct HTLC boxes that share the same `(secretSeed, swapAnchor, roleSlot)`
    * reuses the same WOTS+ one-time secret chains and leaks forgery preimages. `OneTimeLeafGuard`
    * enforces single use within one process only; production signers MUST also persist each
    * (public key, boxId, outsDigest) reservation durably before signing.
    */
  def computeOneTimeLeafPk(
      tier: SecurityTier,
      secretSeed: Array[Byte],
      swapAnchor: Array[Byte],
      roleSlot: Byte
  ): Array[Byte] =
    computeLeafHash(tier, secretSeed, swapAnchor, roleSlot, leafIndex = 0)

  /**
    * Per-public-key single-use reservation guard for `signOneTimeLeaf`.
    * Refuses signing a second distinct `(boxId, outsDigest)` under the same one-time public key
    * (closing cross-HTLC WOTS+ one-time key reuse when two swaps share a `swapHash`).
    * Reservations live in memory: a restart or a second instance does not see them.
    */
  final class OneTimeLeafGuard {
    private val reserved = scala.collection.mutable.Map.empty[String, String]

    def signGuarded(
        tier: SecurityTier,
        secretSeed: Array[Byte],
        swapAnchor: Array[Byte],
        boxId: Array[Byte],
        roleSlot: Byte,
        outsDigest: Array[Byte]
    ): Array[Byte] = synchronized {
      require(boxId.length == 32 && outsDigest.length == 32, "Expected 32-byte boxId and 32-byte outsDigest")
      val pkHex = Base16.encode(computeOneTimeLeafPk(tier, secretSeed, swapAnchor, roleSlot))
      val bindingHex = Base16.encode(Blake2b256.hash(boxId ++ outsDigest))
      reserved.get(pkHex) match {
        case Some(existing) if existing != bindingHex =>
          throw new SecurityException(
            s"One-time WOTS+ public key $pkHex was already used to sign a different HTLC box/digest; refusing second signature to prevent key reuse"
          )
        case _ =>
          reserved.update(pkHex, bindingHex)
          signOneTimeLeaf(tier, secretSeed, swapAnchor, boxId, roleSlot, outsDigest)
      }
    }
  }

  /**
    * Sign `outsDigest` for a specific HTLC `boxId` using a single-use WOTS+ key.
    * Chain tweak uses `swapAnchor` (known at keygen); message digest additionally binds `boxId`
    * (`SELF.id`) to prevent cross-box replay. Callers MUST still never reuse the same
    * `(secretSeed, swapAnchor, roleSlot)` across two distinct HTLC boxes (prefer `OneTimeLeafGuard`).
    */
  def signOneTimeLeaf(
      tier: SecurityTier,
      secretSeed: Array[Byte],
      swapAnchor: Array[Byte],
      boxId: Array[Byte],
      roleSlot: Byte,
      outsDigest: Array[Byte]
  ): Array[Byte] = {
    val prefix  = seedPrefixFor(swapAnchor, roleSlot, 0)
    val r       = tier.hashN("ERGO_PQ_RAND_V2".getBytes("UTF-8") ++ secretSeed ++ boxId ++ prefix ++ outsDigest)
    val msgDig  = tier.hashN(WotsDomainTag ++ r ++ boxId ++ prefix ++ outsDigest)
    val digits  = digestToDigits(tier, msgDig)
    val secrets = deriveLeafSecrets(tier, secretSeed, swapAnchor, roleSlot, 0)
    val n       = tier.hashLen
    val sigFlat = new Array[Byte](tier.sigBytesLen)
    var i       = 0
    while (i < tier.totalChains) {
      val chunk = chainAdvance(tier, prefix, i, 0, digits(i), secrets(i))
      System.arraycopy(chunk, 0, sigFlat, i * n, n)
      i += 1
    }
    r ++ sigFlat
  }

  case class SignatureBundle(
      randomizerR: Array[Byte],
      sigFlat: Array[Byte],
      authPathFlat: Array[Byte]
  ) {
    /** R ++ sigFlat (used as var 0 for single-signer vaults). */
    def rAndSig: Array[Byte] = randomizerR ++ sigFlat

    /** R ++ sigFlat ++ authPathFlat (single packed witness used per guardian in multi-signer DAOs, bridges & channels). */
    def packedAll: Array[Byte] = randomizerR ++ sigFlat ++ authPathFlat
  }

  case class XmssTree(
      tier: SecurityTier,
      depth: Int,
      masterSeed: Array[Byte],
      vaultNftId: Array[Byte],
      signerSlot: Byte,
      layers: Vector[Vector[Array[Byte]]]
  ) {
    val numLeaves: Int    = 1 << depth
    val root: Array[Byte] = layers.last.head

    def authPath(leafIndex: Int): Array[Byte] = {
      require(leafIndex >= 0 && leafIndex < numLeaves)
      val n   = tier.hashLen
      val out = new Array[Byte](depth * n)
      var idx = leafIndex
      var lvl = 0
      while (lvl < depth) {
        val sibIdx  = idx ^ 1
        val sibling = layers(lvl)(sibIdx)
        System.arraycopy(sibling, 0, out, lvl * n, n)
        idx = idx >> 1
        lvl += 1
      }
      out
    }

    /**
      * Deterministically derive a fresh per-spend randomizer R from (masterSeed, leafIndex, outsDigest)
      * (hedged deterministic randomness - prevents RNG failure while still randomizing message hashing).
      */
    def deriveRandomizer(leafIndex: Int, outsDigest: Array[Byte]): Array[Byte] =
      tier.hashN("ERGO_PQ_RAND_V2".getBytes("UTF-8") ++ masterSeed ++ seedPrefixFor(vaultNftId, signerSlot, leafIndex) ++ outsDigest)

    /** Sign `outsDigest` using one-time key `leafIndex`. */
    def signOutputs(leafIndex: Int, outsDigest: Array[Byte]): SignatureBundle = {
      require(leafIndex >= 0 && leafIndex < numLeaves)
      val r       = deriveRandomizer(leafIndex, outsDigest)
      val msgDig  = wotsMessageDigest(tier, r, vaultNftId, signerSlot, leafIndex, outsDigest)
      val digits  = digestToDigits(tier, msgDig)
      val prefix  = seedPrefixFor(vaultNftId, signerSlot, leafIndex)
      val secrets = deriveLeafSecrets(tier, masterSeed, vaultNftId, signerSlot, leafIndex)
      val n       = tier.hashLen
      val sigFlat = new Array[Byte](tier.sigBytesLen)
      var i       = 0
      while (i < tier.totalChains) {
        val chunk = chainAdvance(tier, prefix, i, 0, digits(i), secrets(i))
        System.arraycopy(chunk, 0, sigFlat, i * n, n)
        i += 1
      }
      SignatureBundle(r, sigFlat, authPath(leafIndex))
    }
  }

  /** Build a tweakable binary Merkle tree of 2^depth WOTS+ one-time keys. */
  def buildXmssTree(
      tier: SecurityTier,
      depth: Int,
      masterSeed: Array[Byte],
      vaultNftId: Array[Byte],
      signerSlot: Byte = 0.toByte
  ): XmssTree = {
    require(depth >= 1 && depth <= 16, s"Supported tree depth 1..16, got $depth")
    val numLeaves = 1 << depth
    val leafLayer = (0 until numLeaves).map(idx => computeLeafHash(tier, masterSeed, vaultNftId, signerSlot, idx)).toVector
    val builder   = Vector.newBuilder[Vector[Array[Byte]]]
    builder += leafLayer
    var current = leafLayer
    var lvl     = 0
    while (lvl < depth) {
      val next = (0 until current.length by 2).map { i =>
        merkleParentHash(tier, vaultNftId, signerSlot, lvl, i / 2, current(i), current(i + 1))
      }.toVector
      builder += next
      current = next
      lvl += 1
    }
    XmssTree(tier, depth, masterSeed, vaultNftId, signerSlot, builder.result())
  }

  /** Off-chain mirror of the exact ErgoScript verifier (sanity check). */
  def verifyOffchain(
      tier: SecurityTier,
      vaultNftId: Array[Byte],
      signerSlot: Byte,
      leafIndex: Int,
      expectedRoot: Array[Byte],
      depth: Int,
      outsDigest: Array[Byte],
      bundle: SignatureBundle
  ): Boolean = {
    val n = tier.hashLen
    if (
      depth < 1 || depth > 16 || leafIndex < 0 || leafIndex >= (1 << depth) ||
      expectedRoot.length != n || outsDigest.length != 32 || vaultNftId.length != 32 ||
      bundle.randomizerR.length != n ||
      bundle.sigFlat.length != tier.sigBytesLen ||
      bundle.authPathFlat.length != depth * n
    ) return false

    val msgDig  = wotsMessageDigest(tier, bundle.randomizerR, vaultNftId, signerSlot, leafIndex, outsDigest)
    val digits  = digestToDigits(tier, msgDig)
    val prefix  = seedPrefixFor(vaultNftId, signerSlot, leafIndex)
    val pubEnds = Array.tabulate(tier.totalChains) { i =>
      val chunk = java.util.Arrays.copyOfRange(bundle.sigFlat, i * n, (i + 1) * n)
      chainAdvance(tier, prefix, i, digits(i), tier.maxStep, chunk)
    }
    var curHash = compressLeafPk(tier, prefix, pubEnds)
    var curIdx  = leafIndex
    var lvl     = 0
    while (lvl < depth) {
      val sib       = java.util.Arrays.copyOfRange(bundle.authPathFlat, lvl * n, (lvl + 1) * n)
      val isRight   = (curIdx % 2) == 1
      val parentIdx = curIdx / 2
      curHash =
        if (isRight) merkleParentHash(tier, vaultNftId, signerSlot, lvl, parentIdx, sib, curHash)
        else merkleParentHash(tier, vaultNftId, signerSlot, lvl, parentIdx, curHash, sib)
      curIdx = parentIdx
      lvl += 1
    }
    java.util.Arrays.equals(curHash, expectedRoot)
  }

  def randomBytes(len: Int, seed: Long): Array[Byte] = {
    val r   = new java.util.Random(seed)
    val out = new Array[Byte](len)
    r.nextBytes(out)
    out
  }

  def secureRandomBytes(len: Int): Array[Byte] = {
    val r   = new SecureRandom()
    val out = new Array[Byte](len)
    r.nextBytes(out)
    out
  }
}
