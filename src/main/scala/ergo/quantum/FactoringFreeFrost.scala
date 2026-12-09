package ergo.quantum

import java.security.{MessageDigest, SecureRandom}

/**
  * Factoring-Free Threshold Schnorr (FROST / BIP-340 Taproot on secp256k1) Companion Lab.
  *
  * Why this exists alongside `ergo-quantum-vault`:
  *   - Pure classical integer factoring does NOT break Ergo L1 (`secp256k1` + Blake2b-256)
  *     or Bitcoin L1 (`secp256k1` + SHA-256d).
  *   - HOWEVER, existing cross-chain bridge ECDSA TSS implementations (GG18/GG20 using Paillier
  *     homomorphic encryption and safe-prime RSA moduli) ARE directly vulnerable to classical
  *     integer factoring!
  *   - This module provides a clean, zero-dependency, **ZERO-Paillier / ZERO-RSA** 3-of-5
  *     Pedersen DKG + 2-round FROST threshold Schnorr signer producing standard **64-byte
  *     BIP-340 Bitcoin Taproot signatures** verifiable by Bitcoin consensus with a single 32-byte
  *     x-only aggregate key.
  *   - Paired with Ergo's 3-of-5 Bridge Guard (Post-Quantum Guard Sign Box), this demonstrates an
  *     end-to-end **factoring-free Ergo <-> Bitcoin cross-chain bridge custody architecture**.
  *
  * Educational / reference specification implementation - not audited for production custody.
  */
object FactoringFreeFrost {

  // Exact secp256k1 curve parameters (SEC 2)
  val P: BigInt  = BigInt("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)
  val N: BigInt  = BigInt("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
  val Gx: BigInt = BigInt("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16)
  val Gy: BigInt = BigInt("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", 16)

  private val Zero: BigInt  = BigInt(0)
  private val One: BigInt   = BigInt(1)
  private val Two: BigInt   = BigInt(2)
  private val Three: BigInt = BigInt(3)
  private val Seven: BigInt = BigInt(7)
  private val SqrtExp: BigInt = (P + One) / BigInt(4) // P % 4 == 3 for secp256k1

  sealed trait Point {
    final def finite: Affine = this match {
      case a: Affine => a
      case Infinity => throw new IllegalArgumentException("Expected a finite curve point")
    }
    def isInfinity: Boolean
    def +(other: Point): Point
    def unary_- : Point
    def *(scalar: BigInt): Point
  }

  case object Infinity extends Point {
    val isInfinity: Boolean = true
    def +(other: Point): Point = other
    def unary_- : Point = Infinity
    def *(scalar: BigInt): Point = Infinity
  }

  final case class Affine(x: BigInt, y: BigInt) extends Point {
    require(x >= 0 && x < P && y >= 0 && y < P && modP(y*y) == modP(x*x*x + 7), "Invalid secp256k1 point")
    val isInfinity: Boolean = false
    def hasEvenY: Boolean   = !y.testBit(0)
    def xBytes32: Array[Byte] = bigIntToBytes32(x)
    def compressed33: Array[Byte] =
      Array((if (hasEvenY) 0x02 else 0x03).toByte) ++ xBytes32

    def unary_- : Point = Affine(x, modP(P - y))

    def +(other: Point): Point = other match {
      case Infinity => this
      case Affine(x2, y2) =>
        if (x == x2) {
          if (modP(y + y2) == Zero) Infinity
          else {
            val lam = modP(Three * x * x * modInvP(Two * y))
            val x3  = modP(lam * lam - Two * x)
            val y3  = modP(lam * (x - x3) - y)
            Affine(x3, y3)
          }
        } else {
          val lam = modP((y2 - y) * modInvP(x2 - x))
          val x3  = modP(lam * lam - x - x2)
          val y3  = modP(lam * (x - x3) - y)
          Affine(x3, y3)
        }
    }

    def *(scalar: BigInt): Point = {
      val k = modN(scalar)
      if (k == Zero) Infinity
      else {
        var res: Point = Infinity
        var add: Point = this
        var bits       = k
        while (bits > Zero) {
          if (bits.testBit(0)) res = res + add
          add = add + add
          bits = bits >> 1
        }
        res
      }
    }
  }

  val G: Affine = Affine(Gx, Gy)

  def modP(a: BigInt): BigInt    = ((a % P) + P) % P
  def modN(a: BigInt): BigInt    = ((a % N) + N) % N
  def modInvP(a: BigInt): BigInt = modP(a).modInverse(P)
  def modInvN(a: BigInt): BigInt = modN(a).modInverse(N)

  def bigIntToBytes32(v: BigInt): Array[Byte] = {
    require(v >= Zero, "Negative BigInt cannot be encoded as unsigned 32-byte scalar")
    val raw = v.toByteArray
    val out = new Array[Byte](32)
    if (raw.length <= 32) {
      System.arraycopy(raw, 0, out, 32 - raw.length, raw.length)
    } else if (raw.length == 33 && raw(0) == 0.toByte) {
      System.arraycopy(raw, 1, out, 0, 32)
    } else {
      throw new IllegalArgumentException(s"BigInt exceeds 32 bytes: ${raw.length}")
    }
    out
  }

  def bytesToBigInt(bytes: Array[Byte]): BigInt = BigInt(1, bytes)

  def sha256(data: Array[Byte]): Array[Byte] =
    MessageDigest.getInstance("SHA-256").digest(data)

  /** Exact BIP-340 tagged hash: SHA256(SHA256(tag) || SHA256(tag) || msg). */
  def bip340TaggedHash(tag: String, msg: Array[Byte]): Array[Byte] = {
    val th = sha256(tag.getBytes("UTF-8"))
    val md = MessageDigest.getInstance("SHA-256")
    md.update(th)
    md.update(th)
    md.update(msg)
    md.digest()
  }

  /** BIP-340 `lift_x(x)`: lift 32-byte x-coordinate to secp256k1 point with even y. */
  def liftX(xBytes: Array[Byte]): Option[Affine] = {
    if (xBytes.length != 32) return None
    val x = bytesToBigInt(xBytes)
    if (x >= P) return None
    val c = modP(x.modPow(Three, P) + Seven)
    val y = c.modPow(SqrtExp, P)
    if (modP(y * y) != c) None
    else Some(Affine(x, if (!y.testBit(0)) y else P - y))
  }

  /**
    * Standard BIP-340 Schnorr signature verification (exact Bitcoin Taproot consensus rule!).
    * Accepts 32-byte x-only public key, arbitrary-length message, and 64-byte signature (rx || s).
    */
  def verifyBip340(pubKeyX32: Array[Byte], msg: Array[Byte], sig64: Array[Byte]): Boolean = {
    if (pubKeyX32.length != 32 || sig64.length != 64) return false
    liftX(pubKeyX32) match {
      case None => false
      case Some(pkPt) =>
        val rxBytes = java.util.Arrays.copyOfRange(sig64, 0, 32)
        val sBytes  = java.util.Arrays.copyOfRange(sig64, 32, 64)
        val r       = bytesToBigInt(rxBytes)
        val s       = bytesToBigInt(sBytes)
        if (r >= P || s >= N) return false
        val e = modN(bytesToBigInt(bip340TaggedHash("BIP0340/challenge", rxBytes ++ pubKeyX32 ++ msg)))
        val R = (G * s) + (-(pkPt * e))
        R match {
          case Affine(rx, ry) => !ry.testBit(0) && rx == r
          case Infinity       => false
        }
    }
  }

  // =================================================================================================
  // Zero-Paillier / Zero-RSA Pedersen DKG (t-of-n, no trusted dealer!)
  // =================================================================================================

  case class DkgRound1Broadcast(
      participantId: Int,
      commitments: Vector[Affine], // C_{i,0} .. C_{i,t-1}
      pokR: Affine,
      pokMu: BigInt
  )

  case class GuardKeyPackage(
      participantId: Int,
      secretShare: BigInt,         // s_i = sum_j f_j(i) mod N
      publicShare: Affine,         // Y_i = s_i * G
      groupPublicKey: Affine,      // Y   = sum_j C_{j,0}
      threshold: Int,
      totalGuards: Int
  ) {
    def taprootXOnlyPubKey: Array[Byte] = groupPublicKey.xBytes32
  }

  private def dkgPokChallenge(participantId: Int, c0: Affine, pokR: Affine): BigInt =
    modN(
      bytesToBigInt(
        bip340TaggedHash(
          "FROST/dkg-pok",
          WotsPlus.longToBytes(participantId.toLong) ++ c0.compressed33 ++ pokR.compressed33
        )
      )
    )

  private def deterministicScalar(seed: Array[Byte], label: String): BigInt = {
    var counter = 0
    while (true) {
      val h = bip340TaggedHash(label, seed ++ WotsPlus.longToBytes(counter.toLong))
      val k = modN(bytesToBigInt(h))
      if (k != Zero) return k
      counter += 1
    }
    One
  }

  private def evalPoly(coeffs: Vector[BigInt], x: Int): BigInt = {
    val bx   = BigInt(x)
    var pow  = One
    var acc  = Zero
    coeffs.foreach { a =>
      acc = modN(acc + a * pow)
      pow = modN(pow * bx)
    }
    acc
  }

  private def evalCommitments(commitments: Vector[Affine], x: Int): Point = {
    val bx         = BigInt(x)
    var pow        = One
    var acc: Point = Infinity
    commitments.foreach { c =>
      acc = acc + (c * pow)
      pow = modN(pow * bx)
    }
    acc
  }

  /**
    * Run a complete Pedersen DKG among `n` independent guards with threshold `t` (`1 <= t <= n`).
    * Every guard verifies every peer's Schnorr PoK and Feldman VSS share - ZERO Paillier, ZERO RSA!
    */
  def runPedersenDkg(
      threshold: Int,
      totalGuards: Int,
      guardSeeds: Seq[Array[Byte]]
  ): Vector[GuardKeyPackage] = {
    require(threshold >= 1 && threshold <= totalGuards, s"Invalid t=$threshold, n=$totalGuards")
    require(guardSeeds.size == totalGuards, s"Expected $totalGuards seeds")

    val ids = (1 to totalGuards).toVector

    // Round 1: Each guard samples degree (t-1) polynomial + Feldman commitments + Schnorr PoK of a_{i,0}
    val polys: Vector[Vector[BigInt]] = ids.map { id =>
      val seed = guardSeeds(id - 1)
      (0 until threshold).map(k => deterministicScalar(seed, s"FROST/dkg-coeff-$id-$k")).toVector
    }

    val broadcasts: Vector[DkgRound1Broadcast] = ids.map { id =>
      val coeffs      = polys(id - 1)
      val commitments = coeffs.map(a => (G * a).finite)
      val k           = deterministicScalar(guardSeeds(id - 1), s"FROST/dkg-pok-nonce-$id")
      val pokR        = (G * k).finite
      val chal        = dkgPokChallenge(id, commitments.head, pokR)
      val pokMu       = modN(k + coeffs.head * chal)
      DkgRound1Broadcast(id, commitments, pokR, pokMu)
    }

    // Verify every peer's Schnorr Proof-of-Knowledge (prevents rogue-key attacks!)
    broadcasts.foreach { b =>
      val chal = dkgPokChallenge(b.participantId, b.commitments.head, b.pokR)
      val lhs  = G * b.pokMu
      val rhs  = b.pokR + (b.commitments.head * chal)
      require(lhs == rhs, s"DKG PoK verification failed for guard ${b.participantId}")
    }

    // Group public key Y = sum_i C_{i,0}
    val groupPk = broadcasts
      .foldLeft[Point](Infinity)((acc, b) => acc + b.commitments.head)
      .finite

    // Round 2: Private Shamir shares f_i(j) verified against Feldman commitments C_{i,k}
    ids.map { j =>
      var sumShare = Zero
      ids.foreach { i =>
        val shareIJ = evalPoly(polys(i - 1), j)
        val expectedPt = evalCommitments(broadcasts(i - 1).commitments, j)
        require((G * shareIJ) == expectedPt, s"Feldman VSS share check failed from guard $i to $j")
        sumShare = modN(sumShare + shareIJ)
      }
      val pubShare = (G * sumShare).finite
      GuardKeyPackage(j, sumShare, pubShare, groupPk, threshold, totalGuards)
    }
  }

  // =================================================================================================
  // 2-Round FROST Threshold Signing (BIP-340 Even-Y Compatible!)
  // =================================================================================================

  final class SigningNonce private[FactoringFreeFrost] (
      val participantId: Int, private[FactoringFreeFrost] val d: BigInt, private[FactoringFreeFrost] val e: BigInt,
      val bigD: Affine, val bigE: Affine) {
    private val consumed = new java.util.concurrent.atomic.AtomicBoolean(false)
    private[FactoringFreeFrost] def consume(): Unit =
      require(consumed.compareAndSet(false, true), "Signing nonce already consumed")
  }
  case class SigningCommitment(participantId: Int, bigD: Affine, bigE: Affine)
  case class PartialSignature(participantId: Int, zShare: BigInt)

  def generateNonce(participantId: Int): SigningNonce =
    makeNonce(participantId, secureEntropy32())

  private[quantum] def deterministicNonceForTest(participantId: Int, entropySeed: Array[Byte]): SigningNonce =
    makeNonce(participantId, entropySeed)

  private def makeNonce(participantId: Int, entropySeed: Array[Byte]): SigningNonce = {
    require(participantId >= 1)
    val d = deterministicScalar(entropySeed, s"FROST/nonce-d-$participantId")
    val e = deterministicScalar(entropySeed, s"FROST/nonce-e-$participantId")
    new SigningNonce(participantId, d, e, (G * d).finite, (G * e).finite)
  }

  def lagrangeCoefficient(participantId: Int, signerIds: Seq[Int]): BigInt = {
    require(participantId >= 1 && signerIds.contains(participantId) && signerIds.forall(_ >= 1) && signerIds.distinct == signerIds)
    val xi  = BigInt(participantId)
    var num = One
    var den = One
    signerIds.foreach { j =>
      if (j != participantId) {
        val xj = BigInt(j)
        num = modN(num * xj)
        den = modN(den * modN(xj - xi))
      }
    }
    modN(num * modInvN(den))
  }

  private def encodeCommitmentList(commitments: Seq[SigningCommitment]): Array[Byte] =
    commitments
      .sortBy(_.participantId)
      .flatMap(c => WotsPlus.longToBytes(c.participantId.toLong) ++ c.bigD.compressed33 ++ c.bigE.compressed33)
      .toArray

  private[quantum] def bindingFactor(groupPublicKey: Affine, participantId: Int, msg: Array[Byte], encodedCommitments: Array[Byte]): BigInt =
    modN(
      bytesToBigInt(
        bip340TaggedHash(
          "FROST/rho",
          groupPublicKey.compressed33 ++ WotsPlus.longToBytes(participantId.toLong) ++ sha256(msg) ++ sha256(encodedCommitments)
        )
      )
    )

  /**
    * Round 2: Guard `pkg` signs `msg` given all `t` Round-1 commitments.
    * Applies exact BIP-340 even-y parity normalization to both group commitment R and group pubkey Y!
    */
  def signPartial(
      pkg: GuardKeyPackage,
      nonce: SigningNonce,
      msg: Array[Byte],
      commitments: Seq[SigningCommitment]
  ): PartialSignature = {
    require(pkg.threshold >= 1 && pkg.threshold <= pkg.totalGuards && pkg.participantId == nonce.participantId)
    require(pkg.secretShare > 0 && pkg.secretShare < N && G * pkg.secretShare == pkg.publicShare)
    require(commitments.size >= pkg.threshold, s"Need at least ${pkg.threshold} signers")
    val sorted  = commitments.sortBy(_.participantId)
    val ids     = sorted.map(_.participantId)
    require(ids.distinct == ids && ids.forall(id => id >= 1 && id <= pkg.totalGuards))
    require(sorted.contains(SigningCommitment(pkg.participantId, nonce.bigD, nonce.bigE)), "Local nonce commitment mismatch")
    val encList = encodeCommitmentList(sorted)

    val rhos: Map[Int, BigInt] = ids.map(id => id -> bindingFactor(pkg.groupPublicKey, id, msg, encList)).toMap
    val groupR = sorted
      .foldLeft[Point](Infinity) { (acc, c) =>
        acc + c.bigD + (c.bigE * rhos(c.participantId))
      }
      .finite

    // BIP-340 parity: if R.y is odd, negate nonce scalar; if Y.y is odd, negate secret share scalar
    val rSign = if (groupR.hasEvenY) One else N - One
    val ySign = if (pkg.groupPublicKey.hasEvenY) One else N - One

    val chal = modN(
      bytesToBigInt(bip340TaggedHash("BIP0340/challenge", groupR.xBytes32 ++ pkg.taprootXOnlyPubKey ++ msg))
    )
    val lam    = lagrangeCoefficient(pkg.participantId, ids)
    val myRho  = rhos(pkg.participantId)
    nonce.consume()
    val kEff   = modN(rSign * modN(nonce.d + myRho * nonce.e))
    val sEff   = modN(ySign * pkg.secretShare)
    val zShare = modN(kEff + modN(modN(lam * sEff) * chal))
    PartialSignature(pkg.participantId, zShare)
  }

  /**
    * Coordinator: verify EVERY guard's partial signature individually (attributable fault detection!)
    * and aggregate into a single standard 64-byte BIP-340 Bitcoin Taproot signature!
    */
  def verifyAndAggregate(
      groupPublicKey: Affine,
      publicShares: Map[Int, Affine],
      msg: Array[Byte],
      commitments: Seq[SigningCommitment],
      partials: Seq[PartialSignature]
  ): Either[String, Array[Byte]] = {
    val sorted  = commitments.sortBy(_.participantId)
    val ids     = sorted.map(_.participantId)
    if (ids.isEmpty || ids.distinct != ids || !publicShares.keys.forall(_ >= 1) || !ids.forall(publicShares.contains) ||
        partials.map(_.participantId).sorted != ids || partials.exists(p => p.zShare < 0 || p.zShare >= N))
      return Left("Invalid participant roster or noncanonical partial signature")
    val encList = encodeCommitmentList(sorted)
    val rhos    = ids.map(id => id -> bindingFactor(groupPublicKey, id, msg, encList)).toMap

    val groupPoint = sorted
      .foldLeft[Point](Infinity) { (acc, c) =>
        acc + c.bigD + (c.bigE * rhos(c.participantId))
      }

    val groupR = groupPoint match {
      case a: Affine => a
      case Infinity => return Left("Group commitment is infinity")
    }
    val rNeg = !groupR.hasEvenY
    val yNeg = !groupPublicKey.hasEvenY
    val chal = modN(
      bytesToBigInt(bip340TaggedHash("BIP0340/challenge", groupR.xBytes32 ++ groupPublicKey.xBytes32 ++ msg))
    )

    val partialMap = partials.map(p => p.participantId -> p.zShare).toMap
    sorted.foreach { c =>
      val id = c.participantId
      val zi = partialMap.getOrElse(id, return Left(s"Missing partial signature from guard $id"))
      val yi = publicShares.getOrElse(id, return Left(s"Missing public share for guard $id"))
      val riBase: Point = c.bigD + (c.bigE * rhos(id))
      val riEff: Point  = if (rNeg) -riBase else riBase
      val yiEff: Point  = if (yNeg) -yi else yi
      val lam           = lagrangeCoefficient(id, ids)
      val lhs           = G * zi
      val rhs           = riEff + (yiEff * modN(chal * lam))
      if (lhs != rhs) return Left(s"Invalid partial signature detected from misbehaving guard #$id!")
    }

    val zTotal = ids.foldLeft(Zero)((acc, id) => modN(acc + partialMap(id)))
    val sig64  = groupR.xBytes32 ++ bigIntToBytes32(zTotal)
    if (verifyBip340(groupPublicKey.xBytes32, msg, sig64)) Right(sig64)
    else Left("Aggregated BIP-340 signature verification failed")
  }

  /** Helper for random 32-byte test entropy. */
  def secureEntropy32(): Array[Byte] = {
    val r = new SecureRandom()
    val b = new Array[Byte](32)
    r.nextBytes(b)
    b
  }
}
