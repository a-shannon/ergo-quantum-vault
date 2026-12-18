package ergo.quantum

import scorex.crypto.authds.{ADDigest, ADKey, ADValue, SerializedAdProof}
import scorex.crypto.authds.avltree.batch._
import scorex.crypto.hash.{Blake2b256, Digest32}
import sigma.data.{CAND, COR, CTHRESHOLD, ProveDHTuple, ProveDlog, SigmaBoolean, TrivialProp}

import java.io.{ByteArrayInputStream, ByteArrayOutputStream, DataInputStream}
import java.nio.charset.StandardCharsets
import java.util.Arrays
import scala.collection.mutable
import scala.util.Try

/**
  * Executable offline reference state-machine model for Ergo Layer 1 Dormant Break-Glass
  * (Revision 5, `docs/DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md`).
  *
  * Modeled Rev 5 consensus mechanics (verified in `Layer1BreakGlassModelSpec`):
  *   1. Canonical `M[h]` manifest serialization/parsing (u8/u16/u32/u64 big-endian, 6x 33 B AVL+ roots).
  *   2. Asymmetric ratchet & legacy-coupled disarm ballot (`0=DORMANT -> 1=ARMED_SETTLING -> 2=ARMED_ENFORCING`)
  *      with `>= 513/1,024` arming, `H_cutoff = max(0, H0 - 1024)`, `H_arm = H0 + 1024 + 128`,
  *      canonical aligned legacy disarm round start (`(h - H_ship) % 1024 == 0` requiring header vote `120`
  *      and Ergo `Parameters.scala` / `ErgoStateContext.scala` `1,024`-block cleanup spacing: `s + 33,792`
  *      after failed voting, `s + 66,560` after approved legacy voting), mandatory joint header vote `120` +
  *      Extension `03 01 -> 01`, `>= 29,492/32,768` derived from counted header/extension votes, and
  *      `65,536`-block activation retaining all registry history and tombstones.
  *   3. Six live `BatchAVLProver` trees (`reg01`, `regPin`, `regMiner` working + checkpointed effective views;
  *      32-byte physical keys `H(logicalKey)`, variable-length values). Every block verifies BOTH
  *      `effectiveReadProof` (ordered effective-parent `Lookup` proofs sorted by unsigned physical key) AND
  *      `workingTransitionProof` (ordered working-parent `Lookup` proofs including absence, followed by
  *      mandatory `0x05` rent mutations sorted by unsigned physical key, followed by optional transitions in
  *      transaction order with physical writes sorted by unsigned physical key within each transition) via
  *      `BatchAVLVerifier`. Failed block verification atomically restores all provers, exposed manifests and
  *      entries are defensively copied, 16-block checkpoints promote working roots to effective roots,
  *      strict parent-state isolation rejects same-block conflicts and `> 64` physical writes, Rev 5
  *      Section 4.3 doubly-linked candidate index (`02 || branchId || 00` head key + `prev`/`next` links in
  *      `03 || C`), and atomic rollback replays exact transition-ordered AVL+ logs.
  *   4. Real FIPS 205 `SLH-DSA-SHA2-128s` verification on `Enroll01` PoP, `Rotate01` / `Rotate04`
  *      old-key sig + new-key PoP, and `BindMiner04` PoP, plus `Commit03` (`commitC` recomputed from
  *      `(cInner, optBytes, seal)`), `Revoke03` tombstone + linked-list splice, `Pin02` / `PinReplace02`
  *      / `PinClear02`, and `MarkRentRecreated05` / `ConsumeRentMarker05`.
  *   5. Reduced `SigmaBoolean` structural shadowing feasibility classifier, exact `canonicalAuthRecord`
  *      & `destSpecHash` encoders, `ergo#2251` rent-overflow bounds, and exact Rev 5 Section 4.5 Lane 4
  *      drip arithmetic `D(v) = min(v, 100 ERG, max(10 ERG, floor(v / 100)))` + convex upper bound.
  *
  * Explicit scope boundaries & trusted inputs (NOT modeled in this offline state machine; remain node-integration scope):
  *   - Elliptic-curve point/scalar validation (compressed secp256k1 on-curve check for 33-byte `pk33` inputs)
  *   - Enrollment sentinel P2S transaction parsing (`ERGO_L1_ENROLL01_V1` / `ERGO_L1_REGOP_V1`)
  *   - Classical Schnorr authorization checks on funding inputs or inline `ERGO_L1_ENROLL01_SCHNORR_V1` / `ERGO_L1_BIND04_V1`
  *   - Exact Ergo reward-template bytecode matching and statutory storage-rent event extraction
  *   - External ballot booleans supplied per block (`armVote`, `headerSoftForkVote`, `disarmExtensionSignal`,
  *     `startLegacySoftForkRound`, and `legacyVersionActivatedAtDisarm` activation confirmation)
  *   - Destination template allowlist admission, Carrier A byte parsing, and P2P `(tx.id, witnessHash)` relay
  */
object Layer1BreakGlassModel {

  final val ManifestVersion: Byte = 1.toByte
  final val StateDormant: Byte = 0.toByte
  final val StateArmedSettling: Byte = 1.toByte
  final val StateArmedEnforcing: Byte = 2.toByte

  final val EpochLength: Int = 1024
  final val ArmVoteThreshold: Int = 513
  final val LookbackK: Int = 1024
  final val SettleK: Int = 128
  final val CheckpointSpacing: Int = 16
  final val DisarmVotingBlocks: Int = 32768
  final val DisarmVoteThreshold: Int = 29492
  final val DisarmActivationOffset: Int = 65536
  final val RevealMaturityN: Int = 720
  final val MaxThresholdQuorum: Int = 7
  final val MaxPhysicalWritesPerBlock: Int = 64
  final val Layer1ExtensionCapBytes: Int = 24576
  final val CompleteExtensionCapBytes: Int = 32768
  final val ExtensionHeaderIdBytes: Int = 32
  final val MinExtensionFieldSerializedBytes: Int = 3  // 2 B key + 1 B length (0)
  final val MaxExtensionFieldSerializedBytes: Int = 67 // 2 B key + 1 B length (64) + 64 B max value (Ergo v6.0.8)

  /** Number of 64-byte Extension value fragments required for a byte stream. */
  def extensionFragmentCount(rawBytes: Int): Int =
    if (rawBytes <= 0) 0 else (rawBytes + 63) / 64

  /** Exact Rev 5 Section 3.2 Extension framed bytes (2-byte key + 1-byte len + <= 64 value bytes per fragment). */
  def framedExtensionBytes(rawBytes: Int): Int =
    if (rawBytes <= 0) 0 else rawBytes + 3 * ((rawBytes + 63) / 64)

  /** Unsigned VLQ byte length matching Ergo v6.0.8 ExtensionSerializer.putUInt(fields.size). */
  def vlqUIntBytes(value: Long): Int = {
    require(value >= 0L, s"VLQ unsigned int must be non-negative: $value")
    var v = value
    var len = 1
    while (v >= 0x80L) {
      v >>>= 7
      len += 1
    }
    len
  }

  final val DripPeriodBlocks: Int = 720
  final val FreshnessWindowW: Int = 5
  final val DripCooldownBlocks: Int = DripPeriodBlocks + FreshnessWindowW // 725
  final val NanoErgPerErg: Long = 1_000_000_000L
  final val DripMinNano: Long = 10L * NanoErgPerErg
  final val DripMaxNano: Long = 100L * NanoErgPerErg
  final val FeeBufferNano: Long = 1_000_000L

  final val DefaultStorageFeeFactor: Long = 1_250_000L
  final val MaxGovernanceStorageFeeFactor: Long = 2_500_000L
  final val IntMaxSafeRentBytesAt1250k: Int = (Int.MaxValue / DefaultStorageFeeFactor).toInt // 1,717 B
  final val IntMaxSafeRentBytesAt2500k: Int = (Int.MaxValue / MaxGovernanceStorageFeeFactor).toInt // 858 B

  final val StatusLive: Byte = 0.toByte
  final val StatusRevoked: Byte = 1.toByte

  private def ascii(s: String): Array[Byte] = s.getBytes(StandardCharsets.US_ASCII)

  private def compareUnsignedBytes(a: Array[Byte], b: Array[Byte]): Int = {
    val len = math.min(a.length, b.length)
    var i = 0
    while (i < len) {
      val diff = (a(i) & 0xff) - (b(i) & 0xff)
      if (diff != 0) return diff
      i += 1
    }
    a.length - b.length
  }

  private def u16be(v: Int): Array[Byte] = {
    require(v >= 0 && v <= 0xffff, s"u16 out of range: $v")
    Array(((v >>> 8) & 0xff).toByte, (v & 0xff).toByte)
  }

  private def u32be(v: Int): Array[Byte] = {
    require(v >= 0, s"u32 height/count must be non-negative: $v")
    Array(
      ((v >>> 24) & 0xff).toByte,
      ((v >>> 16) & 0xff).toByte,
      ((v >>> 8) & 0xff).toByte,
      (v & 0xff).toByte
    )
  }

  private def u64be(v: Long): Array[Byte] = {
    require(v >= 0L, s"u64 must be non-negative: $v")
    Array(
      ((v >>> 56) & 0xffL).toByte,
      ((v >>> 48) & 0xffL).toByte,
      ((v >>> 40) & 0xffL).toByte,
      ((v >>> 32) & 0xffL).toByte,
      ((v >>> 24) & 0xffL).toByte,
      ((v >>> 16) & 0xffL).toByte,
      ((v >>> 8) & 0xffL).toByte,
      (v & 0xffL).toByte
    )
  }

  private def encodeB(bytes: Array[Byte]): Array[Byte] = u32be(bytes.length) ++ bytes

  private def encodeV(items: Seq[Array[Byte]]): Array[Byte] = {
    val out = new ByteArrayOutputStream()
    out.write(u16be(items.size))
    items.foreach(out.write)
    out.toByteArray
  }

  private def encodeOptHeight(h: Option[Int]): Array[Byte] = h match {
    case None    => Array(0.toByte)
    case Some(v) => Array(1.toByte) ++ u32be(v)
  }

  private def encodeOpt32(opt: Option[Array[Byte]]): Array[Byte] = opt match {
    case None => Array(0.toByte)
    case Some(b) =>
      require(b.length == 32, s"Expected 32-byte optional value, got ${b.length}")
      Array(1.toByte) ++ b
  }

  def physicalKey(logicalKey: Array[Byte]): ADKey = ADKey @@ (Blake2b256.hash(logicalKey): Array[Byte])

  def logicalKey01(pk33: Array[Byte]): Array[Byte] = {
    require(pk33.length == 33, s"Expected 33-byte compressed pk, got ${pk33.length}")
    Array(0x01.toByte) ++ Blake2b256.hash(pk33)
  }

  def logicalKey04(pk33: Array[Byte]): Array[Byte] = {
    require(pk33.length == 33, s"Expected 33-byte compressed pk, got ${pk33.length}")
    Array(0x04.toByte) ++ Blake2b256.hash(pk33)
  }

  def logicalKey02(branchId32: Array[Byte]): Array[Byte] = {
    require(branchId32.length == 32)
    Array(0x02.toByte) ++ branchId32
  }

  /** Logical head key for a branch's ordered live candidate index: `02 || branchId || 00` (Rev 5 Section 4.3). */
  def logicalKey02Head(branchId32: Array[Byte]): Array[Byte] = {
    require(branchId32.length == 32)
    Array(0x02.toByte) ++ branchId32 ++ Array(0x00.toByte)
  }

  def logicalKey03(commitC32: Array[Byte]): Array[Byte] = {
    require(commitC32.length == 32)
    Array(0x03.toByte) ++ commitC32
  }

  def logicalKey05(boxId32: Array[Byte]): Array[Byte] = {
    require(boxId32.length == 32)
    Array(0x05.toByte) ++ boxId32
  }

  // --- Normative Manifest M[h] (Rev 5 Section 3.1) ---

  final case class Manifest(
      height: Int,
      pqBreakGlassState: Byte,
      ballotEpochStart: Int,
      armVotesInEpoch: Int,
      h0: Option[Int],
      hCutoff: Option[Int],
      hArm: Option[Int],
      disarmRoundStart: Option[Int],
      disarmVotes: Int,
      disarmAt: Option[Int],
      lastCheckpointHeight: Int,
      reg01Effective: Array[Byte],
      regPinEffective: Array[Byte],
      regMinerEffective: Array[Byte],
      reg01Working: Array[Byte],
      regPinWorking: Array[Byte],
      regMinerWorking: Array[Byte]
  ) {
    def encode: Array[Byte] = {
      val out = new ByteArrayOutputStream()
      out.write(ManifestVersion)
      out.write(u32be(height))
      out.write(pqBreakGlassState)
      out.write(u32be(ballotEpochStart))
      out.write(u16be(armVotesInEpoch))
      out.write(encodeOptHeight(h0))
      out.write(encodeOptHeight(hCutoff))
      out.write(encodeOptHeight(hArm))
      out.write(encodeOptHeight(disarmRoundStart))
      out.write(u16be(disarmVotes))
      out.write(encodeOptHeight(disarmAt))
      out.write(u32be(lastCheckpointHeight))
      for (r <- Seq(reg01Effective, regPinEffective, regMinerEffective, reg01Working, regPinWorking, regMinerWorking)) {
        require(r.length == 33, s"AVL+ root digest must be 33 bytes, got ${r.length}")
        out.write(r)
      }
      out.toByteArray
    }

    def sameBytesAs(other: Manifest): Boolean = Arrays.equals(this.encode, other.encode)

    def defensiveCopy: Manifest = copy(
      reg01Effective = reg01Effective.clone(),
      regPinEffective = regPinEffective.clone(),
      regMinerEffective = regMinerEffective.clone(),
      reg01Working = reg01Working.clone(),
      regPinWorking = regPinWorking.clone(),
      regMinerWorking = regMinerWorking.clone()
    )
  }

  object Manifest {
    def decode(bytes: Array[Byte]): Either[String, Manifest] = {
      val in = new DataInputStream(new ByteArrayInputStream(bytes))
      def readOptH(): Either[String, Option[Int]] = {
        val tag = in.readUnsignedByte()
        if (tag == 0) Right(None)
        else if (tag == 1) {
          val v = in.readInt()
          if (v < 0) Left(s"Negative height in optHeight: $v") else Right(Some(v))
        } else Left(s"Non-canonical optHeight tag: $tag")
      }
      def readRoot33(): Array[Byte] = {
        val buf = new Array[Byte](33)
        in.readFully(buf)
        buf
      }
      Try {
        val ver = in.readByte()
        if (ver != ManifestVersion) return Left(s"Unsupported manifest version: $ver")
        val h = in.readInt()
        if (h < 0) return Left(s"Negative height: $h")
        val st = in.readByte()
        if (st < 0 || st > 2) return Left(s"Invalid break-glass state: $st")
        val epochStart = in.readInt()
        if (epochStart < 0) return Left(s"Negative ballotEpochStart: $epochStart")
        val armVotes = in.readUnsignedShort()
        val h0 = readOptH().fold(err => return Left(err), identity)
        val hCut = readOptH().fold(err => return Left(err), identity)
        val hArm = readOptH().fold(err => return Left(err), identity)
        val disStart = readOptH().fold(err => return Left(err), identity)
        val disVotes = in.readUnsignedShort()
        val disAt = readOptH().fold(err => return Left(err), identity)
        val lastCkpt = in.readInt()
        if (lastCkpt < 0) return Left(s"Negative lastCheckpointHeight: $lastCkpt")
        val r01e = readRoot33()
        val rPe = readRoot33()
        val rMe = readRoot33()
        val r01w = readRoot33()
        val rPw = readRoot33()
        val rMw = readRoot33()
        if (in.available() != 0) return Left(s"Trailing bytes in manifest: ${in.available()}")
        Manifest(h, st, epochStart, armVotes, h0, hCut, hArm, disStart, disVotes, disAt, lastCkpt, r01e, rPe, rMe, r01w, rPw, rMw)
      }.toEither.left.map(t => s"Malformed manifest: ${t.getMessage}")
    }
  }

  // --- Normative Destination Preimage & Lane 2 Commitment Encoding (Rev 5 Sections 4.2 & 4.3) ---

  final case class DestSpec(
      networkPrefix: Byte,
      propositionBytes: Array[Byte],
      serializedRegisters: Seq[Array[Byte]],
      maxFeePpm: Int,
      maxTxFeeNanoErg: Long
  ) {
    require(maxFeePpm >= 0 && maxFeePpm <= 1_000_000, s"maxFeePpm out of range: $maxFeePpm")
    require(maxTxFeeNanoErg >= 0L, s"maxTxFeeNanoErg must be >= 0: $maxTxFeeNanoErg")
    require(serializedRegisters.size <= 6, s"At most 6 optional registers (R4..R9), got ${serializedRegisters.size}")

    def destSpecBytes: Array[Byte] = {
      val out = new ByteArrayOutputStream()
      out.write(encodeB(propositionBytes))
      out.write(encodeV(serializedRegisters.map(encodeB)))
      out.write(u32be(maxFeePpm))
      out.write(u64be(maxTxFeeNanoErg))
      out.toByteArray
    }

    def destSpecHash: Array[Byte] =
      Blake2b256.hash(ascii("ERGO_L1_DEST_V1") ++ Array(networkPrefix) ++ destSpecBytes)
  }

  final case class Lane2Commitment(
      branchId: Array[Byte],
      cInner: Array[Byte],
      optBytes: Array[Byte],
      seal: Array[Byte],
      commitC: Array[Byte]
  )

  def recomputeCommitC(cInner: Array[Byte], optBytes: Array[Byte], seal: Array[Byte]): Array[Byte] = {
    require(cInner.length == 32 && seal.length == 32 && (optBytes.length == 1 || optBytes.length == 33))
    Blake2b256.hash(ascii("ERGO_L1_REG03_V1") ++ cInner ++ optBytes ++ seal)
  }

  def buildLane2Commitment(
      networkPrefix: Byte,
      k429: Array[Byte],
      c429: Array[Byte],
      destSpecHash: Array[Byte],
      revokePreimageOpt: Option[Array[Byte]]
  ): Lane2Commitment = {
    require(k429.length == 32 && c429.length == 32 && destSpecHash.length == 32)
    val branchId = Blake2b256.hash(ascii("ERGO_L1_PIN429_V1") ++ k429 ++ c429)
    val cInner = Blake2b256.hash(ascii("ERGO_L1_CR429_V1") ++ Array(networkPrefix) ++ k429 ++ c429 ++ destSpecHash)
    val optBytes = encodeOpt32(revokePreimageOpt.map { pre =>
      require(pre.length == 32, "revokePreimage must be 32 bytes")
      Blake2b256.hash(ascii("ERGO_L1_REVOKE03_V1") ++ Array(networkPrefix) ++ cInner ++ pre)
    })
    val seal = Blake2b256.hash(ascii("ERGO_L1_SEAL03_V1") ++ Array(networkPrefix) ++ k429 ++ c429 ++ cInner ++ optBytes)
    val commitC = recomputeCommitC(cInner, optBytes, seal)
    Lane2Commitment(branchId, cInner, optBytes, seal, commitC)
  }

  // --- Normative Rev 5 `canonicalAuthRecord` Exact Byte Counter & Encoder (Section 4.1) ---

  final case class LeafDecl(childPath: Seq[Int], lane: Byte, authority: Array[Byte]) {
    def encode: Array[Byte] = {
      val pathBytes = encodeV(childPath.map(u16be))
      pathBytes ++ Array(lane) ++ encodeB(authority)
    }
  }

  final case class InputAuthRecord(
      inputIndex: Int,
      reducedSigmaHash32: Array[Byte],
      inputRole: Byte,
      leaves: Seq[LeafDecl],
      allocation: Array[Byte]
  ) {
    require(reducedSigmaHash32.length == 32)
    def encode: Array[Byte] =
      u16be(inputIndex) ++ reducedSigmaHash32 ++ Array(inputRole) ++ encodeV(leaves.map(_.encode)) ++ encodeB(allocation)
  }

  def encodeCanonicalAuthRecord(
      genesisHeaderId32: Array[Byte],
      inputs: Seq[InputAuthRecord],
      operations: Seq[(Byte, Array[Byte])]
  ): Array[Byte] = {
    require(genesisHeaderId32.length == 32)
    val opsEncoded = operations.map { case (op, args) => Array(op) ++ encodeB(args) }
    Array(1.toByte) ++ genesisHeaderId32 ++ encodeV(inputs.map(_.encode)) ++ encodeV(opsEncoded)
  }

  /**
    * Exact Rev 5 Section 4.1 byte size of one recovered P2PK input record in
    * `canonicalAuthRecord` for Lane 3:
    *   - u16(inputIndex) [2] + H(reducedSigma) [32] + u8(role) [1] + u16(leafCount=1) [2] = 37 B
    *   - u16(pathLen=0) [2] + u8(lane=3) [1] + u32(97) [4] + authority(pk[33]||dest[32]||pathCommit[32]) [97] = 104 B
    *   - u32(40) [4] + allocation(destSpecHash[32] || u64(feeDebit)[8]) [40] = 44 B
    * Total = 185 bytes per recovered P2PK input inside `canonicalAuthRecord` alone.
    */
  final val ExactRev5Lane3AuthRecordPerInputBytes: Int = 185

  // --- Reduced SigmaBoolean Structural Shadowing Feasibility Classifier (Rev 5 Section 4.1) ---

  sealed trait ShadowingOutcome
  case object NoDlogLeafRequired extends ShadowingOutcome
  case object UnsupportedDhtOrFalse extends ShadowingOutcome
  final case class RequiresShadowing(dlogOccurrences: Int, maxQuorumSatisfiable: Boolean, note: String) extends ShadowingOutcome

  /**
    * Structural feasibility classifier for a reduced `SigmaBoolean` under armed Rev 5 Section 4.1.
    * Determines the minimum satisfiable count of `ProveDlog` leaf occurrences and whether it fits
    * inside Rev 5's `k <= 7` envelope. Does NOT validate declared occurrence paths, lane assignments,
    * registry membership proofs, or Carrier A byte limits.
    */
  def classifyReducedSigmaBoolean(sb: SigmaBoolean): ShadowingOutcome = {
    def countDlogAndCheck(node: SigmaBoolean): (Int, Boolean, Boolean) = node match {
      case TrivialProp.TrueProp  => (0, true, false)
      case TrivialProp.FalseProp => (0, false, false)
      case _: ProveDlog    => (1, true, false)
      case _: ProveDHTuple => (0, false, true)
      case CAND(children) =>
        val res = children.toArray.map(countDlogAndCheck)
        val total = res.map(_._1).sum
        val allSat = res.forall(_._2)
        val hasDht = res.exists(_._3)
        (total, allSat, hasDht)
      case COR(children) =>
        val res = children.toArray.map(countDlogAndCheck)
        val anySat = res.exists(_._2)
        val minReq = res.filter(_._2).map(_._1).reduceOption(_ min _).getOrElse(0)
        val hasDht = res.exists(_._3)
        (minReq, anySat, hasDht)
      case CTHRESHOLD(k, children) =>
        if (k <= 0 || k > children.length) return (0, false, false)
        val res = children.toArray.map(countDlogAndCheck)
        val satChildren = res.filter(_._2).map(_._1).sorted
        val canMeet = satChildren.length >= k
        val minReq = if (canMeet) satChildren.take(k).sum else 0
        val hasDht = res.exists(_._3)
        (minReq, canMeet, hasDht)
      case _ => (0, false, false)
    }

    val (minDlogs, satisfiable, hasDht) = countDlogAndCheck(sb)
    if (!satisfiable) UnsupportedDhtOrFalse
    else if (minDlogs == 0) NoDlogLeafRequired
    else {
      val fits = minDlogs <= MaxThresholdQuorum
      val note =
        if (!fits) s"Requires $minDlogs DLog leaves > Rev 5 k <= $MaxThresholdQuorum bound; migrate to Layer 0 PQ Guard or Layer 2 before arming"
        else if (hasDht) s"Satisfiable via $minDlogs DLog leaf/leaves (DHTuple branches evaluate false under Rev 5 recovery)"
        else s"Requires $minDlogs shadowed DLog leaf/leaves under armed Rev 5"
      RequiresShadowing(minDlogs, fits, note)
    }
  }

  // --- Exact Rev 5 Section 4.5 Lane 4 Drip Allowance ---

  /** Exact Rev 5 Section 4.5 drip formula `D(v) = min(v, 100 ERG, max(10 ERG, floor(v / 100)))`. */
  def lane4DripAllowanceNano(valueNano: Long): Long = {
    require(valueNano >= 0L, s"Negative box value: $valueNano")
    val onePercent = valueNano / 100L
    val floored = math.max(DripMinNano, onePercent)
    math.min(valueNano, math.min(DripMaxNano, floored))
  }

  /**
    * Tight convex upper bound for an unknown per-box inventory of `boxCount` eligible boxes summing
    * to `totalBalanceNano`: since `D(v) <= 10 ERG + 0.009 * v` for every `v >= 0` (exact at
    * `v = 10,000 ERG` where `10 + 90 = 100 ERG`), summing yields
    * `sum D(v_i) <= min(totalBalanceNano, boxCount * 100 ERG, boxCount * 10 ERG + floor(totalBalanceNano * 9 / 1000))`.
    */
  def lane4ConvexUpperBoundNano(boxCount: Long, totalBalanceNano: Long): Long = {
    require(boxCount >= 0L && totalBalanceNano >= 0L)
    val biBox = BigInt(boxCount)
    val biBal = BigInt(totalBalanceNano)
    val loose = biBox * BigInt(DripMaxNano)
    val convex = biBox * BigInt(DripMinNano) + (biBal * 9) / 1000
    biBal.min(loose).min(convex).toLong
  }

  final case class DripDrainSummary(
      boxValueNano: Long,
      firstPeriodAllowanceNano: Long,
      periodsToDrain: Long,
      daysAt725Blocks: Double,
      yearsAt725Blocks: Double
  )

  def simulateLane4BoxDrain(boxValueNano: Long): DripDrainSummary = {
    require(boxValueNano > 0L)
    val first = lane4DripAllowanceNano(boxValueNano)
    var rem = boxValueNano
    var periods = 0L
    // Fast-forward above 10,000 ERG where D(v) == 100 ERG constant
    val threshold100 = 10_000L * NanoErgPerErg
    if (rem > threshold100) {
      val steps = (rem - threshold100 + DripMaxNano - 1L) / DripMaxNano
      periods += steps
      rem -= steps * DripMaxNano
    }
    while (rem > 0L) {
      val d = lane4DripAllowanceNano(rem)
      rem -= d
      periods += 1L
    }
    val days = periods.toDouble * (DripCooldownBlocks.toDouble * 2.0 / 1440.0)
    DripDrainSummary(boxValueNano, first, periods, days, days / 365.25)
  }

  // --- Registry Records & Rev 5 Section 4.3 Doubly-Linked Candidate Index ---

  final case class Entry01(pqPk32: Array[Byte], enrollHeight: Int, rotationHeight: Int, revision: Long) {
    def encode: Array[Byte] = pqPk32 ++ u32be(enrollHeight) ++ u32be(rotationHeight) ++ u64be(revision)
  }

  final case class Entry04(pqPk32: Array[Byte], bindHeight: Int, rotationHeight: Int, revision: Long) {
    def encode: Array[Byte] = pqPk32 ++ u32be(bindHeight) ++ u32be(rotationHeight) ++ u64be(revision)
  }

  final case class OpenedBinding(
      branchId32: Array[Byte],
      destSpecHash32: Array[Byte],
      prevC32Opt: Option[Array[Byte]],
      nextC32Opt: Option[Array[Byte]]
  ) {
    require(branchId32.length == 32 && destSpecHash32.length == 32)
    def encode: Array[Byte] =
      Array(1.toByte) ++ branchId32 ++ destSpecHash32 ++ encodeOpt32(prevC32Opt) ++ encodeOpt32(nextC32Opt)
  }

  final case class Entry03(
      cInner: Array[Byte],
      optBytes: Array[Byte],
      seal: Array[Byte],
      commitHeight: Int,
      status: Byte,
      bindingOpt: Option[OpenedBinding]
  ) {
    def encode: Array[Byte] = {
      val bind = bindingOpt match {
        case None    => Array(0.toByte)
        case Some(b) => b.encode
      }
      cInner ++ optBytes ++ seal ++ u32be(commitHeight) ++ Array(status) ++ bind
    }
  }

  final case class Entry02(commitHeight: Int, commitC32: Array[Byte], destSpecHash32: Array[Byte]) {
    def encode: Array[Byte] = u32be(commitHeight) ++ commitC32 ++ destSpecHash32
  }

  // --- Atomic Block Operations & Legacy-Coupled Ballot Input ---

  sealed trait RegistryOp
  final case class Enroll01Op(pk33: Array[Byte], pqPk32: Array[Byte], popSig7856: Array[Byte]) extends RegistryOp
  final case class Rotate01Op(pk33: Array[Byte], newPqPk32: Array[Byte], oldKeySig7856: Array[Byte], newKeyPopSig7856: Array[Byte]) extends RegistryOp
  final case class BindMiner04Op(pk33: Array[Byte], pqPk32: Array[Byte], popSig7856: Array[Byte]) extends RegistryOp
  final case class Rotate04Op(pk33: Array[Byte], newPqPk32: Array[Byte], oldKeySig7856: Array[Byte], newKeyPopSig7856: Array[Byte]) extends RegistryOp
  final case class MarkRentRecreated05Op(boxId32: Array[Byte]) extends RegistryOp
  final case class ConsumeRentMarker05Op(boxId32: Array[Byte]) extends RegistryOp
  final case class Commit03Op(cInner32: Array[Byte], optBytes: Array[Byte], seal32: Array[Byte]) extends RegistryOp
  final case class Revoke03Op(commitC32: Array[Byte], revokePreimage32: Array[Byte]) extends RegistryOp
  final case class Pin02Op(k429: Array[Byte], c429: Array[Byte], destSpecHash32: Array[Byte], commitC32: Array[Byte]) extends RegistryOp
  final case class PinReplace02Op(branchId32: Array[Byte]) extends RegistryOp
  final case class PinClear02Op(branchId32: Array[Byte]) extends RegistryOp

  final case class BlockBallot(
      armVote: Boolean = false,
      disarmExtensionSignal: Boolean = false,
      headerSoftForkVote: Boolean = false,
      startLegacySoftForkRound: Boolean = false,
      legacySoftForkApprovedAtEndOpt: Option[Boolean] = None,
      legacyVersionActivatedAtDisarm: Boolean = true
  )

  sealed trait AvlMutation {
    def key: ADKey
  }
  final case class AvlInsert(key: ADKey, value: Array[Byte]) extends AvlMutation
  final case class AvlUpdate(key: ADKey, value: Array[Byte]) extends AvlMutation
  final case class AvlRemove(key: ADKey) extends AvlMutation

  final case class ExtensionCapacity(
      physicalWrites: Int,
      mandatoryWrites: Int,
      effectiveLookupCount: Int,
      workingLookupCount: Int,
      manifestBytes: Int,
      rawProofBytes: Int,
      fragmentCount: Int,
      layer1FieldBytes: Int,
      completeExtensionBytes: Int
  )

  final case class BlockCommitResult(
      manifest: Manifest,
      reg01ProofOpt: Option[Array[Byte]],
      regPinProofOpt: Option[Array[Byte]],
      regMinerProofOpt: Option[Array[Byte]],
      physicalWriteCount: Int,
      reg01EffProofOpt: Option[Array[Byte]] = None,
      regPinEffProofOpt: Option[Array[Byte]] = None,
      regMinerEffProofOpt: Option[Array[Byte]] = None,
      extensionCapacity: ExtensionCapacity = ExtensionCapacity(0, 0, 0, 0, 0, 0, 0, 0, 0)
  )

  private final case class BlockAvlDelta(
      ops01: Vector[AvlMutation],
      opsPin: Vector[AvlMutation],
      opsMiner: Vector[AvlMutation]
  )

  final case class Snapshot(
      manifest: Manifest,
      legacyRoundStart: Option[Int],
      legacyHeaderVotes: Int,
      legacyEpochVoteActive: Boolean,
      legacyScheduledActivation: Option[Int],
      earliestNextLegacyRound: Int,
      reg01Working: Map[String, (Array[Byte], Entry01)],
      reg01Effective: Map[String, (Array[Byte], Entry01)],
      reg03Working: Map[String, (Array[Byte], Entry03)],
      reg03Effective: Map[String, (Array[Byte], Entry03)],
      reg02Working: Map[String, (Array[Byte], Entry02)],
      reg02Effective: Map[String, (Array[Byte], Entry02)],
      head02Working: Map[String, (Array[Byte], Array[Byte])],
      head02Effective: Map[String, (Array[Byte], Array[Byte])],
      reg04Working: Map[String, (Array[Byte], Entry04)],
      reg04Effective: Map[String, (Array[Byte], Entry04)],
      reg05Working: Map[String, (Array[Byte], Array[Byte])],
      reg05Effective: Map[String, (Array[Byte], Array[Byte])]
  )

  private def newEmptyProver(): BatchAVLProver[Digest32, Blake2b256.type] =
    new BatchAVLProver[Digest32, Blake2b256.type](keyLength = 32, valueLengthOpt = None)

  private def toBatchOp(m: AvlMutation): Operation = m match {
    case AvlInsert(k, v) => Insert(k, ADValue @@ v)
    case AvlUpdate(k, v) => Update(k, ADValue @@ v)
    case AvlRemove(k)    => Remove(k)
  }

  private def sortDistinctLookups(lookups: Vector[(ADKey, Option[Array[Byte]])]): Vector[(ADKey, Option[Array[Byte]])] = {
    val dedup = mutable.LinkedHashMap.empty[String, (ADKey, Option[Array[Byte]])]
    lookups.foreach { case (k, vOpt) =>
      val hk = scorex.util.encode.Base16.encode(k)
      if (!dedup.contains(hk)) dedup.update(hk, (k, vOpt))
    }
    dedup.values.toVector.sortWith((a, b) => compareUnsignedBytes(a._1, b._1) < 0)
  }

  private def lookupMatches(actual: Option[ADValue], expected: Option[Array[Byte]]): Boolean = (actual, expected) match {
    case (None, None)       => true
    case (Some(a), Some(e)) => Arrays.equals(a.toArray, e)
    case _                  => false
  }

  /**
    * Authenticate ordered parent effective-view `Lookup` preconditions (sorted by unsigned physical key,
    * including absence proofs) against `parentEffDigest` via `BatchAVLProver` + `BatchAVLVerifier` (Rev 5 §3.1/§3.2).
    */
  private def applyAndVerifyEffectiveLookups(
      proverE: BatchAVLProver[Digest32, Blake2b256.type],
      parentEffDigest: Array[Byte],
      rawLookups: Vector[(ADKey, Option[Array[Byte]])]
  ): Either[String, Option[Array[Byte]]] = {
    if (rawLookups.isEmpty) return Right(None)
    val sorted = sortDistinctLookups(rawLookups)
    sorted.foreach { case (k, exp) =>
      val res = proverE.performOneOperation(Lookup(k))
      if (res.isFailure) return Left(s"Effective BatchAVLProver lookup failed: ${res.failed.get.getMessage}")
      if (!lookupMatches(res.get, exp)) return Left("Effective BatchAVLProver lookup value mismatch")
    }
    val proof: SerializedAdProof = proverE.generateProof()
    val verifier = new BatchAVLVerifier[Digest32, Blake2b256.type](
      startingDigest = ADDigest @@ parentEffDigest.clone(),
      proof = proof,
      keyLength = 32,
      valueLengthOpt = None
    )
    sorted.foreach { case (k, exp) =>
      val vRes = verifier.performOneOperation(Lookup(k))
      if (vRes.isFailure) return Left(s"Effective BatchAVLVerifier lookup failed: ${vRes.failed.get.getMessage}")
      if (!lookupMatches(vRes.get, exp)) return Left("Effective BatchAVLVerifier lookup value mismatch")
    }
    verifier.digest match {
      case Some(vDig) if Arrays.equals(vDig.toArray, parentEffDigest) =>
        Right(Some(proof.toArray))
      case other =>
        Left(s"Effective BatchAVLVerifier digest mismatch: $other")
    }
  }

  /**
    * Authenticate ordered parent working-view `Lookup` preconditions (sorted by unsigned physical key,
    * including absence proofs) followed by transition-ordered physical mutations (mandatory rent events first
    * in unsigned physical key order, then optional transitions in block transaction order with physical writes
    * sorted by unsigned key within each transition) against `parentDigest` via `BatchAVLVerifier` (Rev 5 §3.1/§3.2).
    */
  private def applyAndVerifyWorkingTransition(
      prover: BatchAVLProver[Digest32, Blake2b256.type],
      parentDigest: Array[Byte],
      rawLookups: Vector[(ADKey, Option[Array[Byte]])],
      orderedMutations: Vector[AvlMutation],
      injectDigestMismatchForTest: Boolean = false
  ): Either[String, (Array[Byte], Option[Array[Byte]])] = {
    if (rawLookups.isEmpty && orderedMutations.isEmpty) return Right((parentDigest.clone(), None))
    val sortedLookups = sortDistinctLookups(rawLookups)
    // Verify strictly distinct physical keys across block mutations WITHOUT altering transition order
    val seenMutKeys = mutable.HashSet.empty[String]
    orderedMutations.foreach { m =>
      val hk = scorex.util.encode.Base16.encode(m.key)
      if (!seenMutKeys.add(hk)) return Left("Duplicate physical key write in AVL batch")
    }
    sortedLookups.foreach { case (k, exp) =>
      val res = prover.performOneOperation(Lookup(k))
      if (res.isFailure) return Left(s"Working BatchAVLProver lookup failed: ${res.failed.get.getMessage}")
      if (!lookupMatches(res.get, exp)) return Left("Working BatchAVLProver lookup value mismatch")
    }
    val mutOps = orderedMutations.map(toBatchOp)
    mutOps.foreach { op =>
      val res = prover.performOneOperation(op)
      if (res.isFailure) return Left(s"BatchAVLProver failed on $op: ${res.failed.get.getMessage}")
    }
    val proof: SerializedAdProof = prover.generateProof()
    val newDigest = prover.digest.toArray

    val verifierStart = parentDigest.clone()
    if (injectDigestMismatchForTest) verifierStart(0) = (verifierStart(0) ^ 0x01).toByte
    val verifier = new BatchAVLVerifier[Digest32, Blake2b256.type](
      startingDigest = ADDigest @@ verifierStart,
      proof = proof,
      keyLength = 32,
      valueLengthOpt = None
    )
    sortedLookups.foreach { case (k, exp) =>
      val vRes = verifier.performOneOperation(Lookup(k))
      if (vRes.isFailure) return Left(s"Working BatchAVLVerifier lookup failed: ${vRes.failed.get.getMessage}")
      if (!lookupMatches(vRes.get, exp)) return Left("Working BatchAVLVerifier lookup value mismatch")
    }
    mutOps.foreach { op =>
      val vRes = verifier.performOneOperation(op)
      if (vRes.isFailure) return Left(s"BatchAVLVerifier failed on $op: ${vRes.failed.get.getMessage}")
    }
    verifier.digest match {
      case Some(vDig) if Arrays.equals(vDig.toArray, newDigest) =>
        Right((newDigest, Some(proof.toArray)))
      case other =>
        Left(s"BatchAVLVerifier resulting digest mismatch: $other")
    }
  }

  private def rankLess(h1: Int, c1: Array[Byte], h2: Int, c2: Array[Byte]): Boolean =
    if (h1 != h2) h1 < h2 else compareUnsignedBytes(c1, c2) < 0

  private def copyEntry01(e: Entry01): Entry01 = e.copy(pqPk32 = e.pqPk32.clone())
  private def copyEntry04(e: Entry04): Entry04 = e.copy(pqPk32 = e.pqPk32.clone())
  private def copyEntry02(e: Entry02): Entry02 = e.copy(commitC32 = e.commitC32.clone(), destSpecHash32 = e.destSpecHash32.clone())
  private def copyEntry03(e: Entry03): Entry03 = e.copy(
    cInner = e.cInner.clone(),
    optBytes = e.optBytes.clone(),
    seal = e.seal.clone(),
    bindingOpt = e.bindingOpt.map(b => b.copy(
      branchId32 = b.branchId32.clone(),
      destSpecHash32 = b.destSpecHash32.clone(),
      prevC32Opt = b.prevC32Opt.map(_.clone()),
      nextC32Opt = b.nextC32Opt.map(_.clone())
    ))
  )

  /**
    * Incremental Rev 5 registry state machine maintaining six live `BatchAVLProver` trees
    * (working + checkpointed effective views for `reg01`, `regPin`, `regMiner`),
    * strict block-level parent-state isolation, transition-ordered AVL+ proofs with parent lookups,
    * 16-block checkpointing, atomic failure recovery, canonical legacy soft-fork cleanup epochs,
    * and exact historical rollback.
    */
  final class ChainState(val hShip: Int, val networkPrefix: Byte = 0x00.toByte) {
    require(hShip >= 1 && (hShip % EpochLength == 0), s"hShip must be an epoch boundary > 0, got $hShip")

    private var prover01 = newEmptyProver()
    private var proverPin = newEmptyProver()
    private var proverMiner = newEmptyProver()
    private var prover01E = newEmptyProver()
    private var proverPinE = newEmptyProver()
    private var proverMinerE = newEmptyProver()
    private val emptyDigest: Array[Byte] = prover01.digest.toArray

    private var reg01W = Map.empty[String, (Array[Byte], Entry01)]
    private var reg01E = Map.empty[String, (Array[Byte], Entry01)]
    private var reg03W = Map.empty[String, (Array[Byte], Entry03)]
    private var reg03E = Map.empty[String, (Array[Byte], Entry03)]
    private var reg02W = Map.empty[String, (Array[Byte], Entry02)]
    private var reg02E = Map.empty[String, (Array[Byte], Entry02)]
    private var head02W = Map.empty[String, (Array[Byte], Array[Byte])] // hk(02||branchId||00) -> (physKey, headC32)
    private var head02E = Map.empty[String, (Array[Byte], Array[Byte])]
    private var reg04W = Map.empty[String, (Array[Byte], Entry04)]
    private var reg04E = Map.empty[String, (Array[Byte], Entry04)]
    private var reg05W = Map.empty[String, (Array[Byte], Array[Byte])]
    private var reg05E = Map.empty[String, (Array[Byte], Array[Byte])]

    private var legacyRoundStart: Option[Int] = None
    private var legacyHeaderVotes: Int = 0
    private var legacyEpochVoteActive: Boolean = false
    private var legacyScheduledActivation: Option[Int] = None
    private var earliestNextLegacyRound: Int = hShip

    private var manifest: Manifest = Manifest(
      height = hShip - 1,
      pqBreakGlassState = StateDormant,
      ballotEpochStart = hShip,
      armVotesInEpoch = 0,
      h0 = None,
      hCutoff = None,
      hArm = None,
      disarmRoundStart = None,
      disarmVotes = 0,
      disarmAt = None,
      lastCheckpointHeight = hShip - 1,
      reg01Effective = emptyDigest.clone(),
      regPinEffective = emptyDigest.clone(),
      regMinerEffective = emptyDigest.clone(),
      reg01Working = emptyDigest.clone(),
      regPinWorking = emptyDigest.clone(),
      regMinerWorking = emptyDigest.clone()
    )

    private var history: Map[Int, Snapshot] = Map((hShip - 1) -> takeSnapshot())
    private var avlLog: Vector[(Int, BlockAvlDelta)] = Vector.empty

    def currentManifest: Manifest = manifest.defensiveCopy

    private def keyHex(k: Array[Byte]): String = scorex.util.encode.Base16.encode(k)

    private def takeSnapshot(): Snapshot =
      Snapshot(
        manifest.defensiveCopy,
        legacyRoundStart,
        legacyHeaderVotes,
        legacyEpochVoteActive,
        legacyScheduledActivation,
        earliestNextLegacyRound,
        reg01W, reg01E, reg03W, reg03E, reg02W, reg02E,
        head02W, head02E, reg04W, reg04E, reg05W, reg05E
      )

    private def rebuildProversUpTo(maxHeight: Int): (BatchAVLProver[Digest32, Blake2b256.type], BatchAVLProver[Digest32, Blake2b256.type], BatchAVLProver[Digest32, Blake2b256.type]) = {
      val p01 = newEmptyProver()
      val pPin = newEmptyProver()
      val pMiner = newEmptyProver()
      avlLog.iterator.takeWhile(_._1 <= maxHeight).foreach { case (_, delta) =>
        if (delta.ops01.nonEmpty) {
          delta.ops01.foreach(m => p01.performOneOperation(toBatchOp(m)).get)
          p01.generateProof()
        }
        if (delta.opsPin.nonEmpty) {
          delta.opsPin.foreach(m => pPin.performOneOperation(toBatchOp(m)).get)
          pPin.generateProof()
        }
        if (delta.opsMiner.nonEmpty) {
          delta.opsMiner.foreach(m => pMiner.performOneOperation(toBatchOp(m)).get)
          pMiner.generateProof()
        }
      }
      (p01, pPin, pMiner)
    }

    private def restoreLiveProvers(): Unit = {
      val (p01, pPin, pMiner) = rebuildProversUpTo(manifest.height)
      val (e01, ePin, eMiner) = rebuildProversUpTo(manifest.lastCheckpointHeight)
      prover01 = p01
      proverPin = pPin
      proverMiner = pMiner
      prover01E = e01
      proverPinE = ePin
      proverMinerE = eMiner
    }

    /**
      * Atomic rollback to any previously validated ancestor height >= hShip - 1.
      * Replays the exact retained transition-ordered AVL+ mutation log from `hShip` through
      * `ancestorHeight` (working) and `ancestor.lastCheckpointHeight` (effective) onto fresh
      * `BatchAVLProver` instances so internal tree structure matches historical mutations bit-for-bit.
      */
    def rollbackTo(ancestorHeight: Int): Either[String, Manifest] = {
      history.get(ancestorHeight) match {
        case None => Left(s"Unknown ancestor height $ancestorHeight")
        case Some(snap) =>
          val (p01, pPin, pMiner) = rebuildProversUpTo(ancestorHeight)
          val (e01, ePin, eMiner) = rebuildProversUpTo(snap.manifest.lastCheckpointHeight)
          if (!Arrays.equals(p01.digest.toArray, snap.manifest.reg01Working) ||
              !Arrays.equals(pPin.digest.toArray, snap.manifest.regPinWorking) ||
              !Arrays.equals(pMiner.digest.toArray, snap.manifest.regMinerWorking) ||
              !Arrays.equals(e01.digest.toArray, snap.manifest.reg01Effective) ||
              !Arrays.equals(ePin.digest.toArray, snap.manifest.regPinEffective) ||
              !Arrays.equals(eMiner.digest.toArray, snap.manifest.regMinerEffective)) {
            return Left("Rollback AVL+ replay digest mismatch against ancestor manifest")
          }
          prover01 = p01
          proverPin = pPin
          proverMiner = pMiner
          prover01E = e01
          proverPinE = ePin
          proverMinerE = eMiner
          manifest = snap.manifest.defensiveCopy
          legacyRoundStart = snap.legacyRoundStart
          legacyHeaderVotes = snap.legacyHeaderVotes
          legacyEpochVoteActive = snap.legacyEpochVoteActive
          legacyScheduledActivation = snap.legacyScheduledActivation
          earliestNextLegacyRound = snap.earliestNextLegacyRound
          reg01W = snap.reg01Working
          reg01E = snap.reg01Effective
          reg03W = snap.reg03Working
          reg03E = snap.reg03Effective
          reg02W = snap.reg02Working
          reg02E = snap.reg02Effective
          head02W = snap.head02Working
          head02E = snap.head02Effective
          reg04W = snap.reg04Working
          reg04E = snap.reg04Effective
          reg05W = snap.reg05Working
          reg05E = snap.reg05Effective
          history = history.filter(_._1 <= ancestorHeight)
          avlLog = avlLog.filter(_._1 <= ancestorHeight)
          Right(manifest.defensiveCopy)
      }
    }

    /**
      * Validate and atomically commit one block `h = currentManifest.height + 1`.
      */
    def applyBlock(
        ops: Seq[RegistryOp] = Seq.empty,
        ballot: BlockBallot = BlockBallot(),
        recordSnapshot: Boolean = true,
        externalExtensionBytes: Int = 0,
        externalFieldCount: Int = 0
    ): Either[String, BlockCommitResult] =
      applyBlockInternal(ops, ballot, recordSnapshot, externalExtensionBytes, injectMinerDigestMismatchForTest = false, externalFieldCount)

    private[quantum] def applyBlockForAtomicityTest(
        ops: Seq[RegistryOp],
        ballot: BlockBallot = BlockBallot(),
        recordSnapshot: Boolean = true,
        externalExtensionBytes: Int = 0,
        injectMinerDigestMismatchForTest: Boolean = false,
        externalFieldCount: Int = 0
    ): Either[String, BlockCommitResult] =
      applyBlockInternal(ops, ballot, recordSnapshot, externalExtensionBytes, injectMinerDigestMismatchForTest, externalFieldCount)

    private def applyBlockInternal(
        ops: Seq[RegistryOp],
        ballot: BlockBallot,
        recordSnapshot: Boolean,
        externalExtensionBytes: Int,
        injectMinerDigestMismatchForTest: Boolean,
        externalFieldCount: Int
    ): Either[String, BlockCommitResult] = {
      if (externalExtensionBytes < 0) {
        return Left(s"externalExtensionBytes must be non-negative: $externalExtensionBytes")
      }
      if (externalFieldCount < 0) {
        return Left(s"externalFieldCount must be non-negative: $externalFieldCount")
      }
      if (externalExtensionBytes > 0 && externalFieldCount == 0) {
        return Left(s"externalFieldCount must be > 0 when externalExtensionBytes ($externalExtensionBytes) > 0")
      }
      if (externalFieldCount > 0 && externalExtensionBytes.toLong < externalFieldCount.toLong * MinExtensionFieldSerializedBytes.toLong) {
        return Left(s"externalExtensionBytes ($externalExtensionBytes) too small for $externalFieldCount Extension fields (min $MinExtensionFieldSerializedBytes B/field)")
      }
      if (externalFieldCount > 0 && externalExtensionBytes.toLong > externalFieldCount.toLong * MaxExtensionFieldSerializedBytes.toLong) {
        return Left(s"externalExtensionBytes ($externalExtensionBytes) exceeds Ergo v6.0.8 64 B value cap for $externalFieldCount Extension fields (max ${externalFieldCount.toLong * MaxExtensionFieldSerializedBytes.toLong} B)")
      }
      val h = manifest.height + 1

      // --- Step 1: Validate ballot & compute next manifest / legacy voting fields (Rev 5 §§2.2, 3.1) ---
      if (ballot.armVote && manifest.pqBreakGlassState != StateDormant) {
        return Left("Arm ballot rejected outside state 0 (DORMANT)")
      }
      if (ballot.disarmExtensionSignal && !ballot.headerSoftForkVote) {
        return Left("Disarm signal (03 01 -> 01) rejected without simultaneous legacy SoftFork header vote (120)")
      }
      if (ballot.disarmExtensionSignal && manifest.pqBreakGlassState == StateDormant) {
        return Left("Disarm signal rejected in state 0 (DORMANT)")
      }

      var nextState = manifest.pqBreakGlassState
      var nextEpochStart = manifest.ballotEpochStart
      var nextArmVotes = manifest.armVotesInEpoch
      var nextH0 = manifest.h0
      var nextHCutoff = manifest.hCutoff
      var nextHArm = manifest.hArm
      var nextDisarmStart = manifest.disarmRoundStart
      var nextDisarmVotes = manifest.disarmVotes
      var nextDisarmAt = manifest.disarmAt
      var nextLegacyRoundStart = legacyRoundStart
      var nextLegacyHeaderVotes = legacyHeaderVotes
      var nextLegacyEpochVoteActive = legacyEpochVoteActive
      var nextLegacyScheduledAct = legacyScheduledActivation
      var nextEarliestLegacyRound = earliestNextLegacyRound

      if (manifest.pqBreakGlassState == StateDormant) {
        if (ballot.startLegacySoftForkRound) {
          return Left("Cannot start armed disarm round while in state 0 (DORMANT)")
        }
        val tallied = nextArmVotes + (if (ballot.armVote) 1 else 0)
        val epochEnd = nextEpochStart + EpochLength - 1
        if (h == epochEnd) {
          if (tallied >= ArmVoteThreshold) {
            nextState = StateArmedSettling
            nextH0 = Some(nextEpochStart)
            nextHCutoff = Some(math.max(0, nextEpochStart - LookbackK))
            nextHArm = Some(nextEpochStart + EpochLength + SettleK)
          }
          nextEpochStart = h + 1
          nextArmVotes = 0
        } else {
          nextArmVotes = tallied
        }
      } else {
        val alignedNext = hShip + (((h + 1 - hShip) / EpochLength) * EpochLength)
        nextEpochStart = alignedNext
        nextArmVotes = 0

        if (manifest.pqBreakGlassState == StateArmedSettling && manifest.hArm.contains(h + 1)) {
          nextState = StateArmedEnforcing
        }

        if (ballot.startLegacySoftForkRound) {
          if (!ballot.headerSoftForkVote) {
            return Left("Starting a legacy soft-fork round requires header vote 120 in the starting block")
          }
          if (nextLegacyRoundStart.isDefined || nextLegacyScheduledAct.isDefined || nextDisarmStart.isDefined || nextDisarmAt.isDefined) {
            return Left("A legacy soft-fork round or scheduled activation is already active")
          }
          if ((h - hShip) % EpochLength != 0) {
            return Left(s"Disarm soft-fork round must start on an aligned $EpochLength-block voting boundary, got $h")
          }
          if (h < nextEarliestLegacyRound) {
            return Left(s"Legacy soft-fork round cannot start during voting cleanup at $h (earliest aligned start: $nextEarliestLegacyRound)")
          }
          nextLegacyRoundStart = Some(h)
          nextLegacyHeaderVotes = 0
          nextLegacyEpochVoteActive = true
          nextDisarmStart = Some(h)
          nextDisarmVotes = 0
        }

        nextLegacyRoundStart match {
          case Some(s) if h >= s && h <= s + DisarmVotingBlocks - 1 =>
            // Ergo v6.0.8 VotingData.scala:9: header vote 120 is tallied in an epoch only if proposed at the epoch's first block
            if ((h - s) % EpochLength == 0) {
              nextLegacyEpochVoteActive = ballot.headerSoftForkVote
            }
            if (nextLegacyEpochVoteActive && ballot.headerSoftForkVote) {
              nextLegacyHeaderVotes += 1
            }
            if (ballot.disarmExtensionSignal && ballot.headerSoftForkVote) {
              nextDisarmVotes += 1
            }
            if (h == s + DisarmVotingBlocks - 1) {
              val legacyApproved = nextLegacyHeaderVotes >= DisarmVoteThreshold
              if (ballot.legacySoftForkApprovedAtEndOpt.exists(_ != legacyApproved)) {
                return Left(s"Contradictory legacySoftForkApprovedAtEndOpt: counted eligible headerVote120=$nextLegacyHeaderVotes implies legacyApproved=$legacyApproved")
              }
              if (legacyApproved) {
                nextLegacyScheduledAct = Some(s + DisarmActivationOffset)
                nextEarliestLegacyRound = s + DisarmActivationOffset + EpochLength // activation + 1,024-block cleanup (Parameters.scala)
                if (nextDisarmVotes >= DisarmVoteThreshold) {
                  nextDisarmAt = Some(s + DisarmActivationOffset)
                } else {
                  nextDisarmStart = None
                  nextDisarmVotes = 0
                }
              } else {
                nextEarliestLegacyRound = s + DisarmVotingBlocks + EpochLength // failed voting + 1,024-block cleanup (Parameters.scala)
                nextDisarmStart = None
                nextDisarmVotes = 0
              }
              nextLegacyRoundStart = None
              nextLegacyHeaderVotes = 0
              nextLegacyEpochVoteActive = false
            }
          case _ =>
            if (ballot.disarmExtensionSignal) {
              return Left(s"Disarm signal rejected outside active voting window [s, s + ${DisarmVotingBlocks - 1}] at height $h")
            }
        }

        if (nextLegacyScheduledAct.contains(h + 1)) {
          nextLegacyScheduledAct = None
          if (nextDisarmAt.contains(h + 1)) {
            if (!ballot.legacyVersionActivatedAtDisarm) {
              return Left(s"Scheduled disarm at ${h + 1} requires confirmed legacy version activation")
            }
            nextState = StateDormant
            nextH0 = None
            nextHCutoff = None
            nextHArm = None
            nextDisarmStart = None
            nextDisarmVotes = 0
            nextDisarmAt = None
          }
        }
      }

      // --- Step 2: Validate operations against immutable parent views, collect ordered parent lookups & transition-ordered mutations ---
      val readKeys01 = mutable.Set.empty[String]
      val writeKeys01 = mutable.Set.empty[String]
      val readKeysPin = mutable.Set.empty[String]
      val writeKeysPin = mutable.Set.empty[String]
      val readKeysMiner = mutable.Set.empty[String]
      val writeKeysMiner = mutable.Set.empty[String]

      val next01W = mutable.Map.from(reg01W)
      val next03W = mutable.Map.from(reg03W)
      val next02W = mutable.Map.from(reg02W)
      val nextHead02W = mutable.Map.from(head02W)
      val next04W = mutable.Map.from(reg04W)
      val next05W = mutable.Map.from(reg05W)

      val effLookups01 = mutable.ArrayBuffer.empty[(ADKey, Option[Array[Byte]])]
      val effLookupsPin = mutable.ArrayBuffer.empty[(ADKey, Option[Array[Byte]])]
      val effLookupsMiner = mutable.ArrayBuffer.empty[(ADKey, Option[Array[Byte]])]
      val wrkLookups01 = mutable.ArrayBuffer.empty[(ADKey, Option[Array[Byte]])]
      val wrkLookupsPin = mutable.ArrayBuffer.empty[(ADKey, Option[Array[Byte]])]
      val wrkLookupsMiner = mutable.ArrayBuffer.empty[(ADKey, Option[Array[Byte]])]

      val muts01 = mutable.ArrayBuffer.empty[AvlMutation]
      val mutsPin = mutable.ArrayBuffer.empty[AvlMutation]
      val mutsMiner = mutable.ArrayBuffer.empty[AvlMutation]

      def appendTransitionMutations(
          op01: Seq[AvlMutation],
          opPin: Seq[AvlMutation],
          opMiner: Seq[AvlMutation]
      ): Unit = {
        // Rev 5 §3.1: within each transition, apply physical writes in unsigned physical key order
        muts01 ++= op01.sortWith((a, b) => compareUnsignedBytes(a.key, b.key) < 0)
        mutsPin ++= opPin.sortWith((a, b) => compareUnsignedBytes(a.key, b.key) < 0)
        mutsMiner ++= opMiner.sortWith((a, b) => compareUnsignedBytes(a.key, b.key) < 0)
      }

      def checkAndRecord(
          r01: Set[String], w01: Set[String],
          rPin: Set[String], wPin: Set[String],
          rMiner: Set[String], wMiner: Set[String]
      ): Either[String, Unit] = {
        if (w01.exists(k => readKeys01.contains(k) || writeKeys01.contains(k)) || r01.exists(writeKeys01.contains))
          return Left("Same-block read-after-write or write-write conflict in reg01")
        if (wPin.exists(k => readKeysPin.contains(k) || writeKeysPin.contains(k)) || rPin.exists(writeKeysPin.contains))
          return Left("Same-block read-after-write or write-write conflict in regPin")
        if (wMiner.exists(k => readKeysMiner.contains(k) || writeKeysMiner.contains(k)) || rMiner.exists(writeKeysMiner.contains))
          return Left("Same-block read-after-write or write-write conflict in regMiner")
        readKeys01 ++= r01
        writeKeys01 ++= w01
        readKeysPin ++= rPin
        writeKeysPin ++= wPin
        readKeysMiner ++= rMiner
        writeKeysMiner ++= wMiner
        Right(())
      }

      // Collect live candidate linked-list traversal strictly against immutable parent reg03W / head02W
      def parentCandidateChain(branchId32: Array[Byte]): Vector[(Array[Byte], ADKey, Entry03)] = {
        val headK = physicalKey(logicalKey02Head(branchId32))
        val headHk = keyHex(headK)
        val buf = Vector.newBuilder[(Array[Byte], ADKey, Entry03)]
        var curOpt = head02W.get(headHk).map(_._2)
        while (curOpt.isDefined) {
          val curC = curOpt.get
          val curK = physicalKey(logicalKey03(curC))
          val curHk = keyHex(curK)
          reg03W.get(curHk) match {
            case Some((_, e)) =>
              buf += ((curC, curK, e))
              curOpt = e.bindingOpt.flatMap(_.nextC32Opt)
            case None => curOpt = None
          }
        }
        buf.result()
      }

      // Rev 5 §3.1: mandatory 0x05 rent events first in unsigned physical key order, then optional transitions in transaction order
      val (rentOps, optionalOps) = ops.partition {
        case _: MarkRentRecreated05Op | _: ConsumeRentMarker05Op => true
        case _                                                   => false
      }
      // Validate 0x05 identifier widths BEFORE sorting so malformed multi-op batches fail cleanly with Left
      for (rop <- rentOps) {
        val bid = rop match {
          case MarkRentRecreated05Op(id) => id
          case ConsumeRentMarker05Op(id) => id
          case _                         => null
        }
        if (bid == null || bid.length != 32) {
          return Left("Invalid boxId length for 0x05 rent marker operation")
        }
      }
      val orderedRentOps = rentOps.sortWith { (a, b) =>
        val ka = a match {
          case MarkRentRecreated05Op(id)  => physicalKey(logicalKey05(id))
          case ConsumeRentMarker05Op(id)  => physicalKey(logicalKey05(id))
          case _                          => ADKey @@ Array.emptyByteArray
        }
        val kb = b match {
          case MarkRentRecreated05Op(id)  => physicalKey(logicalKey05(id))
          case ConsumeRentMarker05Op(id)  => physicalKey(logicalKey05(id))
          case _                          => ADKey @@ Array.emptyByteArray
        }
        compareUnsignedBytes(ka, kb) < 0
      }
      val orderedOps = orderedRentOps ++ optionalOps

      for (op <- orderedOps) {
        op match {
          case Enroll01Op(pk33, pqPk32, popSig7856) =>
            if (manifest.pqBreakGlassState != StateDormant) return Left("0x01 enrollment frozen outside state 0 (DORMANT)")
            if (pk33.length != 33 || pqPk32.length != 32 || popSig7856.length != 7856) return Left("Invalid key or PoP signature width")
            val popMsg = ascii("ERGO_L1_ENROLL_POP_V1") ++ Array(networkPrefix) ++ pk33 ++ pqPk32
            if (!NativePqBenchmarks.SlhDsaSha2_128s.verify(pqPk32, popMsg, popSig7856)._1) {
              return Left("Invalid FIPS 205 SLH-DSA-SHA2-128s enroll01 PoP signature")
            }
            val k01 = physicalKey(logicalKey01(pk33))
            val k04 = physicalKey(logicalKey04(pk33))
            val hk01 = keyHex(k01)
            val hk04 = keyHex(k04)
            if (reg01W.contains(hk01) || reg04W.contains(hk04)) return Left("Key already enrolled in 0x01 or 0x04 namespace")
            checkAndRecord(Set(hk01), Set(hk01), Set.empty, Set.empty, Set(hk04), Set.empty).left.foreach(err => return Left(err))
            wrkLookups01 += (k01 -> None)
            wrkLookupsMiner += (k04 -> None)
            val entry = Entry01(pqPk32.clone(), h, h, 0L)
            next01W.update(hk01, (k01, entry))
            appendTransitionMutations(Seq(AvlInsert(k01, entry.encode)), Seq.empty, Seq.empty)

          case Rotate01Op(pk33, newPqPk32, oldKeySig7856, newKeyPopSig7856) =>
            if (pk33.length != 33 || newPqPk32.length != 32 || oldKeySig7856.length != 7856 || newKeyPopSig7856.length != 7856) {
              return Left("Invalid key or signature width for rotate01")
            }
            val k01 = physicalKey(logicalKey01(pk33))
            val hk = keyHex(k01)
            (reg01E.get(hk).map(_._2), reg01W.get(hk).map(_._2)) match {
              case (Some(eff), Some(wrk)) if Arrays.equals(eff.pqPk32, wrk.pqPk32) && eff.revision == wrk.revision =>
                if (eff.revision == Long.MaxValue) return Left("0x01 revision overflow")
                if (Arrays.equals(eff.pqPk32, newPqPk32)) return Left("Rotation requires a distinct new PQ key")
                val regKey = Blake2b256.hash(pk33)
                val msg = ascii("ERGO_L1_ROTATE01_V1") ++ Array(networkPrefix, 0x01.toByte) ++ regKey ++ u64be(eff.revision) ++ eff.pqPk32 ++ newPqPk32
                val popMsg = ascii("ERGO_L1_ROTATION_POP_V1") ++ msg
                if (!NativePqBenchmarks.SlhDsaSha2_128s.verify(eff.pqPk32, msg, oldKeySig7856)._1) return Left("Invalid old-key rotate01 signature")
                if (!NativePqBenchmarks.SlhDsaSha2_128s.verify(newPqPk32, popMsg, newKeyPopSig7856)._1) return Left("Invalid new-key rotate01 PoP")
                checkAndRecord(Set(hk), Set(hk), Set.empty, Set.empty, Set.empty, Set.empty).left.foreach(err => return Left(err))
                effLookups01 += (k01 -> Some(eff.encode))
                wrkLookups01 += (k01 -> Some(wrk.encode))
                val updated = Entry01(newPqPk32.clone(), eff.enrollHeight, h, eff.revision + 1L)
                next01W.update(hk, (k01, updated))
                appendTransitionMutations(Seq(AvlUpdate(k01, updated.encode)), Seq.empty, Seq.empty)
              case _ =>
                return Left("Rotate01 requires matching (pqPk, revision) in both effective and working reg01 views")
            }

          case BindMiner04Op(pk33, pqPk32, popSig7856) =>
            if (manifest.pqBreakGlassState != StateArmedEnforcing) return Left("0x04 miner binding requires state 2 (ARMED_ENFORCING)")
            if (pk33.length != 33 || pqPk32.length != 32 || popSig7856.length != 7856) return Left("Invalid key or PoP signature width")
            val popMsg = ascii("ERGO_L1_BIND04_POP_V1") ++ Array(networkPrefix) ++ pk33 ++ pqPk32
            if (!NativePqBenchmarks.SlhDsaSha2_128s.verify(pqPk32, popMsg, popSig7856)._1) {
              return Left("Invalid FIPS 205 SLH-DSA-SHA2-128s bind04 PoP signature")
            }
            val k01 = physicalKey(logicalKey01(pk33))
            val k04 = physicalKey(logicalKey04(pk33))
            val hk01 = keyHex(k01)
            val hk04 = keyHex(k04)
            if (reg01W.contains(hk01) || reg04W.contains(hk04)) return Left("Key already bound in 0x01 or 0x04 namespace")
            checkAndRecord(Set(hk01), Set.empty, Set.empty, Set.empty, Set(hk04), Set(hk04)).left.foreach(err => return Left(err))
            wrkLookups01 += (k01 -> None)
            wrkLookupsMiner += (k04 -> None)
            val entry = Entry04(pqPk32.clone(), h, h, 0L)
            next04W.update(hk04, (k04, entry))
            appendTransitionMutations(Seq.empty, Seq.empty, Seq(AvlInsert(k04, entry.encode)))

          case Rotate04Op(pk33, newPqPk32, oldKeySig7856, newKeyPopSig7856) =>
            if (pk33.length != 33 || newPqPk32.length != 32 || oldKeySig7856.length != 7856 || newKeyPopSig7856.length != 7856) {
              return Left("Invalid key or signature width for rotate04")
            }
            val k04 = physicalKey(logicalKey04(pk33))
            val hk = keyHex(k04)
            (reg04E.get(hk).map(_._2), reg04W.get(hk).map(_._2)) match {
              case (Some(eff), Some(wrk)) if Arrays.equals(eff.pqPk32, wrk.pqPk32) && eff.revision == wrk.revision =>
                if (eff.revision == Long.MaxValue) return Left("0x04 revision overflow")
                if (Arrays.equals(eff.pqPk32, newPqPk32)) return Left("Rotation requires a distinct new PQ key")
                val regKey = Blake2b256.hash(pk33)
                val msg = ascii("ERGO_L1_ROTATE04_V1") ++ Array(networkPrefix, 0x04.toByte) ++ regKey ++ u64be(eff.revision) ++ eff.pqPk32 ++ newPqPk32
                val popMsg = ascii("ERGO_L1_ROTATION_POP_V1") ++ msg
                if (!NativePqBenchmarks.SlhDsaSha2_128s.verify(eff.pqPk32, msg, oldKeySig7856)._1) return Left("Invalid old-key rotate04 signature")
                if (!NativePqBenchmarks.SlhDsaSha2_128s.verify(newPqPk32, popMsg, newKeyPopSig7856)._1) return Left("Invalid new-key rotate04 PoP")
                checkAndRecord(Set.empty, Set.empty, Set.empty, Set.empty, Set(hk), Set(hk)).left.foreach(err => return Left(err))
                effLookupsMiner += (k04 -> Some(eff.encode))
                wrkLookupsMiner += (k04 -> Some(wrk.encode))
                val updated = Entry04(newPqPk32.clone(), eff.bindHeight, h, eff.revision + 1L)
                next04W.update(hk, (k04, updated))
                appendTransitionMutations(Seq.empty, Seq.empty, Seq(AvlUpdate(k04, updated.encode)))
              case _ =>
                return Left("Rotate04 requires matching (pqPk, revision) in both effective and working regMiner views")
            }

          case MarkRentRecreated05Op(boxId32) =>
            if (boxId32.length != 32) return Left("Invalid boxId length for 0x05 marker")
            val k05 = physicalKey(logicalKey05(boxId32))
            val hk = keyHex(k05)
            if (reg05W.contains(hk)) return Left("0x05 rent marker already present")
            checkAndRecord(Set.empty, Set.empty, Set.empty, Set.empty, Set(hk), Set(hk)).left.foreach(err => return Left(err))
            wrkLookupsMiner += (k05 -> None)
            val marker = Array(0x01.toByte)
            next05W.update(hk, (k05, marker))
            appendTransitionMutations(Seq.empty, Seq.empty, Seq(AvlInsert(k05, marker)))

          case ConsumeRentMarker05Op(boxId32) =>
            if (boxId32.length != 32) return Left("Invalid boxId length for 0x05 consume")
            val k05 = physicalKey(logicalKey05(boxId32))
            val hk = keyHex(k05)
            reg05W.get(hk) match {
              case None => return Left("0x05 marker absent in parent working view")
              case Some((_, marker)) =>
                checkAndRecord(Set.empty, Set.empty, Set.empty, Set.empty, Set(hk), Set(hk)).left.foreach(err => return Left(err))
                wrkLookupsMiner += (k05 -> Some(marker.clone()))
                next05W.remove(hk)
                appendTransitionMutations(Seq.empty, Seq.empty, Seq(AvlRemove(k05)))
            }

          case Commit03Op(cInner32, optBytes, seal32) =>
            if (cInner32.length != 32 || seal32.length != 32) return Left("Invalid cInner or seal length")
            val validOpt = (optBytes.length == 1 && optBytes(0) == 0.toByte) || (optBytes.length == 33 && optBytes(0) == 1.toByte)
            if (!validOpt) return Left("Non-canonical optBytes encoding in Commit03")
            val commitC = recomputeCommitC(cInner32, optBytes, seal32)
            val k03 = physicalKey(logicalKey03(commitC))
            val hk = keyHex(k03)
            if (reg03W.contains(hk)) return Left("0x03 commitment already exists")
            checkAndRecord(Set.empty, Set.empty, Set(hk), Set(hk), Set.empty, Set.empty).left.foreach(err => return Left(err))
            wrkLookupsPin += (k03 -> None)
            val entry = Entry03(cInner32.clone(), optBytes.clone(), seal32.clone(), h, StatusLive, None)
            next03W.update(hk, (k03, entry))
            appendTransitionMutations(Seq.empty, Seq(AvlInsert(k03, entry.encode)), Seq.empty)

          case Revoke03Op(commitC32, revokePreimage32) =>
            if (commitC32.length != 32 || revokePreimage32.length != 32) return Left("Invalid commitC or revokePreimage length")
            val k03 = physicalKey(logicalKey03(commitC32))
            val hk = keyHex(k03)
            reg03W.get(hk) match {
              case None => return Left("Unknown 0x03 commitment in parent working view")
              case Some((_, e)) if e.status != StatusLive => return Left("0x03 commitment already revoked")
              case Some((_, e)) if e.optBytes.length != 33 || e.optBytes(0) != 1.toByte => return Left("0x03 commitment is irrevocable (None)")
              case Some((_, e)) =>
                val expectedRevHash = Arrays.copyOfRange(e.optBytes, 1, 33)
                val actualRevHash = Blake2b256.hash(ascii("ERGO_L1_REVOKE03_V1") ++ Array(networkPrefix) ++ e.cInner ++ revokePreimage32)
                if (!Arrays.equals(expectedRevHash, actualRevHash)) return Left("Invalid revocation preimage")
                val rPin = mutable.Set[String](hk)
                val wPin = mutable.Set[String](hk)
                e.bindingOpt.foreach { bind =>
                  val headK = physicalKey(logicalKey02Head(bind.branchId32))
                  val headHk = keyHex(headK)
                  if (bind.prevC32Opt.isEmpty) {
                    rPin += headHk; wPin += headHk
                  }
                  bind.prevC32Opt.foreach { pC =>
                    val pHk = keyHex(physicalKey(logicalKey03(pC)))
                    rPin += pHk; wPin += pHk
                  }
                  bind.nextC32Opt.foreach { nC =>
                    val nHk = keyHex(physicalKey(logicalKey03(nC)))
                    rPin += nHk; wPin += nHk
                  }
                }
                checkAndRecord(Set.empty, Set.empty, rPin.toSet, wPin.toSet, Set.empty, Set.empty).left.foreach(err => return Left(err))
                wrkLookupsPin += (k03 -> Some(e.encode))

                val opPinMuts = mutable.ArrayBuffer.empty[AvlMutation]
                e.bindingOpt.foreach { bind =>
                  bind.prevC32Opt match {
                    case Some(prevC) =>
                      val pK = physicalKey(logicalKey03(prevC))
                      val pHk = keyHex(pK)
                      val (_, prevEntry) = reg03W(pHk)
                      wrkLookupsPin += (pK -> Some(prevEntry.encode))
                      val updatedPrev = prevEntry.copy(bindingOpt = prevEntry.bindingOpt.map(_.copy(nextC32Opt = bind.nextC32Opt)))
                      next03W.update(pHk, (pK, updatedPrev))
                      opPinMuts += AvlUpdate(pK, updatedPrev.encode)
                    case None =>
                      val headK = physicalKey(logicalKey02Head(bind.branchId32))
                      val headHk = keyHex(headK)
                      wrkLookupsPin += (headK -> head02W.get(headHk).map(x => encodeOpt32(Some(x._2))))
                      bind.nextC32Opt match {
                        case Some(nextC) =>
                          nextHead02W.update(headHk, (headK, nextC.clone()))
                          opPinMuts += AvlUpdate(headK, encodeOpt32(Some(nextC)))
                        case None =>
                          nextHead02W.remove(headHk)
                          opPinMuts += AvlRemove(headK)
                      }
                  }
                  bind.nextC32Opt.foreach { nextC =>
                    val nK = physicalKey(logicalKey03(nextC))
                    val nHk = keyHex(nK)
                    val (_, nextEntry) = reg03W(nHk)
                    wrkLookupsPin += (nK -> Some(nextEntry.encode))
                    val updatedNext = nextEntry.copy(bindingOpt = nextEntry.bindingOpt.map(_.copy(prevC32Opt = bind.prevC32Opt)))
                    next03W.update(nHk, (nK, updatedNext))
                    opPinMuts += AvlUpdate(nK, updatedNext.encode)
                  }
                }
                val tomb = e.copy(status = StatusRevoked, bindingOpt = None)
                next03W.update(hk, (k03, tomb))
                opPinMuts += AvlUpdate(k03, tomb.encode)
                appendTransitionMutations(Seq.empty, opPinMuts.toSeq, Seq.empty)
            }

          case Pin02Op(k429, c429, destSpecHash32, commitC32) =>
            if (manifest.pqBreakGlassState != StateArmedEnforcing) return Left("Pin requires state 2 (ARMED_ENFORCING)")
            if (k429.length != 32 || c429.length != 32 || destSpecHash32.length != 32 || commitC32.length != 32) {
              return Left("Invalid opening field widths for Pin02")
            }
            val k03 = physicalKey(logicalKey03(commitC32))
            val hk03 = keyHex(k03)
            (reg03E.get(hk03), reg03W.get(hk03)) match {
              case (Some((_, ee)), Some((_, ew))) if ee.status == StatusLive && ew.status == StatusLive && ew.bindingOpt.isEmpty =>
                if (h < ew.commitHeight + RevealMaturityN) return Left(s"Commitment not mature: $h < ${ew.commitHeight + RevealMaturityN}")
                val branchId = Blake2b256.hash(ascii("ERGO_L1_PIN429_V1") ++ k429 ++ c429)
                val recomputedInner = Blake2b256.hash(ascii("ERGO_L1_CR429_V1") ++ Array(networkPrefix) ++ k429 ++ c429 ++ destSpecHash32)
                val recomputedSeal = Blake2b256.hash(ascii("ERGO_L1_SEAL03_V1") ++ Array(networkPrefix) ++ k429 ++ c429 ++ recomputedInner ++ ew.optBytes)
                val recomputedC = recomputeCommitC(recomputedInner, ew.optBytes, recomputedSeal)
                if (!Arrays.equals(recomputedC, commitC32)) return Left("Opening (k429, c429, destSpecHash) does not match commitment C")

                val k02 = physicalKey(logicalKey02(branchId))
                val hk02 = keyHex(k02)
                val headK = physicalKey(logicalKey02Head(branchId))
                val headHk = keyHex(headK)

                val chain = parentCandidateChain(branchId)
                val insertPos = chain.indexWhere { case (c, _, e) => rankLess(ew.commitHeight, commitC32, e.commitHeight, c) }
                val (prevOpt, nextOpt) =
                  if (chain.isEmpty) (None, None)
                  else if (insertPos == 0) (None, Some(chain.head))
                  else if (insertPos < 0) (Some(chain.last), None)
                  else (Some(chain(insertPos - 1)), Some(chain(insertPos)))

                val rPin = mutable.Set[String](hk03, hk02, headHk)
                val wPin = mutable.Set[String](hk03)
                var pinWriteOpt: Option[AvlMutation] = None
                var pinEntryOpt: Option[Entry02] = None

                reg02W.get(hk02) match {
                  case Some((_, curPin)) =>
                    val curCK = physicalKey(logicalKey03(curPin.commitC32))
                    val curCHk = keyHex(curCK)
                    rPin += curCHk
                    val curTombstoned = reg03W.get(curCHk).exists(_._2.status == StatusRevoked)
                    if (!curTombstoned && rankLess(ew.commitHeight, commitC32, curPin.commitHeight, curPin.commitC32)) {
                      wPin += hk02
                      val updated = Entry02(ew.commitHeight, commitC32.clone(), destSpecHash32.clone())
                      pinEntryOpt = Some(updated)
                      pinWriteOpt = Some(AvlUpdate(k02, updated.encode))
                    }
                  case None =>
                    wPin += hk02
                    val inserted = Entry02(ew.commitHeight, commitC32.clone(), destSpecHash32.clone())
                    pinEntryOpt = Some(inserted)
                    pinWriteOpt = Some(AvlInsert(k02, inserted.encode))
                }
                prevOpt match {
                  case Some((_, pK, _)) =>
                    val pHk = keyHex(pK)
                    rPin += pHk; wPin += pHk
                  case None =>
                    wPin += headHk
                }
                nextOpt.foreach { case (_, nK, _) =>
                  val nHk = keyHex(nK)
                  rPin += nHk; wPin += nHk
                }
                checkAndRecord(Set.empty, Set.empty, rPin.toSet, wPin.toSet, Set.empty, Set.empty).left.foreach(err => return Left(err))

                // Authenticate parent lookups in both effective and working views
                effLookupsPin += (k03 -> Some(ee.encode))
                wrkLookupsPin += (k03 -> Some(ew.encode))
                wrkLookupsPin += (k02 -> reg02W.get(hk02).map(_._2.encode))
                wrkLookupsPin += (headK -> head02W.get(headHk).map(x => encodeOpt32(Some(x._2))))
                reg02W.get(hk02).foreach { case (_, curPin) =>
                  val curCK = physicalKey(logicalKey03(curPin.commitC32))
                  wrkLookupsPin += (curCK -> reg03W.get(keyHex(curCK)).map(_._2.encode))
                }
                prevOpt.foreach { case (_, pK, pE) => wrkLookupsPin += (pK -> Some(pE.encode)) }
                nextOpt.foreach { case (_, nK, nE) => wrkLookupsPin += (nK -> Some(nE.encode)) }

                val opPinMuts = mutable.ArrayBuffer.empty[AvlMutation]
                pinEntryOpt.foreach(e => next02W.update(hk02, (k02, e)))
                pinWriteOpt.foreach(opPinMuts += _)

                prevOpt match {
                  case Some((_, pK, pE)) =>
                    val pHk = keyHex(pK)
                    val upPrev = pE.copy(bindingOpt = pE.bindingOpt.map(_.copy(nextC32Opt = Some(commitC32.clone()))))
                    next03W.update(pHk, (pK, upPrev))
                    opPinMuts += AvlUpdate(pK, upPrev.encode)
                  case None =>
                    val hadHead = head02W.contains(headHk)
                    nextHead02W.update(headHk, (headK, commitC32.clone()))
                    opPinMuts += (if (hadHead) AvlUpdate(headK, encodeOpt32(Some(commitC32))) else AvlInsert(headK, encodeOpt32(Some(commitC32))))
                }
                nextOpt.foreach { case (_, nK, nE) =>
                  val nHk = keyHex(nK)
                  val upNext = nE.copy(bindingOpt = nE.bindingOpt.map(_.copy(prevC32Opt = Some(commitC32.clone()))))
                  next03W.update(nHk, (nK, upNext))
                  opPinMuts += AvlUpdate(nK, upNext.encode)
                }
                val opened = ew.copy(bindingOpt = Some(OpenedBinding(branchId, destSpecHash32.clone(), prevOpt.map(_._1.clone()), nextOpt.map(_._1.clone()))))
                next03W.update(hk03, (k03, opened))
                opPinMuts += AvlUpdate(k03, opened.encode)
                appendTransitionMutations(Seq.empty, opPinMuts.toSeq, Seq.empty)
              case _ =>
                return Left("Pin02 requires an unopened LIVE 0x03 entry in both effective and working views")
            }

          case PinReplace02Op(branchId32) =>
            if (manifest.pqBreakGlassState != StateArmedEnforcing) return Left("Pin-Replace requires state 2")
            if (branchId32.length != 32) return Left("Invalid branchId length")
            val k02 = physicalKey(logicalKey02(branchId32))
            val hk02 = keyHex(k02)
            val headK = physicalKey(logicalKey02Head(branchId32))
            val headHk = keyHex(headK)
            reg02W.get(hk02) match {
              case None => return Left("No 0x02 pin exists for branch")
              case Some((_, curPin)) =>
                val curCK = physicalKey(logicalKey03(curPin.commitC32))
                val curCHk = keyHex(curCK)
                val curCEntryOpt = reg03W.get(curCHk).map(_._2)
                if (!curCEntryOpt.exists(_.status == StatusRevoked)) {
                  return Left("Pin-Replace requires current pinned C to be REVOKED in parent working view")
                }
                head02W.get(headHk) match {
                  case None => return Left("No surviving LIVE candidate in branch head index; use Pin-Clear")
                  case Some((_, headC)) =>
                    val headCK = physicalKey(logicalKey03(headC))
                    val headCHk = keyHex(headCK)
                    val effOpt = reg03E.get(headCHk).map(_._2)
                    val wrkOpt = reg03W.get(headCHk).map(_._2)
                    if (!effOpt.exists(_.status == StatusLive) || !wrkOpt.exists(e => e.status == StatusLive && e.bindingOpt.isDefined)) {
                      return Left("Replacement head C must be LIVE in both effective and working views")
                    }
                    checkAndRecord(Set.empty, Set.empty, Set(hk02, curCHk, headHk, headCHk), Set(hk02), Set.empty, Set.empty)
                      .left.foreach(err => return Left(err))
                    effLookupsPin += (headCK -> effOpt.map(_.encode))
                    wrkLookupsPin += (k02 -> Some(curPin.encode))
                    wrkLookupsPin += (curCK -> curCEntryOpt.map(_.encode))
                    wrkLookupsPin += (headK -> Some(encodeOpt32(Some(headC))))
                    wrkLookupsPin += (headCK -> wrkOpt.map(_.encode))
                    val headEntry = wrkOpt.get
                    val updated = Entry02(headEntry.commitHeight, headC.clone(), headEntry.bindingOpt.get.destSpecHash32.clone())
                    next02W.update(hk02, (k02, updated))
                    appendTransitionMutations(Seq.empty, Seq(AvlUpdate(k02, updated.encode)), Seq.empty)
                }
            }

          case PinClear02Op(branchId32) =>
            if (manifest.pqBreakGlassState != StateArmedEnforcing) return Left("Pin-Clear requires state 2")
            if (branchId32.length != 32) return Left("Invalid branchId length")
            val k02 = physicalKey(logicalKey02(branchId32))
            val hk02 = keyHex(k02)
            val headK = physicalKey(logicalKey02Head(branchId32))
            val headHk = keyHex(headK)
            reg02W.get(hk02) match {
              case None => return Left("No 0x02 pin exists for branch")
              case Some((_, curPin)) =>
                val curCK = physicalKey(logicalKey03(curPin.commitC32))
                val curCHk = keyHex(curCK)
                val curCEntryOpt = reg03W.get(curCHk).map(_._2)
                if (!curCEntryOpt.exists(_.status == StatusRevoked)) {
                  return Left("Pin-Clear requires current pinned C to be REVOKED in parent working view")
                }
                if (head02W.contains(headHk)) {
                  return Left("Pin-Clear requires an empty candidate head index; use Pin-Replace")
                }
                checkAndRecord(Set.empty, Set.empty, Set(hk02, curCHk, headHk), Set(hk02), Set.empty, Set.empty)
                  .left.foreach(err => return Left(err))
                wrkLookupsPin += (k02 -> Some(curPin.encode))
                wrkLookupsPin += (curCK -> curCEntryOpt.map(_.encode))
                wrkLookupsPin += (headK -> None)
                next02W.remove(hk02)
                appendTransitionMutations(Seq.empty, Seq(AvlRemove(k02)), Seq.empty)
            }
        }
      }

      // --- Step 3: Enforce <= 64 physical writes cap & atomically verify all 6 AVL+ proofs ---
      val totalWrites = muts01.size + mutsPin.size + mutsMiner.size
      if (totalWrites > MaxPhysicalWritesPerBlock) {
        return Left(s"Block exceeded Rev 5 physical write limit: $totalWrites > $MaxPhysicalWritesPerBlock")
      }

      val vec01 = muts01.toVector
      val vecPin = mutsPin.toVector
      val vecMiner = mutsMiner.toVector

      def failAtomically(err: String): Either[String, BlockCommitResult] = {
        restoreLiveProvers()
        Left(err)
      }

      val effLookups01Sorted = sortDistinctLookups(effLookups01.toVector)
      val effLookupsPinSorted = sortDistinctLookups(effLookupsPin.toVector)
      val effLookupsMinerSorted = sortDistinctLookups(effLookupsMiner.toVector)
      val wrkLookups01Sorted = sortDistinctLookups(wrkLookups01.toVector)
      val wrkLookupsPinSorted = sortDistinctLookups(wrkLookupsPin.toVector)
      val wrkLookupsMinerSorted = sortDistinctLookups(wrkLookupsMiner.toVector)

      val effProof01Opt = applyAndVerifyEffectiveLookups(prover01E, manifest.reg01Effective, effLookups01Sorted).fold(err => return failAtomically(err), identity)
      val effProofPinOpt = applyAndVerifyEffectiveLookups(proverPinE, manifest.regPinEffective, effLookupsPinSorted).fold(err => return failAtomically(err), identity)
      val effProofMinerOpt = applyAndVerifyEffectiveLookups(proverMinerE, manifest.regMinerEffective, effLookupsMinerSorted).fold(err => return failAtomically(err), identity)

      val (w01, proof01Opt) = applyAndVerifyWorkingTransition(prover01, manifest.reg01Working, wrkLookups01Sorted, vec01).fold(err => return failAtomically(err), identity)
      val (wPin, proofPinOpt) = applyAndVerifyWorkingTransition(proverPin, manifest.regPinWorking, wrkLookupsPinSorted, vecPin).fold(err => return failAtomically(err), identity)
      val (wMiner, proofMinerOpt) = applyAndVerifyWorkingTransition(proverMiner, manifest.regMinerWorking, wrkLookupsMinerSorted, vecMiner, injectMinerDigestMismatchForTest).fold(err => return failAtomically(err), identity)

      // --- Step 4: Build candidate manifest & enforce Rev 5 Section 3.2 Extension byte budgets atomically ---
      val isCheckpoint = ((h + 1 - hShip) % CheckpointSpacing) == 0
      val (e01, ePin, eMiner, ckptH) =
        if (isCheckpoint) {
          (w01.clone(), wPin.clone(), wMiner.clone(), h)
        } else {
          (manifest.reg01Effective.clone(), manifest.regPinEffective.clone(), manifest.regMinerEffective.clone(), manifest.lastCheckpointHeight)
        }

      val candidateManifest = Manifest(
        height = h,
        pqBreakGlassState = nextState,
        ballotEpochStart = nextEpochStart,
        armVotesInEpoch = nextArmVotes,
        h0 = nextH0,
        hCutoff = nextHCutoff,
        hArm = nextHArm,
        disarmRoundStart = nextDisarmStart,
        disarmVotes = nextDisarmVotes,
        disarmAt = nextDisarmAt,
        lastCheckpointHeight = ckptH,
        reg01Effective = e01,
        regPinEffective = ePin,
        regMinerEffective = eMiner,
        reg01Working = w01,
        regPinWorking = wPin,
        regMinerWorking = wMiner
      )

      val manifestByteLen = candidateManifest.encode.length
      val rawProofBytes =
        effProof01Opt.map(_.length).getOrElse(0) +
        proof01Opt.map(_.length).getOrElse(0) +
        effProofPinOpt.map(_.length).getOrElse(0) +
        proofPinOpt.map(_.length).getOrElse(0) +
        effProofMinerOpt.map(_.length).getOrElse(0) +
        proofMinerOpt.map(_.length).getOrElse(0)
      val proofStreamBytes = 24 + rawProofBytes // 6 x 4-byte B(x) length prefixes + 6 proof payloads
      val ballotFieldCount = if (ballot.armVote || ballot.disarmExtensionSignal) 1 else 0
      val ballotFieldBytes = ballotFieldCount * 4
      val fragmentCount = extensionFragmentCount(manifestByteLen) + extensionFragmentCount(proofStreamBytes)
      val layer1FieldBytes = framedExtensionBytes(manifestByteLen) + framedExtensionBytes(proofStreamBytes) + ballotFieldBytes
      // Ergo v6.0.8 ExtensionSerializer: 32-byte headerId + VLQ(totalFields) + all field entries
      val totalFieldCountLong = fragmentCount.toLong + ballotFieldCount.toLong + externalFieldCount.toLong
      val extensionHeaderOverheadLong = ExtensionHeaderIdBytes.toLong + vlqUIntBytes(totalFieldCountLong).toLong
      val completeExtensionBytesLong = extensionHeaderOverheadLong + layer1FieldBytes.toLong + externalExtensionBytes.toLong

      if (layer1FieldBytes > Layer1ExtensionCapBytes) {
        return failAtomically(
          s"Block exceeded Rev 5 Layer 1 Extension cap: $layer1FieldBytes B > $Layer1ExtensionCapBytes B " +
            s"(manifest=$manifestByteLen B, rawProofs=$rawProofBytes B, ballot=$ballotFieldBytes B)"
        )
      }
      if (completeExtensionBytesLong > CompleteExtensionCapBytes.toLong) {
        return failAtomically(
          s"Block exceeded legacy complete Extension cap: $completeExtensionBytesLong B > $CompleteExtensionCapBytes B " +
            s"(headerAndCount=$extensionHeaderOverheadLong B, layer1=$layer1FieldBytes B, external=$externalExtensionBytes B, totalFields=$totalFieldCountLong)"
        )
      }
      val completeExtensionBytes = completeExtensionBytesLong.toInt

      val extCap = ExtensionCapacity(
        physicalWrites = totalWrites,
        mandatoryWrites = orderedRentOps.size,
        effectiveLookupCount = effLookups01Sorted.size + effLookupsPinSorted.size + effLookupsMinerSorted.size,
        workingLookupCount = wrkLookups01Sorted.size + wrkLookupsPinSorted.size + wrkLookupsMinerSorted.size,
        manifestBytes = manifestByteLen,
        rawProofBytes = rawProofBytes,
        fragmentCount = fragmentCount,
        layer1FieldBytes = layer1FieldBytes,
        completeExtensionBytes = completeExtensionBytes
      )

      // --- Step 5: Commit validated state, checkpoint effective provers, and publish manifest ---
      reg01W = next01W.toMap
      reg03W = next03W.toMap
      reg02W = next02W.toMap
      head02W = nextHead02W.toMap
      reg04W = next04W.toMap
      reg05W = next05W.toMap
      legacyRoundStart = nextLegacyRoundStart
      legacyHeaderVotes = nextLegacyHeaderVotes
      legacyEpochVoteActive = nextLegacyEpochVoteActive
      legacyScheduledActivation = nextLegacyScheduledAct
      earliestNextLegacyRound = nextEarliestLegacyRound

      if (totalWrites > 0) {
        avlLog = avlLog :+ (h -> BlockAvlDelta(vec01, vecPin, vecMiner))
      }

      if (isCheckpoint) {
        val prevCkpt = manifest.lastCheckpointHeight
        if (avlLog.exists(_._1 > prevCkpt)) {
          val (ep01, epPin, epMiner) = rebuildProversUpTo(h)
          prover01E = ep01
          proverPinE = epPin
          proverMinerE = epMiner
        }
        reg01E = reg01W
        reg03E = reg03W
        reg02E = reg02W
        head02E = head02W
        reg04E = reg04W
        reg05E = reg05W
      }

      manifest = candidateManifest
      if (recordSnapshot) history = history.updated(h, takeSnapshot())
      Right(BlockCommitResult(
        manifest.defensiveCopy,
        proof01Opt.map(_.clone()),
        proofPinOpt.map(_.clone()),
        proofMinerOpt.map(_.clone()),
        totalWrites,
        effProof01Opt.map(_.clone()),
        effProofPinOpt.map(_.clone()),
        effProofMinerOpt.map(_.clone()),
        extCap
      ))
    }

    // --- Read-only Inspection Helpers (defensively copied) ---

    def effectivePin02(branchId32: Array[Byte]): Option[Entry02] =
      reg02E.get(keyHex(physicalKey(logicalKey02(branchId32)))).map(x => copyEntry02(x._2))

    def workingPin02(branchId32: Array[Byte]): Option[Entry02] =
      reg02W.get(keyHex(physicalKey(logicalKey02(branchId32)))).map(x => copyEntry02(x._2))

    def workingCandidateHead02(branchId32: Array[Byte]): Option[Array[Byte]] =
      head02W.get(keyHex(physicalKey(logicalKey02Head(branchId32)))).map(_._2.clone())

    def workingEntry03(commitC32: Array[Byte]): Option[Entry03] =
      reg03W.get(keyHex(physicalKey(logicalKey03(commitC32)))).map(x => copyEntry03(x._2))

    def effectiveEntry04(pk33: Array[Byte]): Option[Entry04] =
      reg04E.get(keyHex(physicalKey(logicalKey04(pk33)))).map(x => copyEntry04(x._2))

    /** Check whether a P2PK public key has a timely effective 0x01 entry (enrollHeight <= H_cutoff). */
    def effectiveTimely01(pk33: Array[Byte]): Option[Entry01] = {
      val hk = keyHex(physicalKey(logicalKey01(pk33)))
      for {
        hCut <- manifest.hCutoff
        (_, e) <- reg01E.get(hk)
        if e.enrollHeight <= hCut
      } yield copyEntry01(e)
    }

    /** Check whether a miner reward box qualifies for 0x04 spend (effective binding, forward-only height, checkpoint covered, unmarked). */
    def isMiner04SpendEligible(pk33: Array[Byte], rewardBoxId32: Array[Byte], rewardCreationHeight: Int): Boolean = {
      val hk04 = keyHex(physicalKey(logicalKey04(pk33)))
      val hk05 = keyHex(physicalKey(logicalKey05(rewardBoxId32)))
      reg04E.get(hk04) match {
        case Some((_, e)) =>
          rewardCreationHeight >= e.bindHeight &&
          rewardCreationHeight <= manifest.lastCheckpointHeight &&
          !reg05E.contains(hk05)
        case None => false
      }
    }
  }
}
