package ergo.quantum

import org.scalatest.funsuite.AnyFunSuite
import scorex.crypto.hash.Blake2b256
import sigma.data.CGroupElement
import sigmastate.crypto.DLogProtocol.DLogProverInput

import java.io.{OutputStream, PrintStream}
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.util.Arrays

/**
  * Bounded governance comparison model (`P6`) and two-history product state machine for Layer 1
  * Dormant Break-Glass (Rev 5, `docs/DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md`).
  *
  * Part 1 is a pure, test-only transition function `step(g, ballot, op)` comparing five arming
  * policies under the Rev 5 manifest timing convention: block `h` validates against the parent
  * state `g` (whose `height == h - 1`), and the accepted block's state governs `h + 1`.
  *   - `A`  Rev 5 baseline: `513/1,024` arm, `128`-block settlement, `Permanent`, `29,492/32,768`
  *          disarm activating at `s + 65,536`.
  *   - `B`  Symmetric supermajority comparison: `768/1,024` arm, `128`-block settlement,
  *          `Permanent`, `12,288/16,384` disarm effective at `s + 16,384`.
  *   - `C1` Uncapped renewable provisional lease: `615/1,024` arm, settlement inside the first
  *          `10,240`-block lease `[L, E - 1]`, `Provisional` from `L + 128` with Lane 2 disabled,
  *          renewals (`>= 615/1,024`) in the final lease epoch `[E - 1,024, E - 1]`, and a separate
  *          `>= 768/1,024` permanent confirmation in any complete aligned provisional epoch
  *          (the incomplete first epoch `[L, L + 1,023]` is excluded). Confirmation takes priority
  *          over renewal, including at `E - 1`.
  *   - `C2` Same as `C1`, hard-capped at `3` cumulative leases, a `1,024`-block `Cooldown` after
  *          expiry or cap exhaustion, `leasesUsed` never reset, and a monotonic
  *          `incidentCutoff = min(oldCutoff, max(0, h0 - 1,024))`.
  *   - `C3` Cooldown-replenishing bounded lease: `615/1,024` arm or renew, at most `B = 3` leases of
  *          `L = 10,240` blocks per episode, a `C = 30,720`-block `Cooldown` after ANY unconfirmed
  *          expiry (early expiry included), and a `768/1,024` permanent override that is valid in
  *          `Dormant` (through a `128`-block settlement), in `Provisional` (complete epochs only) and
  *          in `Cooldown` (immediately at the end of the voting epoch). `Cooldown -> Dormant` restores
  *          `leasesUsed = 0` and `incidentCutoff = None`, so a false alarm never permanently excludes
  *          later enrollments, while the cutoff never advances inside one episode.
  * Model choices that the comparison does not decide are explicit: `C1`/`C2`/`C3` reuse the Rev 5
  * disarm parameters once `Permanent`, `A`/`B` clear the cutoff on disarm (Rev 5 manifest
  * semantics), and the Rev 5 legacy header-vote coupling and cleanup spacing are not modeled here
  * (they remain covered by `Layer1BreakGlassModelSpec`).
  *
  * Part 2 drives the real six-tree `Layer1BreakGlassModel.ChainState` alongside an immutable
  * `IrreversibleWalletJournal` and checks byte-exact rollback/replay and wallet monotonicity across
  * every rollback depth `1..20` at ancestors `2047` and `3342`, rejected blocks and crash points.
  * The journal is persisted as an append-only log of atomic framed records (`WalletJournalCodec`)
  * and is rebuilt from the persisted bytes at every crash boundary; a truncated or corrupted record
  * fails closed. Every presentation of an opening witness to `ChainState` (including a rejected
  * block) is preceded by a durable reservation of its branch. The invariant holds on both paths: the
  * product chain and the independent reference oracle each keep their own durable reservation
  * history, and both reach `ChainState` only through the same reservation-checking presentation gate.
  */
object Layer1GovernanceAndHistorySpec {
  import Layer1BreakGlassModel._

  final val HShip: Int = 2048
  final val GovEpoch: Int = 1024
  final val GovSettleK: Int = 128
  final val LeaseBlocks: Int = 10240
  final val CooldownBlocks: Int = 1024
  final val RenewThreshold: Int = 615
  final val ConfirmThreshold: Int = 768
  final val C3CooldownBlocks: Int = 30 * GovEpoch

  sealed abstract class Policy(
      val name: String,
      val armThreshold: Int,
      val provisional: Boolean,
      val leaseCap: Option[Int],
      val disarmRoundBlocks: Int,
      val disarmThreshold: Int,
      val disarmActivationOffset: Int,
      val cooldownBlocks: Int = CooldownBlocks,
      /** Lease budget and incident cutoff are per episode and replenish when Cooldown ends (C3). */
      val episodic: Boolean = false
  )
  object Policy {
    case object A  extends Policy("A", 513, provisional = false, None, 32768, 29492, 65536)
    case object B  extends Policy("B", 768, provisional = false, None, 16384, 12288, 16384)
    case object C1 extends Policy("C1", 615, provisional = true, None, 32768, 29492, 65536)
    case object C2 extends Policy("C2", 615, provisional = true, Some(3), 32768, 29492, 65536)
    case object C3 extends Policy("C3", 615, provisional = true, Some(3), 32768, 29492, 65536, C3CooldownBlocks, episodic = true)
    /** Four-policy subset used by exhaustive 0..1,024 arm-tally tests; C3 is verified by dedicated boundary and cycle tests (P6-6, P6-11..P6-15). */
    val all: Seq[Policy] = Seq(A, B, C1, C2)
  }

  sealed trait Phase
  object Phase {
    case object Dormant     extends Phase
    case object Settling    extends Phase
    case object Provisional extends Phase
    case object Permanent   extends Phase
    case object Cooldown    extends Phase
  }
  import Phase._

  /** Governance state after accepting block `height`; it governs block `height + 1`. */
  final case class Gov(
      policy: Policy,
      height: Int,
      phase: Phase,
      armVotes: Int,
      renewVotes: Int,
      confirmVotes: Int,
      h0: Option[Int],
      leaseStart: Option[Int],
      hArm: Option[Int],
      leaseEnd: Option[Int],
      leasesUsed: Int,
      incidentCutoff: Option[Long],
      cooldownEnd: Option[Int],
      disarmStart: Option[Int],
      disarmVotes: Int,
      disarmAt: Option[Int]
  ) {
    def enforcing: Boolean = phase == Provisional || phase == Permanent
  }
  object Gov {
    def genesis(p: Policy): Gov =
      Gov(p, HShip - 1, Dormant, 0, 0, 0, None, None, None, None, 0, None, None, None, 0, None)
  }

  final case class GovBallot(
      arm: Boolean = false,
      renew: Boolean = false,
      confirm: Boolean = false,
      startDisarm: Boolean = false,
      disarm: Boolean = false
  )

  sealed trait GovOp
  case object NoOp extends GovOp
  final case class Reg(op: RegistryOp) extends GovOp
  /** Test-only stand-in for any Lane 2 spend that releases opened secret material. */
  case object Lane2SecretSweep extends GovOp

  def alignedStart(h: Int): Int = HShip + ((h - HShip) / GovEpoch) * GovEpoch

  def step(g: Gov, ballot: GovBallot, op: GovOp): Either[String, Gov] = {
    val h = g.height + 1
    val p = g.policy
    val e = alignedStart(h)
    val epochFirst = h == e
    val epochEnd = h == e + GovEpoch - 1

    // --- Operation gate against the parent state (blanket Lane 2 gate outside Permanent) ---
    op match {
      case NoOp =>
      case Lane2SecretSweep =>
        if (g.phase != Permanent) return Left(s"Lane 2 secret sweep rejected in ${g.phase} at $h")
      case Reg(_: Pin02Op) | Reg(_: PinReplace02Op) | Reg(_: PinClear02Op) =>
        if (g.phase != Permanent) return Left(s"Lane 2 pin operation rejected in ${g.phase} at $h")
      case Reg(_: Commit03Op) | Reg(_: Revoke03Op) =>
      case Reg(other) =>
        return Left(s"Operation outside the governance comparison scope: ${other.getClass.getSimpleName}")
    }

    // --- Ballot validation against the parent state ---
    if (ballot.arm) {
      if (g.phase != Dormant) return Left(s"Arm ballot rejected in ${g.phase} at $h")
      if (p.leaseCap.exists(g.leasesUsed >= _)) return Left(s"Arm ballot rejected: ${p.name} lease cap exhausted (${g.leasesUsed})")
    }
    if (ballot.renew) {
      val inWindow = g.leaseEnd.exists(end => h >= end - GovEpoch && h <= end - 1)
      if (!p.provisional || g.phase != Provisional || !inWindow) return Left(s"Renewal ballot outside the final lease epoch at $h")
    }
    if (ballot.confirm) {
      val completeEpoch = g.hArm.exists(e >= _)
      val overrideOk = p.episodic && (g.phase == Dormant || g.phase == Cooldown)
      if (!overrideOk && (!p.provisional || g.phase != Provisional || !completeEpoch))
        return Left(s"Confirmation ballot outside a complete provisional epoch at $h")
    }
    if (ballot.startDisarm) {
      if (g.phase != Permanent) return Left(s"Disarm round start rejected in ${g.phase}")
      if (g.disarmStart.isDefined || g.disarmAt.isDefined) return Left("Disarm round already active or scheduled")
      if ((h - HShip) % GovEpoch != 0) return Left(s"Disarm round must start on an aligned epoch boundary, got $h")
    }
    if (ballot.disarm) {
      val active = ballot.startDisarm ||
        (g.phase == Permanent && g.disarmAt.isEmpty && g.disarmStart.exists(s => h <= s + p.disarmRoundBlocks - 1))
      if (!active) return Left(s"Disarm ballot outside an active round at $h")
    }

    // --- Transition for block h ---
    var n = g.copy(height = h)
    if (epochFirst) n = n.copy(armVotes = 0, renewVotes = 0, confirmVotes = 0)

    g.phase match {
      case Dormant =>
        val tally = n.armVotes + (if (ballot.arm) 1 else 0)
        val over = n.confirmVotes + (if (ballot.confirm) 1 else 0)
        n = n.copy(armVotes = tally, confirmVotes = over)
        if (p.episodic && epochEnd && over >= ConfirmThreshold) {
          // C3 permanent override from Dormant: settle, then Permanent (no lease is consumed)
          val h0 = e
          val l = h + 1
          n = n.copy(phase = Settling, h0 = Some(h0), leaseStart = Some(l), hArm = Some(l + GovSettleK), leaseEnd = None,
            incidentCutoff = Some(math.max(0L, h0 - 1024L)))
        } else if (epochEnd && tally >= p.armThreshold) {
          val h0 = e
          val l = h + 1
          val cand = math.max(0L, h0 - 1024L)
          val cutoff = if (p.provisional) g.incidentCutoff.fold(cand)(math.min(_, cand)) else cand
          n = n.copy(
            phase = Settling,
            h0 = Some(h0),
            leaseStart = Some(l),
            hArm = Some(l + GovSettleK),
            leaseEnd = if (p.provisional) Some(l + LeaseBlocks) else None,
            leasesUsed = if (p.provisional) g.leasesUsed + 1 else g.leasesUsed,
            incidentCutoff = Some(cutoff)
          )
        }

      case Settling =>
        if (g.hArm.contains(h + 1)) n = n.copy(phase = if (p.provisional && g.leaseEnd.isDefined) Provisional else Permanent)

      case Provisional =>
        val r = n.renewVotes + (if (ballot.renew) 1 else 0)
        val c = n.confirmVotes + (if (ballot.confirm) 1 else 0)
        n = n.copy(renewVotes = r, confirmVotes = c)
        val end = g.leaseEnd.get
        if (epochEnd && c >= ConfirmThreshold) {
          n = n.copy(phase = Permanent, leaseEnd = None)
        } else if (h == end - 1) {
          if (r >= RenewThreshold && p.leaseCap.forall(g.leasesUsed < _)) {
            n = n.copy(leaseEnd = Some(end + LeaseBlocks), leasesUsed = g.leasesUsed + 1)
          } else if (p.leaseCap.isDefined) {
            n = n.copy(phase = Cooldown, cooldownEnd = Some(end + p.cooldownBlocks), h0 = if (p.episodic) g.h0 else None,
              leaseStart = None, hArm = None, leaseEnd = None)
          } else {
            n = n.copy(phase = Dormant, h0 = None, leaseStart = None, hArm = None, leaseEnd = None)
          }
        }

      case Cooldown =>
        val over = n.confirmVotes + (if (ballot.confirm) 1 else 0)
        n = n.copy(confirmVotes = over)
        if (p.episodic && epochEnd && over >= ConfirmThreshold) {
          // C3 immediate permanent override during Cooldown: the episode's h0 and cutoff were already settled
          n = n.copy(phase = Permanent, cooldownEnd = None)
        } else if (g.cooldownEnd.contains(h + 1)) {
          n = if (p.episodic) n.copy(phase = Dormant, cooldownEnd = None, leasesUsed = 0, incidentCutoff = None, h0 = None)
              else n.copy(phase = Dormant, cooldownEnd = None)
        }

      case Permanent =>
        var ds = g.disarmStart
        var dv = g.disarmVotes
        var da = g.disarmAt
        if (ballot.startDisarm) { ds = Some(h); dv = 0 }
        ds.foreach { s =>
          if (da.isEmpty && h >= s && h <= s + p.disarmRoundBlocks - 1) {
            if (ballot.disarm) dv += 1
            if (h == s + p.disarmRoundBlocks - 1) {
              if (dv >= p.disarmThreshold) da = Some(s + p.disarmActivationOffset)
              else { ds = None; dv = 0 }
            }
          }
        }
        n = n.copy(disarmStart = ds, disarmVotes = dv, disarmAt = da)
        if (da.contains(h + 1)) {
          n = n.copy(
            phase = Dormant, h0 = None, leaseStart = None, hArm = None, leaseEnd = None,
            disarmStart = None, disarmVotes = 0, disarmAt = None,
            incidentCutoff = if (p.provisional && !p.episodic) g.incidentCutoff else None,
            leasesUsed = if (p.episodic) 0 else g.leasesUsed
          )
        }
    }
    Right(n)
  }

  // --- Immutable irreversible wallet journal (write-ahead disclosure ledger) ---

  final case class IrreversibleWalletJournal(
      disclosedBranches: Set[Vector[Byte]],
      disclosedLeaf0Roots: Set[Vector[Byte]],
      pending: Set[Vector[Byte]],
      healthy: Boolean
  ) {
    def validated: IrreversibleWalletJournal = copy(healthy = healthy && pending.subsetOf(disclosedBranches))

    /** Durable reservation BEFORE any witness release: a reserved branch/root is retired forever. */
    def reserve(branch: Vector[Byte], leaf0Root: Vector[Byte]): Either[String, IrreversibleWalletJournal] =
      if (!validated.healthy) Left("journal unhealthy: fail closed")
      else if (disclosedBranches.contains(branch)) Left("branch already reserved or disclosed: fail closed")
      else if (disclosedLeaf0Roots.contains(leaf0Root)) Left("leaf0 root already reserved or disclosed: fail closed")
      else Right(copy(disclosedBranches + branch, disclosedLeaf0Roots + leaf0Root, pending + branch))

    /** Witness release after a durable reservation; the branch stays retired. */
    def releaseWitness(branch: Vector[Byte]): Either[String, IrreversibleWalletJournal] =
      if (!validated.healthy) Left("journal unhealthy: fail closed")
      else if (!pending.contains(branch)) Left("no durable reservation for this branch")
      else Right(copy(pending = pending - branch))
  }
  object IrreversibleWalletJournal {
    val empty: IrreversibleWalletJournal = IrreversibleWalletJournal(Set.empty, Set.empty, Set.empty, healthy = true)
  }

  // --- Durable atomic journal records (write-ahead log of (branchId, leaf0Root) reservations) ---

  sealed trait JournalRecord
  final case class ReserveRecord(branch: Vector[Byte], leaf0Root: Vector[Byte]) extends JournalRecord {
    require(branch.length == 32 && leaf0Root.length == 32, "reservation fields must be 32 B")
  }
  final case class ReleaseRecord(branch: Vector[Byte]) extends JournalRecord {
    require(branch.length == 32, "branch must be 32 B")
  }

  /**
    * One record = `magic "EWJ1" (4 B) || kind (1 B: 0x01 reserve, 0x02 release) || payloadLen (2 B, big endian) ||
    * payload || checksum (first 8 B of blake2b256 over magic..payload)`. Reserve payload = `branchId || leaf0Root`
    * (64 B), release payload = `branchId` (32 B). A journal is the concatenation of records; one append is atomic
    * only once the complete record (checksum included) is persisted, so any truncated, extended or corrupted record
    * makes `decodeJournal` fail closed.
    */
  object WalletJournalCodec {
    val Magic: Array[Byte] = "EWJ1".getBytes(StandardCharsets.US_ASCII)
    val KindReserve: Byte = 0x01
    val KindRelease: Byte = 0x02
    val ChecksumBytes: Int = 8
    private val HeaderBytes = Magic.length + 1 + 2

    private def checksum(b: Array[Byte]): Array[Byte] = Arrays.copyOf(Blake2b256.hash(b), ChecksumBytes)

    def encodeRecord(r: JournalRecord): Array[Byte] = {
      val (kind, payload) = r match {
        case ReserveRecord(b, l) => (KindReserve, (b ++ l).toArray)
        case ReleaseRecord(b)    => (KindRelease, b.toArray)
      }
      val body = Magic ++ Array(kind, (payload.length >>> 8).toByte, payload.length.toByte) ++ payload
      body ++ checksum(body)
    }

    def encodeJournal(records: Seq[JournalRecord]): Array[Byte] = records.map(encodeRecord).foldLeft(Array.emptyByteArray)(_ ++ _)

    def decodeJournal(bytes: Array[Byte]): Either[String, Vector[JournalRecord]] = {
      val out = Vector.newBuilder[JournalRecord]
      var off = 0
      while (off < bytes.length) {
        if (bytes.length - off < HeaderBytes) return Left(s"truncated record header at $off: fail closed")
        if (!Arrays.equals(Arrays.copyOfRange(bytes, off, off + Magic.length), Magic)) return Left(s"bad record magic at $off: fail closed")
        val kind = bytes(off + 4)
        val len = ((bytes(off + 5) & 0xff) << 8) | (bytes(off + 6) & 0xff)
        val expectLen = kind match { case KindReserve => 64; case KindRelease => 32; case _ => -1 }
        if (expectLen < 0) return Left(s"unknown record kind $kind at $off: fail closed")
        if (len != expectLen) return Left(s"bad payload length $len at $off: fail closed")
        val end = off + HeaderBytes + len + ChecksumBytes
        if (end > bytes.length) return Left(s"truncated record at $off: fail closed")
        val body = Arrays.copyOfRange(bytes, off, off + HeaderBytes + len)
        if (!Arrays.equals(Arrays.copyOfRange(bytes, off + HeaderBytes + len, end), checksum(body))) return Left(s"record checksum mismatch at $off: fail closed")
        val payload = Arrays.copyOfRange(body, HeaderBytes, body.length).toVector
        out += (if (kind == KindReserve) ReserveRecord(payload.take(32), payload.drop(32)) else ReleaseRecord(payload))
        off = end
      }
      Right(out.result())
    }

    /** Replays decoded records through the journal rules; any rule violation fails closed. */
    def replay(records: Seq[JournalRecord]): Either[String, IrreversibleWalletJournal] =
      records.foldLeft[Either[String, IrreversibleWalletJournal]](Right(IrreversibleWalletJournal.empty)) {
        case (Right(j), ReserveRecord(b, l)) => j.reserve(b, l)
        case (Right(j), ReleaseRecord(b))    => j.releaseWitness(b)
        case (left, _)                       => left
      }

    def recover(bytes: Array[Byte]): Either[String, IrreversibleWalletJournal] = decodeJournal(bytes).flatMap(replay)
  }

  /**
    * Test-only durable wallet store. Its whole state is the persisted byte log; every operation first rebuilds the
    * journal from those bytes, validates the transition, then appends one complete record (write-ahead) before
    * returning. A crash is modelled by rebuilding a fresh store from a byte snapshot (`fromBytes`).
    */
  final class DurableWallet private (private var log: Array[Byte]) {
    def persisted: Array[Byte] = log.clone()
    def recover: Either[String, IrreversibleWalletJournal] = WalletJournalCodec.recover(log)
    private def append(r: JournalRecord, next: Either[String, IrreversibleWalletJournal]): Either[String, IrreversibleWalletJournal] =
      next.map { j => log = log ++ WalletJournalCodec.encodeRecord(r); j }
    def reserve(branch: Vector[Byte], leaf0Root: Vector[Byte]): Either[String, IrreversibleWalletJournal] =
      append(ReserveRecord(branch, leaf0Root), recover.flatMap(_.reserve(branch, leaf0Root)))
    def releaseWitness(branch: Vector[Byte]): Either[String, IrreversibleWalletJournal] =
      append(ReleaseRecord(branch), recover.flatMap(_.releaseWitness(branch)))
  }
  object DurableWallet {
    def empty: DurableWallet = new DurableWallet(Array.emptyByteArray)
    def fromBytes(bytes: Array[Byte]): DurableWallet = new DurableWallet(bytes.clone())
  }
}

class Layer1GovernanceAndHistorySpec extends AnyFunSuite {
  import Layer1BreakGlassModel._
  import Layer1GovernanceAndHistorySpec._
  import Layer1GovernanceAndHistorySpec.Phase._

  private def ascii(s: String): Array[Byte] = s.getBytes(StandardCharsets.US_ASCII)

  /** scrypto prints a stack trace when a deliberately corrupted proof fails to reconstruct; keep test output readable. */
  private def quietStdErr[T](f: => T): T = {
    val old = System.err
    System.setErr(new PrintStream(OutputStream.nullOutputStream()))
    try f finally System.setErr(old)
  }

  // --- Governance helpers ---

  private def stepOk(g: Gov, b: GovBallot = GovBallot(), op: GovOp = NoOp): Gov =
    step(g, b, op) match {
      case Right(n) => n
      case Left(err) => fail(s"[${g.policy.name}] block ${g.height + 1} unexpectedly rejected: $err")
    }

  /** Apply blocks `g.height + 1 .. to` with a per-height ballot. */
  private def runTo(g: Gov, to: Int)(ballotAt: Int => GovBallot = _ => GovBallot()): Gov = {
    var cur = g
    while (cur.height < to) cur = stepOk(cur, ballotAt(cur.height + 1))
    cur
  }

  /** Arm epoch `[e, e + 1023]` with the first `v` blocks voting yes. */
  private def armEpoch(g: Gov, e: Int, v: Int): Gov = {
    require(g.height == e - 1)
    runTo(g, e + GovEpoch - 1)(h => GovBallot(arm = (h - e) < v))
  }

  test("P6-1. All 0..1024 arm tallies for A/B/C1/C2 with adjacent 512/513, 614/615, 767/768 boundaries") {
    val boundaryHits = scala.collection.mutable.Map.empty[(String, Int), Boolean]
    for (p <- Policy.all) {
      val g0 = Gov.genesis(p)
      // Shared prefix: state after the first k yes-blocks of epoch [2048, 3071]
      val prefixes = new Array[Gov](GovEpoch + 1)
      prefixes(0) = g0
      for (k <- 1 to GovEpoch) prefixes(k) = stepOk(prefixes(k - 1), GovBallot(arm = true))
      for (v <- 0 to GovEpoch) {
        val g = if (v == GovEpoch) prefixes(GovEpoch) else runTo(prefixes(v), 3071)()
        assert(g.height == 3071)
        val armed = g.phase == Settling
        assert(armed == (v >= p.armThreshold), s"[${p.name}] tally $v/1024 armed=$armed")
        if (armed) {
          assert(g.h0.contains(2048) && g.hArm.contains(3200) && g.incidentCutoff.contains(1024L))
          assert(g.leaseEnd == (if (p.provisional) Some(13312) else None))
          assert(g.leasesUsed == (if (p.provisional) 1 else 0))
        } else {
          assert(g.phase == Dormant && g.h0.isEmpty && g.incidentCutoff.isEmpty)
        }
        boundaryHits((p.name, v)) = armed
      }
    }
    // Explicit adjacent boundary checks
    assert(!boundaryHits(("A", 512)) && boundaryHits(("A", 513)))
    assert(!boundaryHits(("B", 767)) && boundaryHits(("B", 768)))
    assert(!boundaryHits(("C1", 614)) && boundaryHits(("C1", 615)))
    assert(!boundaryHits(("C2", 614)) && boundaryHits(("C2", 615)))
    // Cross-policy separation at the 65% band edges
    assert(boundaryHits(("A", 614)) && !boundaryHits(("B", 615)) && !boundaryHits(("B", 767)) && boundaryHits(("C1", 767)))
    assert(boundaryHits.size == 4 * 1025)
    info("arm tallies enumerated: 4 policies x 1,025 tallies = 4,100 outcomes")
  }

  test("P6-2. Exact Rev 5 heights (M[3071] Settling, 3199 still Settling, M[3199] enforces 3200) and A lockstep with the real model") {
    val pinOp = Reg(Pin02Op(new Array[Byte](32), new Array[Byte](32), new Array[Byte](32), new Array[Byte](32)))
    for (p <- Policy.all) {
      val g3070 = runTo(Gov.genesis(p), 3070)(_ => GovBallot(arm = true))
      assert(g3070.phase == Dormant)
      val g3071 = stepOk(g3070, GovBallot(arm = true))
      assert(g3071.phase == Settling, s"[${p.name}] M[3071] must enter Settling")
      val g3198 = runTo(g3071, 3198)()
      assert(g3198.phase == Settling, s"[${p.name}] block 3199 is still validated under Settling")
      assert(step(g3198, GovBallot(), pinOp).isLeft, s"[${p.name}] Lane 2 pin at 3199 must reject")
      assert(!g3198.enforcing)
      val g3199 = stepOk(g3198)
      assert(g3199.enforcing, s"[${p.name}] M[3199] enables enforcement at 3200")
      assert(g3199.phase == (if (p.provisional) Provisional else Permanent))
      assert(step(g3199, GovBallot(), pinOp).isRight == !p.provisional, s"[${p.name}] Lane 2 pin at 3200")
    }

    // Lockstep differential: policy A versus the real Layer1BreakGlassModel manifest for 512 and 513 votes
    for (v <- Seq(512, 513)) {
      val st = new ChainState(hShip = HShip)
      var g = Gov.genesis(Policy.A)
      while (g.height < 3200) {
        val h = g.height + 1
        val vote = h >= 2048 && h <= 3071 && (h - 2048) < v
        g = stepOk(g, GovBallot(arm = vote))
        assert(st.applyBlock(ballot = BlockBallot(armVote = vote), recordSnapshot = false).isRight)
        val m = st.currentManifest
        val realPhase = m.pqBreakGlassState match {
          case StateDormant        => Dormant
          case StateArmedSettling  => Settling
          case StateArmedEnforcing => Permanent
        }
        assert(m.height == g.height && realPhase == g.phase, s"[v=$v] phase mismatch at $h: real=$realPhase model=${g.phase}")
        assert(m.h0 == g.h0 && m.hArm == g.hArm && m.hCutoff.map(_.toLong) == g.incidentCutoff, s"[v=$v] field mismatch at $h")
      }
      assert(g.phase == (if (v >= 513) Permanent else Dormant))
    }
  }

  test("P6-3. C1/C2 renewal and confirmation tallies 0..1024, renewal window [12288, 13311], incomplete first epoch excluded, permanent priority") {
    for (p <- Seq(Policy.C1, Policy.C2)) {
      val g3071 = armEpoch(Gov.genesis(p), 2048, RenewThreshold)
      assert(g3071.leaseStart.contains(3072) && g3071.leaseEnd.contains(13312) && g3071.hArm.contains(3200))

      // Incomplete first provisional epoch [3072, 4095] cannot confirm
      val g3071s = g3071
      assert(step(g3071s, GovBallot(confirm = true), NoOp).isLeft, "confirmation at 3072 (Settling) must reject")
      val g3199 = runTo(g3071, 3199)()
      assert(g3199.phase == Provisional)
      assert(step(g3199, GovBallot(confirm = true), NoOp).isLeft, "confirmation at 3200 (incomplete epoch) must reject")
      val g4094 = runTo(g3199, 4094)()
      assert(step(g4094, GovBallot(confirm = true), NoOp).isLeft, "confirmation at 4095 (incomplete epoch) must reject")
      val g4095 = stepOk(g4094)
      assert(step(g4095, GovBallot(confirm = true), NoOp).isRight, "confirmation at 4096 (first complete epoch) must accept")

      // Confirmation tallies 0..1024 in the first complete epoch [4096, 5119]
      val cPrefix = new Array[Gov](GovEpoch + 1)
      cPrefix(0) = g4095
      for (k <- 1 to GovEpoch) cPrefix(k) = stepOk(cPrefix(k - 1), GovBallot(confirm = true))
      for (v <- 0 to GovEpoch) {
        val g = if (v == GovEpoch) cPrefix(GovEpoch) else runTo(cPrefix(v), 5119)()
        val permanent = g.phase == Permanent
        assert(permanent == (v >= ConfirmThreshold), s"[${p.name}] confirmation tally $v/1024")
        if (!permanent) assert(g.phase == Provisional && g.leaseEnd.contains(13312) && g.leasesUsed == 1)
        if (v == 767) assert(!permanent)
        if (v == 768) assert(permanent)
      }

      // Renewal window [12288, 13311]
      val g12286 = runTo(g4095, 12286)()
      assert(step(g12286, GovBallot(renew = true), NoOp).isLeft, "renewal at 12287 must reject")
      val g12287 = stepOk(g12286)
      assert(step(g12287, GovBallot(renew = true), NoOp).isRight, "renewal at 12288 must accept")
      val g13310 = runTo(g12287, 13310)()
      assert(step(g13310, GovBallot(renew = true), NoOp).isRight, "renewal at 13311 must accept")

      // Renewal tallies 0..1024 in the final lease epoch [12288, 13311]
      val rPrefix = new Array[Gov](GovEpoch + 1)
      rPrefix(0) = g12287
      for (k <- 1 to GovEpoch) rPrefix(k) = stepOk(rPrefix(k - 1), GovBallot(renew = true))
      for (v <- 0 to GovEpoch) {
        val g = if (v == GovEpoch) rPrefix(GovEpoch) else runTo(rPrefix(v), 13311)()
        val renewed = g.phase == Provisional && g.leaseEnd.contains(23552)
        assert(renewed == (v >= RenewThreshold), s"[${p.name}] renewal tally $v/1024")
        if (renewed) assert(g.leasesUsed == 2)
        else if (p == Policy.C1) assert(g.phase == Dormant && g.leaseEnd.isEmpty)
        else assert(g.phase == Cooldown && g.cooldownEnd.contains(14336) && g.leasesUsed == 1)
        if (v == 614) assert(!renewed)
        if (v == 615) assert(renewed)
      }

      // After renewal, the next window is [22528, 23551]
      val renewed = rPrefix(GovEpoch)
      assert(step(renewed, GovBallot(renew = true), NoOp).isLeft, "renewal at 13312 must reject after renewal")
      val g22526 = runTo(renewed, 22526)()
      assert(step(g22526, GovBallot(renew = true), NoOp).isLeft, "renewal at 22527 must reject")
      assert(step(stepOk(g22526), GovBallot(renew = true), NoOp).isRight, "renewal at 22528 must accept")

      // Expiry heights 13312, 23552, 33792 for leases renewed by 1,024/1,024 votes (C2 cap 3)
      var g = g12287
      val expiries = scala.collection.mutable.ArrayBuffer.empty[Int]
      var prevEnd = g.leaseEnd
      while (g.height < 33792) {
        val h = g.height + 1
        val inWindow = g.leaseEnd.exists(end => h >= end - GovEpoch && h <= end - 1)
        g = stepOk(g, GovBallot(renew = inWindow))
        if (g.leaseEnd != prevEnd) { prevEnd.foreach(expiries += _); prevEnd = g.leaseEnd }
      }
      assert(expiries.toSeq == Seq(13312, 23552, 33792), s"[${p.name}] lease expiry heights $expiries")
      if (p == Policy.C2) assert(g.phase == Cooldown && g.leasesUsed == 3)
      else assert(g.phase == Provisional && g.leaseEnd.contains(44032) && g.leasesUsed == 4)

      // Permanent confirmation takes priority over renewal in the final lease epoch (decided at E - 1 = 13311)
      val both = runTo(g12287, 13311)(_ => GovBallot(renew = true, confirm = true))
      assert(both.phase == Permanent && both.leaseEnd.isEmpty && both.leasesUsed == 1)
      val renewOnly = runTo(g12287, 13311)(_ => GovBallot(renew = true))
      assert(renewOnly.phase == Provisional && renewOnly.leaseEnd.contains(23552) && renewOnly.leasesUsed == 2)
      assert(renewOnly.incidentCutoff == g12287.incidentCutoff, "renewal must preserve incidentCutoff")
    }
  }

  test("P6-4. A 29,491/29,492 disarm activating at s + 65,536 and B 12,287/12,288 disarm effective at s + 16,384") {
    val s = 4096
    for ((p, below, at) <- Seq((Policy.A, 29491, 29492), (Policy.B, 12287, 12288))) {
      val armed = runTo(armEpoch(Gov.genesis(p), 2048, GovEpoch), s - 1)()
      assert(armed.phase == Permanent)
      assert(step(armed, GovBallot(startDisarm = true), NoOp).isRight)
      assert(step(stepOk(armed), GovBallot(startDisarm = true), NoOp).isLeft, "unaligned disarm start must reject")
      val roundEnd = s + p.disarmRoundBlocks - 1
      for (v <- Seq(below, at)) {
        val g = runTo(armed, roundEnd)(h => GovBallot(startDisarm = h == s, disarm = (h - s) < v))
        if (v == below) {
          assert(g.phase == Permanent && g.disarmAt.isEmpty && g.disarmStart.isEmpty, s"[${p.name}] $v votes must not disarm")
        } else if (p == Policy.A) {
          assert(g.phase == Permanent && g.disarmAt.contains(s + 65536))
          assert(step(g, GovBallot(disarm = true), NoOp).isLeft, "disarm ballot after the round must reject")
          val before = runTo(g, s + 65536 - 2)()
          assert(before.phase == Permanent, "M[s + 65,534] still governs s + 65,535 as Permanent")
          val after = stepOk(before)
          assert(after.height == s + 65536 - 1 && after.phase == Dormant, "M[s + 65,535] disarms height s + 65,536")
          assert(after.incidentCutoff.isEmpty && after.h0.isEmpty)
        } else {
          assert(g.height == s + 16384 - 1 && g.phase == Dormant, "B disarm is effective at s + 16,384")
        }
      }
    }
  }

  test("P6-5. 65% coalition witness: C1 sustains 10 leases without 768/1024; C2 expires into Cooldown at 33,792 even with 767 renewals") {
    val votes = (0 until 10).map(i => ((i + 1) * 1024 * 13) / 20 - (i * 1024 * 13) / 20)
    assert(votes.sum == 6656)
    assert(votes.forall(v => v >= RenewThreshold && v < ConfirmThreshold), s"witness bounds: $votes")
    assert(votes.toSet == Set(665, 666))

    def leaseEndOf(i: Int): Int = 3072 + LeaseBlocks * i // E_i for lease i (1-based)
    def coalitionBallot(g: Gov, h: Int): GovBallot = {
      if (h <= 3071) GovBallot(arm = (h - 2048) < votes(0))
      else {
        val i = (h - 3072) / LeaseBlocks + 1 // current lease index
        val windowStart = leaseEndOf(i) - GovEpoch
        val inWindow = g.phase == Provisional && i <= 9 && h >= windowStart && g.leaseEnd.contains(leaseEndOf(i))
        val v = if (i <= 9) votes(i) else 0
        if (inWindow && (h - windowStart) < v) GovBallot(renew = true, confirm = true) else GovBallot()
      }
    }

    // A arms, B never arms with 665/666 votes
    assert(armEpoch(Gov.genesis(Policy.A), 2048, votes(0)).phase == Settling)
    assert(armEpoch(Gov.genesis(Policy.B), 2048, votes(0)).phase == Dormant)

    // C1: 10 consecutive provisional leases [3072, 105471] without ever reaching 768/1024
    val finalEnd = leaseEndOf(10)
    assert(finalEnd == 105472)
    var g = Gov.genesis(Policy.C1)
    var provisionalHeights = 0
    while (g.height < finalEnd - 1) {
      val h = g.height + 1
      g = stepOk(g, coalitionBallot(g, h))
      if (g.height >= 3199 && g.height <= finalEnd - 2) {
        assert(g.phase == Provisional, s"C1 must stay Provisional governing ${g.height + 1}")
        provisionalHeights += 1
      }
    }
    assert(g.height == finalEnd - 1 && g.phase == Dormant, "C1 expires at 105,472 after the 10th lease")
    assert(g.leasesUsed == 10 && g.incidentCutoff.contains(1024L))
    assert(provisionalHeights == finalEnd - 3200)

    // C2: the same coalition renews twice, then the cap forces Cooldown at 33,792
    var c2 = Gov.genesis(Policy.C2)
    while (c2.height < 32767) c2 = stepOk(c2, coalitionBallot(c2, c2.height + 1))
    assert(c2.phase == Provisional && c2.leasesUsed == 3 && c2.leaseEnd.contains(33792))
    val c2Witness = runTo(c2, 33791)(h => coalitionBallot(c2, h))
    assert(c2Witness.phase == Cooldown && c2Witness.cooldownEnd.contains(34816))

    val c2Renew767 = runTo(c2, 33790)(h => GovBallot(renew = (h - 32768) < 767))
    assert(c2Renew767.renewVotes == 767 && c2Renew767.phase == Provisional)
    val c2Expired = stepOk(c2Renew767)
    assert(c2Expired.height == 33791 && c2Expired.phase == Cooldown, "C2 expires into Cooldown at 33,792 even with 767 renewal votes")
    assert(runTo(c2, 33791)(_ => GovBallot(renew = true)).phase == Cooldown, "C2 cap holds even with 1,024 renewal votes")
    assert(c2Expired.leasesUsed == 3 && c2Expired.incidentCutoff.contains(1024L))
    assert(step(c2Expired, GovBallot(arm = true), NoOp).isLeft, "arm ballot rejected during Cooldown")
    val c2Dormant = runTo(c2Expired, 34815)()
    assert(c2Dormant.phase == Dormant && c2Dormant.leasesUsed == 3)
    assert(step(c2Dormant, GovBallot(arm = true), NoOp).isLeft, "arm ballot rejected once the C2 cap is exhausted")

    // Positive control: 768 confirmation votes in [32768, 33791] makes M[33791] Permanent; 767 does not
    val c2Confirm = runTo(c2, 33791)(h => GovBallot(confirm = (h - 32768) < 768))
    assert(c2Confirm.phase == Permanent && c2Confirm.leaseEnd.isEmpty, "768 confirmation votes at 33,791 transition to Permanent")
    assert(runTo(c2, 33791)(h => GovBallot(confirm = (h - 32768) < 767)).phase == Cooldown)

    // C2 lease budget arithmetic
    assert(3 * LeaseBlocks == 30720 && 33792 - 3072 == 30720)
    assert(33792 - 3200 == 30592)
    assert(f"${30720 * 2.0 / 1440.0}%.2f" == "42.67" && f"${30592 * 2.0 / 1440.0}%.2f" == "42.49")
  }

  test("P6-6. Reachable-phase blanket Lane 2 gate rejects Pin02/PinReplace02/PinClear02 and secret sweep across C1/C2/C3, preserves blinded Commit03 and Revoke03") {
    val z = new Array[Byte](32)
    val pin = Reg(Pin02Op(z, z, z, z))
    val rep = Reg(PinReplace02Op(z))
    val clr = Reg(PinClear02Op(z))
    val commit = Reg(Commit03Op(z, Array(0.toByte), z))
    val revoke = Reg(Revoke03Op(z, z))
    def assertGated(g: Gov, label: String): Unit = {
      for (op <- Seq(pin, rep, clr, Lane2SecretSweep)) assert(step(g, GovBallot(), op).isLeft, s"[${g.policy.name}] $label $op")
      for (op <- Seq(commit, revoke)) assert(step(g, GovBallot(), op).isRight, s"[${g.policy.name}] $label $op")
    }
    def assertOpen(g: Gov, label: String): Unit = {
      for (op <- Seq(pin, rep, clr, Lane2SecretSweep, commit, revoke)) assert(step(g, GovBallot(), op).isRight, s"[${g.policy.name}] $label $op")
    }
    for (p <- Seq(Policy.C1, Policy.C2, Policy.C3)) {
      // Dormant rejects Lane 2 pins/sweeps; Commit03/Revoke03 stay available
      val dormant = Gov.genesis(p)
      assertGated(dormant, "Dormant")

      val armed = armEpoch(dormant, 2048, GovEpoch)
      assert(armed.phase == Settling)
      assertGated(armed, "Settling entry")
      val settling = runTo(armed, 3198)()
      assert(settling.phase == Settling)
      assertGated(settling, "Settling end")

      val prov = runTo(armed, 4095)()
      var checked = 0
      var g = stepOk(settling)
      while (g.height < 13311) {
        assert(g.phase == Provisional)
        if ((g.height + 1) % 97 == 0 || g.height + 1 == 3200 || g.height + 1 == 13311) {
          assertGated(g, s"Provisional at ${g.height + 1}")
          checked += 1
        }
        g = stepOk(g)
      }
      assert(checked > 100)
      if (p != Policy.C1) {
        assert(g.phase == Cooldown, s"[${p.name}] unconfirmed expiry enters Cooldown at 13,311")
        assertGated(g, "Cooldown start")
        val coolLast = runTo(g, g.cooldownEnd.get - 2)()
        assert(coolLast.phase == Cooldown)
        assertGated(coolLast, "Cooldown end")
        val backDormant = stepOk(coolLast)
        assert(backDormant.phase == Dormant)
        assertGated(backDormant, "Post-cooldown Dormant")
        if (p == Policy.C3) {
          assert(backDormant.leasesUsed == 0 && backDormant.incidentCutoff.isEmpty)
          // C3 768/1024 permanent override from Cooldown opens Lane 2 immediately after the voting epoch
          val coolOver = runTo(g, 14335)(h => GovBallot(confirm = (h - 13312) < ConfirmThreshold))
          assert(coolOver.phase == Permanent)
          assertOpen(coolOver, "C3 Cooldown override Permanent")
          // C3 768/1024 permanent override from Dormant stays gated during Settling, opens once Permanent
          val dormOverSettle = runTo(dormant, 3071)(h => GovBallot(confirm = (h - 2048) < ConfirmThreshold))
          assert(dormOverSettle.phase == Settling)
          assertGated(dormOverSettle, "C3 Dormant override Settling")
          val dormOverPerm = runTo(dormOverSettle, 3199)()
          assert(dormOverPerm.phase == Permanent)
          assertOpen(dormOverPerm, "C3 Dormant override Permanent")
        } else {
          assert(backDormant.leasesUsed == 1 && backDormant.incidentCutoff.contains(1024L))
        }
      }
      // Once Permanent (768 confirmation from Provisional), Lane 2 opens
      val perm = runTo(prov, 5119)(_ => GovBallot(confirm = true))
      assert(perm.phase == Permanent)
      assertOpen(perm, "Provisional confirm Permanent")
    }
  }

  test("P6-7. C2 monotonic incidentCutoff and leasesUsed across expiry, cooldown and re-arm; consensus rollback restores the ancestor cutoff") {
    val history = scala.collection.mutable.Map.empty[Int, Gov]
    var g = Gov.genesis(Policy.C2)
    history(g.height) = g
    var lastCutoff: Option[Long] = None
    var lastLeases = 0
    val armEpochs = Set(2048, 14336, 26624)
    while (g.height < 38911) {
      val h = g.height + 1
      val e = alignedStart(h)
      val vote = armEpochs.contains(e) && (h - e) < RenewThreshold
      g = stepOk(g, GovBallot(arm = vote))
      history(g.height) = g
      (lastCutoff, g.incidentCutoff) match {
        case (Some(o), Some(n)) => assert(n <= o, s"incidentCutoff advanced at ${g.height}: $o -> $n")
        case (Some(_), None)    => fail(s"incidentCutoff dropped at ${g.height}")
        case _                  =>
      }
      assert(g.leasesUsed >= lastLeases, s"leasesUsed reset at ${g.height}")
      lastCutoff = g.incidentCutoff
      lastLeases = g.leasesUsed
    }
    // Lease 1 [3072, 13311] -> Cooldown [13312, 14335] -> re-arm [14336, 15359] (cand 13312) -> lease 2 [15360, 25599]
    // -> Cooldown [25600, 26623] -> re-arm [26624, 27647] (cand 25600) -> lease 3 [27648, 37887] -> Cooldown [37888, 38911]
    assert(history(13311).phase == Cooldown && history(13311).leasesUsed == 1 && history(14335).phase == Dormant)
    assert(history(15359).phase == Settling && history(15359).h0.contains(14336) && history(15359).leasesUsed == 2)
    assert(history(15359).incidentCutoff.contains(1024L), "re-arm at 14,336 (cand 13,312) must not advance the cutoff")
    assert(history(27647).h0.contains(26624) && history(27647).leasesUsed == 3 && history(27647).incidentCutoff.contains(1024L))
    assert(history(37887).phase == Cooldown && history(38911).phase == Dormant)
    assert(g.leasesUsed == 3 && g.incidentCutoff.contains(1024L))
    assert(step(g, GovBallot(arm = true), NoOp).isLeft, "C2 cap exhausted after 3 cumulative leases")

    // C1 re-arm after expiry (no cooldown) is also monotonic
    val c1Expired = runTo(armEpoch(Gov.genesis(Policy.C1), 2048, RenewThreshold), 13311)()
    assert(c1Expired.phase == Dormant && c1Expired.incidentCutoff.contains(1024L))
    val c1Rearmed = armEpoch(c1Expired, 13312, RenewThreshold)
    assert(c1Rearmed.phase == Settling && c1Rearmed.h0.contains(13312) && c1Rearmed.incidentCutoff.contains(1024L))

    // Consensus rollback restores the ancestor's exact state, including the cutoff and lease count
    val ancestor = history(14335)
    assert(ancestor.incidentCutoff.contains(1024L) && ancestor.leasesUsed == 1)
    val rolledToGenesis = history(HShip - 1)
    assert(rolledToGenesis.incidentCutoff.isEmpty && rolledToGenesis.leasesUsed == 0)
    // Alternative history from genesis that first arms at epoch 5120 records cutoff 4096 (only a reorg can change it)
    val alt = armEpoch(runTo(rolledToGenesis, 5119)(), 5120, RenewThreshold)
    assert(alt.incidentCutoff.contains(4096L) && alt.leasesUsed == 1)
    // Rolling the alternative back to genesis restores None; replaying the canonical history reproduces 1024
    val replayed = runTo(history(HShip - 1), 15359)(h => GovBallot(arm = armEpochs.contains(alignedStart(h)) && (h - alignedStart(h)) < RenewThreshold))
    assert(replayed == history(15359))
  }

  // --- C3 cooldown-replenishing bounded lease ---

  /** 65% coalition: `665` or `666` yes votes per aligned epoch, cast on every ballot that is valid in the parent state. */
  private def coalitionVotes(e: Int): Int = { val k = (e - HShip) / GovEpoch; ((k + 1) * 1024 * 13) / 20 - (k * 1024 * 13) / 20 }
  private def coalitionBallot(g: Gov, h: Int): GovBallot = {
    val e = alignedStart(h)
    if ((h - e) >= coalitionVotes(e)) GovBallot()
    else GovBallot(
      arm = g.phase == Dormant,
      renew = g.phase == Provisional && g.leaseEnd.exists(end => h >= end - GovEpoch && h <= end - 1),
      confirm = g.phase == Dormant || g.phase == Cooldown || (g.phase == Provisional && g.hArm.exists(e >= _)))
  }
  /** States after every block `HShip - 1 .. to` (index = height - (HShip - 1)). */
  private def c3History(to: Int, ballotAt: (Gov, Int) => GovBallot = coalitionBallot): Vector[Gov] = {
    val b = Vector.newBuilder[Gov]
    var g = Gov.genesis(Policy.C3); b += g
    while (g.height < to) { g = stepOk(g, ballotAt(g, g.height + 1)); b += g }
    b.result()
  }
  private lazy val c3Coalition: Vector[Gov] = c3History(HShip + 186 * GovEpoch - 1)
  private def at(hist: Vector[Gov], height: Int): Gov = { val g = hist(height - (HShip - 1)); assert(g.height == height); g }
  private val C3Cycle = GovEpoch + 3 * LeaseBlocks + C3CooldownBlocks

  test("P6-11. C3 duty-cycle ceiling under a persistent 665/666 coalition: 61-epoch cycle, 30,592 max consecutive enforcement, 48.9754% duty cycle") {
    assert(C3CooldownBlocks == 30720 && C3Cycle == 62464 && C3Cycle / GovEpoch == 61)
    assert((0 until 200).map(k => coalitionVotes(HShip + k * GovEpoch)).toSet == Set(665, 666))
    val hist = c3Coalition
    // phase of each aligned epoch in the first cycle, read from the state that governs its first block
    val epochPhases = (0 until 61).map(k => at(hist, HShip + k * GovEpoch - 1).phase)
    assert(epochPhases.head == Dormant && epochPhases.count(_ == Dormant) == 1, "one ballot epoch")
    assert(epochPhases.slice(1, 31).forall(p => p == Settling || p == Provisional), "30 lease epochs")
    assert(epochPhases.slice(31, 61).forall(_ == Cooldown), "30 cooldown epochs")
    assert(at(hist, HShip + 61 * GovEpoch - 1).phase == Dormant, "the next cycle starts with a ballot epoch")
    // exact heights of the first episode
    assert(at(hist, 3071).phase == Settling && at(hist, 3071).leaseEnd.contains(13312) && at(hist, 3071).leasesUsed == 1)
    assert(at(hist, 3199).phase == Provisional)
    assert(at(hist, 13311).leaseEnd.contains(23552) && at(hist, 23551).leaseEnd.contains(33792) && at(hist, 23551).leasesUsed == 3)
    assert(at(hist, 33791).phase == Cooldown && at(hist, 33791).cooldownEnd.contains(33792 + 30720))
    assert(at(hist, 64510).phase == Cooldown && at(hist, 64511).phase == Dormant)
    // enforcement accounting over whole cycles: state M[h] governs h + 1
    val enforced = hist.dropRight(1).map(_.enforcing)
    var maxRun, run = 0
    enforced.foreach { e => run = if (e) run + 1 else 0; maxRun = math.max(maxRun, run) }
    assert(maxRun == 30592 && maxRun == 3 * LeaseBlocks - GovSettleK, s"max consecutive enforcement $maxRun")
    for (c <- 0 until 3) {
      val from = HShip + c * C3Cycle
      val n = (from until from + C3Cycle).count(h => at(hist, h - 1).enforcing)
      assert(n == 30592, s"cycle $c enforced $n heights")
    }
    val duty = 30592.0 / 62464
    assert(f"${duty * 100}%.4f" == "48.9754" && (30720 - 128) * 1.0 / 62464 == duty)
    assert(hist.forall(_.phase != Permanent), "665/666 never reaches the 768 override")
    assert(hist.forall(g => g.leasesUsed <= 3))
    info(f"C3 under a 665/666 coalition: cycle 62,464 blocks (61 epochs), enforcement 30,592 blocks per cycle (max run), duty cycle ${duty * 100}%.4f%%")
  }

  test("P6-12. C3 zero permanent bricking over 3 full arm -> expire -> cooldown -> re-arm cycles (186 epochs)") {
    val hist = c3Coalition
    assert(hist.last.height == HShip + 186 * GovEpoch - 1 && (hist.last.height + 1 - HShip) / GovEpoch == 186)
    for (c <- 0 until 4) {
      val start = HShip + c * C3Cycle
      val armed = at(hist, start + GovEpoch - 1)
      assert(armed.phase == Settling && armed.h0.contains(start) && armed.leasesUsed == 1, s"episode $c arms at $start")
      assert(armed.incidentCutoff.contains(start - 1024L), s"episode $c cutoff is its own h0 - 1,024 (no carry-over)")
      if (c < 3) {
        val coolEnd = start + C3Cycle - 1
        val back = at(hist, coolEnd)
        assert(at(hist, coolEnd - 1).phase == Cooldown && back.phase == Dormant, s"episode $c returns to Dormant at ${coolEnd + 1}")
        assert(back.leasesUsed == 0 && back.incidentCutoff.isEmpty && back.h0.isEmpty, s"episode $c replenishes the lease budget")
        assert(step(back, GovBallot(arm = true), NoOp).isRight, s"arm ballot accepted after episode $c")
      }
    }
    assert(hist.forall(_.phase != Permanent))
    // Dormant arm boundary for C3: 614 / 615 votes
    assert(armEpoch(Gov.genesis(Policy.C3), 2048, 614).phase == Dormant && armEpoch(Gov.genesis(Policy.C3), 2048, 615).phase == Settling)
    // C2 contrast under the same coalition: the lifetime cap of 3 leases is spent once, and the arm ballot stays rejected forever
    var c2 = Gov.genesis(Policy.C2)
    while (c2.height < 40000) c2 = stepOk(c2, { val h = c2.height + 1; val b = coalitionBallot(c2, h)
      b.copy(arm = b.arm && c2.leasesUsed < 3, confirm = b.confirm && c2.phase == Provisional) })
    assert(c2.phase == Dormant && c2.leasesUsed == 3 && step(c2, GovBallot(arm = true), NoOp).isLeft)
  }

  test("P6-13. C3 768/1024 permanent override: immediate during Cooldown (first and last cooldown epoch, early expiry), via settlement from Dormant") {
    val hist = c3Coalition
    val enteredCooldown = at(hist, 33791)
    assert(enteredCooldown.phase == Cooldown && enteredCooldown.incidentCutoff.contains(1024L) && enteredCooldown.leasesUsed == 3)
    assert(step(enteredCooldown, GovBallot(arm = true), NoOp).isLeft && step(enteredCooldown, GovBallot(renew = true), NoOp).isLeft)
    val pin = Reg(Pin02Op(new Array[Byte](32), new Array[Byte](32), new Array[Byte](32), new Array[Byte](32)))
    assert(step(enteredCooldown, GovBallot(), pin).isLeft, "Lane 2 stays closed during Cooldown")
    // first cooldown epoch [33792, 34815]
    val o767 = runTo(enteredCooldown, 34815)(h => GovBallot(confirm = (h - 33792) < 767))
    assert(o767.phase == Cooldown && o767.confirmVotes == 767)
    val o768 = runTo(enteredCooldown, 34815)(h => GovBallot(confirm = (h - 33792) < 768))
    assert(o768.phase == Permanent && o768.cooldownEnd.isEmpty && o768.incidentCutoff.contains(1024L) && o768.h0.contains(2048),
      "M[34815] is Permanent and governs 34,816 with the episode's settled cutoff")
    assert(step(o768, GovBallot(), pin).isRight, "Lane 2 opens once Permanent")
    // last cooldown epoch [63488, 64511]: the override takes priority over the cooldown end
    val lastEpochStart = at(hist, 63487)
    assert(lastEpochStart.phase == Cooldown)
    assert(runTo(lastEpochStart, 64511)(h => GovBallot(confirm = (h - 63488) < 768)).phase == Permanent)
    val noOverride = runTo(lastEpochStart, 64511)(h => GovBallot(confirm = (h - 63488) < 767))
    assert(noOverride.phase == Dormant && noOverride.leasesUsed == 0 && noOverride.incidentCutoff.isEmpty)
    // early expiry: 615 arm votes, no renewal -> Cooldown for 30,720 blocks after lease 1 only
    val early = runTo(armEpoch(Gov.genesis(Policy.C3), 2048, RenewThreshold), 13311)()
    assert(early.phase == Cooldown && early.cooldownEnd.contains(13312 + 30720) && early.leasesUsed == 1 && early.incidentCutoff.contains(1024L))
    assert(runTo(early, 14335)(h => GovBallot(confirm = (h - 13312) < 768)).phase == Permanent, "override in the first early-expiry cooldown epoch")
    assert(runTo(early, 44030)().phase == Cooldown && runTo(early, 44031)().phase == Dormant)
    // override from Dormant: 768 votes settle for 128 blocks, then Permanent without consuming a lease
    val dOver = runTo(Gov.genesis(Policy.C3), 3071)(h => GovBallot(confirm = (h - 2048) < 768))
    assert(dOver.phase == Settling && dOver.leaseEnd.isEmpty && dOver.hArm.contains(3200) && dOver.leasesUsed == 0 && dOver.incidentCutoff.contains(1024L))
    assert(runTo(dOver, 3198)().phase == Settling && runTo(dOver, 3199)().phase == Permanent)
    assert(runTo(Gov.genesis(Policy.C3), 3071)(h => GovBallot(confirm = (h - 2048) < 767)).phase == Dormant)
    val both = runTo(Gov.genesis(Policy.C3), 3071)(h => GovBallot(arm = true, confirm = (h - 2048) < 768))
    assert(both.phase == Settling && both.leaseEnd.isEmpty && both.leasesUsed == 0, "override priority over a simultaneous arm")
    // override from Provisional (complete epoch) as in C1/C2
    val prov = runTo(armEpoch(Gov.genesis(Policy.C3), 2048, RenewThreshold), 4095)()
    assert(runTo(prov, 5119)(h => GovBallot(confirm = (h - 4096) < 768)).phase == Permanent)
    // C1 and C2 keep rejecting confirmation ballots outside Provisional
    for (p <- Seq(Policy.C1, Policy.C2)) assert(step(Gov.genesis(p), GovBallot(confirm = true), NoOp).isLeft)
  }

  test("P6-14. C3 false-alarm H_cutoff recovery: a post-false-alarm enrollment is eligible in a later real episode (C2 keeps excluding it)") {
    def eligible(g: Gov, enrollHeight: Int): Boolean = g.incidentCutoff.exists(enrollHeight.toLong <= _)
    val enroll = 20000
    // episode 1 (false alarm): 615 arm votes at [2048, 3071], nobody renews; incident cutoff 1,024
    def run(p: Policy): Vector[Gov] = {
      val b = Vector.newBuilder[Gov]; var g = Gov.genesis(p); b += g
      while (g.height < 51199) {
        val h = g.height + 1; val e = alignedStart(h)
        val vote = (e == 2048 || e == 50176) && (h - e) < RenewThreshold && g.phase == Dormant
        g = stepOk(g, GovBallot(arm = vote)); b += g
      }
      b.result()
    }
    val c3 = run(Policy.C3); val c2 = run(Policy.C2)
    val c3e1 = at(c3, 3071)
    assert(c3e1.incidentCutoff.contains(1024L) && !eligible(c3e1, enroll))
    // the cutoff never advances inside the episode (lease, early expiry, cooldown)
    assert((3071 to 44030).forall(h => at(c3, h).incidentCutoff.contains(1024L)), "cutoff fixed for the whole C3 episode")
    val reset = at(c3, 44031)
    assert(reset.phase == Dormant && reset.incidentCutoff.isEmpty && reset.leasesUsed == 0, "Cooldown -> Dormant clears the false-alarm cutoff")
    // later real incident: re-arm at [50176, 51199], h0 = 50,176, cutoff 49,152
    val c3e2 = at(c3, 51199)
    assert(c3e2.phase == Settling && c3e2.h0.contains(50176) && c3e2.incidentCutoff.contains(49152L) && c3e2.leasesUsed == 1)
    assert(eligible(c3e2, enroll) && eligible(c3e2, 49152) && !eligible(c3e2, 49153), "C3: the 20,000 enrollment is eligible")
    // C2 contrast: monotonic lifetime cutoff keeps the false-alarm value
    val c2e2 = at(c2, 51199)
    assert(c2e2.phase == Settling && c2e2.incidentCutoff.contains(1024L) && c2e2.leasesUsed == 2 && !eligible(c2e2, enroll),
      "C2: the same enrollment stays excluded forever")
    // the Rev 5 real-engine check uses the same predicate: effectiveTimely01 requires enrollHeight <= H_cutoff
    info("C3 false alarm: cutoff 1,024 during episode 1, None after Cooldown -> Dormant at 44,032, 49,152 in the real episode; C2 keeps 1,024")
  }

  test("P6-15. C3 deterministic replay parity from an intact saved ancestor across Cooldown entry and exit (240 (ancestor, depth) pairs and a 1,024-block override branch)") {
    // Scope: each case builds a valid alternative branch of the given depth, discards it and replays the canonical
    // ballots from the saved immutable ancestor state. It assumes atomic ancestor restoration and checks that replay is
    // deterministic and reproduces equal governance states to the canonical history; it does not verify node-level storage rollback.
    val hist = c3Coalition
    val rnd = new scala.util.Random(615768L)
    def randomValid(g: Gov, h: Int): GovBallot = {
      val e = alignedStart(h)
      GovBallot(
        arm = g.phase == Dormant && rnd.nextBoolean(),
        renew = g.phase == Provisional && g.leaseEnd.exists(end => h >= end - GovEpoch && h <= end - 1) && rnd.nextBoolean(),
        confirm = (g.phase == Dormant || g.phase == Cooldown || (g.phase == Provisional && g.hArm.exists(e >= _))) && rnd.nextBoolean())
    }
    var checked = 0
    for (anchor <- Seq(33791, 64511, 65535); off <- Seq(-12, -1, 0, 3); depth <- 1 to 20) {
      val ancestor = anchor + off
      val base = at(hist, ancestor)
      var alt = base
      while (alt.height < ancestor + depth) alt = stepOk(alt, randomValid(alt, alt.height + 1))
      // replay from the saved ancestor (the alternative branch is discarded) reproduces every later canonical governance state
      var g = base
      while (g.height < anchor + 40) {
        g = stepOk(g, coalitionBallot(g, g.height + 1))
        assert(g == at(hist, g.height), s"replay mismatch at ${g.height} after rollback to $ancestor (depth $depth)")
      }
      checked += 1
    }
    assert(checked == 3 * 4 * 20)
    // a 1,024-block alternative branch that overrides during the last cooldown epoch, discarded in favour of canonical replay from the saved ancestor
    val ancestor = at(hist, 63487)
    val altPerm = runTo(ancestor, 64511)(_ => GovBallot(confirm = true))
    assert(altPerm.phase == Permanent && altPerm.incidentCutoff.contains(1024L))
    var g = ancestor
    while (g.height < 65535) { g = stepOk(g, coalitionBallot(g, g.height + 1)); assert(g == at(hist, g.height)) }
    assert(at(hist, 64511).phase == Dormant && at(hist, 64511).incidentCutoff.isEmpty && at(hist, 65535).incidentCutoff.contains(63488L))
    // full replay from genesis reproduces the canonical tip
    assert(c3History(hist.last.height).last == hist.last)
    info(s"C3 replay parity from a saved ancestor: $checked (ancestor, depth) pairs across Cooldown entry 33,792, exit 64,512 and re-arm 65,536, plus the 1,024-block override branch")
  }

  // --- Real-engine fixture shared by the checkpoint and product state-machine tests ---

  private val mainSeed = RuleBKeyDerivation.bip39Seed(
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", ""
  )
  private def slhKp(idx: Int) = NativePqBenchmarks.SlhDsaSha2_128s.keygenFromSeed48(
    RuleBKeyDerivation.expand(RuleBKeyDerivation.deriveLeaf(mainSeed, 0, 2, 0, idx), "slh-dsa-sha2-128s", 48)
  )
  private def dlogPk33(v: Long): Array[Byte] =
    CGroupElement(DLogProverInput(BigInteger.valueOf(v)).publicImage.value).getEncoded.toArray

  private lazy val enrollPk33 = dlogPk33(606L)
  private lazy val enrollKp = slhKp(0)
  private lazy val enrollPop = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(
    enrollKp, ascii("ERGO_L1_ENROLL_POP_V1") ++ Array(0x00.toByte) ++ enrollPk33 ++ enrollKp.pkBytes
  )
  private val k429 = Blake2b256.hash(ascii("history-k429"))
  private val c429 = Blake2b256.hash(ascii("history-c429"))
  private val dest = DestSpec(0x00.toByte, Array[Byte](0x1b, 0x3e, 0x07), Seq.empty, 1000, 10_000_000L).destSpecHash
  private val revPre = Blake2b256.hash(ascii("history-revoke-preimage"))
  private val commitment = buildLane2Commitment(0x00.toByte, k429, c429, dest, Some(revPre))
  private val branch: Vector[Byte] = commitment.branchId.toVector
  private def leaf0RootOf(k: Array[Byte]): Vector[Byte] = Blake2b256.hash(ascii("ERGO_TEST_LEAF0_ROOT") ++ k).toVector
  private val leaf0Root: Vector[Byte] = leaf0RootOf(k429)
  private val marker1 = Blake2b256.hash(ascii("history-rent-marker-2048"))
  private val marker2 = Blake2b256.hash(ascii("history-rent-marker-3359"))
  private val PinHeight = 3343
  private val Marker2Height = 3359
  private val CanonicalTip = 3362

  private def canonicalBlock(h: Int): (Seq[RegistryOp], BlockBallot) = h match {
    case 2048 =>
      (Seq(Enroll01Op(enrollPk33, enrollKp.pkBytes, enrollPop), Commit03Op(commitment.cInner, commitment.optBytes, commitment.seal), MarkRentRecreated05Op(marker1)),
        BlockBallot(armVote = true))
    case x if x >= 2049 && x <= 2560 => (Seq.empty, BlockBallot(armVote = true)) // 513 arm votes in [2048, 3071]
    case PinHeight     => (Seq(Pin02Op(k429, c429, dest, commitment.commitC)), BlockBallot())
    case Marker2Height => (Seq(MarkRentRecreated05Op(marker2)), BlockBallot())
    case _             => (Seq.empty, BlockBallot())
  }

  private def altBlock(ancestor: Int, k: Int, i: Int): (Seq[RegistryOp], BlockBallot) = {
    val tag = s"alt-$ancestor-$k-$i"
    val alt = buildLane2Commitment(0x00.toByte, Blake2b256.hash(ascii(s"$tag-k")), Blake2b256.hash(ascii(s"$tag-c")), dest, None)
    val base = Seq[RegistryOp](MarkRentRecreated05Op(Blake2b256.hash(ascii(s"$tag-box"))), Commit03Op(alt.cInner, alt.optBytes, alt.seal))
    // At 3343 the adversarial fork revokes the canonical commitment instead of pinning it
    val ops = if (ancestor == 3342 && i == 0) base :+ Revoke03Op(commitment.commitC, revPre) else base
    (ops, BlockBallot(armVote = ancestor == 2047 && i % 2 == 0))
  }

  private def roots(m: Manifest): Vector[Vector[Byte]] =
    Vector(m.reg01Effective, m.regPinEffective, m.regMinerEffective, m.reg01Working, m.regPinWorking, m.regMinerWorking).map(_.toVector)

  private var comparedHeights = 0
  private def assertSameState(actual: Manifest, expected: Manifest, ctx: String): Unit = {
    assert(actual.sameBytesAs(expected), s"$ctx: manifest bytes differ")
    assert(actual.encode.sameElements(expected.encode), s"$ctx: encode differs")
    val (ra, re) = (roots(actual), roots(expected))
    assert(ra.size == 6 && ra.forall(_.length == 33))
    for (i <- 0 until 6) assert(ra(i) == re(i), s"$ctx: AVL root $i differs")
    comparedHeights += 1
  }

  private def assertMonotone(before: IrreversibleWalletJournal, after: IrreversibleWalletJournal, ctx: String): Unit = {
    assert(before.disclosedBranches.subsetOf(after.disclosedBranches), s"$ctx: disclosedBranches shrank")
    assert(before.disclosedLeaf0Roots.subsetOf(after.disclosedLeaf0Roots), s"$ctx: disclosedLeaf0Roots shrank")
    assert(after.validated.healthy, s"$ctx: journal unhealthy")
  }

  /**
    * Reference chain (consensus oracle): manifests for every height 2047..CanonicalTip. The oracle keeps its own
    * durable reservation history (independent of every product store), reserves each opening before its block is
    * presented, and releases the witness after acceptance, so the universal reservation invariant has no bypass.
    */
  private lazy val expected: Map[Int, Manifest] = {
    val ref = new ChainState(hShip = HShip)
    val refStore = DurableWallet.empty
    val b = Map.newBuilder[Int, Manifest]
    b += (ref.currentManifest.height -> ref.currentManifest)
    while (ref.currentManifest.height < CanonicalTip) {
      val h = ref.currentManifest.height + 1
      val (ops, ballot) = canonicalBlock(h)
      val opened = reserveOpenings(refStore, ops, s"reference $h")
      val res = presentToChain(ref, ops, ballot, refStore, s"reference $h", recordSnapshot = false)
      assert(res.isRight, s"reference block $h rejected: $res")
      opened.foreach(br => refStore.releaseWitness(br).fold(e => fail(s"reference $h: witness release failed: $e"), identity))
      b += (h -> ref.currentManifest)
    }
    val refJournal = recovered(refStore, "reference oracle")
    assert(refJournal.disclosedBranches == Set(branch) && refJournal.disclosedLeaf0Roots == Set(leaf0Root) && refJournal.pending.isEmpty,
      s"reference oracle reservation history must record exactly the canonical opening: $refJournal")
    assert(Arrays.equals(refStore.persisted, WalletJournalCodec.encodeJournal(Seq(ReserveRecord(branch, leaf0Root), ReleaseRecord(branch)))),
      "reference oracle journal is exactly reserve + release of the canonical branch")
    b.result()
  }

  /** Durably reserves every opening (`Pin02Op`) carried by `ops` in `store`; returns the reserved branch ids. */
  private def reserveOpenings(store: DurableWallet, ops: Seq[RegistryOp], ctx: String): Seq[Vector[Byte]] =
    ops.collect { case p: Pin02Op =>
      val br = pinBranch(p)
      store.reserve(br, leaf0RootOf(p.k429)).fold(e => fail(s"$ctx: reservation failed: $e"), _ => br)
    }

  /** Branch id of a Lane 2 opening (same derivation as `buildLane2Commitment`). */
  private def pinBranch(op: Pin02Op): Vector[Byte] = Blake2b256.hash(ascii("ERGO_L1_PIN429_V1") ++ op.k429 ++ op.c429).toVector

  /** Rebuild the wallet journal from the persisted bytes only (crash boundary); fails the test if recovery fails. */
  private def recovered(store: DurableWallet, ctx: String): IrreversibleWalletJournal =
    DurableWallet.fromBytes(store.persisted).recover.fold(e => fail(s"$ctx: journal recovery failed: $e"), identity)

  /**
    * Every block that carries an opening witness (`Pin02Op`) reaches `ChainState` only after the branch is durably
    * reserved in the persisted journal, whether the block is then accepted or rejected.
    */
  private def presentToChain(st: ChainState, ops: Seq[RegistryOp], ballot: BlockBallot, store: DurableWallet, ctx: String,
                             recordSnapshot: Boolean = true) = {
    val pins = ops.collect { case p: Pin02Op => pinBranch(p) }
    if (pins.nonEmpty) {
      val j = recovered(store, ctx)
      pins.foreach(b => assert(j.disclosedBranches.contains(b), s"$ctx: opening witness presented before its durable reservation"))
    }
    st.applyBlock(ops, ballot, recordSnapshot = recordSnapshot)
  }

  private def applyCanonical(st: ChainState, to: Int, store: DurableWallet): Unit =
    while (st.currentManifest.height < to) {
      val h = st.currentManifest.height + 1
      val (ops, ballot) = canonicalBlock(h)
      val res = presentToChain(st, ops, ballot, store, s"canonical $h")
      assert(res.isRight, s"canonical block $h rejected: $res")
      assertSameState(st.currentManifest, expected(h), s"canonical $h")
    }

  test("P6-8. Real engine 16-block checkpoint: M[2062] keeps previous effective roots, M[2063] promotes the 16th block, 2064 consumes them") {
    val st = new ChainState(hShip = HShip)
    val pk = dlogPk33(707L)
    val kp0 = slhKp(0)
    val kp1 = slhKp(1)
    val pop = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(kp0, ascii("ERGO_L1_ENROLL_POP_V1") ++ Array(0x00.toByte) ++ pk ++ kp0.pkBytes)
    val empty = st.currentManifest.reg01Effective.toVector
    assert(st.applyBlock(Seq(Enroll01Op(pk, kp0.pkBytes, pop))).isRight)
    while (st.currentManifest.height < 2062) assert(st.applyBlock().isRight)
    val m2062 = st.currentManifest
    assert(m2062.lastCheckpointHeight == 2047 && m2062.reg01Effective.toVector == empty, "M[2062] keeps the previous effective roots")
    assert(m2062.reg01Working.toVector != empty)

    val rotMsg = ascii("ERGO_L1_ROTATE01_V1") ++ Array(0x00.toByte, 0x01.toByte) ++ Blake2b256.hash(pk) ++ new Array[Byte](8) ++ kp0.pkBytes ++ kp1.pkBytes
    val rot = Rotate01Op(pk, kp1.pkBytes, NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(kp0, rotMsg),
      NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(kp1, ascii("ERGO_L1_ROTATION_POP_V1") ++ rotMsg))
    assert(st.applyBlock(Seq(rot)).isLeft, "block 2063 validates against M[2062] whose effective view lacks the entry")
    assert(st.currentManifest.sameBytesAs(m2062))

    assert(st.applyBlock().isRight)
    val m2063 = st.currentManifest
    assert(m2063.height == 2063 && m2063.lastCheckpointHeight == 2063, "M[2063] promotes the 16th block")
    assert(roots(m2063).take(3) == roots(m2063).drop(3))
    val r2064 = st.applyBlock(Seq(rot))
    assert(r2064.isRight && r2064.toOption.get.reg01EffProofOpt.isDefined, "block 2064 consumes the promoted effective roots")
  }

  test("P6-9. Product state machine: every rollback depth 1..20 at ancestors 3342 and 2047, rejected blocks and crash points") {
    comparedHeights = 0
    val st = new ChainState(hShip = HShip)
    assertSameState(st.currentManifest, expected(2047), "genesis")
    val store = DurableWallet.empty
    var wallet = recovered(store, "genesis")
    assert(wallet == IrreversibleWalletJournal.empty)
    /** Durable step: the in-memory journal must equal the journal rebuilt from the persisted bytes. */
    def walletStep(next: IrreversibleWalletJournal, ctx: String): Unit = {
      val fromDisk = recovered(store, ctx)
      assert(fromDisk == next, s"$ctx: persisted journal differs from the in-memory transition")
      assertMonotone(wallet, fromDisk, ctx); wallet = fromDisk
    }
    assert(pinBranch(Pin02Op(k429, c429, dest, commitment.commitC)) == branch, "Pin02Op branch derivation")

    applyCanonical(st, PinHeight - 1, store)

    // --- Crash points around the Lane 2 opening disclosure for the pin at 3343 (journal rebuilt from bytes each time) ---
    val reserveRec = WalletJournalCodec.encodeRecord(ReserveRecord(branch, leaf0Root))
    // (1) Crash before reservation: nothing durable, so the retry is safe
    val snapBefore = store.persisted
    assert(snapBefore.isEmpty)
    val retry = DurableWallet.fromBytes(snapBefore)
    assert(retry.recover.contains(IrreversibleWalletJournal.empty))
    assert(retry.reserve(branch, leaf0Root).isRight, "retry after a crash before reservation must succeed")
    // (2) Crash during the reservation append: every truncated record, and every corrupted one, fails closed
    for (k <- 1 until reserveRec.length) {
      val torn = DurableWallet.fromBytes(snapBefore ++ reserveRec.take(k))
      assert(torn.recover.isLeft, s"truncated reservation record ($k of ${reserveRec.length} B) must fail closed")
      assert(torn.reserve(branch, leaf0Root).isLeft && torn.reserve(Blake2b256.hash(ascii("torn-other")).toVector,
        Blake2b256.hash(ascii("torn-root")).toVector).isLeft, s"torn journal ($k B) must refuse every reservation")
    }
    for (pos <- Seq(0, 4, 5, 6, 7, 40, reserveRec.length - 1)) {
      val bad = reserveRec.clone(); bad(pos) = (bad(pos) ^ 0x01).toByte
      assert(WalletJournalCodec.decodeJournal(snapBefore ++ bad).isLeft, s"corrupted reservation byte $pos must fail closed")
    }
    assert(WalletJournalCodec.decodeJournal(reserveRec ++ Array[Byte](0x00)).isLeft, "trailing garbage must fail closed")
    assert(WalletJournalCodec.decodeJournal(reserveRec).contains(Vector(ReserveRecord(branch, leaf0Root))))
    // A release record without a durable reservation is refused by replay
    assert(WalletJournalCodec.recover(WalletJournalCodec.encodeRecord(ReleaseRecord(branch))).isLeft)
    // (3) Crash after durable reservation: the rebuilt journal keeps the branch pending; duplicate use fails closed
    walletStep(store.reserve(branch, leaf0Root).fold(e => fail(e), identity), "durable reservation")
    assert(Arrays.equals(store.persisted, reserveRec), "the reservation is exactly one complete record")
    val afterReservation = DurableWallet.fromBytes(store.persisted)
    assert(afterReservation.recover.exists(_.pending.contains(branch)))
    assert(afterReservation.reserve(branch, leaf0Root).isLeft, "duplicate use after durable reservation must fail closed")
    assert(afterReservation.reserve(Blake2b256.hash(ascii("other-branch")).toVector, leaf0Root).isLeft, "leaf0 root reuse must fail closed")
    // (4) Crash after witness release: permanently retired
    walletStep(store.releaseWitness(branch).fold(e => fail(e), identity), "witness release")
    val released = DurableWallet.fromBytes(store.persisted)
    assert(released.recover.exists(j => j.pending.isEmpty && j.disclosedBranches.contains(branch)))
    assert(released.reserve(branch, leaf0Root).isLeft, "released branch is permanently retired")
    assert(released.releaseWitness(branch).isLeft)
    // (5) Fresh branch/root positive control (on a crash copy, the main store is untouched)
    val freshK = Blake2b256.hash(ascii("fresh-k429"))
    val fresh = buildLane2Commitment(0x00.toByte, freshK, Blake2b256.hash(ascii("fresh-c429")), dest, None)
    assert(released.reserve(fresh.branchId.toVector, leaf0RootOf(freshK)).isRight, "fresh branch and root must reserve")
    assert(DurableWallet.fromBytes(released.persisted).recover.exists(_.pending == Set(fresh.branchId.toVector)))
    // Corrupted journal (pending not covered by disclosures) fails closed
    assert(wallet.copy(pending = Set(fresh.branchId.toVector)).reserve(Blake2b256.hash(ascii("x")).toVector, Blake2b256.hash(ascii("y")).toVector).isLeft)

    applyCanonical(st, CanonicalTip, store)
    assert(st.workingPin02(commitment.branchId).exists(e => Arrays.equals(e.commitC32, commitment.commitC)))

    def rejectBlocksAt(ctx: String, duplicateMarker: Array[Byte]): Unit = {
      val m = st.currentManifest
      val w = wallet
      val h = m.height
      val freshBox = Blake2b256.hash(ascii(s"reject-$ctx-$h"))
      assert(recovered(store, ctx) == wallet, s"$ctx: persisted journal")
      assert(st.applyBlock(Seq(MarkRentRecreated05Op(duplicateMarker))).isLeft, s"$ctx: duplicate marker must reject")
      val injected = quietStdErr(st.applyBlockForAtomicityTest(Seq(MarkRentRecreated05Op(freshBox)), injectMinerDigestMismatchForTest = true))
      assert(injected.isLeft, s"$ctx: injected miner digest mismatch must reject")
      val late = st.applyBlock(Seq(MarkRentRecreated05Op(freshBox)), externalExtensionBytes = 512 * MaxExtensionFieldSerializedBytes, externalFieldCount = 512)
      assert(late.isLeft && late.left.toOption.get.contains("complete Extension cap"), s"$ctx: late Extension-cap rejection, got $late")
      assertSameState(st.currentManifest, m, s"$ctx: state after rejected blocks")
      assertMonotone(w, wallet, s"$ctx: wallet after rejected blocks")
    }

    def rollbackMatrix(ancestor: Int): Unit = {
      for (k <- 1 to 20) {
        val ctx = s"ancestor=$ancestor k=$k"
        assert(st.rollbackTo(ancestor).isRight, s"$ctx: rollback to ancestor")
        assertSameState(st.currentManifest, expected(ancestor), s"$ctx: at ancestor")
        // Distinct alternative suffix of depth k
        for (i <- 0 until k) {
          val (ops, ballot) = altBlock(ancestor, k, i)
          val res = st.applyBlock(ops, ballot)
          assert(res.isRight, s"$ctx: alt block ${ancestor + 1 + i} rejected: $res")
          assert(!st.currentManifest.sameBytesAs(expected(ancestor + 1 + i)), s"$ctx: alt fork must differ from canonical")
          // A wallet reuse attempt on the fork fails closed without touching the persisted journal
          val before = store.persisted
          assert(store.reserve(branch, leaf0Root).isLeft)
          assert(Arrays.equals(before, store.persisted), s"$ctx: refused reservation must not write")
          assertMonotone(wallet, recovered(store, ctx), s"$ctx: alt ${ancestor + 1 + i}")
        }
        if (k % 5 == 0) rejectBlocksAt(s"$ctx alt-tip", Blake2b256.hash(ascii(s"alt-$ancestor-$k-0-box")))
        // Roll back the alternative suffix (depth k) and replay the canonical suffix
        val w0 = wallet
        assert(st.rollbackTo(ancestor).isRight, s"$ctx: rollback of alt suffix")
        assertSameState(st.currentManifest, expected(ancestor), s"$ctx: after alt rollback")
        assertMonotone(w0, wallet, s"$ctx: after alt rollback")
        // Stale descendant rollback is rejected and leaves state untouched
        assert(st.rollbackTo(ancestor + k).isLeft, s"$ctx: stale descendant rollback must reject")
        assertSameState(st.currentManifest, expected(ancestor), s"$ctx: after stale rollback")
        for (h <- ancestor + 1 to ancestor + k) {
          val (ops, ballot) = canonicalBlock(h)
          assert(presentToChain(st, ops, ballot, store, s"$ctx: canonical replay $h").isRight, s"$ctx: canonical replay $h")
          assertSameState(st.currentManifest, expected(h), s"$ctx: replay $h")
          assertMonotone(wallet, recovered(store, s"$ctx: replay $h"), s"$ctx: replay $h")
        }
        rejectBlocksAt(s"$ctx replay-tip", marker1)
      }
    }

    // Ancestor 3342: canonical suffix starts with the disclosed mature pin at 3343 and the marker at 3359
    rollbackMatrix(3342)
    assert(st.currentManifest.height == 3362)
    assert(st.workingPin02(commitment.branchId).isDefined)

    // Deep rollback from the disclosed mature pin all the way back to 2047
    assert(st.rollbackTo(2047).isRight)
    assertSameState(st.currentManifest, expected(2047), "deep rollback to 2047")
    assert(st.workingEntry03(commitment.commitC).isEmpty, "on-chain commitment disappears on deep rollback")
    assert(st.workingPin02(commitment.branchId).isEmpty && st.workingCandidateHead02(commitment.branchId).isEmpty, "on-chain pin disappears")
    wallet = recovered(store, "deep rollback")
    assert(wallet.disclosedBranches.contains(branch) && wallet.disclosedLeaf0Roots.contains(leaf0Root), "wallet keeps the retired branch")
    // Any reuse attempt fails closed: same opening, same branch with a new destination, same leaf0 root with a new branch
    val newDest = DestSpec(0x00.toByte, Array[Byte](0x1b, 0x3e, 0x08), Seq.empty, 1000, 10_000_000L).destSpecHash
    val sameBranchNewDest = buildLane2Commitment(0x00.toByte, k429, c429, newDest, None)
    assert(sameBranchNewDest.branchId.toVector == branch && !Arrays.equals(sameBranchNewDest.commitC, commitment.commitC))
    val sameLeafNewBranch = buildLane2Commitment(0x00.toByte, k429, Blake2b256.hash(ascii("history-c429-new")), dest, None)
    assert(sameLeafNewBranch.branchId.toVector != branch)
    assert(store.reserve(branch, leaf0Root).isLeft)
    assert(store.reserve(sameBranchNewDest.branchId.toVector, leaf0RootOf(k429)).isLeft)
    assert(store.reserve(sameLeafNewBranch.branchId.toVector, leaf0RootOf(k429)).isLeft)

    // Ancestor 2047: canonical suffix starts with enroll + commit + marker + first arm vote at 2048
    rollbackMatrix(2047)
    assert(st.currentManifest.height == 2067)
    wallet = recovered(store, "final")
    assert(wallet.disclosedBranches == Set(branch) && wallet.pending.isEmpty)
    assert(Arrays.equals(store.persisted, WalletJournalCodec.encodeJournal(Seq(ReserveRecord(branch, leaf0Root), ReleaseRecord(branch)))))
    info(s"byte-exact manifest/root comparisons: $comparedHeights")
  }

  test("P6-10. Fresh branch positive control on chain after a disclosed branch was rolled back") {
    val st = new ChainState(hShip = HShip)
    val store = DurableWallet.empty
    applyCanonical(st, PinHeight - 1, store)
    // durable reservation BEFORE the opening witness reaches ChainState at 3343
    assert(store.reserve(branch, leaf0Root).isRight)
    assert(recovered(store, "reserved 3343").pending.contains(branch))
    applyCanonical(st, PinHeight, store)
    assert(store.releaseWitness(branch).isRight)
    assert(st.rollbackTo(PinHeight - 1).isRight)
    assertSameState(st.currentManifest, expected(PinHeight - 1), "rolled back below the pin")
    // Blinded fresh commitment at 3343 (no disclosure), maturity 3343 + 720 = 4063
    val freshK = Blake2b256.hash(ascii("fresh-control-k"))
    val freshC = Blake2b256.hash(ascii("fresh-control-c"))
    val fresh = buildLane2Commitment(0x00.toByte, freshK, freshC, dest, None)
    assert(st.applyBlock(Seq(Commit03Op(fresh.cInner, fresh.optBytes, fresh.seal))).isRight)
    while (st.currentManifest.height < 3343 + RevealMaturityN - 2) assert(st.applyBlock(recordSnapshot = false).isRight)
    val before = recovered(store, "before fresh reservation")
    val freshBranch = fresh.branchId.toVector
    val freshPin = Seq[RegistryOp](Pin02Op(freshK, freshC, dest, fresh.commitC))
    assert(pinBranch(freshPin.head.asInstanceOf[Pin02Op]) == freshBranch)
    // Durable reservation BEFORE the first presentation, which is a REJECTED (immature) block: the opening is public anyway
    assert(store.reserve(freshBranch, leaf0RootOf(freshK)).isRight)
    assert(presentToChain(st, freshPin, BlockBallot(), store, "immature fresh pin").isLeft, "immature fresh pin at 4062 must reject")
    val crashAfterReject = DurableWallet.fromBytes(store.persisted)
    assert(crashAfterReject.recover.exists(j => j.pending.contains(freshBranch)), "a crash after the rejected presentation keeps the branch reserved")
    assert(crashAfterReject.reserve(freshBranch, leaf0RootOf(freshK)).isLeft, "the rejected opening can never be re-reserved")
    assert(st.applyBlock().isRight && st.currentManifest.height == 4062)
    assert(presentToChain(st, freshPin, BlockBallot(), store, "mature fresh pin").isRight, "mature fresh pin at 4063 must accept")
    assert(store.releaseWitness(freshBranch).isRight)
    val wallet = recovered(store, "fresh release")
    assertMonotone(before, wallet, "fresh reservation")
    assert(st.workingPin02(fresh.branchId).exists(e => Arrays.equals(e.commitC32, fresh.commitC)))
    // The retired branch stays refused by the wallet although its pin is absent on chain (the 2048 commitment is unopened again)
    assert(st.workingPin02(commitment.branchId).isEmpty)
    assert(st.workingEntry03(commitment.commitC).exists(e => e.status == StatusLive && e.bindingOpt.isEmpty))
    assert(store.reserve(branch, leaf0Root).isLeft)
    assert(wallet.disclosedBranches == Set(branch, freshBranch) && wallet.pending.isEmpty)
  }
}
