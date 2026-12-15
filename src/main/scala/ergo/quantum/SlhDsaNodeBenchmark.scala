package ergo.quantum

import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import scorex.crypto.hash.{Blake2b256, Sha256}
import scorex.util.bytesToId
import scorex.util.encode.Base16
import sigma.Extensions.ArrayOps
import sigma.ast.{CalcBlake2b256, CalcSha256, ErgoTree, PowHitCostKind}
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CGroupElement}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigma.pow.Autolykos2PowValidation
import sigma.{Colls, Header, VersionContext}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.eval.CPreHeader

import java.lang.management.ManagementFactory
import java.nio.charset.StandardCharsets
import java.security.{MessageDigest, Provider}
import java.util.{Arrays, Base64, Locale}
import scala.jdk.CollectionConverters._
import scala.util.control.NonFatal

/**
  * Standalone, privacy-safe community hardware calibration CLI for Layer 2 native
  * FIPS 205 SLH-DSA-SHA2-128s (`ErgoTree v4`, opcode `0xBA`).
  *
  * Mirrors the local `sigma-state 6.0.7` convergence-gated zero-per-hash-allocation
  * verifier, `PureScalaSha256Engine` midstate engine, and `SlhDsaSha256Backend` one-time
  * auto-selector (mandatory JCA `Provider` pinning + 7-branch `verifyEngineParity` self-check
  * + stability-window convergence under cooperative wave/time caps + `NonFatal` fail-closed
  * fallback) so node operators on ARM64 SBCs (Raspberry Pi 4/5, Apple Silicon, Ampere) or
  * non-SHA-NI x86-64 hosts can measure real hardware timings alongside Ergo's reference
  * opcodes (`ProveDlog`, `CalcBlake2b256`, `CalcSha256`, `Global.powHit`) in a clean forked JVM:
  *
  *   sbt benchSlhDsa
  *   sbt "benchSlhDsa --json"
  *   sbt "benchSlhDsa --quick"
  *   sbt "run bench-slhdsa-node"
  *
  * Output deliberately omits hostnames, usernames, and local filesystem paths so operators
  * can paste results directly into ErgoForum #5447.
  */
private[quantum] trait SlhDsaSha256Engine {
  def initPkSeed(pk32: Array[Byte]): Unit
  def shaReset(): Unit
  def shaUpdateByte(b: Byte): Unit
  def shaUpdate(src: Array[Byte], off: Int, len: Int): Unit
  def shaFinish(dst: Array[Byte], dstOff: Int, outLen: Int): Unit
  def tweakF(adrs: Array[Byte], in: Array[Byte], inOff: Int, out: Array[Byte], outOff: Int): Unit
  def tweakH(
      adrs: Array[Byte],
      a: Array[Byte], aOff: Int,
      b: Array[Byte], bOff: Int,
      out: Array[Byte], outOff: Int
  ): Unit
  def tweakTl(adrs: Array[Byte], body: Array[Byte], bodyLen: Int, out: Array[Byte], outOff: Int): Unit
}

/**
  * Self-contained pure-Scala FIPS 180-4 SHA-256 engine with `PK.seed || 0x00^48` midstate
  * caching (FIPS 205 Section 11.2.1), zero per-hash heap allocations.
  */
private[quantum] final class PureScalaSha256Engine extends SlhDsaSha256Engine {
  import PureScalaSha256Engine._

  private val block: Array[Byte] = new Array[Byte](64)
  private val w: Array[Int]      = new Array[Int](64)

  private var h0: Int = 0
  private var h1: Int = 0
  private var h2: Int = 0
  private var h3: Int = 0
  private var h4: Int = 0
  private var h5: Int = 0
  private var h6: Int = 0
  private var h7: Int = 0
  private var blockOff: Int    = 0
  private var totalBytes: Long = 0L

  private var ms0: Int = 0
  private var ms1: Int = 0
  private var ms2: Int = 0
  private var ms3: Int = 0
  private var ms4: Int = 0
  private var ms5: Int = 0
  private var ms6: Int = 0
  private var ms7: Int = 0

  override def shaReset(): Unit = {
    h0 = IV0; h1 = IV1; h2 = IV2; h3 = IV3
    h4 = IV4; h5 = IV5; h6 = IV6; h7 = IV7
    blockOff = 0
    totalBytes = 0L
  }

  private def shaResetMidstate(): Unit = {
    h0 = ms0; h1 = ms1; h2 = ms2; h3 = ms3
    h4 = ms4; h5 = ms5; h6 = ms6; h7 = ms7
    blockOff = 0
    totalBytes = 64L
  }

  @inline private def copyBytes(src: Array[Byte], srcOff: Int, dst: Array[Byte], dstOff: Int, len: Int): Unit = {
    var i = 0
    while (i < len) {
      dst(dstOff + i) = src(srcOff + i)
      i += 1
    }
  }

  @inline private def zeroBytes(dst: Array[Byte], from: Int, until: Int): Unit = {
    var i = from
    while (i < until) {
      dst(i) = 0
      i += 1
    }
  }

  override def initPkSeed(pk32: Array[Byte]): Unit = {
    shaReset()
    copyBytes(pk32, 0, block, 0, 16)
    zeroBytes(block, 16, 64)
    compressBlock(block, 0)
    ms0 = h0; ms1 = h1; ms2 = h2; ms3 = h3
    ms4 = h4; ms5 = h5; ms6 = h6; ms7 = h7
  }

  @inline private def compressBlock(buf: Array[Byte], off: Int): Unit = {
    val ww = w
    val kk = ShaK
    var i = 0
    var p = off
    while (i < 16) {
      ww(i) =
        ((buf(p) & 0xff) << 24) |
        ((buf(p + 1) & 0xff) << 16) |
        ((buf(p + 2) & 0xff) << 8) |
        (buf(p + 3) & 0xff)
      i += 1
      p += 4
    }
    while (i < 64) {
      val w15 = ww(i - 15)
      val s0  = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3)
      val w2  = ww(i - 2)
      val s1  = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10)
      ww(i) = ww(i - 16) + s0 + ww(i - 7) + s1
      i += 1
    }

    var a = h0; var b = h1; var c = h2; var d = h3
    var e = h4; var f = h5; var g = h6; var h = h7

    i = 0
    while (i < 64) {
      val s1    = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))
      val ch    = (e & f) ^ ((~e) & g)
      val temp1 = h + s1 + ch + kk(i) + ww(i)
      val s0    = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))
      val maj   = (a & b) ^ (a & c) ^ (b & c)
      val temp2 = s0 + maj

      h = g
      g = f
      f = e
      e = d + temp1
      d = c
      c = b
      b = a
      a = temp1 + temp2
      i += 1
    }

    h0 += a; h1 += b; h2 += c; h3 += d
    h4 += e; h5 += f; h6 += g; h7 += h
  }

  override def shaUpdateByte(b: Byte): Unit = {
    block(blockOff) = b
    blockOff += 1
    totalBytes += 1L
    if (blockOff == 64) {
      compressBlock(block, 0)
      blockOff = 0
    }
  }

  override def shaUpdate(src: Array[Byte], off: Int, len: Int): Unit = {
    if (len <= 0) return
    totalBytes += len.toLong
    var pos = off
    var rem = len
    if (blockOff > 0) {
      val take = Math.min(64 - blockOff, rem)
      copyBytes(src, pos, block, blockOff, take)
      blockOff += take
      pos += take
      rem -= take
      if (blockOff == 64) {
        compressBlock(block, 0)
        blockOff = 0
      }
    }
    while (rem >= 64) {
      compressBlock(src, pos)
      pos += 64
      rem -= 64
    }
    if (rem > 0) {
      copyBytes(src, pos, block, 0, rem)
      blockOff = rem
    }
  }

  @inline private def putBe32(dst: Array[Byte], off: Int, v: Int): Unit = {
    dst(off)     = (v >>> 24).toByte
    dst(off + 1) = (v >>> 16).toByte
    dst(off + 2) = (v >>> 8).toByte
    dst(off + 3) = v.toByte
  }

  override def shaFinish(dst: Array[Byte], dstOff: Int, outLen: Int): Unit = {
    val bitLen = totalBytes << 3
    val blk = block
    var pos = blockOff
    blk(pos) = 0x80.toByte
    pos += 1
    if (pos > 56) {
      while (pos < 64) { blk(pos) = 0; pos += 1 }
      compressBlock(blk, 0)
      pos = 0
    }
    while (pos < 56) { blk(pos) = 0; pos += 1 }
    putBe32(blk, 56, (bitLen >>> 32).toInt)
    putBe32(blk, 60, bitLen.toInt)
    compressBlock(blk, 0)
    blockOff = 0

    if (outLen == 16) {
      putBe32(dst, dstOff,      h0)
      putBe32(dst, dstOff + 4,  h1)
      putBe32(dst, dstOff + 8,  h2)
      putBe32(dst, dstOff + 12, h3)
    } else if (outLen == 32) {
      putBe32(dst, dstOff,      h0)
      putBe32(dst, dstOff + 4,  h1)
      putBe32(dst, dstOff + 8,  h2)
      putBe32(dst, dstOff + 12, h3)
      putBe32(dst, dstOff + 16, h4)
      putBe32(dst, dstOff + 20, h5)
      putBe32(dst, dstOff + 24, h6)
      putBe32(dst, dstOff + 28, h7)
    } else {
      var i = 0
      while (i < outLen) {
        val word = (i >>> 2) match {
          case 0 => h0; case 1 => h1; case 2 => h2; case 3 => h3
          case 4 => h4; case 5 => h5; case 6 => h6; case _ => h7
        }
        val shift = 24 - ((i & 3) << 3)
        dst(dstOff + i) = (word >>> shift).toByte
        i += 1
      }
    }
  }

  override def tweakF(adrs: Array[Byte], in: Array[Byte], inOff: Int, out: Array[Byte], outOff: Int): Unit = {
    val blk = block
    copyBytes(adrs, 0, blk, 0, 22)
    copyBytes(in, inOff, blk, 22, 16)
    blk(38) = 0x80.toByte
    zeroBytes(blk, 39, 62)
    blk(62) = 0x03.toByte
    blk(63) = 0x30.toByte

    h0 = ms0; h1 = ms1; h2 = ms2; h3 = ms3
    h4 = ms4; h5 = ms5; h6 = ms6; h7 = ms7
    compressBlock(blk, 0)

    putBe32(out, outOff,      h0)
    putBe32(out, outOff + 4,  h1)
    putBe32(out, outOff + 8,  h2)
    putBe32(out, outOff + 12, h3)
  }

  override def tweakH(
      adrs: Array[Byte],
      a: Array[Byte], aOff: Int,
      b: Array[Byte], bOff: Int,
      out: Array[Byte], outOff: Int
  ): Unit = {
    val blk = block
    copyBytes(adrs, 0, blk, 0, 22)
    copyBytes(a, aOff, blk, 22, 16)
    copyBytes(b, bOff, blk, 38, 16)
    blk(54) = 0x80.toByte
    zeroBytes(blk, 55, 62)
    blk(62) = 0x03.toByte
    blk(63) = 0xB0.toByte

    h0 = ms0; h1 = ms1; h2 = ms2; h3 = ms3
    h4 = ms4; h5 = ms5; h6 = ms6; h7 = ms7
    compressBlock(blk, 0)

    putBe32(out, outOff,      h0)
    putBe32(out, outOff + 4,  h1)
    putBe32(out, outOff + 8,  h2)
    putBe32(out, outOff + 12, h3)
  }

  override def tweakTl(adrs: Array[Byte], body: Array[Byte], bodyLen: Int, out: Array[Byte], outOff: Int): Unit = {
    shaResetMidstate()
    shaUpdate(adrs, 0, 22)
    shaUpdate(body, 0, bodyLen)
    shaFinish(out, outOff, 16)
  }
}

private[quantum] object PureScalaSha256Engine {
  private final val IV0: Int = 0x6a09e667
  private final val IV1: Int = 0xbb67ae85
  private final val IV2: Int = 0x3c6ef372
  private final val IV3: Int = 0xa54ff53a
  private final val IV4: Int = 0x510e527f
  private final val IV5: Int = 0x9b05688c
  private final val IV6: Int = 0x1f83d9ab
  private final val IV7: Int = 0x5be0cd19

  private final val ShaK: Array[Int] = Array(
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  )
}

/**
  * JVM SHA-256 backend auto-selector matching `sigma-state` R18 (`a3a74de6`):
  * one-time lazy calibration (`warmup()` available eagerly), mandatory `Provider` pinning,
  * 7-branch `verifyEngineParity` differential check, `-Dsigma.crypto.slhDsaSha256Backend=auto|jvm|pure`,
  * and fail-closed `NonFatal` fallback to `PureScalaSha256Engine`.
  */
private[quantum] object SlhDsaSha256Backend {
  final val BackendModeProperty: String = "sigma.crypto.slhDsaSha256Backend"

  private[quantum] final val WarmupMinWaves: Int      = 32
  private[quantum] final val WarmupMaxWaves: Int      = 256
  private[quantum] final val WarmupMinNanos: Long     = 200000000L  // 200 ms cooperative warmup target
  private[quantum] final val MaxTotalWaves: Int       = 512
  private[quantum] final val MaxTotalNanos: Long      = 1000000000L // 1.0 s hard cooperative ceiling
  private[quantum] final val WaveIters: Int           = 2000
  private[quantum] final val WindowSize: Int          = 7           // paired samples per stability window
  private[quantum] final val StableWindowsNeeded: Int = 3           // 3 consecutive windows within symmetric spread band
  private[quantum] final val MaxWindowSpreadPct: Int  = 15          // max (max - min) / min (%) across the 3-window run
  private[quantum] final val MinJvmAdvantagePct: Int  = 5           // >= 5% JVM advantage required to select JVM

  sealed trait BackendKind {
    def name: String
  }
  case object JvmMessageDigestBackend extends BackendKind {
    override val name: String = "jvm-md"
  }
  case object PureScalaMidstateBackend extends BackendKind {
    override val name: String = "pure-scala-midstate"
  }

  final case class CalibrationReport(
      selected: BackendKind,
      overrideMode: Option[BackendKind],
      parityStatus: Option[Boolean],
      pinnedProvider: Option[Provider],
      jvmMedianNs: Long,
      pureMedianNs: Long,
      calibrationNanos: Long,
      warmupWaves: Int,
      measurementWindows: Int,
      converged: Boolean,
      stopReason: String
  )

  private[quantum] final case class ScheduleOutcome(
      selected: BackendKind,
      parityOk: Boolean,
      jvmMedianNs: Long,
      pureMedianNs: Long,
      warmupWaves: Int,
      measurementWindows: Int,
      converged: Boolean,
      stopReason: String
  )

  @volatile private var calibrationSink: Int = 0

  private[quantum] def lastCalibrationSink: Int = calibrationSink

  private def runJvmChain(
      jvm: JvmMessageDigestSha256Engine,
      adrs: Array[Byte],
      buf: Array[Byte],
      iters: Int
  ): Int = {
    var i = 0
    while (i < iters) {
      jvm.tweakF(adrs, buf, 0, buf, 0)
      i += 1
    }
    buf(0) & 0xff
  }

  private def runPureChain(
      pure: PureScalaSha256Engine,
      adrs: Array[Byte],
      buf: Array[Byte],
      iters: Int
  ): Int = {
    var i = 0
    while (i < iters) {
      pure.tweakF(adrs, buf, 0, buf, 0)
      i += 1
    }
    buf(0) & 0xff
  }

  private[quantum] def parseModeOverride(raw: String): Option[BackendKind] = {
    if (raw == null) None
    else raw.trim.toLowerCase(Locale.ROOT) match {
      case "jvm" | "jvm-md" | "messagedigest"           => Some(JvmMessageDigestBackend)
      case "pure" | "purescala" | "pure-scala-midstate" => Some(PureScalaMidstateBackend)
      case _                                            => None
    }
  }

  private[quantum] def medianOf(samples: Array[Long]): Long = {
    if (samples == null || samples.isEmpty) return -1L
    val sorted = samples.clone()
    Arrays.sort(sorted)
    val n = sorted.length
    val mid = n >>> 1
    if ((n & 1) == 1) sorted(mid)
    else {
      val lo = sorted(mid - 1)
      val hi = sorted(mid)
      lo + ((hi - lo) >>> 1)
    }
  }

  /** Legacy raw-median comparison helper retained for unit-test parity checks (production auto uses [[selectBackendWithMargin]]). */
  private[quantum] def selectBackendFromSamples(jvmNs: Array[Long], pureNs: Array[Long]): BackendKind = {
    val jvmMed = medianOf(jvmNs)
    val pureMed = medianOf(pureNs)
    if (jvmMed > 0L && pureMed > 0L && jvmMed < pureMed) JvmMessageDigestBackend
    else PureScalaMidstateBackend
  }

  private[quantum] def elapsedSince(nowNs: Long, startNs: Long): Long = {
    val dt = nowNs - startNs
    if (dt >= 0L) dt else 0L
  }

  /** Symmetric overflow-safe spread check: `(maxVal - minVal) / minVal <= maxPct / 100`. */
  private[quantum] def withinSpreadPct(minVal: Long, maxVal: Long, maxPct: Int): Boolean = {
    if (minVal <= 0L || maxVal <= 0L || maxVal < minVal || maxPct < 0) false
    else {
      val diff = maxVal - minVal
      val pctL = maxPct.toLong
      if (diff <= Long.MaxValue / 100L && (pctL == 0L || minVal <= Long.MaxValue / pctL)) {
        diff * 100L <= minVal * pctL
      } else {
        BigInt(diff) * 100 <= BigInt(minVal) * pctL
      }
    }
  }

  private[quantum] def selectBackendWithMargin(
      jvmMed: Long,
      pureMed: Long,
      minJvmAdvantagePct: Int = MinJvmAdvantagePct
  ): BackendKind = {
    if (jvmMed <= 0L || pureMed <= 0L || minJvmAdvantagePct < 0 || minJvmAdvantagePct >= 100) {
      PureScalaMidstateBackend
    } else {
      val keepPct = 100L - minJvmAdvantagePct.toLong
      val jvmWins =
        if (jvmMed <= Long.MaxValue / 100L && pureMed <= Long.MaxValue / 100L) {
          jvmMed * 100L <= pureMed * keepPct
        } else {
          BigInt(jvmMed) * 100 <= BigInt(pureMed) * keepPct
        }
      if (jvmWins) JvmMessageDigestBackend else PureScalaMidstateBackend
    }
  }

  private[quantum] def runCalibrationSchedule(
      startNs: Long,
      clockNs: () => Long,
      runWave: Int => (Long, Long, Boolean),
      warmupMinWaves: Int = WarmupMinWaves,
      warmupMaxWaves: Int = WarmupMaxWaves,
      warmupMinNanos: Long = WarmupMinNanos,
      maxTotalWaves: Int = MaxTotalWaves,
      maxTotalNanos: Long = MaxTotalNanos,
      windowSize: Int = WindowSize,
      stableWindowsNeeded: Int = StableWindowsNeeded,
      maxWindowSpreadPct: Int = MaxWindowSpreadPct,
      minJvmAdvantagePct: Int = MinJvmAdvantagePct
  ): ScheduleOutcome = {
    require(
      windowSize > 0 && stableWindowsNeeded > 0 && maxTotalWaves >= windowSize &&
        warmupMinWaves >= 0 && warmupMaxWaves >= warmupMinWaves && maxTotalNanos > 0L,
      "Invalid calibration schedule parameters"
    )
    var totalWaves = 0
    var warmupWaves = 0
    val warmupStartNs = clockNs()
    while (
      (warmupWaves < warmupMinWaves ||
        (warmupWaves < warmupMaxWaves && elapsedSince(clockNs(), warmupStartNs) < warmupMinNanos)) &&
      totalWaves < maxTotalWaves &&
      elapsedSince(clockNs(), startNs) < maxTotalNanos
    ) {
      val (_, _, eqOk) = runWave(totalWaves)
      totalWaves += 1
      warmupWaves += 1
      if (!eqOk) {
        return ScheduleOutcome(PureScalaMidstateBackend, parityOk = false, -1L, -1L, warmupWaves, 0, converged = false, "parity-failed")
      }
    }

    val jvmWin  = new Array[Long](windowSize)
    val pureWin = new Array[Long](windowSize)
    var windows = 0
    var stableWindows = 0
    var runMinJvm = -1L
    var runMaxJvm = -1L
    var runMinPure = -1L
    var runMaxPure = -1L
    var runWinner: BackendKind = PureScalaMidstateBackend
    var lastJvmMed = -1L
    var lastPureMed = -1L
    var budgetHit = elapsedSince(clockNs(), startNs) >= maxTotalNanos

    while (!budgetHit && totalWaves + windowSize <= maxTotalWaves) {
      var s = 0
      var abortedMidWindow = false
      while (s < windowSize && !abortedMidWindow) {
        if (elapsedSince(clockNs(), startNs) >= maxTotalNanos) {
          budgetHit = true
          abortedMidWindow = true
        } else {
          val (jNs, pNs, eqOk) = runWave(totalWaves)
          totalWaves += 1
          if (!eqOk) {
            return ScheduleOutcome(PureScalaMidstateBackend, parityOk = false, -1L, -1L, warmupWaves, windows, converged = false, "parity-failed")
          }
          if (jNs <= 0L || pNs <= 0L) {
            return ScheduleOutcome(PureScalaMidstateBackend, parityOk = true, -1L, -1L, warmupWaves, windows, converged = false, "invalid-clock")
          }
          if (elapsedSince(clockNs(), startNs) >= maxTotalNanos) {
            budgetHit = true
            abortedMidWindow = true
          } else {
            jvmWin(s) = jNs
            pureWin(s) = pNs
            s += 1
          }
        }
      }
      if (!abortedMidWindow) {
        val jMed = medianOf(jvmWin)
        val pMed = medianOf(pureWin)
        if (jMed <= 0L || pMed <= 0L) {
          return ScheduleOutcome(PureScalaMidstateBackend, parityOk = true, -1L, -1L, warmupWaves, windows, converged = false, "invalid-clock")
        }
        windows += 1
        lastJvmMed = jMed
        lastPureMed = pMed
        val winner = selectBackendWithMargin(jMed, pMed, minJvmAdvantagePct)
        if (stableWindows == 0) {
          stableWindows = 1
          runMinJvm = jMed; runMaxJvm = jMed
          runMinPure = pMed; runMaxPure = pMed
          runWinner = winner
        } else {
          val candMinJvm  = Math.min(runMinJvm, jMed)
          val candMaxJvm  = Math.max(runMaxJvm, jMed)
          val candMinPure = Math.min(runMinPure, pMed)
          val candMaxPure = Math.max(runMaxPure, pMed)
          if (
            winner == runWinner &&
            withinSpreadPct(candMinJvm, candMaxJvm, maxWindowSpreadPct) &&
            withinSpreadPct(candMinPure, candMaxPure, maxWindowSpreadPct)
          ) {
            stableWindows += 1
            runMinJvm = candMinJvm; runMaxJvm = candMaxJvm
            runMinPure = candMinPure; runMaxPure = candMaxPure
          } else {
            stableWindows = 1
            runMinJvm = jMed; runMaxJvm = jMed
            runMinPure = pMed; runMaxPure = pMed
            runWinner = winner
          }
        }
        if (stableWindows >= stableWindowsNeeded && elapsedSince(clockNs(), startNs) < maxTotalNanos) {
          return ScheduleOutcome(winner, parityOk = true, jMed, pMed, warmupWaves, windows, converged = true, "converged")
        }
      }
    }

    val reason = if (budgetHit || elapsedSince(clockNs(), startNs) >= maxTotalNanos) "budget-exhausted" else "wave-cap"
    ScheduleOutcome(PureScalaMidstateBackend, parityOk = true, lastJvmMed, lastPureMed, warmupWaves, windows, converged = false, reason)
  }

  private def readModeOverride(): Option[BackendKind] = {
    val raw = try {
      System.getProperty(BackendModeProperty)
    } catch {
      case _: SecurityException => null
    }
    parseModeOverride(raw)
  }

  private[quantum] def verifyEngineParity(jvm: SlhDsaSha256Engine, pure: PureScalaSha256Engine): Boolean = {
    val jEmpty = new Array[Byte](32)
    val pEmpty = new Array[Byte](32)
    jvm.shaReset(); jvm.shaFinish(jEmpty, 0, 32)
    pure.shaReset(); pure.shaFinish(pEmpty, 0, 32)
    if (!Arrays.equals(jEmpty, pEmpty)) return false

    val streamMsg = Array.tabulate[Byte](131)(i => ((i * 73 + 19) & 0xff).toByte)
    val jStream = new Array[Byte](30)
    val pStream = new Array[Byte](30)
    jvm.shaReset()
    jvm.shaUpdateByte(streamMsg(0))
    jvm.shaUpdate(streamMsg, 1, 63)
    jvm.shaUpdateByte(streamMsg(64))
    jvm.shaUpdate(streamMsg, 65, 66)
    jvm.shaFinish(jStream, 0, 30)

    pure.shaReset()
    pure.shaUpdateByte(streamMsg(0))
    pure.shaUpdate(streamMsg, 1, 63)
    pure.shaUpdateByte(streamMsg(64))
    pure.shaUpdate(streamMsg, 65, 66)
    pure.shaFinish(pStream, 0, 30)
    if (!Arrays.equals(jStream, pStream)) return false

    val pk32 = Array.tabulate[Byte](32)(i => ((i * 29 + 5) & 0xff).toByte)
    val adrs = Array.tabulate[Byte](22)(i => ((i * 43 + 11) & 0xff).toByte)
    jvm.initPkSeed(pk32)
    pure.initPkSeed(pk32)

    val jF = Array.tabulate[Byte](16)(i => ((i * 7 + 3) & 0xff).toByte)
    val pF = jF.clone()
    jvm.tweakF(adrs, jF, 0, jF, 0)
    pure.tweakF(adrs, pF, 0, pF, 0)
    if (!Arrays.equals(jF, pF)) return false

    val y = Array.tabulate[Byte](16)(i => ((i * 19 + 9) & 0xff).toByte)
    val jHa = jF.clone(); val pHa = pF.clone()
    jvm.tweakH(adrs, jHa, 0, y, 0, jHa, 0)
    pure.tweakH(adrs, pHa, 0, y, 0, pHa, 0)
    if (!Arrays.equals(jHa, pHa)) return false

    val jHb = y.clone(); val pHb = y.clone()
    jvm.tweakH(adrs, jF, 0, jHb, 0, jHb, 0)
    pure.tweakH(adrs, pF, 0, pHb, 0, pHb, 0)
    if (!Arrays.equals(jHb, pHb)) return false

    val body224 = Array.tabulate[Byte](224)(i => ((i * 61 + 23) & 0xff).toByte)
    val jTl14 = new Array[Byte](16); val pTl14 = new Array[Byte](16)
    jvm.tweakTl(adrs, body224, 224, jTl14, 0)
    pure.tweakTl(adrs, body224, 224, pTl14, 0)
    if (!Arrays.equals(jTl14, pTl14)) return false

    val body560 = Array.tabulate[Byte](560)(i => ((i * 97 + 13) & 0xff).toByte)
    val jTl35 = new Array[Byte](16); val pTl35 = new Array[Byte](16)
    jvm.tweakTl(adrs, body560, 560, jTl35, 0)
    pure.tweakTl(adrs, body560, 560, pTl35, 0)
    Arrays.equals(jTl35, pTl35)
  }

  private def verifyPinnedProvider(providerOpt: Option[Provider], pure: PureScalaSha256Engine): Boolean = {
    providerOpt match {
      case None => false
      case Some(p) =>
        val pinnedMd = MessageDigest.getInstance("SHA-256", p)
        pinnedMd != null && verifyEngineParity(new JvmMessageDigestSha256Engine(pinnedMd), pure)
    }
  }

  private def elapsedNanos(startNs: Long): Long = {
    val dt = System.nanoTime() - startNs
    if (dt >= 0L) dt else 0L
  }

  private[quantum] def calibrateWithFactory(
      overrideOpt: Option[BackendKind],
      digestFactory: () => MessageDigest
  ): CalibrationReport = {
    val startNs = System.nanoTime()
    overrideOpt match {
      case Some(PureScalaMidstateBackend) =>
        CalibrationReport(
          selected = PureScalaMidstateBackend,
          overrideMode = Some(PureScalaMidstateBackend),
          parityStatus = None,
          pinnedProvider = None,
          jvmMedianNs = -1L,
          pureMedianNs = -1L,
          calibrationNanos = elapsedNanos(startNs),
          warmupWaves = 0,
          measurementWindows = 0,
          converged = false,
          stopReason = "forced-pure"
        )

      case Some(JvmMessageDigestBackend) =>
        try {
          val md = digestFactory()
          if (md == null) {
            return CalibrationReport(
              PureScalaMidstateBackend, Some(JvmMessageDigestBackend), Some(false), None, -1L, -1L,
              elapsedNanos(startNs), 0, 0, converged = false, "parity-failed"
            )
          }
          val providerOpt = Option(md.getProvider)
          val jvm = new JvmMessageDigestSha256Engine(md)
          val pure = new PureScalaSha256Engine()
          if (verifyEngineParity(jvm, pure) && verifyPinnedProvider(providerOpt, pure)) {
            CalibrationReport(
              JvmMessageDigestBackend, Some(JvmMessageDigestBackend), Some(true), providerOpt, -1L, -1L,
              elapsedNanos(startNs), 0, 0, converged = false, "forced-jvm"
            )
          } else {
            CalibrationReport(
              PureScalaMidstateBackend, Some(JvmMessageDigestBackend), Some(false), None, -1L, -1L,
              elapsedNanos(startNs), 0, 0, converged = false, "parity-failed"
            )
          }
        } catch {
          case NonFatal(_) =>
            CalibrationReport(
              PureScalaMidstateBackend, Some(JvmMessageDigestBackend), Some(false), None, -1L, -1L,
              elapsedNanos(startNs), 0, 0, converged = false, "error-fallback"
            )
        }

      case None =>
        try {
          val md = digestFactory()
          if (md == null) {
            return CalibrationReport(
              PureScalaMidstateBackend, None, Some(false), None, -1L, -1L,
              elapsedNanos(startNs), 0, 0, converged = false, "parity-failed"
            )
          }
          val providerOpt = Option(md.getProvider)
          val jvm  = new JvmMessageDigestSha256Engine(md)
          val pure = new PureScalaSha256Engine()

          if (!verifyEngineParity(jvm, pure) || !verifyPinnedProvider(providerOpt, pure)) {
            return CalibrationReport(
              PureScalaMidstateBackend, None, Some(false), None, -1L, -1L,
              elapsedNanos(startNs), 0, 0, converged = false, "parity-failed"
            )
          }

          val pk32 = Array.tabulate[Byte](32)(i => ((i * 29 + 5) & 0xff).toByte)
          val adrs = Array.tabulate[Byte](22)(i => ((i * 43 + 11) & 0xff).toByte)
          val jvmBuf  = Array.tabulate[Byte](16)(i => ((i * 7 + 3) & 0xff).toByte)
          val pureBuf = jvmBuf.clone()

          jvm.initPkSeed(pk32)
          pure.initPkSeed(pk32)

          var sink = 0
          val outcome = runCalibrationSchedule(
            startNs = startNs,
            clockNs = () => System.nanoTime(),
            runWave = { waveIdx =>
              if ((waveIdx & 1) == 0) {
                val t0 = System.nanoTime()
                val jOut = runJvmChain(jvm, adrs, jvmBuf, WaveIters)
                val jNs = System.nanoTime() - t0
                val t1 = System.nanoTime()
                val pOut = runPureChain(pure, adrs, pureBuf, WaveIters)
                val pNs = System.nanoTime() - t1
                sink = ((sink * 31) ^ jOut ^ (pOut << 1)) & 0xff
                (jNs, pNs, Arrays.equals(jvmBuf, pureBuf))
              } else {
                val t1 = System.nanoTime()
                val pOut = runPureChain(pure, adrs, pureBuf, WaveIters)
                val pNs = System.nanoTime() - t1
                val t0 = System.nanoTime()
                val jOut = runJvmChain(jvm, adrs, jvmBuf, WaveIters)
                val jNs = System.nanoTime() - t0
                sink = ((sink * 31) ^ jOut ^ (pOut << 1)) & 0xff
                (jNs, pNs, Arrays.equals(jvmBuf, pureBuf))
              }
            }
          )
          calibrationSink = sink

          val chosen = if (outcome.parityOk && outcome.converged) outcome.selected else PureScalaMidstateBackend
          CalibrationReport(
            selected = chosen,
            overrideMode = None,
            parityStatus = Some(outcome.parityOk),
            pinnedProvider = if (chosen == JvmMessageDigestBackend) providerOpt else None,
            jvmMedianNs = outcome.jvmMedianNs,
            pureMedianNs = outcome.pureMedianNs,
            calibrationNanos = elapsedNanos(startNs),
            warmupWaves = outcome.warmupWaves,
            measurementWindows = outcome.measurementWindows,
            converged = outcome.converged,
            stopReason = outcome.stopReason
          )
        } catch {
          case NonFatal(_) =>
            CalibrationReport(
              PureScalaMidstateBackend, None, Some(false), None, -1L, -1L,
              elapsedNanos(startNs), 0, 0, converged = false, "error-fallback"
            )
        }
    }
  }

  /**
    * Read-only diagnostic repeating the exact `WaveIters`-call F-chain calibration kernel after
    * benchmark warmup against a required parity-verified JCA [[Provider]], without mutating
    * [[calibrationReport]].
    */
  private[quantum] def measurePostWarmupFChain(provider: Provider): (Long, Long) = {
    require(provider != null, "Verified JCA Provider must not be null for post-warmup F-chain diagnostic")
    val md   = MessageDigest.getInstance("SHA-256", provider)
    val jvm  = new JvmMessageDigestSha256Engine(md)
    val pure = new PureScalaSha256Engine()
    val pk32 = Array.tabulate[Byte](32)(i => ((i * 29 + 5) & 0xff).toByte)
    val adrs = Array.tabulate[Byte](22)(i => ((i * 43 + 11) & 0xff).toByte)
    val jvmBuf  = Array.tabulate[Byte](16)(i => ((i * 7 + 3) & 0xff).toByte)
    val pureBuf = jvmBuf.clone()
    jvm.initPkSeed(pk32)
    pure.initPkSeed(pk32)

    val jvmSamples  = new Array[Long](WindowSize)
    val pureSamples = new Array[Long](WindowSize)
    var sink = 0
    var r = 0
    while (r < WindowSize) {
      if ((r & 1) == 0) {
        val t0 = System.nanoTime()
        val jOut = runJvmChain(jvm, adrs, jvmBuf, WaveIters)
        jvmSamples(r) = System.nanoTime() - t0
        val t1 = System.nanoTime()
        val pOut = runPureChain(pure, adrs, pureBuf, WaveIters)
        pureSamples(r) = System.nanoTime() - t1
        sink = ((sink * 31) ^ jOut ^ (pOut << 1)) & 0xff
      } else {
        val t1 = System.nanoTime()
        val pOut = runPureChain(pure, adrs, pureBuf, WaveIters)
        pureSamples(r) = System.nanoTime() - t1
        val t0 = System.nanoTime()
        val jOut = runJvmChain(jvm, adrs, jvmBuf, WaveIters)
        jvmSamples(r) = System.nanoTime() - t0
        sink = ((sink * 31) ^ jOut ^ (pOut << 1)) & 0xff
      }
      require(Arrays.equals(jvmBuf, pureBuf), "Post-warmup F-chain diagnostic parity mismatch")
      r += 1
    }
    calibrationSink = sink
    (medianOf(jvmSamples), medianOf(pureSamples))
  }

  private def calibrateBackend(): CalibrationReport =
    calibrateWithFactory(readModeOverride(), () => MessageDigest.getInstance("SHA-256"))

  lazy val calibrationReport: CalibrationReport = calibrateBackend()

  def warmup(): Unit = {
    val _ = calibrationReport
  }

  def activeBackend: BackendKind = calibrationReport.selected

  private[quantum] def newJvmMessageDigestEngine(md: MessageDigest): SlhDsaSha256Engine =
    new JvmMessageDigestSha256Engine(md)

  private[quantum] def newJvmMessageDigestEngine(): SlhDsaSha256Engine =
    new JvmMessageDigestSha256Engine(MessageDigest.getInstance("SHA-256"))

  private[quantum] def newPureScalaEngine(): SlhDsaSha256Engine = new PureScalaSha256Engine()

  private[quantum] def newEngineForReport(report: CalibrationReport): SlhDsaSha256Engine = {
    report.selected match {
      case PureScalaMidstateBackend => new PureScalaSha256Engine()
      case JvmMessageDigestBackend =>
        report.pinnedProvider match {
          case Some(p) =>
            try {
              new JvmMessageDigestSha256Engine(MessageDigest.getInstance("SHA-256", p))
            } catch {
              case NonFatal(_) => new PureScalaSha256Engine()
            }
          case None =>
            new PureScalaSha256Engine()
        }
    }
  }

  def newEngine(): SlhDsaSha256Engine = newEngineForReport(calibrationReport)

  private final class JvmMessageDigestSha256Engine(private val md: MessageDigest) extends SlhDsaSha256Engine {
    private val prefixBuf: Array[Byte] = new Array[Byte](64 + 22 + 32)
    private val digestOut: Array[Byte] = new Array[Byte](32)

    override def initPkSeed(pk32: Array[Byte]): Unit = {
      System.arraycopy(pk32, 0, prefixBuf, 0, 16)
      Arrays.fill(prefixBuf, 16, 64, 0.toByte)
    }

    override def shaReset(): Unit = md.reset()

    override def shaUpdateByte(b: Byte): Unit = md.update(b)

    override def shaUpdate(src: Array[Byte], off: Int, len: Int): Unit = {
      if (len > 0) md.update(src, off, len)
    }

    override def shaFinish(dst: Array[Byte], dstOff: Int, outLen: Int): Unit = {
      md.digest(digestOut, 0, 32)
      System.arraycopy(digestOut, 0, dst, dstOff, outLen)
    }

    override def tweakF(adrs: Array[Byte], in: Array[Byte], inOff: Int, out: Array[Byte], outOff: Int): Unit = {
      System.arraycopy(adrs, 0, prefixBuf, 64, 22)
      System.arraycopy(in, inOff, prefixBuf, 86, 16)
      md.reset()
      md.update(prefixBuf, 0, 102)
      md.digest(digestOut, 0, 32)
      System.arraycopy(digestOut, 0, out, outOff, 16)
    }

    override def tweakH(
        adrs: Array[Byte],
        a: Array[Byte], aOff: Int,
        b: Array[Byte], bOff: Int,
        out: Array[Byte], outOff: Int
    ): Unit = {
      System.arraycopy(adrs, 0, prefixBuf, 64, 22)
      System.arraycopy(a, aOff, prefixBuf, 86, 16)
      System.arraycopy(b, bOff, prefixBuf, 102, 16)
      md.reset()
      md.update(prefixBuf, 0, 118)
      md.digest(digestOut, 0, 32)
      System.arraycopy(digestOut, 0, out, outOff, 16)
    }

    override def tweakTl(adrs: Array[Byte], body: Array[Byte], bodyLen: Int, out: Array[Byte], outOff: Int): Unit = {
      System.arraycopy(adrs, 0, prefixBuf, 64, 22)
      md.reset()
      md.update(prefixBuf, 0, 86)
      if (bodyLen > 0) md.update(body, 0, bodyLen)
      md.digest(digestOut, 0, 32)
      System.arraycopy(digestOut, 0, out, outOff, 16)
    }
  }
}

/**
  * Zero-per-hash-allocation FIPS 205 SLH-DSA-SHA2-128s verifier + synthetic 3,823-tweakable-hash
  * worst-case workload driver (matching `sigma-state` R18 `a3a74de6`).
  */
private[quantum] object SlhDsaFastVerifier {
  final val N: Int        = 16
  final val H: Int        = 63
  final val D: Int        = 7
  final val HPrime: Int   = 9
  final val A: Int        = 12
  final val K: Int        = 14
  final val W: Int        = 16
  final val Len1: Int     = 32
  final val Len2: Int     = 3
  final val Len: Int      = 35
  final val M: Int        = 30
  final val PkBytes: Int  = 32
  final val SigBytes: Int = N + K * (1 + A) * N + D * (Len + HPrime) * N // 7,856 bytes

  private final val TypeWotsHash: Byte  = 0
  private final val TypeWotsPk: Byte    = 1
  private final val TypeTree: Byte      = 2
  private final val TypeForsTree: Byte  = 3
  private final val TypeForsRoots: Byte = 4

  private final val EmptyBytes: Array[Byte] = new Array[Byte](0)

  private final class Scratch(val engine: SlhDsaSha256Engine) {
    val adrs: Array[Byte]      = new Array[Byte](22)
    val hmsg: Array[Byte]      = new Array[Byte](32)
    val forsRoots: Array[Byte] = new Array[Byte](K * N)
    val wotsPk: Array[Byte]    = new Array[Byte](Len * N)
    val wotsDigits: Array[Int] = new Array[Int](Len)
    val node: Array[Byte]      = new Array[Byte](N)

    @inline private def putBe32(dst: Array[Byte], off: Int, v: Int): Unit = {
      dst(off)     = (v >>> 24).toByte
      dst(off + 1) = (v >>> 16).toByte
      dst(off + 2) = (v >>> 8).toByte
      dst(off + 3) = v.toByte
    }

    @inline def setLayer(layer: Int): Unit = adrs(0) = layer.toByte

    @inline def setTree(tree: Long): Unit = {
      adrs(1) = (tree >>> 56).toByte
      adrs(2) = (tree >>> 48).toByte
      adrs(3) = (tree >>> 40).toByte
      adrs(4) = (tree >>> 32).toByte
      adrs(5) = (tree >>> 24).toByte
      adrs(6) = (tree >>> 16).toByte
      adrs(7) = (tree >>> 8).toByte
      adrs(8) = tree.toByte
    }

    @inline def setTypeAndClear(t: Byte): Unit = {
      adrs(9) = t
      var i = 10
      while (i < 22) { adrs(i) = 0; i += 1 }
    }

    @inline def setKeyPair(kp: Int): Unit      = putBe32(adrs, 10, kp)
    @inline def setChainOrHeight(v: Int): Unit = putBe32(adrs, 14, v)
    @inline def setHashOrIndex(v: Int): Unit   = putBe32(adrs, 18, v)
  }

  private def computeHMsg(
      sc: Scratch,
      sig: Array[Byte],
      pk32: Array[Byte],
      msg: Array[Byte],
      usePurePrefix: Boolean,
      ctx: Array[Byte]
  ): Unit = {
    val eng = sc.engine
    eng.shaReset()
    eng.shaUpdate(sig, 0, N)
    eng.shaUpdate(pk32, 0, 2 * N)
    if (usePurePrefix) {
      eng.shaUpdateByte(0.toByte)
      eng.shaUpdateByte(ctx.length.toByte)
      if (ctx.length > 0) eng.shaUpdate(ctx, 0, ctx.length)
    }
    eng.shaUpdate(msg, 0, msg.length)
    eng.shaFinish(sc.hmsg, 0, 32)

    eng.shaReset()
    eng.shaUpdate(sig, 0, N)
    eng.shaUpdate(pk32, 0, N)
    eng.shaUpdate(sc.hmsg, 0, 32)
    eng.shaUpdateByte(0.toByte)
    eng.shaUpdateByte(0.toByte)
    eng.shaUpdateByte(0.toByte)
    eng.shaUpdateByte(0.toByte)
    eng.shaFinish(sc.hmsg, 0, M)
  }

  private def fillBase2bWots(msg16: Array[Byte], out: Array[Int]): Unit = {
    var csum = 0
    var i = 0
    while (i < N) {
      val b  = msg16(i) & 0xff
      val hi = (b >>> 4) & 0x0f
      val lo = b & 0x0f
      out(2 * i)     = hi
      out(2 * i + 1) = lo
      csum += (W - 1 - hi) + (W - 1 - lo)
      i += 1
    }
    out(Len1)     = (csum >>> 8) & 0x0f
    out(Len1 + 1) = (csum >>> 4) & 0x0f
    out(Len1 + 2) = csum & 0x0f
  }

  @inline private def copyN(src: Array[Byte], srcOff: Int, dst: Array[Byte], dstOff: Int): Unit = {
    var i = 0
    while (i < N) {
      dst(dstOff + i) = src(srcOff + i)
      i += 1
    }
  }

  private def forsPkFromSig(sc: Scratch, sig: Array[Byte], sigOff: Int, idxTree: Long, idxLeaf: Int): Unit = {
    val eng = sc.engine
    sc.setLayer(0)
    sc.setTree(idxTree)
    var pos = sigOff
    var bitPos = 0
    var i = 0
    while (i < K) {
      var idx = 0
      var b = 0
      while (b < A) {
        val byteIdx   = bitPos >>> 3
        val bitInByte = 7 - (bitPos & 7)
        idx = (idx << 1) | ((sc.hmsg(byteIdx) >>> bitInByte) & 1)
        bitPos += 1
        b += 1
      }
      val base = i << A

      sc.setTypeAndClear(TypeForsTree)
      sc.setKeyPair(idxLeaf)
      sc.setChainOrHeight(0)
      sc.setHashOrIndex(base + idx)
      eng.tweakF(sc.adrs, sig, pos, sc.node, 0)
      pos += N

      var j = 0
      while (j < A) {
        sc.setChainOrHeight(j + 1)
        sc.setHashOrIndex((base + idx) >>> (j + 1))
        if (((idx >>> j) & 1) == 0) {
          eng.tweakH(sc.adrs, sc.node, 0, sig, pos, sc.node, 0)
        } else {
          eng.tweakH(sc.adrs, sig, pos, sc.node, 0, sc.node, 0)
        }
        pos += N
        j += 1
      }
      copyN(sc.node, 0, sc.forsRoots, i * N)
      i += 1
    }
    sc.setTypeAndClear(TypeForsRoots)
    sc.setKeyPair(idxLeaf)
    eng.tweakTl(sc.adrs, sc.forsRoots, K * N, sc.node, 0)
  }

  private def xmssPkFromSig(sc: Scratch, layer: Int, curTree: Long, idx: Int, sig: Array[Byte], sigOff: Int): Unit = {
    val eng = sc.engine
    fillBase2bWots(sc.node, sc.wotsDigits)

    sc.setLayer(layer)
    sc.setTree(curTree)
    sc.setTypeAndClear(TypeWotsHash)
    sc.setKeyPair(idx)

    val digits = sc.wotsDigits
    var i = 0
    while (i < Len) {
      sc.setChainOrHeight(i)
      copyN(sig, sigOff + i * N, sc.node, 0)
      var j = digits(i)
      while (j < W - 1) {
        sc.setHashOrIndex(j)
        eng.tweakF(sc.adrs, sc.node, 0, sc.node, 0)
        j += 1
      }
      copyN(sc.node, 0, sc.wotsPk, i * N)
      i += 1
    }

    sc.setTypeAndClear(TypeWotsPk)
    sc.setKeyPair(idx)
    eng.tweakTl(sc.adrs, sc.wotsPk, Len * N, sc.node, 0)

    sc.setTypeAndClear(TypeTree)
    var k = 0
    while (k < HPrime) {
      sc.setChainOrHeight(k + 1)
      sc.setHashOrIndex(idx >>> (k + 1))
      val authOff = sigOff + (Len + k) * N
      if (((idx >>> k) & 1) == 0) {
        eng.tweakH(sc.adrs, sc.node, 0, sig, authOff, sc.node, 0)
      } else {
        eng.tweakH(sc.adrs, sig, authOff, sc.node, 0, sc.node, 0)
      }
      k += 1
    }
  }

  private def bytesToLong(arr: Array[Byte], off: Int, len: Int): Long = {
    var v = 0L
    var i = 0
    while (i < len) { v = (v << 8) | (arr(off + i) & 0xffL); i += 1 }
    v
  }

  private def bytesToInt(arr: Array[Byte], off: Int, len: Int): Int = {
    var v = 0
    var i = 0
    while (i < len) { v = (v << 8) | (arr(off + i) & 0xff); i += 1 }
    v
  }

  def verifyWithEngine(
      engine: SlhDsaSha256Engine,
      pk32: Array[Byte],
      msg: Array[Byte],
      sig: Array[Byte]
  ): Boolean = {
    if (engine == null || pk32 == null || msg == null || sig == null) return false
    if (pk32.length != PkBytes || sig.length != SigBytes) return false

    val sc = new Scratch(engine)
    engine.initPkSeed(pk32)
    computeHMsg(sc, sig, pk32, msg, usePurePrefix = true, ctx = EmptyBytes)

    val idxTree = bytesToLong(sc.hmsg, 21, 7) & ((1L << 54) - 1L)
    val idxLeaf = bytesToInt(sc.hmsg, 28, 2) & ((1 << HPrime) - 1)

    forsPkFromSig(sc, sig, N, idxTree, idxLeaf)

    var pos     = N + K * (1 + A) * N
    var curTree = idxTree
    var curLeaf = idxLeaf
    var layer   = 0
    while (layer < D) {
      xmssPkFromSig(sc, layer, curTree, curLeaf, sig, pos)
      pos += (Len + HPrime) * N
      curLeaf = (curTree & ((1L << HPrime) - 1L)).toInt
      curTree = curTree >>> HPrime
      layer += 1
    }

    var diff = 0
    var i = 0
    while (i < N) {
      diff |= (sc.node(i) ^ pk32(N + i)) & 0xff
      i += 1
    }
    diff == 0
  }

  def verify(pk32: Array[Byte], msg: Array[Byte], sig: Array[Byte]): Boolean = {
    if (pk32 == null || msg == null || sig == null) return false
    if (pk32.length != PkBytes || sig.length != SigBytes) return false
    verifyWithEngine(SlhDsaSha256Backend.newEngine(), pk32, msg, sig)
  }

  def verifyPureScala(pk32: Array[Byte], msg: Array[Byte], sig: Array[Byte]): Boolean = {
    if (pk32 == null || msg == null || sig == null) return false
    if (pk32.length != PkBytes || sig.length != SigBytes) return false
    verifyWithEngine(new PureScalaSha256Engine(), pk32, msg, sig)
  }

  def measureWotsChainSteps(pk32: Array[Byte], msg: Array[Byte], sig: Array[Byte]): (Int, Int) = {
    if (pk32 == null || msg == null || sig == null || pk32.length != PkBytes || sig.length != SigBytes) {
      return (0, 0)
    }
    val eng = SlhDsaSha256Backend.newEngine()
    val sc = new Scratch(eng)
    eng.initPkSeed(pk32)
    computeHMsg(sc, sig, pk32, msg, usePurePrefix = true, ctx = EmptyBytes)
    val idxTree = bytesToLong(sc.hmsg, 21, 7) & ((1L << 54) - 1L)
    val idxLeaf = bytesToInt(sc.hmsg, 28, 2) & ((1 << HPrime) - 1)
    forsPkFromSig(sc, sig, N, idxTree, idxLeaf)
    var pos = N + K * (1 + A) * N
    var curTree = idxTree
    var curLeaf = idxLeaf
    var layer = 0
    var totalWotsSteps = 0
    while (layer < D) {
      fillBase2bWots(sc.node, sc.wotsDigits)
      var i = 0
      while (i < Len) {
        totalWotsSteps += (W - 1 - sc.wotsDigits(i))
        i += 1
      }
      xmssPkFromSig(sc, layer, curTree, curLeaf, sig, pos)
      pos += (Len + HPrime) * N
      curLeaf = (curTree & ((1L << HPrime) - 1L)).toInt
      curTree = curTree >>> HPrime
      layer += 1
    }
    val totalTweakable = (K * (1 + A) + 1) + D * (1 + HPrime) + totalWotsSteps
    (totalWotsSteps, totalTweakable)
  }

  def benchmarkExactMax3823WithEngine(
      eng: SlhDsaSha256Engine,
      pk32: Array[Byte],
      msg: Array[Byte],
      sig: Array[Byte]
  ): Int = {
    if (pk32 == null || msg == null || sig == null || pk32.length != PkBytes || sig.length != SigBytes) {
      return 0
    }
    val sc = new Scratch(eng)
    eng.initPkSeed(pk32)
    computeHMsg(sc, sig, pk32, msg, usePurePrefix = true, ctx = EmptyBytes)
    var acc = 0
    var i = 0
    while (i < M) { acc = acc * 31 + (sc.hmsg(i) & 0xff); i += 1 }
    val idxTree = bytesToLong(sc.hmsg, 21, 7) & ((1L << 54) - 1L)
    val idxLeaf = bytesToInt(sc.hmsg, 28, 2) & ((1 << HPrime) - 1)
    forsPkFromSig(sc, sig, N, idxTree, idxLeaf)
    i = 0
    while (i < N) { acc = acc * 31 + (sc.node(i) & 0xff); i += 1 }
    var pos = N + K * (1 + A) * N
    var curTree = idxTree
    var curLeaf = idxLeaf
    var layer = 0
    while (layer < D) {
      var z = 0
      while (z < N) { sc.node(z) = 0; z += 1 }
      xmssPkFromSig(sc, layer, curTree, curLeaf, sig, pos)
      z = 0
      while (z < N) { acc = acc * 31 + (sc.node(z) & 0xff); z += 1 }
      pos += (Len + HPrime) * N
      curLeaf = (curTree & ((1L << HPrime) - 1L)).toInt
      curTree = curTree >>> HPrime
      layer += 1
    }
    acc
  }

  def benchmarkExactMax3823Workload(
      pureScala: Boolean,
      pk32: Array[Byte],
      msg: Array[Byte],
      sig: Array[Byte]
  ): Int = {
    if (pk32 == null || msg == null || sig == null || pk32.length != PkBytes || sig.length != SigBytes) {
      return 0
    }
    val eng = if (pureScala) new PureScalaSha256Engine() else SlhDsaSha256Backend.newEngine()
    benchmarkExactMax3823WithEngine(eng, pk32, msg, sig)
  }
}

object SlhDsaNodeBenchmark {

  final val RuleBMnemonic: String =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
  final val ExpectedRuleBPkHex: String =
    "f8739c94ad3953a3f21d4760a2a7d3e1d9afa52fcb69614b9f6b7979fc227c69"
  final val FixtureResourcePath: String       = "/slhdsa-ruleb-1143b-sig.b64"
  final val FixtureMsgLength: Int             = 1143
  final val ExpectedExact3823Fingerprint: Int = 408779535
  final val SlhBaseJitCost: Int               = 50000
  final val SlhPerChunkJitCost: Int     = 8
  final val SlhChunkSize: Int           = 64
  final val FixtureJitCost: Int         = SlhBaseJitCost + ((FixtureMsgLength + SlhChunkSize - 1) / SlhChunkSize) * SlhPerChunkJitCost // 50,144

  final case class BenchmarkRow(
      label: String,
      jitCost: Int,
      medianUs: Double,
      nsPerJitCost: Double,
      blk8mMs: Double
  )

  final case class NodeBenchmarkResult(
      osName: String,
      osArch: String,
      javaVersion: String,
      javaVmName: String,
      availableProcessors: Int,
      shaFlags: String,
      selectedBackend: String,
      overrideMode: String,
      parityStatus: String,
      pinnedProvider: String,
      calMs: Double,
      jvmCalNs: Long,
      pureCalNs: Long,
      warmupWaves: Int,
      measurementWindows: Int,
      converged: Boolean,
      stopReason: String,
      calibrationIters: Int,
      postWarmJvmNs: Long,
      postWarmPureNs: Long,
      typicalWotsSteps: Int,
      typicalTweakable: Int,
      exactMax3823Fingerprint: Int,
      tweakCounts: (Int, Int, Int),
      compressions: (Long, Long),
      quickMode: Boolean,
      rows: Seq[BenchmarkRow]
  )

  final class CountingEngine(private val inner: SlhDsaSha256Engine) extends SlhDsaSha256Engine {
    var initPkSeedCalls: Int   = 0
    var shaFinishCalls: Int    = 0
    var tweakFCalls: Int       = 0
    var tweakHCalls: Int       = 0
    var tweakTlCalls: Int      = 0
    var pureCompressions: Long = 0L
    var jvmCompressions: Long  = 0L
    private var streamBytes: Long = 0L

    override def initPkSeed(pk32: Array[Byte]): Unit = {
      initPkSeedCalls += 1
      pureCompressions += 1L
      inner.initPkSeed(pk32)
    }
    override def shaReset(): Unit = {
      streamBytes = 0L
      inner.shaReset()
    }
    override def shaUpdateByte(b: Byte): Unit = {
      streamBytes += 1L
      inner.shaUpdateByte(b)
    }
    override def shaUpdate(src: Array[Byte], off: Int, len: Int): Unit = {
      if (len > 0) streamBytes += len.toLong
      inner.shaUpdate(src, off, len)
    }
    override def shaFinish(dst: Array[Byte], dstOff: Int, outLen: Int): Unit = {
      shaFinishCalls += 1
      val blks = ((streamBytes + 8L) / 64L) + 1L
      pureCompressions += blks
      jvmCompressions  += blks
      inner.shaFinish(dst, dstOff, outLen)
    }
    override def tweakF(adrs: Array[Byte], in: Array[Byte], inOff: Int, out: Array[Byte], outOff: Int): Unit = {
      tweakFCalls += 1
      pureCompressions += 1L
      jvmCompressions  += 2L
      inner.tweakF(adrs, in, inOff, out, outOff)
    }
    override def tweakH(
        adrs: Array[Byte],
        a: Array[Byte], aOff: Int,
        b: Array[Byte], bOff: Int,
        out: Array[Byte], outOff: Int
    ): Unit = {
      tweakHCalls += 1
      pureCompressions += 1L
      jvmCompressions  += 2L
      inner.tweakH(adrs, a, aOff, b, bOff, out, outOff)
    }
    override def tweakTl(adrs: Array[Byte], body: Array[Byte], bodyLen: Int, out: Array[Byte], outOff: Int): Unit = {
      tweakTlCalls += 1
      val totalBlks = ((64L + 22L + bodyLen.toLong + 8L) / 64L) + 1L
      pureCompressions += (totalBlks - 1L)
      jvmCompressions  += totalBlks
      inner.tweakTl(adrs, body, bodyLen, out, outOff)
    }
  }

  def deterministicFixtureMsg(): Array[Byte] =
    Array.tabulate[Byte](FixtureMsgLength)(i => ((i * 37 + 11) & 0xff).toByte)

  def deriveRuleBKeyPair(): NativePqBenchmarks.SlhDsaSha2_128s.KeyPair = {
    val bip39Seed = RuleBKeyDerivation.bip39Seed(RuleBMnemonic, "")
    val leaf200   = RuleBKeyDerivation.deriveLeaf(bip39Seed, account = 0, scheme = 2, use = 0, index = 0)
    val seed48    = RuleBKeyDerivation.expand(leaf200, "slh-dsa-sha2-128s", 48)
    NativePqBenchmarks.SlhDsaSha2_128s.keygenFromSeed48(seed48)
  }

  def loadOrSignFixture(): (Array[Byte], Array[Byte], Array[Byte]) = {
    val pk = Base16.decode(ExpectedRuleBPkHex).get
    val msg = deterministicFixtureMsg()
    val stream = getClass.getResourceAsStream(FixtureResourcePath)
    val sig =
      if (stream != null) {
        try {
          val raw = scala.io.Source.fromInputStream(stream, StandardCharsets.UTF_8.name()).mkString
          val cleaned = raw.replaceAll("\\s+", "")
          Base64.getDecoder.decode(cleaned)
        } finally {
          stream.close()
        }
      } else {
        val kp = deriveRuleBKeyPair()
        require(Base16.encode(kp.pkBytes) == ExpectedRuleBPkHex, "Rule B PK mismatch")
        NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(kp, msg)
      }
    require(sig.length == SlhDsaFastVerifier.SigBytes, s"Invalid fixture signature length: ${sig.length}")
    (pk, msg, sig)
  }

  private lazy val cachedLocalHostName: String =
    try { java.net.InetAddress.getLocalHost.getHostName } catch { case NonFatal(_) => "" }

  private[quantum] def sanitizeTokenWithIdentities(
      raw: String,
      maxLen: Int = 64,
      userHome: String = Option(System.getProperty("user.home")).getOrElse(""),
      userName: String = Option(System.getProperty("user.name")).getOrElse(""),
      hostName: String = cachedLocalHostName
  ): String = {
    if (raw == null) return "unknown"
    val trimmed = raw.trim
    if (trimmed.isEmpty) return "unknown"
    if (trimmed.contains("\\") || trimmed.contains("/") || trimmed.contains(":\\")) {
      return "redacted"
    }
    val cleanedRaw = trimmed.replaceAll("[^A-Za-z0-9._+() -]", "").replaceAll("\\s+", " ").trim
    if (cleanedRaw.isEmpty) return "unknown"
    val finalToken = if (cleanedRaw.length > maxLen) cleanedRaw.substring(0, maxLen).trim else cleanedRaw
    if (finalToken.isEmpty) return "unknown"

    def matchesIdentity(haystack: String, idRaw: String, allowSubstring: Boolean): Boolean = {
      if (idRaw == null) return false
      val id = idRaw.trim
      if (id.isEmpty) return false
      if (allowSubstring && haystack.toLowerCase(Locale.ROOT).contains(id.toLowerCase(Locale.ROOT))) {
        return true
      }
      java.util.regex.Pattern
        .compile("(?i)(?:^|[^a-z0-9])" + java.util.regex.Pattern.quote(id) + "(?:$|[^a-z0-9])")
        .matcher(haystack)
        .find()
    }

    def idVariants(idRaw: String): Seq[String] = {
      if (idRaw == null) return Seq.empty
      val id = idRaw.trim
      if (id.isEmpty) return Seq.empty
      val stripped = id.replaceAll("[^A-Za-z0-9._+() -]", "").replaceAll("\\s+", " ").trim
      Seq(id, stripped).filter(_.nonEmpty).distinct
    }

    val hostClean = if (hostName == null) "" else hostName.trim
    val hostShort = hostClean.takeWhile(_ != '.')
    val checks: Seq[(String, Boolean)] =
      idVariants(userHome).map(v => (v, true)) ++
        idVariants(userName).map(v => (v, v.length >= 3)) ++
        idVariants(hostClean).map(v => (v, v.length >= 3)) ++
        (if (hostShort.nonEmpty && hostShort != hostClean) idVariants(hostShort).map(v => (v, v.length >= 3)) else Seq.empty)

    val leaked = checks.exists { case (id, sub) =>
      matchesIdentity(trimmed, id, sub) || matchesIdentity(finalToken, id, sub)
    }
    if (leaked) "redacted" else finalToken
  }

  private[quantum] def sanitizeToken(raw: String, maxLen: Int = 64): String =
    sanitizeTokenWithIdentities(raw, maxLen)

  private val AllowedExactShaFlags: Set[String] = Set(
    "-XX:+UnlockDiagnosticVMOptions",
    "-XX:+UseSHA",
    "-XX:-UseSHA",
    "-XX:+UseSHA256Intrinsics",
    "-XX:-UseSHA256Intrinsics",
    "-XX:+UseSHA512Intrinsics",
    "-XX:-UseSHA512Intrinsics"
  )

  private[quantum] def sanitizeJvmFlags(args: Seq[String]): String = {
    val prefix = s"-D${SlhDsaSha256Backend.BackendModeProperty}="
    val normalized = args.flatMap { arg =>
      if (AllowedExactShaFlags.contains(arg)) {
        Some(arg)
      } else if (arg != null && arg.startsWith(prefix)) {
        val rawVal = arg.substring(prefix.length).trim.toLowerCase(Locale.ROOT)
        val safeVal = SlhDsaSha256Backend.parseModeOverride(rawVal) match {
          case Some(SlhDsaSha256Backend.JvmMessageDigestBackend)  => "jvm"
          case Some(SlhDsaSha256Backend.PureScalaMidstateBackend) => "pure"
          case None if rawVal == "auto"                           => "auto"
          case None                                               => "invalid"
        }
        Some(s"$prefix$safeVal")
      } else {
        None
      }
    }.distinct
    if (normalized.isEmpty) "default" else normalized.mkString(",")
  }

  private def filteredShaJvmFlags(): String = {
    val args = try {
      ManagementFactory.getRuntimeMXBean.getInputArguments.asScala.toSeq
    } catch {
      case NonFatal(_) => Seq.empty
    }
    sanitizeJvmFlags(args)
  }

  private def preHeader(h: Int): CPreHeader =
    CPreHeader(
      version = 3.toByte,
      parentId = WotsPlus.randomBytes(32, h.toLong).toColl,
      timestamp = 1764500000000L + h.toLong * 120_000L,
      nBits = 19857408L,
      height = h,
      minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
      votes = Array[Byte](0, 0, 0).toColl
    )

  def run(quick: Boolean = false): NodeBenchmarkResult = {
    val (pk, msg, sig) = loadOrSignFixture()

    // 1. Trigger one-time JVM SHA-256 backend calibration and verify correctness on all paths
    SlhDsaSha256Backend.warmup()
    val cal = SlhDsaSha256Backend.calibrationReport

    // Resolve a mandatory parity-checked JCA Provider once for the Explicit JVM-MD benchmark row
    // and post-warmup diagnostic (mirroring production pinned lookup without mutating `cal.pinnedProvider`
    // when PureScala won; never silently falling back to an unpinned lookup).
    val verifiedBenchProvider: Provider = cal.pinnedProvider.orElse {
      try {
        val probe = MessageDigest.getInstance("SHA-256")
        val provOpt = Option(probe.getProvider)
        val pureProbe = new PureScalaSha256Engine()
        provOpt.filter { p =>
          val probeOk = SlhDsaSha256Backend.verifyEngineParity(SlhDsaSha256Backend.newJvmMessageDigestEngine(probe), pureProbe)
          val pinnedMd = MessageDigest.getInstance("SHA-256", p)
          probeOk && pinnedMd != null &&
            SlhDsaSha256Backend.verifyEngineParity(SlhDsaSha256Backend.newJvmMessageDigestEngine(pinnedMd), pureProbe)
        }
      } catch {
        case NonFatal(_) => None
      }
    }.getOrElse {
      throw new IllegalStateException("No parity-verified JCA SHA-256 Provider available for Explicit JVM-MD benchmark")
    }
    def newBenchJvmEngine(): SlhDsaSha256Engine =
      SlhDsaSha256Backend.newJvmMessageDigestEngine(MessageDigest.getInstance("SHA-256", verifiedBenchProvider))

    require(SlhDsaFastVerifier.verify(pk, msg, sig), "Default auto SLH-DSA verify failed")
    require(SlhDsaFastVerifier.verifyPureScala(pk, msg, sig), "PureScala SLH-DSA verify failed")
    require(
      SlhDsaFastVerifier.verifyWithEngine(newBenchJvmEngine(), pk, msg, sig),
      "Explicit JVM-MD SLH-DSA verify failed"
    )

    val tampered = sig.clone()
    tampered(tampered.length - 1) = (tampered(tampered.length - 1) ^ 0x01).toByte
    require(!SlhDsaFastVerifier.verify(pk, msg, tampered), "1-bit tampered SLH-DSA signature must fail")

    val (typicalWots, typicalTweakable) = SlhDsaFastVerifier.measureWotsChainSteps(pk, msg, sig)

    val countingJvm  = new CountingEngine(newBenchJvmEngine())
    val countingPure = new CountingEngine(SlhDsaSha256Backend.newPureScalaEngine())
    val countedJvmFp  = SlhDsaFastVerifier.benchmarkExactMax3823WithEngine(countingJvm, pk, msg, sig)
    val countedPureFp = SlhDsaFastVerifier.benchmarkExactMax3823WithEngine(countingPure, pk, msg, sig)
    val defaultFp     = SlhDsaFastVerifier.benchmarkExactMax3823Workload(pureScala = false, pk, msg, sig)
    val jvmFp         = SlhDsaFastVerifier.benchmarkExactMax3823WithEngine(newBenchJvmEngine(), pk, msg, sig)
    val pureFp        = SlhDsaFastVerifier.benchmarkExactMax3823Workload(pureScala = true, pk, msg, sig)
    require(
      defaultFp == ExpectedExact3823Fingerprint &&
        defaultFp == jvmFp && jvmFp == pureFp && jvmFp == countedJvmFp && jvmFp == countedPureFp,
      s"Exact 3,823-tw fingerprint mismatch: expected=$ExpectedExact3823Fingerprint default=$defaultFp jvm=$jvmFp pure=$pureFp"
    )
    require(
      countingPure.tweakFCalls == 3584 && countingPure.tweakHCalls == 231 && countingPure.tweakTlCalls == 8 &&
        countingPure.initPkSeedCalls == 1 && countingPure.shaFinishCalls == 2 &&
        countingPure.pureCompressions == 3911L &&
        countingJvm.tweakFCalls == 3584 && countingJvm.tweakHCalls == 231 && countingJvm.tweakTlCalls == 8 &&
        countingJvm.initPkSeedCalls == 1 && countingJvm.shaFinishCalls == 2 &&
        countingJvm.jvmCompressions == 7733L,
      s"Unexpected 3,823-tw counts: pure=(${countingPure.tweakFCalls},${countingPure.tweakHCalls},${countingPure.tweakTlCalls},${countingPure.pureCompressions}) jvm=(${countingJvm.tweakFCalls},${countingJvm.tweakHCalls},${countingJvm.tweakTlCalls},${countingJvm.jvmCompressions})"
    )

    // 2. Reference ProveDlog (Schnorr), CalcBlake2b256(1024 B), CalcSha256(1024 B), Global.powHit(k=32, N=32)
    val schnorrMsg = Base16.decode("1dc01772ee0171f5f614c673e3c7fa1107a8cf727bdf5a6dadb379e93c0d1d00").get
    val schnorrSk  = DLogProverInput(BigInt("109749205800194830127901595352600384558037183218698112947062497909408298157746").bigInteger)
    val schnorrSig = Base16.decode("bcb866ba434d5c77869ddcbc3f09ddd62dd2d2539bf99076674d1ae0c32338ea95581fdc18a3b66789904938ac641eba1a66d234070207a2").get
    val schnorrTree = ErgoTree.fromProposition(
      ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
      schnorrSk.publicImage
    )
    val schnorrProverRes = ProverResult(schnorrSig, ContextExtension.empty)
    val schnorrBox = new ErgoBox(
      value = 1000000L,
      ergoTree = schnorrTree,
      additionalTokens = Colls.emptyColl,
      additionalRegisters = Map.empty,
      transactionId = bytesToId(WotsPlus.randomBytes(32, 4444L)),
      index = 0.toShort,
      creationHeight = 1
    )
    val dummyOut = new ErgoBoxCandidate(1000000L, schnorrTree, 2)
    val schnorrTx = new ErgoLikeTransaction(
      IndexedSeq(new Input(schnorrBox.id, schnorrProverRes)),
      IndexedSeq.empty,
      IndexedSeq(dummyOut)
    )
    val schnorrCtx = new ErgoLikeContext(
      AvlTreeData.dummy,
      Colls.emptyColl[Header],
      preHeader(2),
      IndexedSeq.empty,
      IndexedSeq(schnorrBox),
      schnorrTx,
      0,
      ContextExtension.empty,
      ValidationRules.currentSettings,
      1_000_000L,
      0L,
      VersionContext.V6SoftForkVersion
    )
    val schnorrVerifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
    val schnorrCheck = VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      schnorrVerifier.verify(schnorrTree, schnorrCtx, schnorrProverRes, schnorrMsg).get
    }
    require(schnorrCheck._1 && schnorrCheck._2 > 0L, "Reference ProveDlog vector must verify")
    val proveDlogJitCost = (schnorrCheck._2 * 10L).toInt

    val buf1024 = Array.tabulate[Byte](1024)(i => ((i * 73 + 19) & 0xff).toByte)
    val blake1024JitCost = CalcBlake2b256.costKind.cost(1024).value
    val sha1024JitCost   = CalcSha256.costKind.cost(1024).value

    val powMsg   = Array.fill[Byte](32)(1.toByte)
    val powNonce = Array.fill[Byte](8)(2.toByte)
    val powH     = Array.fill[Byte](4)(3.toByte)
    val powHitJitCost = PowHitCostKind.cost(32, Colls.fromArray(powMsg), Colls.fromArray(powNonce), Colls.fromArray(powH)).value
    require(Autolykos2PowValidation.hitForVersion2ForMessageWithChecks(32, powMsg, powNonce, powH, 32) >= 0)

    // 3. Warmup all benchmarked paths
    val warmSlh   = if (quick) 30 else 400
    val warmHash  = if (quick) 2000 else 20000
    val rounds    = if (quick) 3 else 5
    val slhIters  = if (quick) 25 else 250
    val dlogIters = if (quick) 40 else 400
    val powIters  = if (quick) 100 else 1000
    val hashIters = if (quick) 1000 else 10000

    var sink = 0
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      var w = 0
      while (w < warmSlh) {
        sink = sink * 31 + SlhDsaFastVerifier.benchmarkExactMax3823Workload(pureScala = false, pk, msg, sig)
        sink = sink * 31 + SlhDsaFastVerifier.benchmarkExactMax3823WithEngine(newBenchJvmEngine(), pk, msg, sig)
        sink = sink * 31 + SlhDsaFastVerifier.benchmarkExactMax3823Workload(pureScala = true, pk, msg, sig)
        sink = sink * 31 + (if (SlhDsaFastVerifier.verify(pk, msg, sig)) 1 else 0)
        sink = sink * 31 + (if (schnorrVerifier.verify(schnorrTree, schnorrCtx, schnorrProverRes, schnorrMsg).get._1) 1 else 0)
        sink = sink * 31 + Autolykos2PowValidation.hitForVersion2ForMessageWithChecks(32, powMsg, powNonce, powH, 32).intValue
        w += 1
      }
      var wh = 0
      while (wh < warmHash) {
        sink = sink * 31 + Blake2b256.hash(buf1024)(0)
        sink = sink * 31 + Sha256.hash(buf1024)(0)
        wh += 1
      }

      // Read-only post-warmup diagnostic repeating the exact F-chain kernel without mutating calibrationReport
      val (postWarmJvmNs, postWarmPureNs) = SlhDsaSha256Backend.measurePostWarmupFChain(verifiedBenchProvider)

      def timeOneRoundUs(iters: Int)(fn: => Int): Double = {
        val t0 = System.nanoTime()
        var acc = 0
        var i = 0
        while (i < iters) { acc = acc * 31 + fn; i += 1 }
        val dt = System.nanoTime() - t0
        sink = sink * 31 + acc
        dt.toDouble / (iters * 1000.0)
      }

      def medianDouble(samples: Array[Double]): Double = {
        val sorted = samples.clone()
        Arrays.sort(sorted)
        sorted(sorted.length / 2)
      }

      def benchMedianUs(nRounds: Int, iters: Int)(fn: => Int): Double = {
        val samples = new Array[Double](nRounds)
        var r = 0
        while (r < nRounds) {
          samples(r) = timeOneRoundUs(iters)(fn)
          r += 1
        }
        medianDouble(samples)
      }

      def mkRow(label: String, jitCost: Int, us: Double): BenchmarkRow = {
        val nsPerJit = (us * 1000.0) / jitCost.toDouble
        val blk8mMs  = (80000000.0 / jitCost.toDouble) * us / 1000.0
        BenchmarkRow(label, jitCost, us, nsPerJit, blk8mMs)
      }

      // Rotate order of the three maximum-workload SLH-DSA rows across rounds to reduce sequential thermal/load bias
      val autoMaxSamples = new Array[Double](rounds)
      val jvmMaxSamples  = new Array[Double](rounds)
      val pureMaxSamples = new Array[Double](rounds)
      var rr = 0
      while (rr < rounds) {
        var slot = 0
        while (slot < 3) {
          ((rr + slot) % 3) match {
            case 0 => autoMaxSamples(rr) = timeOneRoundUs(slhIters)(SlhDsaFastVerifier.benchmarkExactMax3823Workload(pureScala = false, pk, msg, sig))
            case 1 => jvmMaxSamples(rr)  = timeOneRoundUs(slhIters)(SlhDsaFastVerifier.benchmarkExactMax3823WithEngine(newBenchJvmEngine(), pk, msg, sig))
            case 2 => pureMaxSamples(rr) = timeOneRoundUs(slhIters)(SlhDsaFastVerifier.benchmarkExactMax3823Workload(pureScala = true, pk, msg, sig))
          }
          slot += 1
        }
        rr += 1
      }
      val slhAutoMaxUs = medianDouble(autoMaxSamples)
      val slhJvmMaxUs  = medianDouble(jvmMaxSamples)
      val slhPureMaxUs = medianDouble(pureMaxSamples)
      val slhAutoTypUs = benchMedianUs(rounds, slhIters)(if (SlhDsaFastVerifier.verify(pk, msg, sig)) 1 else 0)
      val sha1024Us    = benchMedianUs(rounds, hashIters)(Sha256.hash(buf1024)(0).toInt)
      val blake1024Us  = benchMedianUs(rounds, hashIters)(Blake2b256.hash(buf1024)(0).toInt)
      val schnorrUs    = benchMedianUs(rounds, dlogIters)(if (schnorrVerifier.verify(schnorrTree, schnorrCtx, schnorrProverRes, schnorrMsg).get._1) 1 else 0)
      val powHitUs     = benchMedianUs(rounds, powIters)(Autolykos2PowValidation.hitForVersion2ForMessageWithChecks(32, powMsg, powNonce, powH, 32).intValue)
      if (sink == 0x76543210) System.err.println(s"blackhole=$sink")

      val rows = Seq(
        mkRow(s"VerifySlhDsa (Default:${cal.selected.name}, synthetic 3,823-tw)", FixtureJitCost, slhAutoMaxUs),
        mkRow("VerifySlhDsa (Explicit JVM-MD, synthetic 3,823-tw)", FixtureJitCost, slhJvmMaxUs),
        mkRow("VerifySlhDsa (Explicit PureScala, synthetic 3,823-tw)", FixtureJitCost, slhPureMaxUs),
        mkRow(s"VerifySlhDsa (Default:${cal.selected.name}, end-to-end typ $typicalTweakable-tw)", FixtureJitCost, slhAutoTypUs),
        mkRow("CalcSha256 (1,024 B)", sha1024JitCost, sha1024Us),
        mkRow("CalcBlake2b256 (1,024 B)", blake1024JitCost, blake1024Us),
        mkRow("ProveDlog (Schnorr full verify)", proveDlogJitCost, schnorrUs),
        mkRow("Global.powHit (k=32, N=32)", powHitJitCost, powHitUs)
      )

      NodeBenchmarkResult(
        osName = sanitizeToken(System.getProperty("os.name")),
        osArch = sanitizeToken(System.getProperty("os.arch")),
        javaVersion = sanitizeToken(System.getProperty("java.version")),
        javaVmName = sanitizeToken(System.getProperty("java.vm.name")),
        availableProcessors = Runtime.getRuntime.availableProcessors(),
        shaFlags = filteredShaJvmFlags(),
        selectedBackend = cal.selected.name,
        overrideMode = cal.overrideMode.map(_.name).getOrElse("auto"),
        parityStatus = cal.parityStatus.map(_.toString).getOrElse("skipped"),
        pinnedProvider = cal.pinnedProvider.map(p => sanitizeToken(p.getName, 32)).getOrElse("none"),
        calMs = cal.calibrationNanos / 1000000.0,
        jvmCalNs = cal.jvmMedianNs,
        pureCalNs = cal.pureMedianNs,
        warmupWaves = cal.warmupWaves,
        measurementWindows = cal.measurementWindows,
        converged = cal.converged,
        stopReason = cal.stopReason,
        calibrationIters = SlhDsaSha256Backend.WaveIters,
        postWarmJvmNs = postWarmJvmNs,
        postWarmPureNs = postWarmPureNs,
        typicalWotsSteps = typicalWots,
        typicalTweakable = typicalTweakable,
        exactMax3823Fingerprint = defaultFp,
        tweakCounts = (countingPure.tweakFCalls, countingPure.tweakHCalls, countingPure.tweakTlCalls),
        compressions = (countingPure.pureCompressions, countingJvm.jvmCompressions),
        quickMode = quick,
        rows = rows
      )
    }
  }

  private def fmt(pattern: String, v: Double): String =
    String.format(Locale.ROOT, pattern, Double.box(v))

  /** Format an anonymous, Discourse-compatible (no pipe tables, no URLs, pure ASCII, Locale.ROOT) report for ErgoForum #5447. */
  def formatDiscourseReport(r: NodeBenchmarkResult): String = {
    val sb = new StringBuilder
    sb.append("### SLH-DSA-SHA2-128s Node Calibration Report (ErgoForum #5447)\n")
    sb.append(s"- **Host (anonymized):** `${r.osName}` / `${r.osArch}`, Java `${r.javaVersion}` (`${r.javaVmName}`), cores: `${r.availableProcessors}`, SHA flags: `${r.shaFlags}`\n")
    sb.append(s"- **Auto-selection:** selected=`${r.selectedBackend}`, override=`${r.overrideMode}`, parity=`${r.parityStatus}`, provider=`${r.pinnedProvider}`, converged=`${r.converged}`, stop=`${r.stopReason}`, warmupWaves=`${r.warmupWaves}`, windows=`${r.measurementWindows}`, calMs=`${fmt("%.1f", r.calMs)}`, jvmCalNs=`${r.jvmCalNs}`, pureCalNs=`${r.pureCalNs}`, postWarmJvmNs=`${r.postWarmJvmNs}`, postWarmPureNs=`${r.postWarmPureNs}`\n")
    sb.append(s"- **Workload integrity:** Rule B Scheme 2 fixture (`${FixtureMsgLength} B` msg, `JitCost = ${FixtureJitCost}`), typical=`${r.typicalTweakable}`-tw (`${r.typicalWotsSteps}` WOTS+ steps), exact max=`3,823`-tw (`${r.tweakCounts._1} F + ${r.tweakCounts._2} H + ${r.tweakCounts._3} T_l`), derived compressions=`${r.compressions._1}` midstate / `${r.compressions._2}` JVM, cross-backend fingerprint=`${r.exactMax3823Fingerprint}` MATCH\n")
    sb.append(s"- **Single-host medians (8M block = 80M JitCost; ${if (r.quickMode) "quick smoke mode" else "standard 5-round mode"}):**\n")
    r.rows.foreach { row =>
      sb.append(s"  - **${row.label}** (`JitCost = ${row.jitCost}`): `${fmt("%.2f", row.medianUs)} us`, **`${fmt("%.2f", row.nsPerJitCost)} ns/JitCost`**, `8M-blk = ${fmt("%.0f", row.blk8mMs)} ms`\n")
    }
    sb.toString()
  }

  private def jsonEscape(s: String): String = {
    val sb = new StringBuilder(s.length)
    var i = 0
    while (i < s.length) {
      s.charAt(i) match {
        case '\\' => sb.append("\\\\")
        case '"'  => sb.append("\\\"")
        case '\n' => sb.append("\\n")
        case '\r' => sb.append("\\r")
        case '\t' => sb.append("\\t")
        case c if c < 0x20 => sb.append(String.format(Locale.ROOT, "\\u%04x", Int.box(c.toInt)))
        case c => sb.append(c)
      }
      i += 1
    }
    sb.toString()
  }

  def formatJsonReport(r: NodeBenchmarkResult): String = {
    val rowsJson = r.rows.map { row =>
      s"""    {"label": "${jsonEscape(row.label)}", "jitCost": ${row.jitCost}, "medianUs": ${fmt("%.3f", row.medianUs)}, "nsPerJitCost": ${fmt("%.4f", row.nsPerJitCost)}, "blk8mMs": ${fmt("%.2f", row.blk8mMs)}}"""
    }.mkString(",\n")
    s"""{
       |  "format": "ergo-slhdsa-node-bench/v1",
       |  "osName": "${jsonEscape(r.osName)}",
       |  "osArch": "${jsonEscape(r.osArch)}",
       |  "javaVersion": "${jsonEscape(r.javaVersion)}",
       |  "javaVmName": "${jsonEscape(r.javaVmName)}",
       |  "availableProcessors": ${r.availableProcessors},
       |  "shaFlags": "${jsonEscape(r.shaFlags)}",
       |  "selectedBackend": "${jsonEscape(r.selectedBackend)}",
       |  "overrideMode": "${jsonEscape(r.overrideMode)}",
       |  "parityStatus": "${jsonEscape(r.parityStatus)}",
       |  "pinnedProvider": "${jsonEscape(r.pinnedProvider)}",
       |  "calMs": ${fmt("%.2f", r.calMs)},
       |  "jvmCalNs": ${r.jvmCalNs},
       |  "pureCalNs": ${r.pureCalNs},
       |  "warmupWaves": ${r.warmupWaves},
       |  "measurementWindows": ${r.measurementWindows},
       |  "converged": ${r.converged},
       |  "stopReason": "${jsonEscape(r.stopReason)}",
       |  "calibrationIters": ${r.calibrationIters},
       |  "postWarmJvmNs": ${r.postWarmJvmNs},
       |  "postWarmPureNs": ${r.postWarmPureNs},
       |  "fixtureMsgBytes": $FixtureMsgLength,
       |  "fixtureJitCost": $FixtureJitCost,
       |  "typicalWotsSteps": ${r.typicalWotsSteps},
       |  "typicalTweakable": ${r.typicalTweakable},
       |  "exactMax3823Fingerprint": ${r.exactMax3823Fingerprint},
       |  "quickMode": ${r.quickMode},
       |  "rows": [
       |$rowsJson
       |  ]
       |}""".stripMargin
  }
}
