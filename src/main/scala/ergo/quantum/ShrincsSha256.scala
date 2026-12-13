package ergo.quantum

import java.security.MessageDigest
import java.util.Arrays

/**
  * Pluggable SHA-256 backend for SHRINCS (`SHRINCS/shrincs-bip@aba7b302`).
  *
  * Implementations provide streaming SHA-256 alongside zero-per-hash-allocation tweaked hash
  * primitives over the `PK.seed || 0x00^48` 64-byte block prefix (FIPS 205 Section 11.2.1).
  */
sealed trait ShrincsSha256Backend {
  def name: String
  private[quantum] def newEngine(): ShrincsSha256Engine
}

private[quantum] trait ShrincsSha256Engine {
  def initPkSeed(pkSeed: Array[Byte], off: Int): Unit
  def shaReset(): Unit
  def shaUpdateByte(b: Byte): Unit
  def shaUpdate(src: Array[Byte], off: Int, len: Int): Unit
  def shaFinish(dst: Array[Byte], dstOff: Int, outLen: Int): Unit

  /** `SHA-256(pk_seed || 0x00^48 || ADRS(22) || in(16))[0..16)`. */
  def tweakF(adrs: Array[Byte], in: Array[Byte], inOff: Int, out: Array[Byte], outOff: Int): Unit

  /** `SHA-256(pk_seed || 0x00^48 || ADRS(22) || left(16) || right(16))[0..16)`. */
  def tweakH(
      adrs: Array[Byte],
      left: Array[Byte],
      leftOff: Int,
      right: Array[Byte],
      rightOff: Int,
      out: Array[Byte],
      outOff: Int
  ): Unit

  /** `SHA-256(pk_seed || 0x00^48 || ADRS(22) || body(bodyLen))[0..16)`. */
  def tweakTl(adrs: Array[Byte], body: Array[Byte], bodyOff: Int, bodyLen: Int, out: Array[Byte], outOff: Int): Unit

  /** `SHA-256(pk_seed || 0x00^48 || ADRS[0..10) || digest(32) || 0x00^8 || be16(counter))[0..16)`. */
  def tweakHGrind(
      adrsPrefix10: Array[Byte],
      digest32: Array[Byte],
      digestOff: Int,
      counter: Int,
      out: Array[Byte],
      outOff: Int
  ): Unit
}

object ShrincsSha256Backend {

  /**
    * JCA `MessageDigest.getInstance("SHA-256")` backend with fixed per-call scratch buffers
    * (zero per-hash heap allocations inside the verification loop).
    */
  case object JvmMessageDigest extends ShrincsSha256Backend {
    override val name: String = "jvm-md"
    override private[quantum] def newEngine(): ShrincsSha256Engine =
      new JvmMessageDigestShrincsEngine(MessageDigest.getInstance("SHA-256"))
  }

  /**
    * Self-contained pure-Scala FIPS 180-4 SHA-256 backend with `PK.seed || 0x00^48` 64-byte
    * block midstate caching (FIPS 205 Section 11.2.1 / SHRINCS spec).
    */
  case object PureScalaMidstate extends ShrincsSha256Backend {
    override val name: String = "pure-scala-midstate"
    override private[quantum] def newEngine(): ShrincsSha256Engine =
      new PureScalaMidstateShrincsEngine()
  }

  /**
    * Diagnostic backend wrapper (intended for test and audit instrumentation outside timed loops;
    * **not thread-safe** - use a dedicated instance per thread) that records exact SHA-256
    * compression counts on the verification path.
    *
    * Tracks:
    *   - `initPkSeedCalls`: cold-key `PK.seed || 0x00^48` midstate initializations (`+1` per cold key)
    *   - `postMidstateCompressions`: exact SHA-256 compressions after the cached midstate block
    *     (`255` stateful `ctr=0`, `264` `BXMSS-10`, `509` max stateful `ctr=254/255` for
    *      `msg_len + ctx_len <= 44`; `467..2,792` stateless for `msg_len + ctx_len <= 53`,
    *      including the SHRINCS spec 32-byte message with empty context)
    *   - `totalMidstateCompressions`: `initPkSeedCalls + postMidstateCompressions`
    *   - `noMidstateCompressions`: total SHA-256 compressions when `PK.seed || 0x00^48` is re-hashed
    *     per tweaked call (as executed by `JvmMessageDigest`)
    */
  final class CountingBackend(val delegate: ShrincsSha256Backend = PureScalaMidstate) extends ShrincsSha256Backend {
    require(delegate != null, "delegate backend must not be null")
    override val name: String = s"counting(${delegate.name})"

    var initPkSeedCalls: Long               = 0L
    var plainShaCalls: Long                 = 0L
    var plainShaCompressions: Long          = 0L
    var tweakFCalls: Long                   = 0L
    var tweakHCalls: Long                   = 0L
    var tweakHGrindCalls: Long              = 0L
    var tweakTlCalls: Long                  = 0L
    var tweakTlPostMidstateComps: Long      = 0L
    var tweakTlNoMidstateComps: Long        = 0L

    def resetCounts(): Unit = {
      initPkSeedCalls = 0L
      plainShaCalls = 0L
      plainShaCompressions = 0L
      tweakFCalls = 0L
      tweakHCalls = 0L
      tweakHGrindCalls = 0L
      tweakTlCalls = 0L
      tweakTlPostMidstateComps = 0L
      tweakTlNoMidstateComps = 0L
    }

    /** Exact verification-path SHA-256 compressions excluding the `+1` cold-key midstate init. */
    def postMidstateCompressions: Long =
      plainShaCompressions + tweakFCalls + tweakHCalls + tweakHGrindCalls + tweakTlPostMidstateComps

    /** Total SHA-256 compressions including `+1` cold-key `PK.seed || 0x00^48` init compression. */
    def totalMidstateCompressions: Long =
      initPkSeedCalls + postMidstateCompressions

    /** Total SHA-256 compressions without midstate caching (`JvmMessageDigest` workload). */
    def noMidstateCompressions: Long =
      plainShaCompressions + 2L * (tweakFCalls + tweakHCalls + tweakHGrindCalls) + tweakTlNoMidstateComps

    override private[quantum] def newEngine(): ShrincsSha256Engine =
      new CountingEngine(delegate.newEngine(), this)
  }

  private final class CountingEngine(
      private val inner: ShrincsSha256Engine,
      private val stats: CountingBackend
  ) extends ShrincsSha256Engine {
    private var streamBytes: Long = 0L

    @inline private def sha256Blocks(byteLen: Long): Long =
      (byteLen + 9L + 63L) / 64L

    override def initPkSeed(pkSeed: Array[Byte], off: Int): Unit = {
      stats.initPkSeedCalls += 1L
      inner.initPkSeed(pkSeed, off)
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
      if (len > 0) {
        streamBytes += len.toLong
        inner.shaUpdate(src, off, len)
      }
    }

    override def shaFinish(dst: Array[Byte], dstOff: Int, outLen: Int): Unit = {
      stats.plainShaCalls += 1L
      stats.plainShaCompressions += sha256Blocks(streamBytes)
      streamBytes = 0L
      inner.shaFinish(dst, dstOff, outLen)
    }

    override def tweakF(adrs: Array[Byte], in: Array[Byte], inOff: Int, out: Array[Byte], outOff: Int): Unit = {
      stats.tweakFCalls += 1L
      inner.tweakF(adrs, in, inOff, out, outOff)
    }

    override def tweakH(
        adrs: Array[Byte],
        left: Array[Byte],
        leftOff: Int,
        right: Array[Byte],
        rightOff: Int,
        out: Array[Byte],
        outOff: Int
    ): Unit = {
      stats.tweakHCalls += 1L
      inner.tweakH(adrs, left, leftOff, right, rightOff, out, outOff)
    }

    override def tweakTl(
        adrs: Array[Byte],
        body: Array[Byte],
        bodyOff: Int,
        bodyLen: Int,
        out: Array[Byte],
        outOff: Int
    ): Unit = {
      stats.tweakTlCalls += 1L
      val postBlocks = sha256Blocks(22L + bodyLen.toLong)
      stats.tweakTlPostMidstateComps += postBlocks
      stats.tweakTlNoMidstateComps += 1L + postBlocks
      inner.tweakTl(adrs, body, bodyOff, bodyLen, out, outOff)
    }

    override def tweakHGrind(
        adrsPrefix10: Array[Byte],
        digest32: Array[Byte],
        digestOff: Int,
        counter: Int,
        out: Array[Byte],
        outOff: Int
    ): Unit = {
      stats.tweakHGrindCalls += 1L
      inner.tweakHGrind(adrsPrefix10, digest32, digestOff, counter, out, outOff)
    }
  }

  private final class JvmMessageDigestShrincsEngine(private val md: MessageDigest) extends ShrincsSha256Engine {
    // 64-byte pk_seed || 0x00^48 prefix + up to 54 bytes (tweakH = 22 + 32; tweakHGrind = 10 + 32 + 8 + 2 = 52).
    private val prefixBuf: Array[Byte] = new Array[Byte](118)
    private val digestOut: Array[Byte] = new Array[Byte](32)

    override def initPkSeed(pkSeed: Array[Byte], off: Int): Unit = {
      System.arraycopy(pkSeed, off, prefixBuf, 0, 16)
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
        left: Array[Byte],
        leftOff: Int,
        right: Array[Byte],
        rightOff: Int,
        out: Array[Byte],
        outOff: Int
    ): Unit = {
      System.arraycopy(adrs, 0, prefixBuf, 64, 22)
      System.arraycopy(left, leftOff, prefixBuf, 86, 16)
      System.arraycopy(right, rightOff, prefixBuf, 102, 16)
      md.reset()
      md.update(prefixBuf, 0, 118)
      md.digest(digestOut, 0, 32)
      System.arraycopy(digestOut, 0, out, outOff, 16)
    }

    override def tweakTl(
        adrs: Array[Byte],
        body: Array[Byte],
        bodyOff: Int,
        bodyLen: Int,
        out: Array[Byte],
        outOff: Int
    ): Unit = {
      System.arraycopy(adrs, 0, prefixBuf, 64, 22)
      md.reset()
      md.update(prefixBuf, 0, 86)
      if (bodyLen > 0) md.update(body, bodyOff, bodyLen)
      md.digest(digestOut, 0, 32)
      System.arraycopy(digestOut, 0, out, outOff, 16)
    }

    override def tweakHGrind(
        adrsPrefix10: Array[Byte],
        digest32: Array[Byte],
        digestOff: Int,
        counter: Int,
        out: Array[Byte],
        outOff: Int
    ): Unit = {
      System.arraycopy(adrsPrefix10, 0, prefixBuf, 64, 10)
      System.arraycopy(digest32, digestOff, prefixBuf, 74, 32)
      Arrays.fill(prefixBuf, 106, 114, 0.toByte)
      prefixBuf(114) = ((counter >>> 8) & 0xff).toByte
      prefixBuf(115) = (counter & 0xff).toByte
      md.reset()
      md.update(prefixBuf, 0, 116)
      md.digest(digestOut, 0, 32)
      System.arraycopy(digestOut, 0, out, outOff, 16)
    }
  }

  private final class PureScalaMidstateShrincsEngine extends ShrincsSha256Engine {
    import PureScalaMidstateShrincsEngine._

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

    @inline private def shaResetMidstate(): Unit = {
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

    @inline private def putBe32(dst: Array[Byte], off: Int, v: Int): Unit = {
      dst(off)     = (v >>> 24).toByte
      dst(off + 1) = (v >>> 16).toByte
      dst(off + 2) = (v >>> 8).toByte
      dst(off + 3) = v.toByte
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

    override def initPkSeed(pkSeed: Array[Byte], off: Int): Unit = {
      shaReset()
      copyBytes(pkSeed, off, block, 0, 16)
      zeroBytes(block, 16, 64)
      compressBlock(block, 0)
      ms0 = h0; ms1 = h1; ms2 = h2; ms3 = h3
      ms4 = h4; ms5 = h5; ms6 = h6; ms7 = h7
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
        val take = math.min(64 - blockOff, rem)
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

    override def shaFinish(dst: Array[Byte], dstOff: Int, outLen: Int): Unit = {
      val bitLen = totalBytes << 3
      val blk    = block
      var pos    = blockOff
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
      // Total bit length = (64 + 22 + 16) * 8 = 816 = 0x0330.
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
        left: Array[Byte],
        leftOff: Int,
        right: Array[Byte],
        rightOff: Int,
        out: Array[Byte],
        outOff: Int
    ): Unit = {
      val blk = block
      copyBytes(adrs, 0, blk, 0, 22)
      copyBytes(left, leftOff, blk, 22, 16)
      copyBytes(right, rightOff, blk, 38, 16)
      blk(54) = 0x80.toByte
      zeroBytes(blk, 55, 62)
      // Total bit length = (64 + 22 + 32) * 8 = 944 = 0x03B0.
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

    override def tweakTl(
        adrs: Array[Byte],
        body: Array[Byte],
        bodyOff: Int,
        bodyLen: Int,
        out: Array[Byte],
        outOff: Int
    ): Unit = {
      shaResetMidstate()
      shaUpdate(adrs, 0, 22)
      shaUpdate(body, bodyOff, bodyLen)
      shaFinish(out, outOff, 16)
    }

    override def tweakHGrind(
        adrsPrefix10: Array[Byte],
        digest32: Array[Byte],
        digestOff: Int,
        counter: Int,
        out: Array[Byte],
        outOff: Int
    ): Unit = {
      val blk = block
      copyBytes(adrsPrefix10, 0, blk, 0, 10)
      copyBytes(digest32, digestOff, blk, 10, 32)
      zeroBytes(blk, 42, 50)
      blk(50) = ((counter >>> 8) & 0xff).toByte
      blk(51) = (counter & 0xff).toByte
      blk(52) = 0x80.toByte
      zeroBytes(blk, 53, 62)
      // Total bit length = (64 + 10 + 32 + 8 + 2) * 8 = 928 = 0x03A0.
      blk(62) = 0x03.toByte
      blk(63) = 0xA0.toByte

      h0 = ms0; h1 = ms1; h2 = ms2; h3 = ms3
      h4 = ms4; h5 = ms5; h6 = ms6; h7 = ms7
      compressBlock(blk, 0)

      putBe32(out, outOff,      h0)
      putBe32(out, outOff + 4,  h1)
      putBe32(out, outOff + 8,  h2)
      putBe32(out, outOff + 12, h3)
    }
  }

  private object PureScalaMidstateShrincsEngine {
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
}

/**
  * Complete bit-exact Scala/JVM implementation of SHRINCS-SHA256 matching
  * `SHRINCS/shrincs-bip` commit `aba7b302fbd97059a52f06c3feb2acde9d3f56e0`.
  *
  * Parameters:
  *   - Security level: 128-bit (`n = 16 B`)
  *   - Stateful FXMSS (`UXMSS` depth `1..255` and `BXMSS` depth `1..64`; depth `0` rejected
  *     in both `keygen` and `sign` per upstream PR #157) over WOTS+C (`w = 16`,
  *     `len = 32`, constant target sum `240`, 2-byte big-endian grinding counter)
  *   - Stateless SLH-DSA fallback (`indicator = 255`): `n = 16, h = 45, d = 5, h' = 9, a = 13,
  *     k = 10, w = 16, len = 35, m = 24` -> exact `5,777 B` signature (pure mode with `ctx`
  *     up to `255 B`)
  *   - Public key (`48 B`): `pk_seed(16) || sl_root(16) || sf_root(16)`
  *   - Secret key (`82 B`): `sk_seed(16) || sk_prf(16) || pk_seed(16) || sl_root(16) || sf_structure(2) || sf_root(16)`
  */
object ShrincsSha256 {

  final val UpstreamCommit: String = "aba7b302fbd97059a52f06c3feb2acde9d3f56e0"

  // Core SHRINCS parameters (exact match to impl/shrincs.py)
  final val N: Int               = 16
  final val WotsCChainBits: Int  = 4
  final val WotsTwChainBits: Int = 4
  final val W: Int               = 16
  final val SphxLayerCount: Int  = 5
  final val SphxXmssHeight: Int  = 9
  final val SphxHeight: Int      = SphxLayerCount * SphxXmssHeight // 45
  final val SphxForsHeight: Int  = 13
  final val SphxForsCount: Int   = 10
  final val FxmssHeight: Int     = 255
  final val BxmssMaxDepth: Int   = 64
  final val FxmssIndexBits: Int  = 64

  // Derived constants
  final val WotsTwChainCount1: Int       = 32
  final val WotsTwChecksumMax: Int       = 480
  final val WotsTwChainCount2: Int       = 3
  final val WotsTwChainCount: Int        = 35
  final val WotsTwChainsSize: Int        = WotsTwChainCount * N // 560
  final val WotsCChainCount: Int         = 32
  final val WotsCChainsSize: Int         = WotsCChainCount * N  // 512
  final val WotsCConstantSum: Int        = 240
  final val SphxXmssSigSize: Int         = WotsTwChainsSize + N * SphxXmssHeight // 704
  final val HypertreeSigSize: Int        = SphxLayerCount * SphxXmssSigSize      // 3,520
  final val FxmssSigSizeMin: Int         = 2 + WotsCChainsSize + N               // 530
  final val FxmssSigSizeMax: Int         = 2 + WotsCChainsSize + N * FxmssHeight // 4,594
  final val StatefulSigSizeMin: Int      = 1 + N + 1 + FxmssSigSizeMin           // 548
  final val StatefulSigSizeMax: Int      = 1 + N + 8 + FxmssSigSizeMax           // 4,619
  final val ForsDigestSize: Int          = 17 // ceil(10 * 13 / 8)
  final val ForsSigSize: Int             = N * SphxForsCount * (SphxForsHeight + 1) // 2,240
  final val SphxTreeIndexBits: Int       = SphxXmssHeight * (SphxLayerCount - 1)    // 36
  final val SphxDigestTreeIndexSize: Int = 5  // ceil(36 / 8)
  final val SphxDigestLeafIndexSize: Int = 2  // ceil(9 / 8)
  final val SphxDigestPrefixSize: Int    = ForsDigestSize + SphxDigestTreeIndexSize + SphxDigestLeafIndexSize // 24
  final val SphxSigSize: Int             = N + ForsSigSize + HypertreeSigSize // 5,776
  final val StatelessSigSize: Int        = 1 + SphxSigSize                    // 5,777

  final val SeedBytes: Int   = 48
  final val PkBytes: Int     = 48
  final val SkBytes: Int     = 82
  final val MaxCtxBytes: Int = 255

  // FXMSS shape bytes
  final val FxmssShapeUnbalanced: Byte = 0
  final val FxmssShapeBalanced: Byte   = 1

  // ADRS type flags
  private final val AdrsSlWotsTwHash: Byte  = 0
  private final val AdrsSlWotsTwPk: Byte    = 1
  private final val AdrsSlXmssTree: Byte    = 2
  private final val AdrsSlForsTree: Byte    = 3
  private final val AdrsSlForsRoots: Byte   = 4
  private final val AdrsSlWotsTwPrf: Byte   = 5
  private final val AdrsSlForsPrf: Byte     = 6
  private final val AdrsSfWotsCHash: Byte   = 16
  private final val AdrsSfWotsCPk: Byte     = 17
  private final val AdrsSfFxmssTree: Byte   = 18
  private final val AdrsSfWotsCPrf: Byte    = 21
  private final val AdrsSfWotsCGrind: Byte  = 22

  private final val Zero4: Array[Byte] = new Array[Byte](4)

  // Provisional EIP-0055 (Rule B) slot 4 constants (pre-freeze candidate)
  final val ProvisionalRuleBSchemeId: Int = 4
  final val ProvisionalRuleBUse: Int      = 0
  final val ProvisionalRuleBLabel: String = "shrincs-sha2-128"

  sealed trait ShrincsError
  case object InvalidFxmssStructure extends ShrincsError
  case object WotsCGrindExhausted   extends ShrincsError
  case object ContextTooLong        extends ShrincsError
  final case class InvalidInput(reason: String) extends ShrincsError

  sealed trait FxmssStructure {
    def isBalanced: Boolean
    def shapeByte: Byte
    def depth: Int
    def toBytes: Array[Byte] = Array(shapeByte, depth.toByte)
  }

  final case class Uxmss(depth: Int) extends FxmssStructure {
    require(depth >= 1 && depth <= FxmssHeight, s"UXMSS depth must be in 1..$FxmssHeight, got $depth")
    override val isBalanced: Boolean = false
    override val shapeByte: Byte     = FxmssShapeUnbalanced
  }

  final case class Bxmss(depth: Int) extends FxmssStructure {
    require(depth >= 1 && depth <= BxmssMaxDepth, s"BXMSS depth must be in 1..$BxmssMaxDepth, got $depth")
    override val isBalanced: Boolean = true
    override val shapeByte: Byte     = FxmssShapeBalanced
  }

  object FxmssStructure {
    def fromBytes(bytes: Array[Byte]): Either[ShrincsError, FxmssStructure] = {
      if (bytes == null || bytes.length != 2) return Left(InvalidFxmssStructure)
      val shape = bytes(0)
      val depth = bytes(1) & 0xff
      if (depth == 0) Left(InvalidFxmssStructure)
      else if (shape == FxmssShapeUnbalanced) Right(Uxmss(depth))
      else if (shape == FxmssShapeBalanced && depth <= BxmssMaxDepth) Right(Bxmss(depth))
      else Left(InvalidFxmssStructure)
    }
  }

  final case class KeyPair(skBytes: Array[Byte], pkBytes: Array[Byte]) {
    require(skBytes != null && skBytes.length == SkBytes, s"SK must be $SkBytes bytes")
    require(pkBytes != null && pkBytes.length == PkBytes, s"PK must be $PkBytes bytes")

    def skSeed: Array[Byte]           = Arrays.copyOfRange(skBytes, 0, 16)
    def skPrf: Array[Byte]            = Arrays.copyOfRange(skBytes, 16, 32)
    def pkSeed: Array[Byte]           = Arrays.copyOfRange(skBytes, 32, 48)
    def slRoot: Array[Byte]           = Arrays.copyOfRange(skBytes, 48, 64)
    def sfStructureBytes: Array[Byte] = Arrays.copyOfRange(skBytes, 64, 66)
    def sfRoot: Array[Byte]           = Arrays.copyOfRange(skBytes, 66, 82)

    override def equals(other: Any): Boolean = other match {
      case o: KeyPair => Arrays.equals(skBytes, o.skBytes) && Arrays.equals(pkBytes, o.pkBytes)
      case _          => false
    }

    override def hashCode(): Int =
      31 * Arrays.hashCode(skBytes) + Arrays.hashCode(pkBytes)
  }

  /**
    * Provisional pre-freeze candidate for EIP-0055 (Rule B) SHRINCS seed derivation.
    *
    * Pending formal upstream EIP-0055 slot 4 allocation, derives a deterministic 48-byte
    * SHRINCS seed (`SK.seed || SK.prf || PK.seed`) from a BIP39 mnemonic via:
    *   - `leaf = RuleBKeyDerivation.deriveLeaf(bip39Seed, account, scheme = 4, use = 0, index)`
    *   - `seed48 = RuleBKeyDerivation.expand(leaf, "shrincs-sha2-128", 48)`
    */
  def deriveProvisionalRuleBSeed48(
      mnemonic: String,
      passphrase: String = "",
      account: Int = 0,
      index: Int = 0
  ): Array[Byte] = {
    val bip39 = RuleBKeyDerivation.bip39Seed(mnemonic, passphrase)
    val leaf  = RuleBKeyDerivation.deriveLeaf(
      seed = bip39,
      account = account,
      scheme = ProvisionalRuleBSchemeId,
      use = ProvisionalRuleBUse,
      index = index
    )
    RuleBKeyDerivation.expand(leaf, ProvisionalRuleBLabel, SeedBytes)
  }

  /** Extracts the 48-byte public key (`pk_seed || sl_root || sf_root`) from an 82-byte secret key. */
  def pubkeyFromSeckey(skBytes: Array[Byte]): Array[Byte] = {
    require(skBytes != null && skBytes.length == SkBytes, s"Expected $SkBytes-byte SHRINCS secret key")
    val pk = new Array[Byte](PkBytes)
    System.arraycopy(skBytes, 32, pk, 0, 32)
    System.arraycopy(skBytes, 66, pk, 32, 16)
    pk
  }

  /** Computes the exact byte size of a stateful SHRINCS signature at `leafDepth` (`1..255`). */
  def statefulSignatureSizeForDepth(leafDepth: Int): Int = {
    require(leafDepth >= 1 && leafDepth <= FxmssHeight, s"leafDepth must be in 1..$FxmssHeight, got $leafDepth")
    val idxBytes = leafIndexByteSize(leafDepth)
    1 + N + idxBytes + 2 + WotsCChainsSize + leafDepth * N
  }

  /**
    * Selects `(leafIndex: UInt64, leafHeight: UInt8)` for the stateful path, or `None` when
    * `stateCtr` is `None` or exceeds the stateful budget. Valid structures always have `depth >= 1`.
    */
  def selectStatefulLeaf(structure: FxmssStructure, stateCtr: Option[Long]): Option[(Long, Int)] = {
    require(structure != null && structure.depth >= 1, "FXMSS structure depth must be >= 1")
    stateCtr match {
      case None => None
      case Some(ctr) =>
        val depth = structure.depth
        if (!structure.isBalanced) {
          val cmp = java.lang.Long.compareUnsigned(ctr, depth.toLong)
          if (cmp == 0) Some((0L, FxmssHeight - depth))
          else if (cmp < 0) Some((1L, FxmssHeight - 1 - ctr.toInt))
          else None
        } else {
          if (depth >= FxmssIndexBits || (ctr >>> depth) == 0L) Some((ctr, FxmssHeight - depth))
          else None
        }
    }
  }

  /** Key generation from a 48-byte seed and validated `FxmssStructure`. */
  def keygen(
      seed48: Array[Byte],
      structure: FxmssStructure,
      backend: ShrincsSha256Backend = ShrincsSha256Backend.PureScalaMidstate
  ): Either[ShrincsError, KeyPair] = {
    if (structure == null) Left(InvalidFxmssStructure)
    else keygenRaw(seed48, structure.toBytes, backend)
  }

  /** Key generation from a 48-byte seed and raw 2-byte `sf_structure`. */
  def keygenRaw(
      seed48: Array[Byte],
      sfStructure2: Array[Byte],
      backend: ShrincsSha256Backend = ShrincsSha256Backend.PureScalaMidstate
  ): Either[ShrincsError, KeyPair] = {
    if (backend == null) return Left(InvalidInput("backend is null"))
    FxmssStructure.fromBytes(sfStructure2) match {
      case Left(err) => Left(err)
      case Right(structure) =>
        if (seed48 == null || seed48.length != SeedBytes) {
          return Left(InvalidInput(s"seed must be $SeedBytes bytes"))
        }
        val scratch = new Scratch(backend.newEngine())
        val skSeed  = Arrays.copyOfRange(seed48, 0, 16)
        val skPrf   = Arrays.copyOfRange(seed48, 16, 32)
        val pkSeed  = Arrays.copyOfRange(seed48, 32, 48)
        scratch.engine.initPkSeed(pkSeed, 0)

        val slRoot = new Array[Byte](N)
        xmssNode(scratch, skSeed, 0, SphxXmssHeight, SphxLayerCount - 1, 0L, slRoot, 0)

        val sfRoot = new Array[Byte](N)
        fxmssNode(scratch, skSeed, 0L, FxmssHeight, structure.shapeByte, structure.depth, sfRoot, 0)

        val sk = new Array[Byte](SkBytes)
        System.arraycopy(skSeed, 0, sk, 0, 16)
        System.arraycopy(skPrf, 0, sk, 16, 16)
        System.arraycopy(pkSeed, 0, sk, 32, 16)
        System.arraycopy(slRoot, 0, sk, 48, 16)
        sk(64) = structure.shapeByte
        sk(65) = structure.depth.toByte
        System.arraycopy(sfRoot, 0, sk, 66, 16)

        val pk = pubkeyFromSeckey(sk)
        Right(KeyPair(sk, pk))
    }
  }

  /**
    * Unified SHRINCS signing matching `shrincs_sign` in `impl/shrincs.py`.
    *
    * Rejects `ctx.length > 255` with `Left(ContextTooLong)` and rejects invalid or depth-0
    * `sf_structure` bytes with `Left(InvalidFxmssStructure)`. Otherwise signs on the stateful
    * FXMSS path when `stateCtr` selects a valid leaf in `skBytes`'s `sf_structure`, and
    * automatically falls back to the stateless `5,777 B` SLH-DSA path when `stateCtr` is `None`
    * or exceeds the stateful budget.
    */
  def sign(
      skBytes: Array[Byte],
      msg: Array[Byte],
      stateCtr: Option[Long],
      ctx: Array[Byte] = Array.emptyByteArray,
      optRand: Option[Array[Byte]] = None,
      backend: ShrincsSha256Backend = ShrincsSha256Backend.PureScalaMidstate
  ): Either[ShrincsError, Array[Byte]] = {
    if (skBytes == null || skBytes.length != SkBytes) {
      return Left(InvalidInput(s"secret key must be $SkBytes bytes"))
    }
    if (msg == null) return Left(InvalidInput("message is null"))
    if (ctx == null) return Left(InvalidInput("ctx is null"))
    if (ctx.length > MaxCtxBytes) return Left(ContextTooLong)
    if (backend == null) return Left(InvalidInput("backend is null"))
    optRand match {
      case Some(r) if r == null || r.length != N =>
        return Left(InvalidInput(s"optRand must be $N bytes"))
      case _ => ()
    }

    val sfStructBytes = Array(skBytes(64), skBytes(65))
    val structure = FxmssStructure.fromBytes(sfStructBytes) match {
      case Left(err) => return Left(err)
      case Right(s)  => s
    }

    val skSeed  = Arrays.copyOfRange(skBytes, 0, 16)
    val skPrf   = Arrays.copyOfRange(skBytes, 16, 32)
    val pkSeed  = Arrays.copyOfRange(skBytes, 32, 48)
    val slRoot  = Arrays.copyOfRange(skBytes, 48, 64)
    val sfRoot  = Arrays.copyOfRange(skBytes, 66, 82)
    val scratch = new Scratch(backend.newEngine())
    scratch.engine.initPkSeed(pkSeed, 0)

    selectStatefulLeaf(structure, stateCtr) match {
      case None =>
        val sig = new Array[Byte](StatelessSigSize)
        sig(0) = FxmssHeight.toByte
        slhDsaSignInto(scratch, skSeed, skPrf, pkSeed, slRoot, sfRoot, msg, ctx, optRand, sig, 1)
        Right(sig)

      case Some((leafIndex, leafHeight)) =>
        val leafDepth     = FxmssHeight - leafHeight
        val leafIndexSize = leafIndexByteSize(leafDepth)
        val totalLen      = 1 + N + leafIndexSize + 2 + WotsCChainsSize + leafDepth * N
        val sig           = new Array[Byte](totalLen)

        sig(0) = leafHeight.toByte
        val leaf9 = scratch.leaf9
        writeLeaf9(leaf9, leafHeight, leafIndex)

        // R = PRF_msg_sf(sk_prf, pk_seed, leaf_height, leaf_index, bound_message)
        val rOut = new Array[Byte](N)
        prfMsgSf(scratch, skPrf, pkSeed, slRoot, leaf9, ctx, msg, rOut)
        System.arraycopy(rOut, 0, sig, 1, N)

        // Encode leaf_index big-endian in leafIndexSize bytes.
        putBeLong(sig, 1 + N, leafIndex, leafIndexSize)

        // message_digest = H_msg_sf(R, pk_seed, sf_root, leaf_height, leaf_index, bound_message)
        hMsgSf(scratch, sig, 1, pkSeed, 0, slRoot, 0, sfRoot, 0, leaf9, ctx, msg, scratch.hmsg32)

        val fxmssOff = 1 + N + leafIndexSize
        val grinded = wotsCSignInto(
          scratch,
          scratch.hmsg32,
          skSeed,
          leafHeight,
          leafIndex,
          structure.shapeByte,
          structure.depth,
          sig,
          fxmssOff
        )
        if (!grinded) return Left(WotsCGrindExhausted)

        // Append Merkle authentication path
        var level   = 0
        var authOff = fxmssOff + 2 + WotsCChainsSize
        while (level < leafDepth) {
          val shiftedIdx    = if (level < FxmssIndexBits) leafIndex >>> level else 0L
          val siblingIndex  = shiftedIdx ^ 1L
          val siblingHeight = leafHeight + level
          fxmssNode(scratch, skSeed, siblingIndex, siblingHeight, structure.shapeByte, structure.depth, sig, authOff)
          authOff += N
          level += 1
        }
        Right(sig)
    }
  }

  /** Convenience helper for stateful signing at `stateCtr` (falls back to stateless if exhausted). */
  def signStateful(
      skBytes: Array[Byte],
      msg: Array[Byte],
      stateCtr: Long,
      ctx: Array[Byte] = Array.emptyByteArray,
      backend: ShrincsSha256Backend = ShrincsSha256Backend.PureScalaMidstate
  ): Either[ShrincsError, Array[Byte]] =
    sign(skBytes, msg, Some(stateCtr), ctx, None, backend)

  /** Convenience helper for stateless SLH-DSA fallback signing (`indicator = 255`, `5,777 B`). */
  def signStateless(
      skBytes: Array[Byte],
      msg: Array[Byte],
      ctx: Array[Byte] = Array.emptyByteArray,
      optRand: Option[Array[Byte]] = None,
      backend: ShrincsSha256Backend = ShrincsSha256Backend.PureScalaMidstate
  ): Either[ShrincsError, Array[Byte]] =
    sign(skBytes, msg, None, ctx, optRand, backend)

  /**
    * Unified fail-closed SHRINCS verification matching `shrincs_verify` in `impl/shrincs.py`.
    *
    * Returns `false` (never throws) on null inputs, wrong PK length (`!= 48`), invalid `ctx`
    * length (`> 255`), empty/truncated/overlong/trailing-byte signatures, invalid indicator or
    * leaf index bounds, invalid WOTS+C constant sum (`!= 240`), or root mismatch.
    */
  def verify(
      pk: Array[Byte],
      msg: Array[Byte],
      sig: Array[Byte],
      ctx: Array[Byte] = Array.emptyByteArray,
      backend: ShrincsSha256Backend = ShrincsSha256Backend.PureScalaMidstate
  ): Boolean = {
    if (pk == null || msg == null || sig == null || ctx == null || backend == null) return false
    if (pk.length != PkBytes) return false
    if (ctx.length > MaxCtxBytes) return false
    if (sig.isEmpty) return false

    val indicator = sig(0) & 0xff
    if (indicator == FxmssHeight) {
      if (sig.length != StatelessSigSize) return false
      verifyStatelessInternal(pk, msg, sig, ctx, backend)
    } else {
      if (sig.length < StatefulSigSizeMin || sig.length > StatefulSigSizeMax) return false
      val leafHeight    = indicator
      val leafDepth     = FxmssHeight - leafHeight
      val leafIndexSize = leafIndexByteSize(leafDepth)
      val expectedLen   = 1 + N + leafIndexSize + 2 + WotsCChainsSize + leafDepth * N
      if (sig.length != expectedLen) return false

      val leafIndex = getBeLong(sig, 1 + N, leafIndexSize)
      if (leafDepth < FxmssIndexBits && (leafIndex >>> leafDepth) != 0L) return false

      verifyStatefulInternal(pk, msg, sig, ctx, leafHeight, leafDepth, leafIndex, 1 + N + leafIndexSize, backend)
    }
  }

  private def verifyStatefulInternal(
      pk: Array[Byte],
      msg: Array[Byte],
      sig: Array[Byte],
      ctx: Array[Byte],
      leafHeight: Int,
      leafDepth: Int,
      leafIndex: Long,
      fxmssOff: Int,
      backend: ShrincsSha256Backend
  ): Boolean = {
    val scratch = new Scratch(backend.newEngine())
    val engine  = scratch.engine
    engine.initPkSeed(pk, 0)

    val leaf9 = scratch.leaf9
    writeLeaf9(leaf9, leafHeight, leafIndex)

    // message_digest = H_msg_sf(R, pk_seed, sf_root, leaf_height, leaf_index, bound_message)
    hMsgSf(scratch, sig, 1, pk, 0, pk, 16, pk, 32, leaf9, ctx, msg, scratch.hmsg32)

    val counter = ((sig(fxmssOff) & 0xff) << 8) | (sig(fxmssOff + 1) & 0xff)
    if (!wotsCMapDigest(scratch, scratch.hmsg32, leafHeight, leafIndex, counter, scratch.wotsCDigits)) {
      return false
    }

    // Reconstruct WOTS+C public key into scratch.node
    val adrs = scratch.adrs
    setAdrsPrefix(adrs, leafHeight, leafIndex)
    adrs(9) = AdrsSfWotsCHash
    putBe32(adrs, 10, 0)

    val wotsPkBuf = scratch.wotsPkBuf
    val digits    = scratch.wotsCDigits
    val sigBase   = fxmssOff + 2
    var chainIdx  = 0
    while (chainIdx < WotsCChainCount) {
      val off = chainIdx * N
      System.arraycopy(sig, sigBase + off, wotsPkBuf, off, N)
      putBe32(adrs, 14, chainIdx)
      var step = digits(chainIdx)
      while (step < W - 1) {
        putBe32(adrs, 18, step)
        engine.tweakF(adrs, wotsPkBuf, off, wotsPkBuf, off)
        step += 1
      }
      chainIdx += 1
    }

    setAdrsPrefix(adrs, leafHeight, leafIndex)
    adrs(9) = AdrsSfWotsCPk
    clearAdrsWords(adrs)
    val node = scratch.node
    engine.tweakTl(adrs, wotsPkBuf, 0, WotsCChainsSize, node, 0)

    // Walk FXMSS Merkle authentication path
    var level   = 0
    var authOff = fxmssOff + 2 + WotsCChainsSize
    adrs(9) = AdrsSfFxmssTree
    clearAdrsWords(adrs)
    while (level < leafDepth) {
      val ancestorIndex = if (level < FxmssIndexBits) leafIndex >>> level else 0L
      setAdrsPrefix(adrs, leafHeight + level + 1, ancestorIndex >>> 1)
      if ((ancestorIndex & 1L) == 0L) {
        engine.tweakH(adrs, node, 0, sig, authOff, node, 0)
      } else {
        engine.tweakH(adrs, sig, authOff, node, 0, node, 0)
      }
      authOff += N
      level += 1
    }

    bytesEqualAt(node, 0, pk, 32, N)
  }

  private def verifyStatelessInternal(
      pk: Array[Byte],
      msg: Array[Byte],
      sig: Array[Byte],
      ctx: Array[Byte],
      backend: ShrincsSha256Backend
  ): Boolean = {
    val scratch = new Scratch(backend.newEngine())
    val engine  = scratch.engine
    engine.initPkSeed(pk, 0)

    // digest = H_msg_sl(R, pk_seed, sl_root, 0x00 || len(ctx) || ctx || sf_root || msg)
    hMsgSl(scratch, sig, 1, pk, 0, pk, 16, pk, 32, ctx, msg, scratch.hmsg32)

    val digest    = scratch.hmsg32
    val treeIndex = getBeLong(digest, ForsDigestSize, SphxDigestTreeIndexSize) & ((1L << SphxTreeIndexBits) - 1L)
    val leafIndex = getBeInt(digest, ForsDigestSize + SphxDigestTreeIndexSize, SphxDigestLeafIndexSize) & ((1 << SphxXmssHeight) - 1)

    // FORS verification -> scratch.node
    forsPubkeyFromSigInto(scratch, sig, 1 + N, digest, 0, treeIndex, leafIndex, scratch.node)

    // Hypertree verification across SphxLayerCount = 5 layers
    var pos     = 1 + N + ForsSigSize
    var curTree = treeIndex
    var curLeaf = leafIndex
    var layer   = 0
    while (layer < SphxLayerCount) {
      xmssPubkeyFromSigInto(scratch, curLeaf, sig, pos, scratch.node, layer, curTree, scratch.node)
      pos += SphxXmssSigSize
      curLeaf = (curTree & ((1L << SphxXmssHeight) - 1L)).toInt
      curTree = curTree >>> SphxXmssHeight
      layer += 1
    }

    bytesEqualAt(scratch.node, 0, pk, 16, N)
  }

  /**
    * Diagnostic helper that exercises the exact synthetic stateless verification compression bounds
    * on a 32-byte message with empty context (`467` when all 5 hypertree layer digests are `0xFF^16`,
    * `2,792` when all 5 hypertree layer digests are `0x00^16`) using the exact production FORS,
    * WOTS-TW, and XMSS verification routines.
    */
  private[quantum] def runSyntheticStatelessBoundWorkload(
      pk: Array[Byte],
      msg32: Array[Byte],
      sig: Array[Byte],
      layerMsgFillByte: Byte,
      backend: ShrincsSha256Backend
  ): Int = {
    require(pk.length == PkBytes && sig.length == StatelessSigSize && (sig(0) & 0xff) == FxmssHeight)
    val scratch = new Scratch(backend.newEngine())
    val engine  = scratch.engine
    engine.initPkSeed(pk, 0)

    hMsgSl(scratch, sig, 1, pk, 0, pk, 16, pk, 32, Array.emptyByteArray, msg32, scratch.hmsg32)
    val digest    = scratch.hmsg32
    val treeIndex = getBeLong(digest, ForsDigestSize, SphxDigestTreeIndexSize) & ((1L << SphxTreeIndexBits) - 1L)
    val leafIndex = getBeInt(digest, ForsDigestSize + SphxDigestTreeIndexSize, SphxDigestLeafIndexSize) & ((1 << SphxXmssHeight) - 1)

    forsPubkeyFromSigInto(scratch, sig, 1 + N, digest, 0, treeIndex, leafIndex, scratch.node)
    var fp      = scratch.node(0) & 0xff
    var pos     = 1 + N + ForsSigSize
    var curTree = treeIndex
    var curLeaf = leafIndex
    var layer   = 0
    while (layer < SphxLayerCount) {
      Arrays.fill(scratch.node, layerMsgFillByte)
      xmssPubkeyFromSigInto(scratch, curLeaf, sig, pos, scratch.node, layer, curTree, scratch.node)
      fp = (fp * 31) ^ (scratch.node(0) & 0xff)
      pos += SphxXmssSigSize
      curLeaf = (curTree & ((1L << SphxXmssHeight) - 1L)).toInt
      curTree = curTree >>> SphxXmssHeight
      layer += 1
    }
    fp
  }

  // ===============================================================================================
  // Internal Scratch & Primitive Helpers
  // ===============================================================================================

  private final class Scratch(val engine: ShrincsSha256Engine) {
    val adrs: Array[Byte]        = new Array[Byte](22)
    val adrsAlt: Array[Byte]     = new Array[Byte](22)
    val leaf9: Array[Byte]       = new Array[Byte](9)
    val inner32: Array[Byte]     = new Array[Byte](32)
    val hmsg32: Array[Byte]      = new Array[Byte](32)
    val grind16: Array[Byte]     = new Array[Byte](16)
    val node: Array[Byte]        = new Array[Byte](16)
    val wotsPkBuf: Array[Byte]   = new Array[Byte](WotsTwChainsSize) // 560 >= 512 (WOTS+C)
    val forsRoots: Array[Byte]   = new Array[Byte](SphxForsCount * N)
    val wotsTwDigits: Array[Int] = new Array[Int](WotsTwChainCount)
    val wotsCDigits: Array[Int]  = new Array[Int](WotsCChainCount)
    val forsIndices: Array[Int]  = new Array[Int](SphxForsCount)
    val hmacPad: Array[Byte]     = new Array[Byte](64)
  }

  @inline private def leafIndexByteSize(leafDepth: Int): Int =
    (math.min(leafDepth, FxmssIndexBits) + 7) >>> 3

  @inline private def putBe32(dst: Array[Byte], off: Int, v: Int): Unit = {
    dst(off)     = (v >>> 24).toByte
    dst(off + 1) = (v >>> 16).toByte
    dst(off + 2) = (v >>> 8).toByte
    dst(off + 3) = v.toByte
  }

  @inline private def putBe64(dst: Array[Byte], off: Int, v: Long): Unit = {
    dst(off)     = (v >>> 56).toByte
    dst(off + 1) = (v >>> 48).toByte
    dst(off + 2) = (v >>> 40).toByte
    dst(off + 3) = (v >>> 32).toByte
    dst(off + 4) = (v >>> 24).toByte
    dst(off + 5) = (v >>> 16).toByte
    dst(off + 6) = (v >>> 8).toByte
    dst(off + 7) = v.toByte
  }

  @inline private def putBeLong(dst: Array[Byte], off: Int, v: Long, numBytes: Int): Unit = {
    var i = 0
    while (i < numBytes) {
      val shift = (numBytes - 1 - i) << 3
      dst(off + i) = ((v >>> shift) & 0xffL).toByte
      i += 1
    }
  }

  @inline private def getBeLong(src: Array[Byte], off: Int, numBytes: Int): Long = {
    var v = 0L
    var i = 0
    while (i < numBytes) {
      v = (v << 8) | (src(off + i) & 0xffL)
      i += 1
    }
    v
  }

  @inline private def getBeInt(src: Array[Byte], off: Int, numBytes: Int): Int = {
    var v = 0
    var i = 0
    while (i < numBytes) {
      v = (v << 8) | (src(off + i) & 0xff)
      i += 1
    }
    v
  }

  @inline private def setAdrsPrefix(adrs: Array[Byte], height: Int, index: Long): Unit = {
    adrs(0) = height.toByte
    putBe64(adrs, 1, index)
  }

  @inline private def clearAdrsWords(adrs: Array[Byte]): Unit = {
    var i = 10
    while (i < 22) {
      adrs(i) = 0
      i += 1
    }
  }

  @inline private def writeLeaf9(dst: Array[Byte], leafHeight: Int, leafIndex: Long): Unit = {
    dst(0) = leafHeight.toByte
    putBe64(dst, 1, leafIndex)
  }

  @inline private def bytesEqualAt(a: Array[Byte], aOff: Int, b: Array[Byte], bOff: Int, len: Int): Boolean = {
    var diff = 0
    var i    = 0
    while (i < len) {
      diff |= (a(aOff + i) ^ b(bOff + i)) & 0xff
      i += 1
    }
    diff == 0
  }

  // Message hashing & HMAC-SHA256 PRFs

  private def hMsgSl(
      scratch: Scratch,
      r: Array[Byte],
      rOff: Int,
      pkSeed: Array[Byte],
      pkOff: Int,
      slRoot: Array[Byte],
      slOff: Int,
      sfRoot: Array[Byte],
      sfOff: Int,
      ctx: Array[Byte],
      msg: Array[Byte],
      out32: Array[Byte]
  ): Unit = {
    val eng = scratch.engine
    eng.shaReset()
    eng.shaUpdate(r, rOff, N)
    eng.shaUpdate(pkSeed, pkOff, N)
    eng.shaUpdate(slRoot, slOff, N)
    eng.shaUpdateByte(0.toByte)
    eng.shaUpdateByte(ctx.length.toByte)
    if (ctx.nonEmpty) eng.shaUpdate(ctx, 0, ctx.length)
    eng.shaUpdate(sfRoot, sfOff, N)
    if (msg.nonEmpty) eng.shaUpdate(msg, 0, msg.length)
    eng.shaFinish(scratch.inner32, 0, 32)

    eng.shaReset()
    eng.shaUpdate(r, rOff, N)
    eng.shaUpdate(pkSeed, pkOff, N)
    eng.shaUpdate(scratch.inner32, 0, 32)
    eng.shaUpdate(Zero4, 0, 4)
    eng.shaFinish(out32, 0, 32)
  }

  private def hMsgSf(
      scratch: Scratch,
      r: Array[Byte],
      rOff: Int,
      pkSeed: Array[Byte],
      pkOff: Int,
      slRoot: Array[Byte],
      slOff: Int,
      sfRoot: Array[Byte],
      sfOff: Int,
      leaf9: Array[Byte],
      ctx: Array[Byte],
      msg: Array[Byte],
      out32: Array[Byte]
  ): Unit = {
    val eng = scratch.engine
    eng.shaReset()
    eng.shaUpdate(r, rOff, N)
    eng.shaUpdate(pkSeed, pkOff, N)
    eng.shaUpdate(sfRoot, sfOff, N)
    eng.shaUpdate(leaf9, 0, 9)
    eng.shaUpdateByte(0.toByte)
    eng.shaUpdateByte(ctx.length.toByte)
    if (ctx.nonEmpty) eng.shaUpdate(ctx, 0, ctx.length)
    eng.shaUpdate(slRoot, slOff, N)
    if (msg.nonEmpty) eng.shaUpdate(msg, 0, msg.length)
    eng.shaFinish(scratch.inner32, 0, 32)

    eng.shaReset()
    eng.shaUpdate(r, rOff, N)
    eng.shaUpdate(pkSeed, pkOff, N)
    eng.shaUpdate(scratch.inner32, 0, 32)
    eng.shaUpdate(leaf9, 0, 9)
    eng.shaFinish(out32, 0, 32)
  }

  private def prfMsgSl(
      scratch: Scratch,
      skPrf: Array[Byte],
      optRand: Array[Byte],
      sfRoot: Array[Byte],
      ctx: Array[Byte],
      msg: Array[Byte],
      out16: Array[Byte]
  ): Unit = {
    val eng = scratch.engine
    val pad = scratch.hmacPad
    var i   = 0
    while (i < 16) { pad(i) = (skPrf(i) ^ 0x36).toByte; i += 1 }
    while (i < 64) { pad(i) = 0x36.toByte; i += 1 }

    eng.shaReset()
    eng.shaUpdate(pad, 0, 64)
    eng.shaUpdate(optRand, 0, N)
    eng.shaUpdateByte(0.toByte)
    eng.shaUpdateByte(ctx.length.toByte)
    if (ctx.nonEmpty) eng.shaUpdate(ctx, 0, ctx.length)
    eng.shaUpdate(sfRoot, 0, N)
    if (msg.nonEmpty) eng.shaUpdate(msg, 0, msg.length)
    eng.shaFinish(scratch.inner32, 0, 32)

    i = 0
    while (i < 16) { pad(i) = (skPrf(i) ^ 0x5c).toByte; i += 1 }
    while (i < 64) { pad(i) = 0x5c.toByte; i += 1 }

    eng.shaReset()
    eng.shaUpdate(pad, 0, 64)
    eng.shaUpdate(scratch.inner32, 0, 32)
    eng.shaFinish(out16, 0, N)
  }

  private def prfMsgSf(
      scratch: Scratch,
      skPrf: Array[Byte],
      pkSeed: Array[Byte],
      slRoot: Array[Byte],
      leaf9: Array[Byte],
      ctx: Array[Byte],
      msg: Array[Byte],
      out16: Array[Byte]
  ): Unit = {
    val eng = scratch.engine
    val pad = scratch.hmacPad
    // key = sk_prf(16) || 0xFF^48
    var i = 0
    while (i < 16) { pad(i) = (skPrf(i) ^ 0x36).toByte; i += 1 }
    while (i < 64) { pad(i) = (0xff ^ 0x36).toByte; i += 1 }

    eng.shaReset()
    eng.shaUpdate(pad, 0, 64)
    eng.shaUpdate(pkSeed, 0, N)
    eng.shaUpdate(leaf9, 0, 9)
    eng.shaUpdateByte(0.toByte)
    eng.shaUpdateByte(ctx.length.toByte)
    if (ctx.nonEmpty) eng.shaUpdate(ctx, 0, ctx.length)
    eng.shaUpdate(slRoot, 0, N)
    if (msg.nonEmpty) eng.shaUpdate(msg, 0, msg.length)
    eng.shaFinish(scratch.inner32, 0, 32)

    i = 0
    while (i < 16) { pad(i) = (skPrf(i) ^ 0x5c).toByte; i += 1 }
    while (i < 64) { pad(i) = (0xff ^ 0x5c).toByte; i += 1 }

    eng.shaReset()
    eng.shaUpdate(pad, 0, 64)
    eng.shaUpdate(scratch.inner32, 0, 32)
    eng.shaFinish(out16, 0, N)
  }

  // WOTS+C (stateful path)

  private def wotsCMapDigest(
      scratch: Scratch,
      digest32: Array[Byte],
      nodeHeight: Int,
      nodeIndex: Long,
      counter: Int,
      outDigits: Array[Int]
  ): Boolean = {
    val adrs = scratch.adrs
    setAdrsPrefix(adrs, nodeHeight, nodeIndex)
    adrs(9) = AdrsSfWotsCGrind
    scratch.engine.tweakHGrind(adrs, digest32, 0, counter, scratch.grind16, 0)

    val h   = scratch.grind16
    var sum = 0
    var i   = 0
    while (i < N) {
      val b  = h(i) & 0xff
      val hi = (b >>> 4) & 0x0f
      val lo = b & 0x0f
      outDigits(2 * i)     = hi
      outDigits(2 * i + 1) = lo
      sum += hi + lo
      i += 1
    }
    sum == WotsCConstantSum
  }

  private def wotsCPubkeyGen(
      scratch: Scratch,
      skSeed: Array[Byte],
      nodeHeight: Int,
      nodeIndex: Long,
      treeShape: Byte,
      treeDepth: Int,
      out: Array[Byte],
      outOff: Int
  ): Unit = {
    val eng      = scratch.engine
    val prfAdrs  = scratch.adrsAlt
    val hashAdrs = scratch.adrs
    val pkBuf    = scratch.wotsPkBuf

    setAdrsPrefix(prfAdrs, nodeHeight, nodeIndex)
    prfAdrs(9) = AdrsSfWotsCPrf
    val structWord = ((treeShape & 0xff) << 24) | ((treeDepth & 0xff) << 16)
    putBe32(prfAdrs, 10, structWord)
    putBe32(prfAdrs, 18, 0)

    setAdrsPrefix(hashAdrs, nodeHeight, nodeIndex)
    hashAdrs(9) = AdrsSfWotsCHash
    putBe32(hashAdrs, 10, 0)

    var chainIdx = 0
    while (chainIdx < WotsCChainCount) {
      val off = chainIdx * N
      putBe32(prfAdrs, 14, chainIdx)
      eng.tweakF(prfAdrs, skSeed, 0, pkBuf, off)

      putBe32(hashAdrs, 14, chainIdx)
      var step = 0
      while (step < W - 1) {
        putBe32(hashAdrs, 18, step)
        eng.tweakF(hashAdrs, pkBuf, off, pkBuf, off)
        step += 1
      }
      chainIdx += 1
    }

    setAdrsPrefix(hashAdrs, nodeHeight, nodeIndex)
    hashAdrs(9) = AdrsSfWotsCPk
    clearAdrsWords(hashAdrs)
    eng.tweakTl(hashAdrs, pkBuf, 0, WotsCChainsSize, out, outOff)
  }

  private def wotsCSignInto(
      scratch: Scratch,
      digest32: Array[Byte],
      skSeed: Array[Byte],
      nodeHeight: Int,
      nodeIndex: Long,
      treeShape: Byte,
      treeDepth: Int,
      out: Array[Byte],
      outOff: Int
  ): Boolean = {
    var counter = 0
    var found   = false
    while (counter < 65536 && !found) {
      if (wotsCMapDigest(scratch, digest32, nodeHeight, nodeIndex, counter, scratch.wotsCDigits)) {
        found = true
      } else {
        counter += 1
      }
    }
    if (!found) return false

    out(outOff)     = ((counter >>> 8) & 0xff).toByte
    out(outOff + 1) = (counter & 0xff).toByte

    val eng      = scratch.engine
    val prfAdrs  = scratch.adrsAlt
    val hashAdrs = scratch.adrs
    val digits   = scratch.wotsCDigits

    setAdrsPrefix(prfAdrs, nodeHeight, nodeIndex)
    prfAdrs(9) = AdrsSfWotsCPrf
    val structWord = ((treeShape & 0xff) << 24) | ((treeDepth & 0xff) << 16)
    putBe32(prfAdrs, 10, structWord)
    putBe32(prfAdrs, 18, 0)

    setAdrsPrefix(hashAdrs, nodeHeight, nodeIndex)
    hashAdrs(9) = AdrsSfWotsCHash
    putBe32(hashAdrs, 10, 0)

    val sigBase  = outOff + 2
    var chainIdx = 0
    while (chainIdx < WotsCChainCount) {
      val off = sigBase + chainIdx * N
      putBe32(prfAdrs, 14, chainIdx)
      eng.tweakF(prfAdrs, skSeed, 0, out, off)

      putBe32(hashAdrs, 14, chainIdx)
      val stop = digits(chainIdx)
      var step = 0
      while (step < stop) {
        putBe32(hashAdrs, 18, step)
        eng.tweakF(hashAdrs, out, off, out, off)
        step += 1
      }
      chainIdx += 1
    }
    true
  }

  // FXMSS (UXMSS + BXMSS)

  private def fxmssNode(
      scratch: Scratch,
      skSeed: Array[Byte],
      nodeIndex: Long,
      nodeHeight: Int,
      treeShape: Byte,
      treeDepth: Int,
      out: Array[Byte],
      outOff: Int
  ): Unit = {
    val isUnbalanced = treeShape == FxmssShapeUnbalanced
    val nodeDepth    = FxmssHeight - nodeHeight
    if (nodeDepth == treeDepth || (isUnbalanced && nodeIndex == 1L)) {
      wotsCPubkeyGen(scratch, skSeed, nodeHeight, nodeIndex, treeShape, treeDepth, out, outOff)
      return
    }

    if (isUnbalanced) {
      // Iterative bottom-up evaluation along the unbalanced left spine (avoids deep recursion up to 255).
      val acc          = new Array[Byte](N)
      val right        = new Array[Byte](N)
      val bottomHeight = FxmssHeight - treeDepth
      wotsCPubkeyGen(scratch, skSeed, bottomHeight, 0L, FxmssShapeUnbalanced, treeDepth, acc, 0)

      var childHeight = bottomHeight
      while (childHeight < nodeHeight) {
        wotsCPubkeyGen(scratch, skSeed, childHeight, 1L, FxmssShapeUnbalanced, treeDepth, right, 0)
        val parentHeight = childHeight + 1
        setAdrsPrefix(scratch.adrs, parentHeight, 0L)
        scratch.adrs(9) = AdrsSfFxmssTree
        clearAdrsWords(scratch.adrs)
        scratch.engine.tweakH(scratch.adrs, acc, 0, right, 0, acc, 0)
        childHeight = parentHeight
      }
      System.arraycopy(acc, 0, out, outOff, N)
    } else {
      val left      = new Array[Byte](N)
      val right     = new Array[Byte](N)
      val lchildIdx = nodeIndex << 1
      val childH    = nodeHeight - 1
      fxmssNode(scratch, skSeed, lchildIdx, childH, FxmssShapeBalanced, treeDepth, left, 0)
      fxmssNode(scratch, skSeed, lchildIdx + 1L, childH, FxmssShapeBalanced, treeDepth, right, 0)

      setAdrsPrefix(scratch.adrs, nodeHeight, nodeIndex)
      scratch.adrs(9) = AdrsSfFxmssTree
      clearAdrsWords(scratch.adrs)
      scratch.engine.tweakH(scratch.adrs, left, 0, right, 0, out, outOff)
    }
  }

  // WOTS-TW & XMSS (stateless path)

  private def wotsTwMessageToIndexes(msg16: Array[Byte], msgOff: Int, outDigits: Array[Int]): Unit = {
    var msgSum = 0
    var i      = 0
    while (i < N) {
      val b  = msg16(msgOff + i) & 0xff
      val hi = (b >>> 4) & 0x0f
      val lo = b & 0x0f
      outDigits(2 * i)     = hi
      outDigits(2 * i + 1) = lo
      msgSum += hi + lo
      i += 1
    }
    val checksum = WotsTwChecksumMax - msgSum
    outDigits(WotsTwChainCount1)     = (checksum >>> 8) & 0x0f
    outDigits(WotsTwChainCount1 + 1) = (checksum >>> 4) & 0x0f
    outDigits(WotsTwChainCount1 + 2) = checksum & 0x0f
  }

  private def wotsTwPubkeyGen(
      scratch: Scratch,
      skSeed: Array[Byte],
      layer: Int,
      treeAddress: Long,
      keypairIndex: Int,
      out: Array[Byte],
      outOff: Int
  ): Unit = {
    val eng      = scratch.engine
    val prfAdrs  = scratch.adrsAlt
    val hashAdrs = scratch.adrs
    val pkBuf    = scratch.wotsPkBuf

    setAdrsPrefix(prfAdrs, layer, treeAddress)
    prfAdrs(9) = AdrsSlWotsTwPrf
    putBe32(prfAdrs, 10, keypairIndex)
    putBe32(prfAdrs, 18, 0)

    setAdrsPrefix(hashAdrs, layer, treeAddress)
    hashAdrs(9) = AdrsSlWotsTwHash
    putBe32(hashAdrs, 10, keypairIndex)

    var chainIdx = 0
    while (chainIdx < WotsTwChainCount) {
      val off = chainIdx * N
      putBe32(prfAdrs, 14, chainIdx)
      eng.tweakF(prfAdrs, skSeed, 0, pkBuf, off)

      putBe32(hashAdrs, 14, chainIdx)
      var step = 0
      while (step < W - 1) {
        putBe32(hashAdrs, 18, step)
        eng.tweakF(hashAdrs, pkBuf, off, pkBuf, off)
        step += 1
      }
      chainIdx += 1
    }

    setAdrsPrefix(hashAdrs, layer, treeAddress)
    hashAdrs(9) = AdrsSlWotsTwPk
    putBe32(hashAdrs, 10, keypairIndex)
    putBe32(hashAdrs, 14, 0)
    putBe32(hashAdrs, 18, 0)
    eng.tweakTl(hashAdrs, pkBuf, 0, WotsTwChainsSize, out, outOff)
  }

  private def wotsTwSignInto(
      scratch: Scratch,
      msg16: Array[Byte],
      skSeed: Array[Byte],
      layer: Int,
      treeAddress: Long,
      keypairIndex: Int,
      out: Array[Byte],
      outOff: Int
  ): Unit = {
    wotsTwMessageToIndexes(msg16, 0, scratch.wotsTwDigits)
    val eng      = scratch.engine
    val prfAdrs  = scratch.adrsAlt
    val hashAdrs = scratch.adrs
    val digits   = scratch.wotsTwDigits

    setAdrsPrefix(prfAdrs, layer, treeAddress)
    prfAdrs(9) = AdrsSlWotsTwPrf
    putBe32(prfAdrs, 10, keypairIndex)
    putBe32(prfAdrs, 18, 0)

    setAdrsPrefix(hashAdrs, layer, treeAddress)
    hashAdrs(9) = AdrsSlWotsTwHash
    putBe32(hashAdrs, 10, keypairIndex)

    var chainIdx = 0
    while (chainIdx < WotsTwChainCount) {
      val off = outOff + chainIdx * N
      putBe32(prfAdrs, 14, chainIdx)
      eng.tweakF(prfAdrs, skSeed, 0, out, off)

      putBe32(hashAdrs, 14, chainIdx)
      val stop = digits(chainIdx)
      var step = 0
      while (step < stop) {
        putBe32(hashAdrs, 18, step)
        eng.tweakF(hashAdrs, out, off, out, off)
        step += 1
      }
      chainIdx += 1
    }
  }

  private def wotsTwPubkeyFromSigInto(
      scratch: Scratch,
      sig: Array[Byte],
      sigOff: Int,
      msg16: Array[Byte],
      layer: Int,
      treeAddress: Long,
      keypairIndex: Int,
      out: Array[Byte],
      outOff: Int
  ): Unit = {
    wotsTwMessageToIndexes(msg16, 0, scratch.wotsTwDigits)
    val eng      = scratch.engine
    val hashAdrs = scratch.adrs
    val pkBuf    = scratch.wotsPkBuf
    val digits   = scratch.wotsTwDigits

    setAdrsPrefix(hashAdrs, layer, treeAddress)
    hashAdrs(9) = AdrsSlWotsTwHash
    putBe32(hashAdrs, 10, keypairIndex)

    var chainIdx = 0
    while (chainIdx < WotsTwChainCount) {
      val off = chainIdx * N
      System.arraycopy(sig, sigOff + off, pkBuf, off, N)
      putBe32(hashAdrs, 14, chainIdx)
      var step = digits(chainIdx)
      while (step < W - 1) {
        putBe32(hashAdrs, 18, step)
        eng.tweakF(hashAdrs, pkBuf, off, pkBuf, off)
        step += 1
      }
      chainIdx += 1
    }

    setAdrsPrefix(hashAdrs, layer, treeAddress)
    hashAdrs(9) = AdrsSlWotsTwPk
    putBe32(hashAdrs, 10, keypairIndex)
    putBe32(hashAdrs, 14, 0)
    putBe32(hashAdrs, 18, 0)
    eng.tweakTl(hashAdrs, pkBuf, 0, WotsTwChainsSize, out, outOff)
  }

  private def xmssNode(
      scratch: Scratch,
      skSeed: Array[Byte],
      nodeIndex: Int,
      nodeHeight: Int,
      layer: Int,
      treeAddress: Long,
      out: Array[Byte],
      outOff: Int
  ): Unit = {
    if (nodeHeight == 0) {
      wotsTwPubkeyGen(scratch, skSeed, layer, treeAddress, nodeIndex, out, outOff)
      return
    }
    val left  = new Array[Byte](N)
    val right = new Array[Byte](N)
    val lIdx  = nodeIndex << 1
    val cH    = nodeHeight - 1
    xmssNode(scratch, skSeed, lIdx, cH, layer, treeAddress, left, 0)
    xmssNode(scratch, skSeed, lIdx + 1, cH, layer, treeAddress, right, 0)

    setAdrsPrefix(scratch.adrs, layer, treeAddress)
    scratch.adrs(9) = AdrsSlXmssTree
    putBe32(scratch.adrs, 10, 0)
    putBe32(scratch.adrs, 14, nodeHeight)
    putBe32(scratch.adrs, 18, nodeIndex)
    scratch.engine.tweakH(scratch.adrs, left, 0, right, 0, out, outOff)
  }

  private def xmssSignInto(
      scratch: Scratch,
      msg16: Array[Byte],
      skSeed: Array[Byte],
      keypairIndex: Int,
      layer: Int,
      treeAddress: Long,
      out: Array[Byte],
      outOff: Int
  ): Unit = {
    wotsTwSignInto(scratch, msg16, skSeed, layer, treeAddress, keypairIndex, out, outOff)
    var j       = 0
    var authOff = outOff + WotsTwChainsSize
    while (j < SphxXmssHeight) {
      val siblingIndex = (keypairIndex >>> j) ^ 1
      xmssNode(scratch, skSeed, siblingIndex, j, layer, treeAddress, out, authOff)
      authOff += N
      j += 1
    }
  }

  private def xmssPubkeyFromSigInto(
      scratch: Scratch,
      keypairIndex: Int,
      sig: Array[Byte],
      sigOff: Int,
      msg16: Array[Byte],
      layer: Int,
      treeAddress: Long,
      out: Array[Byte]
  ): Unit = {
    wotsTwPubkeyFromSigInto(scratch, sig, sigOff, msg16, layer, treeAddress, keypairIndex, out, 0)
    val eng  = scratch.engine
    val adrs = scratch.adrs
    setAdrsPrefix(adrs, layer, treeAddress)
    adrs(9) = AdrsSlXmssTree
    putBe32(adrs, 10, 0)

    var k       = 0
    var authOff = sigOff + WotsTwChainsSize
    while (k < SphxXmssHeight) {
      putBe32(adrs, 14, k + 1)
      putBe32(adrs, 18, keypairIndex >>> (k + 1))
      if (((keypairIndex >>> k) & 1) == 1) {
        eng.tweakH(adrs, sig, authOff, out, 0, out, 0)
      } else {
        eng.tweakH(adrs, out, 0, sig, authOff, out, 0)
      }
      authOff += N
      k += 1
    }
  }

  // FORS (stateless path)

  private def forsExtractIndices(digest: Array[Byte], digestOff: Int, outIndices: Array[Int]): Unit = {
    var j     = 0
    var bits  = 0
    var total = 0
    var out   = 0
    while (out < SphxForsCount) {
      while (bits < SphxForsHeight) {
        val b = if (j < ForsDigestSize) digest(digestOff + j) & 0xff else 0
        total = (total << 8) | b
        j += 1
        bits += 8
      }
      bits -= SphxForsHeight
      outIndices(out) = total >>> bits
      total &= (1 << bits) - 1
      out += 1
    }
  }

  private def forsSkGenInto(
      scratch: Scratch,
      skSeed: Array[Byte],
      layer: Int,
      treeAddress: Long,
      keypairIndex: Int,
      nodeIndex: Int,
      out: Array[Byte],
      outOff: Int
  ): Unit = {
    val adrs = scratch.adrs
    setAdrsPrefix(adrs, layer, treeAddress)
    adrs(9) = AdrsSlForsPrf
    putBe32(adrs, 10, keypairIndex)
    putBe32(adrs, 14, 0)
    putBe32(adrs, 18, nodeIndex)
    scratch.engine.tweakF(adrs, skSeed, 0, out, outOff)
  }

  private def forsNode(
      scratch: Scratch,
      skSeed: Array[Byte],
      nodeIndex: Int,
      nodeHeight: Int,
      layer: Int,
      treeAddress: Long,
      keypairIndex: Int,
      out: Array[Byte],
      outOff: Int
  ): Unit = {
    if (nodeHeight == 0) {
      val preimage = new Array[Byte](N)
      forsSkGenInto(scratch, skSeed, layer, treeAddress, keypairIndex, nodeIndex, preimage, 0)
      val adrs = scratch.adrs
      setAdrsPrefix(adrs, layer, treeAddress)
      adrs(9) = AdrsSlForsTree
      putBe32(adrs, 10, keypairIndex)
      putBe32(adrs, 14, 0)
      putBe32(adrs, 18, nodeIndex)
      scratch.engine.tweakF(adrs, preimage, 0, out, outOff)
      return
    }
    val left  = new Array[Byte](N)
    val right = new Array[Byte](N)
    val lIdx  = nodeIndex << 1
    val cH    = nodeHeight - 1
    forsNode(scratch, skSeed, lIdx, cH, layer, treeAddress, keypairIndex, left, 0)
    forsNode(scratch, skSeed, lIdx + 1, cH, layer, treeAddress, keypairIndex, right, 0)

    val adrs = scratch.adrs
    setAdrsPrefix(adrs, layer, treeAddress)
    adrs(9) = AdrsSlForsTree
    putBe32(adrs, 10, keypairIndex)
    putBe32(adrs, 14, nodeHeight)
    putBe32(adrs, 18, nodeIndex)
    scratch.engine.tweakH(adrs, left, 0, right, 0, out, outOff)
  }

  private def forsSignInto(
      scratch: Scratch,
      digest: Array[Byte],
      skSeed: Array[Byte],
      layer: Int,
      treeAddress: Long,
      keypairIndex: Int,
      out: Array[Byte],
      outOff: Int
  ): Unit = {
    forsExtractIndices(digest, 0, scratch.forsIndices)
    val indices = scratch.forsIndices
    var pos     = outOff
    var i       = 0
    while (i < SphxForsCount) {
      val treeIdx = (i << SphxForsHeight) + indices(i)
      forsSkGenInto(scratch, skSeed, layer, treeAddress, keypairIndex, treeIdx, out, pos)
      pos += N
      var j = 0
      while (j < SphxForsHeight) {
        val sibIdx = (treeIdx >>> j) ^ 1
        forsNode(scratch, skSeed, sibIdx, j, layer, treeAddress, keypairIndex, out, pos)
        pos += N
        j += 1
      }
      i += 1
    }
  }

  private def forsPubkeyFromSigInto(
      scratch: Scratch,
      sig: Array[Byte],
      sigOff: Int,
      digest: Array[Byte],
      layer: Int,
      treeAddress: Long,
      keypairIndex: Int,
      out: Array[Byte]
  ): Unit = {
    forsExtractIndices(digest, 0, scratch.forsIndices)
    val indices   = scratch.forsIndices
    val eng       = scratch.engine
    val adrs      = scratch.adrs
    val roots     = scratch.forsRoots
    val node      = scratch.node
    val treeSpan  = 1 << SphxForsHeight
    val stride    = N * (SphxForsHeight + 1)

    setAdrsPrefix(adrs, layer, treeAddress)
    adrs(9) = AdrsSlForsTree
    putBe32(adrs, 10, keypairIndex)

    var i = 0
    while (i < SphxForsCount) {
      val off     = sigOff + i * stride
      val treeIdx = i * treeSpan + indices(i)
      putBe32(adrs, 14, 0)
      putBe32(adrs, 18, treeIdx)
      eng.tweakF(adrs, sig, off, node, 0)

      var j      = 0
      var sibOff = off + N
      while (j < SphxForsHeight) {
        putBe32(adrs, 14, j + 1)
        putBe32(adrs, 18, treeIdx >>> (j + 1))
        if (((treeIdx >>> j) & 1) == 1) {
          eng.tweakH(adrs, sig, sibOff, node, 0, node, 0)
        } else {
          eng.tweakH(adrs, node, 0, sig, sibOff, node, 0)
        }
        sibOff += N
        j += 1
      }
      System.arraycopy(node, 0, roots, i * N, N)
      i += 1
    }

    adrs(9) = AdrsSlForsRoots
    putBe32(adrs, 10, keypairIndex)
    putBe32(adrs, 14, 0)
    putBe32(adrs, 18, 0)
    eng.tweakTl(adrs, roots, 0, SphxForsCount * N, out, 0)
  }

  private def slhDsaSignInto(
      scratch: Scratch,
      skSeed: Array[Byte],
      skPrf: Array[Byte],
      pkSeed: Array[Byte],
      slRoot: Array[Byte],
      sfRoot: Array[Byte],
      msg: Array[Byte],
      ctx: Array[Byte],
      optRandOpt: Option[Array[Byte]],
      out: Array[Byte],
      outOff: Int
  ): Unit = {
    val optRand = optRandOpt.getOrElse(pkSeed)
    val rOut    = new Array[Byte](N)
    prfMsgSl(scratch, skPrf, optRand, sfRoot, ctx, msg, rOut)
    System.arraycopy(rOut, 0, out, outOff, N)

    hMsgSl(scratch, out, outOff, pkSeed, 0, slRoot, 0, sfRoot, 0, ctx, msg, scratch.hmsg32)
    val digest    = scratch.hmsg32
    val treeIndex = getBeLong(digest, ForsDigestSize, SphxDigestTreeIndexSize) & ((1L << SphxTreeIndexBits) - 1L)
    val leafIndex = getBeInt(digest, ForsDigestSize + SphxDigestTreeIndexSize, SphxDigestLeafIndexSize) & ((1 << SphxXmssHeight) - 1)

    val forsOff = outOff + N
    forsSignInto(scratch, digest, skSeed, 0, treeIndex, leafIndex, out, forsOff)
    forsPubkeyFromSigInto(scratch, out, forsOff, digest, 0, treeIndex, leafIndex, scratch.node)

    val htMsg   = new Array[Byte](N)
    System.arraycopy(scratch.node, 0, htMsg, 0, N)
    var pos     = forsOff + ForsSigSize
    var curTree = treeIndex
    var curLeaf = leafIndex
    var layer   = 0
    while (layer < SphxLayerCount) {
      xmssSignInto(scratch, htMsg, skSeed, curLeaf, layer, curTree, out, pos)
      xmssPubkeyFromSigInto(scratch, curLeaf, out, pos, htMsg, layer, curTree, htMsg)
      curLeaf = (curTree & ((1L << SphxXmssHeight) - 1L)).toInt
      curTree = curTree >>> SphxXmssHeight
      pos += SphxXmssSigSize
      layer += 1
    }
  }
}

/**
  * Ergo `ErgoTree v4` sizing, Mainnet `1in/2out` node cost, and block throughput model comparing
  * `SHRINCS-SHA256` against Layer 2 `0xBA` `SLH-DSA-SHA2-128s`.
  */
object ShrincsErgoV4CostModel {

  // Mainnet consensus constants
  final val MainnetMaxBlockSize: Long       = 1_271_009L
  final val MainnetMaxBlockCost: Long       = 8_001_091L
  final val MainnetTxInitCost: Long         = 10_000L
  final val MainnetPerInputCost: Long       = 2_407L
  final val MainnetPerOutputCost: Long      = 298L
  final val MainnetTokenAccessCost: Long    = 100L
  final val StorageFeePerByte: Long         = 1_250_000L // nanoERG per byte per 4 years
  final val JitToBlockScale: Long           = 10L

  // Exact 1in/2out fixed node charges
  final val Fixed1In2OutTokenFreeCost: Long =
    MainnetTxInitCost + MainnetPerInputCost + 2L * MainnetPerOutputCost // 13,003
  final val Fixed1In2OutOneNftCost: Long =
    Fixed1In2OutTokenFreeCost + 4L * MainnetTokenAccessCost             // 13,403

  // Output-binding ErgoTree v4 custody script sizing & wrapper cost (vs Layer 2 0xBA)
  final val SlhDsaPkBytes: Int                    = 32
  final val ShrincsPkBytes: Int                   = 48
  final val PkBytesDelta: Int                     = ShrincsPkBytes - SlhDsaPkBytes // +16 B
  final val SlhDsaOutputBindingErgoTreeBytes: Int = 104
  final val ShrincsOutputBindingErgoTreeBytes: Int = SlhDsaOutputBindingErgoTreeBytes + PkBytesDelta // 120 B
  final val SlhDsaRestingBoxBytes: Int            = 144
  final val ShrincsRestingBoxBytes: Int           = SlhDsaRestingBoxBytes + PkBytesDelta // 160 B
  final val OutputBindingWrapperBlockCost: Long   = 33L // 5,033 - 5,000 on 104 B custody fixture

  // 1in/2out wire overhead (excluding signature bytes): 250 B baseline for 104 B tree, +16 B for 120 B tree
  final val SlhDsaBase1In2OutTxOverheadBytes: Int  = 250
  final val ShrincsBase1In2OutTxOverheadBytes: Int = SlhDsaBase1In2OutTxOverheadBytes + PkBytesDelta // 266

  // Worst-case post-midstate compression ceilings (32-byte message, empty ctx, excluding +1 cold-key init):
  //   - SLH-DSA-SHA2-128s: 4 (H_msg inner+outer) + 182 (FORS: 14*1+168*1) + 4 (T_14) + 7*(510+10+9) = 3,893
  //     (note: DRAFT-EIP-LAYER2-NATIVE-HASH-OPCODES.md Section 4.1 reports 3,892 fixed message-independent
  //     compressions including +1 initPkSeed and excluding the 2-block inner H_msg; 3,893 + 1 init = 3,894).
  //   - SHRINCS stateless (msg_len + ctx_len <= 53): 2,792 (+1 init = 2,793).
  //   - SHRINCS stateful (msg_len + ctx_len <= 44): 509 (+1 init = 510).
  final val SlhDsaWorstCaseCompressions: Int           = 3893
  final val ShrincsStatelessWorstCaseCompressions: Int = 2792
  final val ShrincsStatefulWorstCaseCompressions: Int  = 509

  // Opcode JIT and block cost schedules (blockCost = jitCost / 10).
  // Exact proportional scaling from 50,000 JIT by 2,792 / 3,893 is 35,859.23 JIT (stateless)
  // and by 509 / 3,893 is 6,537.37 JIT (stateful). Both provisional constants round UP conservatively
  // to 36,000 JIT (3,600 block units) and 7,500 JIT (750 block units) so neither tier under-charges.
  final val SlhDsaBaseJitCost: Int               = 50_000
  final val SlhDsaBaseBlockCost: Long            = SlhDsaBaseJitCost / JitToBlockScale // 5,000
  final val OptionASymmetricBaseJitCost: Int     = 36_000 // rounded up from 50,000 * 2,792 / 3,893 = 35,859
  final val OptionASymmetricBaseBlockCost: Long  = OptionASymmetricBaseJitCost / JitToBlockScale // 3,600
  final val OptionBStatefulBaseJitCost: Int      = 7_500  // stateful <= 509 comps (rounded up from 6,537)
  final val OptionBStatefulBaseBlockCost: Long   = OptionBStatefulBaseJitCost / JitToBlockScale // 750
  final val OptionBStatelessBaseJitCost: Int     = 36_000 // stateless <= 2,792 comps (rounded up from 35,859)
  final val OptionBStatelessBaseBlockCost: Long  = OptionBStatelessBaseJitCost / JitToBlockScale // 3,600

  // Reference signature byte lengths
  final val SigBytesUxmssCtr0: Int       = 548
  final val SigBytesUxmssCtr1: Int       = 564
  final val SigBytesBxmss10: Int         = 693
  final val SigBytesUxmssMax: Int        = 4619
  final val SigBytesShrincsStateless: Int = 5777
  final val SigBytesSlhDsa128s: Int      = 7856

  sealed trait CostSchedule {
    def label: String
  }
  case object OptionASymmetric extends CostSchedule {
    override val label: String = "Option A (Symmetric 36k JIT)"
  }
  case object OptionBTwoTier extends CostSchedule {
    override val label: String = "Option B (Two-Tier 7.5k/36k JIT)"
  }
  case object SlhDsa0xBaReference extends CostSchedule {
    override val label: String = "Layer 2 0xBA (50k JIT)"
  }

  final case class ProfileProjection(
      profile: String,
      schedule: CostSchedule,
      isStateless: Boolean,
      pkBytes: Int,
      ergoTreeBytes: Int,
      restingBoxBytes: Int,
      fourYearRentNanoErg: Long,
      sigBytes: Int,
      txWireBytes: Int,
      opcodeJitCost: Int,
      opcodeBlockCost: Long,
      scriptBlockCost: Long,
      tokenFree1In2OutCost: Long,
      oneNft1In2OutCost: Long,
      sizeLimitedTxsPerBlock: Long,
      costLimitedTxsPerBlockTokenFree: Long,
      costLimitedTxsPerBlockOneNft: Long,
      effectiveTxsPerBlockTokenFree: Long,
      effectiveTxsPerBlockOneNft: Long,
      bottleneckTokenFree: String,
      bottleneckOneNft: String
  )

  /** Proportional worst-case JIT cost scaled from Layer 2 `50,000` JIT by `2,792 / 3,893` (`35,859.23`, rounded up to `36,000`). */
  def proportionalWorstCaseJitCostExact: Double =
    SlhDsaBaseJitCost.toDouble * ShrincsStatelessWorstCaseCompressions.toDouble / SlhDsaWorstCaseCompressions.toDouble

  def projectProfile(
      profile: String,
      schedule: CostSchedule,
      isStateless: Boolean,
      sigBytes: Int
  ): ProfileProjection = {
    val isSlh = schedule == SlhDsa0xBaReference
    val pkBytes = if (isSlh) SlhDsaPkBytes else ShrincsPkBytes
    val treeBytes = if (isSlh) SlhDsaOutputBindingErgoTreeBytes else ShrincsOutputBindingErgoTreeBytes
    val boxBytes = if (isSlh) SlhDsaRestingBoxBytes else ShrincsRestingBoxBytes
    val baseWire = if (isSlh) SlhDsaBase1In2OutTxOverheadBytes else ShrincsBase1In2OutTxOverheadBytes
    val txWire = baseWire + sigBytes

    val opcodeJit = schedule match {
      case SlhDsa0xBaReference => SlhDsaBaseJitCost
      case OptionASymmetric    => OptionASymmetricBaseJitCost
      case OptionBTwoTier      => if (isStateless) OptionBStatelessBaseJitCost else OptionBStatefulBaseJitCost
    }
    val opcodeBlock = opcodeJit.toLong / JitToBlockScale
    val scriptBlock = opcodeBlock + OutputBindingWrapperBlockCost
    val tfCost      = Fixed1In2OutTokenFreeCost + scriptBlock
    val nftCost     = Fixed1In2OutOneNftCost + scriptBlock

    val sizeCap = MainnetMaxBlockSize / txWire.toLong
    val tfCap   = MainnetMaxBlockCost / tfCost
    val nftCap  = MainnetMaxBlockCost / nftCost
    val effTf   = math.min(sizeCap, tfCap)
    val effNft  = math.min(sizeCap, nftCap)

    ProfileProjection(
      profile = profile,
      schedule = schedule,
      isStateless = isStateless,
      pkBytes = pkBytes,
      ergoTreeBytes = treeBytes,
      restingBoxBytes = boxBytes,
      fourYearRentNanoErg = boxBytes.toLong * StorageFeePerByte,
      sigBytes = sigBytes,
      txWireBytes = txWire,
      opcodeJitCost = opcodeJit,
      opcodeBlockCost = opcodeBlock,
      scriptBlockCost = scriptBlock,
      tokenFree1In2OutCost = tfCost,
      oneNft1In2OutCost = nftCost,
      sizeLimitedTxsPerBlock = sizeCap,
      costLimitedTxsPerBlockTokenFree = tfCap,
      costLimitedTxsPerBlockOneNft = nftCap,
      effectiveTxsPerBlockTokenFree = effTf,
      effectiveTxsPerBlockOneNft = effNft,
      bottleneckTokenFree = if (sizeCap <= tfCap) "size" else "cost",
      bottleneckOneNft = if (sizeCap <= nftCap) "size" else "cost"
    )
  }

  /** Standard 5 SHRINCS profiles under a given cost schedule (`OptionASymmetric` or `OptionBTwoTier`). */
  def shrincsProfiles(schedule: CostSchedule): Seq[ProfileProjection] = {
    require(schedule != SlhDsa0xBaReference, "Use slhDsaReferenceProfile for Layer 2 0xBA")
    Seq(
      projectProfile("UXMSS ctr=0 (548 B)", schedule, isStateless = false, SigBytesUxmssCtr0),
      projectProfile("UXMSS ctr=1 (564 B)", schedule, isStateless = false, SigBytesUxmssCtr1),
      projectProfile("BXMSS-10 (693 B)", schedule, isStateless = false, SigBytesBxmss10),
      projectProfile("UXMSS max (4,619 B)", schedule, isStateless = false, SigBytesUxmssMax),
      projectProfile("SHRINCS stateless (5,777 B)", schedule, isStateless = true, SigBytesShrincsStateless)
    )
  }

  /** Layer 2 `0xBA` `SLH-DSA-SHA2-128s` reference projection (`7,856 B`). */
  def slhDsaReferenceProfile: ProfileProjection =
    projectProfile("SLH-DSA-SHA2-128s (7,856 B)", SlhDsa0xBaReference, isStateless = true, SigBytesSlhDsa128s)

  /** Full comparison table: Option A (5 SHRINCS profiles), Option B (5 SHRINCS profiles), plus Layer 2 0xBA. */
  def fullComparisonTable: Seq[ProfileProjection] =
    shrincsProfiles(OptionASymmetric) ++ shrincsProfiles(OptionBTwoTier) :+ slhDsaReferenceProfile
}
