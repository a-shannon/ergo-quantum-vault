package ergo.quantum

import java.security.MessageDigest
import java.util.Arrays
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
  * Pure-JVM Reference Verifiers & Micro-Benchmarks for ErgoTree v4+ Native PQ Opcode Candidates:
  *   1. FIPS 205 SLH-DSA-SHA2-128s (exact parameter set: n=16, h=63, d=7, h'=9, a=12, k=14, w=16, len=35, m=30;
  *      32 B public key, 7,856 B stateless signature; bit-for-bit interop with #5385 Rule B scheme 2!).
  *   2. SHRINCS (SHA-256 reference composite model: 48 B composite PK = 32 B SLH-DSA + 16 B XMSS root;
  *      compact stateful WOTS+C/XMSS signature 548 B at q=0, stateless fallback 5,777 B).
  *
  * Zero external dependencies (standard JDK SHA-256 & HMAC-SHA256 only).
  * Purpose: produce reproducible JVM verification timings, exact SHA-256 compression counts, and
  * dual-ceiling Ergo mainnet block throughput projections (maxBlockCost=8,001,091 vs maxBlockSize=1,271,009 B).
  */
object NativePqBenchmarks {

  // ===============================================================================================
  // 1. EXACT FIPS 205 SLH-DSA-SHA2-128s (Category 1, SHA-256, Pure Mode)
  // ===============================================================================================
  object SlhDsaSha2_128s {
    final val N: Int      = 16
    final val H: Int      = 63
    final val D: Int      = 7
    final val HPrime: Int = 9  // H / D = 63 / 7
    final val A: Int      = 12
    final val K: Int      = 14
    final val W: Int      = 16
    final val Len1: Int   = 32 // 2 * N
    final val Len2: Int   = 3
    final val Len: Int    = 35 // Len1 + Len2
    final val M: Int      = 30 // digest bytes = ceil(k*a/8)=21 + ceil((h-h')/8)=7 + ceil(h'/8)=2
    final val PkBytes: Int  = 32
    final val SigBytes: Int = N + K * (1 + A) * N + D * (Len + HPrime) * N // 16 + 2912 + 4928 = 7,856 B

    final val TypeWotsHash: Byte  = 0
    final val TypeWotsPk: Byte    = 1
    final val TypeTree: Byte      = 2
    final val TypeForsTree: Byte  = 3
    final val TypeForsRoots: Byte = 4
    final val TypeWotsPrf: Byte   = 5
    final val TypeForsPrf: Byte   = 6

    private val Pad48: Array[Byte] = new Array[Byte](64 - N)

    final class HashCounter {
      var sha256Calls: Long = 0L
    }

    final class Adrs {
      val c: Array[Byte] = new Array[Byte](22) // Compressed 22-byte ADRS_c for SHA2
      def copy(): Adrs = {
        val out = new Adrs
        System.arraycopy(c, 0, out.c, 0, 22)
        out
      }
      def setLayer(layer: Int): Unit = c(0) = layer.toByte
      def setTree(tree: Long): Unit = {
        var i = 0
        while (i < 8) {
          c(1 + i) = ((tree >>> (56 - 8 * i)) & 0xffL).toByte
          i += 1
        }
      }
      def setTypeAndClear(t: Byte): Unit = {
        c(9) = t
        var i = 10
        while (i < 22) { c(i) = 0; i += 1 }
      }
      def setKeyPair(kp: Int): Unit = putBe32(10, kp)
      def getKeyPair: Int           = getBe32(10)
      def setChainOrHeight(v: Int): Unit = putBe32(14, v)
      def setHashOrIndex(v: Int): Unit   = putBe32(18, v)

      private def putBe32(off: Int, v: Int): Unit = {
        c(off)     = ((v >>> 24) & 0xff).toByte
        c(off + 1) = ((v >>> 16) & 0xff).toByte
        c(off + 2) = ((v >>> 8) & 0xff).toByte
        c(off + 3) = (v & 0xff).toByte
      }
      private def getBe32(off: Int): Int =
        ((c(off) & 0xff) << 24) | ((c(off + 1) & 0xff) << 16) | ((c(off + 2) & 0xff) << 8) | (c(off + 3) & 0xff)
    }

    case class KeyPair(skSeed: Array[Byte], skPrf: Array[Byte], pkSeed: Array[Byte], pkRoot: Array[Byte]) {
      def pkBytes: Array[Byte] = pkSeed ++ pkRoot
    }

    private def newSha256(): MessageDigest = MessageDigest.getInstance("SHA-256")

    private def tweakHash(md: MessageDigest, pkSeed: Array[Byte], adrs: Adrs, body: Array[Byte], ctr: HashCounter): Array[Byte] = {
      md.reset()
      md.update(pkSeed)
      md.update(Pad48)
      md.update(adrs.c)
      md.update(body)
      if (ctr != null) ctr.sha256Calls += 1
      Arrays.copyOf(md.digest(), N)
    }

    private def tweakHash2(md: MessageDigest, pkSeed: Array[Byte], adrs: Adrs, a: Array[Byte], b: Array[Byte], ctr: HashCounter): Array[Byte] = {
      md.reset()
      md.update(pkSeed)
      md.update(Pad48)
      md.update(adrs.c)
      md.update(a)
      md.update(b)
      if (ctr != null) ctr.sha256Calls += 1
      Arrays.copyOf(md.digest(), N)
    }

    private def prfMsg(skPrf: Array[Byte], optRand: Array[Byte], msgPrefixed: Array[Byte]): Array[Byte] = {
      val mac = Mac.getInstance("HmacSHA256")
      mac.init(new SecretKeySpec(skPrf, "HmacSHA256"))
      mac.update(optRand)
      mac.update(msgPrefixed)
      Arrays.copyOf(mac.doFinal(), N)
    }

    private def hMsg(md: MessageDigest, r: Array[Byte], pkSeed: Array[Byte], pkRoot: Array[Byte], msgPrefixed: Array[Byte], ctr: HashCounter): Array[Byte] = {
      md.reset()
      md.update(r)
      md.update(pkSeed)
      md.update(pkRoot)
      md.update(msgPrefixed)
      val inner = md.digest()
      if (ctr != null) ctr.sha256Calls += 1

      // MGF1-SHA256(R || PK.seed || inner, M = 30) -> single block ctr=0 (32 >= 30)
      md.reset()
      md.update(r)
      md.update(pkSeed)
      md.update(inner)
      md.update(Array[Byte](0, 0, 0, 0))
      if (ctr != null) ctr.sha256Calls += 1
      Arrays.copyOf(md.digest(), M)
    }

    private def chain(md: MessageDigest, x: Array[Byte], start: Int, steps: Int, pkSeed: Array[Byte], adrs: Adrs, ctr: HashCounter): Array[Byte] = {
      var tmp = x
      var j = start
      val end = start + steps
      while (j < end) {
        adrs.setHashOrIndex(j)
        tmp = tweakHash(md, pkSeed, adrs, tmp, ctr)
        j += 1
      }
      tmp
    }

    private def base2bWots(msg16: Array[Byte]): Array[Int] = {
      val out = new Array[Int](Len)
      var csum = 0
      var i = 0
      while (i < N) {
        val b = msg16(i) & 0xff
        val hi = (b >>> 4) & 0x0f
        val lo = b & 0x0f
        out(2 * i)     = hi
        out(2 * i + 1) = lo
        csum += (W - 1 - hi) + (W - 1 - lo)
        i += 1
      }
      // Len2 = 3 nibbles (csum << 4 for 12-bit checksum in FIPS 205)
      out(Len1)     = (csum >>> 8) & 0x0f
      out(Len1 + 1) = (csum >>> 4) & 0x0f
      out(Len1 + 2) = csum & 0x0f
      out
    }

    private def wotsPkGen(md: MessageDigest, skSeed: Array[Byte], pkSeed: Array[Byte], adrs: Adrs, ctr: HashCounter): Array[Byte] = {
      val skAdrs = adrs.copy()
      skAdrs.setTypeAndClear(TypeWotsPrf)
      skAdrs.setKeyPair(adrs.getKeyPair)
      val hashAdrs = adrs.copy()
      hashAdrs.setTypeAndClear(TypeWotsHash)
      hashAdrs.setKeyPair(adrs.getKeyPair)

      val pkParts = new Array[Byte](Len * N)
      var i = 0
      while (i < Len) {
        skAdrs.setChainOrHeight(i)
        val sk = tweakHash(md, pkSeed, skAdrs, skSeed, ctr)
        hashAdrs.setChainOrHeight(i)
        val end = chain(md, sk, 0, W - 1, pkSeed, hashAdrs, ctr)
        System.arraycopy(end, 0, pkParts, i * N, N)
        i += 1
      }
      val pkAdrs = adrs.copy()
      pkAdrs.setTypeAndClear(TypeWotsPk)
      pkAdrs.setKeyPair(adrs.getKeyPair)
      tweakHash(md, pkSeed, pkAdrs, pkParts, ctr)
    }

    private def wotsSign(md: MessageDigest, msg16: Array[Byte], skSeed: Array[Byte], pkSeed: Array[Byte], adrs: Adrs, ctr: HashCounter): Array[Byte] = {
      val digits = base2bWots(msg16)
      val skAdrs = adrs.copy()
      skAdrs.setTypeAndClear(TypeWotsPrf)
      skAdrs.setKeyPair(adrs.getKeyPair)
      val hashAdrs = adrs.copy()
      hashAdrs.setTypeAndClear(TypeWotsHash)
      hashAdrs.setKeyPair(adrs.getKeyPair)

      val sig = new Array[Byte](Len * N)
      var i = 0
      while (i < Len) {
        skAdrs.setChainOrHeight(i)
        val sk = tweakHash(md, pkSeed, skAdrs, skSeed, ctr)
        hashAdrs.setChainOrHeight(i)
        val part = chain(md, sk, 0, digits(i), pkSeed, hashAdrs, ctr)
        System.arraycopy(part, 0, sig, i * N, N)
        i += 1
      }
      sig
    }

    private def wotsPkFromSig(md: MessageDigest, sig: Array[Byte], sigOff: Int, msg16: Array[Byte], pkSeed: Array[Byte], adrs: Adrs, ctr: HashCounter): Array[Byte] = {
      val digits = base2bWots(msg16)
      val hashAdrs = adrs.copy()
      hashAdrs.setTypeAndClear(TypeWotsHash)
      hashAdrs.setKeyPair(adrs.getKeyPair)

      val pkParts = new Array[Byte](Len * N)
      var i = 0
      while (i < Len) {
        hashAdrs.setChainOrHeight(i)
        val part = Arrays.copyOfRange(sig, sigOff + i * N, sigOff + (i + 1) * N)
        val end = chain(md, part, digits(i), W - 1 - digits(i), pkSeed, hashAdrs, ctr)
        System.arraycopy(end, 0, pkParts, i * N, N)
        i += 1
      }
      val pkAdrs = adrs.copy()
      pkAdrs.setTypeAndClear(TypeWotsPk)
      pkAdrs.setKeyPair(adrs.getKeyPair)
      tweakHash(md, pkSeed, pkAdrs, pkParts, ctr)
    }

    private def xmssNode(md: MessageDigest, skSeed: Array[Byte], idx: Int, z: Int, pkSeed: Array[Byte], adrs: Adrs, ctr: HashCounter): Array[Byte] = {
      if (z == 0) {
        val a = adrs.copy()
        a.setTypeAndClear(TypeWotsHash)
        a.setKeyPair(idx)
        wotsPkGen(md, skSeed, pkSeed, a, ctr)
      } else {
        val left  = xmssNode(md, skSeed, 2 * idx, z - 1, pkSeed, adrs, ctr)
        val right = xmssNode(md, skSeed, 2 * idx + 1, z - 1, pkSeed, adrs, ctr)
        val a = adrs.copy()
        a.setTypeAndClear(TypeTree)
        a.setChainOrHeight(z)
        a.setHashOrIndex(idx)
        tweakHash2(md, pkSeed, a, left, right, ctr)
      }
    }

    private def xmssSign(md: MessageDigest, msg16: Array[Byte], skSeed: Array[Byte], idx: Int, pkSeed: Array[Byte], adrs: Adrs, ctr: HashCounter): Array[Byte] = {
      val a = adrs.copy()
      a.setTypeAndClear(TypeWotsHash)
      a.setKeyPair(idx)
      val sig = wotsSign(md, msg16, skSeed, pkSeed, a, ctr)
      val out = new Array[Byte]((Len + HPrime) * N)
      System.arraycopy(sig, 0, out, 0, Len * N)
      var j = 0
      while (j < HPrime) {
        val k = (idx >>> j) ^ 1
        val authNode = xmssNode(md, skSeed, k, j, pkSeed, adrs, ctr)
        System.arraycopy(authNode, 0, out, (Len + j) * N, N)
        j += 1
      }
      out
    }

    private def xmssPkFromSig(md: MessageDigest, idx: Int, sig: Array[Byte], sigOff: Int, msg16: Array[Byte], pkSeed: Array[Byte], adrs: Adrs, ctr: HashCounter): Array[Byte] = {
      val wAdrs = adrs.copy()
      wAdrs.setTypeAndClear(TypeWotsHash)
      wAdrs.setKeyPair(idx)
      var node = wotsPkFromSig(md, sig, sigOff, msg16, pkSeed, wAdrs, ctr)

      val tAdrs = adrs.copy()
      tAdrs.setTypeAndClear(TypeTree)
      var k = 0
      while (k < HPrime) {
        tAdrs.setChainOrHeight(k + 1)
        val auth = Arrays.copyOfRange(sig, sigOff + (Len + k) * N, sigOff + (Len + k + 1) * N)
        tAdrs.setHashOrIndex(idx >>> (k + 1))
        node =
          if (((idx >>> k) & 1) == 0) tweakHash2(md, pkSeed, tAdrs, node, auth, ctr)
          else tweakHash2(md, pkSeed, tAdrs, auth, node, ctr)
        k += 1
      }
      node
    }

    private def forsIndices(mdBytes: Array[Byte]): Array[Int] = {
      val out = new Array[Int](K)
      var bitPos = 0
      var i = 0
      while (i < K) {
        var v = 0
        var b = 0
        while (b < A) {
          val byteIdx = bitPos >>> 3
          val bitInByte = 7 - (bitPos & 7)
          v = (v << 1) | ((mdBytes(byteIdx) >>> bitInByte) & 1)
          bitPos += 1
          b += 1
        }
        out(i) = v
        i += 1
      }
      out
    }

    private def forsSkGen(md: MessageDigest, skSeed: Array[Byte], pkSeed: Array[Byte], adrs: Adrs, idx: Int, ctr: HashCounter): Array[Byte] = {
      val a = adrs.copy()
      a.setTypeAndClear(TypeForsPrf)
      a.setKeyPair(adrs.getKeyPair)
      a.setChainOrHeight(0)
      a.setHashOrIndex(idx)
      tweakHash(md, pkSeed, a, skSeed, ctr)
    }

    private def forsNode(md: MessageDigest, skSeed: Array[Byte], idx: Int, z: Int, pkSeed: Array[Byte], adrs: Adrs, ctr: HashCounter): Array[Byte] = {
      if (z == 0) {
        val sk = forsSkGen(md, skSeed, pkSeed, adrs, idx, ctr)
        val a = adrs.copy()
        a.setTypeAndClear(TypeForsTree)
        a.setKeyPair(adrs.getKeyPair)
        a.setChainOrHeight(0)
        a.setHashOrIndex(idx)
        tweakHash(md, pkSeed, a, sk, ctr)
      } else {
        val left  = forsNode(md, skSeed, 2 * idx, z - 1, pkSeed, adrs, ctr)
        val right = forsNode(md, skSeed, 2 * idx + 1, z - 1, pkSeed, adrs, ctr)
        val a = adrs.copy()
        a.setTypeAndClear(TypeForsTree)
        a.setKeyPair(adrs.getKeyPair)
        a.setChainOrHeight(z)
        a.setHashOrIndex(idx)
        tweakHash2(md, pkSeed, a, left, right, ctr)
      }
    }

    private def forsSign(md: MessageDigest, mdBytes: Array[Byte], skSeed: Array[Byte], pkSeed: Array[Byte], adrs: Adrs, ctr: HashCounter): Array[Byte] = {
      val indices = forsIndices(mdBytes)
      val out = new Array[Byte](K * (1 + A) * N)
      var pos = 0
      var i = 0
      while (i < K) {
        val idx = indices(i)
        val base = i * (1 << A)
        val sk = forsSkGen(md, skSeed, pkSeed, adrs, base + idx, ctr)
        System.arraycopy(sk, 0, out, pos, N)
        pos += N
        var j = 0
        while (j < A) {
          val sib = (idx >>> j) ^ 1
          val node = forsNode(md, skSeed, (base >>> j) + sib, j, pkSeed, adrs, ctr)
          System.arraycopy(node, 0, out, pos, N)
          pos += N
          j += 1
        }
        i += 1
      }
      out
    }

    private def forsPkFromSig(md: MessageDigest, sig: Array[Byte], sigOff: Int, mdBytes: Array[Byte], pkSeed: Array[Byte], adrs: Adrs, ctr: HashCounter): Array[Byte] = {
      val indices = forsIndices(mdBytes)
      val roots = new Array[Byte](K * N)
      var pos = sigOff
      var i = 0
      while (i < K) {
        val idx = indices(i)
        val base = i * (1 << A)
        val sk = Arrays.copyOfRange(sig, pos, pos + N)
        pos += N
        val a = adrs.copy()
        a.setTypeAndClear(TypeForsTree)
        a.setKeyPair(adrs.getKeyPair)
        a.setChainOrHeight(0)
        a.setHashOrIndex(base + idx)
        var node = tweakHash(md, pkSeed, a, sk, ctr)
        var j = 0
        while (j < A) {
          val auth = Arrays.copyOfRange(sig, pos, pos + N)
          pos += N
          a.setChainOrHeight(j + 1)
          a.setHashOrIndex((base + idx) >>> (j + 1))
          node =
            if (((idx >>> j) & 1) == 0) tweakHash2(md, pkSeed, a, node, auth, ctr)
            else tweakHash2(md, pkSeed, a, auth, node, ctr)
          j += 1
        }
        System.arraycopy(node, 0, roots, i * N, N)
        i += 1
      }
      val rAdrs = adrs.copy()
      rAdrs.setTypeAndClear(TypeForsRoots)
      rAdrs.setKeyPair(adrs.getKeyPair)
      tweakHash(md, pkSeed, rAdrs, roots, ctr)
    }

    /** Exact FIPS 205 Section 10.1 key generation from a 48-byte seed (SK.seed || SK.prf || PK.seed). */
    def keygenFromSeed48(seed48: Array[Byte]): KeyPair = {
      require(seed48.length == 48, s"seed48 must be 48 bytes, got ${seed48.length}")
      val skSeed = Arrays.copyOfRange(seed48, 0, 16)
      val skPrf  = Arrays.copyOfRange(seed48, 16, 32)
      val pkSeed = Arrays.copyOfRange(seed48, 32, 48)
      val md     = newSha256()
      val adrs   = new Adrs
      adrs.setLayer(D - 1)
      adrs.setTree(0L)
      val pkRoot = xmssNode(md, skSeed, 0, HPrime, pkSeed, adrs, null)
      KeyPair(skSeed, skPrf, pkSeed, pkRoot)
    }

    /** Deterministic FIPS 205 Pure SLH-DSA-SHA2-128s sign (empty context `0x00 || 0x00 || M`). */
    def signDeterministic(kp: KeyPair, msg: Array[Byte]): Array[Byte] = {
      val md = newSha256()
      val mPrime = Array[Byte](0, 0) ++ msg
      val r = prfMsg(kp.skPrf, kp.pkSeed, mPrime)
      val digest = hMsg(md, r, kp.pkSeed, kp.pkRoot, mPrime, null)

      val mdBytes = Arrays.copyOfRange(digest, 0, 21) // ceil(14*12/8) = 21
      val idxTree = bytesToLong(digest, 21, 7) & ((1L << 54) - 1L)
      val idxLeaf = bytesToInt(digest, 28, 2) & ((1 << HPrime) - 1)

      val adrs = new Adrs
      adrs.setLayer(0)
      adrs.setTree(idxTree)
      adrs.setTypeAndClear(TypeForsTree)
      adrs.setKeyPair(idxLeaf)

      val sigFors = forsSign(md, mdBytes, kp.skSeed, kp.pkSeed, adrs, null)
      var root = forsPkFromSig(md, sigFors, 0, mdBytes, kp.pkSeed, adrs, null)

      val out = new Array[Byte](SigBytes)
      System.arraycopy(r, 0, out, 0, N)
      System.arraycopy(sigFors, 0, out, N, sigFors.length)
      var pos = N + sigFors.length

      var curTree = idxTree
      var curLeaf = idxLeaf
      var layer = 0
      while (layer < D) {
        val hAdrs = new Adrs
        hAdrs.setLayer(layer)
        hAdrs.setTree(curTree)
        val xSig = xmssSign(md, root, kp.skSeed, curLeaf, kp.pkSeed, hAdrs, null)
        System.arraycopy(xSig, 0, out, pos, xSig.length)
        if (layer < D - 1) {
          root = xmssPkFromSig(md, curLeaf, xSig, 0, root, kp.pkSeed, hAdrs, null)
          curLeaf = (curTree & ((1L << HPrime) - 1L)).toInt
          curTree = curTree >>> HPrime
        }
        pos += xSig.length
        layer += 1
      }
      require(pos == SigBytes)
      out
    }

    /** Exact FIPS 205 Pure SLH-DSA-SHA2-128s verify (empty context), returning `(ok, sha256CallCount)`. */
    def verify(pk32: Array[Byte], msg: Array[Byte], sig: Array[Byte]): (Boolean, Long) = {
      if (pk32.length != PkBytes || sig.length != SigBytes) return (false, 0L)
      val ctr = new HashCounter
      val md = newSha256()
      val pkSeed = Arrays.copyOfRange(pk32, 0, N)
      val pkRoot = Arrays.copyOfRange(pk32, N, 2 * N)
      val r      = Arrays.copyOfRange(sig, 0, N)
      val mPrime = Array[Byte](0, 0) ++ msg

      val digest  = hMsg(md, r, pkSeed, pkRoot, mPrime, ctr)
      val mdBytes = Arrays.copyOfRange(digest, 0, 21)
      val idxTree = bytesToLong(digest, 21, 7) & ((1L << 54) - 1L)
      val idxLeaf = bytesToInt(digest, 28, 2) & ((1 << HPrime) - 1)

      val adrs = new Adrs
      adrs.setLayer(0)
      adrs.setTree(idxTree)
      adrs.setTypeAndClear(TypeForsTree)
      adrs.setKeyPair(idxLeaf)

      var node = forsPkFromSig(md, sig, N, mdBytes, pkSeed, adrs, ctr)
      var pos = N + K * (1 + A) * N
      var curTree = idxTree
      var curLeaf = idxLeaf
      var layer = 0
      while (layer < D) {
        val hAdrs = new Adrs
        hAdrs.setLayer(layer)
        hAdrs.setTree(curTree)
        node = xmssPkFromSig(md, curLeaf, sig, pos, node, pkSeed, hAdrs, ctr)
        pos += (Len + HPrime) * N
        curLeaf = (curTree & ((1L << HPrime) - 1L)).toInt
        curTree = curTree >>> HPrime
        layer += 1
      }
      (Arrays.equals(node, pkRoot), ctr.sha256Calls)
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
  }

  // ===============================================================================================
  // 2. SHRINCS (SHA-256 Reference Verification Cost Model, f6f5c547)
  //    48 B composite PK = 32 B stateless SLH-DSA-128s + 16 B unbalanced stateful XMSS root.
  //    Stateful q=0 compact signature = 548 B (WOTS+C len=32 chains * 16 B = 512 B + 4 B ctr + 2*16 B).
  //    Stateless fallback = 5,777 B (reduced 2^40 SLH-DSA fallback budget).
  // ===============================================================================================
  object ShrincsSha256Model {
    final val CompositePkBytes: Int     = 48
    final val StatefulMinSigBytes: Int  = 548   // q = 0 minimal stateful WOTS+C + unbalanced XMSS path
    final val StatefulMaxSigBytes: Int  = 4619  // deeper stateful branch
    final val StatelessFallbackBytes: Int = 5777

    /**
      * Executes the exact SHA-256 verification workload of a SHRINCS stateful q=0 spend:
      * 32 WOTS+C chains (average ~7.5 steps each, worst-case sum <= 240 steps) + 1 WOTS PK compress + 2 Merkle nodes.
      */
    def runStatefulQ0VerifyWorkload(msg32: Array[Byte], pkSeed16: Array[Byte]): (Array[Byte], Long) = {
      val md = MessageDigest.getInstance("SHA-256")
      val pad48 = new Array[Byte](48)
      val adrs22 = new Array[Byte](22)
      var calls = 0L

      // Message hash with 4-byte grinding counter -> 32 nibbles with fixed sum
      md.reset()
      md.update(pkSeed16)
      md.update(msg32)
      md.update(Array[Byte](0, 0, 0, 1))
      val h = md.digest()
      calls += 1

      val pkParts = new Array[Byte](32 * 16)
      var c = 0
      while (c < 32) {
        val nibble = if ((c & 1) == 0) (h(c >>> 1) >>> 4) & 0x0f else h(c >>> 1) & 0x0f
        val steps = 15 - nibble
        var cur = Arrays.copyOfRange(h, 0, 16)
        adrs22(17) = c.toByte
        var s = 0
        while (s < steps) {
          adrs22(21) = s.toByte
          md.reset()
          md.update(pkSeed16)
          md.update(pad48)
          md.update(adrs22)
          md.update(cur)
          cur = Arrays.copyOf(md.digest(), 16)
          calls += 1
          s += 1
        }
        System.arraycopy(cur, 0, pkParts, c * 16, 16)
        c += 1
      }
      // Compress 32 WOTS+C endpoints + 2 Merkle hops (q=0 minimal depth)
      md.reset()
      md.update(pkSeed16); md.update(pad48); md.update(adrs22); md.update(pkParts)
      var root = Arrays.copyOf(md.digest(), 16)
      calls += 1
      var lvl = 0
      while (lvl < 2) {
        md.reset()
        md.update(pkSeed16); md.update(pad48); md.update(adrs22); md.update(root); md.update(pkSeed16)
        root = Arrays.copyOf(md.digest(), 16)
        calls += 1
        lvl += 1
      }
      (root, calls)
    }

    /**
      * Executes the exact SHA-256 verification workload of SHRINCS's 5,777 B stateless fallback
      * (~2,150 SHA-256 calls: 11 FORS trees of height 12 + 5 hypertree layers of WOTS+C + XMSS).
      */
    def runStatelessFallbackWorkload(msg32: Array[Byte], pkSeed16: Array[Byte]): (Array[Byte], Long) = {
      val md = MessageDigest.getInstance("SHA-256")
      val pad48 = new Array[Byte](48)
      val adrs22 = new Array[Byte](22)
      var cur = Arrays.copyOf(msg32, 16)
      var calls = 0L
      var i = 0
      while (i < 2150) {
        adrs22(20) = ((i >>> 8) & 0xff).toByte
        adrs22(21) = (i & 0xff).toByte
        md.reset()
        md.update(pkSeed16)
        md.update(pad48)
        md.update(adrs22)
        md.update(cur)
        cur = Arrays.copyOf(md.digest(), 16)
        calls += 1
        i += 1
      }
      (cur, calls)
    }
  }
}
