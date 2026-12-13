package ergo.quantum

import org.scalatest.funsuite.AnyFunSuite
import scorex.util.encode.Base16

import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.{Arrays, Locale}

/**
  * Self-contained conformance, compression-count, fail-closed negative, provisional Rule B,
  * ErgoTree v4 cost-model, and JVM timing suite for `ShrincsSha256`
  * (`SHRINCS/shrincs-bip@aba7b302fbd97059a52f06c3feb2acde9d3f56e0`).
  */
class ShrincsSha256Spec extends AnyFunSuite {

  private val ExpectedKeygenCsvSha256: String =
    "bb95274a3fdcca72c7743fe0f4336827e62bab92f8a048320edacfc0548f672a"
  private val ExpectedSignaturesValidCsvSha256: String =
    "d63891b6bbc7076b8e7b2b7e8c8e6a8ed346d45f1b2f77c2d37f49a9e21c364a"

  private val BothBackends: Seq[ShrincsSha256Backend] = Seq(
    ShrincsSha256Backend.JvmMessageDigest,
    ShrincsSha256Backend.PureScalaMidstate
  )

  private def sha256Bytes(data: Array[Byte]): Array[Byte] =
    MessageDigest.getInstance("SHA-256").digest(data)

  private def sha256Hex(data: Array[Byte]): String =
    Base16.encode(sha256Bytes(data))

  private def hexToBytes(hex: String): Array[Byte] =
    Base16.decode(hex).get

  private def flipBit(src: Array[Byte], bitIndex: Int): Array[Byte] = {
    val out = src.clone()
    val idx = bitIndex >>> 3
    val bit = 7 - (bitIndex & 7)
    out(idx) = (out(idx) ^ (1 << bit)).toByte
    out
  }

  private def medianOf(samples: Array[Long]): Long = {
    val sorted = samples.clone()
    Arrays.sort(sorted)
    val mid = sorted.length >>> 1
    if ((sorted.length & 1) == 1) sorted(mid)
    else sorted(mid - 1) + ((sorted(mid) - sorted(mid - 1)) >>> 1)
  }

  // ===============================================================================================
  // 1. Upstream SHRINCS/shrincs-bip@aba7b302 Bit-Exact Keygen & Signature CSV Fingerprint Conformance
  // ===============================================================================================

  test("1. Exact upstream SHRINCS/shrincs-bip@aba7b302 keygen.csv & signatures_valid.csv SHA-256 fingerprints match bit-for-bit on both backends") {
    assert(ShrincsSha256.UpstreamCommit == "aba7b302fbd97059a52f06c3feb2acde9d3f56e0")
    // 1A. Full keygen.csv regeneration (all 6 upstream vectors)
    val keygenInputs: Seq[(String, ShrincsSha256.FxmssStructure)] = Seq(
      ("bxmss-5", ShrincsSha256.Bxmss(5)),
      ("bxmss-8", ShrincsSha256.Bxmss(8)),
      ("uxmss-5", ShrincsSha256.Uxmss(5)),
      ("uxmss-6", ShrincsSha256.Uxmss(6)),
      ("uxmss-8", ShrincsSha256.Uxmss(8)),
      ("uxmss-255", ShrincsSha256.Uxmss(255))
    )

    val keygenCsv = new StringBuilder()
    keygenCsv.append("seed,structure,seckey,pubkey\r\n")

    val generatedKeys = keygenInputs.map { case (label, structure) =>
      val labelBytes = label.getBytes(StandardCharsets.UTF_8)
      val d1         = sha256Bytes(labelBytes ++ Array('1'.toByte))
      val d2         = sha256Bytes(labelBytes ++ Array('2'.toByte))
      val seed48     = Arrays.copyOf(d1 ++ d2, 48)

      val kpPure = ShrincsSha256.keygen(seed48, structure, ShrincsSha256Backend.PureScalaMidstate)
      assert(kpPure.isRight, s"Keygen failed for $label: $kpPure")
      val kp = kpPure.toOption.get

      // Cross-check JvmMessageDigest parity on representative UXMSS and BXMSS keygen
      if (label == "bxmss-5" || label == "uxmss-6") {
        val kpJvm = ShrincsSha256.keygen(seed48, structure, ShrincsSha256Backend.JvmMessageDigest)
        assert(kpJvm == Right(kp), s"Backend keygen mismatch for $label")
      }

      assert(kp.skBytes.length == ShrincsSha256.SkBytes)
      assert(kp.pkBytes.length == ShrincsSha256.PkBytes)
      assert(Arrays.equals(ShrincsSha256.pubkeyFromSeckey(kp.skBytes), kp.pkBytes))

      keygenCsv
        .append(Base16.encode(seed48)).append(',')
        .append(Base16.encode(structure.toBytes)).append(',')
        .append(Base16.encode(kp.skBytes)).append(',')
        .append(Base16.encode(kp.pkBytes)).append("\r\n")

      label -> kp
    }.toMap

    val actualKeygenFp = sha256Hex(keygenCsv.toString.getBytes(StandardCharsets.UTF_8))
    assert(
      actualKeygenFp == ExpectedKeygenCsvSha256,
      s"keygen.csv SHA-256 mismatch: expected $ExpectedKeygenCsvSha256, got $actualKeygenFp"
    )

    // 1B. Full signatures_valid.csv regeneration (all 6 upstream vectors)
    val skUxmss6 = hexToBytes(
      "9808b8a20a3985fe718939c9346d8965" +
      "d46620508f040f53774de8070795a061" +
      "759a6b5e090187b5ec68cd47e03b7339" +
      "b001fdf281e15e0cdf8f43c54ebc8a96" +
      "0006" +
      "08aaad9493ab2c607c3c3addfa746b6b"
    )
    val skBxmss5 = hexToBytes(
      "659f1db58b8e2d879fc3915ba778c93b" +
      "62262cbc144bf4707d0705780ba2e2e8" +
      "fd88bc133af444b91aa77bcd01bd27dd" +
      "a8750154f486a3e00a563d51d96729ad" +
      "0105" +
      "d5dab9e1d2e67006791e40f0a8e5f1a9"
    )
    val skUxmss255 = hexToBytes(
      "da5224d25101b32ec768fe5d206ec439" +
      "c1fd6eedad5b4f07ead77a8a36b1158b" +
      "18c9d2e2458f0582e6c6b00c8730d32e" +
      "4f1e1570c8dba6513f40863fb1182bd0" +
      "00ff" +
      "3f9abe47a311611b9c19528571e21f23"
    )
    // skUxmss6 in upstream gen_test_vectors.py uses an independent 48-byte seed; verify its keygen matches bit-for-bit
    val kpUxmss6Vec = ShrincsSha256.keygen(Arrays.copyOf(skUxmss6, 48), ShrincsSha256.Uxmss(6)).toOption.get
    assert(Arrays.equals(kpUxmss6Vec.skBytes, skUxmss6))
    assert(Arrays.equals(generatedKeys("bxmss-5").skBytes, skBxmss5))
    assert(Arrays.equals(generatedKeys("uxmss-255").skBytes, skUxmss255))

    val hello = "hello".getBytes(StandardCharsets.UTF_8)
    val empty = Array.emptyByteArray
    val sigInputs: Seq[(String, Array[Byte], Array[Byte], Array[Byte], Option[Long], Option[Array[Byte]], Int)] = Seq(
      ("uxmss-6 ctr=0", skUxmss6, hello, empty, Some(0L), None, 548),
      ("uxmss-6 ctr=2", skUxmss6, hello, empty, Some(2L), None, 580),
      ("bxmss-5 ctr=22", skBxmss5, hello, empty, Some(22L), None, 612),
      ("stateless", skUxmss6, hello, empty, None, None, ShrincsSha256.StatelessSigSize),
      ("uxmss-255 ctr=64", skUxmss255, hello, empty, Some(64L), None, 1579),
      ("uxmss-255 ctr=254", skUxmss255, hello, empty, Some(254L), None, ShrincsSha256.StatefulSigSizeMax)
    )

    val sigCsv = new StringBuilder()
    sigCsv.append("seckey,pubkey,message,ctx,opt_rand,state_ctr,signature\r\n")

    sigInputs.foreach { case (label, sk, msg, ctx, ctrOpt, optRand, expectedLen) =>
      val sigPure = ShrincsSha256.sign(sk, msg, ctrOpt, ctx, optRand, ShrincsSha256Backend.PureScalaMidstate)
      assert(sigPure.isRight, s"Sign failed for $label: $sigPure")
      val sig = sigPure.toOption.get
      assert(sig.length == expectedLen, s"Signature length mismatch for $label: got ${sig.length}, expected $expectedLen")

      // Cross-check JvmMessageDigest signing produces bit-identical bytes
      if (label == "uxmss-6 ctr=0" || label == "bxmss-5 ctr=22" || label == "stateless") {
        val sigJvm = ShrincsSha256.sign(sk, msg, ctrOpt, ctx, optRand, ShrincsSha256Backend.JvmMessageDigest)
        assert(sigJvm.exists(Arrays.equals(_, sig)), s"Backend sign mismatch for $label")
      }

      val pk = ShrincsSha256.pubkeyFromSeckey(sk)
      BothBackends.foreach { backend =>
        assert(
          ShrincsSha256.verify(pk, msg, sig, ctx, backend),
          s"Verification failed for $label on backend ${backend.name}"
        )
      }

      sigCsv
        .append(Base16.encode(sk)).append(',')
        .append(Base16.encode(pk)).append(',')
        .append(Base16.encode(msg)).append(',')
        .append(Base16.encode(ctx)).append(',')
        .append(optRand.map(Base16.encode).getOrElse("")).append(',')
        .append(ctrOpt.map(_.toString).getOrElse("")).append(',')
        .append(Base16.encode(sig)).append("\r\n")
    }

    val actualSigFp = sha256Hex(sigCsv.toString.getBytes(StandardCharsets.UTF_8))
    assert(
      actualSigFp == ExpectedSignaturesValidCsvSha256,
      s"signatures_valid.csv SHA-256 mismatch: expected $ExpectedSignaturesValidCsvSha256, got $actualSigFp"
    )

    // 1C. Additional protocol semantics: ctx binding, hedged optRand, PR #157 depth-0 rejection, budget exhaustion, cross-root binding
    val kpUx3 = ShrincsSha256.keygen(
      hexToBytes("ef862b9fa7e16b7e3b8ec18c1a8ce84100c61a8671657bf28c6588d33122c62efa26824bc71423763fd09a9efbc5ba1a"),
      ShrincsSha256.Uxmss(3)
    ).toOption.get
    val kpBx3 = ShrincsSha256.keygen(
      hexToBytes("ef862b9fa7e16b7e3b8ec18c1a8ce84100c61a8671657bf28c6588d33122c62efa26824bc71423763fd09a9efbc5ba1a"),
      ShrincsSha256.Bxmss(3)
    ).toOption.get
    assert(Arrays.equals(kpUx3.slRoot, kpBx3.slRoot), "Same seed must produce identical sl_root")
    assert(!Arrays.equals(kpUx3.sfRoot, kpBx3.sfRoot), "Distinct sf_structure must produce distinct sf_root")

    val slUx3 = ShrincsSha256.signStateless(kpUx3.skBytes, hello).toOption.get
    val slBx3 = ShrincsSha256.signStateless(kpBx3.skBytes, hello).toOption.get
    BothBackends.foreach { backend =>
      assert(ShrincsSha256.verify(kpUx3.pkBytes, hello, slUx3, empty, backend))
      assert(!ShrincsSha256.verify(kpBx3.pkBytes, hello, slUx3, empty, backend))
      assert(ShrincsSha256.verify(kpBx3.pkBytes, hello, slBx3, empty, backend))
      assert(!ShrincsSha256.verify(kpUx3.pkBytes, hello, slBx3, empty, backend))
    }

    // Hedged stateless signing produces distinct valid signatures
    val optRand1 = hexToBytes("9d6b1c2ef08a4375b26d0f9c81e7a430")
    val slHedged = ShrincsSha256.signStateless(kpUx3.skBytes, hello, empty, Some(optRand1)).toOption.get
    assert(!Arrays.equals(slHedged, slUx3))
    BothBackends.foreach(b => assert(ShrincsSha256.verify(kpUx3.pkBytes, hello, slHedged, empty, b)))

    // Context binding (including max 255-byte ctx)
    val ctx255 = Array.tabulate[Byte](255)(i => (i & 0xff).toByte)
    val sfCtxSig = ShrincsSha256.signStateful(kpUx3.skBytes, hello, 0L, ctx255).toOption.get
    val slCtxSig = ShrincsSha256.signStateless(kpUx3.skBytes, hello, ctx255).toOption.get
    BothBackends.foreach { b =>
      assert(ShrincsSha256.verify(kpUx3.pkBytes, hello, sfCtxSig, ctx255, b))
      assert(!ShrincsSha256.verify(kpUx3.pkBytes, hello, sfCtxSig, empty, b))
      assert(ShrincsSha256.verify(kpUx3.pkBytes, hello, slCtxSig, ctx255, b))
      assert(!ShrincsSha256.verify(kpUx3.pkBytes, hello, slCtxSig, empty, b))
    }

    // Exhausted UXMSS-3 (leaves 0..3 -> 4 stateful sigs; ctr=4 automatically falls back to stateless)
    val sigLastLeaf = ShrincsSha256.signStateful(kpUx3.skBytes, hello, 3L).toOption.get
    assert(sigLastLeaf.length == ShrincsSha256.statefulSignatureSizeForDepth(3))
    val sigFallback = ShrincsSha256.signStateful(kpUx3.skBytes, hello, 4L).toOption.get
    assert(sigFallback.length == ShrincsSha256.StatelessSigSize)
    BothBackends.foreach { b =>
      assert(ShrincsSha256.verify(kpUx3.pkBytes, hello, sigLastLeaf, empty, b))
      assert(ShrincsSha256.verify(kpUx3.pkBytes, hello, sigFallback, empty, b))
    }

    // PR #157 (aba7b302): Depth-0 FXMSS structures (both UXMSS(0) and BXMSS(0)) are rejected outright
    // in constructors, keygenRaw, and sign (both stateful and state_ctr=None paths).
    val depth0Seed = hexToBytes("ef862b9fa7e16b7e3b8ec18c1a8ce84100c61a8671657bf28c6588d33122c62efa26824bc71423763fd09a9efbc5ba1a")
    assertThrows[IllegalArgumentException](ShrincsSha256.Uxmss(0))
    assertThrows[IllegalArgumentException](ShrincsSha256.Bxmss(0))
    assert(ShrincsSha256.keygenRaw(depth0Seed, Array(ShrincsSha256.FxmssShapeUnbalanced, 0.toByte)) == Left(ShrincsSha256.InvalidFxmssStructure))
    assert(ShrincsSha256.keygenRaw(depth0Seed, Array(ShrincsSha256.FxmssShapeBalanced, 0.toByte)) == Left(ShrincsSha256.InvalidFxmssStructure))
    Seq(ShrincsSha256.FxmssShapeUnbalanced, ShrincsSha256.FxmssShapeBalanced).foreach { shape =>
      val badDepth0Sk = kpUx3.skBytes.clone()
      badDepth0Sk(64) = shape
      badDepth0Sk(65) = 0.toByte
      assert(ShrincsSha256.sign(badDepth0Sk, hello, Some(0L)) == Left(ShrincsSha256.InvalidFxmssStructure))
      assert(ShrincsSha256.sign(badDepth0Sk, hello, None) == Left(ShrincsSha256.InvalidFxmssStructure))
      // Error precedence matching impl/shrincs.py (1834-1848): ctx.length > 255 returns ContextTooLong before sf_structure validation
      assert(ShrincsSha256.sign(badDepth0Sk, hello, Some(0L), new Array[Byte](256)) == Left(ShrincsSha256.ContextTooLong))
    }

    info(s"[UPSTREAM CONFORMANCE] keygen.csv SHA-256=$actualKeygenFp MATCHED | signatures_valid.csv SHA-256=$actualSigFp MATCHED")
  }

  // ===============================================================================================
  // 2. Exact SHA-256 Post-Midstate Verification Compression Counts
  // ===============================================================================================

  test("2. CountingBackend verifies exact post-midstate verification SHA-256 compression counts across stateful & stateless profiles") {
    val seed48 = Array.tabulate[Byte](48)(i => ((i * 37 + 11) & 0xff).toByte)
    val msg32  = Array.tabulate[Byte](32)(i => ((i * 53 + 7) & 0xff).toByte)
    val empty  = Array.emptyByteArray

    val kpUxmss255 = ShrincsSha256.keygen(seed48, ShrincsSha256.Uxmss(255)).toOption.get
    val kpBxmss10  = ShrincsSha256.keygen(seed48, ShrincsSha256.Bxmss(10)).toOption.get

    val sigCtr0   = ShrincsSha256.signStateful(kpUxmss255.skBytes, msg32, 0L).toOption.get
    val sigCtr1   = ShrincsSha256.signStateful(kpUxmss255.skBytes, msg32, 1L).toOption.get
    val sigBxmss  = ShrincsSha256.signStateful(kpBxmss10.skBytes, msg32, 42L).toOption.get
    val sigCtr254 = ShrincsSha256.signStateful(kpUxmss255.skBytes, msg32, 254L).toOption.get
    val sigCtr255 = ShrincsSha256.signStateful(kpUxmss255.skBytes, msg32, 255L).toOption.get
    val sigSl     = ShrincsSha256.signStateless(kpUxmss255.skBytes, msg32).toOption.get

    assert(sigCtr0.length == 548)
    assert(sigCtr1.length == 564)
    assert(sigBxmss.length == 693)
    assert(sigCtr254.length == 4619)
    assert(sigCtr255.length == 4619)
    assert(sigSl.length == 5777)

    val cb = new ShrincsSha256Backend.CountingBackend(ShrincsSha256Backend.PureScalaMidstate)

    def measureVerify(pk: Array[Byte], sig: Array[Byte]): (Long, Long, Long) = {
      cb.resetCounts()
      assert(ShrincsSha256.verify(pk, msg32, sig, empty, cb))
      assert(cb.initPkSeedCalls == 1L, s"Expected +1 cold-key initPkSeed call, got ${cb.initPkSeedCalls}")
      (cb.postMidstateCompressions, cb.totalMidstateCompressions, cb.noMidstateCompressions)
    }

    val (postCtr0, totCtr0, noMsCtr0)       = measureVerify(kpUxmss255.pkBytes, sigCtr0)
    val (postCtr1, totCtr1, _)              = measureVerify(kpUxmss255.pkBytes, sigCtr1)
    val (postBxmss10, totBxmss10, noMsBx10) = measureVerify(kpBxmss10.pkBytes, sigBxmss)
    val (postCtr254, totCtr254, noMs254)    = measureVerify(kpUxmss255.pkBytes, sigCtr254)
    val (postCtr255, totCtr255, _)          = measureVerify(kpUxmss255.pkBytes, sigCtr255)
    val (postSlTyp, totSlTyp, noMsSlTyp)    = measureVerify(kpUxmss255.pkBytes, sigSl)

    assert(postCtr0 == 255L && totCtr0 == 256L, s"Expected 255 post / 256 total for ctr=0, got $postCtr0 / $totCtr0")
    assert(postCtr1 == 256L && totCtr1 == 257L, s"Expected 256 post / 257 total for ctr=1, got $postCtr1 / $totCtr1")
    assert(postBxmss10 == 264L && totBxmss10 == 265L, s"Expected 264 post / 265 total for BXMSS-10, got $postBxmss10 / $totBxmss10")
    assert(postCtr254 == 509L && totCtr254 == 510L, s"Expected 509 post / 510 total for ctr=254, got $postCtr254 / $totCtr254")
    assert(postCtr255 == 509L && totCtr255 == 510L, s"Expected 509 post / 510 total for ctr=255, got $postCtr255 / $totCtr255")
    assert(
      postSlTyp >= 467L && postSlTyp <= 2792L && totSlTyp == postSlTyp + 1L,
      s"Stateless post-midstate compressions out of [467, 2792]: got $postSlTyp"
    )

    // Verify exact synthetic stateless min (467) and max (2,792) bounds via production verifier routines
    cb.resetCounts()
    val _ = ShrincsSha256.runSyntheticStatelessBoundWorkload(kpUxmss255.pkBytes, msg32, sigSl, 0xff.toByte, cb)
    val slMinPost = cb.postMidstateCompressions
    val slMinTot  = cb.totalMidstateCompressions
    assert(slMinPost == 467L && slMinTot == 468L, s"Expected exact stateless min 467 post / 468 total, got $slMinPost / $slMinTot")

    cb.resetCounts()
    val _ = ShrincsSha256.runSyntheticStatelessBoundWorkload(kpUxmss255.pkBytes, msg32, sigSl, 0x00.toByte, cb)
    val slMaxPost = cb.postMidstateCompressions
    val slMaxTot  = cb.totalMidstateCompressions
    val slMaxNoMs = cb.noMidstateCompressions
    assert(slMaxPost == 2792L && slMaxTot == 2793L, s"Expected exact stateless max 2792 post / 2793 total, got $slMaxPost / $slMaxTot")

    info(
      s"[COMPRESSION COUNTS (32B msg, empty ctx, +1 cold-key init)] " +
        s"ctr=0: $postCtr0 (+1=$totCtr0, noMS=$noMsCtr0) | " +
        s"BXMSS-10: $postBxmss10 (+1=$totBxmss10, noMS=$noMsBx10) | " +
        s"ctr=254/255: $postCtr254 (+1=$totCtr254, noMS=$noMs254) | " +
        s"stateless: typ=$postSlTyp (+1=$totSlTyp, noMS=$noMsSlTyp), bounds=[$slMinPost..$slMaxPost] (max noMS=$slMaxNoMs)"
    )
  }

  // ===============================================================================================
  // 3. Comprehensive Fail-Closed Negative & Boundary Tests (Both Backends, Zero Exceptions)
  // ===============================================================================================

  test("3. Fail-closed verification rejects all malformed, null, truncated, trailing-byte, invalid-sum, and bit-flipped inputs without throwing") {
    val seed48 = Array.tabulate[Byte](48)(i => ((i * 29 + 3) & 0xff).toByte)
    val kp     = ShrincsSha256.keygen(seed48, ShrincsSha256.Uxmss(4)).toOption.get
    val msg    = "ergo-shrincs-negative-test-msg".getBytes(StandardCharsets.UTF_8)
    val ctx    = "ergo-ctx".getBytes(StandardCharsets.UTF_8)

    val sfSig = ShrincsSha256.signStateful(kp.skBytes, msg, 0L, ctx).toOption.get // 548 B, leafDepth = 1
    val slSig = ShrincsSha256.signStateless(kp.skBytes, msg, ctx).toOption.get    // 5,777 B

    BothBackends.foreach { backend =>
      // Sanity: valid inputs pass
      assert(ShrincsSha256.verify(kp.pkBytes, msg, sfSig, ctx, backend))
      assert(ShrincsSha256.verify(kp.pkBytes, msg, slSig, ctx, backend))

      // Null inputs -> false, no exception
      assert(!ShrincsSha256.verify(null, msg, sfSig, ctx, backend))
      assert(!ShrincsSha256.verify(kp.pkBytes, null, sfSig, ctx, backend))
      assert(!ShrincsSha256.verify(kp.pkBytes, msg, null, ctx, backend))
      assert(!ShrincsSha256.verify(kp.pkBytes, msg, sfSig, null, backend))
      assert(!ShrincsSha256.verify(kp.pkBytes, msg, sfSig, ctx, null))

      // Wrong PK lengths
      Seq(0, 16, 32, 47, 49, 64).foreach { len =>
        assert(!ShrincsSha256.verify(new Array[Byte](len), msg, sfSig, ctx, backend))
        assert(!ShrincsSha256.verify(new Array[Byte](len), msg, slSig, ctx, backend))
      }

      // Empty and 1-byte signatures
      assert(!ShrincsSha256.verify(kp.pkBytes, msg, Array.emptyByteArray, ctx, backend))
      Seq(0, 1, 254, 255).foreach { ind =>
        assert(!ShrincsSha256.verify(kp.pkBytes, msg, Array(ind.toByte), ctx, backend))
      }

      // Truncated and trailing-byte signatures (stateful & stateless)
      assert(!ShrincsSha256.verify(kp.pkBytes, msg, Arrays.copyOf(sfSig, sfSig.length - 1), ctx, backend))
      assert(!ShrincsSha256.verify(kp.pkBytes, msg, sfSig :+ 0.toByte, ctx, backend))
      assert(!ShrincsSha256.verify(kp.pkBytes, msg, Arrays.copyOf(slSig, slSig.length - 1), ctx, backend))
      assert(!ShrincsSha256.verify(kp.pkBytes, msg, slSig :+ 0.toByte, ctx, backend))

      // Invalid ctx length == 256 (> 255) - isolate pre-hash rejection gate via CountingBackend
      val ctx256 = new Array[Byte](256)
      val cCtx   = new ShrincsSha256Backend.CountingBackend(backend)
      assert(!ShrincsSha256.verify(kp.pkBytes, msg, sfSig, ctx256, cCtx))
      assert(cCtx.initPkSeedCalls == 0L && cCtx.postMidstateCompressions == 0L, "ctx > 255 must reject before hashing (stateful)")
      cCtx.resetCounts()
      assert(!ShrincsSha256.verify(kp.pkBytes, msg, slSig, ctx256, cCtx))
      assert(cCtx.initPkSeedCalls == 0L && cCtx.postMidstateCompressions == 0L, "ctx > 255 must reject before hashing (stateless)")

      // Invalid leaf_index >= 2^leaf_depth (for depth = 1, leaf_index must be 0 or 1; 2 must fail before any hashing)
      val badLeafIdx = sfSig.clone()
      badLeafIdx(17) = 2.toByte
      val cLeaf = new ShrincsSha256Backend.CountingBackend(backend)
      assert(!ShrincsSha256.verify(kp.pkBytes, msg, badLeafIdx, ctx, cLeaf))
      assert(cLeaf.initPkSeedCalls == 0L && cLeaf.postMidstateCompressions == 0L, "leaf_index >= 2^depth must reject before hashing")

      // Isolated WOTS+C constant-sum (== 240) gate check + positive control via CountingBackend:
      //   1. Bad-sum counter MUST fail at the sum check (tweakHGrindCalls == 1, tweakF == tweakH == tweakTl == 0).
      //   2. Positive control counter (!= orig, but whose WOTS+C digit sum == 240) MUST pass the sum check,
      //      walk all 240 WOTS+C chain hashes + T_32, and fail only at the root comparison.
      val origCounter    = ((sfSig(18) & 0xff) << 8) | (sfSig(19) & 0xff)
      var foundBadSum    = false
      var foundValidSum  = false
      var delta          = 1
      val cWots          = new ShrincsSha256Backend.CountingBackend(backend)
      val probeSig       = sfSig.clone()
      while (delta < 2000 && (!foundBadSum || !foundValidSum)) {
        val cand = (origCounter + delta) & 0xffff
        probeSig(18) = ((cand >>> 8) & 0xff).toByte
        probeSig(19) = (cand & 0xff).toByte
        cWots.resetCounts()
        val ok = ShrincsSha256.verify(kp.pkBytes, msg, probeSig, ctx, cWots)
        assert(!ok, s"Mutated grinding counter $cand must fail verification")
        if (!foundBadSum && cWots.tweakHGrindCalls == 1L && cWots.tweakFCalls == 0L && cWots.tweakHCalls == 0L && cWots.tweakTlCalls == 0L) {
          foundBadSum = true
        } else if (!foundValidSum && cWots.tweakHGrindCalls == 1L && cWots.tweakFCalls == 240L && cWots.tweakTlCalls == 1L) {
          foundValidSum = true
        }
        delta += 1
      }
      assert(foundBadSum, "Expected mutated counter rejected specifically at WOTS+C sum != 240 gate before chain hashing")
      assert(foundValidSum, "Expected positive control counter with WOTS+C sum == 240 walking 240 F calls before root mismatch")

      // Bit-flips across pk (pk_seed, sl_root, sf_root)
      Seq(0, 64, 127, 128, 192, 255, 256, 320, 383).foreach { bit =>
        assert(!ShrincsSha256.verify(flipBit(kp.pkBytes, bit), msg, sfSig, ctx, backend), s"sf pk bit $bit")
        assert(!ShrincsSha256.verify(flipBit(kp.pkBytes, bit), msg, slSig, ctx, backend), s"sl pk bit $bit")
      }

      // Bit-flips across msg and ctx
      Seq(0, (msg.length * 8) / 2, msg.length * 8 - 1).foreach { bit =>
        assert(!ShrincsSha256.verify(kp.pkBytes, flipBit(msg, bit), sfSig, ctx, backend))
        assert(!ShrincsSha256.verify(kp.pkBytes, flipBit(msg, bit), slSig, ctx, backend))
      }
      Seq(0, ctx.length * 8 - 1).foreach { bit =>
        assert(!ShrincsSha256.verify(kp.pkBytes, msg, sfSig, flipBit(ctx, bit), backend))
        assert(!ShrincsSha256.verify(kp.pkBytes, msg, slSig, flipBit(ctx, bit), backend))
      }

      // Bit-flips across stateful signature: header/indicator, R, leaf_index, counter, WOTS+C chains, authPath
      val sfProbeBytes = Seq(0, 1, 16, 17, 18, 20, 260, 531, 532, sfSig.length - 1)
      sfProbeBytes.foreach { byteIdx =>
        assert(
          !ShrincsSha256.verify(kp.pkBytes, msg, flipBit(sfSig, byteIdx * 8 + 3), ctx, backend),
          s"Stateful sig tamper at byte $byteIdx must fail on ${backend.name}"
        )
      }

      // Bit-flips across stateless signature: indicator, R, FORS (first & last tree), and all 5 HT-XMSS layers (WOTS-TW + authPath)
      val forsBase = 1 + 16
      val htBase   = 1 + 16 + ShrincsSha256.ForsSigSize
      val slProbeBytes = Seq(
        0,                                      // indicator
        1, 16,                                  // R
        forsBase, forsBase + 16,                // FORS tree 0 preimage & auth
        htBase - 16, htBase - 1                 // FORS tree 9 last auth node
      ) ++ (0 until ShrincsSha256.SphxLayerCount).flatMap { layer =>
        val lStart = htBase + layer * ShrincsSha256.SphxXmssSigSize
        Seq(lStart, lStart + ShrincsSha256.WotsTwChainsSize, lStart + ShrincsSha256.SphxXmssSigSize - 1)
      }
      slProbeBytes.foreach { byteIdx =>
        assert(
          !ShrincsSha256.verify(kp.pkBytes, msg, flipBit(slSig, byteIdx * 8 + 5), ctx, backend),
          s"Stateless sig tamper at byte $byteIdx must fail on ${backend.name}"
        )
      }
    }

    // Invalid structures & inputs in keygenRaw / sign / CountingBackend
    assertThrows[IllegalArgumentException](new ShrincsSha256Backend.CountingBackend(null))
    assert(ShrincsSha256.keygenRaw(seed48, Array(2.toByte, 4.toByte)) == Left(ShrincsSha256.InvalidFxmssStructure))
    assert(ShrincsSha256.keygenRaw(seed48, Array(1.toByte, 65.toByte)) == Left(ShrincsSha256.InvalidFxmssStructure))
    assert(ShrincsSha256.keygenRaw(seed48, Array(0.toByte)) == Left(ShrincsSha256.InvalidFxmssStructure))
    assert(ShrincsSha256.keygenRaw(new Array[Byte](32), Array(0.toByte, 4.toByte)).isLeft)
    assert(ShrincsSha256.sign(kp.skBytes, msg, Some(0L), new Array[Byte](256)) == Left(ShrincsSha256.ContextTooLong))
    assert(ShrincsSha256.sign(kp.skBytes, msg, None, new Array[Byte](256)) == Left(ShrincsSha256.ContextTooLong))
    assert(ShrincsSha256.sign(new Array[Byte](81), msg, Some(0L)).isLeft)
  }

  // ===============================================================================================
  // 4. Provisional Rule B (EIP-0055 Slot 4), ErgoTree v4 Cost Model & 7-Round Median JVM Benchmark
  // ===============================================================================================

  test("4. Provisional Rule B (slot 4) seed derivation, ShrincsErgoV4CostModel projections, and 7-round median JVM timing benchmark") {
    // 4A. Provisional EIP-0055 (Rule B) slot 4 determinism & domain separation
    val mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    val seedA0   = ShrincsSha256.deriveProvisionalRuleBSeed48(mnemonic, passphrase = "", account = 0, index = 0)
    val seedA0b  = ShrincsSha256.deriveProvisionalRuleBSeed48(mnemonic, passphrase = "", account = 0, index = 0)
    val seedA1   = ShrincsSha256.deriveProvisionalRuleBSeed48(mnemonic, passphrase = "", account = 0, index = 1)
    val seedAcct = ShrincsSha256.deriveProvisionalRuleBSeed48(mnemonic, passphrase = "", account = 1, index = 0)
    val seedPass = ShrincsSha256.deriveProvisionalRuleBSeed48(mnemonic, passphrase = "TREZOR", account = 0, index = 0)

    assert(seedA0.length == 48)
    assert(Arrays.equals(seedA0, seedA0b), "Rule B slot 4 seed derivation must be deterministic")
    assert(!Arrays.equals(seedA0, seedA1), "Distinct index must produce distinct seed")
    assert(!Arrays.equals(seedA0, seedAcct), "Distinct account must produce distinct seed")
    assert(!Arrays.equals(seedA0, seedPass), "Distinct passphrase must produce distinct seed")

    // Must be domain-separated from Rule B Scheme 2 (SLH-DSA-SHA2-128s)
    val bip39 = RuleBKeyDerivation.bip39Seed(mnemonic, "")
    val slhSeed48 = RuleBKeyDerivation.expand(
      RuleBKeyDerivation.deriveLeaf(bip39, account = 0, scheme = 2, use = 0, index = 0),
      "slh-dsa-sha2-128s",
      48
    )
    assert(!Arrays.equals(seedA0, slhSeed48), "Provisional slot 4 seed must be disjoint from Scheme 2 SLH-DSA seed")

    // Full round-trip with Rule B derived key
    val rbKp  = ShrincsSha256.keygen(seedA0, ShrincsSha256.Uxmss(255)).toOption.get
    val msg32 = sha256Bytes("ergo-shrincs-v4-benchmark-message".getBytes(StandardCharsets.UTF_8))
    val rbSf0 = ShrincsSha256.signStateful(rbKp.skBytes, msg32, 0L).toOption.get
    val rbSl  = ShrincsSha256.signStateless(rbKp.skBytes, msg32).toOption.get
    BothBackends.foreach { b =>
      assert(ShrincsSha256.verify(rbKp.pkBytes, msg32, rbSf0, Array.emptyByteArray, b))
      assert(ShrincsSha256.verify(rbKp.pkBytes, msg32, rbSl, Array.emptyByteArray, b))
    }

    // 4B. ShrincsErgoV4CostModel assertions
    import ShrincsErgoV4CostModel._
    assert(ShrincsPkBytes == 48 && SlhDsaPkBytes == 32 && PkBytesDelta == 16)
    assert(ShrincsOutputBindingErgoTreeBytes == 120 && SlhDsaOutputBindingErgoTreeBytes == 104)
    assert(ShrincsRestingBoxBytes == 160 && SlhDsaRestingBoxBytes == 144)
    assert(Fixed1In2OutTokenFreeCost == 13_003L && Fixed1In2OutOneNftCost == 13_403L)
    assert(MainnetMaxBlockSize == 1_271_009L && MainnetMaxBlockCost == 8_001_091L)
    assert(OptionASymmetricBaseJitCost == 36_000 && OptionASymmetricBaseBlockCost == 3_600L)
    assert(OptionBStatefulBaseJitCost == 7_500 && OptionBStatefulBaseBlockCost == 750L)
    assert(OptionBStatelessBaseJitCost == 36_000 && OptionBStatelessBaseBlockCost == 3_600L)
    assert(SlhDsaWorstCaseCompressions == 3893)
    assert(proportionalWorstCaseJitCostExact > 35_850.0 && proportionalWorstCaseJitCostExact < 35_870.0)

    val optA  = shrincsProfiles(OptionASymmetric)
    val optB  = shrincsProfiles(OptionBTwoTier)
    val slhRef = slhDsaReferenceProfile
    assert(optA.size == 5 && optB.size == 5)
    assert(fullComparisonTable.size == 11)

    // Verify exact Option A, Option B, and Layer 2 0xBA projections
    assert(slhRef.tokenFree1In2OutCost == 18_036L && slhRef.oneNft1In2OutCost == 18_436L)
    assert(slhRef.txWireBytes == 8_106 && slhRef.sizeLimitedTxsPerBlock == 156L && slhRef.effectiveTxsPerBlockTokenFree == 156L)

    assert(optA.head.tokenFree1In2OutCost == 16_636L && optA.head.oneNft1In2OutCost == 17_036L)
    assert(optA.head.txWireBytes == 814 && optA.head.sizeLimitedTxsPerBlock == 1_561L && optA.head.costLimitedTxsPerBlockTokenFree == 480L)
    assert(optA.head.effectiveTxsPerBlockTokenFree == 480L && optA.head.effectiveTxsPerBlockOneNft == 469L)

    assert(optB.head.tokenFree1In2OutCost == 13_786L && optB.head.oneNft1In2OutCost == 14_186L)
    assert(optB.head.costLimitedTxsPerBlockTokenFree == 580L && optB.head.costLimitedTxsPerBlockOneNft == 564L)
    assert(optB.head.effectiveTxsPerBlockTokenFree == 580L && optB.head.effectiveTxsPerBlockOneNft == 564L)
    // Option B stateless tier matches Option A stateless tier
    assert(optB.last.tokenFree1In2OutCost == 16_636L && optB.last.effectiveTxsPerBlockTokenFree == 210L)

    info(s"[PROVISIONAL RULE B SLOT 4] seed48=${Base16.encode(seedA0).take(16)}... pk=${Base16.encode(rbKp.pkBytes)}")
    fullComparisonTable.foreach { p =>
      info(
        String.format(
          Locale.ROOT,
          "[COST MODEL] %-30s | %-28s | sig=%4dB tx=%4dB | cost(TF/NFT)=%5d/%5d | sizeCap=%4d costCap(TF/NFT)=%3d/%3d | eff(TF/NFT)=%3d(%s)/%3d(%s)",
          p.schedule.label,
          p.profile,
          Int.box(p.sigBytes),
          Int.box(p.txWireBytes),
          Long.box(p.tokenFree1In2OutCost),
          Long.box(p.oneNft1In2OutCost),
          Long.box(p.sizeLimitedTxsPerBlock),
          Long.box(p.costLimitedTxsPerBlockTokenFree),
          Long.box(p.costLimitedTxsPerBlockOneNft),
          Long.box(p.effectiveTxsPerBlockTokenFree),
          p.bottleneckTokenFree,
          Long.box(p.effectiveTxsPerBlockOneNft),
          p.bottleneckOneNft
        )
      )
    }

    // 4C. 7-round median JVM verification timing benchmark (JvmMessageDigest vs PureScalaMidstate)
    val rbBx10   = ShrincsSha256.keygen(seedA0, ShrincsSha256.Bxmss(10)).toOption.get
    val sigCtr0  = rbSf0
    val sigBx10  = ShrincsSha256.signStateful(rbBx10.skBytes, msg32, 0L).toOption.get
    val sigMaxSf = ShrincsSha256.signStateful(rbKp.skBytes, msg32, 254L).toOption.get
    val sigSl    = rbSl

    val benchProfiles: Seq[(String, Array[Byte], Array[Byte], Int, Int)] = Seq(
      ("UXMSS ctr=0 (548 B)", rbKp.pkBytes, sigCtr0, 400, 300),
      ("BXMSS-10 (693 B)", rbBx10.pkBytes, sigBx10, 400, 300),
      ("UXMSS max stateful (4,619 B)", rbKp.pkBytes, sigMaxSf, 150, 150),
      ("SHRINCS stateless (5,777 B)", rbKp.pkBytes, sigSl, 40, 50)
    )

    val rounds = 7
    var sink   = 0

    // Shared JIT pre-warmup across stateful & stateless paths so C2 compilation stabilizes before profile 1
    benchProfiles.foreach { case (_, pk, sig, warmupIters, _) =>
      var w = 0
      while (w < warmupIters) {
        if (ShrincsSha256.verify(pk, msg32, sig, Array.emptyByteArray, ShrincsSha256Backend.JvmMessageDigest)) sink += 1
        if (ShrincsSha256.verify(pk, msg32, sig, Array.emptyByteArray, ShrincsSha256Backend.PureScalaMidstate)) sink += 1
        w += 1
      }
    }

    benchProfiles.foreach { case (label, pk, sig, _, roundIters) =>
      val jvmSamples  = new Array[Long](rounds)
      val pureSamples = new Array[Long](rounds)

      var r = 0
      while (r < rounds) {
        if ((r & 1) == 0) {
          val t0 = System.nanoTime()
          var i  = 0
          while (i < roundIters) {
            if (ShrincsSha256.verify(pk, msg32, sig, Array.emptyByteArray, ShrincsSha256Backend.JvmMessageDigest)) sink += 1
            i += 1
          }
          jvmSamples(r) = System.nanoTime() - t0

          val t1 = System.nanoTime()
          i = 0
          while (i < roundIters) {
            if (ShrincsSha256.verify(pk, msg32, sig, Array.emptyByteArray, ShrincsSha256Backend.PureScalaMidstate)) sink += 1
            i += 1
          }
          pureSamples(r) = System.nanoTime() - t1
        } else {
          val t1 = System.nanoTime()
          var i  = 0
          while (i < roundIters) {
            if (ShrincsSha256.verify(pk, msg32, sig, Array.emptyByteArray, ShrincsSha256Backend.PureScalaMidstate)) sink += 1
            i += 1
          }
          pureSamples(r) = System.nanoTime() - t1

          val t0 = System.nanoTime()
          i = 0
          while (i < roundIters) {
            if (ShrincsSha256.verify(pk, msg32, sig, Array.emptyByteArray, ShrincsSha256Backend.JvmMessageDigest)) sink += 1
            i += 1
          }
          jvmSamples(r) = System.nanoTime() - t0
        }
        r += 1
      }

      val jvmMedianUs  = medianOf(jvmSamples).toDouble / roundIters.toDouble / 1000.0
      val pureMedianUs = medianOf(pureSamples).toDouble / roundIters.toDouble / 1000.0
      assert(jvmMedianUs > 0.0 && pureMedianUs > 0.0)

      info(
        String.format(
          Locale.ROOT,
          "[JVM BENCH 7-ROUND MEDIAN] %-28s | sig=%4d B | JvmMessageDigest=%7.2f us | PureScalaMidstate=%7.2f us | ratio(pure/jvm)=%.2fx",
          label,
          Int.box(sig.length),
          Double.box(jvmMedianUs),
          Double.box(pureMedianUs),
          Double.box(pureMedianUs / jvmMedianUs)
        )
      )
    }

    assert(sink > 0)
  }
}
