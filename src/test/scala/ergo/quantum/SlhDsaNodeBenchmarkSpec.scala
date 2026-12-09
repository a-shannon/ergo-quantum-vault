package ergo.quantum

import org.scalatest.funsuite.AnyFunSuite
import scorex.util.encode.Base16

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Paths}
import java.security.{MessageDigest, MessageDigestSpi, Provider, Security}
import java.util.Arrays
import java.util.concurrent.atomic.AtomicInteger

/**
  * Verification suite for:
  *   1. Standalone JVM SHA-256 backend auto-selection, mandatory JCA `Provider` pinning,
  *      7-branch `verifyEngineParity` fault injection (exact `digestCalls == 1..7`), and
  *      unregistered provider tests (zero global `java.security.Security` mutation).
  *   2. Zero-per-hash-alloc `SlhDsaFastVerifier` parity against `#5385` Rule B Scheme 2
  *      and exact 3,823-tweakable-hash `CountingEngine` + multi-stage fingerprint sensitivity.
  *   3. Community `bench-slhdsa-node --quick` report integrity (pure ASCII, Discourse-safe,
  *      valid Locale.ROOT JSON, zero hostname/username/path leakage).
  *   4. Canonical `docs/rule-b-test-vectors.json` exact parity with `VaultDemoApp.buildRuleBVectorsJson()`.
  */
class SlhDsaNodeBenchmarkSpec extends AnyFunSuite {

  private final class GoodTestSha256DigestSpi extends MessageDigestSpi {
    private val delegate = MessageDigest.getInstance("SHA-256")
    override def engineUpdate(input: Byte): Unit = delegate.update(input)
    override def engineUpdate(input: Array[Byte], offset: Int, len: Int): Unit = delegate.update(input, offset, len)
    override def engineDigest(): Array[Byte] = delegate.digest()
    override def engineReset(): Unit = delegate.reset()
  }

  private final class PoisonSha256DigestSpi extends MessageDigestSpi {
    override def engineUpdate(input: Byte): Unit = ()
    override def engineUpdate(input: Array[Byte], offset: Int, len: Int): Unit = ()
    override def engineDigest(): Array[Byte] = new Array[Byte](32)
    override def engineReset(): Unit = ()
  }

  private final class FaultInjectingDigest(
      targetLen: Int,
      targetOccurrence: Int,
      onTrigger: () => Unit,
      onCall: () => Unit
  ) extends MessageDigest("SHA-256") {
    private val inner = MessageDigest.getInstance("SHA-256")
    private var curLen = 0
    private var matchCount = 0

    override def engineUpdate(input: Byte): Unit = {
      curLen += 1
      inner.update(input)
    }
    override def engineUpdate(input: Array[Byte], offset: Int, len: Int): Unit = {
      curLen += len
      inner.update(input, offset, len)
    }
    override def engineDigest(): Array[Byte] = {
      onCall()
      val out = inner.digest()
      val len = curLen
      curLen = 0
      if (len == targetLen) {
        matchCount += 1
        if (matchCount == targetOccurrence) {
          onTrigger()
          out(0) = (out(0) ^ 0x01).toByte
        }
      }
      out
    }
    override def engineReset(): Unit = {
      curLen = 0
      inner.reset()
    }
  }

  private final class ProviderlessValidDigest extends MessageDigest("SHA-256") {
    private val inner = MessageDigest.getInstance("SHA-256")
    override def engineUpdate(input: Byte): Unit = inner.update(input)
    override def engineUpdate(input: Array[Byte], offset: Int, len: Int): Unit = inner.update(input, offset, len)
    override def engineDigest(): Array[Byte] = inner.digest()
    override def engineReset(): Unit = inner.reset()
  }

  test("1. SlhDsaSha256Backend enforces provider pinning, 7-branch fault-isolated parity, and fail-closed fallback") {
    // Override parsing & overflow-safe medianOf
    assert(SlhDsaSha256Backend.parseModeOverride(null).isEmpty)
    assert(SlhDsaSha256Backend.parseModeOverride("auto").isEmpty)
    assert(SlhDsaSha256Backend.parseModeOverride("jvm").contains(SlhDsaSha256Backend.JvmMessageDigestBackend))
    assert(SlhDsaSha256Backend.parseModeOverride("pure").contains(SlhDsaSha256Backend.PureScalaMidstateBackend))
    assert(SlhDsaSha256Backend.medianOf(Array(Long.MinValue, Long.MaxValue)) == -1L)
    assert(SlhDsaSha256Backend.selectBackendFromSamples(Array(100L), Array(100L)) == SlhDsaSha256Backend.PureScalaMidstateBackend)
    assert(SlhDsaSha256Backend.selectBackendFromSamples(Array(99L), Array(100L)) == SlhDsaSha256Backend.JvmMessageDigestBackend)

    // All 7 verifyEngineParity branches fail fast on their exact digest call (1..7)
    val branchSpecs = Seq(
      ("empty-stream", 0, 1, 1),
      ("multiblock-stream-131B", 131, 1, 2),
      ("tweakF-102B", 102, 1, 3),
      ("tweakH-a-alias-118B", 118, 1, 4),
      ("tweakH-b-alias-118B", 118, 2, 5),
      ("tweakTl-T14-310B", 310, 1, 6),
      ("tweakTl-T35-646B", 646, 1, 7)
    )
    val pure = new PureScalaSha256Engine()
    branchSpecs.foreach { case (name, targetLen, occ, expectedCalls) =>
      var triggered = false
      var calls = 0
      val fd = new FaultInjectingDigest(targetLen, occ, () => triggered = true, () => calls += 1)
      val ok = SlhDsaSha256Backend.verifyEngineParity(SlhDsaSha256Backend.newJvmMessageDigestEngine(fd), pure)
      assert(!ok && triggered && calls == expectedCalls,
        s"Branch $name failed isolation: ok=$ok triggered=$triggered calls=$calls expected=$expectedCalls")

      for (mode <- Seq(None, Some(SlhDsaSha256Backend.JvmMessageDigestBackend))) {
        var modeTrig = false
        var modeCalls = 0
        val rep = SlhDsaSha256Backend.calibrateWithFactory(
          mode,
          () => new FaultInjectingDigest(targetLen, occ, () => modeTrig = true, () => modeCalls += 1)
        )
        assert(rep.selected == SlhDsaSha256Backend.PureScalaMidstateBackend && rep.parityStatus.contains(false) &&
          rep.pinnedProvider.isEmpty && modeTrig && modeCalls == expectedCalls,
          s"Mode $mode branch $name failed fail-closed isolation")
      }
    }

    // Providerless valid MessageDigest must pass raw parity yet fail closed on provider pinning
    val provLess = new ProviderlessValidDigest()
    assert(provLess.getProvider == null)
    assert(SlhDsaSha256Backend.verifyEngineParity(SlhDsaSha256Backend.newJvmMessageDigestEngine(provLess), pure))
    for (mode <- Seq(None, Some(SlhDsaSha256Backend.JvmMessageDigestBackend))) {
      val rep = SlhDsaSha256Backend.calibrateWithFactory(mode, () => new ProviderlessValidDigest())
      assert(rep.selected == SlhDsaSha256Backend.PureScalaMidstateBackend && rep.parityStatus.contains(false) && rep.pinnedProvider.isEmpty)
    }
    val fakeUnpinnedReport = SlhDsaSha256Backend.CalibrationReport(
      selected = SlhDsaSha256Backend.JvmMessageDigestBackend,
      overrideMode = Some(SlhDsaSha256Backend.JvmMessageDigestBackend),
      parityStatus = Some(true),
      pinnedProvider = None,
      jvmMedianNs = -1L,
      pureMedianNs = -1L,
      calibrationNanos = 1L
    )
    assert(SlhDsaSha256Backend.newEngineForReport(fakeUnpinnedReport).isInstanceOf[PureScalaSha256Engine])

    // Unregistered good & poison JCA providers (zero global java.security.Security mutation)
    val goodCreated = new AtomicInteger(0)
    val goodProvName = "SlhDsaBenchGoodTestProv"
    val goodProvider: Provider = new Provider(goodProvName, "1.0", "isolated test SHA-256") {
      putService(new Provider.Service(this, "MessageDigest", "SHA-256", classOf[GoodTestSha256DigestSpi].getName, null, null) {
        override def newInstance(constructorParameter: Any): AnyRef = {
          goodCreated.incrementAndGet()
          new GoodTestSha256DigestSpi()
        }
      })
    }
    assert(Security.getProvider(goodProvName) == null)
    val goodRep = SlhDsaSha256Backend.calibrateWithFactory(
      Some(SlhDsaSha256Backend.JvmMessageDigestBackend),
      () => MessageDigest.getInstance("SHA-256", goodProvider)
    )
    assert(goodRep.selected == SlhDsaSha256Backend.JvmMessageDigestBackend)
    assert(goodRep.pinnedProvider.contains(goodProvider))
    assert(goodCreated.get() == 2)
    val pinnedEng = SlhDsaSha256Backend.newEngineForReport(goodRep)
    assert(!pinnedEng.isInstanceOf[PureScalaSha256Engine])
    assert(goodCreated.get() == 3)
    assert(Security.getProvider(goodProvName) == null)

    val poisonProvName = "SlhDsaBenchPoisonTestProv"
    val poisonProvider: Provider = new Provider(poisonProvName, "1.0", "isolated corrupt SHA-256") {
      putService(new Provider.Service(this, "MessageDigest", "SHA-256", classOf[PoisonSha256DigestSpi].getName, null, null) {
        override def newInstance(constructorParameter: Any): AnyRef = new PoisonSha256DigestSpi()
      })
    }
    assert(Security.getProvider(poisonProvName) == null)
    for (mode <- Seq(None, Some(SlhDsaSha256Backend.JvmMessageDigestBackend))) {
      val badRep = SlhDsaSha256Backend.calibrateWithFactory(mode, () => MessageDigest.getInstance("SHA-256", poisonProvider))
      assert(badRep.selected == SlhDsaSha256Backend.PureScalaMidstateBackend && badRep.parityStatus.contains(false) && badRep.pinnedProvider.isEmpty)
    }
    assert(Security.getProvider(poisonProvName) == null)

    // Throwing & null digest factories fail closed to PureScala in both auto and forced JVM modes
    for (mode <- Seq(None, Some(SlhDsaSha256Backend.JvmMessageDigestBackend))) {
      val nullRep = SlhDsaSha256Backend.calibrateWithFactory(mode, () => null)
      assert(nullRep.selected == SlhDsaSha256Backend.PureScalaMidstateBackend && nullRep.parityStatus.contains(false) && nullRep.pinnedProvider.isEmpty)
      val throwRep = SlhDsaSha256Backend.calibrateWithFactory(mode, () => throw new java.security.NoSuchAlgorithmException("forced test failure"))
      assert(throwRep.selected == SlhDsaSha256Backend.PureScalaMidstateBackend && throwRep.parityStatus.contains(false) && throwRep.pinnedProvider.isEmpty)
    }

    // Unavailable pinned provider (no SHA-256 service) fails closed in newEngineForReport
    val emptyProv = new Provider("SlhDsaBenchEmptyTestProv", "1.0", "empty test provider") {}
    val unavailablePinnedRep = SlhDsaSha256Backend.CalibrationReport(
      selected = SlhDsaSha256Backend.JvmMessageDigestBackend,
      overrideMode = Some(SlhDsaSha256Backend.JvmMessageDigestBackend),
      parityStatus = Some(true),
      pinnedProvider = Some(emptyProv),
      jvmMedianNs = -1L,
      pureMedianNs = -1L,
      calibrationNanos = 1L
    )
    assert(SlhDsaSha256Backend.newEngineForReport(unavailablePinnedRep).isInstanceOf[PureScalaSha256Engine])
  }

  test("2. Pre-computed Rule B Scheme 2 1,143 B fixture matches live signDeterministic and exact 3,823-tw counts") {
    val bundledStream = SlhDsaNodeBenchmark.getClass.getResourceAsStream(SlhDsaNodeBenchmark.FixtureResourcePath)
    assert(bundledStream != null, s"Bundled resource ${SlhDsaNodeBenchmark.FixtureResourcePath} MUST exist on classpath")
    bundledStream.close()

    val (pk, msg, sig) = SlhDsaNodeBenchmark.loadOrSignFixture()
    assert(Base16.encode(pk) == SlhDsaNodeBenchmark.ExpectedRuleBPkHex)
    assert(msg.length == SlhDsaNodeBenchmark.FixtureMsgLength)
    assert(sig.length == SlhDsaFastVerifier.SigBytes)

    // Cross-check the bundled resource byte-for-byte against live deterministic signing
    val kp = SlhDsaNodeBenchmark.deriveRuleBKeyPair()
    assert(Arrays.equals(kp.pkBytes, pk))
    val liveSig = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(kp, msg)
    assert(Arrays.equals(sig, liveSig), "Bundled fixture signature must match live Rule B Scheme 2 signDeterministic byte-for-byte")

    // Exact 3,823-tw count & stage mutation sensitivity
    val ce = new SlhDsaNodeBenchmark.CountingEngine(new PureScalaSha256Engine())
    val baseFp = SlhDsaFastVerifier.benchmarkExactMax3823WithEngine(ce, pk, msg, sig)
    assert(baseFp == SlhDsaNodeBenchmark.ExpectedExact3823Fingerprint,
      s"Expected pinned Rule B 1,143 B exactMax3823 fingerprint ${SlhDsaNodeBenchmark.ExpectedExact3823Fingerprint}, got $baseFp")
    assert(ce.initPkSeedCalls == 1 && ce.shaFinishCalls == 2)
    assert(ce.tweakFCalls == 3584 && ce.tweakHCalls == 231 && ce.tweakTlCalls == 8)
    assert(ce.tweakFCalls + ce.tweakHCalls + ce.tweakTlCalls == 3823)
    assert(ce.pureCompressions == 3911L && ce.jvmCompressions == 7733L)

    // Mutate R (0), FORS (16), and each of the 7 XMSS layer starts -> every stage must alter baseFp
    val htBase = 16 + 14 * 13 * 16
    val layerStride = (35 + 9) * 16
    val probes = Seq(0, 16) ++ (0 until 7).map(l => htBase + l * layerStride)
    probes.foreach { off =>
      val mut = sig.clone()
      mut(off) = (mut(off) ^ 0x01).toByte
      val mutFp = SlhDsaFastVerifier.benchmarkExactMax3823Workload(pureScala = true, pk, msg, mut)
      assert(mutFp != baseFp, s"Mutating sig($off) did not alter exactMax3823 fingerprint")
    }
  }

  test("3. bench-slhdsa-node quick run produces pure-ASCII, Discourse-safe, anonymized report and Locale.ROOT JSON") {
    val res = SlhDsaNodeBenchmark.run(quick = true)
    assert(res.rows.size == 8)
    assert(res.exactMax3823Fingerprint == SlhDsaNodeBenchmark.ExpectedExact3823Fingerprint)
    assert(res.rows.forall(r => r.jitCost > 0 && r.medianUs > 0.0 && r.nsPerJitCost > 0.0 && r.blk8mMs > 0.0))
    assert(res.tweakCounts == (3584, 231, 8))
    assert(res.compressions == (3911L, 7733L))

    val discourse = SlhDsaNodeBenchmark.formatDiscourseReport(res)
    val json = SlhDsaNodeBenchmark.formatJsonReport(res)

    // Flag allowlist & free-text sanitizer must drop arbitrary paths/usernames
    val hostileFlags = Seq(
      "-XX:+UnlockDiagnosticVMOptions",
      "-XX:-UseSHA256Intrinsics",
      "-Dsigma.crypto.slhDsaSha256Backend=/Users/alice/secret",
      "-Dcustom.path=C:\\Users\\bob\\UseSHA256Intrinsics",
      "-Dsigma.crypto.slhDsaSha256Backend=pure"
    )
    val sanitizedFlags = SlhDsaNodeBenchmark.sanitizeJvmFlags(hostileFlags)
    assert(sanitizedFlags == "-XX:+UnlockDiagnosticVMOptions,-XX:-UseSHA256Intrinsics,-Dsigma.crypto.slhDsaSha256Backend=invalid,-Dsigma.crypto.slhDsaSha256Backend=pure")
    assert(!sanitizedFlags.contains("alice") && !sanitizedFlags.contains("bob") && !sanitizedFlags.contains("secret"))
    assert(SlhDsaNodeBenchmark.sanitizeToken("C:\\Users\\alice\\jdk") == "redacted")
    assert(SlhDsaNodeBenchmark.sanitizeToken("/Users/alice/jdk") == "redacted")

    // Short (<4 char) identities, post-stripping materialization, post-truncation match, and FQDN short-host match
    assert(SlhDsaNodeBenchmark.sanitizeTokenWithIdentities("OpenJDK pi", 64, "", "pi", "") == "redacted")
    assert(SlhDsaNodeBenchmark.sanitizeTokenWithIdentities("OpenJDK x", 64, "", "x", "") == "redacted")
    assert(SlhDsaNodeBenchmark.sanitizeTokenWithIdentities("OpenJDK b@o@b", 64, "", "bob", "") == "redacted")
    assert(SlhDsaNodeBenchmark.sanitizeTokenWithIdentities("OpenJDK " + ("a" * 53) + " piX", 64, "", "", "pi") == "redacted")
    assert(SlhDsaNodeBenchmark.sanitizeTokenWithIdentities("OpenJDK srvci-cache", 64, "/srv/ci-cache", "", "") == "redacted")
    assert(SlhDsaNodeBenchmark.sanitizeTokenWithIdentities("OpenJDK secretbox", 64, "", "", "secretbox.local") == "redacted")
    assert(SlhDsaNodeBenchmark.sanitizeTokenWithIdentities("OpenJDK 64-Bit Server VM", 64, "/home/pi", "pi", "pi.local") == "OpenJDK 64-Bit Server VM")

    // Pure ASCII, zero pipe-table separators, zero URLs, zero user.home / user.name / hostname leakage
    val userHome = Option(System.getProperty("user.home")).getOrElse("").trim
    val userName = Option(System.getProperty("user.name")).getOrElse("").trim
    val hostName = try { java.net.InetAddress.getLocalHost.getHostName.trim } catch { case scala.util.control.NonFatal(_) => "" }
    val hostShort = hostName.takeWhile(_ != '.')
    def hasWholeWord(text: String, needle: String): Boolean =
      needle.nonEmpty &&
        java.util.regex.Pattern
          .compile("(?i)(?:^|[^a-z0-9])" + java.util.regex.Pattern.quote(needle) + "(?:$|[^a-z0-9])")
          .matcher(text)
          .find()
    val hostFields = Seq(res.osName, res.osArch, res.javaVersion, res.javaVmName, res.pinnedProvider)
    for (field <- hostFields) {
      if (userHome.nonEmpty) assert(!field.toLowerCase(java.util.Locale.ROOT).contains(userHome.toLowerCase(java.util.Locale.ROOT)), s"Host field leaked user.home: $field")
      if (userName.nonEmpty) {
        assert(!hasWholeWord(field, userName), s"Host field leaked user.name: $field")
        if (userName.length >= 3) assert(!field.toLowerCase(java.util.Locale.ROOT).contains(userName.toLowerCase(java.util.Locale.ROOT)), s"Host field leaked user.name substring: $field")
      }
      for (h <- Seq(hostName, hostShort).filter(_.nonEmpty).distinct) {
        assert(!hasWholeWord(field, h), s"Host field leaked hostname: $field")
        if (h.length >= 3) assert(!field.toLowerCase(java.util.Locale.ROOT).contains(h.toLowerCase(java.util.Locale.ROOT)), s"Host field leaked hostname substring: $field")
      }
    }
    for (out <- Seq(discourse, json)) {
      assert(out.getBytes(StandardCharsets.UTF_8).forall(b => (b & 0xff) < 0x80), "Benchmark output must be pure ASCII")
      assert(!out.contains("|---") && !out.contains("http://") && !out.contains("https://"))
    }
    def countOccurrences(haystack: String, needle: String): Int = {
      if (needle.isEmpty) 0
      else {
        val h = haystack.toLowerCase(java.util.Locale.ROOT)
        val n = needle.toLowerCase(java.util.Locale.ROOT)
        var idx = 0
        var count = 0
        while ({ idx = h.indexOf(n, idx); idx >= 0 }) {
          count += 1
          idx += n.length
        }
        count
      }
    }
    def assertNoHomeLeakInRendered(rendered: String, baselineRendered: String, home: String, label: String): Unit = {
      if (home.nonEmpty) {
        val actual = countOccurrences(rendered, home)
        val baseline = countOccurrences(baselineRendered, home)
        assert(actual <= baseline, s"$label leaked user.home '$home' (actual=$actual > baseline=$baseline)")
      }
    }
    val baselineRes = res.copy(
      osName = "redacted",
      osArch = "redacted",
      javaVersion = "redacted",
      javaVmName = "redacted",
      pinnedProvider = "redacted",
      shaFlags = "default"
    )
    val baselineDiscourse = SlhDsaNodeBenchmark.formatDiscourseReport(baselineRes)
    val baselineJson = SlhDsaNodeBenchmark.formatJsonReport(baselineRes)
    assertNoHomeLeakInRendered(discourse, baselineDiscourse, userHome, "Discourse output")
    assertNoHomeLeakInRendered(json, baselineJson, userHome, "JSON output")
    // Regression: short home `/ji` matches static `ns/JitCost` in Discourse; baseline-delta check stays clean unless leaked in a host field
    assertNoHomeLeakInRendered(discourse, baselineDiscourse, "/ji", "Discourse output (/ji regression)")
    assertNoHomeLeakInRendered(json, baselineJson, "/ji", "JSON output (/ji regression)")
    val leakedDiscourse = SlhDsaNodeBenchmark.formatDiscourseReport(baselineRes.copy(osName = "/ji"))
    assert(countOccurrences(leakedDiscourse, "/ji") > countOccurrences(baselineDiscourse, "/ji"))
    // Verify Locale.ROOT JSON decimals (no French/European decimal commas inside numbers)
    assert(json.contains("\"format\": \"ergo-slhdsa-node-bench/v1\""))
    assert(!json.matches("(?s).*\"medianUs\":\\s*[0-9]+,[0-9]+.*"), "JSON numbers must use Locale.ROOT decimal dots")
    info(s"[NODE BENCH SMOKE] selected=${res.selectedBackend} provider=${res.pinnedProvider} fp=${res.exactMax3823Fingerprint} rows=${res.rows.size}")
  }

  test("4. Pinned docs/rule-b-test-vectors.json matches VaultDemoApp.buildRuleBVectorsJson() byte-for-byte") {
    val pinnedPath = Paths.get("docs/rule-b-test-vectors.json")
    assert(Files.exists(pinnedPath), "docs/rule-b-test-vectors.json must exist")
    val diskRaw = new String(Files.readAllBytes(pinnedPath), StandardCharsets.UTF_8).replace("\r\n", "\n").trim
    val liveRaw = VaultDemoApp.buildRuleBVectorsJson().replace("\r\n", "\n").trim
    assert(diskRaw == liveRaw, "docs/rule-b-test-vectors.json is out of sync with VaultDemoApp.buildRuleBVectorsJson()")
    assert(diskRaw.getBytes(StandardCharsets.UTF_8).forall(b => (b & 0xff) < 0x80), "docs/rule-b-test-vectors.json must be pure ASCII")
  }
}
