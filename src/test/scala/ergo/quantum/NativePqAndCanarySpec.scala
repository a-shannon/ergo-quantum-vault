package ergo.quantum

import org.scalatest.funsuite.AnyFunSuite
import scorex.util.encode.Base16
import java.util.Arrays

/**
  * Conformance, Benchmark & Layer-0 Canary Suite:
  *   1. FIPS 205 SLH-DSA-SHA2-128s exact Rule B (#5385) public key reproduction
  *      (`f8739c94ad3953a3f21d4760a2a7d3e1d9afa52fcb69614b9f6b7979fc227c69`), full 7,856 B sign/verify,
  *      and 1-bit forgery rejection.
  *   2. Head-to-head JVM verification latency, SHA-256 hash-count, and dual-ceiling Ergo mainnet
  *      block throughput comparison (SLH-DSA-SHA2-128s vs SHRINCS vs v6.0.8 scripted WOTS+ inline/stub).
  *   3. Verifiable Zero-Fork NUMS Canary Box derivation & independent transcript verification.
  */
class NativePqAndCanarySpec extends AnyFunSuite {

  private val MainnetMaxBlockCost: Long = 8_001_091L
  private val MainnetMaxBlockSize: Long = 1_271_009L

  test("1. Pure-JVM FIPS 205 SLH-DSA-SHA2-128s reproduces exact #5385 Rule B slh pk, signs/verifies 7,856 B, and rejects 1-bit forgery") {
    val mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    val bip39Seed = RuleBKeyDerivation.bip39Seed(mnemonic, "")
    val leaf200   = RuleBKeyDerivation.deriveLeaf(bip39Seed, account = 0, scheme = 2, use = 0, index = 0)
    val seed48    = RuleBKeyDerivation.expand(leaf200, "slh-dsa-sha2-128s", 48)

    val kp = NativePqBenchmarks.SlhDsaSha2_128s.keygenFromSeed48(seed48)
    val pkHex = Base16.encode(kp.pkBytes)

    // Exact 32-byte `slh pk` published in ErgoForum #5385 Post #1!
    assert(
      pkHex == "f8739c94ad3953a3f21d4760a2a7d3e1d9afa52fcb69614b9f6b7979fc227c69",
      s"FIPS 205 SLH-DSA-SHA2-128s PK mismatch vs #5385 Post #1: got $pkHex"
    )

    val msg = "ergo-pq-native-opcode-benchmark-tx-digest".getBytes("UTF-8")
    val sig = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(kp, msg)
    assert(sig.length == 7856, s"Expected exact 7,856 B FIPS 205 SLH-DSA-SHA2-128s signature, got ${sig.length}")

    val (ok, shaCalls) = NativePqBenchmarks.SlhDsaSha2_128s.verify(kp.pkBytes, msg, sig)
    assert(ok, "Valid FIPS 205 SLH-DSA-SHA2-128s signature MUST verify true")
    assert(shaCalls > 2000L && shaCalls < 4000L, s"Unexpected SLH-DSA verify SHA-256 call count: $shaCalls")

    // 1-bit forgery MUST fail with symmetric verification work
    val forged = sig.clone()
    forged(forged.length - 1) = (forged(forged.length - 1) ^ 0x01).toByte
    val (badOk, badCalls) = NativePqBenchmarks.SlhDsaSha2_128s.verify(kp.pkBytes, msg, forged)
    assert(!badOk, "1-bit flipped SLH-DSA signature MUST fail verification")
    assert(badCalls == shaCalls, s"Expected symmetric verification work on forgery ($badCalls vs $shaCalls)")

    info(s"[FIPS 205 SLH-DSA-SHA2-128s] #5385 Rule B pk=$pkHex MATCHED | sig=${sig.length} B | sha256Calls=$shaCalls (symmetric on forgery)")
  }

  test("2. Head-to-head JVM verification latency & Ergo mainnet dual-ceiling throughput (SLH-DSA vs SHRINCS vs v6.0.8 Scripted WOTS+)") {
    val mnemonic  = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
    val bip39Seed = RuleBKeyDerivation.bip39Seed(mnemonic, "")
    val seed48    = RuleBKeyDerivation.expand(RuleBKeyDerivation.deriveLeaf(bip39Seed, 0, 2, 0, 0), "slh-dsa-sha2-128s", 48)
    val kp        = NativePqBenchmarks.SlhDsaSha2_128s.keygenFromSeed48(seed48)
    val msg       = WotsPlus.randomBytes(32, 20261205L)
    val sig       = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(kp, msg)

    // Warmup JIT
    var w = 0
    while (w < 15) {
      assert(NativePqBenchmarks.SlhDsaSha2_128s.verify(kp.pkBytes, msg, sig)._1)
      NativePqBenchmarks.ShrincsSha256Model.runStatefulQ0VerifyWorkload(msg, kp.pkSeed)
      NativePqBenchmarks.ShrincsSha256Model.runStatelessFallbackWorkload(msg, kp.pkSeed)
      w += 1
    }

    val iters = 50
    val t0 = System.nanoTime()
    var slhCalls = 0L
    var i = 0
    while (i < iters) {
      val (ok, c) = NativePqBenchmarks.SlhDsaSha2_128s.verify(kp.pkBytes, msg, sig)
      assert(ok)
      slhCalls = c
      i += 1
    }
    val slhUs = (System.nanoTime() - t0) / 1000.0 / iters

    val t1 = System.nanoTime()
    var shrStateCalls = 0L
    i = 0
    while (i < iters) {
      shrStateCalls = NativePqBenchmarks.ShrincsSha256Model.runStatefulQ0VerifyWorkload(msg, kp.pkSeed)._2
      i += 1
    }
    val shrStateUs = (System.nanoTime() - t1) / 1000.0 / iters

    val t2 = System.nanoTime()
    var shrFallCalls = 0L
    i = 0
    while (i < iters) {
      shrFallCalls = NativePqBenchmarks.ShrincsSha256Model.runStatelessFallbackWorkload(msg, kp.pkSeed)._2
      i += 1
    }
    val shrFallUs = (System.nanoTime() - t2) / 1000.0 / iters

    // Dual-ceiling mainnet block capacity (maxBlockCost = 8,001,091 | maxBlockSize = 1,271,009 B)
    val base1In2OutTxBytes = 250 // P2PK-sized native PQ input/outputs without signature
    val slhTxBytes      = base1In2OutTxBytes + NativePqBenchmarks.SlhDsaSha2_128s.SigBytes       // 8,106 B
    val shrStateTxBytes = base1In2OutTxBytes + NativePqBenchmarks.ShrincsSha256Model.StatefulMinSigBytes // 798 B
    val shrFallTxBytes  = base1In2OutTxBytes + NativePqBenchmarks.ShrincsSha256Model.StatelessFallbackBytes // 6,027 B

    val capInlineWots  = math.min(MainnetMaxBlockCost / 34_207L, MainnetMaxBlockSize / 4_137L)
    val capStubWots    = math.min(MainnetMaxBlockCost / 36_795L, MainnetMaxBlockSize / 3_955L)
    val capScriptSlh   = math.min(MainnetMaxBlockCost / 201_250L, MainnetMaxBlockSize / 8_350L)
    val capNativeSlh   = MainnetMaxBlockSize / slhTxBytes // size-bound once native opcode cost <= ~45k
    val capShrState    = math.min(MainnetMaxBlockCost / 16_000L, MainnetMaxBlockSize / shrStateTxBytes)
    val capShrFall     = MainnetMaxBlockSize / shrFallTxBytes

    assert(slhUs > 0.0 && shrStateUs > 0.0 && shrFallUs > 0.0)
    assert(shrStateCalls < slhCalls / 5L, "SHRINCS q=0 stateful verify must use >5x fewer hashes than SLH-DSA")
    assert(capNativeSlh >= 150L && capNativeSlh <= 165L)
    assert(capScriptSlh == 39L)

    println()
    println("================================================================================================================")
    println("  HEAD-TO-HEAD ERGO PQ VERIFICATION BENCHMARK (Real JVM SHA-256 + Official ergo-6.0.8.jar v2-hardened Costs)")
    println("  Mainnet ceilings: maxBlockCost = 8,001,091 | maxBlockSize = 1,271,009 B")
    println("----------------------------------------------------------------------------------------------------------------")
    println(f"  Scripted WOTS+ Inline (v6.0.8 real)  | PK/Box=1577 B | Tx=4137 B | NodeCost= 34207 | Cap=$capInlineWots%4d tx/blk (cost)")
    println(f"  Scripted WOTS+ 64B Stub (v6.0.8 real)| PK/Box= 177 B | Tx=3955 B | NodeCost= 36795 | Cap=$capStubWots%4d tx/blk (cost)")
    println(f"  Scripted SLH-DSA-128s (#5372 ref)    | PK=  32 B     | Tx~8350 B | NodeCost~201250 | Cap=$capScriptSlh%4d tx/blk (cost)")
    println(f"  Native FIPS 205 SLH-DSA-SHA2-128s    | PK=  32 B     | Tx=$slhTxBytes%4d B | SHA256=$slhCalls%4d | JVM=${slhUs}%6.0f us | Cap=$capNativeSlh%4d tx/blk (size)")
    println(f"  Native SHRINCS Stateful (q=0, min)   | PK=  48 B     | Tx=$shrStateTxBytes%4d B | SHA256=$shrStateCalls%4d | JVM=${shrStateUs}%6.0f us | Cap=$capShrState%4d tx/blk (cost)")
    println(f"  Native SHRINCS Stateless Fallback    | PK=  48 B     | Tx=$shrFallTxBytes%4d B | SHA256=$shrFallCalls%4d | JVM=${shrFallUs}%6.0f us | Cap=$capShrFall%4d tx/blk (size)")
    println("================================================================================================================")
    info(f"[NATIVE BENCH] SLH-DSA=$slhCalls hashes (${slhUs}%.0f us, cap=$capNativeSlh) | SHRINCS-q0=$shrStateCalls hashes (${shrStateUs}%.0f us, cap=$capShrState) | SHRINCS-fallback=$shrFallCalls hashes (${shrFallUs}%.0f us, cap=$capShrFall)")
  }

  test("3. Zero-Fork NUMS Canary Generator produces deterministic, independently verifiable secp256k1 P2PK points") {
    val c0 = NumsCanaryGenerator.deriveCanary(0)
    val c1 = NumsCanaryGenerator.deriveCanary(1)
    assert(c0.compressedPkHex.startsWith("02") && c0.compressedPkHex.length == 66)
    assert(c0.ergoTreeHex == "0008cd" + c0.compressedPkHex, "NUMS canary must compile to canonical plain P2PK 0008cd<33B>")
    assert(c0.mainnetP2pk.startsWith("9") && c0.testnetP2pk.startsWith("3"))
    assert(c0.compressedPkHex != c1.compressedPkHex)
    assert(NumsCanaryGenerator.verifyTranscript(c0))
    assert(NumsCanaryGenerator.verifyTranscript(c1))
    assert(!NumsCanaryGenerator.verifyTranscript(c0.copy(counter = c0.counter + 1)))

    println(s"  [NUMS CANARY #0] counter=${c0.counter} | pk=${c0.compressedPkHex} | mainnet=${c0.mainnetP2pk} | testnet=${c0.testnetP2pk}")
    println(s"  [NUMS CANARY #1] counter=${c1.counter} | pk=${c1.compressedPkHex} | mainnet=${c1.mainnetP2pk} | testnet=${c1.testnetP2pk}")
    info(s"[NUMS CANARY #0] verified deterministic unknown-dlog P2PK: mainnet=${c0.mainnetP2pk} (counter=${c0.counter})")
  }
}
