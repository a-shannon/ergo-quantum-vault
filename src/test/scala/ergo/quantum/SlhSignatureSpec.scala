package ergo.quantum

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Paths}
import java.security.MessageDigest

import org.scalatest.funsuite.AnyFunSuite
import scorex.util.encode.Base16
import sigma.Coll
import sigma.Extensions.ArrayOps
import sigma.VersionContext
import sigma.ast.{BlockValue, SInt, ValDef, ValUse}
import sigma.crypto.CryptoConstants
import sigma.data.{CAnyValue, CGroupElement}

import scala.util.{Random, Using}

class SlhSignatureSpec extends AnyFunSuite {
  import QuantumVaultContracts._
  import StatelessSlhDsaVaults._

  private lazy val kernels = SlhIndexModel.compiled()
  private val edges = Vector(0, 1, 2, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 129, 254, 255)
  private type Observation = (Int, Int, Coll[Byte])
  private type Change = (String, String, String) => SlhSignatureModel

  private def checkRead(read: Observation, signature: Array[Byte], start: Int): Unit = {
    val (from, until, actual) = read
    assert(from == start && until == start + 16, s"Expected [$start,${start + 16}), got [$from,$until)")
    assert(actual.toArray.sameElements(signature.slice(start, start + 16)))
  }

  private def scripts = {
    val key = Array.tabulate(32)(_.toByte)
    val classical = CGroupElement(CryptoConstants.dlogGroup.generator)
    Seq(
      (StatelessSlhDsaPureScript, pureEnv(key, mainnet = false)),
      (StatelessSlhDsaHybridScript, hybridEnv(classical, key, Array.fill[Byte](32)(42), mainnet = false))
    )
  }

  private def variants(label: String)(check: (SlhSignatureModel, Change) => Unit): Unit = {
    def hash(bytes: Array[Byte]): String = Base16.encode(MessageDigest.getInstance("SHA-256").digest(bytes))
    Using.resource(Files.newBufferedWriter(Paths.get("target", s"slh-$label-mutations.txt"), UTF_8)) { log =>
      scripts.zip(kernels).zipWithIndex.foreach { case (((originalText, env), parent), variant) =>
        val script = originalText.replace("\r\n", "\n")
        def change(rule: String, before: String, after: String): SlhSignatureModel = {
          assert(script.indexOf(before) >= 0 && script.indexOf(before) == script.lastIndexOf(before), rule)
          val modified = script.replace(before, after)
          val bytes = serializeStandaloneVerifier(compileV6(modified, env)._1)
          assert(hash(bytes) != parent.hash, rule)
          log.write(Seq(rule, before, after, hash(script.getBytes(UTF_8)), hash(modified.getBytes(UTF_8)),
            parent.hash, hash(bytes)).map(_.replace("\n", "\\n")).mkString("\t") + "\n")
          val mutant = new SlhIndexModel.Kernel(bytes)
          assert(mutant.signature.definitions != parent.signature.definitions, rule)
          intercept[IllegalArgumentException] { SlhIndexModel.generate(kernels.updated(variant, mutant)) }
          mutant.signature
        }
        check(parent.signature, change)
      }
    }
  }

  private def rejected(change: Change)(rule: String, before: String, after: String, reason: String): Unit = {
    val failure = withClue(s"$rule: ") { intercept[IllegalArgumentException] { change(rule, before, after) } }
    assert(failure.getMessage.contains(reason), rule)
  }

  test("the length guard and all 491 compiled signature reads match a sequential FIPS 205 cursor") {
    VersionContext.withVersions(3, 3) {
      val signature = Array.tabulate(7856)(position =>
        (if (position % 16 == 0) position / 4096 else position / 16).toByte)
      val bytes = signature.toColl
      kernels.foreach { kernel =>
        val model = kernel.signature
        for (size <- Seq(0, 1, 15, 16, 2927, 2928, 7855, 7856, 7857, 8192)) {
          assert(model.acceptsSize(new Array[Byte](size).toColl) == (size == 7856))
        }
        var cursor = 0
        def next(read: Observation): Unit = {
          checkRead(read, signature, cursor)
          cursor += 16
        }
        next(model.randomizer.observe(bytes))
        for (lane <- 0 until 14) {
          next(model.forsSecret.observe(bytes, lane))
          for (level <- 0 until 12) next(model.forsAuth.observe(bytes, lane, level))
        }
        assert(cursor == 2928)
        for (layer <- 0 until 7) {
          for (chain <- 0 until 35) next(model.wotsPart.observe(bytes, layer, chain))
          for (level <- 0 until 9) next(model.xmssAuth.observe(bytes, layer, level))
        }
        assert(cursor == signature.length)
      }
    }
  }

  test("single changes to the guard, slice endpoints, strides and XMSS loop reach the intended check") {
    VersionContext.withVersions(3, 3) {
      val bytes = new Array[Byte](7856).toColl
      variants("layout") { (parent, change) =>
        val shifted = change("length", "sigOpt.get.size == 7856", "sigOpt.get.size == 7857")
        assert(parent.acceptsSize(bytes) && !shifted.acceptsSize(bytes))
        assert(shifted.acceptsSize(new Array[Byte](7857).toColl))
        val guard = "signature length guard"
        rejected(change)("slot", "getVar[Coll[Byte]](1)", "getVar[Coll[Byte]](5)", guard)
        rejected(change)("presence", "&& sigOpt.isDefined &&", "&& !sigOpt.isDefined &&", guard)
        val fallback = "sigmaProp(false)\n    }\n  } else {"
        rejected(change)("fallback", fallback, fallback.replace("false", "true"), guard)
        rejected(change)("extra-read", "r ++ pkSeed ++ pkRoot", "r ++ sig ++ pkSeed ++ pkRoot", "signature reads")
        rejected(change)("xmss-count", "idx35.slice(0, 9)", "idx35.slice(0, 8)", "9-step fold")
        rejected(change)("chain-count", "idx35.fold(emptyBytes", "idx35.slice(0, 34).fold(emptyBytes", "35-chain fold")
        def moved(rule: String, before: String, after: String)(select: SlhSignatureModel => Observation): Unit = {
          val mutant = change(rule, before, after)
          val baseline = select(parent)
          val actual = select(mutant)
          assert(actual._1 != baseline._1 || actual._2 != baseline._2, rule)
        }
        moved("random-start", "sig.slice(0, 16)", "sig.slice(1, 16)")(_.randomizer.observe(bytes))
        moved("random-end", "sig.slice(0, 16)", "sig.slice(0, 15)")(_.randomizer.observe(bytes))
        moved("fors-start", "16 + i * 208", "17 + i * 208")(_.forsSecret.observe(bytes, 0))
        moved("fors-step", "16 + i * 208", "16 + i * 207")(_.forsSecret.observe(bytes, 13))
        moved("fors-key-end", "tOff, tOff + 16", "tOff, tOff + 15")(_.forsSecret.observe(bytes, 0))
        moved("fors-path-start", "tOff + 16 + j", "tOff + 15 + j")(_.forsAuth.observe(bytes, 0, 0))
        moved("fors-path-step", "j * 16", "j * 15")(_.forsAuth.observe(bytes, 13, 11))
        moved("ht-start", "2928 + layer", "2927 + layer")(_.wotsPart.observe(bytes, 0, 0))
        moved("ht-step", "layer * 704", "layer * 703")(_.xmssAuth.observe(bytes, 6, 8))
        moved("wots-step", "cIdx * 16", "cIdx * 15")(_.wotsPart.observe(bytes, 0, 34))
        moved("wots-end", "sOff, sOff + 16", "sOff, sOff + 15")(_.wotsPart.observe(bytes, 0, 0))
        moved("xmss-start", "layerOff + 560", "layerOff + 559")(_.xmssAuth.observe(bytes, 0, 0))
        moved("xmss-step", "k * 16", "k * 15")(_.xmssAuth.observe(bytes, 6, 8))
        val authRead = "\n            val auth    = sig.slice(aOff, aOff + "
        val forsRead = "tOff + 16 + j * 16" + authRead
        val xmssRead = "layerOff + 560 + k * 16" + authRead
        moved("fors-path-end", forsRead + "16)", forsRead + "15)")(_.forsAuth.observe(bytes, 13, 11))
        val extended = change("xmss-end", xmssRead + "16)", xmssRead + "17)")
        val original = parent.xmssAuth.observe(bytes, 6, 8)
        val last = extended.xmssAuth.observe(bytes, 6, 8)
        assert(original._2 == 7856 && last._1 == 7840 && last._2 == 7857)
        assert(last._3.length == 16 && last._3.toArray.sameElements(original._3.toArray))
      }
    }
  }

  test("5120 synthetic signatures exercise each compiled slice and emit raw bounds for Lean") {
    VersionContext.withVersions(3, 3) {
      val random = new Random(0x205491L)
      val lengths = Vector(0, 1, 15, 16, 2927, 2928, 7855, 7856, 7857, 8192)
      Using.resource(Files.newBufferedWriter(Paths.get("target", "slh-layout-vectors.txt"), UTF_8)) { output =>
        for (row <- 0 until 5120) {
          val edge = row < 3072
          def index(limit: Int): Int = if (edge) Vector(0, 1, limit - 2, limit - 1)(random.nextInt(4))
            else random.nextInt(limit)
          val size = if (edge) lengths(row % lengths.size) else random.nextInt(8193)
          val sample = new Array[Byte](size).toColl
          val lane = index(14)
          val level = index(12)
          val layer = index(7)
          val chain = index(35)
          val height = index(9)
          val signature = if (edge) Array.fill(7856)(edges(random.nextInt(edges.size)).toByte)
            else Array.fill(7856)(random.nextInt(256).toByte)
          val bytes = signature.toColl
          val expected = Seq(0, 1 + 13 * lane, 2 + 13 * lane + level, 183 + 44 * layer + chain, 218 + 44 * layer + height)
          val observations = kernels.map { kernel =>
            val model = kernel.signature
            val accepted = model.acceptsSize(sample)
            assert(accepted == (size == 7856))
            val reads = Seq(model.randomizer.observe(bytes), model.forsSecret.observe(bytes, lane),
              model.forsAuth.observe(bytes, lane, level), model.wotsPart.observe(bytes, layer, chain),
              model.xmssAuth.observe(bytes, layer, height))
            reads.zip(expected).foreach { case (read, slot) => checkRead(read, signature, slot * 16) }
            (if (accepted) 1 else 0) +: reads.flatMap(read => Seq(read._1, read._2))
          }
          assert(observations.head == observations.last)
          output.write((Seq(size, lane, level, layer, chain, height) ++ observations.head).mkString(" ") + "\n")
        }
      }
    }
  }

  private def forChecksum(total: Int): Array[Byte] = {
    val digits = Array.tabulate(32)(position => 15 - (total - position * 15).max(0).min(15))
    Array.tabulate(16)(index => (digits(2 * index) * 16 + digits(2 * index + 1)).toByte)
  }

  private def wotsReference(node: Array[Byte]): Vector[Int] = {
    def base16(bytes: Array[Byte], count: Int): Vector[Int] = {
      val value = BigInt(1, bytes)
      Vector.tabulate(count)(index => ((value >> (8 * bytes.length - 4 * (index + 1))) & 15).toInt)
    }
    val digits = base16(node, 32)
    val total = digits.map(15 - _).sum
    val aligned = ByteBuffer.allocate(2).putShort((total << 4).toShort).array()
    Vector(total) ++ digits ++ base16(aligned, 3)
  }

  test("5120 WOTS nodes cover all 481 possible sums and the 35 digits consumed by the chain fold") {
    VersionContext.withVersions(3, 3) {
      kernels.foreach { kernel =>
        for (size <- Seq(15, 17)) {
          intercept[IllegalArgumentException] { kernel.signature.observeWots(new Array[Byte](size).toColl) }
        }
      }
      val random = new Random(0x205035L)
      val constants = edges.filterNot(value => value == 0 || value == 255)
      val seen = scala.collection.mutable.HashSet.empty[Vector[Byte]]
      Using.resource(Files.newBufferedWriter(Paths.get("target", "slh-wots-vectors.txt"), UTF_8)) { output =>
        for (row <- 0 until 5120) {
          val node = if (row < constants.length) Array.fill(16)(constants(row).toByte)
          else if (row < 3072) Array.fill(16)(edges(random.nextInt(edges.size)).toByte)
          else if (row < 3553) forChecksum(row - 3072)
          else Array.fill(16)(random.nextInt(256).toByte)
          assert(seen.add(node.toVector), s"Repeated WOTS node in row $row")
          val expected = wotsReference(node)
          if (row >= 3072 && row < 3553) assert(expected.head == row - 3072)
          val observed = kernels.map(_.signature.observeWots(node.toColl))
          observed.zipWithIndex.foreach { case (actual, variant) =>
            assert(actual == expected, s"row=$row variant=$variant")
          }
          output.write(node.iterator.map(_ & 255).mkString(" ") + " " + observed.head.mkString(" ") + "\n")
        }
      }
    }
  }

  test("WOTS step inlining follows transitive inputs and rejects an unused binding") {
    val bindings = IndexedSeq(ValDef(2, ValUse(1, SInt)), ValDef(3, ValUse(2, SInt)))
    assert(SlhIndexModel.liveInputs(BlockValue(bindings, ValUse(3, SInt))) == Set(1))
    val failure = intercept[IllegalArgumentException] {
      SlhIndexModel.liveInputs(BlockValue(bindings, ValUse(2, SInt)))
    }
    assert(failure.getMessage.contains("Unused binding 3"))
  }

  private def checkChain(key: Array[Byte], start: Array[Byte], state: Long, layer: Int, chain: Int,
      source: Either[Int, Coll[Byte]], probe: Int): SlhChainTrace = {
    val digit = source.fold(identity, message => wotsReference(message.toArray)(chain + 1))
    val signature = new Array[Byte](7856)
    Array.copy(start, 0, signature, (183 + layer * 44 + chain) * 16, 16)
    val steps = (digit until 15).toVector
    def reference(node: Array[Byte], step: Int): Array[Byte] = {
      val address = ByteBuffer.allocate(32).putInt(layer).putInt(0).putLong(state / 512).putInt(0)
        .putInt((state % 512).toInt).putInt(chain).putInt(step).array()
      ByteBuffer.allocate(102).put(key, 0, 16).put(new Array[Byte](48))
        .put(address, 3, 1).put(address, 8, 8).put(address, 19, 13).put(node).array()
    }
    val hash = MessageDigest.getInstance("SHA-256")
    val inputs = Vector.newBuilder[Vector[Byte]]
    val end = steps.foldLeft(start) { (node, step) =>
      val input = reference(node, step)
      inputs += input.toVector
      hash.digest(input).take(16)
    }
    val expected = SlhChainTrace(digit, steps, reference(start, probe).toVector, inputs.result(), end.toVector)
    val observed = kernels.map(_.signature.observeChain(key.toColl, signature.toColl, state, layer, chain, source, probe))
    observed.zipWithIndex.foreach { case (actual, variant) =>
      withClue(s"layer=$layer state=$state chain=$chain digit=$digit variant=$variant: ") {
        assert(actual.digit == digit && actual.steps == steps)
        assert(actual.probe == expected.probe)
        assert(actual.inputs == expected.inputs)
        assert(actual.end == expected.end)
      }
    }
    observed.head
  }

  test("all 3920 layer, chain and injected digit combinations match the WOTS chain reference") {
    VersionContext.withVersions(3, 3) {
      val key = Array.tabulate(32)(_.toByte)
      var calls = 0
      for (layer <- 0 until 7; chain <- 0 until 35; digit <- 0 until 16) {
        val start = Array.tabulate(16)(index => (chain + 35 * layer + index).toByte)
        val actual = checkChain(key, start, Long.MaxValue >> (layer * 9), layer, chain, Left(digit), 14)
        if (digit == 15) assert(actual.inputs.isEmpty && actual.end == start.toVector)
        if (digit == 0) assert(actual.inputs.size == 15 && actual.probe == actual.inputs.head.updated(85, 14.toByte))
        calls += actual.inputs.size
      }
      assert(calls == 29400)
    }
  }

  test("5120 compiled digit lookups, schedules and WOTS hash inputs match the full-address reference") {
    VersionContext.withVersions(3, 3) {
      val random = new Random(0x205015L)
      val states = Vector(0L, 1L, 2L, 127L, 128L, 255L, 256L, 510L, 511L, 512L, 513L,
        65535L, 65536L, Long.MaxValue - 1, Long.MaxValue) ++
        (0 until 7).flatMap { index =>
          val transition = 1L << (9 + index * 8)
          Seq(transition - 1, transition, transition + 1)
        }
      val seen = scala.collection.mutable.Set.empty[Int]
      var calls = 0
      Using.resource(Files.newBufferedWriter(Paths.get("target", "slh-chain-vectors.txt"), UTF_8)) { output =>
        for (row <- 0 until 5120) {
          val edge = row < 3072
          def draw(limit: Int): Int = if (edge) {
            val choices = Vector(0, 1, 2, limit / 2, limit - 2, limit - 1)
            choices(random.nextInt(choices.size))
          } else random.nextInt(limit)
          def bytes(count: Int): Array[Byte] = Array.fill(count) {
            (if (edge) edges(random.nextInt(edges.size)) else random.nextInt(256)).toByte
          }
          val state = if (edge) states(row % states.size) else random.nextLong() & Long.MaxValue
          val layer = draw(7)
          val chain = draw(35)
          val probe = draw(15)
          val key = bytes(32)
          val start = bytes(16)
          val message = bytes(16)
          val actual = checkChain(key, start, state, layer, chain, Right(message.toColl), probe)
          seen += actual.digit
          calls += actual.inputs.size
          val octets = (key ++ start ++ message).map(_ & 255)
          val values = Vector(actual.digit, actual.steps.size) ++ actual.steps.padTo(15, 15) ++ actual.probe.map(_ & 255)
          output.write(s"$layer $state $chain $probe " + octets.mkString(" ") + " " + values.mkString(" ") + "\n")
        }
      }
      assert(seen == (0 until 16).toSet)
      info(s"$calls WOTS steps per variant with compiled node digits, excluding isolated probes")
    }
  }

  test("WOTS chain padding requires the length and content of the compiled constant independently") {
    VersionContext.withVersions(3, 3) {
      scripts.foreach { case (script, env) =>
        def malformed(padding: Array[Byte], reason: String): Unit = {
          val modified = env.updated("pad48", CAnyValue(padding.toColl))
          val bytes = serializeStandaloneVerifier(compileV6(script, modified)._1)
          val failure = intercept[IllegalArgumentException] { new SlhIndexModel.Kernel(bytes) }
          assert(failure.getMessage.contains(reason))
        }
        malformed(new Array[Byte](47), "WOTS padding length")
        malformed(new Array[Byte](47) :+ 1.toByte, "WOTS padding content")
      }
    }
  }

  test("WOTS chain extraction binds the key slice, padding, address fields, hash and accumulator") {
    VersionContext.withVersions(3, 3) {
      variants("chain") { (parent, change) =>
        def probe(model: SlhSignatureModel): Vector[Byte] = model.observeChain(Array.tabulate(32)(_.toByte).toColl,
          new Array[Byte](7856).toColl, 0x123456789abcdefL, 6, 34, Left(14), 13).probe
        def changed(rule: String, before: String, after: String, position: Int): Unit = {
          val mutant = change(rule, before, after)
          assert(probe(mutant)(position) != probe(parent)(position), rule)
        }
        changed("seed", "activePk.slice(0, 16)", "activePk.slice(1, 17)", 0)
        changed("layer-value", "val whPrefix = ltPrefix ++", "val whPrefix = pkPad ++ Coll(0.toByte) ++ longToByteArray(curTree) ++", 64)
        changed("type", "ltPrefix ++ Coll(0.toByte)", "ltPrefix ++ Coll(5.toByte)", 73)
        changed("leaf-value", "whPrefix ++ cIdx.toBytes", "ltPrefix ++ Coll(0.toByte) ++ cIdx.toBytes ++ cIdx.toBytes", 77)
        changed("chain", "whPrefix ++ cIdx.toBytes", "whPrefix ++ curLeaf.toBytes", 81)
        changed("step", "cPrefix ++ s.toBytes", "cPrefix ++ curLeaf.toBytes", 85)
        rejected(change)("initial", "fold(sigC, {", "fold(sigC.slice(0, 15), {", "WOTS initial signature slice")
        rejected(change)("key-source", "pkSeed ++ pad48", "digest.slice(0, 16) ++ pad48", "WOTS public key source")
        rejected(change)("layer", "Coll(layer.toByte)", "layer.toBytes", "WOTS integer field")
        rejected(change)("tree-source", "longToByteArray(curTree)", "longToByteArray(curFull)", "shared hypertree parent binding")
        rejected(change)("tree-id", "val whPrefix = ltPrefix ++",
          "val whPrefix = pkPad ++ Coll(layer.toByte) ++ longToByteArray(curFull) ++", "WOTS parent id")
        rejected(change)("tree", "longToByteArray(curTree)", "longToByteArray(curTree.bitwiseAnd(511L))", "WOTS address field")
        rejected(change)("leaf", "ltPrefix ++ Coll(0.toByte) ++ leafB", "ltPrefix ++ Coll(0.toByte) ++ layer.toBytes", "WOTS integer field")
        rejected(change)("order", "s.toBytes ++ x", "x ++ s.toBytes", "WOTS seed")
        rejected(change)("accumulator", "s.toBytes ++ x", "s.toBytes ++ pkSeed", "WOTS seed")
        rejected(change)("algorithm", "sha256(cPrefix", "blake2b256(cPrefix", "WOTS SHA-256")
        rejected(change)("truncate", "s.toBytes ++ x).slice(0, 16)", "s.toBytes ++ x).slice(0, 15)", "WOTS SHA-256 truncation")
        rejected(change)("truncate-start", "s.toBytes ++ x).slice(0, 16)", "s.toBytes ++ x).slice(1, 17)", "WOTS SHA-256 truncation")
        rejected(change)("append", "pAcc ++ endC", "endC ++ pAcc", "WOTS digit lookup")
      }
    }
  }

  test("WOTS extraction binds the seed, byte conversion, two digits, sum, suffix and chain lookup") {
    VersionContext.withVersions(3, 3) {
      variants("wots") { (parent, change) =>
        def altered(rule: String, before: String, after: String, octets: Array[Byte], column: Int): Unit = {
          val mutant = change(rule, before, after)
          assert(mutant.observeWots(octets.toColl)(column) != parent.observeWots(octets.toColl)(column), rule)
        }
        val full = Array.fill[Byte](16)(-1)
        val target = forChecksum(287)
        altered("seed", "(emptyInts, 0)", "(emptyInts, 1)", target, 0)
        altered("signed", "raw.toInt + 256", "raw.toInt + 255", full, 2)
        altered("high", "u / 16", "u / 15", full, 1)
        altered("low", "u % 16", "u % 15", full, 2)
        altered("order", "Coll(hi, lo)", "Coll(lo, hi)", Array.fill(16)(0xab.toByte), 1)
        altered("checksum", "30 - hi - lo", "29 - hi - lo", target, 0)
        altered("upper", "csum / 256", "csum / 512", target, 33)
        altered("middle", "csum / 16", "csum / 32", target, 34)
        altered("lower", "csum % 16", "csum % 15", target, 35)
        rejected(change)("empty", "idx35.slice(0, 0)", "idx35.slice(0, 1)", "16-byte WOTS fold")
        rejected(change)("bytes", "idx35.slice(0, 16)", "idx35.slice(0, 15)", "16-byte WOTS fold")
        rejected(change)("byte-index", "curNode(bi)", "curNode(0)", "WOTS node byte")
        rejected(change)("digit-index", "allDigits(cIdx)", "allDigits(0)", "WOTS digit lookup")
        rejected(change)("chain-table", "idx35.slice(0, 15)", "idx35.slice(0, 13)", "WOTS digit lookup")
        rejected(change)("chain-limit", "idx15.slice(d, 15)", "idx15.slice(d, 14)", "WOTS digit lookup")
      }
    }
  }
}
