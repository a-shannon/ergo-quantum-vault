package ergo.quantum

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Paths}
import java.security.MessageDigest

import org.scalatest.funsuite.AnyFunSuite
import scorex.util.encode.Base16
import sigma.Extensions.ArrayOps
import sigma.VersionContext
import sigma.crypto.CryptoConstants
import sigma.data.{CAnyValue, CGroupElement}

import scala.io.Source
import scala.util.{Random, Using}

class SlhCoreSpec extends AnyFunSuite {
  import QuantumVaultContracts._
  import StatelessSlhDsaVaults._

  private lazy val kernels = SlhIndexModel.compiled()

  private val changes = Seq(
    ("length-guard", "sigOpt.get.size == 7856", "sigOpt.get.size == 7857", "SLH signature guard"),
    ("seed", "activePk.slice(0, 16)", "activePk.slice(0, 15)", "SLH seed slice"),
    ("salt-seed", "r ++ pkSeed ++ inner", "pkSeed ++ r ++ inner", "Expected one randomizer"),
    ("inner", "sha256(r ++ pkSeed ++ pkRoot", "blake2b256(r ++ pkSeed ++ pkRoot", "SLH message hash inputs"),
    ("message-order", "pkRoot ++ z2 ++ msgBytes", "pkRoot ++ msgBytes ++ z2", "SLH message hash inputs"),
    ("counter", "inner ++ z4", "inner ++ pkSeed", "SLH MGF1 counter"),
    ("fors-leaf-hash", "sha256(forsTreePrefix ++ z4", "blake2b256(forsTreePrefix ++ z4", "FORS leaf hash"),
    ("fors-leaf-index", "z4 ++ baseIdx.toBytes", "z4 ++ (baseIdx + 1).toBytes", "FORS leaf coordinates"),
    ("fors-leaf-width", "sk).slice(0, 16)", "sk).slice(0, 15)", "FORS leaf truncation"),
    ("fors-leaf-piece", "++ sk).slice", "++ sk.slice(0, 15)).slice", "FORS leaf piece"),
    ("fors-initial", "(leafN, baseIdx)", "(leafN, baseIdx + 1)", "FORS initial index"),
    ("fors-layer", "pkPad ++ Coll(0.toByte) ++ tree0Bytes ++ Coll(3.toByte)",
      "pkPad ++ Coll(1.toByte) ++ tree0Bytes ++ Coll(3.toByte)", "FORS leaf layer"),
    ("fors-path-hash", "sha256(forsTreePrefix ++ (j", "blake2b256(forsTreePrefix ++ (j", "FORS path hash"),
    ("fors-path-width", "(j + 1).toBytes ++ nextIdx.toBytes ++ pair).slice(0, 16)",
      "(j + 1).toBytes ++ nextIdx.toBytes ++ pair).slice(0, 15)", "FORS path truncation"),
    ("fors-order", "curN ++ auth else auth ++ curN", "auth ++ curN else curN ++ auth", "FORS path sibling order"),
    ("fors-height", "(j + 1).toBytes", "(j + 2).toBytes", "path height mismatch"),
    ("fors-parent", "curIdx / 2", "curIdx / 3", "path index mismatch"),
    ("fors-parity", "curIdx % 2", "curIdx % 3", "path parity mismatch"),
    ("fors-position", "(j + 1).toBytes ++ nextIdx", "(j + 1).toBytes ++ (nextIdx + 1)", "FORS path coordinates"),
    ("fors-start", "idx14.fold(emptyBytes", "idx14.fold(z4", "FORS_ROOTS empty accumulator"),
    ("fors-append", "rootsAcc ++ treeRes._1", "treeRes._1 ++ rootsAcc", "FORS root append"),
    ("fors-compress", "forsRoots).slice(0, 16)", "forsRoots).slice(1, 17)", "FORS_ROOTS truncation"),
    ("fors-roots-hash", "sha256(pkPad ++ Coll(0.toByte)", "blake2b256(pkPad ++ Coll(0.toByte)", "FORS_ROOTS hash"),
    ("fors-roots-layer", "pkPad ++ Coll(0.toByte) ++ tree0Bytes ++ Coll(4.toByte)",
      "pkPad ++ Coll(1.toByte) ++ tree0Bytes ++ Coll(4.toByte)", "FORS_ROOTS layer"),
    ("fors-pair", "Coll(4.toByte) ++ leaf0Bytes", "Coll(4.toByte) ++ z4", "FORS_ROOTS key pair"),
    ("fors-tree", "tree0Bytes ++ Coll(4.toByte)", "longToByteArray(0L) ++ Coll(4.toByte)", "FORS_ROOTS tree"),
    ("wots-start", "idx35.fold(emptyBytes", "idx35.fold(z4", "WOTS_PK empty accumulator"),
    ("wots-append", "pAcc ++ endC", "endC ++ pAcc", "WOTS digit lookup and chain append"),
    ("wots-compress", "sha256(ltPrefix ++ Coll(1.toByte)", "blake2b256(ltPrefix ++ Coll(1.toByte)", "WOTS_PK hash"),
    ("wots-width", "wotsPkParts).slice(0, 16)", "wotsPkParts).slice(0, 15)", "WOTS_PK truncation"),
    ("wots-pair", "Coll(1.toByte) ++ leafB", "Coll(1.toByte) ++ z4", "WOTS_PK key pair"),
    ("xmss-start", "(wotsPk, curLeaf)", "(wotsPk, curLeaf + 1)", "XMSS initial index"),
    ("xmss-hash", "sha256(xtPrefix", "blake2b256(xtPrefix", "TREE hash"),
    ("xmss-width", "(k + 1).toBytes ++ nextIdx.toBytes ++ pair).slice(0, 16)",
      "(k + 1).toBytes ++ nextIdx.toBytes ++ pair).slice(0, 15)", "TREE truncation"),
    ("xmss-order", "nCur ++ auth else auth ++ nCur", "auth ++ nCur else nCur ++ auth", "TREE sibling order"),
    ("xmss-height", "(k + 1).toBytes", "(k + 2).toBytes", "path height mismatch"),
    ("xmss-parent", "lCur / 2", "lCur / 3", "path index mismatch"),
    ("xmss-parity", "lCur % 2", "lCur % 3", "path parity mismatch"),
    ("xmss-position", "(k + 1).toBytes ++ nextIdx", "(k + 1).toBytes ++ (nextIdx + 1)", "TREE coordinates"),
    ("xmss-pair", "Coll(2.toByte) ++ z4", "Coll(2.toByte) ++ leafB", "TREE key pair"),
    ("next-layer", "(xmssRes._1, curTree)", "(xmssRes._1.slice(0, 15), curTree)", "SLH layer transition"),
    ("compare", "htRes._1 == pkRoot", "htRes._1.slice(0, 15) == pkRoot", "SLH root equality"),
    ("root", "htRes._1 == pkRoot", "htRes._1 == pkSeed", "WOTS key source")
  )

  private val transitions = Seq(("fors", "j", "FORS path"), ("xmss", "k", "TREE")).map {
    case (label, level, domain) =>
      val prefix = s"($level + 1).toBytes ++ nextIdx.toBytes ++ pair).slice(0, 16)\n            "
      (s"$label-transition", prefix + "(nextN, nextIdx)", prefix + "(nextN, nextIdx + 1)", s"$domain transition")
  }

  private val projectedChanges = Seq(
    ("fors-tag", true, Seq("Coll(3.toByte) ++ leaf0Bytes" -> "Coll(7.toByte) ++ leaf0Bytes")),
    ("roots-tag", true, Seq("Coll(4.toByte) ++ leaf0Bytes" -> "Coll(7.toByte) ++ leaf0Bytes")),
    ("wots-tag", false, Seq("Coll(1.toByte) ++ leafB" -> "Coll(7.toByte) ++ leafB")),
    ("xmss-tag", false, Seq("Coll(2.toByte) ++ z4" -> "Coll(7.toByte) ++ z4")),
    ("both-heights", true, Seq("(j + 1).toBytes" -> "(j + 2).toBytes", "(k + 1).toBytes" -> "(k + 2).toBytes")),
    ("both-parents", true, Seq("curIdx / 2" -> "curIdx / 3", "lCur / 2" -> "lCur / 3")),
    ("both-parities", true, Seq("curIdx % 2" -> "curIdx % 3", "lCur % 2" -> "lCur % 3"))
  )

  test("both frozen scripts reproduce the core projection byte for byte") {
    VersionContext.withVersions(3, 3) {
      assert(SlhCoreModel.generate(kernels).sameElements(Files.readAllBytes(Paths.get("formal/CoreGen.lean"))))
    }
  }

  test("each altered binding reaches a named check or changes the projected core") {
    VersionContext.withVersions(3, 3) {
      def hash(bytes: Array[Byte]): String = Base16.encode(MessageDigest.getInstance("SHA-256").digest(bytes))
      val key = Array.tabulate(32)(_.toByte)
      val classical = CGroupElement(CryptoConstants.dlogGroup.generator)
      val variants = Seq(
        (StatelessSlhDsaPureScript, pureEnv(key, mainnet = false)),
        (StatelessSlhDsaHybridScript, hybridEnv(classical, key, Array.fill[Byte](32)(42), mainnet = false))
      )
      val signature = Array.tabulate(7856)(_.toByte)
      val baseline = SlhCoreReference.run(key, signature, key)
      Using.resource(Files.newBufferedWriter(Paths.get("target/slh-core-mutations.txt"), UTF_8)) { log =>
        variants.zip(kernels).zipWithIndex.foreach { case (((originalText, env), parent), variant) =>
          val script = originalText.replace("\r\n", "\n")
          def change(label: String, replacements: Seq[(String, String)]): SlhIndexModel.Kernel = {
            val modified = replacements.foldLeft(script) { case (source, (before, after)) =>
              assert(source.indexOf(before) >= 0 && source.indexOf(before) == source.lastIndexOf(before), label)
              source.replace(before, after)
            }
            val before = replacements.map(_._1).mkString(" | ").replace("\n", "\\n")
            val after = replacements.map(_._2).mkString(" | ").replace("\n", "\\n")
            val bytes = serializeStandaloneVerifier(compileV6(modified, env)._1)
            assert(hash(bytes) != parent.hash, label)
            log.write(Seq(label, before, after, hash(script.getBytes(UTF_8)), hash(modified.getBytes(UTF_8)),
              parent.hash, hash(bytes)).mkString("\t") + "\n")
            new SlhIndexModel.Kernel(bytes)
          }
          val consumer = if (variant == 0)
            ("consumer", "sigmaProp(slhOk)", "if (slhOk) sigmaProp(false) else sigmaProp(true)", "SLH result consumer")
          else ("consumer", "if (slhOk) {", "if (slhOk) sigmaProp(false) else if (isHybrid) {", "SLH result consumer")
          org.scalatest.Inspectors.forEvery(changes ++ transitions :+ consumer) { case (label, before, after, reason) =>
            withClue(s"$variant $label: ") {
              val error = intercept[IllegalArgumentException] { change(label, Seq(before -> after)).verifier }
              assert(error.getMessage.contains(reason))
            }
          }
          projectedChanges.foreach { case (label, changesFors, replacements) =>
            withClue(s"$variant $label: ") {
              val mutant = change(label, replacements)
              assert(mutant.verifier.source != parent.verifier.source)
              val error = intercept[IllegalArgumentException] { SlhCoreModel.generate(kernels.updated(variant, mutant)) }
              assert(error.getMessage.contains("Different core projections"))
              val trace = mutant.verifier.observe(key, signature, key)
              assert(trace.digest == baseline.digest && trace.root != baseline.root)
              assert((trace.fors != baseline.fors) == changesFors)
            }
          }
          Seq(("z2", 2, "SLH context bytes"), ("z4", 4, "SLH MGF1 counter")).foreach { case (field, size, reason) =>
            val altered = env.updated(field, CAnyValue(Array.fill[Byte](size)(1).toColl))
            val bytes = serializeStandaloneVerifier(compileV6(script, altered)._1)
            assert(hash(bytes) != parent.hash)
            val error = intercept[IllegalArgumentException] { new SlhIndexModel.Kernel(bytes).verifier }
            assert(error.getMessage.contains(reason))
          }
        }
      }
    }
  }

  private def check(key: Array[Byte], signature: Array[Byte], message: Array[Byte]): SlhCoreTrace = {
    val expected = SlhCoreReference.run(key, signature, message)
    kernels.foreach { kernel =>
      val actual = kernel.verifier.observe(key, signature, message)
      assert(actual == expected)
      assert(kernel.verifier.evaluate(key, signature, message) == expected.accepted)
    }
    expected
  }

  private def row(key: Array[Byte], signature: Array[Byte], message: Array[Byte], trace: SlhCoreTrace): String =
    Seq(Base16.encode(key), Base16.encode(signature), Base16.encode(message), Base16.encode(trace.digest.toArray),
      Base16.encode(trace.fors.toArray), Base16.encode(trace.root.toArray), if (trace.accepted) "1" else "0").mkString(" ") + "\n"

  test("5120 complete Sigma projections and an empty message match the cursor and full addresses") {
    VersionContext.withVersions(3, 3) {
      val random = new Random(0x20501423L)
      val edges = Array(0, 1, 2, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 129, 254, 255).map(_.toByte)
      Using.resource(Files.newBufferedWriter(Paths.get("target/slh-core-vectors.txt"), UTF_8)) { output =>
        for (index <- 0 until 5120) {
          def draw(length: Int): Array[Byte] = {
            if (index < edges.length) Array.fill(length)(edges(index))
            else if (index < 3072) Array.fill(length)(edges(random.nextInt(edges.length)))
            else random.nextBytes(length)
          }
          val key = draw(32)
          val signature = draw(7856)
          val message = draw(32)
          val trace = withClue(s"core row $index: ") { check(key, signature, message) }
          output.write(row(key, signature, message, trace))
        }
        val key = new Array[Byte](32)
        val signature = new Array[Byte](7856)
        val message = Array.emptyByteArray
        val trace = check(key, signature, message)
        assert(!trace.accepted)
        output.write(row(key, signature, message, trace))
      }
    }
  }

  test("the empty-context core matches the pinned ACVP cases and distinguishes each region") {
    VersionContext.withVersions(3, 3) {
      val raw = Using.resource(Source.fromResource("nist-acvp-slhdsa-pure-subset.json", getClass.getClassLoader)(scala.io.Codec.UTF8))(_.mkString)
      assert(raw.contains("c719d09ba78c58c8a2083f0967c23fafb2e088bc"))
      val pattern = """"tcId"\s*:\s*(\d+),\s*"pk"\s*:\s*"(\w+)",\s*"message"\s*:\s*"(\w+)",\s*"context"\s*:\s*"(\w*)",\s*"signature"\s*:\s*"(\w+)",\s*"testPassed"\s*:\s*(true|false)""".r
      val cases = pattern.findAllMatchIn(raw).toVector
      assert(cases.map(_.group(1).toInt) == Vector(258, 266, 159, 471))
      Using.resource(Files.newBufferedWriter(Paths.get("target/slh-acvp-vectors.txt"), UTF_8)) { output =>
        cases.foreach { entry =>
          val key = Base16.decode(entry.group(2)).get
          val signature = Base16.decode(entry.group(5)).get
          val message = Base16.decode(entry.group(3)).get
          val trace = check(key, signature, message)
          assert(trace.accepted == (entry.group(4).isEmpty && entry.group(6).toBoolean))
          output.write(row(key, signature, message, trace))
          if (trace.accepted) kernels.foreach { kernel =>
            assert(kernel.signature.acceptsSize(signature.toColl))
            assert(!kernel.signature.acceptsSize(signature.take(7855).toColl))
            assert(!kernel.signature.acceptsSize((signature :+ 0.toByte).toColl))
          }
          if (entry.group(1) == "159") {
            def changed(bytes: Array[Byte], position: Int): Array[Byte] = bytes.updated(position, (bytes(position) ^ 1).toByte)
            def rejected(key: Array[Byte], signature: Array[Byte], message: Array[Byte]): Unit = {
              val child = check(key, signature, message)
              assert(!child.accepted)
              output.write(row(key, signature, message, child))
            }
            Seq(0, 16, 32, 2927, 2928, 3487, 3488, 7855).foreach(position => rejected(key, changed(signature, position), message))
            Seq(0, 16, 31).foreach(position => rejected(changed(key, position), signature, message))
            rejected(key, signature, changed(message, 0))
          }
        }
      }
    }
  }
}
