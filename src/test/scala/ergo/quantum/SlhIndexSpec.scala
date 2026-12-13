package ergo.quantum

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Paths}

import org.scalatest.funsuite.AnyFunSuite
import sigma.Extensions.ArrayOps
import sigma.VersionContext
import sigma.crypto.CryptoConstants
import sigma.data.{CAnyValue, CGroupElement}

import scala.util.{Random, Using}

class SlhIndexSpec extends AnyFunSuite {
  import QuantumVaultContracts._
  import StatelessSlhDsaVaults._

  private lazy val kernels = SlhIndexModel.compiled()

  private def reference(digest: Array[Byte]): Vector[Long] = {
    val tree = BigInt(1, digest.slice(21, 28)) % (BigInt(1) << 54)
    val leaf = BigInt(1, digest.slice(28, 30)) % 512
    val initial = tree * 512 + leaf
    var currentLeaf = leaf
    var currentTree = tree
    val steps = (0 until 7).flatMap { _ =>
      val pair = Seq(currentLeaf.toLong, currentTree.toLong)
      currentLeaf = currentTree % 512
      currentTree = currentTree >> 9
      pair
    }
    var position = 0
    var total = BigInt(0)
    var bits = 0
    val roots = (0 until 14).flatMap { lane =>
      while (bits < 12) {
        total = (total << 8) + (digest(position) & 255)
        bits += 8
        position += 1
      }
      bits -= 12
      val digit = (total >> bits) % 4096
      Seq((lane / 2 * 3).toLong, (lane * 4096 + digit).toLong)
    }
    require(position == 21 && bits == 0)
    Vector(tree.toLong, leaf.toLong, initial.toLong) ++ steps ++ roots
  }

  test("the pure and hybrid frozen verifiers reproduce Gen.lean byte for byte") {
    VersionContext.withVersions(3, 3) {
      val current = SlhIndexModel.generate(kernels)
      assert(Files.readAllBytes(Paths.get("formal", "Gen.lean")).sameElements(current),
        "Review target/Gen.lean from Test / runMain ergo.quantum.SlhIndexModel and rerun the Lean proofs")
      kernels.foreach { kernel =>
        intercept[IllegalArgumentException] { kernel.observe(new Array[Byte](31)) }
        intercept[IllegalArgumentException] { kernel.observe(new Array[Byte](33)) }
      }
    }
  }

  test("single changes to the compiled arithmetic reach the corresponding Lean definitions and observations") {
    VersionContext.withVersions(3, 3) {
      val key = Array.tabulate(32)(_.toByte)
      val classical = CGroupElement(CryptoConstants.dlogGroup.generator)
      val variants = Seq(
        (StatelessSlhDsaPureScript, pureEnv(key, mainnet = false)),
        (StatelessSlhDsaHybridScript, hybridEnv(classical, key, Array.fill[Byte](32)(42), mainnet = false))
      )
      val digest = Array.fill[Byte](32)(-1)
      val mutations = Seq(
        ("18014398509481983L", "18014398509481982L", "tree", 0),
        ("b28.toInt + 256", "b28.toInt + 255", "leaf", 1),
        ("b29.toInt + 256", "b29.toInt + 255", "leaf", 1),
        ("u28 % 2", "u28 % 3", "leaf", 1),
        ("idxTree.shiftLeft(9)", "idxTree.shiftLeft(8)", "pack", 2),
        ("curFull.bitwiseAnd(511L)", "curFull.bitwiseAnd(510L)", "child", 3),
        ("curFull.shiftRight(9)", "curFull.shiftRight(8)", "parent", 4),
        ("(i / 2) * 3", "(i / 2) * 2", "offset", 21),
        ("raw0.toInt + 256", "raw0.toInt + 255", "forsBase", 18),
        ("raw1.toInt + 256", "raw1.toInt + 255", "forsBase", 20),
        ("raw2.toInt + 256", "raw2.toInt + 255", "forsBase", 20),
        ("u0 * 16", "u0 * 15", "forsBase", 18),
        ("u1 % 16", "u1 % 15", "forsBase", 20),
        ("i * 4096", "i * 4095", "forsBase", 20)
      )
      variants.zipWithIndex.foreach { case ((script, env), variant) =>
        def modified(before: String, after: String): SlhIndexModel.Kernel = {
          assert(script.indexOf(before) >= 0 && script.indexOf(before) == script.lastIndexOf(before))
          val source = script.replace(before, after)
          new SlhIndexModel.Kernel(serializeStandaloneVerifier(compileV6(source, env)._1))
        }
        val original = kernels(variant).observe(digest)
        mutations.foreach { case (before, after, name, column) =>
          withClue(s"variant=$variant $before -> $after: ") {
            val mutant = modified(before, after)
            val changed = mutant.definitions.linesIterator.zip(kernels(variant).definitions.linesIterator)
              .collect { case (line, previous) if line != previous => line.split(" ")(1) }.toList
            assert(changed == List(name))
            assert(mutant.observe(digest)(column) != original(column))
            intercept[IllegalArgumentException] { SlhIndexModel.generate(kernels.updated(variant, mutant)) }
          }
        }
        val overflow = modified("curFull.bitwiseAnd(511L)", "curFull.bitwiseAnd(4294967807L)")
        assert(overflow.definitions.contains("narrowLong (state &&& 4294967807#64)"))
        intercept[ArithmeticException] { overflow.observe(digest) }
        for (size <- Seq(7, 12, 14)) {
          val failure = intercept[IllegalArgumentException] {
            modified(s"idx35.slice(0, $size)", s"idx35.slice(0, ${size - 1})")
          }
          assert(failure.getMessage.contains(s"$size-step fold"))
        }
        val reordered = env.updated("idx35", CAnyValue((0 until 35).reverse.toArray.toColl))
        val bytes = serializeStandaloneVerifier(compileV6(script, reordered)._1)
        val wrongOrder = intercept[IllegalArgumentException] { new SlhIndexModel.Kernel(bytes) }
        assert(wrongOrder.getMessage.contains("ordered index table"))
      }
    }
  }

  test("both compiled index slices agree with a FIPS 205 reference on 5120 synthetic blocks for Lean replay") {
    VersionContext.withVersions(3, 3) {
      val edges = Vector(0, 1, 2, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 129, 254, 255)
      val random = new Random(0x205128L)
      Using.resource(Files.newBufferedWriter(Paths.get("target", "slh-index-vectors.txt"), UTF_8)) { output =>
        for (row <- 0 until 5120) {
          val digest = if (row < edges.length) Array.fill(32)(edges(row).toByte)
          else if (row < 3072) Array.fill(32)(edges(random.nextInt(edges.size)).toByte)
          else Array.fill(32)(random.nextInt(256).toByte)
          val expected = reference(digest)
          val observed = kernels.map(_.observe(digest))
          observed.zipWithIndex.foreach { case (actual, variant) =>
            assert(actual == expected, s"row=$row variant=$variant")
          }
          output.write(digest.iterator.map(_ & 255).mkString(" ") + " " + observed.head.mkString(" ") + "\n")
        }
      }
    }
  }
}
