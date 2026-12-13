package ergo.quantum

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Paths}

import org.ergoplatform._
import org.scalatest.funsuite.AnyFunSuite
import scorex.crypto.hash.Blake2b256
import scorex.util.bytesToId
import sigma.VersionContext
import sigma.ast._
import sigma.data.CSigmaProp
import sigma.interpreter.ContextExtension
import sigma.serialization.ValueSerializer

import scala.util.{Random, Using}

class SlhStubSpec extends AnyFunSuite {
  import QuantumVaultContracts._
  import SlhPolicyCases._
  import StatelessSlhDsaVaults._

  private val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }

  test("the frozen wrapper reads, hashes and executes the same extension in every profile") {
    VersionContext.withVersions(3, 3) {
      assert(SlhStubModel.generate().sameElements(Files.readAllBytes(Paths.get("formal/StubGen.lean"))))
      val source = stubHashPinnedVaultScript(7).replace("\r\n", "\n")
      val pin = Blake2b256.hash(primary)
      val env = stubHashPinnedEnv(pin)
      val changes = Seq(
        ("getVar[Coll[Byte]](7)", "getVar[Coll[Byte]](8)", "stub extension"),
        ("executeFromVar[SigmaProp](7)", "executeFromVar[SigmaProp](8)", "stub extension"),
        (".isDefined &&", ".isDefined ||", "stub shape"),
        ("blake2b256(", "sha256(", "stub shape"),
        ("== verifierScriptHash", "!= verifierScriptHash", "stub shape"),
        ("sigmaProp(false)", "sigmaProp(true)", "stub shape"))
      val (original, parent) = compileV6(source, env)
      SlhStubModel.project(original, pin)
      val receipts = changes.map { case (before, after, reason) => withClue(before) {
        assert(source.contains(before) && source.indexOf(before) == source.lastIndexOf(before))
        val modified = source.replace(before, after)
        val (changed, bytes) = compileV6(modified, env)
        assert(!bytes.sameElements(parent))
        val error = intercept[IllegalArgumentException](SlhStubModel.project(changed, pin))
        assert(error.getMessage.endsWith(reason))
        Seq(source.indexOf(before), before, after, fingerprint(source.getBytes(UTF_8)),
          fingerprint(modified.getBytes(UTF_8)), fingerprint(parent), fingerprint(bytes), reason).mkString("\t")
      }}
      Files.write(Paths.get("target/slh-stub-mutations.txt"), receipts.mkString("", "\n", "\n").getBytes(UTF_8))
      val altered = pin.updated(0, (pin.head ^ 1).toByte)
      val error = intercept[IllegalArgumentException](SlhStubModel.project(original, altered))
      assert(error.getMessage.endsWith("stub commitment"))
    }
  }

  test("5120 independent byte-string probes agree with the compiled presence and commitment guard") {
    VersionContext.withVersions(3, 3) {
      val random = new Random(0x7b1a2eL)
      val sizes = Vector(0, 1, 31, 32, 63, 64, 127, 128, 129, 255, 256, 257)
      val view = sample(1, 3, random)
      Using.resource(Files.newBufferedWriter(Paths.get("target/slh-stub-guard.txt"), UTF_8)) { output =>
        for (index <- 0 until 5120) {
          val size = if (index < 3072) sizes((index / 4) % sizes.size) else random.nextInt(512)
          val raw = Array.fill[Byte](size)(if (index < 3072) edges(random.nextInt(edges.size)).toByte else random.nextInt(256).toByte)
          val (stub, _, digest) = buildStubTreeForAst(raw)
          val supplied = index % 4 match {
            case 0 => None
            case 1 => Some(raw)
            case 2 => Some(raw :+ 0.toByte)
            case _ => Some(if (raw.isEmpty) Array(1.toByte) else raw.updated(0, (raw.head ^ 1).toByte))
          }
          val extension = ContextExtension(supplied.map(bytes => 7.toByte -> ByteArrayConstant(bytes)).toMap)
          implicit val runtime = view.usingExtension(extension)
          val observed = SlhStubModel.project(stub, digest).guard.evalTo[Boolean](Map.empty)
          assert(observed == (index % 4 == 1))
          output.write(Seq(hex(raw), hex(digest), supplied.map(hex).getOrElse("-"), if (observed) 1 else 0).mkString("\t") + "\n")
        }
      }
    }
  }

  private def fixture(stub: ErgoTree, mode: Int, index: Int): Sample = {
    val item = sample(index, mode, new Random(0))
    val boxes = item.inputs.zipWithIndex.map { case (box, position) =>
      new ErgoBoxCandidate(box.value, stub, box.creationHeight, box.additionalTokens, box.additionalRegisters)
        .toBox(bytesToId(hash(s"stub:$mode:$position")), 0.toShort)
    }
    val outputs = item.outputs.zipWithIndex.map { case (output, position) =>
      val script = if (position == 0) stub else output.ergoTree
      val created = if (mode == 3) item.height - 1 else output.creationHeight
      new ErgoBoxCandidate(output.value, script, created, output.additionalTokens, output.additionalRegisters)
    }
    item.copy(inputs = boxes, outputs = outputs, signature = None, cold = None)
  }

  test("the 64 byte ErgoTree and the standalone program reduce to the same proposition in all modes") {
    import NativePqBenchmarks.SlhDsaSha2_128s.{keygenFromSeed48, signDeterministic}
    VersionContext.withVersions(3, 3) {
      val hot = keygenFromSeed48(Array.tabulate(48)(index => (index + 10).toByte))
      val cold = keygenFromSeed48(Array.tabulate(48)(index => (index + 100).toByte))
      val coldHash = Blake2b256.hash(cold.pkBytes)
      val profiles = Vector(false, true).flatMap(mainnet => SlhIndexModel.fixtures(mainnet, hot.pkBytes, coldHash))
      val otherProgram = ValueSerializer.serialize(BoolToSigmaProp(TrueLeaf))
      Using.resource(Files.newBufferedWriter(Paths.get("target/slh-stub-full.txt"), UTF_8)) { output =>
        profiles.zipWithIndex.foreach { case (kernel, slot) =>
          val hybrid = slot % 2 == 1
          val raw = kernel.serialized
          val (stub, bytes, pin) = buildStubTreeForAst(raw)
          SlhStubModel.checked(stub, bytes, raw)
          kernel.policy.checkParameters(hybrid, slot >= 2, hot.pkBytes, coldHash)
          def supplied(item: Sample, program: Array[Byte]): ContextExtension =
            ContextExtension(item.witnesses.values.toMap.updated(7.toByte, ByteArrayConstant(program)))
          def reduce(item: Sample, program: Array[Byte]): CSigmaProp = {
            assert(item.selfBox.propositionBytes.sameElements(bytes))
            CSigmaProp(verifier.fullReduction(item.selfBox.ergoTree, item.contextFor(supplied(item, program))).value)
          }
          def check(item: Sample, expected: CSigmaProp): Unit = {
            val result = reduce(item, raw)
            assert(result == expected && result == kernel.policy.evaluate(item.usingExtension(supplied(item, raw))))
            val code = if (result == prove) 3 else if (result == allow) 1 else 0
            output.write(Seq(item.fields(full = true), slot, hex(hot.pkBytes), hex(coldHash), hex(raw), hex(pin), code)
              .mkString("\t") + "\n")
          }
          for (mode <- 0 to (if (hybrid) 1 else 0)) {
            val item = fixture(stub, mode, 29).copy(cold = Option.when(mode == 1)(cold.pkBytes))
            val signature = signDeterministic(if (mode == 0) hot else cold, item.message(kernel.policy))
            val valid = item.copy(signature = Some(signature))
            check(valid, if (hybrid && mode == 0) prove else allow)
            check(valid.copy(signature = Some(signature.updated(0, (signature.head ^ 1).toByte))), deny)
            assert(reduce(valid, otherProgram) == deny)
            assert(reduce(valid, profiles((slot + 2) % 4).serialized) == deny)
          }
          val batch = fixture(stub, 2, 0)
          check(batch, allow)
          check(batch.copy(height = batch.height + 1), deny)
          val refresh = fixture(stub, 3, 1)
          check(refresh, allow)
          assert(CSigmaProp(verifier.fullReduction(stub, refresh.contextFor(refresh.witnesses)).value) == deny)
          check(refresh.copy(height = refresh.height - 1), deny)
          val wrong = ContextExtension(refresh.witnesses.values.toMap.updated(7.toByte, IntConstant(0)))
          val error = intercept[Exception](verifier.fullReduction(stub, refresh.contextFor(wrong)))
          assert(error.getClass.getSimpleName == "InvalidType")
        }
      }
    }
  }
}
