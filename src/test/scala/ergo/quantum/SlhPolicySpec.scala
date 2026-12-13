package ergo.quantum

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Paths}
import java.security.MessageDigest

import org.ergoplatform._
import org.ergoplatform.ErgoBox.R4
import org.scalatest.funsuite.AnyFunSuite
import scorex.crypto.hash.Blake2b256
import scorex.util.bytesToId
import scorex.util.encode.Base16
import sigma.{Colls, Header, VersionContext}
import sigma.Extensions.ArrayOps
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CGroupElement, CSigmaProp, Digest32Coll}
import sigma.interpreter.ContextExtension
import sigmastate.eval.CPreHeader
import sigmastate.interpreter.{CErgoTreeEvaluator, CostAccumulator}

import scala.util.{Random, Using}

private object SlhPolicyCases {
  import QuantumVaultContracts._
  import StatelessSlhDsaVaults._

  val primary: Array[Byte] = Array.tabulate(32)(_.toByte)
  val escape: Array[Byte] = Array.tabulate(32)(position => (255 - position).toByte)
  val commitment: Array[Byte] = Blake2b256.hash(escape)
  val classical = CGroupElement(CryptoConstants.dlogGroup.generator)
  val deny: CSigmaProp = CSigmaProp(false)
  val allow: CSigmaProp = CSigmaProp(true)
  val prove: CSigmaProp = CSigmaProp.withProveDlog(classical)
  val tree: ErgoTree = buildPureStubVault(primary, mainnet = false)._1
  val other: ErgoTree = buildHybridStubVault(classical, primary, commitment, mainnet = false)._1
  val edges: Vector[Int] = Vector(0, 1, 2, 3, 15, 16, 31, 32, 63, 64, 126, 127, 128, 129, 254, 255)

  def hex(bytes: Array[Byte]): String = Base16.encode(bytes)
  def hash(label: String): Array[Byte] = Blake2b256.hash(label.getBytes(UTF_8))
  def fingerprint(bytes: Array[Byte]): String = hex(MessageDigest.getInstance("SHA-256").digest(bytes))

  final case class Sample(height: Int, inputs: Vector[ErgoBox], data: Vector[ErgoBox],
      outputs: Vector[ErgoBoxCandidate], selfIndex: Int, mode: Option[Byte], signature: Option[Array[Byte]],
      cold: Option[Array[Byte]]) {
    val selfBox: ErgoBox = inputs(selfIndex)

    def witnesses: ContextExtension =
      ContextExtension((mode.map(raw => 0.toByte -> ByteConstant(raw)).toList ++
        signature.map(bytes => 1.toByte -> ByteArrayConstant(bytes)) ++ cold.map(bytes => 2.toByte -> ByteArrayConstant(bytes))).toMap)

    def evaluator: CErgoTreeEvaluator = usingExtension(witnesses)

    def contextFor(extension: ContextExtension): ErgoLikeContext = {
      val transaction = new UnsignedErgoLikeTransaction(inputs.map(box => new UnsignedInput(box.id, extension)),
        data.map(box => DataInput(box.id)), outputs)
      val header = CPreHeader(4, Colls.fromArray(new Array[Byte](32)), 1796801771591L, 104407069L,
        height, classical, Colls.fromArray(Array[Byte](0, 0, 0)))
      new ErgoLikeContext(AvlTreeData.dummy, Colls.emptyColl[Header], header, data, inputs,
        transaction, selfIndex, extension, org.ergoplatform.validation.ValidationRules.currentSettings,
        8001091L, 0L, 3)
    }

    def usingExtension(extension: ContextExtension): CErgoTreeEvaluator = {
      val context = contextFor(extension).withErgoTreeVersion(3).toSigmaContext()
      new CErgoTreeEvaluator(context, Seq.empty, new CostAccumulator(JitCost(0), None),
        CErgoTreeEvaluator.DefaultProfiler, CErgoTreeEvaluator.DefaultEvalSettings)
    }

    private def boxText(box: ErgoBoxCandidate, id: String): String = {
      val tokens = box.additionalTokens.toArray.map { case (token, amount) => hex(token.toArray) + "=" + amount }.mkString("+")
      Seq(id, hex(box.propositionBytes), hex(box.bytesWithNoRef), box.creationHeight, box.value,
        if (box.additionalRegisters.contains(R4)) 1 else 0, tokens).mkString(":")
    }

    def fields(full: Boolean): String = {
      val signed = signature.map { bytes =>
        if (full) hex(bytes) else s"${bytes.length}:${bytes.headOption.map(_ & 255).getOrElse(0)}"
      }.getOrElse("-")
      Seq(height, selfIndex, mode.map(_ & 255).getOrElse(-1), signed, cold.map(hex).getOrElse("-"),
        inputs.map(box => boxText(box, hex(box.id))).mkString(","), data.map(box => hex(box.id)).mkString(","),
        outputs.map(box => boxText(box, "")).mkString(",")).mkString("\t")
    }

    def message(policy: SlhPolicyModel): Array[Byte] = computeTxDigest(policy.domain, mode.getOrElse((-1).toByte),
      selfBox, inputs, data, outputs)

    def reference(hybrid: Boolean): Int = mode.map(_.toInt) match {
      case Some(0) if signature.exists(_.length == 7856) => if (hybrid) 3 else 2
      case Some(1) if hybrid && signature.exists(_.length == 7856) && cold.exists(raw =>
          raw.length == 32 && Blake2b256.hash(raw).sameElements(commitment)) => 2
      case Some(2) =>
        val first = inputs.head
        val age = height.toLong - first.creationHeight
        if (inputs.size > 1 && !first.id.sameElements(selfBox.id) &&
            first.propositionBytes.sameElements(selfBox.propositionBytes) && first.creationHeight >= 0 &&
            age >= 0 && age < 1051200) 1 else 0
      case Some(3) if inputs.size == 1 && selfBox.creationHeight >= 0 &&
          height.toLong - selfBox.creationHeight >= 788400 && outputs.nonEmpty && outputs.size <= 2 =>
        val next = outputs.head
        val feeOk = outputs.tail.forall(box => box.propositionBytes.sameElements(CanonicalMinerFeeErgoTreeBytes) &&
          box.additionalTokens.isEmpty)
        val loss = selfBox.value - next.value
        if (feeOk && next.propositionBytes.sameElements(selfBox.propositionBytes) &&
            next.additionalTokens == selfBox.additionalTokens && !next.additionalRegisters.contains(R4) &&
            next.creationHeight.toLong + 5 >= height && loss >= 0 && loss <= 2000000 && next.value >= 2000000 &&
            next.bytesWithNoRef.length - selfBox.bytesWithNoRef.length <= 1) 1 else 0
      case _ => 0
    }
  }

  def sample(index: Int, scenario: Int, random: Random): Sample = {
    val slot = index % 32
    val boundary = index < 3072
    val octet = if (boundary) edges(index % edges.size) else random.nextInt(256)
    val drawnHeight = if (boundary) 2097152 else 1200000 + random.nextInt(800000)
    val signed = scenario == 0 || scenario == 1
    val batch = scenario == 2
    val refresh = scenario == 3
    val rule = if (refresh) slot else -1
    val firstRule = if (batch) slot else -1
    val height = if (firstRule == 5) 1051199 else rule match {
      case 13 => 2000000
      case 21 => 788400
      case _ => drawnHeight
    }
    val label = s"$index:$scenario:"
    val amount = rule match {
      case 7 | 9 => 4000000L
      case 8 => 3999999L
      case 13 | 21 => 1L << 28
      case _ => 10000000L + octet
    }
    val tokens = Colls.fromItems((Digest32Coll @@ hash(label + "token").toColl, octet + 1L))
    val empty = tokens.slice(0, 0)
    val held = if (slot % 2 == 0 || rule == 12) tokens else empty
    val birth = rule match {
      case 0 => height - 788399
      case 1 => height - 788400
      case 2 => height - 788401
      case 20 => 1
      case 21 => 0
      case _ => height - 900000
    }
    def box(name: String, created: Int, script: ErgoTree): ErgoBox =
      new ErgoBoxCandidate(amount, script, created, held, Map.empty).toBox(bytesToId(hash(label + name)), 0.toShort)
    val selfBox = box("self", birth, tree)
    val firstBorn = firstRule match {
      case 0 => height - 1051199
      case 1 => height - 1051200
      case 2 => height - 1051201
      case 3 => height + 1
      case 4 => height
      case 5 => 0
      case _ => height - (if (boundary) octet else random.nextInt(1200000))
    }
    val first = box("first", firstBorn, if (firstRule == 6) other else tree)
    val inputs = if (firstRule == 7 || rule == 3) Vector(selfBox, first)
      else if (batch && firstRule != 8) Vector(first, selfBox)
      else if (signed) Vector.tabulate(index % 4)(position => box(s"input$position", height - position, other)) :+ selfBox
      else Vector(selfBox)
    val data = Vector.tabulate((index / 4) % 4)(position => box(s"data$position", height - position, other))
    val delta = rule match {
      case 4 => -1L
      case 5 => 0L
      case 6 | 7 | 8 => 2000000L
      case 9 => 1999999L
      case 10 => 2000001L
      case _ => 1000000L
    }
    val created = if (rule == 14) height - 6 else if (rule == 15) height - 5 else height
    val next = new ErgoBoxCandidate(amount - delta, if (rule == 11) other else tree, created,
      if (rule == 12) empty else held, if (rule == 13) Map(R4 -> IntConstant(0)) else Map.empty)
    val fee = new ErgoBoxCandidate(1000000L, if (rule == 16) other else CanonicalMinerFeeErgoTree,
      height, if (rule == 17) tokens else empty, Map.empty)
    val outputs = if (rule == 18) Vector(next, fee, fee) else if (rule == 19) Vector.empty
      else if (rule == 16 || rule == 17 || slot % 2 == 1) Vector(next, fee) else Vector(next)
    val size = if (signed) Vector(-1, 0, 1, 7855, 7857).lift(slot).getOrElse(7856)
      else if (index == 31) 7856 else -1
    val signature = Option.when(size >= 0)(Array.fill[Byte](size)(octet.toByte))
    val cold = if (!signed && index != 31) None else slot match {
      case 5 => None
      case 6 => Some(escape.take(31))
      case 7 => Some(escape :+ 0.toByte)
      case 8 => Some(primary)
      case 9 => Some(escape.updated(0, 0.toByte))
      case _ => Some(escape)
    }
    Sample(height, inputs, data, outputs, inputs.indexOf(selfBox), Option.when(scenario >= 0)(scenario.toByte), signature, cold)
  }
}

class SlhPolicySpec extends AnyFunSuite {
  import SlhPolicyCases._

  private lazy val original = SlhIndexModel.compiled()
  private lazy val scripts = Vector(false, true).flatMap(mainnet => SlhIndexModel.fixtures(mainnet, primary, commitment))

  test("the policy projection follows both network tags, both scripts and the exact core ports") {
    VersionContext.withVersions(3, 3) {
      assert(SlhPolicyModel.generate(original).sameElements(Files.readAllBytes(Paths.get("formal/PolicyGen.lean"))))
      scripts.zipWithIndex.foreach { case (kernel, slot) =>
        val parent = original(slot % 2)
        kernel.policy.checkParameters(slot % 2 == 1, slot >= 2, primary, commitment)
        assert(kernel.policy.shared == parent.policy.shared && kernel.policy.choice == parent.policy.choice)
        assert(kernel.verifier.source == parent.verifier.source && kernel.definitions == parent.definitions)
      }
    }
  }

  test("negative creation heights fail in box serialization before evaluation") {
    VersionContext.withVersions(3, 3) {
      val error = intercept[IllegalArgumentException] { new ErgoBoxCandidate(10000000L, tree, -1).bytesWithNoRef }
      assert(error.getMessage.contains("unsigned int range"))
    }
  }

  test("R4 type failure is distinct from a typed nonempty register") {
    VersionContext.withVersions(3, 3) {
      val typed = sample(13, 3, new Random(0))
      val successor = typed.outputs.head
      val clean = new ErgoBoxCandidate(successor.value, successor.ergoTree, successor.creationHeight,
        successor.additionalTokens, Map.empty)
      val parent = typed.copy(outputs = typed.outputs.updated(0, clean))
      assert(successor.bytesWithNoRef.length == typed.selfBox.bytesWithNoRef.length + 1)
      val invalid = new ErgoBoxCandidate(successor.value, successor.ergoTree, successor.creationHeight,
        successor.additionalTokens, Map(R4 -> ByteConstant(0.toByte)))
      val wrong = typed.copy(outputs = typed.outputs.updated(0, invalid))
      scripts.foreach { kernel =>
        assert(kernel.policy.evaluate(parent.evaluator) == allow)
        assert(kernel.policy.evaluate(typed.evaluator) == deny)
        val error = intercept[Exception] { kernel.policy.evaluate(wrong.evaluator) }
        assert(error.getClass.getSimpleName == "InvalidType")
      }
    }
  }

  test("zero creation height is accepted when age and serialized growth permit it") {
    VersionContext.withVersions(3, 3) {
      val delegated = sample(5, 2, new Random(0))
      val renewed = sample(21, 3, new Random(0))
      assert(delegated.inputs.head.creationHeight == 0 && delegated.height == 1051199)
      assert(renewed.selfBox.creationHeight == 0 && renewed.height == 788400)
      assert(renewed.outputs.head.bytesWithNoRef.length == renewed.selfBox.bytesWithNoRef.length + 1)
      scripts.foreach { kernel =>
        assert(kernel.policy.evaluate(delegated.evaluator) == allow)
        assert(kernel.policy.evaluate(renewed.evaluator) == allow)
      }
    }
  }

  test("typed witness absence is not a request to read a variable of another type") {
    VersionContext.withVersions(3, 3) {
      val item = sample(31, 0, new Random(0))
      val malformed = Seq(ContextExtension(Map(0.toByte -> IntConstant(0))),
        ContextExtension(Map(0.toByte -> ByteConstant(0.toByte), 1.toByte -> IntConstant(0))))
      scripts.zipWithIndex.foreach { case (kernel, slot) =>
        assert(kernel.policy.evaluate(item.copy(mode = None).evaluator) == deny)
        malformed.foreach { extension =>
          val error = intercept[Exception] { kernel.policy.evaluate(item.usingExtension(extension)) }
          assert(error.getClass.getSimpleName == "InvalidType")
        }
        for (mode <- 0 to 1) {
          val extension = ContextExtension(Map(0.toByte -> ByteConstant(mode.toByte), 2.toByte -> IntConstant(0)))
          if (slot % 2 == 1) {
            val error = intercept[Exception] { kernel.policy.evaluate(item.usingExtension(extension)) }
            assert(error.getClass.getSimpleName == "InvalidType")
          } else assert(kernel.policy.evaluate(item.usingExtension(extension)) == deny)
        }
      }
    }
  }

  test("unmodified standalone scripts connect the selected key, transaction hash and final proposition") {
    import NativePqBenchmarks.SlhDsaSha2_128s.{keygenFromSeed48, signDeterministic}
    VersionContext.withVersions(3, 3) {
      val hot = keygenFromSeed48(Array.tabulate(48)(index => (index + 10).toByte))
      val cold = keygenFromSeed48(Array.tabulate(48)(index => (index + 100).toByte))
      val coldHash = Blake2b256.hash(cold.pkBytes)
      val fixtures = Vector(false, true).flatMap(mainnet => SlhIndexModel.fixtures(mainnet, hot.pkBytes, coldHash))
      Using.resources(Files.newBufferedWriter(Paths.get("target/slh-policy-full.txt"), UTF_8),
        Files.newBufferedWriter(Paths.get("target/slh-policy-trace.txt"), UTF_8)) { (output, trace) =>
        fixtures.zipWithIndex.foreach { case (kernel, slot) =>
          val hybrid = slot % 2 == 1
          val policy = kernel.policy
          policy.checkParameters(hybrid, slot >= 2, hot.pkBytes, coldHash)
          val parent = original(slot % 2)
          assert(policy.shared == parent.policy.shared && policy.choice == parent.policy.choice)
          assert(kernel.verifier.source == parent.verifier.source && kernel.definitions == parent.definitions)
          for (mode <- 0 to (if (hybrid) 1 else 0)) {
            val base = sample(31, mode, new Random(0)).copy(cold = Some(cold.pkBytes))
            val active = if (mode == 0) hot else cold
            val message = base.message(policy)
            val signature = signDeterministic(active, message)
            val valid = base.copy(signature = Some(signature))
            val expected = if (hybrid && mode == 0) prove else allow
            assert(policy.evaluate(valid.evaluator) == expected)
            assert(kernel.verifier.evaluate(active.pkBytes, signature, message))
            val crossed = fixtures((slot + 2) % 4).policy
            val damaged = valid.copy(signature = Some(signature.updated(0, (signature(0) ^ 1).toByte)))
            val variants = Seq((valid, slot, policy, if (expected == prove) 3 else 2),
              (valid, (slot + 2) % 4, crossed, 0), (damaged, slot, policy, 0),
              (valid.copy(inputs = valid.inputs.reverse, selfIndex = 0), slot, policy, 0),
              (valid.copy(data = valid.data.reverse), slot, policy, 0),
              (valid.copy(outputs = valid.outputs.reverse), slot, policy, 0))
            val labels = Seq("valid", "network", "signature", "inputs", "data", "outputs")
            variants.zip(labels).foreach { case ((item, profile, script, result), label) =>
              val runtime = item.evaluator
              val observed = script.evaluate(runtime)
              val cost = runtime.getAccumulatedCost.toBlockCost
              assert(observed == Vector(deny, allow, allow, prove)(result))
              assert(cost > 0)
              val row = Seq(item.fields(full = true), profile, hex(hot.pkBytes), hex(coldHash),
                hex(item.message(script)), result).mkString("\t")
              output.write(row + "\n")
              trace.write(Seq(slot, mode, label, fixtures(profile).hash, fingerprint(row.getBytes(UTF_8)),
                hex(observed.propBytes.toArray), cost).mkString("\t") + "\n")
            }
          }
        }
      }
    }
  }

  test("a single changed policy field moves the projection or fails a binding check") {
    import QuantumVaultContracts._
    import StatelessSlhDsaVaults._
    val structural = Map("mode-var" -> "mode source", "signature-var" -> "signature length guard on extension 1",
      "signature-size" -> "SLH signature guard", "fast" -> "shape", "mode-byte" -> "unmapped policy binding",
      "proposition" -> "unaccounted verifier bindings", "count" -> "Expected one data inputs",
      "data-order" -> "Expected one data inputs", "escape-var" -> "active escape source",
      "point" -> "unmapped policy binding", "primary" -> "active key selection", "classical-result" -> "shape",
      "hybrid-primary-mode" -> "active key scope")
    val shared = Seq(
      ("mode-default", "(-1).toByte", "(-2).toByte"),
      ("mode-var", "getVar[Byte](0)", "getVar[Byte](6)"),
      ("signature-var", "getVar[Coll[Byte]](1)", "getVar[Coll[Byte]](6)"),
      ("signature-size", "sigOpt.get.size == 7856", "sigOpt.get.size == 7855"),
      ("refresh-mode", "mode == 3.toByte", "mode == 4.toByte"),
      ("output-minimum", "OUTPUTS.size >= 1", "OUTPUTS.size >= 2"),
      ("output-limit", "OUTPUTS.size <= 2", "OUTPUTS.size <= 3"),
      ("singleton", "hasSucc && INPUTS.size == 1", "hasSucc && INPUTS.size == 2"),
      ("self-height", "SELF.creationInfo._1 >= 0", "SELF.creationInfo._1 >= 1"),
      ("age", ">= storageRentRefreshAge", ">= 788401"),
      ("fee-branch", "OUTPUTS.size == 1", "OUTPUTS.size == 2"),
      ("fee-tokens", "OUTPUTS(1).tokens.size == 0", "OUTPUTS(1).tokens.size == 1"),
      ("fee-script", "blake2b256(OUTPUTS(1).propositionBytes)", "blake2b256(OUTPUTS(1).bytesWithoutRef)"),
      ("successor-script", "succ.propositionBytes == SELF.propositionBytes", "succ.propositionBytes != SELF.propositionBytes"),
      ("tokens", "succ.tokens == SELF.tokens", "succ.tokens != SELF.tokens"),
      ("register", "succ.R4[Int].isEmpty", "succ.R4[Int].isDefined"),
      ("successor-height", "HEIGHT - 5", "HEIGHT - 6"),
      ("loss", "SELF.value - 2000000L", "SELF.value - 2000001L"),
      ("increase", "succ.value <= SELF.value", "succ.value < SELF.value"),
      ("floor", "succ.value >= 2000000L", "succ.value >= 2000001L"),
      ("growth", "SELF.bytesWithoutRef.size + 1", "SELF.bytesWithoutRef.size + 2"),
      ("batch-mode", "mode == 2.toByte", "mode == 5.toByte"),
      ("batch-count", "INPUTS.size >= 2", "INPUTS.size >= 3"),
      ("first-id", "INPUTS(0).id != SELF.id", "INPUTS(0).id == SELF.id"),
      ("first-script", "INPUTS(0).propositionBytes == SELF.propositionBytes", "INPUTS(0).propositionBytes != SELF.propositionBytes"),
      ("first-created", "INPUTS(0).creationInfo._1 >= 0", "INPUTS(0).creationInfo._1 >= 1"),
      ("first-future", "HEIGHT >= INPUTS(0).creationInfo._1", "HEIGHT >= INPUTS(0).creationInfo._1 + 1"),
      ("expiry", "< 1051200", "< 1051199"),
      ("fast", "isSoloRentRefresh || isBatchDelegated", "isSoloRentRefresh && isBatchDelegated"),
      ("mode-byte", "Coll(mode) ++", "Coll(0.toByte) ++"),
      ("self", "SELF.id ++", "SELF.bytesWithoutRef ++"),
      ("proposition", "SELF.propositionBytes ++", "SELF.id ++"),
      ("count", "CONTEXT.dataInputs.size.toBytes", "OUTPUTS.size.toBytes"),
      ("input-order", "INPUTS.fold(domainInit", "CONTEXT.dataInputs.fold(domainInit"),
      ("data-order", "CONTEXT.dataInputs.fold(inputsDig", "INPUTS.fold(inputsDig"),
      ("output-field", "acc ++ b.bytesWithoutRef", "acc ++ b.id"))
    val pure = Seq(("primary-mode", "else if (mode == 0.toByte)", "else if (mode == 4.toByte)"))
    val special = Seq(
      ("hybrid-primary-mode", "val isHybrid = mode == 0.toByte", "val isHybrid = mode == 4.toByte"),
      ("escape-mode", "mode == 1.toByte", "mode == 4.toByte"),
      ("escape-var", "getVar[Coll[Byte]](2)", "getVar[Coll[Byte]](6)"),
      ("escape-size", "escOpt.get.size == 32", "escOpt.get.size == 31"),
      ("escape-hash", "blake2b256(escOpt.get) == escapePqPkHash", "blake2b256(escOpt.get) != escapePqPkHash"),
      ("point", "classicalPk != groupGenerator", "classicalPk == groupGenerator"),
      ("primary", "if (isHybrid) primaryPqPk else escOpt.get", "if (isHybrid) escOpt.get else primaryPqPk"),
      ("classical-result", "if (isHybrid) proveDlog(classicalPk) else sigmaProp(true)",
        "if (isHybrid) sigmaProp(true) else proveDlog(classicalPk)"))
    VersionContext.withVersions(3, 3) {
      val variants = Seq((StatelessSlhDsaPureScript, pureEnv(primary, false), shared ++ pure),
        (StatelessSlhDsaHybridScript, hybridEnv(classical, primary, commitment, false), shared ++ special))
      Using.resource(Files.newBufferedWriter(Paths.get("target/slh-policy-mutations.txt"), UTF_8)) { log =>
        variants.zipWithIndex.foreach { case ((originalText, env, changes), slot) =>
          val script = originalText.replace("\r\n", "\n")
          val parent = scripts(slot)
          assert(fingerprint(serializeStandaloneVerifier(compileV6(script, env)._1)) == parent.hash)
          changes.foreach { case (name, before, after) => withClue(s"profile $slot $name: ") {
            val offset = script.indexOf(before)
            assert(offset >= 0 && offset == script.lastIndexOf(before))
            val modified = script.replace(before, after)
            val bytes = serializeStandaloneVerifier(compileV6(modified, env)._1)
            assert(fingerprint(bytes) != parent.hash)
            val result = try {
              val altered = new SlhIndexModel.Kernel(bytes).policy
              altered.checkParameters(slot == 1, false, primary, commitment)
              assert(altered.shared != parent.policy.shared || altered.choice != parent.policy.choice)
              "projection"
            } catch {
              case error: IllegalArgumentException => error.getMessage.take(100)
              case _: MatchError => "shape"
            }
            assert(result.contains(structural.getOrElse(name, "projection")), result)
            log.write(Seq(slot, name, offset, before, after, fingerprint(script.getBytes(UTF_8)),
              fingerprint(modified.getBytes(UTF_8)), parent.hash, fingerprint(bytes), result).mkString("\t") + "\n")
          }}
        }
      }
    }
  }

  private def observe(sample: Sample, checkWhole: Boolean): String = {
    implicit val runtime: CErgoTreeEvaluator = sample.evaluator
    scripts.zipWithIndex.flatMap { case (kernel, slot) =>
      val policy = kernel.policy
      val expected = sample.reference(slot % 2 == 1)
      val (digest, failed, passed, request) = policy.observe
      assert(digest.sameElements(sample.message(policy)))
      assert(failed == (if (expected == 1) allow else deny))
      assert(passed == Vector(deny, allow, allow, prove)(expected))
      assert(request.isDefined == (expected >= 2))
      request.foreach { case (key, sig) =>
        assert(key.sameElements(if (sample.mode.contains(0.toByte)) primary else escape))
        assert(sig.sameElements(sample.signature.get))
      }
      if (checkWhole || request.isEmpty) assert(policy.evaluate == failed)
      Seq(hex(digest), expected.toString, request.map(pair => hex(pair._1)).getOrElse("-"))
    }.mkString("\t")
  }

  test("5120 transaction views per mode plus every mode byte and absence match the compiled envelope") {
    VersionContext.withVersions(3, 3) {
      val random = new Random(0x2050cafeL)
      Using.resource(Files.newBufferedWriter(Paths.get("target/slh-policy-vectors.txt"), UTF_8)) { output =>
        def emit(index: Int, mode: Int): Unit = withClue(s"row $index mode $mode: ") {
          val item = sample(index, mode, random)
          output.write(item.fields(full = false) + "\t" + observe(item, index < 16) + "\n")
        }
        for (mode <- 0 to 3; index <- 0 until 5120) emit(index, mode)
        for (mode <- -1 to 255) emit(31, mode)
      }
    }
  }
}
