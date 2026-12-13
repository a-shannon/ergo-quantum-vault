package ergo.quantum

import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.{Files, Paths}
import java.security.MessageDigest

import scorex.util.encode.Base16
import sigma.Extensions.ArrayOps
import sigma.VersionContext
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.CGroupElement
import sigma.serialization.ValueSerializer
import sigmastate.interpreter.CErgoTreeEvaluator

object SlhIndexModel {
  import QuantumVaultContracts._
  import StatelessSlhDsaVaults._

  private[quantum] type Expr = Value[SType]

  private[quantum] def nodes(root: Any): Iterator[Expr] = root match {
    case expr: Value[_] with Product => Iterator.single(expr) ++ expr.productIterator.flatMap(nodes)
    case seq: Seq[_] => seq.iterator.flatMap(nodes)
    case _ => Iterator.empty
  }

  private[quantum] def unique[Result](matches: Iterator[Result], name: String): Result = {
    val result = matches.toList
    require(result.size == 1, s"Expected one $name, got ${result.size}")
    result.head
  }

  private[quantum] def bindings(block: BlockValue): Map[Int, Expr] = {
    val result = block.items.collect { case ValDef(id, Seq(), rhs) => id -> rhs }.toMap
    require(result.size == block.items.size, "Expected distinct value bindings")
    result
  }

  private[quantum] def uses(expr: Expr): Set[Int] = nodes(expr).collect { case ValUse(id, _) => id }.toSet

  private[quantum] def liveInputs(block: BlockValue): Set[Int] =
    block.items.reverseIterator.foldLeft(uses(block.result)) { (needed, item) =>
      require(needed.contains(item.id), s"Unused binding ${item.id}")
      (needed - item.id) ++ uses(item.rhs)
    }

  private def projection(block: BlockValue, from: Int, result: Int): BlockValue = {
    val (selected, rest) = block.items.dropWhile(_.id != from).span(_.id != result)
    require(selected.nonEmpty && rest.nonEmpty, "Missing or unordered index bindings")
    BlockValue(selected, bindings(block)(result))
  }

  private[quantum] def render(expr: Expr, names: Map[Int, String], digestId: Int = -1, offsetId: Option[Int] = None): String = {
    def emit(child: Expr): String = render(child, names, digestId, offsetId)
    expr match {
      case ValUse(id, _) => names(id)
      case IntConstant(number) if number >= 0 => s"(some $number)"
      case LongConstant(number) if number >= 0 => s"$number#64"
      case ByIndex(ValUse(`digestId`, _), IntConstant(index), None) if index >= 0 && index < 32 => s"(digest $index)"
      case ByIndex(ValUse(`digestId`, _), ValUse(index, _), None) if offsetId.contains(index) => "first"
      case ByIndex(ValUse(`digestId`, _), ArithOp(ValUse(index, _), IntConstant(delta), code), None)
          if offsetId.contains(index) && code == ArithOp.Plus.opCode && (delta == 1 || delta == 2) =>
        if (delta == 1) "middle" else "last"
      case Upcast(raw, SInt) if raw.tpe == SByte => s"(widenByte ${emit(raw)})"
      case Upcast(raw, SLong) if raw.tpe == SInt => s"(widenInt ${emit(raw)})"
      case Downcast(raw, SInt) if raw.tpe == SLong => s"(narrowLong ${emit(raw)})"
      case If(LT(left, right), yes, no) => s"(selectLT ${emit(left)} ${emit(right)} ${emit(yes)} ${emit(no)})"
      case If(EQ(left, right), yes, no) => s"(selectEq ${emit(left)} ${emit(right)} ${emit(yes)} ${emit(no)})"
      case ArithOp(left, right, code) if expr.tpe == SInt =>
        val op = Map(ArithOp.Plus.opCode -> "checkedAdd", ArithOp.Minus.opCode -> "checkedSub",
          ArithOp.Multiply.opCode -> "checkedMul",
          ArithOp.Division.opCode -> "checkedDiv", ArithOp.Modulo.opCode -> "checkedRem")(code)
        s"($op ${emit(left)} ${emit(right)})"
      case MethodCall(value, method, Seq(arg), _) if value.tpe == SLong =>
        method.name match {
          case "bitwiseAnd" => s"(${emit(value)} &&& ${emit(arg)})"
          case "bitwiseOr" => s"(${emit(value)} ||| ${emit(arg)})"
          case "shiftLeft" | "shiftRight" =>
            val IntConstant(bits) = arg
            require(bits >= 0 && bits < 64)
            if (method.name == "shiftLeft") s"(${emit(value)} <<< $bits)" else s"(BitVec.sshiftRight ${emit(value)} $bits)"
          case other => sys.error(s"Unsupported Long method $other")
        }
      case ByteArrayToLong(Append(ValUse(prefixId, _), Slice(ValUse(`digestId`, _), IntConstant(start), IntConstant(end)))) =>
        require(start >= 0 && end <= 32 && end - start == 7)
        (names(prefixId) +: (start until end).map(index => s"digest $index")).mkString("(", " ++ ", ")")
      case BlockValue(items, result) =>
        val local = items.foldLeft(names) { (scope, item) =>
          scope.updated(item.id, render(item.rhs, scope, digestId, offsetId))
        }
        render(result, local, digestId, offsetId)
      case other => sys.error(s"Unsupported index node: $other")
    }
  }

  private[quantum] def loop(enclosing: Expr, count: Int, indexId: Int): (Expr, Int, BlockValue) =
    unique(nodes(enclosing).collect {
      case Fold(Slice(ValUse(`indexId`, _), IntConstant(0), IntConstant(`count`)), initial,
          FuncValue(Seq((param, _)), body: BlockValue)) =>
        (initial, param, body)
    }, s"$count-step fold")

  final class Kernel(bytes: Array[Byte]) {
    def serialized: Array[Byte] = bytes.clone()
    val hash: String = Base16.encode(MessageDigest.getInstance("SHA-256").digest(bytes))
    private val root = ValueSerializer.deserialize(bytes)
    private val (core, treeId, zeroId, digestId) = unique(nodes(root).collect {
      case block: BlockValue => block.items.iterator.collect {
        case ValDef(id, _, MethodCall(ByteArrayToLong(Append(ValUse(prefix, _), Slice(ValUse(source, _), _, _))), _, _, _)) =>
          (block, id, prefix, source)
      }
    }.flatten, "digest-to-tree binding")
    private val scope = bindings(core)
    require(scope(digestId).isInstanceOf[CalcSha256])
    require(scope(zeroId) == ConcreteCollection(IndexedSeq(ByteConstant(0.toByte)), SByte))
    private val ordinals = IntArrayConstant((0 until 35).toArray)
    private val indexId = unique(nodes(root).collect {
      case ValDef(id, _, values) if values == ordinals => id
    }, "ordered index table")

    private val (start, layerArg, layerBody) = loop(core.result, 7, indexId)
    private val Tuple(Seq(_, packed)) = start
    private val MethodCall(MethodCall(ValUse(`treeId`, _), _, _, _), _, Seq(Upcast(ValUse(leafId, _), SLong)), _) = packed
    private val (leafStart, leafEnd) = {
      val reads = core.items.collect { case ValDef(id, _, Upcast(ByIndex(ValUse(`digestId`, _), _, None), SInt)) => id }
      require(reads.size == 2)
      (reads.head, reads.last)
    }
    private val leaf = projection(core, leafStart, leafId)
    require(leaf.items.map(_.id) == Seq(leafStart, leafEnd))
    private val layers = bindings(layerBody)
    private val parentId = layerBody.result match {
      case Tuple(Seq(_, ValUse(id, SLong))) => id
      case _ => throw new IllegalArgumentException("Expected shared hypertree parent binding")
    }
    private val MethodCall(ValUse(stateId, SLong), _, _, _) = layers(parentId)
    private val SelectField(ValUse(pairId, _), 2) = layers(stateId)
    require(layers(pairId) match {
      case SelectField(ValUse(`layerArg`, _), 1) => true
      case _ => false
    })
    private val child = unique(layers.valuesIterator.collect {
      case cast @ Downcast(input, SInt) if ((input: Expr) match {
        case MethodCall(ValUse(`stateId`, _), _, _, _) => true
        case _ => false
      }) => cast
    }, "layer leaf")

    private val (_, forsArg, forsBody) = loop(core.result, 14, indexId)
    private val forsDefs = bindings(forsBody)
    private val slotId = unique(forsDefs.iterator.collect {
      case (id, SelectField(ValUse(`forsArg`, _), 2)) => id
    }, "FORS lane")
    private val baseId = loop(forsBody, 12, indexId)._1 match {
      case Tuple(Seq(_, ValUse(id, SInt))) => id
      case _ => throw new IllegalArgumentException("FORS initial index")
    }
    private val offsetId = unique(nodes(forsBody).collect {
      case ByIndex(ValUse(`digestId`, _), ValUse(index, _), None) => index
    }, "FORS window start")
    private val base = projection(forsBody, offsetId, baseId)
    private val window = BlockValue(base.items.tail, base.result)

    val signature = new SlhSignatureModel(root, core, indexId, parentId, child)
    lazy val verifier = new SlhCoreModel(root, core, indexId, digestId, treeId, leafId, parentId, child,
      signature, packed, baseId)
    lazy val policy = new SlhPolicyModel(root, core, verifier, indexId)

    val definitions: String = {
      def show(expr: Expr, names: (Int, String)*): String = render(expr, names.toMap, digestId)
      val lane = slotId -> "(some lane.toInt)"
      val digits = render(window, Map(lane), digestId, Some(offsetId))
      Seq(
        s"def tree (digest : Digest) : W64 := ${show(scope(treeId), zeroId -> "0#8")}",
        s"def leaf (digest : Digest) : SInt := ${show(leaf)}",
        s"def pack (treeId : W64) (leafId : W32) : W64 := ${show(packed, treeId -> "treeId", leafId -> "leafId")}",
        s"def parent (state : W64) : W64 := ${show(layers(parentId), stateId -> "state")}",
        s"def child (state : W64) : SInt := ${show(child, stateId -> "state")}",
        s"def offset (lane : W32) : SInt := ${show(forsDefs(offsetId), lane)}",
        s"def forsBase (lane : W32) (first middle last : W8) : SInt := $digits",
        signature.definitions
      ).mkString("\n\n")
    }

    def observe(digest: Array[Byte]): Vector[Long] = {
      require(digest.length == 32)
      implicit val evaluator: CErgoTreeEvaluator = CErgoTreeEvaluator.forProfiling(
        CErgoTreeEvaluator.DefaultProfiler, CErgoTreeEvaluator.DefaultEvalSettings)
      val env = Map(digestId -> digest.toColl, zeroId -> scope(zeroId).evalTo[Any](Map.empty))
      val treeValue = scope(treeId).evalTo[Long](env)
      val leafValue = leaf.evalTo[Int](env)
      val initial = packed.evalTo[Long](Map(treeId -> treeValue, leafId -> leafValue))
      val results = Vector.newBuilder[Long]
      results ++= Seq(treeValue, leafValue.toLong, initial)
      var state = initial
      for (layer <- 0 until 7) {
        val step = Map(stateId -> state)
        results += child.evalTo[Int](step).toLong
        state = layers(parentId).evalTo[Long](step)
        results += state
      }
      for (lane <- 0 until 14) {
        val inputs = env.updated(slotId, lane)
        results += forsDefs(offsetId).evalTo[Int](inputs).toLong
        results += base.evalTo[Int](inputs).toLong
      }
      results.result()
    }
  }

  def compiled(): Seq[Kernel] = fixtures(false, Array.tabulate(32)(_.toByte), Array.fill[Byte](32)(42))

  def fixtures(mainnet: Boolean, key: Array[Byte], escape: Array[Byte]): Seq[Kernel] = {
    val classical = CGroupElement(CryptoConstants.dlogGroup.generator)
    val pure = serializeStandaloneVerifier(compileV6(StatelessSlhDsaPureScript, pureEnv(key, mainnet))._1)
    val hybrid = serializeStandaloneVerifier(compileV6(StatelessSlhDsaHybridScript, hybridEnv(classical, key, escape, mainnet))._1)
    require(pure.sameElements(instantiatePureVerifierAst(key, mainnet)))
    require(hybrid.sameElements(instantiateHybridVerifierAst(classical.getEncoded.toArray, key, escape, mainnet)))
    Seq(new Kernel(pure), new Kernel(hybrid))
  }

  def generate(kernels: Seq[Kernel]): Array[Byte] = {
    require(kernels.size == 2 && kernels.head.definitions == kernels.last.definitions)
    val source = Seq(
      "import Prim", "", "namespace Slh.Gen", "",
      s"""def pureSha256 := "${kernels.head.hash}"""",
      s"""def hybridSha256 := "${kernels.last.hash}"""",
      "", kernels.head.definitions, "", "end Slh.Gen", ""
    ).mkString("\n")
    source.getBytes(UTF_8)
  }

  def main(args: Array[String]): Unit = VersionContext.withVersions(3, 3) {
    val kernels = compiled()
    Files.write(Paths.get("target", "Gen.lean"), generate(kernels))
    Files.write(Paths.get("target", "CoreGen.lean"), SlhCoreModel.generate(kernels))
    Files.write(Paths.get("target", "PolicyGen.lean"), SlhPolicyModel.generate(kernels))
    Files.write(Paths.get("target", "StubGen.lean"), SlhStubModel.generate())
    ()
  }
}
