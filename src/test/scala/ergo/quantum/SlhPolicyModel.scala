package ergo.quantum

import java.nio.charset.StandardCharsets.UTF_8

import org.ergoplatform.ErgoBox.R4
import sigma.Coll
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{CGroupElement, CSigmaProp}
import sigmastate.interpreter.CErgoTreeEvaluator

import scala.language.existentials

import SlhIndexModel.{Expr, Kernel, bindings, liveInputs, nodes, unique}

object SlhPolicyModel {
  private def bytes(data: Array[Byte]): String = data.map(octet => s"${octet & 255}#8").mkString("[", ", ", "]")

  def generate(test: Seq[Kernel]): Array[Byte] = {
    val primary = Array.tabulate(32)(_.toByte)
    val commitment = Array.fill[Byte](32)(42)
    val main = SlhIndexModel.fixtures(true, primary, commitment)
    require(SlhCoreModel.generate(test).sameElements(SlhCoreModel.generate(main)), "network core drift")
    require(test.head.definitions == main.head.definitions, "network index drift")
    val policies = (test ++ main).map(_.policy)
    policies.zipWithIndex.foreach { case (policy, slot) =>
      policy.checkParameters(slot % 2 == 1, slot >= 2, primary, commitment)
      require(policy.shared == policies.head.shared, "vault policy drift")
      require(policy.choice == policies(slot % 2).choice, "network selector drift")
    }
    val Seq(pureTest, hybridTest, pureMain, hybridMain) = policies.map(policy => bytes(policy.domain))
    Seq("import Vault", "", "namespace Slh.Gen", "",
      s"""def pureMainSha256 := "${main.head.hash}"""",
      s"""def hybridMainSha256 := "${main.last.hash}"""", "",
      "def domain (hybrid mainnet : Bool) : Bytes :=",
      s"  if hybrid then (if mainnet then $hybridMain else $hybridTest)",
      s"  else (if mainnet then $pureMain else $pureTest)", "",
      policies.head.shared, policies.head.choice, policies(1).choice,
      "def route (blake : Hash) (hybrid mainnet : Bool) (keys : Keys) (witness : Witness) (tx : Tx) : Route :=",
      "  let mode := modeOf witness",
      "  if refresh blake mode tx || batch mode tx then .stop .allow else",
      "  match (if hybrid then hybridChoice blake keys witness mode else pureChoice keys witness mode) with",
      "  | none => .stop .deny",
      "  | some (key, signature, success) => .check key signature (message blake (domain hybrid mainnet) mode tx) success",
      "", "end Slh.Gen", "").mkString("\n").getBytes(UTF_8)
  }
}

final class SlhPolicyModel(root: Expr, core: BlockValue, verifier: SlhCoreModel, indexId: Int) {
  verifier.requireClosed()
  private val outer = root.asInstanceOf[BlockValue]
  private val scope = bindings(outer)
  private val local = bindings(core)
  private val If(fast @ BinOr(refreshTest, batchTest), BoolToSigmaProp(TrueLeaf), signed) = outer.result
  private val modeOption = unique(scope.iterator.collect {
    case (id, GetVar(0, SOption(SByte))) => id
  }, "mode source")
  private val (modeId, absent) = unique(scope.iterator.collect {
    case (id, If(OptionIsDefined(ValUse(`modeOption`, _)), OptionGet(ValUse(`modeOption`, _)), raw: Constant[_]))
        if raw.tpe == SByte => (id, raw)
  }, "mode default")
  private val (prefix, dispatch, hybrid) = signed match {
    case block: BlockValue =>
      require(block.items.size == 1, "normal mode alias")
      (block.items, block.result, true)
    case other => (IndexedSeq.empty[BlockItem], other, false)
  }
  private val If(allowed, guarded: BlockValue, BoolToSigmaProp(FalseLeaf)) = dispatch
  private val If(guard, branch, BoolToSigmaProp(FalseLeaf)) = guarded.result
  require(branch == core, "guarded verifier")
  private val options = bindings(guarded)
  private val signatureSource = local(verifier.signatureId)
  private val OptionGet(ValUse(signatureOption, _)) = signatureSource
  require(options(signatureOption) == GetVar(1, SOption(SCollection(SByte))), "signature source")
  require(local.contains(verifier.keyId) == hybrid && scope.contains(verifier.keyId) != hybrid, "active key scope")
  private val active = if (hybrid) local(verifier.keyId) else scope(verifier.keyId)
  private val dataId = unique(local.iterator.collect {
    case (id, MethodCall(Context, method, Seq(), _)) if method == SContextMethods.dataInputsMethod => id
  }, "data inputs")
  private val portIds = Set(verifier.signatureId, dataId) ++ (if (hybrid) Set(verifier.keyId) else Set.empty[Int])
  require(local.keySet == (verifier.projectedIds ++ portIds) && (verifier.projectedIds intersect portIds).isEmpty,
    "unaccounted verifier bindings")
  require(outer.items.map(_.id).take(2) == Seq(modeOption, modeId) && scope.size == 5 &&
    scope.keySet.intersect(local.keySet).isEmpty && options.keySet.intersect(scope.keySet ++ local.keySet).isEmpty,
    "outer scope")
  require(core.items.takeWhile(_.id != verifier.signatureId).forall(_.id != verifier.firstId), "signature order")
  private val domainValue = unique(nodes(verifier.message).collect {
    case ByteArrayConstant(tag) => tag
  }, "domain bytes")
  val domain: Array[Byte] = domainValue.toArray
  private val feeValue = unique(nodes(refreshTest).collect { case ByteArrayConstant(hash) => hash }, "fee commitment")
  private val primary = if (hybrid) active match {
    case If(ValUse(id, _), key @ ByteArrayConstant(_), OptionGet(ValUse(escape, _))) =>
      require(prefix.head.id == id && options(escape) == GetVar(2, SOption(SCollection(SByte))), "active escape source")
      require(core.items.head.id == verifier.keyId, "active key order")
      key
    case _ => throw new IllegalArgumentException("active key selection")
  } else active
  private val ByteArrayConstant(primaryValue) = primary
  require(primaryValue.length == 32, "folded key length")
  private val (pointId, escapeHash) = if (hybrid) {
    val If(test, If(ValUse(normal, _), CreateProveDlog(ValUse(point, _)), BoolToSigmaProp(TrueLeaf)),
      BoolToSigmaProp(FalseLeaf)) = core.result
    require(test == verifier.comparison && normal == prefix.head.id, "hybrid success consumer")
    require(options.size == 2 && !scope.contains(normal) && !options.contains(normal) && !local.contains(normal), "hybrid aliases")
    val hash = unique(nodes(guard).collect { case ByteArrayConstant(value) => value }, "escape commitment")
    require(hash.length == 32 && scope(point).tpe == SGroupElement, "hybrid parameters")
    (point, hash.toArray)
  } else {
    require(core.result == BoolToSigmaProp(verifier.comparison) && options.size == 1, "pure success consumer")
    (verifier.keyId, Array.emptyByteArray)
  }
  require(Set(modeOption, modeId, pointId, indexId, verifier.zeroId) == scope.keySet, "parameter bindings")

  def checkParameters(isHybrid: Boolean, mainnet: Boolean, key: Array[Byte], commitment: Array[Byte]): Unit = {
    require(hybrid == isHybrid && primaryValue.toArray.sameElements(key), "primary parameter")
    val kind = if (hybrid) "hybrid" else "pure"
    val network = if (mainnet) "mainnet" else "testnet"
    require(domain.sameElements(s"ergo-slhdsa-$kind-vault/v1/$network".getBytes(UTF_8)), "domain parameter")
    require(feeValue.toArray.sameElements(QuantumVaultContracts.CanonicalMinerFeePropHash), "miner fee parameter")
    if (hybrid) {
      require(escapeHash.sameElements(commitment), "escape parameter")
      require(scope(pointId) == GroupElementConstant(CGroupElement(CryptoConstants.dlogGroup.generator)), "DLog parameter")
    }
  }

  private def render(expr: Expr, names: Map[Int, String], constants: Map[Expr, String] = Map.empty): String = {
    def show(child: Expr): String = render(child, names, constants)
    def binary(left: Expr, op: String, right: Expr): String = s"(${show(left)} $op ${show(right)})"
    def generator(value: Expr): Boolean = value match {
      case MethodCall(Global, method, Seq(), _) => method == SGlobalMethods.groupGeneratorMethod
      case _ => false
    }
    def fieldOf(value: Expr, param: Int, slot: Int): Boolean = value match {
      case SelectField(ValUse(`param`, _), `slot`) => true
      case _ => false
    }
    expr match {
      case known if constants.contains(known) => constants(known)
      case ValUse(id, _) => names.getOrElse(id, throw new IllegalArgumentException(s"unmapped policy binding $id"))
      case Self => "tx.selfBox"
      case Inputs => "tx.inputs"
      case Outputs => "tx.outputs"
      case Height => "tx.height"
      case TrueLeaf => "true"
      case FalseLeaf => "false"
      case IntConstant(number) => number.toString
      case LongConstant(number) => number.toString
      case value: Constant[_] if value.tpe == SByte =>
        implicit val evaluator: CErgoTreeEvaluator = CErgoTreeEvaluator.forProfiling(
          CErgoTreeEvaluator.DefaultProfiler, CErgoTreeEvaluator.DefaultEvalSettings)
        s"${value.evalTo[Byte](Map.empty) & 255}#8"
      case block: BlockValue =>
        liveInputs(block)
        val nested = block.items.foldLeft(names) { (scope, item) =>
          require(!scope.contains(item.id), "shadowed predicate binding")
          scope.updated(item.id, render(item.rhs, scope, constants))
        }
        render(block.result, nested, constants)
      case If(condition, yes, no) => s"(if ${show(condition)} then ${show(yes)} else ${show(no)})"
      case BinAnd(left, right) => binary(left, "&&", right)
      case BinOr(left, right) => binary(left, "||", right)
      case LogicalNot(value) => s"(!${show(value)})"
      case EQ(left, right) => binary(left, "==", right)
      case NEQ(ValUse(id, _), Exponentiate(base, zero))
          if hybrid && id == pointId && generator(base) && zero == BigIntConstant(0L) =>
        "keys.classical.isSome"
      case NEQ(left, right) => binary(left, "!=", right)
      case LE(left, right) => s"(decide ${binary(left, "≤", right)})"
      case GE(left, right) => s"(decide ${binary(left, "≥", right)})"
      case LT(left, right) => s"(decide ${binary(left, "<", right)})"
      case ArithOp(left, right, code) if code == ArithOp.Minus.opCode && expr.tpe == SLong =>
        s"((subLong ${show(left)} ${show(right)}).getD 0)"
      case ArithOp(left, right, code) if expr.tpe == SInt =>
        val op = Map(ArithOp.Minus.opCode -> "checkedSub", ArithOp.Plus.opCode -> "checkedAdd")(code)
        s"(($op (some ${show(left)}) (some ${show(right)})).getD 0)"
      case ByIndex(boxes, IntConstant(position), None) if position == 0 || position == 1 =>
        s"((${show(boxes)}[$position]?).getD emptyView)"
      case ExtractScriptBytes(box) => s"${show(box)}.script"
      case ExtractId(box) => s"${show(box)}.id"
      case ExtractBytesWithNoRef(box) => s"${show(box)}.raw"
      case ExtractAmount(box) => s"${show(box)}.amount"
      case SelectField(ExtractCreationInfo(box), 1) => s"${show(box)}.born"
      case MethodCall(box, method, Seq(), _) if method == SBoxMethods.tokensMethod => s"${show(box)}.tokens"
      case OptionIsDefined(ExtractRegisterAs(box, R4, SOption(SInt))) => s"${show(box)}.hasR4"
      case OptionIsDefined(value) => s"${show(value)}.isSome"
      case OptionGet(value) if expr.tpe == SCollection(SByte) => s"(${show(value)}.getD [])"
      case SizeOf(items) => s"(Int.ofNat ${show(items)}.length)"
      case MethodCall(value, method, Seq(), _) if method.name == "toBytes" && value.tpe == SInt =>
        s"(intBytes ${show(value)})"
      case ConcreteCollection(Seq(mode), SByte) => s"[${show(mode)}]"
      case CalcBlake2b256(input) => s"(blake ${show(input)})"
      case Append(left, right) => binary(left, "++", right)
      case Fold(items, start, FuncValue(Seq((param, _)), CalcBlake2b256(Append(first, field))))
          if fieldOf(first, param, 1) =>
        val member = (field: Expr) match {
          case ExtractId(box) if fieldOf(box, param, 2) => "id"
          case ExtractBytesWithNoRef(box) if fieldOf(box, param, 2) => "raw"
          case _ => throw new IllegalArgumentException("message payload")
        }
        s"(${show(items)}.foldl (fun acc box => blake (acc ++ box.$member))\n    ${show(start)})"
      case other => throw new IllegalArgumentException(s"unmapped policy expression: $other")
    }
  }

  private val modeName = Map(modeId -> "mode")
  val shared: String = Seq(
    s"def modeOf (witness : Witness) : W8 := witness.mode.getD ${render(absent, Map.empty)}",
    s"def feeHash : Bytes := ${SlhPolicyModel.bytes(feeValue.toArray)}",
    "def refresh (blake : Hash) (mode : W8) (tx : Tx) : Bool :=\n  " +
      render(refreshTest, modeName, Map(ByteArrayConstant(feeValue) -> "feeHash")),
    "def batch (mode : W8) (tx : Tx) : Bool :=\n  " + render(batchTest, modeName),
    "def message (blake : Hash) (tag : Bytes) (mode : W8) (tx : Tx) : Bytes :=\n  " +
      render(verifier.message, modeName.updated(dataId, "tx.dataInputs"), Map(ByteArrayConstant(domainValue) -> "tag"))
  ).mkString("\n\n") + "\n"

  val choice: String = {
    val normal = if (hybrid) modeName.updated(prefix.head.id, "normal") else modeName
    val names = normal ++ options.map {
      case (id, GetVar(1, kind)) if kind == SOption(SCollection(SByte)) => id -> "witness.signature"
      case (id, GetVar(2, kind)) if kind == SOption(SCollection(SByte)) => id -> "witness.escape"
      case _ => throw new IllegalArgumentException("extension type")
    }
    val ready = render(guard, names, Map(ByteArrayConstant(escapeHash) -> "keys.commitment"))
    val selected = render(active, names, Map(primary -> "keys.primary"))
    val success = if (hybrid) "(if normal then .prove (keys.classical.getD []) else .allow)" else ".allow"
    val head = if (hybrid) "hybridChoice (blake : Hash)" else "pureChoice"
    val alias = if (hybrid) s"  let normal := ${render(prefix.head.rhs, modeName)}\n" else ""
    s"def $head (keys : Keys) (witness : Witness) (mode : W8) : Option Choice :=\n" + alias +
      s"  if ${render(allowed, normal)} then\n    if $ready then\n" +
      s"      some ($selected, ${render(signatureSource, names)}, $success)\n    else none\n  else none\n"
  }

  private def probe(outcome: Value[SBoolean.type]): BlockValue = {
    val finish: Expr = core.result match {
      case BoolToSigmaProp(_) => BoolToSigmaProp(outcome)
      case If(_, yes, no) => If(outcome, yes, no)
    }
    val denied = BoolToSigmaProp(FalseLeaf)
    val gate = BlockValue(guarded.items, If(guard, finish, denied))
    val permitted = If(allowed, gate, denied)
    val attempt: Expr = if (hybrid) BlockValue(prefix, permitted) else permitted
    BlockValue(outer.items, If(fast, BoolToSigmaProp(TrueLeaf), attempt))
  }

  private lazy val failed = probe(FalseLeaf)
  private lazy val passed = probe(TrueLeaf)
  private lazy val payload = BlockValue(outer.items :+ core.items.find(_.id == dataId).get, verifier.message)
  private lazy val ports = BlockValue(outer.items ++ prefix ++ guarded.items, Tuple(IndexedSeq(active, signatureSource)))

  def observe(implicit runtime: CErgoTreeEvaluator): (Array[Byte], CSigmaProp, CSigmaProp, Option[(Array[Byte], Array[Byte])]) = {
    val digest = payload.evalTo[Coll[Byte]](Map.empty)
    val rejected = failed.evalTo[CSigmaProp](Map.empty)
    val accepted = passed.evalTo[CSigmaProp](Map.empty)
    val request = if (rejected == accepted) None else {
      val (key, signature) = ports.evalTo[(Coll[Byte], Coll[Byte])](Map.empty)
      Some(key.toArray -> signature.toArray)
    }
    (digest.toArray, rejected, accepted, request)
  }

  def evaluate(implicit runtime: CErgoTreeEvaluator): CSigmaProp = root.evalTo[CSigmaProp](Map.empty)
}
