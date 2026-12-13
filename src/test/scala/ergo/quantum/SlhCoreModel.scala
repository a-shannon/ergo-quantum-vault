package ergo.quantum

import java.nio.charset.StandardCharsets.UTF_8

import sigma.Coll
import sigma.Extensions.ArrayOps
import sigma.ast._
import sigmastate.interpreter.CErgoTreeEvaluator

import scala.language.existentials

import SlhIndexModel.{Expr, bindings, nodes, render, unique}

final case class SlhCoreTrace(digest: Vector[Byte], fors: Vector[Byte], root: Vector[Byte], accepted: Boolean)

object SlhCoreModel {
  def generate(kernels: Seq[SlhIndexModel.Kernel]): Array[Byte] = {
    SlhIndexModel.generate(kernels)
    val sources = kernels.map(_.verifier.source)
    require(sources.head == sources.last, "Different core projections")
    sources.head.getBytes(UTF_8)
  }
}

final class SlhCoreModel(root: Expr, core: BlockValue, indexId: Int, digestId: Int, treeId: Int,
    leafId: Int, parentId: Int, child: Expr, signatureModel: SlhSignatureModel, packed: Expr, baseId: Int) {
  private val outer = bindings(root.asInstanceOf[BlockValue])
  private val scope = bindings(core)
  private[quantum] val (comparison, heightFold, rootId) = {
    val test: Expr = core.result match {
      case BoolToSigmaProp(value) => value
      case If(value, _, BoolToSigmaProp(FalseLeaf)) => value
      case _ => throw new IllegalArgumentException("SLH result consumer")
    }
    test match {
      case equal @ EQ(SelectField(fold: Fold[_, _], 1), ValUse(id, _)) => (equal, fold, id)
      case _ => throw new IllegalArgumentException("SLH root equality")
    }
  }
  private[quantum] val keyId = scope(rootId) match {
    case Slice(ValUse(id, _), IntConstant(16), IntConstant(32)) => id
    case _ => throw new IllegalArgumentException("SLH root slice")
  }
  private val seedId = unique(scope.iterator.collect {
    case (id, Slice(ValUse(`keyId`, _), IntConstant(0), IntConstant(16))) => id
  }, "SLH seed slice")
  private val messageId = Math.addExact(nodes(root).flatMap {
    case ValUse(id, _) => Iterator.single(id)
    case ValDef(id, _, _) => Iterator.single(id)
    case FuncValue(params, _) => params.iterator.map(_._1)
    case _ => Iterator.empty
  }.max, 1)
  private[quantum] val (digest, firstId, zeroId, message) = scope(digestId) match {
    case CalcSha256(Append(Append(first @ ValUse(id, _), CalcSha256(Append(
        head @ Append(Append(ValUse(again, _), ValUse(`rootId`, _)), context), fold @ Fold(outputs, _, _)))),
        counter @ ValUse(zero, _))) if (outputs: Expr) == Outputs =>
      require(id == again, "SLH repeated randomizer and seed")
      require(context == ByteArrayConstant(new Array[Byte](2)), "SLH context bytes")
      require(outer.get(zero).contains(ByteArrayConstant(new Array[Byte](4))), "SLH MGF1 counter")
      val inner = CalcSha256(Append(head, ValUse(messageId, SCollection(SByte))))
      (CalcSha256(Append(Append(first, inner), counter)), id, zero, fold)
    case _ => throw new IllegalArgumentException("SLH message hash inputs")
  }
  private[quantum] val signatureId = scope(firstId) match {
    case Append(read @ Slice(ValUse(id, _), IntConstant(0), IntConstant(16)), ValUse(`seedId`, _))
        if read == signatureModel.randomizer.slice => id
    case _ => throw new IllegalArgumentException("SLH randomizer and seed")
  }
  signatureModel.checkGuard(signatureId)
  require(!scope.contains(zeroId) && !scope.contains(indexId), "SLH shadowed outer input")

  private def ordered(expr: Expr, count: Int): (Expr, Int, BlockValue) = expr match {
    case Fold(indices, start, FuncValue(Seq((param, _)), body: BlockValue)) =>
      val length = (indices: Expr) match {
        case ValUse(`indexId`, _) => 35
        case Slice(ValUse(`indexId`, _), IntConstant(0), IntConstant(size)) => size
        case _ => -1
      }
      require(length == count, s"SLH ordered $count entries")
      (start, param, body)
    case _ => throw new IllegalArgumentException(s"SLH $count-fold")
  }

  private def fieldId(body: BlockValue, parent: Int, position: Int): Int = unique(body.items.iterator.collect {
    case ValDef(id, _, SelectField(ValUse(`parent`, _), `position`)) => id
  }, s"field $position of $parent")

  private def splitHash(expr: Expr, label: String): (Expr, Expr) = expr match {
    case Slice(hash, IntConstant(0), IntConstant(16)) => (hash: Expr) match {
      case CalcSha256(Append(prefix, payload)) => (prefix, payload)
      case _ => throw new IllegalArgumentException(s"$label hash")
    }
    case _ => throw new IllegalArgumentException(s"$label truncation")
  }

  private def intField(expr: Expr, expected: Int): Boolean = expr match {
    case MethodCall(ValUse(`expected`, SInt), method, Seq(), _) => method.name == "toBytes"
    case _ => false
  }

  private def parts(expr: Expr, local: Map[Int, Expr]): List[Expr] = expr match {
    case Append(left, right) => parts(left, local) ++ parts(right, local)
    case ValUse(id, _) if local.contains(id) => parts(local(id), local)
    case other => List(other)
  }

  private val (start, layerArg, layers) = ordered(heightFold, 7)
  private val layerId = fieldId(layers, layerArg, 2)
  private val layerScope = bindings(layers)
  private val currentLeaf = unique(layerScope.iterator.collect { case (id, value) if value == child => id }, "XMSS leaf")
  private val (forsKey, xmssFold) = (start, layers.result) match {
    case (Tuple(Seq(key, `packed`)), Tuple(Seq(SelectField(path, 1), ValUse(`parentId`, _)))) => (key, path)
    case _ => throw new IllegalArgumentException("SLH layer transition")
  }
  private val (wotsStart, xmssArg, xmssBody) = ordered(xmssFold, 9)
  private val wotsKey = wotsStart match {
    case Tuple(Seq(key, ValUse(`currentLeaf`, _))) => key
    case _ => throw new IllegalArgumentException("XMSS initial index")
  }
  private val (wotsPrefix, wotsParts) = splitHash(wotsKey, "WOTS_PK")
  private val (forsPrefix, forsRoots) = splitHash(forsKey, "FORS_ROOTS")
  private val (wotsEmpty, chainArg, chainBody) = ordered(wotsParts, 35)
  signatureModel.checkChains(chainArg, chainBody)
  private val (forsEmpty, laneArg, laneBody) = ordered(forsRoots, 14)
  private def empty(expr: Expr, label: String): Unit = expr match {
    case Slice(ValUse(`zeroId`, _), IntConstant(0), IntConstant(0)) => ()
    case ValUse(id, _) if scope.get(id).exists {
      case Slice(ValUse(`zeroId`, _), IntConstant(0), IntConstant(0)) => true
      case _ => false
    } => ()
    case _ => throw new IllegalArgumentException(s"$label empty accumulator")
  }
  empty(wotsEmpty, "WOTS_PK")
  empty(forsEmpty, "FORS_ROOTS")
  private val forsFold = laneBody.result match {
    case Append(left, right) => ((left: Expr), (right: Expr)) match {
      case (SelectField(ValUse(`laneArg`, _), 1), SelectField(path, 1)) => path
      case _ => throw new IllegalArgumentException("FORS root append")
    }
    case _ => throw new IllegalArgumentException("FORS root append")
  }
  private val (forsStart, forsArg, forsBody) = ordered(forsFold, 12)
  private val firstNode = forsStart match {
    case Tuple(Seq(node, ValUse(`baseId`, SInt))) => node
    case _ => throw new IllegalArgumentException("FORS initial index")
  }
  private val (leafPrefix, secret) = splitHash(firstNode, "FORS leaf")
  require(secret == signatureModel.forsSecret.slice, "FORS leaf piece")

  private def kind(prefix: Expr, label: String, isFors: Boolean, pairId: Option[Int],
      last: (Expr, Expr) => Boolean): Int = {
    val env = if (isFors) scope else scope ++ layerScope
    parts(prefix, env) match {
      case Slice(ValUse(`keyId`, _), IntConstant(0), IntConstant(16)) :: pad :: layer :: tree ::
          ConcreteCollection(Seq(tag: Constant[_]), SByte) :: pair :: height :: index :: Nil =>
        require(pad == ByteArrayConstant(new Array[Byte](48)), s"$label seed padding")
        if (isFors) require(layer == ConcreteCollection(IndexedSeq(ByteConstant(0)), SByte), s"$label layer")
        else require(layer match {
          case ConcreteCollection(Seq(Downcast(ValUse(`layerId`, SInt), SByte)), SByte) => true
          case _ => false
        }, s"$label layer")
        val expectedTree = if (isFors) treeId else parentId
        require(tree match {
          case LongToByteArray(ValUse(`expectedTree`, SLong)) => true
          case _ => false
        }, s"$label tree")
        require(pairId.fold(zero(pair))(intField(pair, _)), s"$label key pair")
        require(last(height, index), s"$label coordinates")
        implicit val evaluator: CErgoTreeEvaluator = runtime
        tag.evalTo[Byte](Map.empty) & 255
      case _ => throw new IllegalArgumentException(s"$label address layout")
    }
  }

  private def zero(expr: Expr): Boolean = expr match {
    case ValUse(`zeroId`, _) => true
    case _ => false
  }
  private val wotsType = kind(wotsPrefix, "WOTS_PK", false, Some(currentLeaf), (height, index) => zero(height) && zero(index))
  private val rootsType = kind(forsPrefix, "FORS_ROOTS", true, Some(leafId), (height, index) => zero(height) && zero(index))
  private val leafType = kind(leafPrefix, "FORS leaf", true, Some(leafId), (height, index) => zero(height) && intField(index, baseId))

  private def path(body: BlockValue, param: Int, label: String, isFors: Boolean,
      sibling: Expr): (Int, String, String, String) = {
    val level = fieldId(body, param, 2)
    val state = fieldId(body, param, 1)
    val node = fieldId(body, state, 1)
    val index = fieldId(body, state, 2)
    val local = bindings(body)
    val auth = unique(local.iterator.collect { case (id, read) if read == sibling => id }, s"$label sibling")
    val (next, nextId) = body.result match {
      case Tuple(Seq(value, ValUse(id, SInt))) => (value, id)
      case _ => throw new IllegalArgumentException(s"$label transition")
    }
    val (prefix, pair) = splitHash(next, label)
    val fields = parts(prefix, if (isFors) scope else scope ++ layerScope)
    val height = fields.drop(6).headOption match {
      case Some(MethodCall(value, method, Seq(), _)) if method.name == "toBytes" && value.tpe == SInt =>
        render(value, Map(level -> "(some (Int.ofNat level))"))
      case _ => throw new IllegalArgumentException(s"$label height")
    }
    val tag = kind(prefix, label, isFors, Option.when(isFors)(leafId), (_, value) => intField(value, nextId))
    val names = Map(index -> "(some index)")
    val condition = pair match {
      case If(EQ(remainder, IntConstant(0)), Append(ValUse(`node`, _), ValUse(`auth`, _)),
          Append(ValUse(`auth`, _), ValUse(`node`, _))) => render(remainder, names)
      case _ => throw new IllegalArgumentException(s"$label sibling order")
    }
    (tag, height, render(local(nextId), names), condition)
  }
  private val (forsType, heightExpr, parentExpr, parityExpr) =
    path(forsBody, forsArg, "FORS path", true, signatureModel.forsAuth.slice)
  private val (xmssType, xmssHeight, xmssParent, xmssParity) =
    path(xmssBody, xmssArg, "TREE", false, signatureModel.xmssAuth.slice)
  require(heightExpr == xmssHeight, "SLH path height mismatch")
  require(parentExpr == xmssParent, "SLH path index mismatch")
  require(parityExpr == xmssParity, "SLH path parity mismatch")

  private def runtime: CErgoTreeEvaluator = CErgoTreeEvaluator.forProfiling(
    CErgoTreeEvaluator.DefaultProfiler, CErgoTreeEvaluator.DefaultEvalSettings)
  private val inputs = Set(keyId, signatureId, messageId, indexId, zeroId)
  private def freeInputs(value: Any): Set[Int] = value match {
    case ValUse(id, _) => Set(id)
    case FuncValue(params, body) => freeInputs(body) -- params.map(_._1)
    case block: BlockValue => block.items.reverseIterator.foldLeft(freeInputs(block.result)) { (needed, item) =>
      require(needed.contains(item.id), "SLH unused nested binding")
      (needed - item.id) ++ freeInputs(item.rhs)
    }
    case expr: Value[_] with Product => expr.productIterator.flatMap(freeInputs).toSet
    case values: Seq[_] => values.iterator.flatMap(freeInputs).toSet
    case _ => Set.empty
  }
  private val selected = {
    var required = freeInputs(comparison)
    val items = core.items.reverseIterator.flatMap { item =>
      if (inputs.contains(item.id) || !required.contains(item.id)) None
      else {
        val value = if (item.id == digestId) digest else item.rhs
        required = (required - item.id) ++ freeInputs(value)
        Some(ValDef(item.id, value))
      }
    }.toVector.reverse
    require(inputs.size == 5 && required == inputs, "SLH core inputs")
    items
  }
  private val whole = BlockValue(selected, comparison)
  private[quantum] val projectedIds = selected.map(_.id).toSet
  private[quantum] def requireClosed(): Unit = require(freeInputs(root).isEmpty, "open standalone verifier")
  private val observed = BlockValue(selected, Tuple(IndexedSeq(
    Tuple(IndexedSeq(ValUse(digestId, SCollection(SByte)), forsKey)), heightFold)))
  private def environment(key: Array[Byte], signature: Array[Byte], message: Array[Byte])
      (implicit evaluator: CErgoTreeEvaluator): Map[Int, Any] = {
    require(key.length == 32 && signature.length == 7856)
    Map(keyId -> key.toColl, signatureId -> signature.toColl, messageId -> message.toColl,
      indexId -> outer(indexId).evalTo[Coll[Int]](Map.empty), zeroId -> outer(zeroId).evalTo[Coll[Byte]](Map.empty))
  }

  def evaluate(key: Array[Byte], signature: Array[Byte], message: Array[Byte]): Boolean = {
    implicit val evaluator: CErgoTreeEvaluator = runtime
    whole.evalTo[Boolean](environment(key, signature, message))
  }

  def observe(key: Array[Byte], signature: Array[Byte], message: Array[Byte]): SlhCoreTrace = {
    implicit val evaluator: CErgoTreeEvaluator = runtime
    val env = environment(key, signature, message)
    val ((block, fors), (last, rest)) = observed.evalTo[((Coll[Byte], Coll[Byte]), (Coll[Byte], Long))](env)
    require(rest == 0L)
    SlhCoreTrace(block.toArray.toVector, fors.toArray.toVector, last.toArray.toVector, last == scope(rootId).evalTo[Coll[Byte]](env))
  }

  def source: String =
    s"""import Layout
       |import Chain
       |
       |namespace Slh
       |
       |abbrev Bytes := List W8
       |abbrev Hash := Bytes → Bytes
       |
       |namespace Gen
       |
       |def pieceBytes (signature : Bytes) (piece : Piece) : Option Bytes := do
       |  let start ← piece.bounds.1
       |  let stop ← piece.bounds.2
       |  return (signature.drop start.toNat).take (stop - start).toNat
       |
       |def keyRoot (key : Bytes) := (key.take 32).drop 16
       |
       |def messageBlock (hash : Hash) (key signature message : Bytes) : Option Bytes := do
       |  let head := (← pieceBytes signature .randomizer) ++ key.take 16
       |  let inner := hash (head ++ keyRoot key ++ [0#8, 0#8] ++ message)
       |  return hash (head ++ inner ++ List.replicate 4 0#8)
       |
       |def collect {count : Nat} (part : Fin count → Option Bytes) : Option Bytes :=
       |  (List.finRange count).foldlM (fun acc position => do return acc ++ (← part position)) []
       |
       |def nodeHash (hash : Hash) (key : Bytes) (layer : W8) (tree : W64) (kind : W8)
       |    (pair height position : Int) (payload : Bytes) :=
       |  (hash (key.take 16 ++ List.replicate 48 0#8 ++ [layer] ++ longBytes tree ++ [kind] ++
       |    intBytes pair ++ intBytes height ++ intBytes position ++ payload)).take 16
       |
       |def endpoint (hash : Hash) (key signature : Bytes) (state : W64) (layer : Fin 7)
       |    (digits : List SInt) (chain : Fin 35) : Option Bytes := do
       |  let digit ← (← digits[chain.val + 1]?)
       |  let start ← pieceBytes signature (.wotsPart layer chain)
       |  runChain hash key start state layer.val chain.val digit.toNat
       |
       |def wotsKey (hash : Hash) (key signature message : Bytes) (state : W64) (layer : Fin 7) : Option Bytes := do
       |  let octet ← signedByte (Int.ofNat layer.val)
       |  let pair ← child state
       |  let parts ← collect (endpoint hash key signature state layer (wotsOutput message))
       |  return nodeHash hash key octet (parent state) $wotsType#8 pair 0 0 parts
       |
       |def siblingStep (combine : Int → Int → Bytes → Bytes) (node sibling : Bytes) (index : Int)
       |    (level : Nat) : Option (Bytes × Int) := do
       |  let next ← $parentExpr
       |  let parity ← $parityExpr
       |  let height ← $heightExpr
       |  let data := if parity = 0 then node ++ sibling else sibling ++ node
       |  return (combine height next data, next)
       |
       |def path {count : Nat} (combine : Int → Int → Bytes → Bytes) (signature : Bytes)
       |    (auth : Fin count → Piece) (start : Bytes) (index : Int) : Option Bytes := do
       |  let result ← (List.finRange count).foldlM (fun current level => do
       |    let sibling ← pieceBytes signature (auth level)
       |    siblingStep combine current.1 sibling current.2 level.val) (start, index)
       |  return result.1
       |
       |def forsRoot (hash : Hash) (key signature : Bytes) (digest : Digest) (pair : Int)
       |    (lane : Fin 14) : Option Bytes := do
       |  let index ← indexedBase digest (BitVec.ofNat 32 lane.val)
       |  let secret ← pieceBytes signature (.forsSecret lane)
       |  let start := nodeHash hash key 0#8 (tree digest) $leafType#8 pair 0 index secret
       |  path (nodeHash hash key 0#8 (tree digest) $forsType#8 pair) signature (.forsAuth lane) start index
       |
       |def forsKey (hash : Hash) (key signature : Bytes) (digest : Digest) (pair : Int) : Option Bytes := do
       |  let roots ← collect (forsRoot hash key signature digest pair)
       |  return nodeHash hash key 0#8 (tree digest) $rootsType#8 pair 0 0 roots
       |
       |def layerStep (hash : Hash) (key signature : Bytes) (current : Bytes × W64)
       |    (layer : Fin 7) : Option (Bytes × W64) := do
       |  let octet ← signedByte (Int.ofNat layer.val)
       |  let index ← child current.2
       |  let start ← wotsKey hash key signature current.1 current.2 layer
       |  let next ← path (nodeHash hash key octet (parent current.2) $xmssType#8 0) signature
       |    (.xmssAuth layer) start index
       |  return (next, parent current.2)
       |
       |def rebuild (hash : Hash) (key signature message : Bytes) : Option (Bytes × Bytes × Bytes) := do
       |  let block ← messageBlock hash key signature message
       |  let digest : Digest := fun position => block[position.val]?.getD 0#8
       |  let index ← leaf digest
       |  let auth ← forsKey hash key signature digest index
       |  let state := pack (tree digest) (BitVec.ofInt 32 index)
       |  let result ← (List.finRange 7).foldlM (layerStep hash key signature) (auth, state)
       |  return (block, auth, result.1)
       |
       |def verify (hash : Hash) (key signature message : Bytes) : Option Bool := do
       |  if !signatureLength signature.length then return false
       |  let result ← rebuild hash key signature message
       |  return result.2.2 == keyRoot key
       |
       |end Gen
       |end Slh
       |""".stripMargin.replace("\r\n", "\n")
}
