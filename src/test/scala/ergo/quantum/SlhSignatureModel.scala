package ergo.quantum

import sigma.Coll
import sigma.Extensions.ArrayOps
import sigma.ast._
import sigmastate.interpreter.CErgoTreeEvaluator

import SlhIndexModel.{Expr, bindings, liveInputs, loop, nodes, render, unique, uses}

final case class SlhChainTrace(digit: Int, steps: Vector[Int], probe: Vector[Byte], inputs: Vector[Vector[Byte]], end: Vector[Byte])

final class SlhSignatureModel(root: Expr, core: BlockValue, indexId: Int, parentId: Int, child: Expr) {
  private val (optionId, sizeTest, size) = unique(nodes(root).collect {
    case outer @ BlockValue(_, If(BinAnd(BinAnd(_, OptionIsDefined(ValUse(present, _))),
        test @ EQ(SizeOf(OptionGet(ValUse(source, _))), IntConstant(length))), branch, BoolToSigmaProp(FalseLeaf)))
        if branch == core && present == source && bindings(outer).get(source).contains(GetVar(1, SOption(SCollection(SByte)))) =>
      (source, test, length)
  }, "signature length guard on extension 1")
  private val signatureId = unique(core.items.iterator.collect {
    case ValDef(id, _, OptionGet(ValUse(`optionId`, _))) => id
  }, "signature binding")
  require(nodes(core).count { case ValUse(`optionId`, _) => true; case _ => false } == 1, "signature alias")
  require(nodes(core).count { case ValUse(`signatureId`, _) => true; case _ => false } == 5, "signature reads")

  private def evaluator: CErgoTreeEvaluator = CErgoTreeEvaluator.forProfiling(
    CErgoTreeEvaluator.DefaultProfiler, CErgoTreeEvaluator.DefaultEvalSettings)

  def acceptsSize(bytes: Coll[Byte]): Boolean = {
    implicit val runtime: CErgoTreeEvaluator = evaluator
    sizeTest.evalTo[Boolean](Map(optionId -> Some(bytes)))
  }

  private def ordinal(body: BlockValue, param: Int): Int = unique(body.items.iterator.collect {
    case ValDef(id, _, SelectField(ValUse(`param`, _), 2)) => id
  }, "fold index")

  private def readIn(expr: Expr): Slice[_] = unique(nodes(expr).collect {
    case read @ Slice(ValUse(`signatureId`, _), _, _) => read
  }, "signature slice")

  private val (initial, layerParam, layers) = loop(core.result, 7, indexId)
  private val Tuple(Seq(forsKey, _)) = initial
  private val (_, forsParam, fors) = loop(forsKey, 14, indexId)
  private val (forsStart, authParam, forsPath) = loop(fors.result, 12, indexId)
  private val (xmssStart, xmssParam, xmssPath) = loop(layers.result, 9, indexId)
  private val Tuple(Seq(xmssKey, _)) = xmssStart
  private val (chainParam, chains) = unique(nodes(xmssKey).collect {
    case Fold(ValUse(`indexId`, _), _, FuncValue(Seq((param, _)), body: BlockValue)) => (param, body)
  }, "35-chain fold")
  private[quantum] def checkGuard(id: Int): Unit =
    require(id == signatureId && size == 7856, "SLH signature guard")

  private[quantum] def checkChains(param: Int, body: BlockValue): Unit =
    require(param == chainParam && body == chains, "SLH WOTS chain projection")

  private val laneId = ordinal(fors, forsParam)
  private val layerId = ordinal(layers, layerParam)
  private val chainId = ordinal(chains, chainParam)
  private val salt = unique(core.items.iterator.collect {
    case ValDef(_, _, Append(read @ Slice(ValUse(`signatureId`, _), _, _), _)) => read
  }, "randomizer")

  private final class Projection(name: String, ids: Set[Int], scopes: BlockValue*) {
    private val locals = scopes.iterator.flatMap(_.items).filterNot(item => ids.contains(item.id)).toVector
    require(locals.map(_.id).distinct.size == locals.size, s"Shadowed bindings in $name")

    def apply(expr: Expr): Expr = {
      var needed = uses(expr)
      val selected = locals.reverseIterator.filter { item =>
        val used = needed.contains(item.id)
        if (used) needed = (needed - item.id) ++ uses(item.rhs)
        used
      }.toVector.reverse
      require(needed.subsetOf(ids), s"Unexpected dependency in $name: $needed")
      if (selected.isEmpty) expr else BlockValue(selected, expr)
    }
  }

  final class Read(name: String, private[quantum] val slice: Slice[_], inputs: Seq[(Int, String)], scopes: BlockValue*) {
    private val ids = inputs.map(_._1)
    private val project = new Projection(name, ids.toSet + signatureId, scopes: _*)
    private val start = project(slice.from)
    private val end = project(slice.until)
    private val read = project(slice)
    val definition: String = {
      val params = inputs.map { case (_, label) => s" ($label : Nat)" }.mkString
      val names = inputs.map { case (id, label) => id -> s"(some (Int.ofNat $label))" }.toMap
      s"def $name$params : SInt × SInt := (${render(start, names)}, ${render(end, names)})"
    }

    def observe(signature: Coll[Byte], coordinates: Int*): (Int, Int, Coll[Byte]) = {
      require(coordinates.size == ids.size)
      implicit val runtime: CErgoTreeEvaluator = evaluator
      val env = ids.zip(coordinates).toMap[Int, Any].updated(signatureId, signature)
      (start.evalTo[Int](env), end.evalTo[Int](env), read.evalTo[Coll[Byte]](env))
    }
  }

  val randomizer = new Read("randomizer", salt, Seq.empty)
  val forsSecret = new Read("forsSecret", readIn(forsStart), Seq(laneId -> "lane"), fors)
  val forsAuth = new Read("forsAuth", readIn(forsPath),
    Seq(laneId -> "lane", ordinal(forsPath, authParam) -> "level"), fors, forsPath)
  val wotsPart = new Read("wotsPart", readIn(chains),
    Seq(layerId -> "layer", chainId -> "chain"), layers, chains)
  val xmssAuth = new Read("xmssAuth", readIn(xmssPath),
    Seq(layerId -> "layer", ordinal(xmssPath, xmssParam) -> "level"), layers, xmssPath)

  private val stateId = unique(layers.items.iterator.collect {
    case ValDef(id, _, SelectField(ValUse(`layerParam`, _), 1)) => id
  }, "hypertree state")
  private val table = unique(nodes(root).collect {
    case ValDef(`indexId`, _, values) => values
  }, "index table binding")
  private val (foldId, digitFold, seed, digitParam, step) = unique(layers.items.iterator.collect {
    case ValDef(id, _, fold @ Fold(Slice(ValUse(`indexId`, _), IntConstant(0), IntConstant(16)),
        Tuple(Seq(Slice(ValUse(`indexId`, _), IntConstant(0), IntConstant(0)), start)),
        FuncValue(Seq((param, _)), body: BlockValue))) => (id, fold, start, param, body)
  }, "16-byte WOTS fold")
  private val accumulatorId = unique(step.items.iterator.collect {
    case ValDef(id, _, SelectField(ValUse(`digitParam`, _), 1)) => id
  }, "WOTS accumulator")
  private def field(expr: Expr, source: Int, number: Int): Boolean = expr match {
    case SelectField(ValUse(`source`, _), offset) => offset == number
    case _ => false
  }
  private val rawId = unique(step.items.iterator.collect {
    case ValDef(id, _, Upcast(ByIndex(node, index, None), SInt))
        if field(node, stateId, 1) && field(index, digitParam, 2) => id
  }, "WOTS node byte")
  private val checksumId = unique(layers.items.iterator.collect {
    case ValDef(id, _, SelectField(ValUse(`foldId`, _), 2)) => id
  }, "WOTS checksum")
  private val (digits, suffix, chainFold, schedule, stepParam, stepBody, tableEnd, stop) = chains.result match {
    case Append(previous, fold @ Fold(range @ Slice(Slice(ValUse(`indexId`, _), IntConstant(0), IntConstant(limit)),
        ByIndex(all @ Append(message, ConcreteCollection(tail, SInt)),
          ValUse(`chainId`, _), None), IntConstant(end)), initialRead, FuncValue(Seq((param, _)), body)))
        if field(previous, chainParam, 1) && field(message, foldId, 1) && tail.size == 3 &&
          limit == 15 && end == 15 =>
      require(initialRead == readIn(chains), "WOTS initial signature slice")
      (all, tail, fold, range, param, body, limit, end)
    case _ => throw new IllegalArgumentException("Expected WOTS digit lookup and chain append")
  }

  private val stepDefinition = step.result match {
    case Tuple(Seq(Append(message, ConcreteCollection(Seq(first, second), SInt)),
        ArithOp(previous, increment, plus))) if plus == ArithOp.Plus.opCode &&
        field(message, accumulatorId, 1) && field(previous, accumulatorId, 2) =>
      require(liveInputs(step) == Set(digitParam, stateId), "Unexpected WOTS step inputs")
      val arithmetic = step.items.filterNot(item => item.id == accumulatorId || item.id == rawId)
      def show(expr: Expr): String = render(BlockValue(arithmetic, expr), Map(rawId -> "(widenByte raw)"))
      "def wotsStep (raw : W8) (previous : SInt) : SInt × SInt × SInt :=\n" +
        s"  (${show(first)},\n   ${show(second)},\n   (checkedAdd previous ${show(increment)}))"
    case _ => throw new IllegalArgumentException("Expected WOTS digit append and checksum addition")
  }

  private val tailDefinition = "def wotsSuffix (total : SInt) : SInt × SInt × SInt := " +
    suffix.map(expr => render(expr, Map(checksumId -> "total"))).mkString("(", ", ", ")")

  def observeWots(node: Coll[Byte]): Vector[Int] = {
    require(node.length == 16)
    implicit val runtime: CErgoTreeEvaluator = evaluator
    val env = Map[Int, Any](indexId -> table.evalTo[Coll[Int]](Map.empty), stateId -> (node, 0L))
    val result = digitFold.evalTo[(Coll[Int], Int)](env)
    val inputs = Map[Int, Any](foldId -> result, checksumId -> result._2)
    result._2 +: digits.evalTo[Coll[Int]](inputs).toArray.toVector
  }

  private val (preimage, truncated) = stepBody match {
    case Slice(hash, IntConstant(0), IntConstant(width)) if width == 16 => (hash: Expr) match {
      case CalcSha256(input) => (input, width)
      case _ => throw new IllegalArgumentException("Expected WOTS SHA-256")
    }
    case _ => throw new IllegalArgumentException("Expected WOTS SHA-256 truncation")
  }
  private val coreScope = bindings(core)
  private val layerScope = bindings(layers)
  private val chainScope = bindings(chains)
  private val leafId = unique(layerScope.iterator.collect { case (id, value) if value == child => id }, "WOTS leaf")
  private val keyId = unique(nodes(core.result).collect {
    case EQ(_, ValUse(rootId, _)) if coreScope.contains(rootId) => coreScope(rootId)
  }.collect { case Slice(ValUse(id, _), IntConstant(16), IntConstant(32)) => id }, "WOTS key source")

  private def parts(expr: Expr): List[Expr] = expr match {
    case Append(left, right) => parts(left) ++ parts(right)
    case ValUse(id, _) if chainScope.contains(id) => parts(chainScope(id))
    case ValUse(id, _) if layerScope.contains(id) => parts(layerScope(id))
    case ValUse(id, _) if coreScope.contains(id) && id != keyId => parts(coreScope(id))
    case other => List(other)
  }

  private def addressField(expr: Expr)(implicit runtime: CErgoTreeEvaluator): String = expr match {
    case ConcreteCollection(Seq(Downcast(ValUse(`layerId`, SInt), SByte)), SByte) => "[layerByte]"
    case LongToByteArray(ValUse(`parentId`, SLong)) => "longBytes (parent state)"
    case LongToByteArray(ValUse(_, SLong)) => throw new IllegalArgumentException("Unexpected WOTS parent id")
    case ConcreteCollection(Seq(kind: Constant[_]), SByte) => s"[${kind.evalTo[Byte](Map.empty) & 255}#8]"
    case MethodCall(value, method, Seq(), _) if method.name == "toBytes" && value.tpe == SInt =>
      value match {
        case ValUse(`leafId`, _) => "intBytes leafIndex"
        case ValUse(`chainId`, _) => "intBytes (Int.ofNat chain)"
        case raw if field(raw, stepParam, 2) => "intBytes (Int.ofNat step)"
        case _ => throw new IllegalArgumentException("Unknown WOTS integer field")
      }
    case _ => throw new IllegalArgumentException("Unknown WOTS address field")
  }

  private val chainDefinitions = {
    implicit val runtime: CErgoTreeEvaluator = evaluator
    val ordinals = table.evalTo[Coll[Int]](Map.empty).toArray.mkString("[", ", ", "]")
    val (from, until, padding, fields) = parts(preimage) match {
      case Slice(ValUse(sourceId, _), IntConstant(start), IntConstant(end)) :: (pad: Constant[_]) :: rest
          if start >= 0 && end >= start && pad.tpe == SCollection(SByte) &&
            rest.length == 7 && field(rest.last, stepParam, 1) =>
        require(sourceId == keyId, "WOTS public key source")
        val bytes = pad.evalTo[Coll[Byte]](Map.empty)
        require(bytes.length == 48, "WOTS padding length")
        require(bytes.toArray.forall(_ == 0), "WOTS padding content")
        (start, end, bytes.length, rest.init.map(addressField))
      case _ => throw new IllegalArgumentException("Expected WOTS seed, padding, six fields and accumulator")
    }
    Seq(
      "def chainSteps (digit : Nat) : List Nat :=",
      s"  ((($ordinals.take $tableEnd).take $stop).drop digit)",
      "",
      "def chainAddress (state : W64) (layer chain step : Nat) : Option (List W8) := do",
      "  let layerByte ← signedByte (Int.ofNat layer)",
      "  let leafIndex ← child state",
      s"  return ${fields.mkString(" ++ ")}",
      "",
      "def chainInput (key node : List W8) (state : W64) (layer chain step : Nat) : Option (List W8) := do",
      "  let address ← chainAddress state layer chain step",
      s"  return (key.take $until).drop $from ++ List.replicate $padding 0#8 ++ address ++ node",
      "",
      "def runChain (hash : List W8 → List W8) (key start : List W8) (state : W64) (layer chain digit : Nat) : Option (List W8) :=",
      "  (chainSteps digit).foldlM (fun node step => do",
      "    let input ← chainInput key node state layer chain step",
      s"    return (hash input).take $truncated) start"
    ).mkString("\n")
  }

  private val projectChain = new Projection("WOTS chain",
    Set(indexId, layerId, stateId, keyId, signatureId, chainId, foldId, stepParam), core, layers, chains)
  private val compiledDigit = projectChain(schedule.from)
  private val compiledRange = projectChain(schedule)
  private val compiledInput = projectChain(preimage)
  private val compiledStep = projectChain(stepBody)
  private val compiledChain = projectChain(chainFold)

  def observeChain(key: Coll[Byte], signature: Coll[Byte], state: Long, layer: Int, chain: Int,
      source: Either[Int, Coll[Byte]], probe: Int): SlhChainTrace = {
    require(key.length == 32 && signature.length == 7856 && state >= 0)
    require(0 <= layer && layer < 7 && 0 <= chain && chain < 35 && 0 <= probe && probe < 15)
    implicit val runtime: CErgoTreeEvaluator = evaluator
    val ordinals = table.evalTo[Coll[Int]](Map.empty)
    val digitResult = source match {
      case Right(bytes) =>
        require(bytes.length == 16)
        digitFold.evalTo[(Coll[Int], Int)](Map(indexId -> ordinals, stateId -> (bytes, state)))
      case Left(digit) =>
        require(0 <= digit && digit < 16)
        val digits = Array.fill(32)(0)
        if (chain < 32) digits(chain) = digit
        (digits.toColl, if (chain < 32) 0 else digit << (4 * (34 - chain)))
    }
    val start = wotsPart.observe(signature, layer, chain)._3
    val currentNode = source.getOrElse(new Array[Byte](16).toColl)
    val env = Map[Int, Any](indexId -> ordinals, layerId -> layer, chainId -> chain, stateId -> (currentNode, state),
      keyId -> key, signatureId -> signature, foldId -> digitResult)
    val steps = compiledRange.evalTo[Coll[Int]](env).toArray.toVector
    def input(node: Coll[Byte], step: Int): Vector[Byte] =
      compiledInput.evalTo[Coll[Byte]](env.updated(stepParam, (node, step))).toArray.toVector
    val inputs = Vector.newBuilder[Vector[Byte]]
    val last = steps.foldLeft(start) { (node, step) =>
      inputs += input(node, step)
      compiledStep.evalTo[Coll[Byte]](env.updated(stepParam, (node, step)))
    }
    val result = compiledChain.evalTo[Coll[Byte]](env)
    require(result == last, "Compiled WOTS fold differs from step replay")
    SlhChainTrace(compiledDigit.evalTo[Int](env), steps, input(start, probe), inputs.result(), result.toArray.toVector)
  }

  val definitions: String = (Seq(s"def signatureLength (length : Nat) : Bool := length == $size") ++
    Seq(randomizer, forsSecret, forsAuth, wotsPart, xmssAuth).map(_.definition) ++
    Seq(s"def wotsStart : SInt := ${render(seed, Map.empty)}", stepDefinition, tailDefinition, chainDefinitions)).mkString("\n\n")
}
