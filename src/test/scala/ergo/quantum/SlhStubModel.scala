package ergo.quantum

import java.nio.charset.StandardCharsets.UTF_8

import scorex.crypto.hash.Blake2b256
import sigma.ast._
import sigma.serialization.ValueSerializer

object SlhStubModel {
  import QuantumVaultContracts._
  import StatelessSlhDsaVaults._

  final case class Projection(read: Byte, run: Byte, guard: BlockValue) {
    def source: String = Seq(
      "import Vault", "", "namespace Slh.Gen", "",
      "def stub (blake : Hash) (pin : Bytes) (extension : Nat → Option Bytes)",
      "    (execute : Bytes → Option Verdict) : Option Verdict :=",
      s"  match extension $read with",
      "  | none => some .deny",
      "  | some raw =>",
      s"    if blake raw == pin then (extension $run).bind execute else some .deny",
      "", "end Slh.Gen", "").mkString("\n")
  }

  def project(tree: ErgoTree, expected: Array[Byte]): Projection = (tree.toProposition(replaceConstants = true): Value[_]) match {
    case BlockValue(Seq(binding @ ValDef(id, Seq(), GetVar(read, kind))),
        If(test @ BinAnd(OptionIsDefined(ValUse(present, _)),
          EQ(CalcBlake2b256(OptionGet(ValUse(value, _))), ByteArrayConstant(pin))),
          DeserializeContext(run, SSigmaProp), BoolToSigmaProp(FalseLeaf))) =>
      require(kind == SOption(SCollection(SByte)) && present == id && value == id, "stub binding")
      require(read == 7 && run == read, "stub extension")
      require(pin.length == 32 && pin.toArray.sameElements(expected), "stub commitment")
      Projection(read, run, BlockValue(IndexedSeq(binding), test))
    case _ => throw new IllegalArgumentException("stub shape")
  }

  def checked(tree: ErgoTree, bytes: Array[Byte], raw: Array[Byte]): Projection = {
    val pin = Blake2b256.hash(raw)
    val (_, compiled) = compileV6(stubHashPinnedVaultScript(VerifierVarId), stubHashPinnedEnv(pin))
    require(bytes.length == 64 && tree.bytes.sameElements(bytes) && bytes.sameElements(compiled), "stub bytes")
    val decoded = ValueSerializer.deserialize(raw)
    require(decoded.tpe == SSigmaProp && ValueSerializer.serialize(decoded).sameElements(raw), "verifier round trip")
    project(tree, pin)
  }

  def generate(): Array[Byte] = {
    val profiles = Seq(false, true).flatMap { mainnet =>
      SlhIndexModel.fixtures(mainnet, Array.tabulate(32)(_.toByte), Array.fill[Byte](32)(42)).map { kernel =>
        val raw = kernel.serialized
        val (tree, bytes, _) = buildStubTreeForAst(raw)
        checked(tree, bytes, raw).source
      }
    }
    require(profiles.size == 4 && profiles.distinct.size == 1, "stub profile drift")
    profiles.head.getBytes(UTF_8)
  }
}
