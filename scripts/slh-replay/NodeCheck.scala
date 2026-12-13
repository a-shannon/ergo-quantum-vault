import com.typesafe.config.ConfigFactory
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Paths}
import scala.collection.JavaConverters._
import org.ergoplatform.ErgoBox
import org.ergoplatform.modifiers.history.PreHeader
import org.ergoplatform.modifiers.history.extension.Extension
import org.ergoplatform.modifiers.mempool.ErgoTransactionSerializer
import org.ergoplatform.nodeView.state.{UpcomingStateContext, VotingData}
import org.ergoplatform.settings._
import org.ergoplatform.wallet.interpreter.ErgoInterpreter
import scorex.util.ModifierId
import scorex.util.encode.Base16
import sigma.VersionContext

object NodeCheck {
  val epochId = "441098b8ef5f997b7d72ab5008ff69998a1498dff8a77aad3f150ee7a18b4f9b"
  val extDigest = "cdde55c01242b640818363495d93a0d74beb519754663c981a12ff9c63c5e835"
  val fields = Files.readAllLines(Paths.get("epoch-extension.txt"), StandardCharsets.US_ASCII).asScala.toVector.map { line =>
    val Array(k,v) = line.split(" ")
    (Base16.decode(k).get, Base16.decode(v).get)
  }
  val extension = Extension(ModifierId @@ epochId, fields, None)
  require(Base16.encode(extension.digest) == extDigest)
  val params = Parameters.parseExtension(1934336,extension).get
  val rules = ErgoValidationSettings.parseExtension(extension).get
  require(params.blockVersion == 4 && params.maxBlockCost == 8001091 && params.maxBlockSize == 1271009)
  require(params.inputCost == 2407 && params.outputCost == 298 && params.dataInputCost == 100)
  require(params.tokenAccessCost == 100 && params.storageFeeFactor == 1250000 && params.minValuePerByte == 360)
  val config = ConfigFactory.parseResources("mainnet.conf").withFallback(ConfigFactory.parseResources("application.conf"))
    .withFallback(ConfigFactory.defaultReference()).resolve()
  implicit val chain: ChainSettings = ErgoSettingsReader.fromConfig(config, Some(NetworkType.MainNet)).chainSettings
  val vm = ErgoInterpreter(params)
  def state(h: Int): UpcomingStateContext = {
    val ph = new PreHeader {
      val version: Byte = params.blockVersion
      val parentId: ModifierId = ModifierId @@ epochId
      val timestamp: Long = 1796801771591L
      val nBits: Long = 104407069L
      val height: Int = h
      val minerPk = sigma.crypto.CryptoConstants.dlogGroup.generator
      val votes: Array[Byte] = Array[Byte](0,0,0)
    }
    UpcomingStateContext(Seq.empty,None,ph,chain.genesisStateDigest,params,rules,VotingData.empty)
  }
  def main(args: Array[String]): Unit = VersionContext.withVersions(3,3) {
    import sigma.ast.ByteArrayConstant
    import sigma.serialization.ValueSerializer
    val dir = Paths.get("wire")
    val cases = Vector(("pure",1,0),("pureBatch",10,0),("pureRenew",1,3),("dual",1,0),("escape",1,1),("hybridBatch",5,1),("hybridRenew",1,3))
    cases.foreach { case (name,count,mode) =>
      val wire = Files.readAllBytes(dir.resolve(name+".tx"))
      val tx = ErgoTransactionSerializer.parseBytes(wire)
      require(ErgoTransactionSerializer.toBytes(tx).sameElements(wire) && tx.inputs.size == count && tx.dataInputs.isEmpty)
      val expected = Files.readAllBytes(dir.resolve(name+".ast"))
      val boxes = tx.inputs.zipWithIndex.map { case (input,position) =>
        val binary = Files.readAllBytes(dir.resolve(name+"."+position+".box"))
        val box = ErgoBox.sigmaSerializer.parse(sigma.serialization.SigmaSerializer.startReader(binary))
        require(box.bytes.sameElements(binary) && box.id.sameElements(input.boxId) && box.propositionBytes.length == 64)
        val vars = input.spendingProof.extension.values
        require(vars(0.toByte) == sigma.ast.ByteConstant((if(position == 0) mode else 2).toByte))
        require(input.spendingProof.proof.nonEmpty == (name == "dual"))
        val ByteArrayConstant(payload) = vars(7.toByte)
        val raw = payload.toArray
        require(raw.sameElements(expected))
        val decoded = ValueSerializer.deserialize(raw)
        require(ValueSerializer.serialize(decoded).sameElements(raw))
        box
      }.toIndexedSeq
      tx.statelessValidity().get
      val cost = tx.statefulValidity(boxes, IndexedSeq.empty, state(2000000))(vm).get
      println(Seq("PASS",name,count,wire.length,expected.length,cost,Base16.encode(scorex.crypto.hash.Blake2b256.hash(expected))).mkString("\t"))
    }
  }
}
