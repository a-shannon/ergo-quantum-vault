package ergo.quantum

import org.ergoplatform.ErgoBox.AdditionalRegisters
import org.ergoplatform.{ErgoBoxCandidate, ErgoLikeTransaction}
import scorex.util.encode.Base16
import sigma.VersionContext
import sigma.ast.{EvaluatedValue, SType}
import sigma.interpreter.ContextExtension
import sigma.serialization.ValueSerializer

import java.net.URI
import java.net.http.{HttpClient, HttpRequest, HttpResponse}
import java.time.Duration
import scala.util.Try

/**
  * Ergo Node REST API v6 JSON serializer & live node ErgoTree parity verifier.
  *
  * Serializes registers (R4..R9), ContextExtension maps, box candidates, and signed
  * transactions into the exact hex/JSON format accepted by Ergo reference node v6 REST endpoints
  * (`/transactions`, `/transactions/check`, `/script/p2sAddress`, `/script/addressToTree`).
  */
object NodeRestSerializer {

  def serializeConstantHex(v: EvaluatedValue[_ <: SType]): String =
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      Base16.encode(ValueSerializer.serialize(v))
    }

  def serializeRegistersMap(regs: AdditionalRegisters): Map[String, String] =
    regs.iterator.map { case (regId, value) =>
      s"R${regId.number}" -> serializeConstantHex(value)
    }.toMap

  def serializeContextExtensionMap(ext: ContextExtension): Map[String, String] =
    ext.values.iterator.map { case (varId, value) =>
      (varId & 0xff).toString -> serializeConstantHex(value)
    }.toMap

  private[quantum] def jsonString(s: String): String =
    "\"" + s.flatMap {
      case '\\' => "\\\\"
      case '"'  => "\\\""
      case '\t' => "\\t"
      case '\r' => "\\r"
      case '\n' => "\\n"
      case c if c < ' ' => f"\\u${c.toInt}%04x"
      case c => c.toString
    } + "\""

  private def jsonStringMap(m: Map[String, String], indent: String): String = {
    if (m.isEmpty) "{}"
    else {
      val inner = m.toSeq
        .sortBy(_._1)
        .map { case (k, v) => s"""$indent  ${jsonString(k)}: ${jsonString(v)}""" }
        .mkString(",\n")
      s"{\n$inner\n$indent}"
    }
  }

  def boxCandidateToNodeJson(c: ErgoBoxCandidate, indent: String = "    "): String = {
    val tokensJson =
      if (c.additionalTokens.isEmpty) "[]"
      else {
        val items = c.additionalTokens.toArray.map { case (tid, amt) =>
          s"""$indent    {"tokenId": ${jsonString(Base16.encode(tid.toArray))}, "amount": $amt}"""
        }.mkString(",\n")
        s"[\n$items\n$indent  ]"
      }
    val regsJson = jsonStringMap(serializeRegistersMap(c.additionalRegisters), indent + "  ")
    val treeHex  = Base16.encode(c.ergoTree.bytes)
    s"""$indent{
       |$indent  "value": ${c.value},
       |$indent  "ergoTree": ${jsonString(treeHex)},
       |$indent  "creationHeight": ${c.creationHeight},
       |$indent  "assets": $tokensJson,
       |$indent  "additionalRegisters": $regsJson
       |$indent}""".stripMargin
  }

  /**
    * Render a signed ErgoLikeTransaction in exact Ergo Node REST API `/transactions` JSON format.
    */
  def signedTransactionToNodeJson(tx: ErgoLikeTransaction): String = {
    val inputsJson = tx.inputs.map { in =>
      val proofHex = Base16.encode(in.spendingProof.proof)
      val extJson  = jsonStringMap(serializeContextExtensionMap(in.spendingProof.extension), "        ")
      s"""    {
         |      "boxId": ${jsonString(Base16.encode(in.boxId))},
         |      "spendingProof": {
         |        "proofBytes": ${jsonString(proofHex)},
         |        "extension": $extJson
         |      }
         |    }""".stripMargin
    }.mkString(",\n")

    val dataInputsJson =
      if (tx.dataInputs.isEmpty) "[]"
      else {
        val items = tx.dataInputs.map(di => s"""    {"boxId": ${jsonString(Base16.encode(di.boxId))}}""").mkString(",\n")
        s"[\n$items\n  ]"
      }

    val outputsJson = tx.outputCandidates.map(c => boxCandidateToNodeJson(c, "    ")).mkString(",\n")

    s"""{
       |  "id": ${jsonString(tx.id)},
       |  "inputs": [
       |$inputsJson
       |  ],
       |  "dataInputs": $dataInputsJson,
       |  "outputs": [
       |$outputsJson
       |  ]
       |}
       |""".stripMargin
  }

  case class NodeParityResult(
      nodeP2sAddress: String,
      localP2sAddress: String,
      nodeErgoTreeHex: String,
      localErgoTreeHex: String,
      exactByteMatch: Boolean
  )

  /**
    * Verify byte-for-byte ErgoTree & P2S address parity against a running Ergo v6 reference node
    * using `POST /script/p2sAddress` (with `treeVersion = 3`) and `GET /script/addressToTree/{addr}`.
    */
  def verifyNodeP2sParity(
      nodeBaseUrl: String,
      ergoScriptSource: String,
      localErgoTreeHex: String,
      localP2sAddress: String,
      treeVersion: Int = 3
  ): Try[NodeParityResult] = Try {
    val base   = nodeBaseUrl.stripSuffix("/")
    val client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()
    val payload =
      s"""{"source": ${jsonString(ergoScriptSource)}, "treeVersion": $treeVersion}"""

    val req1 = HttpRequest
      .newBuilder(URI.create(s"$base/script/p2sAddress"))
      .timeout(Duration.ofSeconds(10))
      .header("Content-Type", "application/json")
      .POST(HttpRequest.BodyPublishers.ofString(payload))
      .build()
    val res1 = client.send(req1, HttpResponse.BodyHandlers.ofString())
    require(res1.statusCode() == 200, s"/script/p2sAddress returned HTTP ${res1.statusCode()}: ${res1.body()}")

    val addrRx   = """"address"\s*:\s*"([^"]+)"""".r
    val nodeAddr = addrRx.findFirstMatchIn(res1.body()).map(_.group(1)).getOrElse(throw new RuntimeException(s"Unexpected response: ${res1.body()}"))

    val req2 = HttpRequest
      .newBuilder(URI.create(s"$base/script/addressToTree/$nodeAddr"))
      .timeout(Duration.ofSeconds(10))
      .GET()
      .build()
    val res2 = client.send(req2, HttpResponse.BodyHandlers.ofString())
    require(res2.statusCode() == 200, s"/script/addressToTree returned HTTP ${res2.statusCode()}: ${res2.body()}")

    val treeRx   = """"tree"\s*:\s*"([0-9a-fA-F]+)"""".r
    val nodeTree = treeRx.findFirstMatchIn(res2.body()).map(_.group(1)).getOrElse(throw new RuntimeException(s"Unexpected response: ${res2.body()}"))

    NodeParityResult(
      nodeP2sAddress = nodeAddr,
      localP2sAddress = localP2sAddress,
      nodeErgoTreeHex = nodeTree.toLowerCase,
      localErgoTreeHex = localErgoTreeHex.toLowerCase,
      exactByteMatch = nodeTree.equalsIgnoreCase(localErgoTreeHex) && nodeAddr == localP2sAddress
    )
  }
}
