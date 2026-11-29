package ergo.quantum

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, R8, R9, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.funsuite.AnyFunSuite
import scorex.util.encode.Base16
import scorex.util.{ModifierId, bytesToId}
import sigma.Extensions.ArrayOps
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CGroupElement, Digest32Coll}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigma.serialization.{ErgoTreeSerializer, ValueSerializer}
import sigma.{Colls, Header, VersionContext}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.eval.CPreHeader

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Paths}
import scala.sys.process._

/**
  * Audit-Readiness & Pure-JS <-> Scala (`sigma-state 6.0.3`, `treeVersion = 3`) Parity Suite:
  *   1. Byte-for-byte compiled ErgoTree parity for all 4 embedded browser templates
  *      (HASH_L1_D4 16-leaf, HASH_L1_D6 64-leaf, HYBRID_L1_D4 16-leaf, HASH_L5_D4 16-leaf).
  *   2. Pure-JS Storage-Rent Refresh & +0.10 ERG Top-Up (`0 B` proof, `0 B` ext, ZERO leaf burned!)
  *      PLUS negative stale-creationHeight tests (both `HEIGHT - 6` AND EIP-39-legal unchanged `SELF.creationHeight` REJECTED!) —
  *      empirically falsifying `ERGO-AST-004` CSE hoisting crash risk on `extension = {}`.
  *   3. Pure-JS 64-leaf (`depth = 6`) WOTS+ non-zero leaf `#37` spend verified by Scala `SigmaPropVerifier`.
  *   4. Pure-JS Hybrid Escape Vault instant PQ Emergency Veto from armed `state = 1` (`0 B` Schnorr!) —
  *      both Rotating (`R4` hot-key rotation + `R5: 1 -> 0`) and Terminal Sweep (`isTerminal = true`).
  *   5. WebCrypto `AES-256-GCM` + `PBKDF2-SHA256` (200,000 iterations) encrypted keystore round-trip,
  *      wrong-passphrase rejection, and AAD/Merkle-root tamper rejection.
  */
class AuditReadinessParitySpec extends AnyFunSuite {

  private val CostLimit: Long       = 1_000_000L
  private val OneErg: Long          = 1_000_000_000L
  private val DummyTxId: ModifierId = bytesToId(WotsPlus.randomBytes(32, 7777L))

  private val sdkAbsPath: String =
    Paths.get("docs", "ergo-pq-tx-sdk.js").toAbsolutePath.toString.replace("\\", "/")

  private def runNode(jsBody: String): String = {
    val tmp = Files.createTempFile("ergo-qv-audit-", ".mjs")
    try {
      Files.writeString(tmp, jsBody, StandardCharsets.UTF_8)
      val out = new StringBuilder
      val err = new StringBuilder
      val exit = Process(Seq("node", tmp.toAbsolutePath.toString)).!(
        ProcessLogger(l => out.append(l).append('\n'), e => err.append(e).append('\n'))
      )
      assert(exit == 0, s"Node.js exited with $exit:\nSTDOUT:\n$out\nSTDERR:\n$err")
      out.toString.trim
    } finally {
      Files.deleteIfExists(tmp)
    }
  }

  private def preHeader(h: Int): CPreHeader =
    CPreHeader(
      version = 3.toByte,
      parentId = WotsPlus.randomBytes(32, h.toLong).toColl,
      timestamp = 1764200000000L + h.toLong * 120_000L,
      nBits = 19857408L,
      height = h,
      minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
      votes = Array[Byte](0, 0, 0).toColl
    )

  private def parseJsTx(txJson: String): (ContextExtension, IndexedSeq[ErgoBoxCandidate], String) = {
    val proofHex = """"proofBytes"\s*:\s*"([^"]*)"""".r.findFirstMatchIn(txJson).map(_.group(1)).getOrElse("")
    val extBlock = """"extension"\s*:\s*\{([^}]*)\}""".r.findFirstMatchIn(txJson).map(_.group(1)).getOrElse("")
    val extPairs = """"(\d+)"\s*:\s*"([0-9a-fA-F]+)"""".r.findAllMatchIn(extBlock).map { m =>
      val k = m.group(1).toInt.toByte
      val v = VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
        ValueSerializer.deserialize(Base16.decode(m.group(2)).get).asInstanceOf[EvaluatedValue[SType]]
      }
      k -> v
    }.toMap

    val outSection = txJson.substring(txJson.indexOf("\"outputs\""))
    val outRegex =
      """"value"\s*:\s*(\d+)\s*,\s*"ergoTree"\s*:\s*"([0-9a-fA-F]+)"\s*,\s*"creationHeight"\s*:\s*(\d+)\s*,\s*"assets"\s*:\s*\[([^\]]*)\]\s*,\s*"additionalRegisters"\s*:\s*\{([^}]*)\}""".r
    val jsOutputs = outRegex.findAllMatchIn(outSection).map { m =>
      val v    = m.group(1).toLong
      val tree = ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(Base16.decode(m.group(2)).get)
      val ch   = m.group(3).toInt
      val aStr = m.group(4)
      val rStr = m.group(5)
      val toks = """"tokenId"\s*:\s*"([0-9a-fA-F]+)"\s*,\s*"amount"\s*:\s*(\d+)""".r.findAllMatchIn(aStr).map { tm =>
        (Digest32Coll @@ Base16.decode(tm.group(1)).get.toColl, tm.group(2).toLong)
      }.toArray
      val regs: Map[ErgoBox.NonMandatoryRegisterId, EvaluatedValue[_ <: SType]] =
        """"R([4-9])"\s*:\s*"([0-9a-fA-F]+)"""".r.findAllMatchIn(rStr).map { rm =>
          val rid = ErgoBox.registerByIndex(rm.group(1).toInt.toByte).asInstanceOf[ErgoBox.NonMandatoryRegisterId]
          val rv = VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
            ValueSerializer.deserialize(Base16.decode(rm.group(2)).get).asInstanceOf[EvaluatedValue[_ <: SType]]
          }
          rid -> rv
        }.toMap
      new ErgoBoxCandidate(v, tree, ch, Colls.fromArray(toks), regs)
    }.toIndexedSeq
    require(jsOutputs.nonEmpty, s"Failed to parse JS outputs from: $txJson")
    (ContextExtension(extPairs), jsOutputs, proofHex)
  }

  private def verifySpend(
      inputBox: ErgoBox,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      ext: ContextExtension
  ): (Boolean, Long, Int) =
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val utx = new UnsignedErgoLikeTransaction(IndexedSeq(new UnsignedInput(inputBox.id, ext)), IndexedSeq.empty, outputs)
      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput]) =
        new ErgoLikeContext(
          AvlTreeData.dummy,
          Colls.emptyColl[Header],
          preHeader(height),
          IndexedSeq.empty,
          IndexedSeq(inputBox),
          tx,
          0,
          ext,
          ValidationRules.currentSettings,
          CostLimit,
          0L,
          VersionContext.V6SoftForkVersion
        )
      val prover     = new SigmaPropProver(Seq.empty) // ZERO secp256k1 secrets!
      val verifier   = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      val pres       = prover.prove(inputBox.ergoTree, ctxFor(utx), utx.messageToSign)
      pres match {
        case scala.util.Failure(_) => (false, 0L, 0)
        case scala.util.Success(p) =>
          val pr         = ProverResult(p.proof, ext)
          val stx        = utx.toSigned(IndexedSeq(pr))
          val (ok, cost) = verifier.verify(inputBox.ergoTree, ctxFor(stx), pr, stx.messageToSign).get
          (ok, cost, p.proof.length)
      }
    }

  test("1. All 4 embedded JS ErgoTree templates match Scala compileV6 byte-for-byte after NFT patching") {
    val testNft    = WotsPlus.randomBytes(32, 20261128L)
    val testNftHex = Base16.encode(testNft)

    val expected = Seq(
      ("HASH_L1_D4",   Base16.encode(QuantumVaultContracts.compileV6(QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L1_128),       QuantumVaultContracts.wotsEnv(testNft, 4))._2)),
      ("HASH_L1_D6",   Base16.encode(QuantumVaultContracts.compileV6(QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L1_128),       QuantumVaultContracts.wotsEnv(testNft, 6))._2)),
      ("HYBRID_L1_D4", Base16.encode(QuantumVaultContracts.compileV6(QuantumVaultContracts.hybridTimelockVetoVaultScript(WotsPlus.L1_128), QuantumVaultContracts.hybridVaultEnv(testNft, 4, 720))._2)),
      ("HASH_L5_D4",   Base16.encode(QuantumVaultContracts.compileV6(QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L5_256),       QuantumVaultContracts.wotsEnv(testNft, 4))._2))
    )

    val out = runNode(s"""
      import { createRequire } from "node:module";
      const require = createRequire(import.meta.url);
      const sdk = require("$sdkAbsPath");
      const ids = ["HASH_L1_D4", "HASH_L1_D6", "HYBRID_L1_D4", "HASH_L5_D4"];
      for (const id of ids) {
        console.log(id + "=" + sdk.patchTemplateErgoTree(id, "$testNftHex"));
      }
    """)
    val got = out.linesIterator.map { l => val p = l.split("="); p(0) -> p(1) }.toMap
    expected.foreach { case (id, scalaHex) =>
      assert(got(id) == scalaHex, s"Patched ErgoTree mismatch for $id")
    }
  }

  test("2. Pure-JS Storage-Rent Refresh & +0.10 ERG Top-Up pass Scala 6.0.3 (0 B proof, 0 B ext, R4 unchanged) & reject stale creationHeight") {
    val nft      = WotsPlus.randomBytes(32, 4001L)
    val nftHex   = Base16.encode(nft)
    val seed     = WotsPlus.randomBytes(32, 4002L)
    val xmss     = WotsPlus.buildXmssTree(WotsPlus.L1_128, 4, seed, nft, 0.toByte)
    val rootHex  = Base16.encode(xmss.root)
    val (tree, treeBytes) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L1_128),
      QuantumVaultContracts.wotsEnv(nft, 4)
    )
    val treeHex = Base16.encode(treeBytes)
    val nftTok: (TokenId, Long) = (Digest32Coll @@ nft.toColl, 1L)
    val createdH = 670_034
    val vaultBox = new ErgoBox(
      96_000_000L, tree, Colls.fromItems(nftTok),
      Map(R4 -> IntConstant(2), R5 -> ByteArrayConstant(xmss.root)),
      DummyTxId, 0.toShort, createdH
    )
    val boxIdHex = Base16.encode(vaultBox.id)

    // 2a. +0.10 ERG Top-Up at height 670,786 (zero WOTS+ leaf burned!)
    val topUpJson = runNode(s"""
      import { createRequire } from "node:module";
      const require = createRequire(import.meta.url);
      const sdk = require("$sdkAbsPath");
      const res = sdk.buildRentRefreshOrTopUpTx({
        kind: "hash",
        vaultNftHex: "$nftHex",
        vaultErgoTreeHex: "$treeHex",
        merkleRootHex: "$rootHex",
        inputBoxIdHex: "$boxIdHex",
        inputValue: 96000000,
        leafIndex: 2,
        topUpAmount: 100000000,
        height: 670786
      });
      console.log(JSON.stringify(res));
    """)
    val (extA, outsA, proofA) = parseJsTx(topUpJson)
    assert(proofA.isEmpty && extA.values.isEmpty)
    val (okA, costA, pLenA) = verifySpend(vaultBox, outsA, 670_786, extA)
    assert(okA && pLenA == 0, s"Top-up failed: ok=$okA pLen=$pLenA")
    assert(outsA.head.additionalRegisters(R4) == IntConstant(2), "WOTS+ leafIndex must NOT advance on Top-Up!")
    info(s"[JS RENT TOP-UP <-> SCALA 6.0.3] ok=true | cost=$costA | proof=0B | ext=0B | R4=2 (0 leaves burned)")

    // 2b. 3-Year Storage-Rent Refresh (+788,400 blocks, 0 ERG top-up, 0 B proof, 0 B ext!)
    val refreshH = createdH + QuantumVaultContracts.DefaultStorageRentAge
    val rentJson = runNode(s"""
      import { createRequire } from "node:module";
      const require = createRequire(import.meta.url);
      const sdk = require("$sdkAbsPath");
      const res = sdk.buildRentRefreshOrTopUpTx({
        kind: "hash",
        vaultNftHex: "$nftHex",
        vaultErgoTreeHex: "$treeHex",
        merkleRootHex: "$rootHex",
        inputBoxIdHex: "$boxIdHex",
        inputValue: 96000000,
        leafIndex: 2,
        topUpAmount: 0,
        height: $refreshH
      });
      console.log(JSON.stringify(res));
    """)
    val (extB, outsB, _) = parseJsTx(rentJson)
    val (okB, costB, pLenB) = verifySpend(vaultBox, outsB, refreshH, extB)
    assert(okB && pLenB == 0, s"3-year rent refresh failed: ok=$okB")
    info(s"[JS 3-YR RENT REFRESH <-> SCALA 6.0.3] ok=true | cost=$costB | proof=0B | ext=0B")

    // 2c. Negative tests: BOTH backdated (HEIGHT - 6) AND EIP-39-legal stale (creationHeight == SELF.creationHeight) MUST BE REJECTED!
    val badJson = runNode(s"""
      import { createRequire } from "node:module";
      const require = createRequire(import.meta.url);
      const sdk = require("$sdkAbsPath");
      const res = sdk.buildRentRefreshOrTopUpTx({
        kind: "hash",
        vaultNftHex: "$nftHex",
        vaultErgoTreeHex: "$treeHex",
        merkleRootHex: "$rootHex",
        inputBoxIdHex: "$boxIdHex",
        inputValue: 96000000,
        leafIndex: 2,
        topUpAmount: 100000000,
        height: 670786,
        creationHeight: 670780,
        allowInvalidBackdateForTest: true
      });
      console.log(JSON.stringify(res));
    """)
    val (extC, outsC, _) = parseJsTx(badJson)
    val (okC, _, _) = verifySpend(vaultBox, outsC, 670_786, extC)
    assert(!okC, "Stale creationHeight (HEIGHT - 6) MUST be rejected by creationHeight freshness guard!")

    // 2d. EIP-39-compliant stale refresh (creationHeight == SELF.creationHeight, legal under consensus EIP-39!)
    val staleSelfJson = runNode(s"""
      import { createRequire } from "node:module";
      const require = createRequire(import.meta.url);
      const sdk = require("$sdkAbsPath");
      const res = sdk.buildRentRefreshOrTopUpTx({
        kind: "hash",
        vaultNftHex: "$nftHex",
        vaultErgoTreeHex: "$treeHex",
        merkleRootHex: "$rootHex",
        inputBoxIdHex: "$boxIdHex",
        inputValue: 96000000,
        leafIndex: 2,
        topUpAmount: 0,
        height: $refreshH,
        creationHeight: $createdH,
        allowInvalidBackdateForTest: true
      });
      console.log(JSON.stringify(res));
    """)
    val (extD, outsD, _) = parseJsTx(staleSelfJson)
    val (okD, _, _) = verifySpend(vaultBox, outsD, refreshH, extD)
    assert(!okD, "EIP-39-legal unchanged SELF.creationHeight refresh MUST be rejected so storage-rent clock actually resets!")
  }

  test("3. Pure-JS 64-leaf (Depth 6) Hash Vault non-zero leaf #37 spend verified TRUE on Scala 6.0.3 (0 B Schnorr)") {
    val nft      = WotsPlus.randomBytes(32, 6001L)
    val nftHex   = Base16.encode(nft)
    val seed     = WotsPlus.randomBytes(32, 6002L)
    val seedHex  = Base16.encode(seed)
    val xmss     = WotsPlus.buildXmssTree(WotsPlus.L1_128, 6, seed, nft, 0.toByte)
    val (tree, treeBytes) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L1_128),
      QuantumVaultContracts.wotsEnv(nft, 6)
    )
    val recipTree = ErgoTree.fromProposition(
      ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
      DLogProverInput.random().publicImage
    )
    val nftTok: (TokenId, Long) = (Digest32Coll @@ nft.toColl, 1L)
    val vaultBox = new ErgoBox(
      10L * OneErg, tree, Colls.fromItems(nftTok),
      Map(R4 -> IntConstant(37), R5 -> ByteArrayConstant(xmss.root)),
      DummyTxId, 0.toShort, 670_000
    )

    val jsJson = runNode(s"""
      import { createRequire } from "node:module";
      const require = createRequire(import.meta.url);
      const sdk = require("$sdkAbsPath");
      const treeHex = sdk.patchTemplateErgoTree("HASH_L1_D6", "$nftHex");
      const built = sdk.buildAndSignHashVaultTx({
        tierName: "L1-128",
        treeDepth: 6,
        masterSeedHex: "$seedHex",
        vaultNftHex: "$nftHex",
        vaultErgoTreeHex: treeHex,
        recipientErgoTreeHex: "${Base16.encode(recipTree.bytes)}",
        inputBoxIdHex: "${Base16.encode(vaultBox.id)}",
        inputValue: ${10L * OneErg},
        leafIndex: 37,
        sendAmount: ${3L * OneErg},
        feeAmount: 0,
        height: 670786,
        isTerminal: false
      });
      console.log(JSON.stringify(built));
    """)

    val (ext, outs, proofHex) = parseJsTx(jsJson)
    assert(proofHex.isEmpty)
    val (ok, cost, pLen) = verifySpend(vaultBox, outs, 670_786, ext)
    assert(ok && pLen == 0, s"Depth-6 leaf #37 spend rejected: ok=$ok pLen=$pLen")
    assert(outs.head.additionalRegisters(R4) == IntConstant(38))
    info(s"[JS 64-LEAF DEPTH-6 LEAF #37 -> #38 <-> SCALA 6.0.3] ok=true | cost=$cost (${f"${cost / 10000.0}%.2f"}%) | proof=0B")
  }

  test("4. Pure-JS Hybrid Escape Vault instant PQ Veto from armed theft state=1 passes Scala 6.0.3 (0 B Schnorr!)") {
    val nft      = WotsPlus.randomBytes(32, 8001L)
    val nftHex   = Base16.encode(nft)
    val seed     = WotsPlus.randomBytes(32, 8002L)
    val seedHex  = Base16.encode(seed)
    val xmss     = WotsPlus.buildXmssTree(WotsPlus.L1_128, 4, seed, nft, 0.toByte)
    val (tree, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.hybridTimelockVetoVaultScript(WotsPlus.L1_128),
      QuantumVaultContracts.hybridVaultEnv(nft, 4, 720)
    )
    val stolenHotSec = DLogProverInput.random()
    val freshHotSec  = DLogProverInput.random()
    val freshPkHex   = Base16.encode(CGroupElement(freshHotSec.publicImage.value).getEncoded.toArray)
    val coldDestTree = ErgoTree.fromProposition(
      ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
      DLogProverInput.random().publicImage
    )
    val nftTok: (TokenId, Long) = (Digest32Coll @@ nft.toColl, 1L)
    // Vault is ARMED (state = 1) by an attacker who stole stolenHotSec!
    val armedBox = new ErgoBox(
      100L * OneErg,
      tree,
      Colls.fromItems(nftTok),
      Map(
        R4 -> GroupElementConstant(CGroupElement(stolenHotSec.publicImage.value)),
        R5 -> IntConstant(1),
        R6 -> IntConstant(0),
        R7 -> ByteArrayConstant(xmss.root),
        R8 -> IntConstant(670_786 + 720),
        R9 -> ByteArrayConstant(WotsPlus.randomBytes(32, 9999L))
      ),
      DummyTxId, 0.toShort, 670_780
    )

    // 4a. Rotating Veto (isTerminal = false): cancels armed drain, rotates R4 -> freshHotSec, R5: 1 -> 0, R6: 0 -> 1
    val rotJson = runNode(s"""
      import { createRequire } from "node:module";
      const require = createRequire(import.meta.url);
      const sdk = require("$sdkAbsPath");
      const treeHex = sdk.patchTemplateErgoTree("HYBRID_L1_D4", "$nftHex");
      const built = sdk.buildAndSignHybridEscapeTx({
        tierName: "L1-128",
        treeDepth: 4,
        masterSeedHex: "$seedHex",
        vaultNftHex: "$nftHex",
        vaultErgoTreeHex: treeHex,
        newHotOwnerPkHex: "$freshPkHex",
        inputBoxIdHex: "${Base16.encode(armedBox.id)}",
        inputValue: ${100L * OneErg},
        leafIndex: 0,
        sendAmount: 0,
        feeAmount: 0,
        height: 670786,
        isTerminal: false
      });
      console.log(JSON.stringify(built));
    """)
    val (extRot, outsRot, proofRot) = parseJsTx(rotJson)
    assert(proofRot.isEmpty)
    val (okRot, costRot, pLenRot) = verifySpend(armedBox, outsRot, 670_786, extRot)
    assert(okRot && pLenRot == 0, s"Hybrid Rotating PQ Veto rejected: ok=$okRot pLen=$pLenRot")
    assert(outsRot.head.additionalRegisters(R5) == IntConstant(0))
    assert(outsRot.head.additionalRegisters(R6) == IntConstant(1))
    info(s"[JS HYBRID ROTATING PQ VETO <-> SCALA 6.0.3] ok=true | cost=$costRot | proof=0B (ZERO proveDlog!)")

    // 4b. Terminal Escape Sweep (isTerminal = true): evacuates 100% of ERG immediately
    val termJson = runNode(s"""
      import { createRequire } from "node:module";
      const require = createRequire(import.meta.url);
      const sdk = require("$sdkAbsPath");
      const treeHex = sdk.patchTemplateErgoTree("HYBRID_L1_D4", "$nftHex");
      const built = sdk.buildAndSignHybridEscapeTx({
        tierName: "L1-128",
        treeDepth: 4,
        masterSeedHex: "$seedHex",
        vaultNftHex: "$nftHex",
        vaultErgoTreeHex: treeHex,
        recipientErgoTreeHex: "${Base16.encode(coldDestTree.bytes)}",
        inputBoxIdHex: "${Base16.encode(armedBox.id)}",
        inputValue: ${100L * OneErg},
        leafIndex: 0,
        height: 670786,
        isTerminal: true
      });
      console.log(JSON.stringify(built));
    """)
    val (extTerm, outsTerm, proofTerm) = parseJsTx(termJson)
    assert(proofTerm.isEmpty)
    val (okTerm, costTerm, pLenTerm) = verifySpend(armedBox, outsTerm, 670_786, extTerm)
    assert(okTerm && pLenTerm == 0, s"Hybrid Terminal PQ Escape rejected: ok=$okTerm pLen=$pLenTerm")
    info(s"[JS HYBRID TERMINAL PQ ESCAPE <-> SCALA 6.0.3] ok=true | cost=$costTerm | proof=0B")
  }

  test("5. WebCrypto AES-256-GCM + PBKDF2-SHA256 (200k iter) Keystore round-trip & tamper rejection") {
    val seedHex = Base16.encode(WotsPlus.randomBytes(32, 9101L))
    val nftHex  = Base16.encode(WotsPlus.randomBytes(32, 9102L))
    val res = runNode(s"""
      import assert from "node:assert/strict";
      import { createRequire } from "node:module";
      const require = createRequire(import.meta.url);
      const sdk = require("$sdkAbsPath");

      const env = await sdk.encryptKeystoreV1({
        templateId: "HASH_L1_D6",
        tierName: "L1-128",
        treeDepth: 6,
        masterSeedHex: "$seedHex",
        vaultNftHex: "$nftHex",
        nextLeafIndex: 5
      }, "quantum-audit-passphrase-2026");

      assert.equal(env.format, "ergo-pq-keystore-v1");
      assert.equal(env.kdf.iterations, 200000);
      assert.equal(env.maxLeaves, 64);
      assert.equal(env.nextLeafIndex, 5);
      assert.ok(env.warning.includes("STATEFUL OTS KEYSTORE"));

      const dec = await sdk.decryptKeystoreV1(env, "quantum-audit-passphrase-2026");
      assert.equal(dec.masterSeedHex, "$seedHex");
      assert.equal(dec.nextLeafIndex, 5);
      assert.equal(dec.merkleRootHex, env.merkleRootHex);

      // Wrong passphrase MUST fail closed
      await assert.rejects(() => sdk.decryptKeystoreV1(env, "wrong-passphrase-999"), /decryption failed/i);

      // Tampered metadata AAD (merkleRootHex) MUST fail closed
      const badEnv = structuredClone(env);
      badEnv.merkleRootHex = "00".repeat(16);
      await assert.rejects(() => sdk.decryptKeystoreV1(badEnv, "quantum-audit-passphrase-2026"), /decryption failed/i);

      console.log("KEYSTORE_OK root=" + env.merkleRootHex + " iter=" + env.kdf.iterations);
    """)
    assert(res.startsWith("KEYSTORE_OK"), s"Unexpected keystore output: $res")
    info(s"[WEBCRYPTO KEYSTORE v1] $res")
  }
}
