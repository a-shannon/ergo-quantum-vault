package ergo.quantum

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, R8, R9, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.funsuite.AnyFunSuite
import scorex.crypto.hash.Blake2b256
import scorex.util.encode.Base16
import scorex.util.{ModifierId, bytesToId}
import sigma.Extensions.ArrayOps
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data._
import sigma.interpreter.{ContextExtension, ProverResult}
import sigma.serialization.{ErgoTreeSerializer, SigmaSerializer, ValueSerializer}
import sigma.{Colls, Evaluation, Header, VersionContext}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.eval.CPreHeader

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Paths}
import scala.sys.process._

/**
  * Audit-Readiness & Pure-JS <-> Scala (`sigma-state 6.0.3`, `treeVersion = 3`, `v2-hardened`) Parity Suite:
  *   1. Byte-for-byte compiled ErgoTree parity for all 7 embedded browser templates
  *      (HASH_L5_D4, HASH_L5_D6, HYBRID_L5_D4, HASH_L1_D4, HASH_L1_D6, HYBRID_L1_D4, DEPOSIT_BOX_L5)
  *      plus canonical miner fee proposition parity.
  *   2. Pure-JS Solo 3-Year Storage-Rent Refresh (`0 B` proof, `0 B` ext, canonical miner fee, ZERO leaf burned)
  *      plus JS SDK footgun guards (imbalanced fee, non-canonical fee, premature age, unknown kind, negative fee)
  *      and negative Scala consensus tests (V1 top-up, non-fee diversion, stale `HEIGHT - 6`, EIP-39 unchanged `SELF.creationHeight`).
  *   3. Pure-JS 64-leaf (`depth = 6`) WOTS+ non-zero leaf `#37` spend verified by Scala `SigmaPropVerifier`.
  *   4. Pure-JS Hybrid Escape Vault instant PQ Emergency Veto from armed `state = 1` (`0 B` Schnorr)
  *      plus mature-box signing guard (`age >= 787,400` refused by default in both Hash and Hybrid builders).
  *   5. WebCrypto `AES-256-GCM` + `PBKDF2-SHA256` (310,000 iterations) encrypted keystore round-trip,
  *      wrong-passphrase rejection, AAD/root/ErgoTree-hash tamper rejection, and strict `(tier, depth)` validation.
  *   6. Pure-JS `buildDepositMergeTx` sweeping 2 `DEPOSIT_BOX_L5` boxes (+8 ERG, canonical 0.001 ERG fee)
  *      into `HASH_L5_D4` verified end-to-end by Scala `SigmaPropVerifier`.
  *   7. 64 B Stub-Tree vault: spend, merge, refresh, descriptor and keystore, plus the NUMS canaries.
  *   8. The largest merge the JS builder allows (100 deposits), for roots of 32 and 16 bytes, within the node limits.
  *   9. Differential check of the registers and script headers the JS builders accept against the Scala serializers.
  *  10. The same for the constants the stateless wallet accepts in registers and context extensions, on random types.
  */
class AuditReadinessParitySpec extends AnyFunSuite {

  private val CostLimit: Long       = 1_000_000L
  private val OneErg: Long          = 1_000_000_000L
  private val DummyTxId: ModifierId = bytesToId(WotsPlus.randomBytes(32, 7777L))

  private val sdkAbsPath: String =
    Paths.get("docs", "ergo-pq-tx-sdk.js").toAbsolutePath.toString.replace("\\", "/")

  /** The constant which a node reads from the bytes of one register, if it writes the same bytes back */
  private def kept(bytes: Array[Byte]): Option[EvaluatedValue[_]] = atV6 {
    scala.util.Try {
      val reader = SigmaSerializer.startReader(bytes)
      ValueSerializer.deserialize(reader) match {
        case value: EvaluatedValue[_] if reader.remaining == 0 && ValueSerializer.serialize(value).sameElements(bytes) => Some(value)
        case _ => None
      }
    }.toOption.flatten
  }

  private def isKept(bytes: Array[Byte]): Boolean = kept(bytes).isDefined

  private def atV6[T](block: => T): T = VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion)(block)

  /** Changes of `canonical` which keep most of each constant */
  private def alterations(canonical: Seq[Array[Byte]], random: scala.util.Random): Seq[Array[Byte]] = canonical.flatMap { b =>
    val changed = for (p <- Seq(0, 1, 2, 34, 35, 36, 37, b.length - 1).distinct if p < b.length; x <- Seq[Byte](0, 1, 2, 8, 0x7f, -128, -1)) yield b.updated(p, x)
    val longVlq = Seq(b.init ++ Array((b.last | 0x80).toByte, 0.toByte), b.init ++ Array((b.last | 0x80).toByte, 0x80.toByte, 0.toByte))
    Seq(b.init, b :+ 0.toByte, b :+ random.nextInt().toByte) ++ longVlq ++ changed
  }.filterNot(b => canonical.exists(_.sameElements(b)))

  private def runNode(jsBody: String): String = {
    val work = Files.createTempDirectory(Paths.get("target"), "audit-js-").toAbsolutePath
    val tmp = work.resolve("fixture.mjs")
    try {
      Files.writeString(tmp, jsBody, StandardCharsets.UTF_8)
      val out = new StringBuilder
      val err = new StringBuilder
      val exit = Process(Seq("node", tmp.toAbsolutePath.toString), None, "ERGO_XMSS_RESERVATIONS" -> work.toString).!(
        ProcessLogger(l => out.append(l).append('\n'), e => err.append(e).append('\n'))
      )
      assert(exit == 0, s"Node.js exited with $exit:\nSTDOUT:\n$out\nSTDERR:\n$err")
      out.toString.trim
    } finally {
      val files = Files.list(work)
      try files.forEach(Files.deleteIfExists) finally files.close()
      Files.deleteIfExists(work)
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

  private def parseJsTxMulti(txJson: String): (IndexedSeq[ContextExtension], IndexedSeq[ErgoBoxCandidate], IndexedSeq[String]) = {
    val inSection  = txJson.substring(txJson.indexOf("\"inputs\""), txJson.indexOf("\"dataInputs\""))
    val spRegex    = """"proofBytes"\s*:\s*"([^"]*)"\s*,\s*"extension"\s*:\s*\{([^}]*)\}""".r
    val parsedIns  = spRegex.findAllMatchIn(inSection).map { m =>
      val proofHex = m.group(1)
      val extBlock = m.group(2)
      val extPairs = """"(\d+)"\s*:\s*"([0-9a-fA-F]+)"""".r.findAllMatchIn(extBlock).map { em =>
        val k = em.group(1).toInt.toByte
        val v = VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
          ValueSerializer.deserialize(Base16.decode(em.group(2)).get).asInstanceOf[EvaluatedValue[SType]]
        }
        k -> v
      }.toMap
      (ContextExtension(extPairs), proofHex)
    }.toIndexedSeq
    require(parsedIns.nonEmpty, s"Failed to parse JS inputs from: $txJson")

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
    (parsedIns.map(_._1), jsOutputs, parsedIns.map(_._2))
  }

  private def parseJsTx(txJson: String): (ContextExtension, IndexedSeq[ErgoBoxCandidate], String) = {
    val (exts, outs, proofs) = parseJsTxMulti(txJson)
    (exts.head, outs, proofs.head)
  }

  private def verifySpendMulti(
      inputs: IndexedSeq[ErgoBox],
      exts: IndexedSeq[ContextExtension],
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int
  ): (Boolean, IndexedSeq[Long], IndexedSeq[Int]) =
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val utx = new UnsignedErgoLikeTransaction(
        inputs.zip(exts).map { case (b, e) => new UnsignedInput(b.id, e) },
        IndexedSeq.empty,
        outputs
      )
      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput], idx: Int) =
        new ErgoLikeContext(
          AvlTreeData.dummy,
          Colls.emptyColl[Header],
          preHeader(height),
          IndexedSeq.empty,
          inputs,
          tx,
          idx,
          exts(idx),
          ValidationRules.currentSettings,
          CostLimit,
          0L,
          VersionContext.V6SoftForkVersion
        )
      val prover   = new SigmaPropProver(Seq.empty) // ZERO secp256k1 secrets!
      val verifier = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      val proved   = inputs.indices.map(i => prover.prove(inputs(i).ergoTree, ctxFor(utx, i), utx.messageToSign))
      if (proved.exists(_.isFailure)) {
        (false, inputs.map(_ => 0L), inputs.map(_ => 0))
      } else {
        val prs = inputs.indices.map(i => ProverResult(proved(i).get.proof, exts(i)))
        val stx = utx.toSigned(prs)
        val res = inputs.indices.map(i => verifier.verify(inputs(i).ergoTree, ctxFor(stx, i), prs(i), stx.messageToSign).get)
        (res.forall(_._1), res.map(_._2), prs.map(_.proof.length))
      }
    }

  private def verifySpend(
      inputBox: ErgoBox,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      ext: ContextExtension
  ): (Boolean, Long, Int) = {
    val (ok, costs, pLens) = verifySpendMulti(IndexedSeq(inputBox), IndexedSeq(ext), outputs, height)
    (ok, costs.head, pLens.head)
  }

  test("1. All 9 embedded JS ErgoTree templates & canonical miner fee match Scala compileV6 byte-for-byte after patching") {
    val testNft      = WotsPlus.randomBytes(32, 20261128L)
    val testNftHex   = Base16.encode(testNft)
    val testSeed     = WotsPlus.randomBytes(32, 20261129L)
    val testXmss     = WotsPlus.buildXmssTree(WotsPlus.L5_256, 4, testSeed, testNft, 0.toByte)
    val (h5d4Tree, h5d4Bytes) = QuantumVaultContracts.compileV6(QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L5_256), QuantumVaultContracts.wotsEnv(testNft, 4))
    val (h5d6Tree, h5d6Bytes) = QuantumVaultContracts.compileV6(QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L5_256), QuantumVaultContracts.wotsEnv(testNft, 6))
    val stubD4Ast   = QuantumVaultContracts.serializeStandaloneVerifier(h5d4Tree)
    val stubD6Ast   = QuantumVaultContracts.serializeStandaloneVerifier(h5d6Tree)
    val (_, stubD4Bytes) = QuantumVaultContracts.compileV6(QuantumVaultContracts.stubHashPinnedVaultScript(7), QuantumVaultContracts.stubHashPinnedEnv(Blake2b256.hash(stubD4Ast)))
    val (_, stubD6Bytes) = QuantumVaultContracts.compileV6(QuantumVaultContracts.stubHashPinnedVaultScript(7), QuantumVaultContracts.stubHashPinnedEnv(Blake2b256.hash(stubD6Ast)))
    val scriptHash    = Blake2b256.hash(h5d4Bytes)
    val scriptHashHex = Base16.encode(scriptHash)
    val rootHex       = Base16.encode(testXmss.root)

    val expected = Seq(
      ("STUB_HASH_L5_D4", Base16.encode(stubD4Bytes)),
      ("STUB_HASH_L5_D6", Base16.encode(stubD6Bytes)),
      ("HASH_L5_D4",      Base16.encode(h5d4Bytes)),
      ("HASH_L5_D6",      Base16.encode(h5d6Bytes)),
      ("HYBRID_L5_D4",    Base16.encode(QuantumVaultContracts.compileV6(QuantumVaultContracts.hybridTimelockVetoVaultScript(WotsPlus.L5_256), QuantumVaultContracts.hybridVaultEnv(testNft, 4, 720))._2)),
      ("HASH_L1_D4",      Base16.encode(QuantumVaultContracts.compileV6(QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L1_128),       QuantumVaultContracts.wotsEnv(testNft, 4))._2)),
      ("HASH_L1_D6",      Base16.encode(QuantumVaultContracts.compileV6(QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L1_128),       QuantumVaultContracts.wotsEnv(testNft, 6))._2)),
      ("HYBRID_L1_D4",    Base16.encode(QuantumVaultContracts.compileV6(QuantumVaultContracts.hybridTimelockVetoVaultScript(WotsPlus.L1_128), QuantumVaultContracts.hybridVaultEnv(testNft, 4, 720))._2)),
      ("DEPOSIT_BOX_L5",  Base16.encode(QuantumVaultContracts.compileV6(QuantumVaultContracts.VaultDepositBoxScript,                          QuantumVaultContracts.vaultDepositEnv(testNft, scriptHash, testXmss.root))._2)),
      // the roots of the tiers L3-192 and L1-128
      ("DEPOSIT_24",      Base16.encode(QuantumVaultContracts.compileV6(QuantumVaultContracts.VaultDepositBoxScript,                          QuantumVaultContracts.vaultDepositEnv(testNft, scriptHash, testXmss.root.take(24)))._2)),
      ("DEPOSIT_16",      Base16.encode(QuantumVaultContracts.compileV6(QuantumVaultContracts.VaultDepositBoxScript,                          QuantumVaultContracts.vaultDepositEnv(testNft, scriptHash, testXmss.root.take(16)))._2))
    )

    val out = runNode(s"""
      import assert from "node:assert/strict";
      import { createRequire } from "node:module";
      const require = createRequire(import.meta.url);
      const sdk = require("$sdkAbsPath");
      assert.equal(sdk.MINER_FEE_ERGO_TREE_HEX, "${QuantumVaultContracts.CanonicalMinerFeeErgoTreeHex}");
      assert.throws(() => sdk.patchTemplateErgoTree("DEPOSIT_BOX_L5", "$testNftHex"), /patchDepositBoxTemplate/i);
      const ids = ["STUB_HASH_L5_D4", "STUB_HASH_L5_D6", "HASH_L5_D4", "HASH_L5_D6", "HYBRID_L5_D4", "HASH_L1_D4", "HASH_L1_D6", "HYBRID_L1_D4"];
      for (const id of ids) {
        console.log(id + "=" + sdk.patchTemplateErgoTree(id, "$testNftHex"));
      }
      console.log("DEPOSIT_BOX_L5=" + sdk.patchDepositBoxTemplate("$testNftHex", "$scriptHashHex", "$rootHex"));
      for (const n of [24, 16]) console.log("DEPOSIT_" + n + "=" + sdk.patchDepositBoxTemplate("$testNftHex", "$scriptHashHex", "$rootHex".slice(0, 2 * n)));
    """)
    val got = out.linesIterator.map { l => val p = l.split("="); p(0) -> p(1) }.toMap
    expected.foreach { case (id, scalaHex) =>
      assert(got(id) == scalaHex, s"Patched ErgoTree mismatch for $id")
    }
  }

  test("2. Pure-JS Solo 3-Year Storage-Rent Refresh passes Scala 6.0.3 (canonical fee, 0 B proof/ext) & enforces all SDK and consensus guards") {
    val nft      = WotsPlus.randomBytes(32, 4001L)
    val nftHex   = Base16.encode(nft)
    val seed     = WotsPlus.randomBytes(32, 4002L)
    val xmss     = WotsPlus.buildXmssTree(WotsPlus.L5_256, 4, seed, nft, 0.toByte)
    val rootHex  = Base16.encode(xmss.root)
    val (tree, treeBytes) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L5_256),
      QuantumVaultContracts.wotsEnv(nft, 4)
    )
    val treeHex = Base16.encode(treeBytes)
    val nftTok: (TokenId, Long) = (Digest32Coll @@ nft.toColl, 1L)
    val createdH = 670_034
    val refreshH = createdH + QuantumVaultContracts.DefaultStorageRentAge
    val vaultBox = new ErgoBox(
      96_000_000L, tree, Colls.fromItems(nftTok),
      Map(R4 -> IntConstant(2), R5 -> ByteArrayConstant(xmss.root)),
      DummyTxId, 0.toShort, createdH
    )
    val boxIdHex = Base16.encode(vaultBox.id)
    val randomP2pkHex = Base16.encode(
      ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion), DLogProverInput.random().publicImage).bytes
    )

    // 2a. JS SDK guards: rejects top-up, missing feeErgoTreeHex, non-canonical fee tree, premature box age, unknown kind, negative fee!
    val topUpJson = runNode(s"""
      import assert from "node:assert/strict";
      import { createRequire } from "node:module";
      const require = createRequire(import.meta.url);
      const sdk = require("$sdkAbsPath");
      const base = {
        kind: "hash",
        vaultNftHex: "$nftHex",
        vaultErgoTreeHex: "$treeHex",
        merkleRootHex: "$rootHex",
        inputBoxIdHex: "$boxIdHex",
        inputValue: 96000000,
        inputCreationHeight: $createdH,
        leafIndex: 2,
        height: $refreshH
      };
      // Rejects top-up
      assert.throws(() => sdk.buildRentRefreshOrTopUpTx({ ...base, topUpAmount: 100000000 }), /disabled/i);
      // Rejects missing feeErgoTreeHex when feeAmount > 0 (fixes imbalanced browser refresh bug!)
      assert.throws(() => sdk.buildSoloRentRefreshTx({ ...base, feeAmount: 1000000 }), /feeErgoTreeHex is required/i);
      // Rejects non-canonical fee proposition
      assert.throws(() => sdk.buildSoloRentRefreshTx({ ...base, feeAmount: 1000000, feeErgoTreeHex: "$randomP2pkHex" }), /canonical miner fee/i);
      // Rejects premature age (< 788,400)
      assert.throws(() => sdk.buildSoloRentRefreshTx({ ...base, height: ${createdH + 788_399} }), /below storageRentRefreshAge/i);
      // Rejects missing inputCreationHeight
      assert.throws(() => sdk.buildSoloRentRefreshTx({ ...base, inputCreationHeight: undefined }), /inputCreationHeight is required/i);
      // Rejects unknown kind
      assert.throws(() => sdk.buildSoloRentRefreshTx({ ...base, kind: "eltoo" }), /Invalid refresh vault kind/i);
      // Rejects negative fee
      assert.throws(() => sdk.buildSoloRentRefreshTx({ ...base, feeAmount: -1 }), /non-negative/i);
      // Rejects vault below 2,000,000 nanoERG floor
      assert.throws(() => sdk.buildSoloRentRefreshTx({ ...base, inputValue: 2500000, feeAmount: 1000000, feeErgoTreeHex: sdk.MINER_FEE_ERGO_TREE_HEX }), /2,000,000/);

      // Build unsafe top-up fixture strictly via _testOnlyBuildUnsafeRefreshTx for negative Scala consensus verification
      const forced = sdk._testOnlyBuildUnsafeRefreshTx({
        ...base,
        topUpAmount: 100000000,
        height: 670786
      });
      console.log(JSON.stringify(forced));
    """)
    val (extA, outsA, proofA) = parseJsTx(topUpJson)
    assert(proofA.isEmpty && extA.values.isEmpty)
    val (okA, _, _) = verifySpend(vaultBox, outsA, 670_786, extA)
    assert(!okA, "V1 any-height +0.10 ERG top-up MUST be rejected by Scala 6.0.3 consensus!")

    // 2b. Solo 3-Year Storage-Rent Refresh (+788,400 blocks, canonical miner fee 0.002 ERG, 0 B proof, 0 B ext!)
    val rentJson = runNode(s"""
      import { createRequire } from "node:module";
      const require = createRequire(import.meta.url);
      const sdk = require("$sdkAbsPath");
      const res = sdk.buildSoloRentRefreshTx({
        kind: "hash",
        vaultNftHex: "$nftHex",
        vaultErgoTreeHex: "$treeHex",
        merkleRootHex: "$rootHex",
        inputBoxIdHex: "$boxIdHex",
        inputValue: 96000000,
        inputCreationHeight: $createdH,
        leafIndex: 2,
        feeAmount: 2000000,
        feeErgoTreeHex: sdk.MINER_FEE_ERGO_TREE_HEX,
        height: $refreshH
      });
      console.log(JSON.stringify(res));
    """)
    val (extB, outsB, _) = parseJsTx(rentJson)
    assert(outsB.map(_.value).sum == 96_000_000L, "Exact ERG conservation must hold")
    val (okB, costB, pLenB) = verifySpend(vaultBox, outsB, refreshH, extB)
    assert(okB && pLenB == 0, s"3-year solo rent refresh failed: ok=$okB")
    assert(outsB.head.additionalRegisters(R4) == IntConstant(2), "WOTS+ leafIndex must NOT advance on Rent Refresh!")
    info(s"[JS SOLO 3-YR RENT REFRESH <-> SCALA 6.0.3] ok=true | cost=$costB | proof=0B | ext=0B | canonicalMinerFee=true | R4=2")

    // 2c. Non-canonical fee diversion (paying 0.002 ERG to attacker P2PK) MUST BE REJECTED by Scala 6.0.3!
    val divJson = runNode(s"""
      import { createRequire } from "node:module";
      const require = createRequire(import.meta.url);
      const sdk = require("$sdkAbsPath");
      const res = sdk._testOnlyBuildUnsafeRefreshTx({
        kind: "hash",
        vaultNftHex: "$nftHex",
        vaultErgoTreeHex: "$treeHex",
        merkleRootHex: "$rootHex",
        inputBoxIdHex: "$boxIdHex",
        inputValue: 96000000,
        leafIndex: 2,
        feeAmount: 2000000,
        feeErgoTreeHex: "$randomP2pkHex",
        height: $refreshH
      });
      console.log(JSON.stringify(res));
    """)
    val (extDiv, outsDiv, _) = parseJsTx(divJson)
    assert(!verifySpend(vaultBox, outsDiv, refreshH, extDiv)._1, "Non-canonical fee output during solo rent refresh MUST be rejected!")

    // 2d. Negative tests: BOTH backdated (HEIGHT - 6) AND EIP-39-legal stale (creationHeight == SELF.creationHeight) MUST BE REJECTED!
    val badJson = runNode(s"""
      import { createRequire } from "node:module";
      const require = createRequire(import.meta.url);
      const sdk = require("$sdkAbsPath");
      const res = sdk._testOnlyBuildUnsafeRefreshTx({
        kind: "hash",
        vaultNftHex: "$nftHex",
        vaultErgoTreeHex: "$treeHex",
        merkleRootHex: "$rootHex",
        inputBoxIdHex: "$boxIdHex",
        inputValue: 96000000,
        leafIndex: 2,
        height: $refreshH,
        creationHeight: ${refreshH - 6}
      });
      console.log(JSON.stringify(res));
    """)
    val (extC, outsC, _) = parseJsTx(badJson)
    assert(!verifySpend(vaultBox, outsC, refreshH, extC)._1, "Stale creationHeight (HEIGHT - 6) MUST be rejected!")

    val staleSelfJson = runNode(s"""
      import { createRequire } from "node:module";
      const require = createRequire(import.meta.url);
      const sdk = require("$sdkAbsPath");
      const res = sdk._testOnlyBuildUnsafeRefreshTx({
        kind: "hash",
        vaultNftHex: "$nftHex",
        vaultErgoTreeHex: "$treeHex",
        merkleRootHex: "$rootHex",
        inputBoxIdHex: "$boxIdHex",
        inputValue: 96000000,
        leafIndex: 2,
        height: $refreshH,
        creationHeight: $createdH
      });
      console.log(JSON.stringify(res));
    """)
    val (extD, outsD, _) = parseJsTx(staleSelfJson)
    assert(!verifySpend(vaultBox, outsD, refreshH, extD)._1, "EIP-39-legal unchanged SELF.creationHeight refresh MUST be rejected!")
  }

  test("3. Pure-JS 64-leaf (Depth 6) Hash Vault non-zero leaf #37 spend verified TRUE on Scala 6.0.3 (0 B Schnorr) + mature-box guard") {
    val nft      = WotsPlus.randomBytes(32, 6001L)
    val nftHex   = Base16.encode(nft)
    val seed     = WotsPlus.randomBytes(32, 6002L)
    val seedHex  = Base16.encode(seed)
    val xmss     = WotsPlus.buildXmssTree(WotsPlus.L1_128, 6, seed, nft, 0.toByte)
    val (tree, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L1_128),
      QuantumVaultContracts.wotsEnv(nft, 6)
    )
    val recipTree = ErgoTree.fromProposition(
      ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
      DLogProverInput(new java.math.BigInteger("11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff", 16)).publicImage
    )
    val nftTok: (TokenId, Long) = (Digest32Coll @@ nft.toColl, 1L)
    val vaultBox = new ErgoBox(
      10L * OneErg, tree, Colls.fromItems(nftTok),
      Map(R4 -> IntConstant(37), R5 -> ByteArrayConstant(xmss.root)),
      DummyTxId, 0.toShort, 670_000
    )

    val jsJson = runNode(s"""
      import assert from "node:assert/strict";
      import { createRequire } from "node:module";
      const require = createRequire(import.meta.url);
      const sdk = require("$sdkAbsPath");
      const treeHex = sdk.patchTemplateErgoTree("HASH_L1_D6", "$nftHex");
      // Omitting inputCreationHeight MUST fail closed (mature-box signing guard is mandatory!)
      assert.throws(() => sdk.buildAndSignHashVaultTx({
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
      }), /inputCreationHeight is required/i);

      // Mature-box race guard MUST refuse signing when box age >= 787,400!
      assert.throws(() => sdk.buildAndSignHashVaultTx({
        tierName: "L1-128",
        treeDepth: 6,
        masterSeedHex: "$seedHex",
        vaultNftHex: "$nftHex",
        vaultErgoTreeHex: treeHex,
        recipientErgoTreeHex: "${Base16.encode(recipTree.bytes)}",
        inputBoxIdHex: "${Base16.encode(vaultBox.id)}",
        inputValue: ${10L * OneErg},
        inputCreationHeight: 670000,
        leafIndex: 37,
        sendAmount: ${3L * OneErg},
        feeAmount: 0,
        height: ${670_000 + 787_400},
        isTerminal: false
      }), /approaching\\/past 3-year/i);

      const built = sdk.buildAndSignHashVaultTx({
        tierName: "L1-128",
        treeDepth: 6,
        masterSeedHex: "$seedHex",
        vaultNftHex: "$nftHex",
        vaultErgoTreeHex: treeHex,
        recipientErgoTreeHex: "${Base16.encode(recipTree.bytes)}",
        inputBoxIdHex: "${Base16.encode(vaultBox.id)}",
        inputValue: ${10L * OneErg},
        inputCreationHeight: 670000,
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
    info(s"[JS 64-LEAF DEPTH-6 LEAF #37 -> #38 <-> SCALA 6.0.3] ok=true | cost=$cost | proof=0B")
  }

  test("4. Pure-JS Hybrid Escape Vault instant PQ Veto from armed theft state=1 passes Scala 6.0.3 (0 B Schnorr) + mature-box guard") {
    val nft      = WotsPlus.randomBytes(32, 8001L)
    val nftHex   = Base16.encode(nft)
    val seed     = WotsPlus.randomBytes(32, 8002L)
    val seedHex  = Base16.encode(seed)
    val xmss     = WotsPlus.buildXmssTree(WotsPlus.L1_128, 4, seed, nft, 0.toByte)
    val (tree, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.hybridTimelockVetoVaultScript(WotsPlus.L1_128),
      QuantumVaultContracts.hybridVaultEnv(nft, 4, 720)
    )
    val stolenHotSec = DLogProverInput(new java.math.BigInteger("2233445566778899001122334455667788990011223344556677889900112233", 16))
    val freshHotSec  = DLogProverInput(new java.math.BigInteger("3344556677889900112233445566778899001122334455667788990011223344", 16))
    val freshPkHex   = Base16.encode(CGroupElement(freshHotSec.publicImage.value).getEncoded.toArray)
    val coldDestTree = ErgoTree.fromProposition(
      ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
      DLogProverInput(new java.math.BigInteger("4455667788990011223344556677889900112233445566778899001122334455", 16)).publicImage
    )
    val nftTok: (TokenId, Long) = (Digest32Coll @@ nft.toColl, 1L)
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

    val rotJson = runNode(s"""
      import assert from "node:assert/strict";
      import { createRequire } from "node:module";
      const require = createRequire(import.meta.url);
      const sdk = require("$sdkAbsPath");
      const treeHex = sdk.patchTemplateErgoTree("HYBRID_L1_D4", "$nftHex");
      assert.throws(() => sdk.buildAndSignHybridEscapeTx({
        tierName: "L1-128",
        treeDepth: 4,
        masterSeedHex: "$seedHex",
        vaultNftHex: "$nftHex",
        vaultErgoTreeHex: treeHex,
        newHotOwnerPkHex: "$freshPkHex",
        inputBoxIdHex: "${Base16.encode(armedBox.id)}",
        inputValue: ${100L * OneErg},
        inputCreationHeight: 670780,
        leafIndex: 0,
        sendAmount: 0,
        feeAmount: 0,
        height: ${670_780 + 788_400},
        isTerminal: false
      }), /approaching\\/past 3-year/i);

      const built = sdk.buildAndSignHybridEscapeTx({
        tierName: "L1-128",
        treeDepth: 4,
        masterSeedHex: "$seedHex",
        vaultNftHex: "$nftHex",
        vaultErgoTreeHex: treeHex,
        newHotOwnerPkHex: "$freshPkHex",
        inputBoxIdHex: "${Base16.encode(armedBox.id)}",
        inputValue: ${100L * OneErg},
        inputCreationHeight: 670780,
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
    info(s"[JS HYBRID ROTATING PQ VETO <-> SCALA 6.0.3] ok=true | cost=$costRot | proof=0B")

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
        inputCreationHeight: 670780,
        leafIndex: 0,
        feeAmount: 0,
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

  test("5. WebCrypto AES-256-GCM + PBKDF2-SHA256 (310k iter) Keystore round-trip, ErgoTree-hash AAD tamper rejection & strict (tier, depth) guards") {
    val seedHex = Base16.encode(WotsPlus.randomBytes(32, 9101L))
    val nftHex  = Base16.encode(WotsPlus.randomBytes(32, 9102L))
    val res = runNode(s"""
      import assert from "node:assert/strict";
      import { createRequire } from "node:module";
      const require = createRequire(import.meta.url);
      const sdk = require("$sdkAbsPath");

      // Unsupported (L3-192, depth=4) or (L5-256, depth=5) MUST fail closed instead of mislabeling as HASH_L5_D4!
      await assert.rejects(() => sdk.encryptKeystoreV1({
        tierName: "L3-192",
        treeDepth: 4,
        masterSeedHex: "$seedHex",
        vaultNftHex: "$nftHex"
      }, "quantum-audit-passphrase-2026"), /No compiled browser template/i);

      await assert.rejects(() => sdk.encryptKeystoreV1({
        tierName: "L5-256",
        treeDepth: 5,
        masterSeedHex: "$seedHex",
        vaultNftHex: "$nftHex"
      }, "quantum-audit-passphrase-2026"), /No compiled browser template/i);

      // Low PBKDF2 iteration count (< 310,000) MUST fail closed for newly encrypted keystores!
      await assert.rejects(() => sdk.encryptKeystoreV1({
        templateId: "HASH_L5_D6",
        tierName: "L5-256",
        treeDepth: 6,
        masterSeedHex: "$seedHex",
        vaultNftHex: "$nftHex"
      }, "quantum-audit-passphrase-2026", { iterations: 1 }), /iterations must be >= 310,000/i);

      await assert.rejects(() => sdk.encryptKeystoreV1({
        templateId: "HASH_L5_D6",
        tierName: "L5-256",
        treeDepth: 6,
        masterSeedHex: "$seedHex",
        vaultNftHex: "$nftHex"
      }, "quantum-audit-passphrase-2026", { iterations: 200000 }), /iterations must be >= 310,000/i);

      // Passing a Scala CLI v2 keystore envelope to browser decryptKeystoreV1 MUST emit a clear cross-format error
      await assert.rejects(
        () => sdk.decryptKeystoreV1({ version: 2, cipher: "AES-256-GCM" }, "quantum-audit-passphrase-2026"),
        /Scala CLI EncryptedXmssKeystore v2/i
      );

      const env = await sdk.encryptKeystoreV1({
        templateId: "HASH_L5_D6",
        tierName: "L5-256",
        treeDepth: 6,
        masterSeedHex: "$seedHex",
        vaultNftHex: "$nftHex",
        nextLeafIndex: 5
      }, "quantum-audit-passphrase-2026");

      assert.equal(env.format, "ergo-pq-keystore-v1");
      assert.equal(env.templateVersion, "v2-hardened");
      assert.equal(env.kdf.iterations, 310000);
      assert.equal(env.maxLeaves, 64);
      assert.equal(env.nextLeafIndex, 5);
      assert.ok(env.warning.includes("STOP and refuse to sign if on-chain R4"));
      assert.match(env.vaultErgoTreeHashHex, /^[0-9a-f]{64}$$/);

      const dec = await sdk.decryptKeystoreV1(env, "quantum-audit-passphrase-2026");
      assert.equal(dec.masterSeedHex, "$seedHex");
      assert.equal(dec.nextLeafIndex, 5);
      assert.equal(dec.merkleRootHex, env.merkleRootHex);
      assert.equal(dec.vaultErgoTreeHashHex, env.vaultErgoTreeHashHex);

      // Wrong passphrase MUST fail closed
      await assert.rejects(() => sdk.decryptKeystoreV1(env, "wrong-passphrase-999"), /decryption failed/i);

      // Tampered metadata AAD (merkleRootHex OR vaultErgoTreeHashHex) MUST fail closed
      const badRoot = structuredClone(env);
      badRoot.merkleRootHex = "00".repeat(32);
      await assert.rejects(() => sdk.decryptKeystoreV1(badRoot, "quantum-audit-passphrase-2026"), /decryption failed/i);

      const badTreeHash = structuredClone(env);
      badTreeHash.vaultErgoTreeHashHex = "ff".repeat(32);
      await assert.rejects(() => sdk.decryptKeystoreV1(badTreeHash, "quantum-audit-passphrase-2026"), /decryption failed/i);

      console.log("KEYSTORE_OK root=" + env.merkleRootHex + " iter=" + env.kdf.iterations);
    """)
    assert(res.startsWith("KEYSTORE_OK"), s"Unexpected keystore output: $res")
    info(s"[WEBCRYPTO KEYSTORE v1] $res")
  }

  test("6. Pure-JS buildDepositMergeTx sweeps two DEPOSIT_BOX_L5 boxes (+8 ERG, canonical 0.001 ERG fee) into HASH_L5_D4 and verifies TRUE on Scala 6.0.3") {
    val nft     = WotsPlus.randomBytes(32, 9501L)
    val nftHex  = Base16.encode(nft)
    val seed    = WotsPlus.randomBytes(32, 9502L)
    val seedHex = Base16.encode(seed)
    val xmss    = WotsPlus.buildXmssTree(WotsPlus.L5_256, 4, seed, nft, 0.toByte)
    val rootHex = Base16.encode(xmss.root)

    val (vaultTree, vaultBytes) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L5_256),
      QuantumVaultContracts.wotsEnv(nft, 4)
    )
    val vaultHash    = Blake2b256.hash(vaultBytes)
    val vaultHashHex = Base16.encode(vaultHash)
    val (depTree, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.VaultDepositBoxScript,
      QuantumVaultContracts.vaultDepositEnv(nft, vaultHash, xmss.root)
    )

    val h0       = 1_900_000
    val nftTok: (TokenId, Long) = (Digest32Coll @@ nft.toColl, 1L)
    val vaultBox = new ErgoBox(100L * OneErg, vaultTree, Colls.fromItems(nftTok), Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(xmss.root)), DummyTxId, 0.toShort, h0)
    val dep1     = new ErgoBox(5L * OneErg, depTree, Colls.emptyColl, Map.empty, DummyTxId, 1.toShort, h0 + 1)
    val dep2     = new ErgoBox(3L * OneErg, depTree, Colls.emptyColl, Map.empty, DummyTxId, 2.toShort, h0 + 2)

    val jsJson = runNode(s"""
      import assert from "node:assert/strict";
      import { createRequire } from "node:module";
      const require = createRequire(import.meta.url);
      const sdk = require("$sdkAbsPath");
      const vaultTreeHex = sdk.patchTemplateErgoTree("HASH_L5_D4", "$nftHex");
      const depTreeHex = sdk.patchDepositBoxTemplate("$nftHex", "$vaultHashHex", "$rootHex");
      // Missing inputCreationHeight MUST fail closed
      assert.throws(() => sdk.buildDepositMergeTx({
        tierName: "L5-256",
        treeDepth: 4,
        masterSeedHex: "$seedHex",
        vaultNftHex: "$nftHex",
        vaultErgoTreeHex: vaultTreeHex,
        inputBoxIdHex: "${Base16.encode(vaultBox.id)}",
        inputValue: ${100L * OneErg},
        leafIndex: 0,
        depositInputs: [{ boxIdHex: "${Base16.encode(dep1.id)}", value: ${5L * OneErg} }],
        feeAmount: 1000000,
        height: ${h0 + 5}
      }), /inputCreationHeight is required/i);
      // Token-bearing deposit input MUST be rejected so tokens are never silently burned
      assert.throws(() => sdk.buildDepositMergeTx({
        tierName: "L5-256",
        treeDepth: 4,
        masterSeedHex: "$seedHex",
        vaultNftHex: "$nftHex",
        vaultErgoTreeHex: vaultTreeHex,
        inputBoxIdHex: "${Base16.encode(vaultBox.id)}",
        inputValue: ${100L * OneErg},
        inputCreationHeight: $h0,
        leafIndex: 0,
        depositInputs: [{ boxIdHex: "${Base16.encode(dep1.id)}", value: ${5L * OneErg}, assets: [{ tokenId: "$nftHex", amount: 1 }] }],
        feeAmount: 1000000,
        height: ${h0 + 5}
      }), /ERG-only/i);
      const built = sdk.buildDepositMergeTx({
        tierName: "L5-256",
        treeDepth: 4,
        masterSeedHex: "$seedHex",
        vaultNftHex: "$nftHex",
        vaultErgoTreeHex: vaultTreeHex,
        inputBoxIdHex: "${Base16.encode(vaultBox.id)}",
        inputValue: ${100L * OneErg},
        inputCreationHeight: $h0,
        leafIndex: 0,
        depositInputs: [
          { boxIdHex: "${Base16.encode(dep1.id)}", ergoTreeHex: depTreeHex, value: ${5L * OneErg}, creationHeight: ${h0 + 1} },
          { boxIdHex: "${Base16.encode(dep2.id)}", ergoTreeHex: depTreeHex, value: ${3L * OneErg}, creationHeight: ${h0 + 2} }
        ],
        feeAmount: 1000000,
        height: ${h0 + 5}
      });
      console.log(JSON.stringify(built));
    """)

    val (exts, outs, proofs) = parseJsTxMulti(jsJson)
    assert(proofs.forall(_.isEmpty) && exts.length == 3)
    assert(outs.length == 2 && outs.head.value == 108L * OneErg - 1_000_000L)
    assert(outs.head.additionalRegisters(R4) == IntConstant(1))
    val (ok, costs, pLens) = verifySpendMulti(IndexedSeq(vaultBox, dep1, dep2), exts, outs, h0 + 5)
    assert(ok && pLens.forall(_ == 0), s"Pure-JS deposit merge sweep failed: ok=$ok costs=$costs")
    info(s"[JS DEPOSIT MERGE SWEEP <-> SCALA 6.0.3] ok=true | vaultCost=${costs(0)} | dep1Cost=${costs(1)} | dep2Cost=${costs(2)} | proof=0B")
  }

  test("7. Pure-JS 64 B Stub-Tree (spend, 2-deposit merge, solo refresh, descriptor & keystore) and NUMS Canary #0..3 match Scala 6.0.3 bit-for-bit") {
    val nft     = WotsPlus.randomBytes(32, 9701L)
    val nftHex  = Base16.encode(nft)
    val seed    = WotsPlus.randomBytes(32, 9702L)
    val seedHex = Base16.encode(seed)
    val xmss    = WotsPlus.buildXmssTree(WotsPlus.L5_256, 4, seed, nft, 0.toByte)
    val rootHex = Base16.encode(xmss.root)

    val (inlineTree, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L5_256),
      QuantumVaultContracts.wotsEnv(nft, 4)
    )
    val astBytes = QuantumVaultContracts.serializeStandaloneVerifier(inlineTree)
    val (stubTree, stubBytes) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.stubHashPinnedVaultScript(7),
      QuantumVaultContracts.stubHashPinnedEnv(Blake2b256.hash(astBytes))
    )
    val stubHash    = Blake2b256.hash(stubBytes)
    val stubMainP2s = QuantumVaultContracts.p2sAddress(stubTree, mainnet = true)
    val stubTestP2s = QuantumVaultContracts.p2sAddress(stubTree, mainnet = false)
    val (depTree, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.VaultDepositBoxScript,
      QuantumVaultContracts.vaultDepositEnv(nft, stubHash, xmss.root)
    )
    val recipSk   = DLogProverInput(BigInt(9703L).bigInteger)
    val recipTree = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(0.toByte), recipSk.publicImage)
    val recipHex  = Base16.encode(ErgoTreeSerializer.DefaultSerializer.serializeErgoTree(recipTree))

    val h0       = 1_900_000
    val nftTok: (TokenId, Long) = (Digest32Coll @@ nft.toColl, 1L)
    val stubBox  = new ErgoBox(100L * OneErg, stubTree, Colls.fromItems(nftTok), Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(xmss.root)), DummyTxId, 0.toShort, h0)
    val nextStubBox = new ErgoBox(100L * OneErg, stubTree, Colls.fromItems(nftTok), Map(R4 -> IntConstant(1), R5 -> ByteArrayConstant(xmss.root)), DummyTxId, 3.toShort, h0)
    val dep1     = new ErgoBox(4L * OneErg, depTree, Colls.emptyColl, Map.empty, DummyTxId, 1.toShort, h0 + 1)
    val dep2     = new ErgoBox(6L * OneErg, depTree, Colls.emptyColl, Map.empty, DummyTxId, 2.toShort, h0 + 2)

    val scalaCanaries = (0 to 3).map(NumsCanaryGenerator.deriveCanary)

    val jsOut = runNode(s"""
      import assert from "node:assert/strict";
      import { createRequire } from "node:module";
      const require = createRequire(import.meta.url);
      const sdk = require("$sdkAbsPath");

      // 1. Descriptor derivation, verification & tamper rejection
      const desc = sdk.deriveStubVault("STUB_HASH_L5_D4", "$nftHex");
      assert.equal(desc.stubErgoTreeByteLength, 64);
      assert.equal(desc.mainnetP2s, "$stubMainP2s");
      assert.equal(desc.testnetP2s, "$stubTestP2s");
      assert.equal(desc.mainnetP2s.length, 94);
      assert.equal(sdk.verifyStubDescriptor(desc).ok, true);
      assert.throws(() => sdk.verifyStubDescriptor({ ...desc, verifierHashHex: "00".repeat(32) }), /hash mismatch/i);

      // 2. Fail-closed when verifierAstHex is missing or mismatched
      assert.throws(() => sdk.buildAndSignHashVaultTx({
        tierName: "L5-256", treeDepth: 4, masterSeedHex: "$seedHex", vaultNftHex: "$nftHex",
        vaultErgoTreeHex: desc.stubErgoTreeHex, recipientErgoTreeHex: "$recipHex",
        feeErgoTreeHex: sdk.MINER_FEE_ERGO_TREE_HEX, inputBoxIdHex: "${Base16.encode(stubBox.id)}",
        inputValue: ${100L * OneErg}, inputCreationHeight: $h0, leafIndex: 0,
        sendAmount: ${20L * OneErg}, feeAmount: 1000000, height: ${h0 + 5}, isTerminal: false
      }), /requires params\\.verifierAstHex/i);
      assert.throws(() => sdk.buildAndSignHashVaultTx({
        tierName: "L5-256", treeDepth: 4, masterSeedHex: "$seedHex", vaultNftHex: "$nftHex",
        vaultErgoTreeHex: desc.stubErgoTreeHex, verifierAstHex: "deadbeef", recipientErgoTreeHex: "$recipHex",
        feeErgoTreeHex: sdk.MINER_FEE_ERGO_TREE_HEX, inputBoxIdHex: "${Base16.encode(stubBox.id)}",
        inputValue: ${100L * OneErg}, inputCreationHeight: $h0, leafIndex: 0,
        sendAmount: ${20L * OneErg}, feeAmount: 1000000, height: ${h0 + 5}, isTerminal: false
      }), /hash mismatch/i);

      // 3. Build 3 real 64 B Stub-Tree txs: spend, 2-deposit merge, solo 3-yr refresh
      const spendBuilt = sdk.buildAndSignHashVaultTx({
        tierName: "L5-256", treeDepth: 4, masterSeedHex: "$seedHex", vaultNftHex: "$nftHex",
        vaultErgoTreeHex: desc.stubErgoTreeHex, verifierAstHex: desc.verifierAstHex,
        recipientErgoTreeHex: "$recipHex", feeErgoTreeHex: sdk.MINER_FEE_ERGO_TREE_HEX,
        inputBoxIdHex: "${Base16.encode(stubBox.id)}", inputValue: ${100L * OneErg},
        inputCreationHeight: $h0, leafIndex: 0, sendAmount: ${20L * OneErg},
        feeAmount: 1000000, height: ${h0 + 5}, isTerminal: false
      });
      const depTreeHex = sdk.patchDepositBoxTemplate("$nftHex", "${Base16.encode(stubHash)}", "$rootHex");
      const mergeBuilt = sdk.buildDepositMergeTx({
        tierName: "L5-256", treeDepth: 4, masterSeedHex: "$seedHex", vaultNftHex: "$nftHex",
        vaultErgoTreeHex: desc.stubErgoTreeHex, verifierAstHex: desc.verifierAstHex,
        inputBoxIdHex: "${Base16.encode(nextStubBox.id)}", inputValue: ${100L * OneErg},
        inputCreationHeight: $h0, leafIndex: 1,
        depositInputs: [
          { boxIdHex: "${Base16.encode(dep1.id)}", ergoTreeHex: depTreeHex, value: ${4L * OneErg}, creationHeight: ${h0 + 1} },
          { boxIdHex: "${Base16.encode(dep2.id)}", ergoTreeHex: depTreeHex, value: ${6L * OneErg}, creationHeight: ${h0 + 2} }
        ],
        feeAmount: 1000000, height: ${h0 + 5}
      });
      const refreshBuilt = sdk.buildSoloRentRefreshTx({
        kind: "stub-hash", vaultNftHex: "$nftHex", vaultErgoTreeHex: desc.stubErgoTreeHex,
        verifierAstHex: desc.verifierAstHex, merkleRootHex: "$rootHex",
        inputBoxIdHex: "${Base16.encode(stubBox.id)}", inputValue: ${100L * OneErg},
        inputCreationHeight: $h0, leafIndex: 0, feeAmount: 1000000,
        feeErgoTreeHex: sdk.MINER_FEE_ERGO_TREE_HEX, height: ${h0 + 788_400}
      });

      // 4. WebCrypto AES-256-GCM keystore preserves & verifies Stub-Tree AST
      const env = await sdk.encryptKeystoreV1({
        templateId: "STUB_HASH_L5_D4", tierName: "L5-256", treeDepth: 4,
        masterSeedHex: "$seedHex", vaultNftHex: "$nftHex", nextLeafIndex: 0
      }, "stub-keystore-pass-2026", { iterations: 310_000 });
      const dec = await sdk.decryptKeystoreV1(env, "stub-keystore-pass-2026");
      assert.equal(dec.verifierAstHex, desc.verifierAstHex);
      assert.equal(dec.vaultErgoTreeHex, desc.stubErgoTreeHex);

      // 5. NUMS Canaries 0..3 exact parity with Scala NumsCanaryGenerator
      const canaries = [0, 1, 2, 3].map(i => sdk.deriveNumsCanary(i));

      console.log("SPEND=" + JSON.stringify(spendBuilt));
      console.log("MERGE=" + JSON.stringify(mergeBuilt));
      console.log("REFRESH=" + JSON.stringify(refreshBuilt));
      console.log("CANARIES=" + JSON.stringify(canaries.map(c => c.index + ":" + c.counter + ":" + c.mainnetP2pk + ":" + c.testnetP2pk + ":" + c.ergoTreeHex)));
    """)

    val lines = jsOut.linesIterator.map { l => val i = l.indexOf('='); l.substring(0, i) -> l.substring(i + 1) }.toMap

    val (sExt, sOuts, sProof) = parseJsTx(lines("SPEND"))
    assert(sProof.isEmpty && sExt.values.contains(7.toByte))
    val (sOk, sCost, sPLen) = verifySpend(stubBox, sOuts, h0 + 5, sExt)
    assert(sOk && sPLen == 0, s"Pure-JS Stub64 spend failed: ok=$sOk cost=$sCost")

    val (mExts, mOuts, mProofs) = parseJsTxMulti(lines("MERGE"))
    assert(mProofs.forall(_.isEmpty) && mExts.head.values.contains(7.toByte))
    val (mOk, mCosts, mPLens) = verifySpendMulti(IndexedSeq(nextStubBox, dep1, dep2), mExts, mOuts, h0 + 5)
    assert(mOk && mPLens.forall(_ == 0), s"Pure-JS Stub64 deposit merge failed: ok=$mOk costs=$mCosts")

    val (rExt, rOuts, rProof) = parseJsTx(lines("REFRESH"))
    assert(rProof.isEmpty && rExt.values.contains(7.toByte))
    val (rOk, rCost, rPLen) = verifySpend(stubBox, rOuts, h0 + 788_400, rExt)
    assert(rOk && rPLen == 0, s"Pure-JS Stub64 solo refresh failed: ok=$rOk cost=$rCost")

    val expectedCanaries = scalaCanaries.map(c => s"${c.index}:${c.counter}:${c.mainnetP2pk}:${c.testnetP2pk}:${c.ergoTreeHex}")
    expectedCanaries.foreach { exp =>
      assert(lines("CANARIES").contains(exp), s"NUMS Canary JS/Scala mismatch: expected $exp in ${lines("CANARIES")}")
    }

    info(s"[JS STUB64 + NUMS CANARY <-> SCALA 6.0.3] spendCost=$sCost | mergeCosts=${mCosts.mkString("/")} | refreshCost=$rCost | canaries=4/4 exact match")
  }

  for ((tier, tierName) <- Seq((WotsPlus.L5_256, "L5-256"), (WotsPlus.L1_128, "L1-128")))
    test(s"8. The largest Pure-JS merge (100 deposits, $tierName) verifies TRUE on Scala 6.0.3 within the limits of a testnet node") {
      val nft  = WotsPlus.randomBytes(32, 9801L)
      val seed = WotsPlus.randomBytes(32, 9802L)
      val root = WotsPlus.buildXmssTree(tier, 4, seed, nft, 0.toByte).root
      val (vaultTree, vaultBytes) =
        QuantumVaultContracts.compileV6(QuantumVaultContracts.statefulWotsVaultScript(tier), QuantumVaultContracts.wotsEnv(nft, 4))
      val (depTree, depBytes) = QuantumVaultContracts.compileV6(
        QuantumVaultContracts.VaultDepositBoxScript,
        QuantumVaultContracts.vaultDepositEnv(nft, Blake2b256.hash(vaultBytes), root)
      )
      val h0 = 1_900_000
      val nftTok: (TokenId, Long) = (Digest32Coll @@ nft.toColl, 1L)
      val vaultBox = new ErgoBox(100L * OneErg, vaultTree, Colls.fromItems(nftTok), Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(root)), DummyTxId, 0.toShort, h0)
      val deposits = (1 to 100).map(i => new ErgoBox(OneErg, depTree, Colls.emptyColl, Map.empty, DummyTxId, i.toShort, h0 + 1))

      val jsJson = runNode(s"""
        import assert from "node:assert/strict";
        import { createRequire } from "node:module";
        const require = createRequire(import.meta.url);
        const sdk = require("$sdkAbsPath");
        const depositInputs = ${deposits.map(d => "\"" + Base16.encode(d.id) + "\"").mkString("[", ", ", "]")}
          .map((boxIdHex) => ({ boxIdHex, ergoTreeHex: "${Base16.encode(depBytes)}", value: $OneErg, creationHeight: ${h0 + 1} }));
        const merge = (inputs) => sdk.buildDepositMergeTx({
          tierName: "$tierName", treeDepth: 4, masterSeedHex: "${Base16.encode(seed)}", vaultNftHex: "${Base16.encode(nft)}",
          vaultErgoTreeHex: "${Base16.encode(vaultBytes)}", inputBoxIdHex: "${Base16.encode(vaultBox.id)}",
          inputValue: ${100L * OneErg}, inputCreationHeight: $h0, leafIndex: 0, depositInputs: inputs, feeAmount: 1000000, height: ${h0 + 5}
        });
        assert.throws(() => merge([...depositInputs, { ...depositInputs[0], boxIdHex: "ff".repeat(32) }]), /must list 1 to 100/);
        console.log(JSON.stringify(merge(depositInputs)));
      """)
      val (exts, outs, _) = parseJsTxMulti(jsJson)
      assert(outs.head.value == 200L * OneErg - 1_000_000L)
      val (ok, costs, _) = verifySpendMulti(vaultBox +: deposits, exts, outs, h0 + 5)
      assert(ok, "Pure-JS merge of 100 deposits failed")
      // as a node counts: 10,000 for the interpreter, 2,000 for each input, 100 for each output and token, and the scripts
      val total = 10_000L + 2_000L * exts.length + 100L * (outs.length + 2) + costs.sum
      assert(total < 800_000L, s"above maxTransactionCost of the testnet settings: $total")
      info(s"[JS MERGE OF 100 DEPOSITS, $tierName <-> SCALA 6.0.3] ok=true | vaultCost=${costs.head} | depositCost=${costs.last} | total=$total")
    }

  test("9. The registers and script headers which the JS builders accept are read and written back unchanged by Scala 6.0.3") {
    val random = new scala.util.Random(20261224L)
    def bytesOf(n: Int): Array[Byte] = { val a = new Array[Byte](n); random.nextBytes(a); a }
    val generator = CGroupElement(CryptoConstants.dlogGroup.generator)
    val byteArrays = Colls.fromItems(bytesOf(0).toColl, bytesOf(3).toColl, bytesOf(130).toColl)
    val constants: Seq[EvaluatedValue[_ <: SType]] = Seq[EvaluatedValue[_ <: SType]](TrueLeaf, FalseLeaf) ++
      Seq[Byte](0, 1, -1, Byte.MinValue, Byte.MaxValue).map(ByteConstant(_)) ++
      Seq[Short](0, 1, -1, Short.MinValue, Short.MaxValue).map(ShortConstant(_)) ++
      Seq(0, 1, -1, 63, -65, Int.MinValue, Int.MaxValue).map(IntConstant(_)) ++
      Seq(0L, 1L, -1L, Long.MinValue, Long.MaxValue).map(LongConstant(_)) ++
      Seq(GroupElementConstant(generator), SigmaPropConstant(sigma.data.ProveDlog(CryptoConstants.dlogGroup.generator))) ++
      Seq(0, 1, 127, 128).map(n => ByteArrayConstant(bytesOf(n))) ++
      Seq(IntArrayConstant(Array.empty[Int]), IntArrayConstant(Array(1, -2, Int.MinValue)), LongArrayConstant(Array(5L, -6L, Long.MaxValue))) ++
      Seq(Constant[SType](byteArrays.asInstanceOf[SType#WrappedType], SCollection(SCollection(SByte)))) ++
      (for (flags <- 0 to 7; valueLength <- Seq(None, Some(0), Some(200))) yield AvlTreeConstant(sigma.eval.SigmaDsl.avlTree(
        AvlTreeData(bytesOf(33).toColl, sigma.data.AvlTreeFlags(flags.toByte), 32, valueLength))))

    val canonical = atV6(constants.map(c => ValueSerializer.serialize(c)))
    val altered = alterations(canonical, random)

    def js(name: String, samples: Seq[Array[Byte]]): Seq[Boolean] = runNode(s"""
      import { createRequire } from "node:module";
      const require = createRequire(import.meta.url);
      const sdk = require("$sdkAbsPath");
      const isAccepted = (hex) => { try { sdk.$name(hex, "sample"); return true; } catch (_) { return false; } };
      console.log(${samples.map(b => "\"" + Base16.encode(b) + "\"").mkString("[", ",", "]")}.map((hex) => isAccepted(hex) ? "1" : "0").join(""));
    """).map(_ == '1')

    assert(canonical.forall(isKept) && js("assertRegister", canonical).forall(identity))
    val types = canonical.map(_.head).toSet
    // the JS builders take no other sigma proposition than P2PK, and no point at infinity
    def isLeftOut(b: Array[Byte]): Boolean = !types(b.head) || (b.head == 8 && b.lift(1) != Some(0xcd.toByte)) || (b.last == 0 && b.count(_ == 0) >= 33)
    val verdicts = altered.zip(js("assertRegister", altered))
    for ((b, accepted) <- verdicts) {
      assert(!accepted || isKept(b), s"JS accepts a register which the node does not keep: ${Base16.encode(b)}")
      assert(accepted || !isKept(b) || isLeftOut(b), s"JS refuses a register which the node keeps: ${Base16.encode(b)}")
    }

    // every header, with its size and an empty list of constants if it announces them, and the expression sigmaProp(true)
    val scripts = (0 to 255).map { h =>
      val body = (if ((h & 0x10) != 0) Array[Byte](0) else Array.emptyByteArray) ++ Array[Byte](0x08, 0xd3.toByte)
      Array(h.toByte) ++ (if ((h & 0x08) != 0) Array(body.length.toByte) else Array.emptyByteArray) ++ body
    }
    val read = scripts.map(b => atV6 {
      scala.util.Try(ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(b)).toOption.exists(_.isRightParsed)
    })
    for (((b, accepted), isRead) <- scripts.zip(js("assertErgoTree", scripts)).zip(read))
      // the node ignores the three reserved bits, which no compiler sets
      assert(accepted == (isRead && (b.head & 0xe0) == 0), f"header 0x${b.head & 0xff}%02x")
    info(s"[JS REGISTERS <-> SCALA 6.0.3] ${canonical.length} canonical and ${altered.length} altered constants | ${verdicts.count(_._2)} altered ones are valid | ${read.count(identity)} headers read")
  }

  test("10. The constants which the stateless wallet accepts in registers and context extensions are read and written back unchanged by Scala 6.0.3") {
    val random = new scala.util.Random(20261225L)
    def bytesOf(n: Int): Array[Byte] = { val a = new Array[Byte](n); random.nextBytes(a); a }
    val group = CryptoConstants.dlogGroup
    def point() = group.exponentiate(group.generator, new java.math.BigInteger(1, bytesOf(16)))
    val simple = IndexedSeq[SType](SBoolean, SByte, SShort, SInt, SLong, SBigInt, SGroupElement, SSigmaProp)
    def typeOf(depth: Int): SType = random.nextInt(if (depth == 0) 10 else 16) match {
      case i if i < 8 => simple(i)
      case 8 => SUnit
      case 9 => SAvlTree
      case i if i < 13 => SCollection(Iterator.continually(typeOf(depth - 1)).find(!isEmptyType(_)).get)
      case _ => STuple(IndexedSeq.fill(2 + random.nextInt(4))(typeOf(depth - 1)): _*)
    }
    def isEmptyType(t: SType): Boolean = t match {
      case SUnit => true
      case tuple: STuple => tuple.items.forall(isEmptyType)
      case coll: SCollection[_] => isEmptyType(coll.elemType)
      case _ => false
    }
    def proposition(depth: Int): SigmaBoolean = random.nextInt(if (depth == 0) 4 else 7) match {
      case 0 => TrivialProp.TrueProp
      case 1 => TrivialProp.FalseProp
      case 2 => ProveDlog(point())
      case 3 => ProveDHTuple(point(), point(), point(), point())
      case i =>
        val children = Seq.fill(1 + random.nextInt(3))(proposition(depth - 1))
        if (i == 4) CAND(children) else if (i == 5) COR(children) else CTHRESHOLD(random.nextInt(children.length + 1), children)
    }
    def valueOf(t: SType): Any = t match {
      case SBoolean => random.nextBoolean()
      case SByte => random.nextInt().toByte
      case SShort => random.nextInt().toShort
      case SInt => random.nextInt() >> random.nextInt(32)
      case SLong => random.nextLong() >> random.nextInt(64)
      case SBigInt => CBigInt(new java.math.BigInteger(bytesOf(1 + random.nextInt(32))))
      case SGroupElement => CGroupElement(if (random.nextInt(4) == 0) group.identity else point())
      case SSigmaProp => CSigmaProp(proposition(2))
      case SUnit => ()
      case SAvlTree => sigma.eval.SigmaDsl.avlTree(AvlTreeData(bytesOf(33).toColl, AvlTreeFlags(random.nextInt(8).toByte), random.nextInt(300),
        Some(random.nextInt(300)).filter(_ => random.nextBoolean())))
      case STuple(Seq(a, b)) => (valueOf(a), valueOf(b))
      case tuple: STuple => Colls.fromArray(tuple.items.map(valueOf).toArray[Any])(sigma.AnyType)
      case coll: SCollection[_] =>
        val elemType = Evaluation.stypeToRType(coll.elemType).asInstanceOf[RType[Any]]
        Colls.fromArray(Seq.fill[Any](random.nextInt(4))(valueOf(coll.elemType)).toArray(elemType.classTag))(elemType)
    }
    val canonical = atV6(Seq.fill(300)(typeOf(3)).map(t => ValueSerializer.serialize(Constant[SType](valueOf(t).asInstanceOf[SType#WrappedType], t))))
    val altered = alterations(canonical, random)
    // the deepest type and the deepest SigmaProp a node reads: `Coll` 10 times around `Byte`, and 107 conjectures
    def nested(depth: Int): Array[Byte] = 8.toByte +: (Array.fill(depth)(Array[Byte](0x96.toByte, 1)).flatten :+ 0xd3.toByte)
    val deepest = Seq(Array.fill[Byte](8)(12) ++ Array[Byte](0x1a, 0), nested(107))

    def js(samples: Seq[Array[Byte]]): Seq[Boolean] = runNode(s"""
      import { assertValidSigmaConstantBytes } from "${Paths.get("scripts", "ergo-pq-slhdsa-wallet.mjs").toUri}";
      const isAccepted = (hex) => { try { assertValidSigmaConstantBytes(Uint8Array.from(Buffer.from(hex, "hex")), "sample"); return true; } catch (_) { return false; } };
      console.log(${samples.map(b => "\"" + Base16.encode(b) + "\"").mkString("[", ",", "]")}.map((hex) => isAccepted(hex) ? "1" : "0").join(""));
    """).map(_ == '1')

    /** The wallet leaves out expressions, the types a register can not hold or which need another library, and collections of nothing */
    def isLeftOut(value: EvaluatedValue[_]): Boolean = {
      def leftOut(t: SType): Boolean = t match {
        case tuple: STuple => tuple.items.exists(leftOut)
        case coll: SCollection[_] => isEmptyType(coll.elemType) || leftOut(coll.elemType)
        case other => !(simple.contains(other) || other == SUnit || other == SAvlTree)
      }
      !value.isInstanceOf[Constant[_]] || leftOut(value.tpe.asInstanceOf[SType])
    }
    for (b <- canonical ++ deepest) assert(isKept(b), Base16.encode(b))
    assert(js(canonical ++ deepest).forall(identity))
    assert(!isKept(nested(108)) && !js(Seq(nested(108))).head)
    val verdicts = altered.zip(js(altered))
    for ((b, accepted) <- verdicts) {
      val value = kept(b)
      assert(!accepted || value.isDefined, s"JS accepts a constant which the node does not keep: ${Base16.encode(b)}")
      assert(accepted || value.forall(isLeftOut), s"JS refuses a constant which the node keeps: ${Base16.encode(b)}")
    }
    info(s"[JS CONSTANTS <-> SCALA 6.0.3] ${canonical.length} random and ${altered.length} altered constants | ${verdicts.count(_._2)} altered ones are valid")
  }
}
