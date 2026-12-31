package ergo.quantum

import org.ergoplatform.ErgoBox.{R4, R5, R6, R7, R8, R9, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import scorex.util.encode.Base16
import scorex.util.{ModifierId, bytesToId}
import sigma.Extensions.ArrayOps
import sigma.{Colls, Header, VersionContext}
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, CGroupElement, Digest32Coll}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigma.serialization.SigmaSerializer
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.eval.CPreHeader

import java.nio.file.Paths

/**
  * Multi-command Ergo Zero-Fork Quantum Vault CLI (`sbt run` / `sbt "run <cmd> ..."`):
  *   - `demo` (default): compiles core PQ architectures (mainnet P2S), simulates 'The Day secp256k1 Broke' with
  *     EscapeWatchtower (Hybrid Escape Vault -> Single-Device Hash Vault), runs Fixed 2-of-3 DAO spend, and more!
  *   - `keygen <outDir> <L1-128|L3-192|L5-256> <passphrase> <vaultNftHex>`:
  *     generates an AES-256-GCM encrypted XMSS keystore + public watch-only Vault Descriptor JSON.
  *   - `verify-backup <dir> <passphrase>`:
  *     decrypts keystore and verifies its derived XMSS Merkle root matches the public descriptor.
  *   - `node-parity <nodeBaseUrl>`:
  *     verifies exact byte-for-byte ErgoTree & P2S address parity against a running Ergo v6 node's
  *     `/script/p2sAddress` and `/script/addressToTree` endpoints.
  */
object VaultDemoApp {

  private val CostLimit: Long       = 1_000_000L
  private val TreeDepth: Int        = 10
  private val OneErg: Long          = 1_000_000_000L
  private val DummyTxId: ModifierId = bytesToId(WotsPlus.randomBytes(32, 999L))

  def main(args: Array[String]): Unit = {
    args.headOption.getOrElse("demo").toLowerCase match {
      case "demo"                 => runDemo()
      case "keygen"               => runKeygen(args.drop(1))
      case "verify-backup"        => runVerifyBackup(args.drop(1))
      case "node-parity"          => runNodeParity(args.drop(1))
      case "export-vectors"              => runExportVectors()
      case "export-rule-b-vectors"       => runExportRuleBVectors()
      case "export-slhdsa-spend-vectors" => println(SlhDsaSpendVectors.exportVectorsJson())
      case "export-js-tx-fixture"        => runExportJsTxFixture(args.drop(1))
      case "verify-js-tx"                => runVerifyJsTx(args.drop(1))
      case "verify-js-slhdsa-tx"         =>
        if (args.length < 2) { System.err.println("Usage: verify-js-slhdsa-tx <bundle.json>"); sys.exit(1) }
        SlhDsaSpendVectors.verifyJsBundle(args(1))
      case "print-audit-templates"       => runPrintAuditTemplates()
      case "bench-slhdsa-node"           => runBenchSlhDsaNode(args.drop(1))
      case other =>
        System.err.println(s"Unknown command: $other")
        System.err.println("Usage: sbt \"run [demo | keygen | verify-backup | node-parity | export-vectors | export-rule-b-vectors | export-slhdsa-spend-vectors | export-js-tx-fixture | verify-js-tx | verify-js-slhdsa-tx | print-audit-templates | bench-slhdsa-node [--quick] [--json]]\"")
        sys.exit(1)
    }
  }

  private def readCliPassphrase(argOpt: Option[String]): Array[Char] = {
    argOpt match {
      case Some("-") | None =>
        val envPass = Option(System.getenv("ERGO_PQ_PASSPHRASE")).filter(_.nonEmpty)
        envPass.map(_.toCharArray).getOrElse {
          val console = System.console()
          if (console != null) {
            val pw = console.readPassword("Passphrase: ")
            if (pw == null || pw.isEmpty) throw new IllegalArgumentException("Empty passphrase")
            pw
          } else {
            val line = scala.io.StdIn.readLine()
            if (line == null || line.isEmpty) throw new IllegalArgumentException("Passphrase required via ERGO_PQ_PASSPHRASE or stdin")
            line.toCharArray
          }
        }
      case Some(raw) =>
        System.err.println("WARNING: Passing passphrases via CLI arguments exposes them to process listings; prefer ERGO_PQ_PASSPHRASE env var or '-' for interactive/stdin entry.")
        raw.toCharArray
    }
  }

  private def runKeygen(args: Array[String]): Unit = {
    if (args.length != 3 && args.length != 4) {
      System.err.println("Usage: keygen <outDir> <L1-128|L3-192|L5-256> [<passphrase|->] <vaultNftHex>  (or set ERGO_PQ_PASSPHRASE with 3 args)")
      sys.exit(1)
    }
    val outDir     = Paths.get(args(0))
    val tier       = EncryptedXmssKeystore.parseTier(args(1))
    val (passArg, nftArg) = if (args.length == 4) (Some(args(2)), args(3)) else (None, args(2))
    require(nftArg.matches("[a-fA-F0-9]{64}"), "Expected 32-byte vault NFT ID")
    val vaultNft = Base16.decode(nftArg).get
    val ksPath = outDir.resolve("xmss-keystore.enc.json")
    val descPath = outDir.resolve("vault-descriptor.public.json")
    require(!java.nio.file.Files.exists(ksPath) && !java.nio.file.Files.exists(descPath), "Backup already exists")
    val passphrase = readCliPassphrase(passArg)
    val seed = WotsPlus.secureRandomBytes(32)
    val (env, tree) = try EncryptedXmssKeystore.encryptSeed(seed, tier, TreeDepth, vaultNft, 0.toByte, passphrase)
      finally { java.util.Arrays.fill(seed, 0.toByte); java.util.Arrays.fill(passphrase, 0.toChar) }
    val desc = EncryptedXmssKeystore.hashVaultDescriptor(tier, TreeDepth, vaultNft, tree.root)
    EncryptedXmssKeystore.writeAtomic(ksPath, env.toJson, createOnly = true)
    EncryptedXmssKeystore.writeAtomic(descPath, desc.toJson, createOnly = true)

    println(s"Generated AES-256-GCM encrypted XMSS keystore (${tier.name}, ${1 << TreeDepth} keys):")
    println(s"  Keystore   : $ksPath")
    println(s"  Descriptor : $descPath")
    println(s"  MerkleRoot : ${desc.merkleRootHex}")
    println(s"  Mainnet P2S: ${desc.mainnetP2s}")
    println(s"  Testnet P2S: ${desc.testnetP2s}")
  }

  private def runVerifyBackup(args: Array[String]): Unit = {
    if (args.length < 1 || args.length > 2) {
      System.err.println("Usage: verify-backup <dir> [<passphrase|->]  (or set ERGO_PQ_PASSPHRASE)")
      sys.exit(1)
    }
    val dir  = Paths.get(args(0))
    val ks   = EncryptedXmssKeystore.loadEnvelope(dir.resolve("xmss-keystore.enc.json"))
    val passphrase = readCliPassphrase(args.lift(1))
    val decrypted = try EncryptedXmssKeystore.decryptAndVerify(ks, passphrase)
      finally java.util.Arrays.fill(passphrase, 0.toChar)
    decrypted match {
      case scala.util.Failure(_: javax.crypto.AEADBadTagException) =>
        System.err.println("BACKUP VERIFICATION FAILED: wrong passphrase or corrupted keystore ciphertext (AES-GCM tag mismatch).")
        sys.exit(1)
      case scala.util.Failure(err) =>
        System.err.println(s"BACKUP VERIFICATION FAILED: ${Option(err.getMessage).getOrElse(err.getClass.getSimpleName)}")
        sys.exit(1)
      case scala.util.Success((seed, tree)) =>
        try {
          val expected = EncryptedXmssKeystore.hashVaultDescriptor(tree.tier, tree.depth, tree.vaultNftId, tree.root)
          val actual = java.nio.file.Files.readString(dir.resolve("vault-descriptor.public.json"))
          require(ks.signerSlot == 0 && EncryptedXmssKeystore.strictJson(actual) == EncryptedXmssKeystore.strictJson(expected.toJson),
            "Backup descriptor mismatch")
          println(s"BACKUP VERIFIED OK! Tier=${ks.tierName}, Depth=${ks.treeDepth} (${tree.numLeaves} keys), MerkleRoot=${Base16.encode(tree.root)}")
        } finally java.util.Arrays.fill(seed, 0.toByte)
    }
  }

  private def runNodeParity(args: Array[String]): Unit = {
    val nodeUrl = args.headOption.getOrElse("http://127.0.0.1:9052")
    println(s"Checking Sigma v6 (treeVersion=3) ErgoTree byte parity against Ergo reference node at $nodeUrl ...")
    val sampleNftHex  = Base16.encode(WotsPlus.randomBytes(32, 2026L))
    val sampleHashHex = Base16.encode(WotsPlus.randomBytes(32, 2027L))
    val sampleRootHex = Base16.encode(WotsPlus.randomBytes(32, 2028L))
    val feeHashHex    = Base16.encode(QuantumVaultContracts.CanonicalMinerFeePropHash)
    val outSeedHex    = Base16.encode(WotsPlus.OutputsInitSeed)
    val wotsDomHex    = Base16.encode(WotsPlus.WotsDomainTag)
    val commitDomHex  = Base16.encode(WotsPlus.CommitDomainTag)

    def inlinePreambleWots(extra: String = ""): String =
      s"""{
         |  val vaultNftId            = fromBase16("$sampleNftHex")
         |  val treeDepth             = 10
         |  val maxLeaves             = 1024
         |  val treeLevels            = Coll(0, 1, 2, 3, 4, 5, 6, 7, 8, 9)
         |  val storageRentRefreshAge = 788400
         |  val minerFeePropHash      = fromBase16("$feeHashHex")
         |  val outputsInitSeed       = fromBase16("$outSeedHex")
         |  val wotsDomainTag         = fromBase16("$wotsDomHex")
         |$extra""".stripMargin

    val lockSrc =
      s"""{
         |  val guardNftId = fromBase16("$sampleNftHex")
         |${QuantumVaultContracts.NftGatedTreasuryLockScript.stripPrefix("{")}""".stripMargin

    val depositSrc =
      s"""{
         |  val vaultNftId       = fromBase16("$sampleNftHex")
         |  val vaultScriptHash  = fromBase16("$sampleHashHex")
         |  val expectedRoot     = fromBase16("$sampleRootHex")
         |  val minerFeePropHash = fromBase16("$feeHashHex")
         |${QuantumVaultContracts.VaultDepositBoxScript.stripPrefix("{")}""".stripMargin

    val stubSrc =
      s"""{
         |  val verifierScriptHash = fromBase16("$sampleHashHex")
         |${QuantumVaultContracts.stubHashPinnedVaultScript(7).stripPrefix("{")}""".stripMargin

    val vaultASrc =
      s"""{
         |  val vaultNftId            = fromBase16("$sampleNftHex")
         |  val minDelay              = 10
         |  val revealWindow          = 50
         |  val antiGriefBond         = 10000000000L
         |  val storageRentRefreshAge = 788400
         |  val minerFeePropHash      = fromBase16("$feeHashHex")
         |  val outputsInitSeed       = fromBase16("$outSeedHex")
         |  val commitDomainTag       = fromBase16("$commitDomHex")
         |${QuantumVaultContracts.CommitRevealVaultScript.stripPrefix("{")}""".stripMargin

    val chStateTagHex = Base16.encode(WotsPlus.ChannelStateTag)
    val contracts: Seq[(String, String)] = Seq(
      "NftGatedTreasuryLock"     -> lockSrc,
      "VaultDepositBox"          -> depositSrc,
      "StubHashPinnedVault"      -> stubSrc,
      "Commit-Reveal Vault"      -> vaultASrc,
      "Single-Device Hash (L1)"  -> (inlinePreambleWots() + QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L1_128).stripPrefix("{")),
      "Single-Device Hash (L3)"  -> (inlinePreambleWots() + QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L3_192).stripPrefix("{")),
      "Single-Device Hash (L5)"  -> (inlinePreambleWots() + QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L5_256).stripPrefix("{")),
      "Hybrid Escape Vault (L5)" -> (inlinePreambleWots("  val timelockDelay = 720\n") + QuantumVaultContracts.hybridTimelockVetoVaultScript(WotsPlus.L5_256).stripPrefix("{")),
      "Fixed 2-of-3 DAO (L1)"    -> (inlinePreambleWots() + QuantumVaultContracts.thresholdDaoVaultScript(WotsPlus.L1_128).stripPrefix("{")),
      "3-of-5 Bridge Guard (L1)" -> (inlinePreambleWots() + QuantumVaultContracts.bridgeGuardQuorum3of5Script(WotsPlus.L1_128).stripPrefix("{")),
      "Multi-Device Hash (L1)"   -> (inlinePreambleWots() + QuantumVaultContracts.avlNullifierWotsVaultScript(WotsPlus.L1_128).stripPrefix("{")),
      "Atomic Swap Escrow (L1)"  -> (s"""{\n  val outputsInitSeed = fromBase16("$outSeedHex")\n  val wotsDomainTag = fromBase16("$wotsDomHex")\n""" + QuantumVaultContracts.pqHtlcSwapScript(WotsPlus.L1_128).stripPrefix("{")),
      "Dynamic Unlimited DAO L1" -> (inlinePreambleWots() + QuantumVaultContracts.dynamicAvlDaoVaultScript(WotsPlus.L1_128).stripPrefix("{")),
      "Dynamic Unlimited DAO L5" -> (inlinePreambleWots() + QuantumVaultContracts.dynamicAvlDaoVaultScript(WotsPlus.L5_256).stripPrefix("{")),
      "Eltoo Payment Channel L1" -> (inlinePreambleWots(s"""  val contestPeriod = 144\n  val channelStateTag = fromBase16("$chStateTagHex")\n""") + QuantumVaultContracts.pqEltooChannelScript(WotsPlus.L1_128).stripPrefix("{")),
      "Eltoo Payment Channel L5" -> (inlinePreambleWots(s"""  val contestPeriod = 144\n  val channelStateTag = fromBase16("$chStateTagHex")\n""") + QuantumVaultContracts.pqEltooChannelScript(WotsPlus.L5_256).stripPrefix("{")),
      "Inheritance Vault (L1)"   -> (inlinePreambleWots(s"""  val heirClaimTag = fromBase16("${Base16.encode(WotsPlus.HeirClaimTag)}")""" + "\n  val inactivityTimeout = 262800\n  val gracePeriod = 21600\n") + QuantumVaultContracts.pqInheritanceVaultScript(WotsPlus.L1_128).stripPrefix("{")),
      "Inheritance Vault (L5)"   -> (inlinePreambleWots(s"""  val heirClaimTag = fromBase16("${Base16.encode(WotsPlus.HeirClaimTag)}")""" + "\n  val inactivityTimeout = 262800\n  val gracePeriod = 21600\n") + QuantumVaultContracts.pqInheritanceVaultScript(WotsPlus.L5_256).stripPrefix("{"))
    )

    contracts.foreach { case (label, src) =>
      val (localTree, localBytes) = QuantumVaultContracts.compileV6(src)
      val localAddr               = QuantumVaultContracts.p2sAddress(localTree, mainnet = false)
      val res = NodeRestSerializer.verifyNodeP2sParity(nodeUrl, src, Base16.encode(localBytes), localAddr, treeVersion = 3).get
      println(f"  [$label%-23s] exactByteMatch=${res.exactByteMatch}%-5s | bytes=${localBytes.length}%4d | testnetP2S=${res.nodeP2sAddress.take(24)}...")
      require(
        res.exactByteMatch,
        s"Parity mismatch for $label!\nlocal=${res.localErgoTreeHex}\nnode =${res.nodeErgoTreeHex}"
      )
    }
    println(s"ALL ${contracts.size}/${contracts.size} CONTRACTS VERIFIED 100% BYTE-FOR-BYTE AGAINST OFFICIAL ERGO v6 REFERENCE NODE!")
  }

  /**
    * Print canonical RFC 7693 Blake2b-256 + WOTS+ / XMSS test vectors as JSON
    * for bit-for-bit cross-language verification of the browser JS engine in `docs/index.html`.
    */
  private def runExportVectors(): Unit = {
    import scorex.crypto.hash.Blake2b256
    val emptyHash = Base16.encode(Blake2b256.hash(Array.emptyByteArray))
    val abcHash   = Base16.encode(Blake2b256.hash("abc".getBytes("UTF-8")))
    val longStr   = ("ergo-quantum-vault-v3-blake2b256-parity-" * 5) // 200 bytes (> 128-byte block!)
    val longHash  = Base16.encode(Blake2b256.hash(longStr.getBytes("UTF-8")))

    val masterSeed = WotsPlus.randomBytes(32, 314159L)
    val vaultNft   = WotsPlus.randomBytes(32, 271828L)
    val outsDigest = Blake2b256.hash("Pay 50 ERG -> Alice (leaf #0)".getBytes("UTF-8"))
    val depth      = 4 // 16 leaves (fast deterministic browser parity tree)
    val treeL1     = WotsPlus.buildXmssTree(WotsPlus.L1_128, depth, masterSeed, vaultNft, 0.toByte)
    val sigL1      = treeL1.signOutputs(3, outsDigest)
    val treeL5     = WotsPlus.buildXmssTree(WotsPlus.L5_256, depth, masterSeed, vaultNft, 0.toByte)
    val sigL5      = treeL5.signOutputs(7, outsDigest)

    val json =
      s"""{
         |  "blake2b_empty": "$emptyHash",
         |  "blake2b_abc": "$abcHash",
         |  "blake2b_long_input": "$longStr",
         |  "blake2b_long": "$longHash",
         |  "masterSeedHex": "${Base16.encode(masterSeed)}",
         |  "vaultNftHex": "${Base16.encode(vaultNft)}",
         |  "outsDigestHex": "${Base16.encode(outsDigest)}",
         |  "depth": $depth,
         |  "l1_rootHex": "${Base16.encode(treeL1.root)}",
         |  "l1_leaf3_randHex": "${Base16.encode(sigL1.randomizerR)}",
         |  "l1_leaf3_sigHex": "${Base16.encode(sigL1.sigFlat)}",
         |  "l1_leaf3_pathHex": "${Base16.encode(sigL1.authPathFlat)}",
         |  "l5_rootHex": "${Base16.encode(treeL5.root)}",
         |  "l5_leaf7_randHex": "${Base16.encode(sigL5.randomizerR)}",
         |  "l5_leaf7_sigHex": "${Base16.encode(sigL5.sigFlat)}",
         |  "l5_leaf7_pathHex": "${Base16.encode(sigL5.authPathFlat)}"
         |}""".stripMargin
    println(json)
  }

  /**
    * Run the standalone ARM64 / non-SHA-NI community node calibration benchmark for Layer 2
    * native FIPS 205 SLH-DSA-SHA2-128s (`ErgoTree v4`, opcode `0xBA`).
    */
  private def runBenchSlhDsaNode(args: Array[String]): Unit = {
    val argSet = args.map(_.toLowerCase(java.util.Locale.ROOT)).toSet
    if (argSet.contains("--export-sig-b64")) {
      val kp  = SlhDsaNodeBenchmark.deriveRuleBKeyPair()
      val msg = SlhDsaNodeBenchmark.deterministicFixtureMsg()
      val sig = NativePqBenchmarks.SlhDsaSha2_128s.signDeterministic(kp, msg)
      val b64 = java.util.Base64.getEncoder.encodeToString(sig)
      b64.grouped(76).foreach(println)
      return
    }
    val quick = argSet.contains("--quick")
    val asJson = argSet.contains("--json")
    val res = SlhDsaNodeBenchmark.run(quick = quick)
    if (asJson) println(SlhDsaNodeBenchmark.formatJsonReport(res))
    else print(SlhDsaNodeBenchmark.formatDiscourseReport(res))
  }

  /**
    * Export canonical machine-readable Rule B (`ergo-pq/v1`, #5385) key derivation & descriptor
    * test vectors as pure-ASCII JSON for multi-language wallet verification (Scala, JS, Rust, Python).
    */
  private def runExportRuleBVectors(): Unit = {
    println(buildRuleBVectorsJson())
  }

  private[quantum] def buildRuleBVectorsJson(): String = {
    val mnemonic = SlhDsaNodeBenchmark.RuleBMnemonic

    // Set 1: standard BIP39 test vector (empty passphrase)
    val seedEmpty = RuleBKeyDerivation.bip39Seed(mnemonic, "")
    val rootEmpty = RuleBKeyDerivation.deriveRoot(seedEmpty)
    val node429   = RuleBKeyDerivation.deriveHardenedChild(rootEmpty, RuleBKeyDerivation.ErgoCoinType)
    val nodeAcc0  = RuleBKeyDerivation.deriveHardenedChild(node429, 0)
    val s1Leaf0   = RuleBKeyDerivation.deriveLeaf(seedEmpty, account = 0, scheme = 1, use = 0, index = 0)
    val s1PkSeed0 = RuleBKeyDerivation.deriveLeaf(seedEmpty, account = 0, scheme = 1, use = 1, index = 0)
    val s1Commit0 = RuleBKeyDerivation.referenceSlot1VaultCommitment(seedEmpty, account = 0, vaultIdx = 0)
    val s2Leaf0   = RuleBKeyDerivation.deriveLeaf(seedEmpty, account = 0, scheme = 2, use = 0, index = 0)
    val s2Seed48  = RuleBKeyDerivation.expand(s2Leaf0, "slh-dsa-sha2-128s", 48)
    val s2Pk      = NativePqBenchmarks.SlhDsaSha2_128s.keygenFromSeed48(s2Seed48).pkBytes
    val s2Acc1    = RuleBKeyDerivation.deriveLeaf(seedEmpty, account = 1, scheme = 2, use = 0, index = 0)
    val s2Acc1Exp = RuleBKeyDerivation.expand(s2Acc1, "slh-dsa-sha2-128s", 48)
    val s3PkSeed  = RuleBKeyDerivation.deriveLeaf(seedEmpty, account = 0, scheme = 3, use = 1, index = 0)
    val s3Leaves  = (0 until 8).map(i => Base16.encode(RuleBKeyDerivation.deriveLeaf(seedEmpty, account = 0, scheme = 3, use = 0, index = i)))
    val s3Root    = RuleBKeyDerivation.referenceSlot3ScheduleRoot(seedEmpty, account = 0)
    val s100V0    = RuleBKeyDerivation.deriveQuantumVaultSeed(seedEmpty, account = 0, vaultIndex = 0)
    val s100V1    = RuleBKeyDerivation.deriveQuantumVaultSeed(seedEmpty, account = 0, vaultIndex = 1)

    // Set 2: BIP39 standard "TREZOR" passphrase
    val seedTrezor = RuleBKeyDerivation.bip39Seed(mnemonic, "TREZOR")
    val rootTrezor = RuleBKeyDerivation.deriveRoot(seedTrezor)
    val trezorS2   = RuleBKeyDerivation.deriveLeaf(seedTrezor, account = 0, scheme = 2, use = 0, index = 0)
    val trezorS2E  = RuleBKeyDerivation.expand(trezorS2, "slh-dsa-sha2-128s", 48)

    // Set 3: Unicode NFKD passphrase normalization check (NFC U+00E9 == NFD 'e' + U+0301)
    val passNfc  = new String(Array('c', 'a', 'f', 0x00e9.toChar))
    val passNfd  = new String(Array('c', 'a', 'f', 'e', 0x0301.toChar))
    val seedNfc  = RuleBKeyDerivation.bip39Seed(mnemonic, passNfc)
    val seedNfd  = RuleBKeyDerivation.bip39Seed(mnemonic, passNfd)
    require(java.util.Arrays.equals(seedNfc, seedNfd), "BIP39 NFKD normalization mismatch")
    val rootNfkd = RuleBKeyDerivation.deriveRoot(seedNfc)
    val nfkdS2   = RuleBKeyDerivation.deriveLeaf(seedNfc, account = 0, scheme = 2, use = 0, index = 0)
    val bs       = "\\"

    val sampleStubAstHex  = "10010400d17300"
    val sampleStubHashHex = Base16.encode(scorex.crypto.hash.Blake2b256.hash(Base16.decode(sampleStubAstHex).get))

    val s3LeavesJson = s3Leaves.map(h => s"""        "$h"""").mkString(",\n")
    s"""{
       |  "specVersion": "ergo-pq/v1",
       |  "descriptorFormat": "ergo-pq-descriptor/v1",
       |  "domainKeyAscii": "ergo-pq/v1",
       |  "coinType": 429,
       |  "vectorSets": [
       |    {
       |      "id": "bip39-abandon-empty",
       |      "mnemonic": "$mnemonic",
       |      "passphrase": "",
       |      "bip39SeedHex": "${Base16.encode(seedEmpty)}",
       |      "rootKeyHex": "${Base16.encode(rootEmpty.key)}",
       |      "rootChainCodeHex": "${Base16.encode(rootEmpty.chainCode)}",
       |      "path429KeyHex": "${Base16.encode(node429.key)}",
       |      "path429ChainCodeHex": "${Base16.encode(node429.chainCode)}",
       |      "path429Account0KeyHex": "${Base16.encode(nodeAcc0.key)}",
       |      "path429Account0ChainCodeHex": "${Base16.encode(nodeAcc0.chainCode)}",
       |      "scheme1": {
       |        "leaf_0_1_0_0_hex": "${Base16.encode(s1Leaf0)}",
       |        "leaf_0_1_1_0_hex": "${Base16.encode(s1PkSeed0)}",
       |        "vault0CommitmentHex": "${Base16.encode(s1Commit0)}"
       |      },
       |      "scheme2": {
       |        "leaf_0_2_0_0_hex": "${Base16.encode(s2Leaf0)}",
       |        "expandLabel": "slh-dsa-sha2-128s",
       |        "expand48Hex": "${Base16.encode(s2Seed48)}",
       |        "slhDsaSha2_128sPkHex": "${Base16.encode(s2Pk)}",
       |        "leaf_1_2_0_0_hex": "${Base16.encode(s2Acc1)}",
       |        "account1Expand48Hex": "${Base16.encode(s2Acc1Exp)}"
       |      },
       |      "scheme3": {
       |        "pkSeed_0_3_1_0_hex": "${Base16.encode(s3PkSeed)}",
       |        "leaves_0_3_0_0_to_7_hex": [
       |$s3LeavesJson
       |        ],
       |        "scheduleRootHex": "${Base16.encode(s3Root)}"
       |      },
       |      "scheme100Provisional": {
       |        "vault0SeedHex": "${Base16.encode(s100V0)}",
       |        "vault1SeedHex": "${Base16.encode(s100V1)}"
       |      }
       |    },
       |    {
       |      "id": "bip39-abandon-trezor",
       |      "mnemonic": "$mnemonic",
       |      "passphrase": "TREZOR",
       |      "bip39SeedHex": "${Base16.encode(seedTrezor)}",
       |      "rootKeyHex": "${Base16.encode(rootTrezor.key)}",
       |      "rootChainCodeHex": "${Base16.encode(rootTrezor.chainCode)}",
       |      "leaf_0_2_0_0_hex": "${Base16.encode(trezorS2)}",
       |      "expand48Hex": "${Base16.encode(trezorS2E)}"
       |    },
       |    {
       |      "id": "bip39-abandon-nfkd-passphrase",
       |      "mnemonic": "$mnemonic",
       |      "passphraseNfc": "caf${bs}u00e9",
       |      "passphraseNfd": "cafe${bs}u0301",
       |      "bip39SeedHex": "${Base16.encode(seedNfc)}",
       |      "rootKeyHex": "${Base16.encode(rootNfkd.key)}",
       |      "rootChainCodeHex": "${Base16.encode(rootNfkd.chainCode)}",
       |      "leaf_0_2_0_0_hex": "${Base16.encode(nfkdS2)}"
       |    }
       |  ],
       |  "descriptorSchemaNote": "Schema/syntax-only test cases (placeholder expectedErgoTreeHashHex values). Production wallet import MUST independently derive and authenticate expectedErgoTreeHashHex and reconstruct stub ErgoTree per Section 5.",
       |  "descriptorSchemaCases": [
       |    {
       |      "id": "valid-scheme-2-stateless-slhdsa",
       |      "expectedSchemaValid": true,
       |      "descriptor": {
       |        "format": "ergo-pq-descriptor/v1",
       |        "ruleVersion": "ergo-pq/v1",
       |        "network": "mainnet",
       |        "schemeId": 2,
       |        "account": 0,
       |        "index": 0,
       |        "stateful": false,
       |        "vaultNftId": null,
       |        "expectedMerkleRootHex": null,
       |        "expectedCommitmentHex": null,
       |        "expectedPublicKeyHex": "${Base16.encode(s2Pk)}",
       |        "expectedErgoTreeHashHex": "0000000000000000000000000000000000000000000000000000000000000002",
       |        "isStubWrapped": false,
       |        "verifierVarId": null,
       |        "verifierAstBytesHex": null,
       |        "verifierAstHashHex": null,
       |        "highWaterLeafIndex": null
       |      }
       |    },
       |    {
       |      "id": "valid-scheme-1-wots-flag-vault",
       |      "expectedSchemaValid": true,
       |      "descriptor": {
       |        "format": "ergo-pq-descriptor/v1",
       |        "ruleVersion": "ergo-pq/v1",
       |        "network": "mainnet",
       |        "schemeId": 1,
       |        "schemeParams": {
       |          "flagNftId": "1111111111111111111111111111111111111111111111111111111111111111",
       |          "backstopHeight": 2500000
       |        },
       |        "account": 0,
       |        "index": 0,
       |        "stateful": true,
       |        "vaultNftId": null,
       |        "expectedMerkleRootHex": null,
       |        "expectedCommitmentHex": "${Base16.encode(s1Commit0)}",
       |        "expectedPublicKeyHex": null,
       |        "expectedErgoTreeHashHex": "0000000000000000000000000000000000000000000000000000000000000001",
       |        "isStubWrapped": false,
       |        "verifierVarId": null,
       |        "verifierAstBytesHex": null,
       |        "verifierAstHashHex": null,
       |        "highWaterLeafIndex": 0
       |      }
       |    },
       |    {
       |      "id": "valid-scheme-100-stub-wrapped",
       |      "expectedSchemaValid": true,
       |      "descriptor": {
       |        "format": "ergo-pq-descriptor/v1",
       |        "ruleVersion": "ergo-pq/v1",
       |        "network": "mainnet",
       |        "schemeId": 100,
       |        "schemeParams": {
       |          "vaultType": "single-device-hash",
       |          "tier": "L5-256",
       |          "treeDepth": 10
       |        },
       |        "account": 0,
       |        "index": 0,
       |        "stateful": true,
       |        "vaultNftId": "2222222222222222222222222222222222222222222222222222222222222222",
       |        "expectedMerkleRootHex": "3333333333333333333333333333333333333333333333333333333333333333",
       |        "expectedCommitmentHex": null,
       |        "expectedPublicKeyHex": null,
       |        "expectedErgoTreeHashHex": "0000000000000000000000000000000000000000000000000000000000000003",
       |        "isStubWrapped": true,
       |        "verifierVarId": 7,
       |        "verifierAstBytesHex": "$sampleStubAstHex",
       |        "verifierAstHashHex": "$sampleStubHashHex",
       |        "highWaterLeafIndex": 0
       |      }
       |    },
       |    {
       |      "id": "invalid-scheme-2-stateful-true",
       |      "expectedSchemaValid": false,
       |      "reason": "Scheme 2 (SLH-DSA) must have stateful=false and vaultNftId=null",
       |      "descriptor": {
       |        "format": "ergo-pq-descriptor/v1",
       |        "ruleVersion": "ergo-pq/v1",
       |        "network": "mainnet",
       |        "schemeId": 2,
       |        "account": 0,
       |        "index": 0,
       |        "stateful": true,
       |        "vaultNftId": null,
       |        "expectedMerkleRootHex": null,
       |        "expectedCommitmentHex": null,
       |        "expectedPublicKeyHex": "${Base16.encode(s2Pk)}",
       |        "expectedErgoTreeHashHex": "0000000000000000000000000000000000000000000000000000000000000002",
       |        "isStubWrapped": false,
       |        "verifierVarId": null,
       |        "verifierAstBytesHex": null,
       |        "verifierAstHashHex": null,
       |        "highWaterLeafIndex": 0
       |      }
       |    },
       |    {
       |      "id": "invalid-mutual-exclusion-conflict",
       |      "expectedSchemaValid": false,
       |      "reason": "Key-material fields (expectedPublicKeyHex vs expectedCommitmentHex) are mutually exclusive",
       |      "descriptor": {
       |        "format": "ergo-pq-descriptor/v1",
       |        "ruleVersion": "ergo-pq/v1",
       |        "network": "mainnet",
       |        "schemeId": 2,
       |        "account": 0,
       |        "index": 0,
       |        "stateful": false,
       |        "vaultNftId": null,
       |        "expectedMerkleRootHex": null,
       |        "expectedCommitmentHex": "${Base16.encode(s1Commit0)}",
       |        "expectedPublicKeyHex": "${Base16.encode(s2Pk)}",
       |        "expectedErgoTreeHashHex": "0000000000000000000000000000000000000000000000000000000000000002",
       |        "isStubWrapped": false,
       |        "verifierVarId": null,
       |        "verifierAstBytesHex": null,
       |        "verifierAstHashHex": null,
       |        "highWaterLeafIndex": null
       |      }
       |    },
       |    {
       |      "id": "invalid-scheme-100-missing-scheme-params",
       |      "expectedSchemaValid": false,
       |      "reason": "Experimental schemeId 100..255 requires schemeParams",
       |      "descriptor": {
       |        "format": "ergo-pq-descriptor/v1",
       |        "ruleVersion": "ergo-pq/v1",
       |        "network": "mainnet",
       |        "schemeId": 100,
       |        "account": 0,
       |        "index": 0,
       |        "stateful": true,
       |        "vaultNftId": "2222222222222222222222222222222222222222222222222222222222222222",
       |        "expectedMerkleRootHex": "3333333333333333333333333333333333333333333333333333333333333333",
       |        "expectedCommitmentHex": null,
       |        "expectedPublicKeyHex": null,
       |        "expectedErgoTreeHashHex": "0000000000000000000000000000000000000000000000000000000000000003",
       |        "isStubWrapped": false,
       |        "verifierVarId": null,
       |        "verifierAstBytesHex": null,
       |        "verifierAstHashHex": null,
       |        "highWaterLeafIndex": 0
       |      }
       |    },
       |    {
       |      "id": "invalid-reserved-scheme-id",
       |      "expectedSchemaValid": false,
       |      "reason": "Reserved unassigned schemeId 4..99 must be rejected",
       |      "descriptor": {
       |        "format": "ergo-pq-descriptor/v1",
       |        "ruleVersion": "ergo-pq/v1",
       |        "network": "mainnet",
       |        "schemeId": 50,
       |        "account": 0,
       |        "index": 0,
       |        "stateful": false,
       |        "vaultNftId": null,
       |        "expectedMerkleRootHex": null,
       |        "expectedCommitmentHex": null,
       |        "expectedPublicKeyHex": "${Base16.encode(s2Pk)}",
       |        "expectedErgoTreeHashHex": "0000000000000000000000000000000000000000000000000000000000000002",
       |        "isStubWrapped": false,
       |        "verifierVarId": null,
       |        "verifierAstBytesHex": null,
       |        "verifierAstHashHex": null,
       |        "highWaterLeafIndex": null
       |      }
       |    },
       |    {
       |      "id": "invalid-account-exceeds-hardened-range",
       |      "expectedSchemaValid": false,
       |      "reason": "Account and index must be strictly < 2^31 (0x80000000)",
       |      "descriptor": {
       |        "format": "ergo-pq-descriptor/v1",
       |        "ruleVersion": "ergo-pq/v1",
       |        "network": "mainnet",
       |        "schemeId": 2,
       |        "account": 2147483648,
       |        "index": 0,
       |        "stateful": false,
       |        "vaultNftId": null,
       |        "expectedMerkleRootHex": null,
       |        "expectedCommitmentHex": null,
       |        "expectedPublicKeyHex": "${Base16.encode(s2Pk)}",
       |        "expectedErgoTreeHashHex": "0000000000000000000000000000000000000000000000000000000000000002",
       |        "isStubWrapped": false,
       |        "verifierVarId": null,
       |        "verifierAstBytesHex": null,
       |        "verifierAstHashHex": null,
       |        "highWaterLeafIndex": null
       |      }
       |    },
       |    {
       |      "id": "invalid-scheme-100-tier-root-width-mismatch",
       |      "expectedSchemaValid": false,
       |      "reason": "Scheme 100 L5-256 requires a 64-hex (32-byte) Merkle root, not 32-hex",
       |      "descriptor": {
       |        "format": "ergo-pq-descriptor/v1",
       |        "ruleVersion": "ergo-pq/v1",
       |        "network": "mainnet",
       |        "schemeId": 100,
       |        "schemeParams": {
       |          "vaultType": "single-device-hash",
       |          "tier": "L5-256",
       |          "treeDepth": 10
       |        },
       |        "account": 0,
       |        "index": 0,
       |        "stateful": true,
       |        "vaultNftId": "2222222222222222222222222222222222222222222222222222222222222222",
       |        "expectedMerkleRootHex": "33333333333333333333333333333333",
       |        "expectedCommitmentHex": null,
       |        "expectedPublicKeyHex": null,
       |        "expectedErgoTreeHashHex": "0000000000000000000000000000000000000000000000000000000000000003",
       |        "isStubWrapped": false,
       |        "verifierVarId": null,
       |        "verifierAstBytesHex": null,
       |        "verifierAstHashHex": null,
       |        "highWaterLeafIndex": 0
       |      }
       |    },
       |    {
       |      "id": "invalid-stub-malformed-ast-hex",
       |      "expectedSchemaValid": false,
       |      "reason": "Non-hex verifierAstBytesHex must fail closed instead of decoding as zero bytes",
       |      "descriptor": {
       |        "format": "ergo-pq-descriptor/v1",
       |        "ruleVersion": "ergo-pq/v1",
       |        "network": "mainnet",
       |        "schemeId": 100,
       |        "schemeParams": {
       |          "vaultType": "single-device-hash",
       |          "tier": "L5-256",
       |          "treeDepth": 10
       |        },
       |        "account": 0,
       |        "index": 0,
       |        "stateful": true,
       |        "vaultNftId": "2222222222222222222222222222222222222222222222222222222222222222",
       |        "expectedMerkleRootHex": "3333333333333333333333333333333333333333333333333333333333333333",
       |        "expectedCommitmentHex": null,
       |        "expectedPublicKeyHex": null,
       |        "expectedErgoTreeHashHex": "0000000000000000000000000000000000000000000000000000000000000003",
       |        "isStubWrapped": true,
       |        "verifierVarId": 7,
       |        "verifierAstBytesHex": "zz",
       |        "verifierAstHashHex": "03170a2e7597b7b7e3d84c05391d139a62b157e78786d8c082f29dcf4c111314",
       |        "highWaterLeafIndex": 0
       |      }
       |    },
       |    {
       |      "id": "invalid-stub-odd-ast-hex",
       |      "expectedSchemaValid": false,
       |      "reason": "Odd-length verifierAstBytesHex must return ok=false rather than throwing",
       |      "descriptor": {
       |        "format": "ergo-pq-descriptor/v1",
       |        "ruleVersion": "ergo-pq/v1",
       |        "network": "mainnet",
       |        "schemeId": 100,
       |        "schemeParams": {
       |          "vaultType": "single-device-hash",
       |          "tier": "L5-256",
       |          "treeDepth": 10
       |        },
       |        "account": 0,
       |        "index": 0,
       |        "stateful": true,
       |        "vaultNftId": "2222222222222222222222222222222222222222222222222222222222222222",
       |        "expectedMerkleRootHex": "3333333333333333333333333333333333333333333333333333333333333333",
       |        "expectedCommitmentHex": null,
       |        "expectedPublicKeyHex": null,
       |        "expectedErgoTreeHashHex": "0000000000000000000000000000000000000000000000000000000000000003",
       |        "isStubWrapped": true,
       |        "verifierVarId": 7,
       |        "verifierAstBytesHex": "10a",
       |        "verifierAstHashHex": "$sampleStubHashHex",
       |        "highWaterLeafIndex": 0
       |      }
       |    },
       |    {
       |      "id": "invalid-stub-discriminator-non-boolean",
       |      "expectedSchemaValid": false,
       |      "reason": "String-typed isStubWrapped must be rejected rather than falling through to non-stub branch",
       |      "descriptor": {
       |        "format": "ergo-pq-descriptor/v1",
       |        "ruleVersion": "ergo-pq/v1",
       |        "network": "mainnet",
       |        "schemeId": 2,
       |        "account": 0,
       |        "index": 0,
       |        "stateful": false,
       |        "vaultNftId": null,
       |        "expectedMerkleRootHex": null,
       |        "expectedCommitmentHex": null,
       |        "expectedPublicKeyHex": "${Base16.encode(s2Pk)}",
       |        "expectedErgoTreeHashHex": "0000000000000000000000000000000000000000000000000000000000000002",
       |        "isStubWrapped": "true",
       |        "verifierVarId": null,
       |        "verifierAstBytesHex": null,
       |        "verifierAstHashHex": null,
       |        "highWaterLeafIndex": null
       |      }
       |    },
       |    {
       |      "id": "invalid-scheme-100-tier-non-string",
       |      "expectedSchemaValid": false,
       |      "reason": "Array-typed schemeParams.tier must be rejected rather than coerced via JS property lookup",
       |      "descriptor": {
       |        "format": "ergo-pq-descriptor/v1",
       |        "ruleVersion": "ergo-pq/v1",
       |        "network": "mainnet",
       |        "schemeId": 100,
       |        "schemeParams": {
       |          "vaultType": "single-device-hash",
       |          "tier": ["L5-256"],
       |          "treeDepth": 10
       |        },
       |        "account": 0,
       |        "index": 0,
       |        "stateful": true,
       |        "vaultNftId": "2222222222222222222222222222222222222222222222222222222222222222",
       |        "expectedMerkleRootHex": "3333333333333333333333333333333333333333333333333333333333333333",
       |        "expectedCommitmentHex": null,
       |        "expectedPublicKeyHex": null,
       |        "expectedErgoTreeHashHex": "0000000000000000000000000000000000000000000000000000000000000003",
       |        "isStubWrapped": false,
       |        "verifierVarId": null,
       |        "verifierAstBytesHex": null,
       |        "verifierAstHashHex": null,
       |        "highWaterLeafIndex": 0
       |      }
       |    }
       |  ]
       |}""".stripMargin
  }

  /**
    * Export a Single-Device Hash Vault UTXO fixture JSON so the pure-JS browser SDK (`docs/ergo-pq-tx-sdk.js`)
    * can construct and sign a complete Ergo Node v6 transaction without touching Scala/JVM.
    */
  private def runExportJsTxFixture(args: Array[String]): Unit = {
    val tierName   = args.headOption.getOrElse("L5-256")
    val tier       = EncryptedXmssKeystore.parseTier(tierName)
    val depth      = 4 // 16-leaf tree for instant cross-language CI verification
    val masterSeed = WotsPlus.randomBytes(32, 424242L + tier.hashLen)
    val vaultNft   = WotsPlus.randomBytes(32, 999999L + tier.hashLen)
    val (vaultTree, vaultTreeBytes) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.statefulWotsVaultScript(tier),
      QuantumVaultContracts.wotsEnv(vaultNft, depth)
    )
    val xmss = WotsPlus.buildXmssTree(tier, depth, masterSeed, vaultNft, 0.toByte)
    val nftTok: (TokenId, Long) = (Digest32Coll @@ vaultNft.toColl, 1L)
    val h0 = 1_900_000
    val inBox = new ErgoBox(
      100L * OneErg,
      vaultTree,
      Colls.fromItems(nftTok),
      Map(R4 -> IntConstant(0), R5 -> ByteArrayConstant(xmss.root)),
      DummyTxId,
      0.toShort,
      h0
    )
    val recipTree = ErgoTree.fromProposition(
      ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
      DLogProverInput.random().publicImage
    )
    val json =
      s"""{
         |  "tierName": "${tier.name}",
         |  "treeDepth": $depth,
         |  "masterSeedHex": "${Base16.encode(masterSeed)}",
         |  "vaultNftHex": "${Base16.encode(vaultNft)}",
         |  "merkleRootHex": "${Base16.encode(xmss.root)}",
         |  "vaultErgoTreeHex": "${Base16.encode(vaultTreeBytes)}",
         |  "recipientErgoTreeHex": "${Base16.encode(recipTree.bytes)}",
         |  "inputBoxIdHex": "${Base16.encode(inBox.id)}",
         |  "inputValue": ${inBox.value},
         |  "inputCreationHeight": $h0,
         |  "leafIndex": 0,
         |  "sendAmount": ${25L * OneErg},
         |  "feeAmount": 0,
         |  "height": ${h0 + 1}
         |}""".stripMargin
    println(json)
  }

  /**
    * Parse an Ergo Node v6 Signed Transaction JSON built ENTIRELY by pure-JS `docs/ergo-pq-tx-sdk.js`
    * and execute Ergo's real Scala `SigmaPropVerifier` (`sigma-state 6.0.3`, `treeVersion = 3`) on it!
    */
  private def runVerifyJsTx(args: Array[String]): Unit = {
    import java.nio.file.Files
    import sigma.serialization.{ErgoTreeSerializer, ValueSerializer}
    if (args.length < 2) {
      System.err.println("Usage: verify-js-tx <fixture.json> <js-signed-tx.json>")
      sys.exit(1)
    }
    val fixJson = Files.readString(Paths.get(args(0)))
    val txJson  = Files.readString(Paths.get(args(1)))

    def strField(src: String, key: String): String =
      s""""$key"\\s*:\\s*"([^"]*)"""".r.findFirstMatchIn(src).map(_.group(1)).getOrElse(throw new RuntimeException(s"Missing $key"))
    def numField(src: String, key: String): Long =
      s""""$key"\\s*:\\s*([0-9]+)""".r.findFirstMatchIn(src).map(_.group(1).toLong).getOrElse(throw new RuntimeException(s"Missing $key"))

    val vaultNft   = Base16.decode(strField(fixJson, "vaultNftHex")).get
    val merkleRoot = Base16.decode(strField(fixJson, "merkleRootHex")).get
    val vaultTree  = ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(Base16.decode(strField(fixJson, "vaultErgoTreeHex")).get)
    val inValue    = numField(fixJson, "inputValue")
    val leafIndex  = numField(fixJson, "leafIndex").toInt
    val height     = numField(fixJson, "height").toInt
    val nftTok: (TokenId, Long) = (Digest32Coll @@ vaultNft.toColl, 1L)

    val inputBox = new ErgoBox(
      inValue,
      vaultTree,
      Colls.fromItems(nftTok),
      Map(R4 -> IntConstant(leafIndex), R5 -> ByteArrayConstant(merkleRoot)),
      DummyTxId,
      0.toShort,
      height - 1
    )

    // Parse JS-serialized ContextExtension values ("0", "1", "2") via real Sigma ValueSerializer
    val extBlock = """"extension"\s*:\s*\{([^}]*)\}""".r.findFirstMatchIn(txJson).map(_.group(1)).getOrElse(throw new RuntimeException("Missing extension"))
    val extPairs = """"(\d+)"\s*:\s*"([0-9a-fA-F]+)"""".r.findAllMatchIn(extBlock).map { m =>
      val k = m.group(1).toInt.toByte
      val v = VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
        ValueSerializer.deserialize(Base16.decode(m.group(2)).get).asInstanceOf[EvaluatedValue[SType]]
      }
      k -> v
    }.toMap
    val jsExt = ContextExtension(extPairs)

    // Parse JS-serialized outputs array via real ErgoTreeSerializer & ValueSerializer
    val outSection = txJson.substring(txJson.indexOf("\"outputs\""))
    val outRegex = """"value"\s*:\s*(\d+)\s*,\s*"ergoTree"\s*:\s*"([0-9a-fA-F]+)"\s*,\s*"creationHeight"\s*:\s*(\d+)\s*,\s*"assets"\s*:\s*\[([^\]]*)\]\s*,\s*"additionalRegisters"\s*:\s*\{([^}]*)\}""".r
    val jsOutputs = outRegex.findAllMatchIn(outSection).map { m =>
      val v     = m.group(1).toLong
      val tree  = ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(Base16.decode(m.group(2)).get)
      val ch    = m.group(3).toInt
      val aStr  = m.group(4)
      val rStr  = m.group(5)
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

    require(jsOutputs.nonEmpty, "Failed to parse JS outputs")

    // Verify outputsDigest parity AND full SigmaPropVerifier consensus execution!
    val jsDigHex    = strField(txJson, "outsDigestHex")
    val scalaDigHex = Base16.encode(WotsPlus.outputsDigest(jsOutputs))
    require(jsDigHex.equalsIgnoreCase(scalaDigHex), s"outputsDigest mismatch! JS=$jsDigHex Scala=$scalaDigHex")

    val (ok, cost, proofLen) = verifySpend(inputBox, jsOutputs, height, jsExt)
    require(ok, "SigmaPropVerifier rejected JS-built transaction!")
    require(proofLen == 0, s"Expected 0B Schnorr proof, got $proofLen")
    println(
      s"JS_TX_VERIFIED_BY_SIGMA_V6_JVM=true | tier=${strField(fixJson, "tierName")} | outputs=${jsOutputs.size} | outsDigestMatch=true | blockCost=$cost (${f"${cost / 10000.0}%.2f"}% of 1M) | schnorrProof=0B"
    )
  }

  private def runPrintAuditTemplates(): Unit = {
    val sentinelNft  = Array.fill[Byte](32)(0xaa.toByte)
    val sentinelHash = Array.fill[Byte](32)(0xbb.toByte)
    val sentinelRoot = Array.fill[Byte](32)(0xcc.toByte)
    val nftHex       = Base16.encode(sentinelNft)
    val hashHex      = Base16.encode(sentinelHash)
    val rootHex      = Base16.encode(sentinelRoot)
    val specs = Seq(
      ("HASH_L5_D4",   "Single-Device Hash Vault L5-256 (16 leaves, recommended default)", QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L5_256),       QuantumVaultContracts.wotsEnv(sentinelNft, 4)),
      ("HASH_L5_D6",   "Single-Device Hash Vault L5-256 (64 leaves, recommended default)", QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L5_256),       QuantumVaultContracts.wotsEnv(sentinelNft, 6)),
      ("HYBRID_L5_D4", "Hybrid Escape Vault L5-256 (16 leaves, 720b timelock)",            QuantumVaultContracts.hybridTimelockVetoVaultScript(WotsPlus.L5_256), QuantumVaultContracts.hybridVaultEnv(sentinelNft, 4, 720)),
      ("HASH_L1_D4",   "Single-Device Hash Vault L1-128 (16 leaves, 128-bit cost curve)",    QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L1_128),       QuantumVaultContracts.wotsEnv(sentinelNft, 4)),
      ("HASH_L1_D6",   "Single-Device Hash Vault L1-128 (64 leaves, 128-bit cost curve)",    QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L1_128),       QuantumVaultContracts.wotsEnv(sentinelNft, 6)),
      ("HYBRID_L1_D4", "Hybrid Escape Vault L1-128 (16 leaves, 720b, 128-bit cost curve)",   QuantumVaultContracts.hybridTimelockVetoVaultScript(WotsPlus.L1_128), QuantumVaultContracts.hybridVaultEnv(sentinelNft, 4, 720))
    )
    println(s"SENTINEL_NFT=$nftHex")
    println(s"SENTINEL_HASH=$hashHex")
    println(s"SENTINEL_ROOT=$rootHex")
    specs.foreach { case (id, label, script, env) =>
      val (_, rawBytes) = QuantumVaultContracts.compileV6(script, env)
      val hex = Base16.encode(rawBytes)
      val occ = hex.sliding(nftHex.length).count(_ == nftHex)
      require(occ == 1, s"Template $id expected 1 sentinel occurrence, found $occ")
      println(s"TEMPLATE|$id|${rawBytes.length}|$occ|$label|$hex")
    }
    val (_, depBytes) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.VaultDepositBoxScript,
      QuantumVaultContracts.vaultDepositEnv(sentinelNft, sentinelHash, sentinelRoot)
    )
    val depHex = Base16.encode(depBytes)
    require(depHex.sliding(64).count(_ == nftHex) == 1 && depHex.sliding(64).count(_ == hashHex) == 1 && depHex.sliding(64).count(_ == rootHex) == 1)
    println(s"TEMPLATE|DEPOSIT_BOX_L5|${depBytes.length}|1|Single-Device Hash Vault Merge-Only DepositBox (L5-256)|$depHex")
  }

  private def extBytes(ext: ContextExtension): Int = {
    val w = SigmaSerializer.startWriter()
    ContextExtension.serializer.serialize(ext, w)
    w.toBytes.length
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

  private def verifySpend(
      inputBox: ErgoBox,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      ext: ContextExtension,
      secrets: Seq[DLogProverInput] = Seq.empty
  ): (Boolean, Long, Int) = {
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
      val prover     = new SigmaPropProver(secrets)
      val verifier   = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      val pres       = prover.prove(inputBox.ergoTree, ctxFor(utx), utx.messageToSign).get
      val pr         = ProverResult(pres.proof, ext)
      val stx        = utx.toSigned(IndexedSeq(pr))
      val (ok, cost) = verifier.verify(inputBox.ergoTree, ctxFor(stx), pr, stx.messageToSign).get
      (ok, cost, pres.proof.length)
    }
  }

  private def runDemo(): Unit = {
    println("=============================================================================================")
    println("  ERGO ZERO-FORK QUANTUM VAULTS - REAL SIGMA v6 (sigma-state 6.0.3, treeVersion=3) DEMO CLI")
    println("=============================================================================================")
    println()

    val sampleNft = WotsPlus.randomBytes(32, 2026L)
    val (treeA, bytesA) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.CommitRevealVaultScript,
      QuantumVaultContracts.commitRevealEnv(sampleNft)
    )
    println(f"[Commit-Reveal Vault]         ErgoTree = ${bytesA.length}%4d B | Mainnet P2S: ${QuantumVaultContracts.p2sAddress(treeA, mainnet = true).take(26)}...")

    WotsPlus.AllTiers.foreach { tier =>
      val (treeB, bytesB) = QuantumVaultContracts.compileV6(
        QuantumVaultContracts.statefulWotsVaultScript(tier),
        QuantumVaultContracts.wotsEnv(sampleNft, TreeDepth)
      )
      println(
        f"[Single-Device Hash ${tier.name}%-6s]   ErgoTree = ${bytesB.length}%4d B | Sig = ${tier.sigBytesLen}%4d B | Mainnet P2S: ${QuantumVaultContracts.p2sAddress(treeB, mainnet = true).take(26)}..."
      )
    }

    val (treeC, bytesC) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.hybridTimelockVetoVaultScript(WotsPlus.L5_256),
      QuantumVaultContracts.hybridVaultEnv(sampleNft, TreeDepth)
    )
    println(f"[Hybrid Escape Vault L5-256]  ErgoTree = ${bytesC.length}%4d B | Mainnet P2S: ${QuantumVaultContracts.p2sAddress(treeC, mainnet = true).take(26)}...")

    Seq(WotsPlus.L1_128, WotsPlus.L3_192).foreach { tier =>
      val (treeD, bytesD) = QuantumVaultContracts.compileV6(
        QuantumVaultContracts.thresholdDaoVaultScript(tier),
        QuantumVaultContracts.wotsEnv(sampleNft, TreeDepth)
      )
      println(f"[Fixed 2-of-3 DAO ${tier.name}%-6s]     ErgoTree = ${bytesD.length}%4d B | Mainnet P2S: ${QuantumVaultContracts.p2sAddress(treeD, mainnet = true).take(26)}...")
    }

    Seq(WotsPlus.L1_128, WotsPlus.L3_192).foreach { tier =>
      val (treeE, bytesE) = QuantumVaultContracts.compileV6(
        QuantumVaultContracts.bridgeGuardQuorum3of5Script(tier),
        QuantumVaultContracts.wotsEnv(sampleNft, TreeDepth)
      )
      println(f"[3-of-5 Bridge Guard ${tier.name}%-6s]  ErgoTree = ${bytesE.length}%4d B | Mainnet P2S: ${QuantumVaultContracts.p2sAddress(treeE, mainnet = true).take(26)}...")
    }

    println()
    println("--- Live Simulation 1: 'The Day secp256k1 Broke' + Autonomous EscapeWatchtower ---")
    val hotSecret = DLogProverInput.random()
    val hotPkGE   = CGroupElement(hotSecret.publicImage.value)
    val pass      = "demo-offline-passphrase".toCharArray
    val (ksC, xmssC) = EncryptedXmssKeystore.encryptSeed(WotsPlus.randomBytes(32, 11L), WotsPlus.L5_256, TreeDepth, sampleNft, 0.toByte, pass, iterations = 100_000)
    val xmssB        = WotsPlus.buildXmssTree(WotsPlus.L5_256, TreeDepth, WotsPlus.randomBytes(32, 22L), sampleNft, 0.toByte)
    val (treeBL5, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.statefulWotsVaultScript(WotsPlus.L5_256),
      QuantumVaultContracts.wotsEnv(sampleNft, TreeDepth)
    )
    val nftTok: (TokenId, Long) = (Digest32Coll @@ sampleNft.toColl, 1L)
    val h0                      = 1_500_000

    val restingC = new ErgoBox(
      1000L * OneErg,
      treeC,
      Colls.fromItems(nftTok),
      Map(R4 -> GroupElementConstant(hotPkGE), R5 -> IntConstant(0), R6 -> IntConstant(0), R7 -> ByteArrayConstant(xmssC.root), R8 -> IntConstant(0), R9 -> ByteArrayConstant(Array.emptyByteArray)),
      DummyTxId,
      0.toShort,
      h0
    )
    val armedByThief = new ErgoBoxCandidate(
      1000L * OneErg,
      treeC,
      h0,
      Colls.fromItems(nftTok),
      Map(R4 -> GroupElementConstant(hotPkGE), R5 -> IntConstant(1), R6 -> IntConstant(0), R7 -> ByteArrayConstant(xmssC.root), R8 -> IntConstant(h0 + 720), R9 -> ByteArrayConstant(WotsPlus.randomBytes(32, 666L)))
    )
    val (thiefArmOk, thiefArmCost, _) = verifySpend(restingC, IndexedSeq(armedByThief), h0, ContextExtension.empty, Seq(hotSecret))
    println(s"  1) Thief steals secp256k1 key & arms drain: ok=$thiefArmOk, cost=$thiefArmCost -> 1,000 ERG TRAPPED for 720 blocks (~24h)!")

    val trappedBox = armedByThief.toBox(DummyTxId, 0.toShort)
    val ksDir = java.nio.file.Files.createTempDirectory("watchtower-demo-ks-")
    val journalDir = java.nio.file.Files.createTempDirectory("watchtower-demo-journal-")
    val path = ksDir.resolve("xmss-keystore.enc.json")
    val config = EscapeWatchtower.TrustedVault(Base16.encode(scorex.crypto.hash.Blake2b256.hash(treeC.bytes)),
      Base16.encode(sampleNft), Base16.encode(xmssC.root), EncryptedXmssKeystore.hashVaultDescriptor(WotsPlus.L5_256, TreeDepth, sampleNft, xmssB.root))
    val rescued = try {
      EncryptedXmssKeystore.saveEnvelope(path, ksC)
      EncryptedXmssKeystore.initExternalJournal(ksC, pass, journalDir)
      EscapeWatchtower
      .evaluateAndProtect(trappedBox, h0 + 3, Set.empty, path, journalDir, pass, config)
      .get
      .asInstanceOf[EscapeWatchtower.UnauthorizedDrainRescued]
    } finally {
      for (dir <- Seq(ksDir, journalDir)) {
        java.nio.file.Files.walk(dir).sorted(java.util.Comparator.reverseOrder()).forEach(java.nio.file.Files.deleteIfExists)
      }
    }
    println(s"  2) Watchtower fires hash-only PQ Panic Button 3 blocks later: cost=${rescued.verifyBlockCost}, schnorrProof=0B -> 1,000 ERG RESCUED into Single-Device Hash Vault!")

    println()
    println("--- Live Simulation 2: Fixed 2-of-3 Post-Quantum DAO Treasury (L1-128, zero ECC/Paillier!) ---")
    val daoNft = WotsPlus.randomBytes(32, 3030L)
    val (treeDL1, _) = QuantumVaultContracts.compileV6(
      QuantumVaultContracts.thresholdDaoVaultScript(WotsPlus.L1_128),
      QuantumVaultContracts.wotsEnv(daoNft, TreeDepth)
    )
    val g0        = WotsPlus.buildXmssTree(WotsPlus.L1_128, TreeDepth, WotsPlus.randomBytes(32, 100L), daoNft, 0.toByte)
    val g1        = WotsPlus.buildXmssTree(WotsPlus.L1_128, TreeDepth, WotsPlus.randomBytes(32, 200L), daoNft, 1.toByte)
    val g2        = WotsPlus.buildXmssTree(WotsPlus.L1_128, TreeDepth, WotsPlus.randomBytes(32, 300L), daoNft, 2.toByte)
    val rootsColl = Colls.fromItems(g0.root.toColl, g1.root.toColl, g2.root.toColl)
    val daoTok: (TokenId, Long) = (Digest32Coll @@ daoNft.toColl, 1L)

    val daoBox = new ErgoBox(
      5000L * OneErg,
      treeDL1,
      Colls.fromItems(daoTok),
      Map(R4 -> CollectionConstant[SCollection[SByte.type]](rootsColl, SCollection.SByteArray), R5 -> IntArrayConstant(Array(0, 0, 0))),
      DummyTxId,
      0.toShort,
      h0
    )
    val recipTree = ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion), DLogProverInput.random().publicImage)
    val daoNext = new ErgoBoxCandidate(
      4500L * OneErg,
      treeDL1,
      h0,
      Colls.fromItems(daoTok),
      Map(R4 -> CollectionConstant[SCollection[SByte.type]](rootsColl, SCollection.SByteArray), R5 -> IntArrayConstant(Array(1, 0, 1)))
    )
    val grantOut = new ErgoBoxCandidate(500L * OneErg, recipTree, h0)
    val daoOuts  = IndexedSeq(daoNext, grantOut)
    val daoDig   = WotsPlus.outputsDigest(daoOuts)
    val daoExt = ContextExtension(
      Map(
        0.toByte -> ByteArrayConstant(g0.signOutputs(0, daoDig).packedAll),
        1.toByte -> ByteArrayConstant(g2.signOutputs(0, daoDig).packedAll),
        2.toByte -> ByteArrayConstant(Array(0.toByte, 2.toByte, 0.toByte))
      )
    )
    val (daoOk, daoCost, daoProofLen) = verifySpend(daoBox, daoOuts, h0, daoExt)
    println(s"  Guardians #0 and #2 disburse 500 ERG DAO grant (Guardian #1 offline): ok=$daoOk, cost=$daoCost (${f"${daoCost / 10000.0}%.2f"}% of 1M block), schnorrProof=${daoProofLen}B, totalExt=${extBytes(daoExt)}B!")
    println("  Resulting consensus leaf counters: [1, 0, 1] - Guardian #1's unused key #0 stays intact!")
  }
}
