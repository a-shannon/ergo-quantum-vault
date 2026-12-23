package ergo.quantum

import scorex.util.encode.Base16

import io.circe.Json
import io.circe.jawn.JawnParser
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path, StandardCopyOption}
import java.security.SecureRandom
import javax.crypto.spec.{GCMParameterSpec, PBEKeySpec}
import javax.crypto.{Cipher, SecretKeyFactory}
import scala.util.Try

/**
  * Production-grade offline Scala CLI XMSS keystore (version 2; intentionally distinct from the
  * browser WebCrypto `ergo-pq-keystore-v1` envelope in `docs/ergo-pq-tx-sdk.js` and the EIP-0055
  * `ergo-pq-descriptor/v1` schema in `scripts/ergo-pq-rule-b.mjs`) with:
  *   - AES-256-GCM authenticated encryption + PBKDF2WithHmacSHA256 (310,000 iterations default, OWASP recommendation; 100,000 legacy/test floor)
  *   - Zero plaintext secret material written to disk
  *   - Atomic write (temp file + atomic move)
  *   - Persistent same-leaf double-signing guard: remembers the exact outputsDigest signed for each leafIndex
  *     and refuses to sign a conflicting outputsDigest at an already-used leafIndex (eliminating the unconfirmed
  *     mempool double-signing hazard for stateful WOTS+/XMSS!).
  *   - Leaf order: a leaf below the highest reserved one is refused, and a terminal spend retires all remaining leaves.
  */
object EncryptedXmssKeystore {

  val KdfAlgorithm: String   = "PBKDF2WithHmacSHA256"
  val KdfIterations: Int     = 310_000
  val AesKeyBits: Int        = 256
  val GcmTagBits: Int        = 128
  val SaltBytes: Int         = 16
  val NonceBytes: Int        = 12
  val KeystoreVersion: Int   = 2

  case class WatchOnlyDescriptor(
      vaultType: String,
      tierName: String,
      treeDepth: Int,
      maxLeaves: Int,
      vaultNftIdHex: String,
      signerSlot: Int,
      merkleRootHex: String,
      ergoTreeHex: String,
      mainnetP2s: String,
      testnetP2s: String
  ) {
    def toJson: String =
      s"""{
         |  "schema": "ergo-pq-vault-descriptor-v1",
         |  "vaultType": "${escapeJson(vaultType)}",
         |  "tier": "${escapeJson(tierName)}",
         |  "treeDepth": $treeDepth,
         |  "maxLeaves": $maxLeaves,
         |  "vaultNftId": "$vaultNftIdHex",
         |  "signerSlot": $signerSlot,
         |  "merkleRoot": "$merkleRootHex",
         |  "ergoTreeVersion": 3,
         |  "ergoTreeHex": "$ergoTreeHex",
         |  "mainnetP2s": "$mainnetP2s",
         |  "testnetP2s": "$testnetP2s"
         |}
         |""".stripMargin
  }

  def hashVaultDescriptor(tier: WotsPlus.SecurityTier, depth: Int, nft: Array[Byte], root: Array[Byte]): WatchOnlyDescriptor = {
    require(root.length == tier.hashLen)
    val (tree, bytes) = QuantumVaultContracts.compileV6(QuantumVaultContracts.statefulWotsVaultScript(tier),
      QuantumVaultContracts.wotsEnv(nft, depth))
    WatchOnlyDescriptor("SingleDeviceHashVault", tier.name, depth, 1 << depth, Base16.encode(nft), 0,
      Base16.encode(root), Base16.encode(bytes), QuantumVaultContracts.p2sAddress(tree, true), QuantumVaultContracts.p2sAddress(tree, false))
  }

  case class KeystoreEnvelope(
      version: Int,
      tierName: String,
      treeDepth: Int,
      vaultNftIdHex: String,
      signerSlot: Int,
      merkleRootHex: String,
      kdf: String,
      iterations: Int,
      saltHex: String,
      nonceHex: String,
      ciphertextHex: String
  ) {
    def toJson: String = {
      s"""{
         |  "version": $version,
         |  "tier": "${escapeJson(tierName)}",
         |  "treeDepth": $treeDepth,
         |  "vaultNftId": "$vaultNftIdHex",
         |  "signerSlot": $signerSlot,
         |  "merkleRoot": "$merkleRootHex",
         |  "cipher": "AES-256-GCM",
         |  "kdf": "$kdf",
         |  "iterations": $iterations,
         |  "saltHex": "$saltHex",
         |  "nonceHex": "$nonceHex",
         |  "ciphertextHex": "$ciphertextHex"
         |}
         |""".stripMargin
    }
  }

  private def escapeJson(s: String): String =
    s.replace("\\", "\\\\").replace("\"", "\\\"")

  private def deriveAesKey(passphrase: Array[Char], salt: Array[Byte], iterations: Int): Array[Byte] = {
    val spec = new PBEKeySpec(passphrase, salt, iterations, AesKeyBits)
    try {
      val factory = SecretKeyFactory.getInstance(KdfAlgorithm)
      factory.generateSecret(spec).getEncoded
    } finally {
      spec.clearPassword()
    }
  }

  def parseTier(name: String): WotsPlus.SecurityTier = name.toUpperCase match {
    case "L1-128" | "L1" | "128" => WotsPlus.L1_128
    case "L3-192" | "L3" | "192" => WotsPlus.L3_192
    case "L5-256" | "L5" | "256" => WotsPlus.L5_256
    case other                   => throw new IllegalArgumentException(s"Unsupported tier: $other (expected L1-128, L3-192, L5-256)")
  }

  /**
    * Encrypt a 32-byte master seed into a KeystoreEnvelope and verify the Merkle root matches.
    */
  def encryptSeed(
      masterSeed: Array[Byte],
      tier: WotsPlus.SecurityTier,
      treeDepth: Int,
      vaultNftId: Array[Byte],
      signerSlot: Byte,
      passphrase: Array[Char],
      iterations: Int = KdfIterations
  ): (KeystoreEnvelope, WotsPlus.XmssTree) = {
    require(masterSeed.length == 32, "Master seed must be 32 bytes")
    require(passphrase.nonEmpty, "Passphrase must not be empty")

    require(treeDepth >= 1 && treeDepth <= 16 && vaultNftId.length == 32)
    checkIterations(iterations)
    val tree = WotsPlus.buildXmssTree(tier, treeDepth, masterSeed, vaultNftId, signerSlot)
    val salt = new Array[Byte](SaltBytes)
    random.nextBytes(salt)
    val env = KeystoreEnvelope(KeystoreVersion, tier.name, treeDepth, Base16.encode(vaultNftId),
      signerSlot.toInt, Base16.encode(tree.root), KdfAlgorithm, iterations, Base16.encode(salt), "", "")
    (seal(env, passphrase, masterSeed, Map.empty), tree)
  }

  private val random = new SecureRandom()
  private val parser = new JawnParser(None, false)
  private[quantum] def strictJson(text: String): Json = parser.parse(text).fold(throw _, identity)
  private def checkIterations(n: Int): Unit = require(n >= 100000 && n <= 2000000, "Invalid PBKDF2 work factor")
  private def hex(s: String, bytes: Int): Array[Byte] = {
    require(s.length == bytes * 2 && s.matches("[0-9a-fA-F]+"), "Invalid hex field")
    Base16.decode(s).get
  }
  private def validate(env: KeystoreEnvelope): Unit = {
    require(env.version == KeystoreVersion && env.kdf == KdfAlgorithm, "Unsupported keystore")
    require(env.treeDepth >= 1 && env.treeDepth <= 16 && env.signerSlot.isValidByte)
    checkIterations(env.iterations)
    hex(env.vaultNftIdHex, 32)
    hex(env.merkleRootHex, parseTier(env.tierName).hashLen)
    hex(env.saltHex, SaltBytes)
    hex(env.nonceHex, NonceBytes)
    require(env.ciphertextHex.length >= 32 && env.ciphertextHex.length % 2 == 0 && env.ciphertextHex.matches("[0-9a-fA-F]+"))
  }

  private def crypt(mode: Int, env: KeystoreEnvelope, pass: Array[Char], input: Array[Byte]): Array[Byte] = {
    val keyBytes = deriveAesKey(pass, hex(env.saltHex, SaltBytes), env.iterations)
    try {
      val key = new javax.crypto.SecretKey {
        def getAlgorithm: String = "AES"
        def getFormat: String = "RAW"
        def getEncoded: Array[Byte] = keyBytes
      }
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(mode, key, new GCMParameterSpec(GcmTagBits, hex(env.nonceHex, NonceBytes)))
      val aad = s"${env.version}|${env.tierName}|${env.treeDepth}|${env.vaultNftIdHex}|${env.signerSlot}|" +
        s"${env.merkleRootHex}|${env.kdf}|${env.iterations}|${env.saltHex}"
      cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8))
      cipher.doFinal(input)
    } finally java.util.Arrays.fill(keyBytes, 0.toByte)
  }

  private def seal(env: KeystoreEnvelope, pass: Array[Char], seed: Array[Byte], ledger: Map[Int, String]): KeystoreEnvelope = {
    val nonce = new Array[Byte](NonceBytes)
    random.nextBytes(nonce)
    val next = env.copy(nonceHex = Base16.encode(nonce))
    val entries = Json.fromFields(ledger.map { case (i, digest) => i.toString -> Json.fromString(digest) })
    val payload = Json.obj("seed" -> Json.fromString(Base16.encode(seed)), "signedLeaves" -> entries)
      .noSpaces.getBytes(StandardCharsets.UTF_8)
    try next.copy(ciphertextHex = Base16.encode(crypt(Cipher.ENCRYPT_MODE, next, pass, payload)))
    finally java.util.Arrays.fill(payload, 0.toByte)
  }

  private def open(env: KeystoreEnvelope, pass: Array[Char]): (Array[Byte], Map[Int, String]) = {
    validate(env)
    val plain = crypt(Cipher.DECRYPT_MODE, env, pass, Base16.decode(env.ciphertextHex).get)
    try {
      val obj = parser.parseByteArray(plain).fold(throw _, identity).asObject.get
      require(obj.keys.toSet == Set("seed", "signedLeaves"))
      val ledger = obj("signedLeaves").get.asObject.get.toMap.map { case (idx, value) =>
        val i = idx.toInt
        require(i >= 0 && i < (1 << env.treeDepth) && i.toString == idx)
        i -> Base16.encode(hex(value.asString.get, 32))
      }
      (hex(obj("seed").get.asString.get, 32), ledger)
    } finally java.util.Arrays.fill(plain, 0.toByte)
  }

  private def verifiedTree(env: KeystoreEnvelope, seed: Array[Byte]): WotsPlus.XmssTree = {
    val tree = WotsPlus.buildXmssTree(parseTier(env.tierName), env.treeDepth, seed,
      hex(env.vaultNftIdHex, 32), env.signerSlot.toByte)
    require(Base16.encode(tree.root).equalsIgnoreCase(env.merkleRootHex), "Backup root mismatch")
    tree
  }

  def decryptAndVerify(env: KeystoreEnvelope, passphrase: Array[Char]): Try[(Array[Byte], WotsPlus.XmssTree)] = Try {
    val (seed, _) = open(env, passphrase)
    try (seed, verifiedTree(env, seed))
    catch { case scala.util.control.NonFatal(e) => java.util.Arrays.fill(seed, 0.toByte); throw e }
  }

  /** Marks a leaf that was retired without a signature. It is never accepted as an outputs digest. */
  val RetiredLeaf: String = "00" * 32

  /** Reserved leaves and their outputs digests. After a terminal spend, the last leaf holds [[RetiredLeaf]]. */
  def signedLeaves(env: KeystoreEnvelope, passphrase: Array[Char]): Map[Int, String] = {
    val (seed, ledger) = open(env, passphrase)
    try ledger finally java.util.Arrays.fill(seed, 0.toByte)
  }

  /** Refuses a leaf that is reserved for another digest, or that is unreserved below the highest reserved leaf. */
  private[quantum] def requireLeafAvailable(ledger: Map[Int, String], leafIndex: Int, digestHex: String): Unit = {
    if (ledger.get(leafIndex).exists(_ != digestHex)) throw new SecurityException("Leaf already reserved for another digest")
    if (!ledger.contains(leafIndex) && ledger.keys.exists(_ > leafIndex))
      throw new SecurityException("Leaf is below the highest reserved leaf")
  }

  // The by-name argument keeps the signer unevaluated until a changed reservation has been saved.
  private[quantum] def persistThenSign(original: KeystoreEnvelope, updated: KeystoreEnvelope,
      persist: KeystoreEnvelope => Unit)(sign: => WotsPlus.SignatureBundle): (WotsPlus.SignatureBundle, KeystoreEnvelope) = {
    if (updated != original) persist(updated)
    (sign, updated)
  }

  /**
    * A retry with the same digest signs again. The v2 ledger stores no signed transaction.
    * Set `retireRemaining` for a spend that closes the vault: the last leaf is then reserved too, so no later leaf can sign.
    */
  private[quantum] def signWithReuseGuard(envelope: KeystoreEnvelope, passphrase: Array[Char], leafIndex: Int,
      outsDigest: Array[Byte], persist: KeystoreEnvelope => Unit = _ => (),
      retireRemaining: Boolean = false): Try[(WotsPlus.SignatureBundle, KeystoreEnvelope)] = Try {
    val lastLeaf = (1 << envelope.treeDepth) - 1
    require(outsDigest.length == 32 && leafIndex >= 0 && leafIndex <= lastLeaf)
    // The caller owns the mutable input. Reserve and sign the same snapshot across the save.
    val digest = outsDigest.clone()
    val digestHex = Base16.encode(digest)
    require(digestHex != RetiredLeaf, "Invalid outputs digest")
    val (seed, ledger) = open(envelope, passphrase)
    try {
      requireLeafAvailable(ledger, leafIndex, digestHex)
      val tree = verifiedTree(envelope, seed)
      val reserved = ledger.updated(leafIndex, digestHex)
      val next = if (retireRemaining && !reserved.contains(lastLeaf)) reserved.updated(lastLeaf, RetiredLeaf) else reserved
      val updated = if (next == ledger) envelope else seal(envelope, passphrase, seed, next)
      persistThenSign(envelope, updated, persist) {
        tree.signOutputs(leafIndex, digest)
      }
    } finally java.util.Arrays.fill(seed, 0.toByte)
  }

  def signAndPersistWithReuseGuard(path: Path, passphrase: Array[Char], leafIndex: Int, digest: Array[Byte],
      checkIdentity: KeystoreEnvelope => Unit = _ => (),
      retireRemaining: Boolean = false): Try[(WotsPlus.SignatureBundle, KeystoreEnvelope)] = Try(synchronized {
    val file = path.toRealPath()
    val channel = FileChannel.open(file.resolveSibling(file.getFileName.toString + ".lock"), StandardOpenOption.CREATE, StandardOpenOption.WRITE)
    try {
      val lock = channel.lock()
      try {
        val env = loadEnvelope(file)
        checkIdentity(env)
        signWithReuseGuard(env, passphrase, leafIndex, digest, saveEnvelope(file, _), retireRemaining).get
      } finally lock.release()
    } finally channel.close()
  })

  def writeAtomic(path: Path, content: String, createOnly: Boolean = false): Unit = {
    val parent = path.toAbsolutePath.getParent
    Files.createDirectories(parent)
    val tmp = Files.createTempFile(parent, ".keystore-", ".tmp")
    try {
      val channel = FileChannel.open(tmp, StandardOpenOption.WRITE)
      try {
        val bytes = StandardCharsets.UTF_8.encode(content)
        while (bytes.hasRemaining) channel.write(bytes)
        channel.force(true)
      } finally channel.close()
      if (createOnly) Files.createLink(path, tmp)
      else Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
      val published = FileChannel.open(path, StandardOpenOption.WRITE)
      try published.force(true) finally published.close()
      if (path.getFileSystem.supportedFileAttributeViews().contains("posix")) {
        val directory = FileChannel.open(parent, StandardOpenOption.READ)
        try directory.force(true) finally directory.close()
      }
    } finally Files.deleteIfExists(tmp)
  }

  def parseEnvelopeJson(json: String): KeystoreEnvelope = {
    val obj = strictJson(json).asObject.get
    if (obj("format").flatMap(_.asString).contains("ergo-pq-keystore-v1")) {
      throw new IllegalArgumentException(
        "Detected browser WebCrypto ergo-pq-keystore-v1 envelope; open it in docs/index.html or docs/ergo-pq-tx-sdk.js rather than Scala CLI keystore v2."
      )
    }
    require(obj.keys.toSet == Set("version", "tier", "treeDepth", "vaultNftId", "signerSlot", "merkleRoot",
      "cipher", "kdf", "iterations", "saltHex", "nonceHex", "ciphertextHex"))
    def str(k: String) = obj(k).get.asString.get
    def int(k: String) = obj(k).get.asNumber.get.toInt.get
    require(str("cipher") == "AES-256-GCM")
    val env = KeystoreEnvelope(int("version"), str("tier"), int("treeDepth"), str("vaultNftId"), int("signerSlot"),
      str("merkleRoot"), str("kdf"), int("iterations"), str("saltHex"), str("nonceHex"), str("ciphertextHex"))
    validate(env)
    env
  }

  def saveEnvelope(path: Path, envelope: KeystoreEnvelope): Unit = writeAtomic(path, envelope.toJson)
  def loadEnvelope(path: Path): KeystoreEnvelope = parseEnvelopeJson(Files.readString(path, StandardCharsets.UTF_8))
}
