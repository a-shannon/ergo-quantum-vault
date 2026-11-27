package ergo.quantum

import scorex.util.encode.Base16

import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path, StandardCopyOption}
import java.security.SecureRandom
import javax.crypto.spec.{GCMParameterSpec, PBEKeySpec, SecretKeySpec}
import javax.crypto.{Cipher, SecretKeyFactory}
import scala.util.Try

/**
  * Production-grade offline XMSS keystore with:
  *   - AES-256-GCM authenticated encryption + PBKDF2WithHmacSHA256 (310,000 iterations, OWASP recommendation)
  *   - Zero plaintext secret material written to disk
  *   - Atomic write (temp file + atomic move)
  *   - Persistent same-leaf double-signing guard: remembers the exact outputsDigest signed for each leafIndex
  *     and refuses to sign a conflicting outputsDigest at an already-used leafIndex (eliminating the unconfirmed
  *     mempool double-signing hazard for stateful WOTS+/XMSS!).
  */
object EncryptedXmssKeystore {

  val KdfAlgorithm: String   = "PBKDF2WithHmacSHA256"
  val KdfIterations: Int     = 310_000
  val AesKeyBits: Int        = 256
  val GcmTagBits: Int        = 128
  val SaltBytes: Int         = 32
  val NonceBytes: Int        = 12
  val KeystoreVersion: Int   = 1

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
      ciphertextHex: String,
      signedLeaves: Map[Int, String] // leafIndex -> outputsDigestHex (anti-double-signing ledger)
  ) {
    def toJson: String = {
      val leavesJson = signedLeaves.toSeq
        .sortBy(_._1)
        .map { case (idx, dig) => s"""    "$idx": "$dig"""" }
        .mkString(",\n")
      val leavesBlock = if (leavesJson.isEmpty) "{}" else s"{\n$leavesJson\n  }"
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
         |  "ciphertextHex": "$ciphertextHex",
         |  "signedLeaves": $leavesBlock
         |}
         |""".stripMargin
    }
  }

  private def escapeJson(s: String): String =
    s.replace("\\", "\\\\").replace("\"", "\\\"")

  private def deriveAesKey(passphrase: Array[Char], salt: Array[Byte], iterations: Int): SecretKeySpec = {
    val spec = new PBEKeySpec(passphrase, salt, iterations, AesKeyBits)
    try {
      val factory = SecretKeyFactory.getInstance(KdfAlgorithm)
      new SecretKeySpec(factory.generateSecret(spec).getEncoded, "AES")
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

    val tree   = WotsPlus.buildXmssTree(tier, treeDepth, masterSeed, vaultNftId, signerSlot)
    val rng    = new SecureRandom()
    val salt   = new Array[Byte](SaltBytes)
    val nonce  = new Array[Byte](NonceBytes)
    rng.nextBytes(salt)
    rng.nextBytes(nonce)

    val key    = deriveAesKey(passphrase, salt, iterations)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GcmTagBits, nonce))
    // Bind public metadata as GCM AAD so tampering with tier/vaultNftId/root fails decryption!
    val aad = s"$KeystoreVersion|${tier.name}|$treeDepth|${Base16.encode(vaultNftId)}|${signerSlot.toInt}|${Base16.encode(tree.root)}"
    cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8))
    val ct = cipher.doFinal(masterSeed)

    val env = KeystoreEnvelope(
      version = KeystoreVersion,
      tierName = tier.name,
      treeDepth = treeDepth,
      vaultNftIdHex = Base16.encode(vaultNftId),
      signerSlot = signerSlot.toInt,
      merkleRootHex = Base16.encode(tree.root),
      kdf = KdfAlgorithm,
      iterations = iterations,
      saltHex = Base16.encode(salt),
      nonceHex = Base16.encode(nonce),
      ciphertextHex = Base16.encode(ct),
      signedLeaves = Map.empty
    )
    (env, tree)
  }

  /**
    * Decrypt master seed, verify GCM auth tag + AAD metadata, rebuild XMSS tree,
    * and confirm derived Merkle root matches the envelope's committed merkleRootHex.
    */
  def decryptAndVerify(envelope: KeystoreEnvelope, passphrase: Array[Char]): Try[(Array[Byte], WotsPlus.XmssTree)] = Try {
    val tier       = parseTier(envelope.tierName)
    val vaultNftId = Base16.decode(envelope.vaultNftIdHex).get
    val salt       = Base16.decode(envelope.saltHex).get
    val nonce      = Base16.decode(envelope.nonceHex).get
    val ct         = Base16.decode(envelope.ciphertextHex).get
    val key        = deriveAesKey(passphrase, salt, envelope.iterations)

    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GcmTagBits, nonce))
    val aad = s"${envelope.version}|${envelope.tierName}|${envelope.treeDepth}|${envelope.vaultNftIdHex}|${envelope.signerSlot}|${envelope.merkleRootHex}"
    cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8))
    val seed = cipher.doFinal(ct)

    val tree = WotsPlus.buildXmssTree(tier, envelope.treeDepth, seed, vaultNftId, envelope.signerSlot.toByte)
    require(
      Base16.encode(tree.root) == envelope.merkleRootHex,
      "Decrypted seed produced a mismatched XMSS Merkle root!"
    )
    (seed, tree)
  }

  /**
    * Sign `outsDigest` at `leafIndex` while enforcing the local anti-double-signing guard:
    *   - If `leafIndex` was never signed before: signs and returns updated envelope with leaf recorded.
    *   - If `leafIndex` was already signed for the EXACT SAME `outsDigest`: idempotently returns the same signature.
    *   - If `leafIndex` was already signed for a DIFFERENT `outsDigest`: FAILS CLOSED to prevent WOTS+ key compromise!
    */
  def signWithReuseGuard(
      envelope: KeystoreEnvelope,
      passphrase: Array[Char],
      leafIndex: Int,
      outsDigest: Array[Byte]
  ): Try[(WotsPlus.SignatureBundle, KeystoreEnvelope)] = Try {
    val digestHex = Base16.encode(outsDigest)
    envelope.signedLeaves.get(leafIndex) match {
      case Some(prevDigestHex) if prevDigestHex != digestHex =>
        throw new SecurityException(
          s"REFUSED: leafIndex=$leafIndex was already signed for outputsDigest=$prevDigestHex; " +
            s"signing a conflicting outputsDigest=$digestHex would compromise one-time WOTS+ security!"
        )
      case _ => // Safe (unused leaf or exact idempotent retry)
    }

    val (_, tree) = decryptAndVerify(envelope, passphrase).get
    val bundle    = tree.signOutputs(leafIndex, outsDigest)
    val updated   = envelope.copy(signedLeaves = envelope.signedLeaves + (leafIndex -> digestHex))
    (bundle, updated)
  }

  def writeAtomic(path: Path, content: String): Unit = {
    val parent = path.toAbsolutePath.getParent
    if (parent != null) Files.createDirectories(parent)
    val tmp = Files.createTempFile(parent, ".keystore-", ".tmp")
    try {
      Files.writeString(tmp, content, StandardCharsets.UTF_8)
      Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE)
    } catch {
      case _: java.nio.file.AtomicMoveNotSupportedException =>
        Files.move(tmp, path, StandardCopyOption.REPLACE_EXISTING)
    } finally {
      Files.deleteIfExists(tmp)
    }
  }

  /** Minimal zero-dependency parser for our canonical KeystoreEnvelope JSON format. */
  def parseEnvelopeJson(json: String): KeystoreEnvelope = {
    def strField(key: String): String = {
      val rx = s""""$key"\\s*:\\s*"([^"]*)"""".r
      rx.findFirstMatchIn(json).map(_.group(1)).getOrElse(throw new IllegalArgumentException(s"Missing JSON string field: $key"))
    }
    def intField(key: String): Int = {
      val rx = s""""$key"\\s*:\\s*(-?\\d+)""".r
      rx.findFirstMatchIn(json).map(_.group(1).toInt).getOrElse(throw new IllegalArgumentException(s"Missing JSON int field: $key"))
    }
    val leavesBlockRx = """"signedLeaves"\s*:\s*\{([^}]*)\}""".r
    val leavesMap: Map[Int, String] = leavesBlockRx
      .findFirstMatchIn(json)
      .map { m =>
        val entryRx = """"(\d+)"\s*:\s*"([0-9a-fA-F]+)"""".r
        entryRx.findAllMatchIn(m.group(1)).map(e => e.group(1).toInt -> e.group(2)).toMap
      }
      .getOrElse(Map.empty)

    KeystoreEnvelope(
      version = intField("version"),
      tierName = strField("tier"),
      treeDepth = intField("treeDepth"),
      vaultNftIdHex = strField("vaultNftId"),
      signerSlot = intField("signerSlot"),
      merkleRootHex = strField("merkleRoot"),
      kdf = strField("kdf"),
      iterations = intField("iterations"),
      saltHex = strField("saltHex"),
      nonceHex = strField("nonceHex"),
      ciphertextHex = strField("ciphertextHex"),
      signedLeaves = leavesMap
    )
  }

  def saveEnvelope(path: Path, envelope: KeystoreEnvelope): Unit =
    writeAtomic(path, envelope.toJson)

  def loadEnvelope(path: Path): KeystoreEnvelope =
    parseEnvelopeJson(Files.readString(path, StandardCharsets.UTF_8))
}
