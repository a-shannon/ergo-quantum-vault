package ergo.quantum

import scorex.util.encode.Base16

import io.circe.Json
import io.circe.jawn.JawnParser
import java.nio.channels.FileChannel
import java.nio.file.StandardOpenOption
import java.nio.charset.StandardCharsets
import java.nio.file.{Files, Path, StandardCopyOption}
import java.security.{MessageDigest, SecureRandom}
import javax.crypto.spec.{GCMParameterSpec, PBEKeySpec, SecretKeySpec}
import javax.crypto.{Cipher, Mac, SecretKeyFactory}
import scala.util.Try

/**
  * Offline Scala CLI XMSS keystore (version 2; intentionally distinct from the
  * browser WebCrypto `ergo-pq-keystore-v1` envelope in `docs/ergo-pq-tx-sdk.js` and the EIP-0055
  * `ergo-pq-descriptor/v1` schema in `scripts/ergo-pq-rule-b.mjs`) with:
  *   - AES-256-GCM authenticated encryption + PBKDF2WithHmacSHA256 (310,000 iterations default, OWASP recommendation; 100,000 legacy/test floor)
  *   - Zero plaintext secret material written to disk
  *   - Atomic write (temp file + atomic move)
  *   - Single-writer leaf-reuse guard backed by an external HMAC-authenticated freshness journal:
  *     remembers the exact outputsDigest signed for each leafIndex, refuses conflicting digests or
  *     unreserved leaves below the highest reserved leaf, and retires all remaining leaves on a terminal spend.
  *   - Operational boundary (RFC 10033): the encrypted envelope stores `signedLeaves` alongside the seed, so
  *     restoring an older envelope file or copying it to a second signer (including a watchtower) brings back
  *     an older in-envelope ledger. `signAndPersistWithReuseGuard` therefore requires a separate external
  *     freshness journal directory that does not overlap the keystore directory, and fails closed if the external
  *     journal is missing, tampered, or disagrees with the envelope ledger. Local filesystem separation cannot
  *     detect a whole-volume or VM snapshot rollback that reverts both directories together; production custody
  *     must keep the freshness journal on independent rollback-resistant storage and keep stateful signing
  *     disabled after any restore until freshness is established.
  */
object EncryptedXmssKeystore {

  val KdfAlgorithm: String   = "PBKDF2WithHmacSHA256"
  val KdfIterations: Int     = 310_000
  val AesKeyBits: Int        = 256
  val GcmTagBits: Int        = 128
  val SaltBytes: Int         = 16
  val NonceBytes: Int        = 12
  val KeystoreVersion: Int   = 2
  val JournalVersion: Int    = 1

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

  private def journalIdentity(env: KeystoreEnvelope): String =
    s"${env.version}|${env.tierName}|${env.treeDepth}|${env.vaultNftIdHex.toLowerCase(java.util.Locale.ROOT)}|" +
      s"${env.signerSlot}|${env.merkleRootHex.toLowerCase(java.util.Locale.ROOT)}"

  /** Deterministic external freshness journal path inside `journalDir` for a given XMSS tree identity. */
  def externalJournalPath(journalDir: Path, env: KeystoreEnvelope): Path = {
    val idHash = Base16.encode(
      scorex.crypto.hash.Blake2b256.hash(s"ergo-xmss-journal-id/v1|${journalIdentity(env)}".getBytes(StandardCharsets.UTF_8))
    ).toLowerCase(java.util.Locale.ROOT)
    journalDir.toAbsolutePath.normalize().resolve(s"xmss-journal-$idHash.json")
  }

  private def hmacSha256(key: Array[Byte], msg: Array[Byte]): Array[Byte] = {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(new SecretKeySpec(key, "HmacSHA256"))
    mac.doFinal(msg)
  }

  private def journalMac(seed: Array[Byte], env: KeystoreEnvelope, ledger: Map[Int, String]): Array[Byte] = {
    val keyBytes = hmacSha256(seed, s"ergo-xmss-journal-mac-key/v1|${journalIdentity(env)}".getBytes(StandardCharsets.UTF_8))
    try {
      val entries = ledger.toSeq.sortBy(_._1)
        .map { case (i, d) => s"$i:${d.toLowerCase(java.util.Locale.ROOT)}" }
        .mkString(",")
      val msg = s"ergo-xmss-journal-mac/v1|$JournalVersion|${journalIdentity(env)}|$entries"
        .getBytes(StandardCharsets.UTF_8)
      hmacSha256(keyBytes, msg)
    } finally java.util.Arrays.fill(keyBytes, 0.toByte)
  }

  private def formatExternalJournal(env: KeystoreEnvelope, seed: Array[Byte], ledger: Map[Int, String]): String = {
    val entries = Json.fromFields(
      ledger.toSeq.sortBy(_._1).map { case (i, d) => i.toString -> Json.fromString(d.toLowerCase(java.util.Locale.ROOT)) }
    )
    val macHex = Base16.encode(journalMac(seed, env, ledger)).toLowerCase(java.util.Locale.ROOT)
    Json.obj(
      "version" -> Json.fromInt(JournalVersion),
      "tier" -> Json.fromString(env.tierName),
      "treeDepth" -> Json.fromInt(env.treeDepth),
      "vaultNftId" -> Json.fromString(env.vaultNftIdHex.toLowerCase(java.util.Locale.ROOT)),
      "signerSlot" -> Json.fromInt(env.signerSlot),
      "merkleRoot" -> Json.fromString(env.merkleRootHex.toLowerCase(java.util.Locale.ROOT)),
      "signedLeaves" -> entries,
      "macHex" -> Json.fromString(macHex)
    ).spaces2 + "\n"
  }

  private def loadAndVerifyExternalJournal(jPath: Path, env: KeystoreEnvelope, seed: Array[Byte]): Map[Int, String] = {
    if (!Files.exists(jPath)) {
      throw new SecurityException(
        "Missing external freshness journal; initialize or reconcile against an off-backup record before stateful signing"
      )
    }
    val raw = Files.readString(jPath, StandardCharsets.UTF_8)
    val obj = try strictJson(raw).asObject.getOrElse(throw new SecurityException("Corrupt external freshness journal"))
      catch {
        case e: SecurityException => throw e
        case e: Throwable         => throw new SecurityException("Corrupt external freshness journal", e)
      }
    val expectedKeys = Set("version", "tier", "treeDepth", "vaultNftId", "signerSlot", "merkleRoot", "signedLeaves", "macHex")
    if (obj.keys.toSet != expectedKeys) throw new SecurityException("Unexpected external freshness journal schema")
    def reqStr(k: String): String = obj(k).flatMap(_.asString).getOrElse(throw new SecurityException(s"Invalid journal field: $k"))
    def reqInt(k: String): Int = obj(k).flatMap(_.asNumber).flatMap(_.toInt).getOrElse(throw new SecurityException(s"Invalid journal field: $k"))
    if (reqInt("version") != JournalVersion ||
      reqStr("tier") != env.tierName ||
      reqInt("treeDepth") != env.treeDepth ||
      !reqStr("vaultNftId").equalsIgnoreCase(env.vaultNftIdHex) ||
      reqInt("signerSlot") != env.signerSlot ||
      !reqStr("merkleRoot").equalsIgnoreCase(env.merkleRootHex)) {
      throw new SecurityException("External freshness journal identity mismatch")
    }
    val leavesObj = obj("signedLeaves").flatMap(_.asObject).getOrElse(throw new SecurityException("Invalid journal signedLeaves"))
    val ledger = leavesObj.toMap.map { case (idx, value) =>
      val i = try idx.toInt catch { case _: Throwable => throw new SecurityException("Invalid journal leaf index") }
      if (i < 0 || i >= (1 << env.treeDepth) || i.toString != idx) throw new SecurityException("Invalid journal leaf index")
      val dStr = value.asString.getOrElse(throw new SecurityException("Invalid journal digest"))
      val dBytes = try hex(dStr, 32) catch { case e: Throwable => throw new SecurityException("Invalid journal digest", e) }
      i -> Base16.encode(dBytes).toLowerCase(java.util.Locale.ROOT)
    }
    val actualMac = try hex(reqStr("macHex"), 32) catch { case e: Throwable => throw new SecurityException("Invalid journal MAC", e) }
    val expectedMac = journalMac(seed, env, ledger)
    if (!MessageDigest.isEqual(expectedMac, actualMac)) {
      throw new SecurityException("External freshness journal MAC verification failed")
    }
    ledger
  }

  /**
    * Create the initial HMAC-authenticated external freshness journal for `env` inside `journalDir`.
    * Uses `createOnly = true` so an existing journal cannot be overwritten or reset silently.
    * Keep `journalDir` separate from the keystore directory and backup set.
    */
  def initExternalJournal(env: KeystoreEnvelope, passphrase: Array[Char], journalDir: Path): Path = synchronized {
    val (seed, ledger) = open(env, passphrase)
    try {
      verifiedTree(env, seed)
      val dir = journalDir.toAbsolutePath.normalize()
      require(!Files.isRegularFile(dir), "External freshness journal path must be a directory")
      Files.createDirectories(dir)
      val jPath = externalJournalPath(dir, env)
      writeAtomic(jPath, formatExternalJournal(env, seed, ledger), createOnly = true)
      jPath
    } finally java.util.Arrays.fill(seed, 0.toByte)
  }

  /**
    * Verify that the envelope ledger matches an external freshness record (`expectedLedger`), reserve
    * `leafIndex` (and retire remaining leaves on a terminal spend), persist before signing, and return
    * the signature bundle with the updated envelope.
    *
    * Refuses to sign if `expectedLedger` disagrees with the in-envelope ledger (for example after
    * restoring a backup or copying a keystore). A retry with the same digest signs again when
    * `expectedLedger` matches. The v2 ledger stores no signed transaction.
    */
  private[quantum] def signWithReuseGuard(envelope: KeystoreEnvelope, passphrase: Array[Char], leafIndex: Int,
      outsDigest: Array[Byte], expectedLedger: Map[Int, String],
      persist: KeystoreEnvelope => Unit = _ => (),
      retireRemaining: Boolean = false): Try[(WotsPlus.SignatureBundle, KeystoreEnvelope)] = Try {
    val lastLeaf = (1 << envelope.treeDepth) - 1
    require(outsDigest.length == 32 && leafIndex >= 0 && leafIndex <= lastLeaf)
    // The caller owns the mutable input. Reserve and sign the same snapshot across the save.
    val digest = outsDigest.clone()
    val digestHex = Base16.encode(digest)
    require(digestHex != RetiredLeaf, "Invalid outputs digest")
    val (seed, ledger) = open(envelope, passphrase)
    try {
      if (ledger != expectedLedger) {
        throw new SecurityException(
          "Keystore ledger disagrees with external freshness record (possible restored backup or copied keystore); refusing to sign"
        )
      }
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

  /**
    * Sign under file locks while enforcing agreement with an external HMAC-authenticated freshness
    * journal in `journalDir`. `journalDir` must already exist and must not overlap the keystore
    * directory. When a new leaf reservation is required, the external freshness journal is persisted
    * and fsynced BEFORE the keystore envelope, and both are persisted BEFORE invoking the signer.
    */
  def signAndPersistWithReuseGuard(path: Path, journalDir: Path, passphrase: Array[Char], leafIndex: Int, digest: Array[Byte],
      checkIdentity: KeystoreEnvelope => Unit = _ => (),
      beforePersist: KeystoreEnvelope => Unit = _ => (),
      retireRemaining: Boolean = false): Try[(WotsPlus.SignatureBundle, KeystoreEnvelope)] = Try(synchronized {
    val file = path.toRealPath()
    val ksParent = file.getParent
    val jDirNorm = journalDir.toAbsolutePath.normalize()
    if (!Files.exists(jDirNorm) || !Files.isDirectory(jDirNorm)) {
      throw new SecurityException(
        "Missing external freshness journal directory; initialize or reconcile before stateful signing"
      )
    }
    val realJDir = jDirNorm.toRealPath()
    if (ksParent == null || realJDir == ksParent || realJDir.startsWith(ksParent) || ksParent.startsWith(realJDir)) {
      throw new SecurityException(
        "External freshness journal directory must not overlap with the keystore directory"
      )
    }
    val preEnv = loadEnvelope(file)
    val jPath = externalJournalPath(realJDir, preEnv)
    if (!Files.exists(jPath)) {
      throw new SecurityException(
        "Missing external freshness journal; initialize or reconcile against an off-backup record before stateful signing"
      )
    }
    val realJParent = jPath.toRealPath().getParent
    if (realJParent == null || realJParent == ksParent || realJParent.startsWith(ksParent) || ksParent.startsWith(realJParent)) {
      throw new SecurityException(
        "External freshness journal file must not resolve inside the keystore directory"
      )
    }
    // Fixed lock order (external journal lock -> keystore lock) avoids deadlock across copied keystores.
    val jLockChannel = FileChannel.open(
      jPath.resolveSibling(jPath.getFileName.toString + ".lock"),
      StandardOpenOption.CREATE, StandardOpenOption.WRITE
    )
    try {
      val jLock = jLockChannel.lock()
      try {
        val ksLockChannel = FileChannel.open(
          file.resolveSibling(file.getFileName.toString + ".lock"),
          StandardOpenOption.CREATE, StandardOpenOption.WRITE
        )
        try {
          val ksLock = ksLockChannel.lock()
          try {
            val env = loadEnvelope(file)
            if (externalJournalPath(realJDir, env) != jPath) {
              throw new SecurityException("Keystore identity changed concurrently; retry")
            }
            checkIdentity(env)
            val lastLeaf = (1 << env.treeDepth) - 1
            require(digest.length == 32 && leafIndex >= 0 && leafIndex <= lastLeaf)
            val snapDigest = digest.clone()
            val digestHex = Base16.encode(snapDigest)
            require(digestHex != RetiredLeaf, "Invalid outputs digest")
            val (seed, ledger) = open(env, passphrase)
            try {
              val extLedger = loadAndVerifyExternalJournal(jPath, env, seed)
              if (ledger != extLedger) {
                throw new SecurityException(
                  "Keystore ledger disagrees with external freshness journal (possible restored backup or copied keystore); refusing to sign"
                )
              }
              requireLeafAvailable(ledger, leafIndex, digestHex)
              val tree = verifiedTree(env, seed)
              beforePersist(env)
              val reserved = ledger.updated(leafIndex, digestHex)
              val next = if (retireRemaining && !reserved.contains(lastLeaf)) reserved.updated(lastLeaf, RetiredLeaf) else reserved
              val updated = if (next == ledger) env else seal(env, passphrase, seed, next)
              persistThenSign(env, updated, nextEnv => {
                // Persist external journal first: if saving the keystore fails next, the mismatch fails closed.
                writeAtomic(jPath, formatExternalJournal(nextEnv, seed, next))
                saveEnvelope(file, nextEnv)
              }) {
                tree.signOutputs(leafIndex, snapDigest)
              }
            } finally java.util.Arrays.fill(seed, 0.toByte)
          } finally ksLock.release()
        } finally ksLockChannel.close()
      } finally jLock.release()
    } finally jLockChannel.close()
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
