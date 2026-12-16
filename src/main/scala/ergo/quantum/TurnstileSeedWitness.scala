package ergo.quantum

import org.ergoplatform.{ErgoAddressEncoder, ErgoBox, ErgoBoxCandidate, UnsignedErgoLikeTransaction, UnsignedInput}
import scorex.crypto.hash.Blake2b256
import scorex.util.encode.Base16
import sigma.VersionContext
import sigma.ast.{ErgoTree, SSigmaProp}
import sigma.crypto.CryptoConstants
import sigma.data.{CSigmaProp, ProveDlog, SigmaBoolean}
import sigma.interpreter.ContextExtension
import sigma.serialization.{DataSerializer, GroupElementSerializer, SigmaSerializer}

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Arrays
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
  * Executable reference specification, witness generator, and circuit-workload oracle for an
  * Ergo Layer 1 Lane 3 Proof-of-Seed-Knowledge Turnstile.
  *
  * Relationship to Layer 1 Revision 5 (`DRAFT-EIP-LAYER1-DORMANT-BREAKGLASS.md` Section 4.4)
  * and `EIP-0045` (`ergoplatform/eips#103`, `efa121b`):
  *   - Reuses Rev 5 Section 4.4's `pathCommit`, `recoveryDigest`, `authTag`, and dual-profile
  *     `#1627` BIP32 derivation rules (`Profile 0` and `Profile 1`).
  *   - Records four explicit proposed deviations / extensions relative to Rev 5 (documented in
  *     `docs/TURNSTILE-PROOF-OF-SEED-STARK-DESIGN.md` Section 2.3):
  *       1. Source-pinned `Profile 2` (`pathTag = 2`, 2019 `usePreEip3Derivation = true`: master
  *          root `m` at `index = 0` and non-hardened sequential children `m/1, m/2, ...` at
  *          `index >= 1`, with upstream `m` and `m/1` vectors pinned from `ergoplatform/ergo@c1a69f65`
  *          `DerivationPathSpec` alongside `ExtendedSecretKeySpec` `#1627` vectors in the same repo),
  *          proposed for admission into Rev 5 (not yet admitted in Rev 5 Section 4.4).
  *       2. Multi-chunk `EIP-0045` `ContextExtension` transport (`4-5` x `65,535 B` chunks) as
  *          the separately specified compatible carrier required by Rev 5 Section 4.4 (deviating
  *          from Rev 5 Section 4.1's `65,535 B` single-input limit).
  *       3. Direct miner inclusion (`POST /mining/candidateWithTxs`, unchanged `96 KiB` P2P
  *          relay) replacing Rev 5's P2P relay gate.
  *       4. Batched 1-to-1 consensus authority-leaf binding (`verifyAuthorityBindings`) extending
  *          Rev 5's single-leaf description across `1..64` `(pk_j, pathCommit_j)` pairs.
  *
  * Non-circular `recoveryDigest` rule (Rev 5 Section 4.4):
  *   - Ergo's `bytesToSign` serializes input `ContextExtension` variables. Proof-chunk variables
  *     and Lane 3 `authTag` bytes MUST be stripped from `bytesToSign` (via
  *     `encodeStrippedTxPreimage`) and excluded from `canonicalAuthRecord` before hashing
  *     `recoveryDigest`, so the proof commits to the transaction without hashing itself.
  *
  * Security boundary:
  *   - This module executes the native ground-truth relation (witness generation + verification
  *     oracle), negative unit tests (including a leaked-`xpub` seed-substitution check), and exact
  *     SHA-512 / `secp256k1` / block-capacity calculators. It is NOT a ZK-STARK prover or verifier.
  */
object TurnstileSeedWitness {

  final val PathTagCanonicalPadded: Byte = 0.toByte
  final val PathTagPre1627Compact: Byte  = 1.toByte
  /**
    * 2019 Ergo Node `usePreEip3Derivation = true` profile (`sigmastate-interpreter@baa61031` SDK
    * definitions `wallet.Constants.preEip3DerivationPath = m/1` and `DerivationPath.nextPath`,
    * consumed by `ergoplatform/ergo@c1a69f65` `ErgoWalletSupport.scala`):
    *   - `account = 0, change = 0, index = 0` -> master root `m` (unlock address #0 / default change)
    *   - `account = 0, change = 0, index = k` (`k >= 1`) -> non-hardened single-edge child `m/k`
    *     (`m/1, m/2, m/3, ...`).
    * Non-hardened `m/k` hashes the 33-byte compressed master public key and is immune to `#1627`.
    */
  final val PathTagPreEip3Legacy: Byte   = 2.toByte
  /** Backward-compatible alias for `PathTagPreEip3Legacy`. */
  final val PathTagLegacyRootM: Byte     = PathTagPreEip3Legacy

  final val MaxBatchKeys: Int = 64
  final val HardenedBit: Int  = 0x80000000
  final val PurposeBip44: Int = 44
  final val CoinTypeErgo: Int = 429

  // Mainnet consensus & EIP-0045 (efa121b, 2026-12-09) transport constants
  final val MainnetMaxBlockSize: Int        = 1_271_009
  final val MainnetMaxBlockCost: Int        = 8_001_091
  final val MainnetBlocksPerDay: Int        = 720
  final val DefaultP2PRelayCapBytes: Int    = 98_304 // 96 KiB unchanged P2P relay
  final val Eip0045ChunkMaxBytes: Int       = 65_535
  final val ZiskStirExpectedProofBytes: Int = 249_856 // 244.00 KiB scenario modeling assumption (EIP-0045 observed: 249,280 B)
  final val ZiskStirAtMostProofBytes: Int   = 299_712 // 292.69 KiB bare wire AtMost (5 chunks)

  private val Bip32SeedKey: Array[Byte] = "Bitcoin seed".getBytes(StandardCharsets.US_ASCII)
  private val TagPathV1: Array[Byte]    = "ERGO_L1_PATH_V1".getBytes(StandardCharsets.US_ASCII)
  private val TagRecover03: Array[Byte] = "ERGO_L1_RECOVER03_V1".getBytes(StandardCharsets.US_ASCII)
  private val TagL3Auth: Array[Byte]    = "ERGO_L1_L3_AUTH_V1".getBytes(StandardCharsets.US_ASCII)
  private val TagStrippedTx: Array[Byte] = "ERGO_L1_STRIPPED_TX_V1".getBytes(StandardCharsets.US_ASCII)

  final val CurveN: BigInteger =
    new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)

  final case class Bip32Node(secretKey: BigInteger, chainCode: Array[Byte], depth: Int) {
    require(secretKey.signum() > 0 && secretKey.compareTo(CurveN) < 0, "Scalar out of [1, n-1]")
    require(chainCode.length == 32, s"Expected 32-byte chain code, got ${chainCode.length}")
    require(depth >= 0, s"Depth must be non-negative, got $depth")

    def compressedPubKey: Array[Byte] = pointFromScalar(secretKey)
    def secretKey32: Array[Byte]      = ser256(secretKey)
  }

  final case class Lane3LeafSpec(pathTag: Byte, account: Int, change: Byte, index: Int) {
    def validate: Either[String, Unit] = {
      if (pathTag != PathTagCanonicalPadded && pathTag != PathTagPre1627Compact && pathTag != PathTagLegacyRootM) {
        Left(s"Unsupported pathTag: $pathTag")
      } else if (account < 0 || index < 0) {
        Left(s"Account ($account) and index ($index) must be in 0..2^31-1")
      } else if (change != 0.toByte && change != 1.toByte) {
        Left(s"Change must be 0 or 1, got $change")
      } else if (pathTag == PathTagPreEip3Legacy && (account != 0 || change != 0.toByte)) {
        Left("Pre-EIP-3 profile (pathTag=2) requires account=0 and change=0 (index=0 for m, index>=1 for m/index)")
      } else {
        Right(())
      }
    }

    /** Exact 10-byte canonical encoding: `u8(pathTag) || u32be(account) || u8(change) || u32be(index)`. */
    def encodeTuple: Array[Byte] = {
      val buf = ByteBuffer.allocate(10)
      buf.put(pathTag)
      buf.putInt(account)
      buf.put(change)
      buf.putInt(index)
      buf.array()
    }
  }

  final case class ContextVarEntry(varId: Byte, valueBytes: Array[Byte])

  final case class Lane3LeafPublic(
      compressedPk: Array[Byte],
      pathCommit: Array[Byte]
  )

  /** Rev 5 Lane 3 authority leaf (`pk[33] || destSpecHash[32] || pathCommit[32]`) binding each key to a destination policy. */
  final case class Lane3AuthorityLeaf(
      compressedPk: Array[Byte],
      destSpecHash32: Array[Byte],
      pathCommit: Array[Byte]
  ) {
    def encodeRev5Leaf: Either[String, Array[Byte]] = {
      if (compressedPk == null || compressedPk.length != 33) Left("Expected 33-byte compressedPk")
      else if (destSpecHash32 == null || destSpecHash32.length != 32) Left("Expected 32-byte destSpecHash")
      else if (pathCommit == null || pathCommit.length != 32) Left("Expected 32-byte pathCommit")
      else {
        val out = new Array[Byte](97)
        System.arraycopy(compressedPk, 0, out, 0, 33)
        System.arraycopy(destSpecHash32, 0, out, 33, 32)
        System.arraycopy(pathCommit, 0, out, 65, 32)
        Right(out)
      }
    }
  }

  final case class Lane3PublicStatement(
      recoveryDigest: Array[Byte],
      authTag: Array[Byte],
      leaves: Vector[Lane3LeafPublic],
      applicationPayload: Array[Byte]
  )

  final case class Lane3PrivateWitness(
      seed64: Array[Byte],
      leaves: Vector[Lane3LeafSpec],
      salts32: Vector[Array[Byte]]
  )

  /**
    * Exact SHA-512 compression counts under BOTH consistent accounting models:
    *   - Consistent midstate model: constant keys (`"Bitcoin seed"`, `"ERGO_L1_L3_AUTH_V1"`)
    *     precompute ipad/opad midstates outside the circuit (`2` compressions/HMAC); each unique
    *     in-circuit secret HMAC key pays `2` midstate setup compressions once + `2` per evaluation
    *     (message length `<= 111 B`, since SHA-512 uses a 128 B block with `>= 17 B` padding).
    *     For PBKDF2-HMAC-SHA512 (2,048 rounds, single 64 B DK block), a `<= 128 B` mnemonic pays
    *     `2 + 2048 * 2 = 4,098` compressions (a `129..215 B` 24-word mnemonic pays `+2` = `4,100`
    *     to pre-hash the password key).
    *   - Naive uncached model: every HMAC-SHA512 pays `4` compressions (`2` inner + `2` outer),
    *     and PBKDF2 pays `2,048 * 4 = 8,192` compressions (`+2` if mnemonic `> 128 B`).
    */
  final case class CircuitWorkload(
      keyCount: Int,
      distinctProfiles: Int,
      distinctAccounts: Int,
      distinctChangeBranches: Int,
      includePbkdf2Mnemonic: Boolean,
      mnemonicOver128Bytes: Boolean,
      pbkdf2MidstateComps: Long,
      bip32MidstateComps: Long,
      authTagMidstateComps: Long,
      totalMidstateSha512Comps: Long,
      pbkdf2NaiveComps: Long,
      bip32NaiveComps: Long,
      authTagNaiveComps: Long,
      totalNaiveSha512Comps: Long,
      secp256k1ScalarMuls: Int,
      blake2b256Compressions: Int
  )

  final case class MigrationProjection(
      totalAddresses: Int,
      batchSize: Int,
      proofBytes: Int,
      proofChunkCount: Int,
      txWireBytes: Int,
      sizeBoundTxsPerBlock: Int,
      costBoundTxsPerBlock: Option[Int],
      txsPerBlock: Int,
      addressesPerBlock: Int,
      blocksRequired: Long,
      hoursRequired: Double,
      amortizedProofBytesPerAddr: Int,
      fits96KiBP2PRelay: Boolean
  )

  private def hmacSha512(key: Array[Byte], data: Array[Byte]): Array[Byte] = {
    val mac = Mac.getInstance("HmacSHA512")
    mac.init(new SecretKeySpec(key, "HmacSHA512"))
    mac.doFinal(data)
  }

  def ser256(k: BigInteger): Array[Byte] = {
    require(k.signum() > 0 && k.compareTo(CurveN) < 0, "Scalar out of [1, n-1]")
    val raw = k.toByteArray
    val out = new Array[Byte](32)
    if (raw.length == 33 && raw(0) == 0) {
      System.arraycopy(raw, 1, out, 0, 32)
    } else if (raw.length <= 32) {
      System.arraycopy(raw, 0, out, 32 - raw.length, raw.length)
    } else {
      throw new IllegalArgumentException(s"Unexpected scalar byte length: ${raw.length}")
    }
    out
  }

  /** Shortest unsigned big-endian byte encoding (matches pre-#1627 Sigma `ExtendedSecretKey`). */
  def serShortestUnsigned(k: BigInteger): Array[Byte] = {
    require(k.signum() > 0 && k.compareTo(CurveN) < 0, "Scalar out of [1, n-1]")
    val raw = k.toByteArray
    if (raw.length > 1 && raw(0) == 0) Arrays.copyOfRange(raw, 1, raw.length)
    else raw
  }

  def pointFromScalar(k: BigInteger): Array[Byte] = {
    require(k.signum() > 0 && k.compareTo(CurveN) < 0, "Scalar out of [1, n-1]")
    val pt = CryptoConstants.dlogGroup.exponentiate(CryptoConstants.dlogGroup.generator, k)
    GroupElementSerializer.toBytes(pt)
  }

  /** Encode a 33-byte compressed SEC1 public key into canonical Ergo P2PK `ErgoTree` (`0008cd<33B>`). */
  def p2pkErgoTreeBytes(compressedPk33: Array[Byte]): Array[Byte] = {
    require(compressedPk33 != null && compressedPk33.length == 33, "Expected 33-byte compressed pubkey")
    val pt   = GroupElementSerializer.parse(sigma.serialization.SigmaSerializer.startReader(compressedPk33))
    val prop = ProveDlog(pt)
    val tree = VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(0.toByte), prop)
    }
    tree.bytes
  }

  def p2pkMainnetAddress(compressedPk33: Array[Byte]): String = {
    val enc  = new ErgoAddressEncoder(ErgoAddressEncoder.MainnetNetworkPrefix)
    val tree = sigma.serialization.ErgoTreeSerializer.DefaultSerializer.deserializeErgoTree(p2pkErgoTreeBytes(compressedPk33))
    enc.fromProposition(tree).get.toString
  }

  /** BIP32 master node from a 64-byte post-PBKDF2 BIP39 seed `S`. */
  def deriveMaster(seed64: Array[Byte]): Either[String, Bip32Node] = {
    if (seed64 == null || seed64.length != 64) {
      Left(s"Expected 64-byte BIP39 seed, got ${if (seed64 == null) -1 else seed64.length}")
    } else {
      val i  = hmacSha512(Bip32SeedKey, seed64)
      val k  = new BigInteger(1, Arrays.copyOfRange(i, 0, 32))
      val cc = Arrays.copyOfRange(i, 32, 64)
      if (k.signum() <= 0 || k.compareTo(CurveN) >= 0) Left("Master scalar out of [1, n-1]")
      else Right(Bip32Node(k, cc, depth = 0))
    }
  }

  /** Hardened BIP32 child derivation with strict consensus checks (no silent index skipping). */
  def deriveHardenedChild(parent: Bip32Node, index: Int, pathTag: Byte): Either[String, Bip32Node] = {
    if (parent == null) return Left("Parent node is null")
    if (index < 0) return Left(s"Hardened index must be in 0..2^31-1, got $index")
    val keyBytes =
      if (pathTag == PathTagPre1627Compact && parent.depth > 0) serShortestUnsigned(parent.secretKey)
      else ser256(parent.secretKey)

    val data = new Array[Byte](1 + keyBytes.length + 4)
    data(0) = 0x00.toByte
    System.arraycopy(keyBytes, 0, data, 1, keyBytes.length)
    ByteBuffer.wrap(data, 1 + keyBytes.length, 4).putInt(index | HardenedBit)

    val i  = hmacSha512(parent.chainCode, data)
    val iL = new BigInteger(1, Arrays.copyOfRange(i, 0, 32))
    if (iL.compareTo(CurveN) >= 0) return Left("Hardened CKD IL >= n")
    val childK = iL.add(parent.secretKey).mod(CurveN)
    if (childK.signum() == 0) return Left("Hardened CKD produced zero scalar")
    Right(Bip32Node(childK, Arrays.copyOfRange(i, 32, 64), parent.depth + 1))
  }

  /** Non-hardened BIP32 child derivation with strict consensus checks. */
  def deriveNonHardenedChild(parent: Bip32Node, index: Int): Either[String, Bip32Node] = {
    if (parent == null) return Left("Parent node is null")
    if (index < 0) return Left(s"Non-hardened index must be in 0..2^31-1, got $index")
    val pub33 = parent.compressedPubKey
    val data  = new Array[Byte](37)
    System.arraycopy(pub33, 0, data, 0, 33)
    ByteBuffer.wrap(data, 33, 4).putInt(index)

    val i  = hmacSha512(parent.chainCode, data)
    val iL = new BigInteger(1, Arrays.copyOfRange(i, 0, 32))
    if (iL.compareTo(CurveN) >= 0) return Left("Non-hardened CKD IL >= n")
    val childK = iL.add(parent.secretKey).mod(CurveN)
    if (childK.signum() == 0) return Left("Non-hardened CKD produced zero scalar")
    Right(Bip32Node(childK, Arrays.copyOfRange(i, 32, 64), parent.depth + 1))
  }

  /** Derive the depth-3 hardened EIP-3 account node `m/44'/429'/account'`. */
  def deriveAccountNode(seed64: Array[Byte], pathTag: Byte, account: Int): Either[String, Bip32Node] = {
    if (pathTag != PathTagCanonicalPadded && pathTag != PathTagPre1627Compact) {
      return Left(s"Account node only applies to BIP44 profiles (0 or 1), got $pathTag")
    }
    for {
      m    <- deriveMaster(seed64)
      k44  <- deriveHardenedChild(m, PurposeBip44, pathTag)
      k429 <- deriveHardenedChild(k44, CoinTypeErgo, pathTag)
      kAcc <- deriveHardenedChild(k429, account, pathTag)
    } yield kAcc
  }

  /** Derive a complete Ergo leaf node for any supported Lane 3 profile (0, 1, or proposed 2). */
  def deriveLeafNode(seed64: Array[Byte], spec: Lane3LeafSpec): Either[String, Bip32Node] = {
    if (spec == null) return Left("Leaf spec is null")
    spec.validate.flatMap { _ =>
      if (spec.pathTag == PathTagPreEip3Legacy) {
        if (spec.index == 0) {
          deriveMaster(seed64)
        } else {
          for {
            m     <- deriveMaster(seed64)
            child <- deriveNonHardenedChild(m, spec.index)
          } yield child
        }
      } else {
        for {
          acc <- deriveAccountNode(seed64, spec.pathTag, spec.account)
          ch  <- deriveNonHardenedChild(acc, spec.change & 0xff)
          key <- deriveNonHardenedChild(ch, spec.index)
        } yield key
      }
    }
  }

  /** Public-only non-hardened child derivation from an exported depth-3/4 `xpub = (pub33, cc32)`. */
  def derivePublicChildFromXpub(
      parentPub33: Array[Byte],
      parentChainCode32: Array[Byte],
      index: Int
  ): Either[String, (Array[Byte], Array[Byte])] = {
    if (parentPub33 == null || parentChainCode32 == null || parentPub33.length != 33 || parentChainCode32.length != 32 || index < 0) {
      return Left("Invalid xpub inputs")
    }
    val parentPt =
      try {
        val pt = GroupElementSerializer.parse(sigma.serialization.SigmaSerializer.startReader(parentPub33))
        if (pt == CryptoConstants.dlogGroup.identity) return Left("Parent pubkey is identity")
        pt
      } catch {
        case e: Throwable => return Left(s"Invalid SEC1 parent pubkey: ${e.getMessage}")
      }

    val data = new Array[Byte](37)
    System.arraycopy(parentPub33, 0, data, 0, 33)
    ByteBuffer.wrap(data, 33, 4).putInt(index)

    val i  = hmacSha512(parentChainCode32, data)
    val iL = new BigInteger(1, Arrays.copyOfRange(i, 0, 32))
    if (iL.compareTo(CurveN) >= 0) return Left("Public CKD IL >= n")

    val tweakPt = CryptoConstants.dlogGroup.exponentiate(CryptoConstants.dlogGroup.generator, iL)
    val childPt = CryptoConstants.dlogGroup.multiplyGroupElements(tweakPt, parentPt)
    if (childPt == CryptoConstants.dlogGroup.identity) return Left("Public CKD produced identity")
    Right((GroupElementSerializer.toBytes(childPt), Arrays.copyOfRange(i, 32, 64)))
  }

  /**
    * Constructs a proposed non-circular stripped transaction preimage for `recoveryDigest` by
    * dropping designated proof-chunk and Lane 3 credential `ContextExtension` variable slots
    * (Rev 5 Section 4.4: "Exclude proof and tag bytes from their own preimage") while retaining
    * every non-excluded extension variable, input box ID, data input, output, fee, and token multiset.
    *
    * Proposed serialization deviation relative to legacy Ergo `bytesToSign`: wraps an explicit
    * domain tag `ERGO_L1_STRIPPED_TX_V1` around the extension-free unsigned body plus canonical
    * sorted non-excluded extension entries (`u32be` counts and byte lengths). A consensus-frozen
    * Layer 1 implementation must either standardize this wrapper or serialize directly through
    * Ergo's legacy `UnsignedErgoLikeTransactionSerializer` with excluded extension slots stripped.
    */
  def encodeStrippedTxPreimage(
      baseUnsignedBodyWithoutExtensions: Array[Byte],
      inputsExtensions: Vector[Vector[ContextVarEntry]],
      excludedProofVarIds: Set[Byte]
  ): Either[String, Array[Byte]] = {
    if (baseUnsignedBodyWithoutExtensions == null || inputsExtensions == null || excludedProofVarIds == null) {
      return Left("Null argument to encodeStrippedTxPreimage")
    }
    val filtered = inputsExtensions.map { ext =>
      if (ext == null) return Left("Null input extension vector")
      val kept = ext.filter { e =>
        if (e == null || e.valueBytes == null) return Left("Null ContextVarEntry")
        !excludedProofVarIds.contains(e.varId)
      }
      val sorted = kept.sortBy(e => e.varId & 0xff)
      var idx = 1
      while (idx < sorted.size) {
        if (sorted(idx).varId == sorted(idx - 1).varId) {
          return Left(s"Duplicate ContextExtension varId ${sorted(idx).varId & 0xff}")
        }
        idx += 1
      }
      sorted
    }

    var totalLen = TagStrippedTx.length + 4 + baseUnsignedBodyWithoutExtensions.length + 4
    filtered.foreach { ext =>
      totalLen += 4
      ext.foreach { e =>
        totalLen += 1 + 4 + e.valueBytes.length
      }
    }
    val buf = ByteBuffer.allocate(totalLen)
    buf.put(TagStrippedTx)
    buf.putInt(baseUnsignedBodyWithoutExtensions.length)
    buf.put(baseUnsignedBodyWithoutExtensions)
    buf.putInt(filtered.size)
    filtered.foreach { ext =>
      buf.putInt(ext.size)
      ext.foreach { e =>
        buf.put(e.varId)
        buf.putInt(e.valueBytes.length)
        buf.put(e.valueBytes)
      }
    }
    Right(buf.array())
  }

  /** Exact Layer 1 Rev 5 Section 4.4 path commitment: `Blake2b256("ERGO_L1_PATH_V1" || salt32 || tuple10)`. */
  def computePathCommit(salt32: Array[Byte], spec: Lane3LeafSpec): Array[Byte] = {
    require(salt32 != null && salt32.length == 32, "Expected 32-byte salt")
    require(spec != null, "Leaf spec is null")
    val tuple = spec.encodeTuple
    val buf   = new Array[Byte](TagPathV1.length + 32 + tuple.length)
    System.arraycopy(TagPathV1, 0, buf, 0, TagPathV1.length)
    System.arraycopy(salt32, 0, buf, TagPathV1.length, 32)
    System.arraycopy(tuple, 0, buf, TagPathV1.length + 32, tuple.length)
    Blake2b256.hash(buf)
  }

  /**
    * Exact Layer 1 Rev 5 Section 4.4 recovery digest:
    *   `Blake2b256("ERGO_L1_RECOVER03_V1" || u8(networkPrefix) || strippedBytesToSign || B(canonicalAuthRecord))`
    * where `B(x) = u32be(|x|) || x`, and BOTH `strippedBytesToSign` and `canonicalAuthRecord`
    * MUST exclude STARK proof-chunk bytes and `authTag` bytes from their preimages.
    */
  def computeRecoveryDigest(
      networkPrefix: Byte,
      strippedBytesToSign: Array[Byte],
      canonicalAuthRecordWithoutProofOrTag: Array[Byte]
  ): Array[Byte] = {
    require(strippedBytesToSign != null && canonicalAuthRecordWithoutProofOrTag != null)
    val buf = ByteBuffer.allocate(
      TagRecover03.length + 1 + strippedBytesToSign.length + 4 + canonicalAuthRecordWithoutProofOrTag.length
    )
    buf.put(TagRecover03)
    buf.put(networkPrefix)
    buf.put(strippedBytesToSign)
    buf.putInt(canonicalAuthRecordWithoutProofOrTag.length)
    buf.put(canonicalAuthRecordWithoutProofOrTag)
    Blake2b256.hash(buf.array())
  }

  /** Exact Layer 1 Rev 5 Section 4.4 secret seed-bound tag: `HMAC-SHA512(HMAC-SHA512("ERGO_L1_L3_AUTH_V1", S), recoveryDigest)`. */
  def computeAuthTag(seed64: Array[Byte], recoveryDigest32: Array[Byte]): Array[Byte] = {
    require(seed64 != null && seed64.length == 64, "Expected 64-byte seed")
    require(recoveryDigest32 != null && recoveryDigest32.length == 32, "Expected 32-byte recoveryDigest")
    val authKey = hmacSha512(TagL3Auth, seed64)
    hmacSha512(authKey, recoveryDigest32)
  }

  /**
    * Canonical application payload layout carried inside EIP-0045 `ErgoStatementV1` (`applicationPayload`):
    *   `u8(version = 1) || recoveryDigest[32] || authTag[64] || u16be(M) || concat_{j=0..M-1}(pk_j[33] || pathCommit_j[32])`
    */
  def encodeApplicationPayload(
      recoveryDigest32: Array[Byte],
      authTag64: Array[Byte],
      leaves: Vector[Lane3LeafPublic]
  ): Array[Byte] = {
    require(recoveryDigest32 != null && recoveryDigest32.length == 32)
    require(authTag64 != null && authTag64.length == 64)
    require(leaves != null && leaves.nonEmpty && leaves.size <= MaxBatchKeys)
    val totalLen = 1 + 32 + 64 + 2 + leaves.size * (33 + 32)
    val buf      = ByteBuffer.allocate(totalLen)
    buf.put(1.toByte)
    buf.put(recoveryDigest32)
    buf.put(authTag64)
    buf.putShort(leaves.size.toShort)
    var i = 0
    while (i < leaves.size) {
      val l = leaves(i)
      require(l != null && l.compressedPk != null && l.pathCommit != null && l.compressedPk.length == 33 && l.pathCommit.length == 32)
      buf.put(l.compressedPk)
      buf.put(l.pathCommit)
      i += 1
    }
    buf.array()
  }

  /**
    * Proposed batched extension to Layer 1 Rev 5 Section 4.4: verifies consensus-level 1-to-1
    * binding between each STARK public leaf `(pk_j, pathCommit_j)`, the corresponding covered
    * legacy P2PK input proposition (`0008cd || pk_j`), and the Rev 5 Lane 3 authority leaf
    * (`pk_j || destSpecHash_j || pathCommit_j`).
    */
  def verifyAuthorityBindings(
      pub: Lane3PublicStatement,
      coveredInputPropositions: Vector[Array[Byte]],
      authorityLeaves: Vector[Lane3AuthorityLeaf]
  ): Either[String, Unit] = {
    if (pub == null || pub.leaves == null || coveredInputPropositions == null || authorityLeaves == null) {
      return Left("Null argument to verifyAuthorityBindings")
    }
    if (pub.leaves.isEmpty || coveredInputPropositions.size != pub.leaves.size || authorityLeaves.size != pub.leaves.size) {
      return Left("Leaf / covered-input / authority-leaf count mismatch")
    }
    var i = 0
    while (i < pub.leaves.size) {
      val stLeaf  = pub.leaves(i)
      val prop    = coveredInputPropositions(i)
      val auth    = authorityLeaves(i)
      if (stLeaf == null || stLeaf.compressedPk == null || stLeaf.pathCommit == null || prop == null || auth == null) {
        return Left(s"Null binding element at index $i")
      }
      if (stLeaf.compressedPk.length != 33 || stLeaf.pathCommit.length != 32) {
        return Left(s"Malformed public leaf at index $i")
      }
      if (auth.encodeRev5Leaf.isLeft) {
        return Left(s"Malformed authority leaf at index $i")
      }
      val expectedProp = new Array[Byte](36)
      expectedProp(0) = 0x00.toByte
      expectedProp(1) = 0x08.toByte
      expectedProp(2) = 0xcd.toByte
      System.arraycopy(stLeaf.compressedPk, 0, expectedProp, 3, 33)
      if (!MessageDigest.isEqual(prop, expectedProp)) {
        return Left(s"Covered input $i proposition does not match 0008cd || pk_$i")
      }
      if (!MessageDigest.isEqual(auth.compressedPk, stLeaf.compressedPk)) {
        return Left(s"Authority leaf $i pubkey does not match statement pk_$i")
      }
      if (!MessageDigest.isEqual(auth.pathCommit, stLeaf.pathCommit)) {
        return Left(s"Authority leaf $i pathCommit does not match statement pathCommit_$i")
      }
      i += 1
    }
    Right(())
  }

  /** Canonical Sigma v6 `SigmaBoolean` serializer (34 bytes `0xcd || pk33` for `ProveDlog`). */
  def serializeReducedSigmaBoolean(sb: SigmaBoolean): Array[Byte] = {
    val w = SigmaSerializer.startWriter()
    DataSerializer.serialize[SSigmaProp.type](CSigmaProp(sb), SSigmaProp, w)
    w.toBytes
  }

  /**
    * Full Rev 5 Section 4.1 / 4.4 Lane 3 transaction binding check: verifies 1-to-1 pubkey/pathCommit
    * authority binding, exact 34-byte serialized reduced `SigmaBoolean` (`ProveDlog`) hashing in each
    * `InputAuthRecord`, canonical 40-byte `destSpecHash || u64be(feeDebit)` allocations, per-input
    * `maxFeePpm` and whole-tx `maxTxFeeNanoErg` caps, total fee conservation, and exact sweep-output
    * destination script + value agreement against the real transaction outputs.
    */
  def verifyAuthorityAndDestinationBindings(
      pub: Lane3PublicStatement,
      coveredInputPropositions: Vector[Array[Byte]],
      coveredInputValuesNano: Vector[Long],
      authorityLeaves: Vector[Lane3AuthorityLeaf],
      inputRecords: Seq[Layer1BreakGlassModel.InputAuthRecord],
      expectedDestSpec: Layer1BreakGlassModel.DestSpec,
      sweepOutput: ErgoBoxCandidate,
      feeOutput: ErgoBoxCandidate
  ): Either[String, Unit] = {
    verifyAuthorityBindings(pub, coveredInputPropositions, authorityLeaves).left.foreach(err => return Left(err))
    if (coveredInputValuesNano == null || coveredInputValuesNano.size != pub.leaves.size) {
      return Left("coveredInputValuesNano count mismatch")
    }
    if (inputRecords == null || inputRecords.size != pub.leaves.size) {
      return Left("inputRecords count mismatch")
    }
    if (expectedDestSpec == null || sweepOutput == null || feeOutput == null) {
      return Left("Null destination spec or output candidate")
    }
    val expectedDestHash = expectedDestSpec.destSpecHash
    var totalInputNano = BigInt(0)
    var totalFeeDebitNano = BigInt(0)
    var i = 0
    while (i < pub.leaves.size) {
      val rec = inputRecords(i)
      val auth = authorityLeaves(i)
      val inVal = coveredInputValuesNano(i)
      if (inVal <= 0L) return Left(s"Non-positive input value at index $i")
      totalInputNano += BigInt(inVal)
      if (totalInputNano > BigInt(Long.MaxValue)) return Left("Aggregate input value exceeds signed 64-bit Long.MaxValue")
      if (rec.inputIndex != i || rec.inputRole != 1.toByte) {
        return Left(s"Unexpected inputIndex/inputRole in InputAuthRecord $i")
      }
      val reducedSigma34 = serializeReducedSigmaBoolean(
        ProveDlog(GroupElementSerializer.fromBytes(pub.leaves(i).compressedPk))
      )
      if (reducedSigma34.length != 34) {
        return Left(s"Expected 34-byte serialized reduced ProveDlog, got ${reducedSigma34.length}")
      }
      val expectedReducedHash = Blake2b256.hash(reducedSigma34)
      if (!MessageDigest.isEqual(rec.reducedSigmaHash32, expectedReducedHash)) {
        return Left(s"InputAuthRecord $i reducedSigmaHash32 does not match Blake2b256(34-byte ProveDlog)")
      }
      if (rec.leaves.size != 1 || rec.leaves.head.lane != 3.toByte) {
        return Left(s"InputAuthRecord $i must declare a single Lane 3 authority leaf")
      }
      val expectedAuthBytes = auth.encodeRev5Leaf.fold(err => return Left(err), identity)
      if (!MessageDigest.isEqual(rec.leaves.head.authority, expectedAuthBytes)) {
        return Left(s"InputAuthRecord $i authority bytes do not match authorityLeaves($i)")
      }
      if (!MessageDigest.isEqual(auth.destSpecHash32, expectedDestHash)) {
        return Left(s"Authority leaf $i destSpecHash32 does not match expectedDestSpec")
      }
      if (rec.allocation == null || rec.allocation.length != 40) {
        return Left(s"InputAuthRecord $i allocation must be 40 bytes (destSpecHash || u64be(feeDebit))")
      }
      val allocDestHash = Arrays.copyOfRange(rec.allocation, 0, 32)
      if (!MessageDigest.isEqual(allocDestHash, expectedDestHash)) {
        return Left(s"InputAuthRecord $i allocation destSpecHash mismatch")
      }
      val feeDebit = ByteBuffer.wrap(rec.allocation, 32, 8).getLong
      val maxPerInputPpmFee = (BigInt(inVal) * BigInt(expectedDestSpec.maxFeePpm)) / BigInt(1_000_000L)
      if (feeDebit < 0L || feeDebit > inVal || BigInt(feeDebit) > maxPerInputPpmFee) {
        return Left(s"InputAuthRecord $i feeDebit ($feeDebit) violates per-input balance or maxFeePpm bound ($maxPerInputPpmFee)")
      }
      totalFeeDebitNano += BigInt(feeDebit)
      if (totalFeeDebitNano > BigInt(Long.MaxValue)) return Left("Aggregate feeDebit exceeds signed 64-bit Long.MaxValue")
      i += 1
    }
    if (!MessageDigest.isEqual(feeOutput.ergoTree.bytes, QuantumVaultContracts.CanonicalMinerFeeErgoTree.bytes)) {
      return Left("Fee output does not use canonical Ergo miner fee ErgoTree (Rev 5 Section 4.2)")
    }
    if (feeOutput.additionalTokens.nonEmpty) {
      return Left("Fee output must be token-free (Rev 5 Section 4.2)")
    }
    if (totalFeeDebitNano != BigInt(feeOutput.value)) {
      return Left(s"Sum of allocation feeDebits ($totalFeeDebitNano) does not equal feeOutput.value (${feeOutput.value})")
    }
    if (totalFeeDebitNano > BigInt(expectedDestSpec.maxTxFeeNanoErg)) {
      return Left(s"Total fee ($totalFeeDebitNano) exceeds DestSpec.maxTxFeeNanoErg (${expectedDestSpec.maxTxFeeNanoErg})")
    }
    val maxPpmFee = (totalInputNano * BigInt(expectedDestSpec.maxFeePpm)) / BigInt(1_000_000L)
    if (totalFeeDebitNano > maxPpmFee) {
      return Left(s"Total fee ($totalFeeDebitNano) exceeds DestSpec.maxFeePpm bound ($maxPpmFee)")
    }
    if (!MessageDigest.isEqual(sweepOutput.ergoTree.bytes, expectedDestSpec.propositionBytes)) {
      return Left("Sweep output propositionBytes do not match expectedDestSpec.propositionBytes (output redirection)")
    }
    val expectedSweepVal = totalInputNano - totalFeeDebitNano
    if (expectedSweepVal <= 0 || expectedSweepVal > BigInt(Long.MaxValue) || BigInt(sweepOutput.value) != expectedSweepVal) {
      return Left(s"Sweep output value (${sweepOutput.value}) does not match totalInputNano - fee ($expectedSweepVal)")
    }
    Right(())
  }

  /**
    * Combined end-to-end Rev 5 Section 4.1/4.2/4.4 Lane 3 sweep verifier:
    *   1. Recomputes the exact stripped unsigned transaction preimage from the real `ErgoBox` inputs
    *      and `ErgoBoxCandidate` outputs (excluding only `excludedProofSlots`).
    *   2. Recomputes `canonicalAuthRecord` and `recoveryDigest` and asserts bit-exact equality with
    *      `pub.recoveryDigest` (preventing inconsistent tx-context vs statement verification).
    *   3. Runs `verifyAuthorityAndDestinationBindings` (1-to-1 pubkey/pathCommit, 34-byte reduced
    *      `SigmaBoolean`, 40-byte canonical allocations, checked BigInt sums, canonical token-free
    *      fee output, fee caps, and sweep output script/value agreement).
    *   4. Runs `verifyLane3BatchOracle(pub, wit)` confirming the seed witness & `authTag`.
    */
  def verifyCompleteLane3SweepTransaction(
      networkPrefix: Byte,
      genesisHeaderId32: Array[Byte],
      pub: Lane3PublicStatement,
      wit: Lane3PrivateWitness,
      coveredInputs: Vector[ErgoBox],
      inputExtensions: Vector[Vector[ContextVarEntry]],
      excludedProofSlots: Set[Byte],
      authorityLeaves: Vector[Lane3AuthorityLeaf],
      inputRecords: Seq[Layer1BreakGlassModel.InputAuthRecord],
      expectedDestSpec: Layer1BreakGlassModel.DestSpec,
      outputs: Vector[ErgoBoxCandidate]
  ): Either[String, Unit] = {
    if (coveredInputs == null || outputs == null || outputs.size != 2 || pub == null || wit == null) {
      return Left("Invalid inputs, outputs (expected sweep + canonical fee), statement, or witness")
    }
    val unsignedTx = new UnsignedErgoLikeTransaction(
      coveredInputs.map(b => new UnsignedInput(b.id, ContextExtension.empty)),
      Vector.empty,
      outputs
    )
    val stripped = encodeStrippedTxPreimage(unsignedTx.messageToSign, inputExtensions, excludedProofSlots)
      .fold(err => return Left(err), identity)
    val authRecord = Layer1BreakGlassModel.encodeCanonicalAuthRecord(genesisHeaderId32, inputRecords, Seq.empty)
    val recomputedDigest = computeRecoveryDigest(networkPrefix, stripped, authRecord)
    if (!MessageDigest.isEqual(recomputedDigest, pub.recoveryDigest)) {
      return Left("Recomputed transaction/authRecord recoveryDigest does not match statement pub.recoveryDigest")
    }
    verifyAuthorityAndDestinationBindings(
      pub,
      coveredInputs.map(_.ergoTree.bytes),
      coveredInputs.map(_.value),
      authorityLeaves,
      inputRecords,
      expectedDestSpec,
      outputs(0),
      outputs(1)
    ).left.foreach(err => return Left(err))
    verifyLane3BatchOracle(pub, wit)
  }

  /** Build a complete batched Lane 3 Turnstile statement and private witness for `1..64` P2PK keys from one seed `S`. */
  def buildLane3Batch(
      seed64: Array[Byte],
      leaves: Vector[Lane3LeafSpec],
      salts32: Vector[Array[Byte]],
      recoveryDigest32: Array[Byte]
  ): Either[String, (Lane3PublicStatement, Lane3PrivateWitness)] = {
    if (seed64 == null || seed64.length != 64) return Left("Expected 64-byte post-PBKDF2 seed S")
    if (recoveryDigest32 == null || recoveryDigest32.length != 32) return Left("Expected 32-byte recoveryDigest")
    if (leaves == null || salts32 == null || leaves.isEmpty || leaves.size > MaxBatchKeys) {
      return Left(s"Batch size must be in 1..$MaxBatchKeys")
    }
    if (leaves.size != salts32.size) return Left("leaves and salts32 length mismatch")

    val pubBuilder = Vector.newBuilder[Lane3LeafPublic]
    val seenPks    = scala.collection.mutable.HashSet.empty[String]

    var i = 0
    while (i < leaves.size) {
      val salt = salts32(i)
      if (salt == null || salt.length != 32) return Left(s"Salt $i must be 32 bytes")
      deriveLeafNode(seed64, leaves(i)) match {
        case Left(err) => return Left(s"Leaf $i derivation failed: $err")
        case Right(node) =>
          val pk    = node.compressedPubKey
          val pkHex = Base16.encode(pk)
          if (!seenPks.add(pkHex)) return Left(s"Duplicate derived public key in batch at index $i")
          val pc = computePathCommit(salt, leaves(i))
          pubBuilder += Lane3LeafPublic(pk, pc)
      }
      i += 1
    }

    val pubLeaves = pubBuilder.result()
    val authTag   = computeAuthTag(seed64, recoveryDigest32)
    val payload   = encodeApplicationPayload(recoveryDigest32, authTag, pubLeaves)
    val pubStmt   = Lane3PublicStatement(recoveryDigest32.clone(), authTag, pubLeaves, payload)
    val privWit   = Lane3PrivateWitness(seed64.clone(), leaves, salts32.map(_.clone()))
    Right((pubStmt, privWit))
  }

  /**
    * Executable ground-truth verifier for the Lane 3 Proof-of-Seed-Knowledge relation.
    * Models the exact predicate that a future EIP-0045 STARK guest program proves in zero knowledge.
    */
  def verifyLane3BatchOracle(pub: Lane3PublicStatement, wit: Lane3PrivateWitness): Either[String, Unit] = {
    if (pub == null || wit == null) return Left("Null statement or witness")
    if (wit.seed64 == null || wit.seed64.length != 64) return Left("Invalid witness seed length")
    if (pub.recoveryDigest == null || pub.recoveryDigest.length != 32) return Left("Invalid recoveryDigest length")
    if (pub.authTag == null || pub.authTag.length != 64) return Left("Invalid authTag length")
    if (pub.leaves == null || wit.leaves == null || wit.salts32 == null || pub.applicationPayload == null) {
      return Left("Null collection or payload")
    }
    if (pub.leaves.isEmpty || pub.leaves.size > MaxBatchKeys) return Left("Invalid batch size")
    if (wit.leaves.size != pub.leaves.size || wit.salts32.size != pub.leaves.size) {
      return Left("Witness/public leaf count mismatch")
    }

    val expectedAuthTag = computeAuthTag(wit.seed64, pub.recoveryDigest)
    if (!MessageDigest.isEqual(expectedAuthTag, pub.authTag)) {
      return Left("authTag mismatch: seed S does not authenticate recoveryDigest")
    }

    val seenPks = scala.collection.mutable.HashSet.empty[String]
    var i = 0
    while (i < pub.leaves.size) {
      val salt = wit.salts32(i)
      val pubLeaf = pub.leaves(i)
      if (salt == null || salt.length != 32) return Left(s"Salt $i invalid")
      if (pubLeaf == null || pubLeaf.compressedPk == null || pubLeaf.pathCommit == null ||
          pubLeaf.compressedPk.length != 33 || pubLeaf.pathCommit.length != 32) {
        return Left(s"Public leaf $i malformed")
      }
      deriveLeafNode(wit.seed64, wit.leaves(i)) match {
        case Left(err) => return Left(s"Leaf $i derivation failed: $err")
        case Right(node) =>
          val pk = node.compressedPubKey
          if (!MessageDigest.isEqual(pk, pubLeaf.compressedPk)) {
            return Left(s"Derived pubkey mismatch at index $i")
          }
          if (!seenPks.add(Base16.encode(pk))) {
            return Left(s"Duplicate pubkey at index $i")
          }
          val expectedCommit = computePathCommit(salt, wit.leaves(i))
          if (!MessageDigest.isEqual(expectedCommit, pubLeaf.pathCommit)) {
            return Left(s"pathCommit mismatch at index $i")
          }
      }
      i += 1
    }

    val expectedPayload = encodeApplicationPayload(pub.recoveryDigest, pub.authTag, pub.leaves)
    if (!MessageDigest.isEqual(expectedPayload, pub.applicationPayload)) {
      return Left("applicationPayload mismatch")
    }
    Right(())
  }

  /**
    * Computes the exact symmetric-hash and elliptic-curve arithmetic workload inside a batched
    * Lane 3 STARK guest circuit under BOTH the consistent midstate-cached model and the naive
    * uncached HMAC-SHA512 model (prefix-sharing across `44'`, `(pathTag, 429')`, `(pathTag, account')`,
    * and `(pathTag, account', change)` branches).
    *
    * SHA-512 uses a 128-byte block with `>= 17` bytes of padding (`0x80 || 0^k || u128be(bitlen)`),
    * so messages of length `<= 111 B` fit in a single inner block after the 128 B `K' xor ipad`
    * block:
    *   - Uncached variable-key HMAC-SHA512: `2` inner + `2` outer = `4` SHA-512 compressions.
    *   - Midstate-cached HMAC-SHA512:
    *       - Constant key (`"Bitcoin seed"`, `"ERGO_L1_L3_AUTH_V1"`): `0` setup + `2` eval = `2`.
    *       - Secret key used `u >= 1` times in-circuit: `2` (ipad + opad setup) + `2 * u` eval.
    *   - PBKDF2-HMAC-SHA512 (2,048 rounds, single 64 B DK block `i = 1`):
    *       - Midstate-cached: `2 + 2048 * 2 = 4,098` (`+2` = `4,100` if mnemonic `> 128 B`, up to 215 B).
    *       - Naive uncached: `2048 * 4 = 8,192` (`+2` = `8,194` if mnemonic `> 128 B`).
    */
  def estimateCircuitWorkload(
      leaves: Seq[Lane3LeafSpec],
      includePbkdf2Mnemonic: Boolean,
      mnemonicOver128Bytes: Boolean = false
  ): CircuitWorkload = {
    require(leaves != null && leaves.nonEmpty && leaves.size <= MaxBatchKeys, s"Batch size must be in 1..$MaxBatchKeys")
    require(leaves.distinct.size == leaves.size, "Duplicate leaf specs in workload batch")
    leaves.foreach(l => require(l != null && l.validate.isRight, s"Invalid leaf spec: $l"))

    val bip44Leaves        = leaves.filter(_.pathTag != PathTagPreEip3Legacy)
    val hasPreEip3Root     = leaves.exists(l => l.pathTag == PathTagPreEip3Legacy && l.index == 0)
    val preEip3ChildLeaves = leaves.filter(l => l.pathTag == PathTagPreEip3Legacy && l.index > 0)

    val distinctProfiles = bip44Leaves.map(_.pathTag).distinct.size
    val distinctAccounts = bip44Leaves.map(l => (l.pathTag, l.account)).distinct.size
    val distinctChanges  = bip44Leaves.map(l => (l.pathTag, l.account, l.change)).distinct.size

    val keyPrehashExtra = if (includePbkdf2Mnemonic && mnemonicOver128Bytes) 2L else 0L
    val pbkdf2Midstate  = if (includePbkdf2Mnemonic) 4098L + keyPrehashExtra else 0L
    val pbkdf2Naive     = if (includePbkdf2Mnemonic) 8192L + keyPrehashExtra else 0L

    // Depth 0 -> 44' uses ser256(k_master) under BOTH Profile 0 and Profile 1, so 44' is shared.
    // Any pre-EIP-3 children m/k (k >= 1) also key HMAC-SHA512 by c_master, sharing the c_master midstate setup with 44'.
    val masterChildEvals = (if (bip44Leaves.nonEmpty) 1L else 0L) + preEip3ChildLeaves.size.toLong
    val masterChildMidstate =
      if (masterChildEvals == 0L) 0L
      else 2L + 2L * masterChildEvals

    val bip44SubtreeMidstate =
      if (bip44Leaves.isEmpty) 0L
      else {
        (2L + 2L * distinctProfiles.toLong) + // 429' (shared c_44: 2 setup + 2 * profiles)
        (2L * distinctProfiles.toLong + 2L * distinctAccounts.toLong) + // account' (per-profile c_429)
        (2L * distinctAccounts.toLong + 2L * distinctChanges.toLong) +  // change (per-account c_acc)
        (2L * distinctChanges.toLong + 2L * bip44Leaves.size.toLong)    // index (per-change c_ch)
      }

    val bip32Midstate = 2L + masterChildMidstate + bip44SubtreeMidstate

    val bip44SubtreeNaive =
      if (bip44Leaves.isEmpty) 0L
      else 4L * (distinctProfiles.toLong + distinctAccounts.toLong + distinctChanges.toLong + bip44Leaves.size.toLong)

    val bip32Naive = 4L * (1L + masterChildEvals) + bip44SubtreeNaive

    // authKey = HMAC("ERGO_L1_L3_AUTH_V1", S) (constant key: 2 midstate / 4 naive)
    // authTag = HMAC(authKey, recoveryDigest) (secret 64 B key, 1 use: 4 midstate / 4 naive)
    val authTagMidstate = 6L
    val authTagNaive    = 8L

    // pub(m) = k_master * G is required once if root m or any non-hardened m/k child is present;
    // each m/k child also requires 1 fixed-base scalar multiplication for its output compressed public key.
    val needsMasterPub = hasPreEip3Root || preEip3ChildLeaves.nonEmpty
    val scalarMuls =
      distinctAccounts +
      distinctChanges +
      bip44Leaves.size +
      (if (needsMasterPub) 1 else 0) +
      preEip3ChildLeaves.size

    // 1 Blake2b-256 compression per pathCommit (57 B input <= 128 B block)
    // + ceil((1 + 32 + 64 + 2 + 65*M) / 128) compressions for payload digest
    val payloadBytes  = 99 + 65 * leaves.size
    val payloadBlocks = (payloadBytes + 127) / 128
    val blake2bComps  = leaves.size + payloadBlocks

    CircuitWorkload(
      keyCount = leaves.size,
      distinctProfiles = distinctProfiles,
      distinctAccounts = distinctAccounts,
      distinctChangeBranches = distinctChanges,
      includePbkdf2Mnemonic = includePbkdf2Mnemonic,
      mnemonicOver128Bytes = mnemonicOver128Bytes,
      pbkdf2MidstateComps = pbkdf2Midstate,
      bip32MidstateComps = bip32Midstate,
      authTagMidstateComps = authTagMidstate,
      totalMidstateSha512Comps = pbkdf2Midstate + bip32Midstate + authTagMidstate,
      pbkdf2NaiveComps = pbkdf2Naive,
      bip32NaiveComps = bip32Naive,
      authTagNaiveComps = authTagNaive,
      totalNaiveSha512Comps = pbkdf2Naive + bip32Naive + authTagNaive,
      secp256k1ScalarMuls = scalarMuls,
      blake2b256Compressions = blake2bComps
    )
  }

  /**
    * Illustrative scenario wire-size parameters for Rev 5 Section 4.1 per-recovered-P2PK-input
    * capacity modeling (NOT a formally proven consensus wire lower bound):
    *   - `185 B`: exact `canonicalAuthRecord` input record (`37 + 104 + 44`, verified in `Layer1BreakGlassModelSpec`)
    *   - `95 B`: scenario budget (`32 B` input boxId + `56 B` classical Schnorr prefix + `7 B` framing placeholder;
    *     note that an empty Carrier A frame alone requires `11 B` before legacy proof-length and extension-count bytes)
    * Explicitly excludes variable AVL+ lookup proof bytes, extra Carrier A / extension framing, and multi-chunk token outputs.
    */
  final val Rev5CanonicalAuthPerKeyBytes: Int       = Layer1BreakGlassModel.ExactRev5Lane3AuthRecordPerInputBytes // 185 B
  final val Rev5InputBoxAndSchnorrBytes: Int        = 95
  final val DefaultRev5PerKeyWireLowerBoundBytes: Int = Rev5CanonicalAuthPerKeyBytes + Rev5InputBoxAndSchnorrBytes // 280 B
  final val DefaultRev5BaseTxOverheadBytes: Int     = 600

  /**
    * Computes an illustrative scenario projection of Ergo Mainnet migration capacity under
    * `maxBlockSize = 1,271,009 B` (direct miner inclusion via `POST /mining/candidateWithTxs`,
    * preserving the unchanged 96 KiB P2P relay ceiling per EIP-0045 `efa121b` 2026-12-09 guidance).
    *
    * Uses the itemized scenario wire model (`baseTxOverheadBytes = 600 B`, `6 B/chunk` placeholder,
    * `perKeyWireBytes = 280 B` = exact `185 B` Rev 5 `canonicalAuthRecord` input record plus `95 B`
    * scenario input/Schnorr budget; excludes variable AVL+ lookup proofs, full Carrier A header bytes,
    * extra token-chunk outputs, and unmeasured private-witness STARK blinding overhead).
    *
    * When `maxVerifyCostPerTx` is `None`, `txsPerBlock` is wire-size-bounded under the explicit
    * assumption that `txsPerBlock * verifyStarkCost <= MainnetMaxBlockCost (8,001,091)` once
    * `EIP-0045` Part II freezes the `verifyStark` JIT cost schedule. Supplying
    * `Some(costPerTx)` applies `min(sizeBoundTxsPerBlock, MainnetMaxBlockCost / costPerTx)`.
    */
  def projectMainnetMigration(
      totalAddresses: Int,
      batchSize: Int,
      proofBytes: Int,
      baseTxOverheadBytes: Int = DefaultRev5BaseTxOverheadBytes,
      perKeyWireBytes: Int = DefaultRev5PerKeyWireLowerBoundBytes,
      maxVerifyCostPerTx: Option[Int] = None
  ): MigrationProjection = {
    require(totalAddresses > 0 && batchSize >= 1 && batchSize <= MaxBatchKeys && proofBytes > 0)
    maxVerifyCostPerTx.foreach(c => require(c > 0 && c <= MainnetMaxBlockCost, s"Invalid maxVerifyCostPerTx: $c"))
    val chunkCount  = (proofBytes + Eip0045ChunkMaxBytes - 1) / Eip0045ChunkMaxBytes
    val txWireBytes = baseTxOverheadBytes + proofBytes + chunkCount * 6 + batchSize * perKeyWireBytes
    require(txWireBytes <= MainnetMaxBlockSize, s"Single tx ($txWireBytes B) exceeds maxBlockSize")
    val sizeBoundTxs = MainnetMaxBlockSize / txWireBytes
    val costBoundTxs = maxVerifyCostPerTx.map(c => MainnetMaxBlockCost / c)
    val txsPerBlock  = math.min(sizeBoundTxs, costBoundTxs.getOrElse(Int.MaxValue))
    require(txsPerBlock >= 1, "No transaction fits within block bounds")
    val addrsPerBlk  = txsPerBlock * batchSize
    val blocksNeeded = (totalAddresses.toLong + addrsPerBlk.toLong - 1L) / addrsPerBlk.toLong
    val hoursNeeded  = blocksNeeded.toDouble * 2.0 / 60.0 // ~2 min/block
    MigrationProjection(
      totalAddresses = totalAddresses,
      batchSize = batchSize,
      proofBytes = proofBytes,
      proofChunkCount = chunkCount,
      txWireBytes = txWireBytes,
      sizeBoundTxsPerBlock = sizeBoundTxs,
      costBoundTxsPerBlock = costBoundTxs,
      txsPerBlock = txsPerBlock,
      addressesPerBlock = addrsPerBlk,
      blocksRequired = blocksNeeded,
      hoursRequired = hoursNeeded,
      amortizedProofBytesPerAddr = (proofBytes + batchSize - 1) / batchSize,
      fits96KiBP2PRelay = txWireBytes <= DefaultP2PRelayCapBytes
    )
  }
}
