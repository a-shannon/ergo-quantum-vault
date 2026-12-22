package ergo.quantum

import scorex.crypto.hash.Blake2b256

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.text.Normalizer
import javax.crypto.{Mac, SecretKeyFactory}
import javax.crypto.spec.{PBEKeySpec, SecretKeySpec}

/**
  * EIP-3 Seed-Derived Post-Quantum Key Derivation ("Rule B", ErgoForum #5385).
  *
  * Byte-identical to SLIP-0010 ed25519 hardened private derivation with custom HMAC key `"ergo-pq/v1"`:
  *   - `root  = HMAC-SHA512("ergo-pq/v1", bip39Seed)` -> `(key = I[0..32), chain = I[32..64))`
  *   - `child = HMAC-SHA512(chain, 0x00 || key || be32(index | 0x80000000))`
  *   - `leaf(account, scheme, use, index)` traverses `pq/429'/account'/scheme'/use'/index'`
  *   - `expand(leaf, label, n) = HMAC-SHA512(leaf, label)[0..n]` (`1 <= n <= 64`)
  *
  * No elliptic-curve scalar arithmetic occurs anywhere on this tree, so a leaked EIP-3 depth-3 or
  * depth-4 secp256k1 xpub (even combined with a discrete-log oracle) cannot reach any Rule B leaf.
  *
  * Scheme registry notes:
  *   - Slots 1, 2, 3 are reserved for the #5385 reference schemes (sign-once WOTS+ vault,
  *     SLH-DSA-SHA2-128s, and 8-leaf rotating schedule).
  *   - `ProvisionalQuantumVaultScheme = 100` is a non-colliding provisional slot for this repo's
  *     XMSS vaults until an EIP formally registers scheme numbers.
  */
object RuleBKeyDerivation {

  private val DomainKeyBytes: Array[Byte] = "ergo-pq/v1".getBytes(StandardCharsets.UTF_8)
  def domainKey: Array[Byte]              = DomainKeyBytes.clone()
  val ErgoCoinType: Int                   = 429
  val HardenedBit: Int                    = 0x80000000
  val ProvisionalQuantumVaultScheme: Int  = 100

  final case class ExtendedKey(key: Array[Byte], chainCode: Array[Byte]) {
    override def equals(other: Any): Boolean = other match {
      case k: ExtendedKey => key.sameElements(k.key) && chainCode.sameElements(k.chainCode)
      case _ => false
    }
    override def hashCode(): Int = 31 * java.util.Arrays.hashCode(key) + java.util.Arrays.hashCode(chainCode)
    require(key.length == 32 && chainCode.length == 32)
  }

  private def hmacSha512(key: Array[Byte], data: Array[Byte]): Array[Byte] = {
    val mac = Mac.getInstance("HmacSHA512")
    mac.init(new SecretKeySpec(key, "HmacSHA512"))
    mac.doFinal(data)
  }

  /** Standard BIP39 PBKDF2-HMAC-SHA512 (2048 iterations, 64-byte seed, NFKD normalized). */
  def bip39Seed(mnemonic: String, passphrase: String = ""): Array[Byte] = {
    require(mnemonic.trim.nonEmpty, "Empty mnemonic")
    val normMnemonic = Normalizer.normalize(mnemonic, Normalizer.Form.NFKD)
    val normSalt     = Normalizer.normalize("mnemonic" + passphrase, Normalizer.Form.NFKD)
    val spec         = new PBEKeySpec(normMnemonic.toCharArray, normSalt.getBytes(StandardCharsets.UTF_8), 2048, 512)
    try {
      val skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512")
      skf.generateSecret(spec).getEncoded
    } finally {
      spec.clearPassword()
    }
  }

  /** Root split: `HMAC-SHA512("ergo-pq/v1", bip39Seed)` (requires a 64-byte BIP39 seed). */
  def deriveRoot(seed: Array[Byte]): ExtendedKey = {
    require(seed.length == 64, s"Expected 64-byte BIP39 seed, got ${seed.length} bytes")
    val i = hmacSha512(DomainKeyBytes, seed)
    ExtendedKey(
      java.util.Arrays.copyOfRange(i, 0, 32),
      java.util.Arrays.copyOfRange(i, 32, 64)
    )
  }

  /** Single SLIP-0010 hardened child derivation step (no elliptic curve). */
  def deriveHardenedChild(parent: ExtendedKey, index: Int): ExtendedKey = {
    require(index >= 0, s"Child index before hardening must be >= 0, got $index")
    val data = new Array[Byte](37)
    data(0) = 0x00.toByte
    System.arraycopy(parent.key, 0, data, 1, 32)
    ByteBuffer.wrap(data, 33, 4).putInt(index | HardenedBit)
    val i = hmacSha512(parent.chainCode, data)
    ExtendedKey(
      java.util.Arrays.copyOfRange(i, 0, 32),
      java.util.Arrays.copyOfRange(i, 32, 64)
    )
  }

  /** Full Rule B path `pq/429'/account'/scheme'/use'/index'`, returning 32 bytes of leaf material. */
  def deriveLeaf(seed: Array[Byte], account: Int, scheme: Int, use: Int, index: Int): Array[Byte] = {
    require(scheme >= 1 && scheme <= 255, s"Rule B scheme must be in 1..255, got $scheme")
    val k0 = deriveRoot(seed)
    val k1 = deriveHardenedChild(k0, ErgoCoinType)
    val k2 = deriveHardenedChild(k1, account)
    val k3 = deriveHardenedChild(k2, scheme)
    val k4 = deriveHardenedChild(k3, use)
    deriveHardenedChild(k4, index).key
  }

  /** `expand(leaf, label, n) = HMAC-SHA512(leaf, label)[0..n]` for `1 <= n <= 64` and non-empty printable ASCII label (`0x20..0x7E`). */
  def expand(leaf: Array[Byte], label: String, n: Int): Array[Byte] = {
    require(leaf.length == 32, s"Expected 32-byte leaf, got ${leaf.length}")
    require(label != null && label.nonEmpty, "expand label must be non-empty printable ASCII")
    require(label.forall(c => c >= 0x20 && c <= 0x7e), "expand label must contain only printable ASCII (0x20..0x7E)")
    require(n >= 1 && n <= 64, s"expand length n must be in 1..64, got $n")
    val out = hmacSha512(leaf, label.getBytes(StandardCharsets.US_ASCII))
    java.util.Arrays.copyOf(out, n)
  }

  /**
    * Adapter for `ergo-quantum-vault` stateful XMSS trees: derives a deterministic 32-byte master seed
    * from an EIP-3 BIP39 seed under an unallocated experimental scheme slot (`100` or `102..255`;
    * explicitly excludes `101`, which is allocated to experimental Stateless Hybrid SLH-DSA).
    */
  def deriveQuantumVaultSeed(
      bip39Seed: Array[Byte],
      account: Int = 0,
      vaultIndex: Int = 0,
      scheme: Int = ProvisionalQuantumVaultScheme
  ): Array[Byte] = {
    require(
      scheme == ProvisionalQuantumVaultScheme || (scheme >= 102 && scheme <= 255),
      s"Experimental stateful vault Rule B scheme must be 100 or 102..255 (101 is allocated to Hybrid SLH-DSA), got $scheme"
    )
    deriveLeaf(bip39Seed, account = account, scheme = scheme, use = 0, index = vaultIndex)
  }

  // =================================================================================================
  // Cross-project #5385 reference vector helpers (Slot 1 sign-once WOTS+ vault & Slot 3 key schedule)
  // =================================================================================================

  private def referenceWotsCommit(secret: Array[Byte], pkSeed: Array[Byte], prefix: Array[Byte]): Array[Byte] = {
    val totalChains = 67 // n=32, w=16: 64 msg + 3 csum
    val buf         = new Array[Byte](32 + totalChains * 32)
    System.arraycopy(pkSeed, 0, buf, 0, 32)
    var c = 0
    while (c < totalChains) {
      var x = Blake2b256.hash(secret ++ Array(c.toByte))
      var s = 0
      while (s < 15) {
        x = Blake2b256.hash(pkSeed ++ prefix ++ Array(c.toByte, s.toByte) ++ x)
        s += 1
      }
      System.arraycopy(x, 0, buf, 32 + c * 32, 32)
      c += 1
    }
    Blake2b256.hash(buf)
  }

  /** #5385 Slot 1 (`vault_k`) commitment: `blake2b256(pkseed ++ end_0 ++ ... ++ end_66)`. */
  def referenceSlot1VaultCommitment(seed: Array[Byte], account: Int = 0, vaultIdx: Int = 0): Array[Byte] = {
    val secret = deriveLeaf(seed, account, scheme = 1, use = 0, index = vaultIdx)
    val pkSeed = deriveLeaf(seed, account, scheme = 1, use = 1, index = vaultIdx)
    referenceWotsCommit(secret, pkSeed, Array.emptyByteArray)
  }

  /** #5385 Slot 3 (8-leaf key schedule) Merkle root over `blake2b256(commit_i)`. */
  def referenceSlot3ScheduleRoot(seed: Array[Byte], account: Int = 0): Array[Byte] = {
    val pkSeed = deriveLeaf(seed, account, scheme = 3, use = 1, index = 0)
    var level: Vector[Array[Byte]] = (0 until 8).map { i =>
      val secret = deriveLeaf(seed, account, scheme = 3, use = 0, index = i)
      val commit = referenceWotsCommit(secret, pkSeed, Array(i.toByte))
      Blake2b256.hash(commit)
    }.toVector
    while (level.length > 1) {
      level = (0 until level.length by 2).map { j =>
        Blake2b256.hash(level(j) ++ level(j + 1))
      }.toVector
    }
    level.head
  }
}
