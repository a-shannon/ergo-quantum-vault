package ergo.quantum

import org.ergoplatform.ErgoAddressEncoder
import scorex.crypto.hash.Blake2b256
import scorex.util.encode.Base16
import sigma.VersionContext
import sigma.ast.ErgoTree
import sigma.crypto.{CryptoConstants, EcPointType}
import sigma.data.ProveDlog
import sigma.serialization.{GroupElementSerializer, SigmaSerializer}

import java.math.BigInteger
import java.nio.ByteBuffer

/**
  * Zero-Fork Verifiable NUMS (Nothing-Up-My-Sleeve) Canary Box Generator (Layer 0).
  *
  * Generates secp256k1 P2PK points deterministically derived without a known discrete logarithm via
  * public try-and-increment hash-to-curve:
  *   x_cand = Blake2b256(ASCII("ERGO_PQ_NUMS_CANARY_V1") || uint32_be(index) || uint32_be(counter))
  * First counter >= 0 where x_cand < p and (x_cand^3 + 7) is a quadratic residue mod p yields the
  * compressed point `0x02 || x_cand` (even y-coordinate), validated on Ergo's secp256k1 group.
  *
  * Security note:
  *   - Full-strength NUMS canaries have genuinely unknown discrete logs; a verified non-rent Schnorr
  *     spend (after ruling out statutory rent or any alternative spending path) is a strong public
  *     signal warranting immediate readiness review. Silence gives no bound on the date of first
  *     compromise.
  *   - Reduced-bit-strength classical cryptanalysis canaries (e.g., 64-112 bit keys) CANNOT be
  *     generated trustlessly by one party without knowing the secret; they require a multi-party
  *     ceremony or explicit disclosure as a non-blinded public benchmark.
  */
object NumsCanaryGenerator {

  final val DomainTag: Array[Byte] = "ERGO_PQ_NUMS_CANARY_V1".getBytes("UTF-8")

  // secp256k1 field prime p = 2^256 - 2^32 - 977
  private val FieldP: BigInteger =
    new BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)
  // For p == 3 (mod 4), sqrt(a) = a^((p + 1) / 4) mod p
  private val SqrtExp: BigInteger = FieldP.add(BigInteger.ONE).shiftRight(2)
  private val Seven: BigInteger   = BigInteger.valueOf(7L)

  case class NumsCanaryTranscript(
      domainTagAscii: String,
      index: Int,
      counter: Int,
      xCoordHex: String,
      compressedPkHex: String,
      ergoTreeHex: String,
      mainnetP2pk: String,
      testnetP2pk: String
  )

  private def candidateX(index: Int, counter: Int): Array[Byte] = {
    val buf = ByteBuffer.allocate(DomainTag.length + 8)
    buf.put(DomainTag)
    buf.putInt(index)
    buf.putInt(counter)
    Blake2b256.hash(buf.array())
  }

  /** Derive the deterministic NUMS secp256k1 canary point and its verifiable P2PK addresses. */
  def deriveCanary(index: Int): NumsCanaryTranscript = {
    require(index >= 0, s"canary index must be non-negative, got $index")
    var ctr = 0
    while (ctr < 100000) {
      val xBytes = candidateX(index, ctr)
      val x = new BigInteger(1, xBytes)
      if (x.signum() > 0 && x.compareTo(FieldP) < 0) {
        val rhs = x.modPow(BigInteger.valueOf(3L), FieldP).add(Seven).mod(FieldP)
        val y = rhs.modPow(SqrtExp, FieldP)
        if (y.multiply(y).mod(FieldP) == rhs) {
          val compressed = Array[Byte](0x02.toByte) ++ xBytes
          val pt: EcPointType = GroupElementSerializer.parse(SigmaSerializer.startReader(compressed))
          if (pt != CryptoConstants.dlogGroup.identity && pt != CryptoConstants.dlogGroup.generator) {
            val prop = ProveDlog(pt)
            val tree = VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
              ErgoTree.fromProposition(ErgoTree.defaultHeaderWithVersion(0.toByte), prop)
            }
            val mainEnc = new ErgoAddressEncoder(ErgoAddressEncoder.MainnetNetworkPrefix)
            val testEnc = new ErgoAddressEncoder(ErgoAddressEncoder.TestnetNetworkPrefix)
            return NumsCanaryTranscript(
              domainTagAscii = new String(DomainTag, "UTF-8"),
              index = index,
              counter = ctr,
              xCoordHex = Base16.encode(xBytes),
              compressedPkHex = Base16.encode(compressed),
              ergoTreeHex = Base16.encode(tree.bytes),
              mainnetP2pk = mainEnc.fromProposition(tree).get.toString,
              testnetP2pk = testEnc.fromProposition(tree).get.toString
            )
          }
        }
      }
      ctr += 1
    }
    throw new IllegalStateException(s"Failed to find NUMS point for index=$index")
  }

  /** Independently verify a published NUMS canary transcript against its deterministic hash-to-curve rule. */
  def verifyTranscript(t: NumsCanaryTranscript): Boolean = {
    if (t.domainTagAscii != new String(DomainTag, "UTF-8") || t.index < 0 || t.counter < 0) return false
    val recomputed = deriveCanary(t.index)
    recomputed == t
  }
}
