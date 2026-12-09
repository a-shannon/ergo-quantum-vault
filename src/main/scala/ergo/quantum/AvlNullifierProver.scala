package ergo.quantum

import scorex.crypto.authds.{ADKey, ADValue}
import scorex.crypto.authds.avltree.batch.{BatchAVLProver, Insert}
import scorex.crypto.hash.{Blake2b256, Digest32}
import sigma.Extensions.ArrayOps
import sigma.data.{AvlTreeData, AvlTreeFlags}

import scala.util.Try

/**
  * Off-chain AVL+ authenticated nullifier tree manager for the Multi-Device Hash Vault (Out-of-Order XMSS).
  *
  * Parameters pinned to exact Ergo Sigma v6 consensus rules:
  *   - Hash: Blake2b-256
  *   - Key length: 32 bytes (`blake2b256(vaultNftId || be64(leafIndex))`)
  *   - Value length: fixed 1 byte (`Some(1)`, marker byte `0x01`)
  *   - Flags: `AvlTreeFlags.InsertOnly` (`0x01` - insert allowed, update & remove permanently disabled!)
  *
  * Because `AvlTree.insert` rejects duplicate keys at consensus on Sigma v6, multiple independent
  * hardware devices / watchtowers holding disjoint leaf ranges (e.g., 0..255, 256..511, 512..1023)
  * can spend in ANY order with ZERO off-chain state synchronization while consensus guarantees
  * every one-time WOTS+ leaf can be consumed at most once!
  */
class AvlNullifierProver(val vaultNftId: Array[Byte], val treeDepth: Int = 16) {

  require(vaultNftId.length == 32 && treeDepth >= 1 && treeDepth <= 16)
  private var prover = new BatchAVLProver[Digest32, Blake2b256.type](keyLength = 32, valueLengthOpt = Some(1))

  def nullifierKey(leafIndex: Int): ADKey = {
    require(leafIndex >= 0 && leafIndex < (1 << treeDepth))
    val raw: Array[Byte] = Blake2b256.hash(vaultNftId ++ WotsPlus.longToBytes(leafIndex.toLong))
    ADKey @@ raw
  }

  def currentTreeData: AvlTreeData = synchronized {
    AvlTreeData(
      digest = prover.digest.toColl,
      treeFlags = AvlTreeFlags.InsertOnly,
      keyLength = 32,
      valueLengthOpt = Some(1)
    )

  }

  /**
    * Insert `leafIndex` into the AVL+ nullifier set and generate the single consensus batch proof.
    * Returns `(nextTreeData, serializedProofBytes)` or Failure if `leafIndex` was already inserted!
    */
  def insertLeaf(leafIndex: Int): Try[(AvlTreeData, Array[Byte])] = Try(synchronized {
    val key = nullifierKey(leafIndex)
    val candidate = AvlNullifierProver.copyProver(prover, 1)
    val res = candidate.performOneOperation(Insert(key, ADValue @@ Array(1.toByte)))
    res.get // fails immediately if key already exists in the AVL+ tree
    val proofBytes = candidate.generateProof()
    prover = candidate
    (currentTreeData, proofBytes)
  })

  /**
    * Produce a lookup/non-modifying proof attempt for an already-inserted key (used strictly for
    * negative adversarial tests to prove Sigma v6 consensus rejects duplicate leaf insertion!).
    */
  def attemptDuplicateInsertProof(leafIndex: Int): Array[Byte] = synchronized {
    require(prover.unauthenticatedLookup(nullifierKey(leafIndex)).isDefined)
    val key = nullifierKey(leafIndex)
    val candidate = AvlNullifierProver.copyProver(prover, 1)
    val _   = candidate.performOneOperation(Insert(key, ADValue @@ Array(1.toByte)))
    candidate.generateProof()
  }
}

object AvlNullifierProver {
  private[quantum] def copyProver(source: BatchAVLProver[Digest32, Blake2b256.type], valueLength: Int):
      BatchAVLProver[Digest32, Blake2b256.type] = {
    implicit val hash: Blake2b256.type = Blake2b256
    implicit val logger: scorex.utils.Logger = scorex.utils.Logger.Default
    val codec = new scorex.crypto.authds.avltree.batch.serialization.BatchAVLProverSerializer[Digest32, Blake2b256.type]
    val (manifest, subtrees) = codec.slice(source, source.rootNodeHeight)
    val detachedManifest = codec.manifestFromBytes(codec.manifestToBytes(manifest), 32).get
    val detachedSubtrees = subtrees.map(t => codec.subtreeFromBytes(codec.subtreeToBytes(t), 32).get)
    val candidate = codec.combine((detachedManifest, detachedSubtrees), 32, Some(valueLength)).get
    // Deserialized nodes start marked new. Seal the snapshot before the first update.
    candidate.generateProof()
    candidate
  }
}
