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
  *   - Flags: `AvlTreeFlags.InsertOnly` (`0x01` — insert allowed, update & remove permanently disabled!)
  *
  * Because `AvlTree.insert` rejects duplicate keys at consensus on Sigma v6, multiple independent
  * hardware devices / watchtowers holding disjoint leaf ranges (e.g., 0..255, 256..511, 512..1023)
  * can spend in ANY order with ZERO off-chain state synchronization while consensus guarantees
  * every one-time WOTS+ leaf can be consumed at most once!
  */
class AvlNullifierProver(val vaultNftId: Array[Byte]) {

  private val prover = new BatchAVLProver[Digest32, Blake2b256.type](keyLength = 32, valueLengthOpt = Some(1))

  def nullifierKey(leafIndex: Int): ADKey = {
    val raw: Array[Byte] = Blake2b256.hash(vaultNftId ++ WotsPlus.longToBytes(leafIndex.toLong))
    ADKey @@ raw
  }

  def currentTreeData: AvlTreeData =
    AvlTreeData(
      digest = prover.digest.toColl,
      treeFlags = AvlTreeFlags.InsertOnly,
      keyLength = 32,
      valueLengthOpt = Some(1)
    )

  /**
    * Insert `leafIndex` into the AVL+ nullifier set and generate the single consensus batch proof.
    * Returns `(nextTreeData, serializedProofBytes)` or Failure if `leafIndex` was already inserted!
    */
  def insertLeaf(leafIndex: Int): Try[(AvlTreeData, Array[Byte])] = Try {
    val key = nullifierKey(leafIndex)
    val res = prover.performOneOperation(Insert(key, ADValue @@ Array(1.toByte)))
    res.get // fails immediately if key already exists in the AVL+ tree
    val proofBytes: Array[Byte] = prover.generateProof()
    (currentTreeData, proofBytes)
  }

  /**
    * Produce a lookup/non-modifying proof attempt for an already-inserted key (used strictly for
    * negative adversarial tests to prove Sigma v6 consensus rejects duplicate leaf insertion!).
    */
  def attemptDuplicateInsertProof(leafIndex: Int): Array[Byte] = {
    val key = nullifierKey(leafIndex)
    val _   = prover.performOneOperation(Insert(key, ADValue @@ Array(1.toByte)))
    prover.generateProof()
  }
}
