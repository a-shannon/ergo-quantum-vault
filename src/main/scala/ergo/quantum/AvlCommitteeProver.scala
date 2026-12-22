package ergo.quantum

import scorex.crypto.authds.{ADKey, ADValue}
import scorex.crypto.authds.avltree.batch._
import scorex.crypto.hash.{Blake2b256, Digest32}
import sigma.Extensions.ArrayOps
import sigma.data.{AvlTreeData, AvlTreeFlags}

import scala.util.Try

/**
  * Off-chain AVL+ authenticated committee registry prover for the Dynamic Unlimited DAO
  * (Unlimited-Committee Dynamic Post-Quantum DAO, `AllOperationsAllowed = 0x07`).
  *
  * Each entry in the AVL+ dictionary maps:
  *   - key   (32 bytes)        = `blake2b256(vaultNftId || be64(guardianId))`
  *   - value (tier.hashLen+8 B) = `merkleRoot(n bytes) || be64(leafIndex)`
  *
  * Because `key` is also used as each guardian's 32-byte XMSS domain prefix (`signerSlot = 0`),
  * the DAO supports virtually unlimited guardians (`guardianId: Long >= 0`) in a constant
  * 33-byte on-chain `AvlTree` digest with full consensus-verified:
  *   - Action 0: 2-of-N Treasury Spend (reads A & B, increments both leaf counters)
  *   - Action 1: Add Guardian (`insert` new guardian at leafIndex 0; `memberCount + 1`)
  *   - Action 2: Revoke Compromised Guardian (`remove` target guardian; `memberCount - 1 >= 2`)
  *   - Action 3: Rotate Guardian Root (`update` target guardian to fresh root + leafIndex 0)
  */
class AvlCommitteeProver(val vaultNftId: Array[Byte], val tier: WotsPlus.SecurityTier, val treeDepth: Int = 16) {

  val valueLen: Int = tier.hashLen + 8

  require(vaultNftId.length == 32 && treeDepth >= 1 && treeDepth <= 16)
  private val maxLeaves = 1L << treeDepth
  private var prover =
    new BatchAVLProver[Digest32, Blake2b256.type](keyLength = 32, valueLengthOpt = Some(valueLen))

  private var members = Map.empty[Long, (Array[Byte], Long)]
  private var retiredRootsByGuardian = Map.empty[Long, Set[String]]

  private def rootKey(root: Array[Byte]): String = scorex.util.encode.Base16.encode(root).toLowerCase(java.util.Locale.ROOT)

  def memberCount: Int = synchronized(members.size)

  def memberState(guardianId: Long): Option[(Array[Byte], Long)] = synchronized(members.get(guardianId).map { case (root, idx) => (root.clone(), idx) })

  def guardianKeyBytes(guardianId: Long): Array[Byte] =
    Blake2b256.hash(vaultNftId ++ WotsPlus.longToBytes(guardianId))

  def guardianKey(guardianId: Long): ADKey =
    ADKey @@ guardianKeyBytes(guardianId)

  def encodeEntry(merkleRoot: Array[Byte], leafIndex: Long): Array[Byte] = {
    require(merkleRoot.length == tier.hashLen, s"Expected ${tier.hashLen}-byte root, got ${merkleRoot.length}")
    require(leafIndex >= 0L && leafIndex <= maxLeaves, s"Leaf index out of range: $leafIndex")
    merkleRoot ++ WotsPlus.longToBytes(leafIndex)
  }

  def currentTreeData: AvlTreeData = synchronized {
    AvlTreeData(
      digest = prover.digest.toColl,
      treeFlags = AvlTreeFlags.AllOperationsAllowed,
      keyLength = 32,
      valueLengthOpt = Some(valueLen)
    )

  }

  private def atomic[A](body: => A): A = synchronized {
    val original = prover
    val originalMembers = members
    val originalRetired = retiredRootsByGuardian
    prover = AvlNullifierProver.copyProver(original, valueLen)
    try body
    catch {
      case scala.util.control.NonFatal(err) =>
        prover = original
        members = originalMembers
        retiredRootsByGuardian = originalRetired
        throw err
    }
  }

  /** Bootstrap initial committee members before genesis box creation (discards bootstrap proof). */
  def bootstrapMembers(initial: Seq[(Long, Array[Byte])]): AvlTreeData = atomic {
    require(members.isEmpty && initial.size >= 2 && initial.map(_._1).distinct.size == initial.size)
    require(initial.forall { case (id, root) => id >= 0L && root.length == tier.hashLen })
    initial.foreach { case (gId, root) =>
      val k = guardianKey(gId)
      val v = ADValue @@ encodeEntry(root, 0L)
      prover.performOneOperation(Insert(k, v)).get
      members = members.updated(gId, (root.clone(), 0L))
      retiredRootsByGuardian = retiredRootsByGuardian.updated(gId, retiredRootsByGuardian.getOrElse(gId, Set.empty) + rootKey(root))
    }
    val _ = prover.generateProof()
    currentTreeData
  }

  private def u16Be(n: Int): Array[Byte] = {
    require(n >= 0 && n <= 65535, s"Proof length out of u16 range: $n")
    Array(((n >> 8) & 0xff).toByte, (n & 0xff).toByte)
  }

  private def packProofs(lookupProof: Array[Byte], updateProof: Array[Byte], mutProof: Array[Byte]): Array[Byte] =
    u16Be(lookupProof.length) ++ lookupProof ++ u16Be(updateProof.length) ++ updateProof ++ mutProof

  private def packMeta(
      action: Byte,
      isTerminal: Byte,
      gA: Long,
      gB: Long,
      targetG: Long,
      newRootOpt: Option[Array[Byte]]
  ): Array[Byte] = {
    val head =
      Array(action, isTerminal) ++
        WotsPlus.longToBytes(gA) ++
        WotsPlus.longToBytes(gB) ++
        WotsPlus.longToBytes(targetG)
    newRootOpt.fold(head)(r => head ++ r)
  }

  case class GovernanceProofBundle(
      nextTreeData: AvlTreeData,
      nextMemberCount: Int,
      avlProofsPacked: Array[Byte],
      metaBytes: Array[Byte]
  )

  /**
    * Action 0 (Spend / Treasury): prove membership of (gA, gB), and if non-terminal,
    * atomically advance both leaf counters in the AVL+ tree.
    */
  def proveSpend(gA: Long, gB: Long, isTerminal: Boolean): Try[GovernanceProofBundle] = Try(atomic {
    require(gA != gB, "Signing guardians must be distinct")
    val (rootA, idxA) = members(gA)
    val (rootB, idxB) = members(gB)
    require(idxA < maxLeaves && idxB < maxLeaves, "Guardian leaf range exhausted")
    require(isTerminal || (idxA + 1 < maxLeaves && idxB + 1 < maxLeaves), "Final guardian leaf requires closure or rotation")
    val keyA          = guardianKey(gA)
    val keyB          = guardianKey(gB)

    // Step 1: Lookup proof for getMany(Coll(keyA, keyB))
    prover.performOneOperation(Lookup(keyA)).get
    prover.performOneOperation(Lookup(keyB)).get
    val lookupProof = prover.generateProof()

    if (isTerminal) {
      GovernanceProofBundle(
        nextTreeData = currentTreeData,
        nextMemberCount = members.size,
        avlProofsPacked = packProofs(lookupProof, Array.emptyByteArray, Array.emptyByteArray),
        metaBytes = packMeta(0.toByte, 1.toByte, gA, gB, 0L, None)
      )
    } else {
      // Step 2: Update proof advancing (idxA -> idxA + 1, idxB -> idxB + 1)
      prover.performOneOperation(Update(keyA, ADValue @@ encodeEntry(rootA, idxA + 1L))).get
      prover.performOneOperation(Update(keyB, ADValue @@ encodeEntry(rootB, idxB + 1L))).get
      val updateProof = prover.generateProof()
      members = members
        .updated(gA, (rootA, idxA + 1L))
        .updated(gB, (rootB, idxB + 1L))

      GovernanceProofBundle(
        nextTreeData = currentTreeData,
        nextMemberCount = members.size,
        avlProofsPacked = packProofs(lookupProof, updateProof, Array.emptyByteArray),
        metaBytes = packMeta(0.toByte, 0.toByte, gA, gB, 0L, None)
      )
    }
  })

  /**
    * Action 1 (Add Guardian): (gA, gB) authorize inserting `newGuardianId -> (newRoot, 0)`
    * while advancing both signers' leaf counters.
    */
  def proveAddGuardian(gA: Long, gB: Long, newGuardianId: Long, newRoot: Array[Byte]): Try[GovernanceProofBundle] = Try(atomic {
    require(!members.contains(newGuardianId) && newRoot.length == tier.hashLen)
    require(gA != gB && newGuardianId >= 0L, "Invalid guardian ids")
    val newRootHex = rootKey(newRoot)
    require(!retiredRootsByGuardian.getOrElse(newGuardianId, Set.empty).contains(newRootHex),
      "Guardian root was previously used by this guardian; reusing an old XMSS root risks one-time leaf replay")
    val (rootA, idxA) = members(gA)
    val (rootB, idxB) = members(gB)
    require(idxA + 1 < maxLeaves && idxB + 1 < maxLeaves, "Final guardian leaf requires closure or rotation")
    val keyA          = guardianKey(gA)
    val keyB          = guardianKey(gB)
    val targetKey     = guardianKey(newGuardianId)

    prover.performOneOperation(Lookup(keyA)).get
    prover.performOneOperation(Lookup(keyB)).get
    val lookupProof = prover.generateProof()

    prover.performOneOperation(Update(keyA, ADValue @@ encodeEntry(rootA, idxA + 1L))).get
    prover.performOneOperation(Update(keyB, ADValue @@ encodeEntry(rootB, idxB + 1L))).get
    val updateProof = prover.generateProof()

    prover.performOneOperation(Insert(targetKey, ADValue @@ encodeEntry(newRoot, 0L))).get
    val mutProof = prover.generateProof()

    members = members
      .updated(gA, (rootA, idxA + 1L))
      .updated(gB, (rootB, idxB + 1L))
      .updated(newGuardianId, (newRoot.clone(), 0L))
    retiredRootsByGuardian = retiredRootsByGuardian.updated(
      newGuardianId,
      retiredRootsByGuardian.getOrElse(newGuardianId, Set.empty) + newRootHex
    )

    GovernanceProofBundle(
      nextTreeData = currentTreeData,
      nextMemberCount = members.size,
      avlProofsPacked = packProofs(lookupProof, updateProof, mutProof),
      metaBytes = packMeta(1.toByte, 0.toByte, gA, gB, newGuardianId, Some(newRoot))
    )
  })

  /**
    * Action 2 (Revoke Compromised Guardian): two distinct active guardians (gA, gB) revoke
    * a third active guardian `targetG` (`memberCount - 1 >= 2`).
    */
  def proveRevokeGuardian(gA: Long, gB: Long, targetG: Long): Try[GovernanceProofBundle] = Try(atomic {
    require(gA != gB && targetG != gA && targetG != gB, "Revoked target must differ from signers")
    require(targetG >= 0L && members.contains(targetG))
    require(members.size > 2, "Cannot revoke below 2-of-N threshold")
    val (rootA, idxA) = members(gA)
    val (rootB, idxB) = members(gB)
    require(idxA + 1 < maxLeaves && idxB + 1 < maxLeaves, "Final guardian leaf requires closure or rotation")
    val keyA          = guardianKey(gA)
    val keyB          = guardianKey(gB)
    val targetKey     = guardianKey(targetG)

    prover.performOneOperation(Lookup(keyA)).get
    prover.performOneOperation(Lookup(keyB)).get
    val lookupProof = prover.generateProof()

    prover.performOneOperation(Update(keyA, ADValue @@ encodeEntry(rootA, idxA + 1L))).get
    prover.performOneOperation(Update(keyB, ADValue @@ encodeEntry(rootB, idxB + 1L))).get
    val updateProof = prover.generateProof()

    prover.performOneOperation(Remove(targetKey)).get
    val mutProof = prover.generateProof()

    members = (members - targetG)
      .updated(gA, (rootA, idxA + 1L))
      .updated(gB, (rootB, idxB + 1L))

    GovernanceProofBundle(
      nextTreeData = currentTreeData,
      nextMemberCount = members.size,
      avlProofsPacked = packProofs(lookupProof, updateProof, mutProof),
      metaBytes = packMeta(2.toByte, 0.toByte, gA, gB, targetG, None)
    )
  })

  /**
    * Action 3 (Rotate Guardian Root): (gA, gB) replace `targetG`'s XMSS Merkle root with a
    * strictly distinct fresh `newRoot` and reset `targetG`'s leaf counter to `0` (infinite DAO lifetime!).
    */
  def proveRotateGuardian(gA: Long, gB: Long, targetG: Long, newRoot: Array[Byte]): Try[GovernanceProofBundle] = Try(atomic {
    require(gA != gB, "Signing guardians must be distinct")
    val (rootA, idxA)       = members(gA)
    val (rootB, idxB)       = members(gB)
    require(targetG >= 0L && members.contains(targetG) && newRoot.length == tier.hashLen)
    val (oldTargetRoot, _)  = members(targetG)
    require(!java.util.Arrays.equals(oldTargetRoot, newRoot), "Rotated root must differ from previous root")
    val newRootHex          = rootKey(newRoot)
    require(!retiredRootsByGuardian.getOrElse(targetG, Set.empty).contains(newRootHex),
      "Rotated root was previously used by this guardian; reusing an old XMSS root risks one-time leaf replay")

    require(idxA < maxLeaves && idxB < maxLeaves, "Guardian leaf range exhausted")
    require((targetG == gA || idxA + 1 < maxLeaves) && (targetG == gB || idxB + 1 < maxLeaves),
      "A signer using its final leaf must rotate its own root")
    val keyA      = guardianKey(gA)
    val keyB      = guardianKey(gB)
    val targetKey = guardianKey(targetG)

    // Lookup ALL THREE keys (keyA, keyB, targetKey) so consensus verifies newRoot != oldTargetRoot!
    prover.performOneOperation(Lookup(keyA)).get
    prover.performOneOperation(Lookup(keyB)).get
    prover.performOneOperation(Lookup(targetKey)).get
    val lookupProof = prover.generateProof()

    // Advance signers' counters first
    prover.performOneOperation(Update(keyA, ADValue @@ encodeEntry(rootA, idxA + 1L))).get
    prover.performOneOperation(Update(keyB, ADValue @@ encodeEntry(rootB, idxB + 1L))).get
    val updateProof = prover.generateProof()

    // Overwrite targetG with (newRoot, 0L)
    prover.performOneOperation(Update(targetKey, ADValue @@ encodeEntry(newRoot, 0L))).get
    val mutProof = prover.generateProof()

    members = members
      .updated(gA, (rootA, idxA + 1L))
      .updated(gB, (rootB, idxB + 1L))
      .updated(targetG, (newRoot.clone(), 0L))
    retiredRootsByGuardian = retiredRootsByGuardian.updated(
      targetG,
      retiredRootsByGuardian.getOrElse(targetG, Set.empty) + newRootHex
    )

    GovernanceProofBundle(
      nextTreeData = currentTreeData,
      nextMemberCount = members.size,
      avlProofsPacked = packProofs(lookupProof, updateProof, mutProof),
      metaBytes = packMeta(3.toByte, 0.toByte, gA, gB, targetG, Some(newRoot))
    )
  })
}
