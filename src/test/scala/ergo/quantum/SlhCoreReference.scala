package ergo.quantum

import java.nio.ByteBuffer
import java.security.MessageDigest

object SlhCoreReference {
  def run(key: Array[Byte], signature: Array[Byte], message: Array[Byte]): SlhCoreTrace = {
    require(key.length == 32 && signature.length == 7856)
    val hash = MessageDigest.getInstance("SHA-256")
    val cursor = ByteBuffer.wrap(signature)
    def read(): Array[Byte] = {
      val piece = new Array[Byte](16)
      cursor.get(piece)
      piece
    }
    val randomizer = read()
    val seed = key.take(16)
    val inner = hash.digest(randomizer ++ key ++ Array[Byte](0, 0) ++ message)
    val block = hash.digest(randomizer ++ seed ++ inner ++ ByteBuffer.allocate(4).putInt(0).array())
    val digest = block.take(30)
    val indices = BigInt(1, digest.take(21))
    var tree = (BigInt(1, digest.slice(21, 28)) % (BigInt(1) << 54)).toLong
    var leaf = (BigInt(1, digest.takeRight(2)) % 512).toInt
    val pad = new Array[Byte](48)
    def compress(layer: Int, kind: Int, pair: Int, height: Int, index: Int, data: Array[Byte]): Array[Byte] = {
      val full = ByteBuffer.allocate(32).putInt(layer).putInt(0).putLong(tree).putInt(kind)
        .putInt(pair).putInt(height).putInt(index).array()
      hash.update(seed)
      hash.update(pad)
      hash.update(full, 3, 1)
      hash.update(full, 8, 8)
      hash.update(full, 19, 13)
      hash.digest(data).take(16)
    }
    def climb(start: Array[Byte], layer: Int, local: Int, base: Int, levels: Int): Array[Byte] = {
      val isFors = levels == 12
      (0 until levels).foldLeft(start) { (node, level) =>
        val sibling = read()
        val data = if ((local >>> level & 1) == 0) node ++ sibling else sibling ++ node
        compress(layer, if (isFors) 3 else 2, if (isFors) leaf else 0, level + 1, base >>> (level + 1), data)
      }
    }
    val roots = Array.tabulate(14) { lane =>
      val digit = (indices >> (12 * (13 - lane))).toInt & 4095
      val base = (lane << 12) | digit
      val first = compress(0, 3, leaf, 0, base, read())
      climb(first, 0, digit, base, 12)
    }
    require(cursor.position() == 2928)
    val fors = compress(0, 4, leaf, 0, 0, roots.flatten)
    def digits(bytes: Array[Byte]): Array[Int] = bytes.flatMap(raw => Array((raw & 255) >>> 4, raw & 15))
    val root = (0 until 7).foldLeft(fors) { (node, layer) =>
      val plain = digits(node)
      val checksum = plain.map(15 - _).sum << 4
      val suffix = digits(ByteBuffer.allocate(2).putShort(checksum.toShort).array()).take(3)
      val endpoints = (plain ++ suffix).zipWithIndex.map { case (digit, chain) =>
        (digit until 15).foldLeft(read()) { (value, step) => compress(layer, 0, leaf, chain, step, value) }
      }
      val wots = compress(layer, 1, leaf, 0, 0, endpoints.flatten)
      val next = climb(wots, layer, leaf, leaf, 9)
      leaf = (tree % 512).toInt
      tree = tree >>> 9
      next
    }
    require(!cursor.hasRemaining)
    SlhCoreTrace(block.toVector, fors.toVector, root.toVector, root.sameElements(key.drop(16)))
  }
}
