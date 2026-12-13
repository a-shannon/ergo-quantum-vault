import CoreGen

namespace Slh.ReplayHash

private def initialWords : Array UInt32 := #[
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]

private def constants : Array UInt32 := #[
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]

@[inline] private def rotate (word bits : UInt32) := (word >>> bits) ||| (word <<< (32 - bits))

private def padded (input : Bytes) : ByteArray := Id.run do
  let length := input.length
  let zeros := (119 - length % 64) % 64
  let mut output := ByteArray.emptyWithCapacity (length + zeros + 9)
  for octet in input do output := output.push (UInt8.ofBitVec octet)
  output := output.push 0x80
  for _ in [:zeros] do output := output.push 0
  for index in [:8] do output := output.push (UInt8.ofNat ((length * 8) >>> (8 * (7 - index))))
  return output

private def compress (state : Array UInt32) (input : ByteArray) (offset : Nat) : Array UInt32 := Id.run do
  let mut words := Array.emptyWithCapacity 64
  for index in [:16] do
    let start := offset + index * 4
    let word := (input[start]!.toUInt32 <<< 24) ||| (input[start + 1]!.toUInt32 <<< 16) |||
      (input[start + 2]!.toUInt32 <<< 8) ||| input[start + 3]!.toUInt32
    words := words.push word
  for index in [16:64] do
    let older := words[index - 15]!
    let recent := words[index - 2]!
    let small0 := rotate older 7 ^^^ rotate older 18 ^^^ (older >>> 3)
    let small1 := rotate recent 17 ^^^ rotate recent 19 ^^^ (recent >>> 10)
    words := words.push (small1 + words[index - 7]! + small0 + words[index - 16]!)
  let mut regA := state[0]!
  let mut regB := state[1]!
  let mut regC := state[2]!
  let mut regD := state[3]!
  let mut regE := state[4]!
  let mut regF := state[5]!
  let mut regG := state[6]!
  let mut regH := state[7]!
  for index in [:64] do
    let big1 := rotate regE 6 ^^^ rotate regE 11 ^^^ rotate regE 25
    let choose := (regE &&& regF) ^^^ (~~~regE &&& regG)
    let tmp1 := regH + big1 + choose + constants[index]! + words[index]!
    let big0 := rotate regA 2 ^^^ rotate regA 13 ^^^ rotate regA 22
    let majority := (regA &&& regB) ^^^ (regA &&& regC) ^^^ (regB &&& regC)
    regH := regG
    regG := regF
    regF := regE
    regE := regD + tmp1
    regD := regC
    regC := regB
    regB := regA
    regA := tmp1 + big0 + majority
  return #[state[0]! + regA, state[1]! + regB, state[2]! + regC, state[3]! + regD,
    state[4]! + regE, state[5]! + regF, state[6]! + regG, state[7]! + regH]

def sha256 (input : Bytes) : Bytes := Id.run do
  let blocks := padded input
  let mut state := initialWords
  for index in [:blocks.size / 64] do state := compress state blocks (index * 64)
  let mut result := []
  for word in state do
    for shift in [24, 16, 8, 0] do result := (word >>> shift).toUInt8.toBitVec :: result
  return result.reverse

end Slh.ReplayHash
