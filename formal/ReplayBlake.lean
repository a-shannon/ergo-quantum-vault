import CoreGen

namespace Slh.ReplayBlake

private def initial : Array UInt64 := #[
  0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
  0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179]

private def schedule : Array (Array Nat) := #[
  #[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],
  #[14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3],
  #[11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4],
  #[7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8],
  #[9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13],
  #[2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9],
  #[12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11],
  #[13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10],
  #[6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5],
  #[10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0]]

@[inline] private def rotate (word bits : UInt64) := (word >>> bits) ||| (word <<< (64 - bits))

@[inline] private def mix (state : Array UInt64) (first second third fourth : Nat) (left right : UInt64) :=
  let firstHalf := state[first]! + state[second]! + left
  let fourthHalf := rotate (state[fourth]! ^^^ firstHalf) 32
  let thirdHalf := state[third]! + fourthHalf
  let secondHalf := rotate (state[second]! ^^^ thirdHalf) 24
  let firstEnd := firstHalf + secondHalf + right
  let fourthEnd := rotate (fourthHalf ^^^ firstEnd) 16
  let thirdEnd := thirdHalf + fourthEnd
  let secondEnd := rotate (secondHalf ^^^ thirdEnd) 63
  (((state.set! first firstEnd).set! second secondEnd).set! third thirdEnd).set! fourth fourthEnd

private def compress (state : Array UInt64) (bytes : Array W8) (offset : Nat) : Array UInt64 := Id.run do
  let mut words := #[]
  for index in [:16] do
    let mut word : UInt64 := 0
    for octet in [:8] do
      let raw := bytes[offset + 8 * index + octet]?.getD 0
      word := word ||| (raw.toNat.toUInt64 <<< (8 * octet).toUInt64)
    words := words.push word
  let mut lanes := state ++ initial
  lanes := lanes.set! 12 (lanes[12]! ^^^ (min bytes.size (offset + 128)).toUInt64)
  if offset + 128 ≥ bytes.size then lanes := lanes.set! 14 (~~~lanes[14]!)
  for round in [:12] do
    let order := schedule[round % 10]!
    for column in [:4] do
      lanes := mix lanes column (4 + column) (8 + column) (12 + column)
        words[order[2 * column]!]! words[order[2 * column + 1]!]!
    for diagonal in [:4] do
      lanes := mix lanes diagonal (4 + (diagonal + 1) % 4) (8 + (diagonal + 2) % 4) (12 + (diagonal + 3) % 4)
        words[order[8 + 2 * diagonal]!]! words[order[9 + 2 * diagonal]!]!
  return state.mapIdx (fun index word => word ^^^ lanes[index]! ^^^ lanes[index + 8]!)

def blake (input : Bytes) : Bytes := Id.run do
  let bytes := input.toArray
  let mut state := initial.set! 0 (initial[0]! ^^^ 0x01010020)
  for index in [:max 1 ((bytes.size + 127) / 128)] do state := compress state bytes (index * 128)
  let mut result := []
  for index in [:4] do
    for shift in [:8] do result := (state[index]! >>> (8 * shift).toUInt64).toUInt8.toBitVec :: result
  return result.reverse

end Slh.ReplayBlake
