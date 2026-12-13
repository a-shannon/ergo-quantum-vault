import Prim

namespace Slh.Gen

def pureSha256 := "fd03cd858fafc467bd29aec9431a2ce86ec5517a2cbd7f7d4be89c76defd4d53"
def hybridSha256 := "c7de3fb4b3ab871446c3a3e44d3ca52e3c2605370fc0e7f946d358b2feceb5d3"

def tree (digest : Digest) : W64 := ((0#8 ++ digest 21 ++ digest 22 ++ digest 23 ++ digest 24 ++ digest 25 ++ digest 26 ++ digest 27) &&& 18014398509481983#64)

def leaf (digest : Digest) : SInt := (checkedAdd (checkedMul (checkedRem (selectLT (widenByte (digest 28)) (some 0) (checkedAdd (widenByte (digest 28)) (some 256)) (widenByte (digest 28))) (some 2)) (some 256)) (selectLT (widenByte (digest 29)) (some 0) (checkedAdd (widenByte (digest 29)) (some 256)) (widenByte (digest 29))))

def pack (treeId : W64) (leafId : W32) : W64 := ((treeId <<< 9) ||| (widenInt leafId))

def parent (state : W64) : W64 := (BitVec.sshiftRight state 9)

def child (state : W64) : SInt := (narrowLong (state &&& 511#64))

def offset (lane : W32) : SInt := (checkedMul (checkedDiv (some lane.toInt) (some 2)) (some 3))

def forsBase (lane : W32) (first middle last : W8) : SInt := (checkedAdd (checkedMul (some lane.toInt) (some 4096)) (selectEq (checkedRem (some lane.toInt) (some 2)) (some 0) (checkedAdd (checkedMul (selectLT (widenByte first) (some 0) (checkedAdd (widenByte first) (some 256)) (widenByte first)) (some 16)) (checkedDiv (selectLT (widenByte middle) (some 0) (checkedAdd (widenByte middle) (some 256)) (widenByte middle)) (some 16))) (checkedAdd (checkedMul (checkedRem (selectLT (widenByte middle) (some 0) (checkedAdd (widenByte middle) (some 256)) (widenByte middle)) (some 16)) (some 256)) (selectLT (widenByte last) (some 0) (checkedAdd (widenByte last) (some 256)) (widenByte last)))))

def signatureLength (length : Nat) : Bool := length == 7856

def randomizer : SInt × SInt := ((some 0), (some 16))

def forsSecret (lane : Nat) : SInt × SInt := ((checkedAdd (some 16) (checkedMul (some (Int.ofNat lane)) (some 208))), (checkedAdd (checkedAdd (some 16) (checkedMul (some (Int.ofNat lane)) (some 208))) (some 16)))

def forsAuth (lane : Nat) (level : Nat) : SInt × SInt := ((checkedAdd (checkedAdd (checkedAdd (some 16) (checkedMul (some (Int.ofNat lane)) (some 208))) (some 16)) (checkedMul (some (Int.ofNat level)) (some 16))), (checkedAdd (checkedAdd (checkedAdd (checkedAdd (some 16) (checkedMul (some (Int.ofNat lane)) (some 208))) (some 16)) (checkedMul (some (Int.ofNat level)) (some 16))) (some 16)))

def wotsPart (layer : Nat) (chain : Nat) : SInt × SInt := ((checkedAdd (checkedAdd (some 2928) (checkedMul (some (Int.ofNat layer)) (some 704))) (checkedMul (some (Int.ofNat chain)) (some 16))), (checkedAdd (checkedAdd (checkedAdd (some 2928) (checkedMul (some (Int.ofNat layer)) (some 704))) (checkedMul (some (Int.ofNat chain)) (some 16))) (some 16)))

def xmssAuth (layer : Nat) (level : Nat) : SInt × SInt := ((checkedAdd (checkedAdd (checkedAdd (some 2928) (checkedMul (some (Int.ofNat layer)) (some 704))) (some 560)) (checkedMul (some (Int.ofNat level)) (some 16))), (checkedAdd (checkedAdd (checkedAdd (checkedAdd (some 2928) (checkedMul (some (Int.ofNat layer)) (some 704))) (some 560)) (checkedMul (some (Int.ofNat level)) (some 16))) (some 16)))

def wotsStart : SInt := (some 0)

def wotsStep (raw : W8) (previous : SInt) : SInt × SInt × SInt :=
  ((checkedDiv (selectLT (widenByte raw) (some 0) (checkedAdd (widenByte raw) (some 256)) (widenByte raw)) (some 16)),
   (checkedRem (selectLT (widenByte raw) (some 0) (checkedAdd (widenByte raw) (some 256)) (widenByte raw)) (some 16)),
   (checkedAdd previous (checkedSub (checkedSub (some 30) (checkedDiv (selectLT (widenByte raw) (some 0) (checkedAdd (widenByte raw) (some 256)) (widenByte raw)) (some 16))) (checkedRem (selectLT (widenByte raw) (some 0) (checkedAdd (widenByte raw) (some 256)) (widenByte raw)) (some 16)))))

def wotsSuffix (total : SInt) : SInt × SInt × SInt := ((checkedRem (checkedDiv total (some 256)) (some 16)), (checkedRem (checkedDiv total (some 16)) (some 16)), (checkedRem total (some 16)))

def chainSteps (digit : Nat) : List Nat :=
  ((([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34].take 15).take 15).drop digit)

def chainAddress (state : W64) (layer chain step : Nat) : Option (List W8) := do
  let layerByte ← signedByte (Int.ofNat layer)
  let leafIndex ← child state
  return [layerByte] ++ longBytes (parent state) ++ [0#8] ++ intBytes leafIndex ++ intBytes (Int.ofNat chain) ++ intBytes (Int.ofNat step)

def chainInput (key node : List W8) (state : W64) (layer chain step : Nat) : Option (List W8) := do
  let address ← chainAddress state layer chain step
  return (key.take 16).drop 0 ++ List.replicate 48 0#8 ++ address ++ node

def runChain (hash : List W8 → List W8) (key start : List W8) (state : W64) (layer chain digit : Nat) : Option (List W8) :=
  (chainSteps digit).foldlM (fun node step => do
    let input ← chainInput key node state layer chain step
    return (hash input).take 16) start

end Slh.Gen
