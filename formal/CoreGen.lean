import Layout
import Chain

namespace Slh

abbrev Bytes := List W8
abbrev Hash := Bytes → Bytes

namespace Gen

def pieceBytes (signature : Bytes) (piece : Piece) : Option Bytes := do
  let start ← piece.bounds.1
  let stop ← piece.bounds.2
  return (signature.drop start.toNat).take (stop - start).toNat

def keyRoot (key : Bytes) := (key.take 32).drop 16

def messageBlock (hash : Hash) (key signature message : Bytes) : Option Bytes := do
  let head := (← pieceBytes signature .randomizer) ++ key.take 16
  let inner := hash (head ++ keyRoot key ++ [0#8, 0#8] ++ message)
  return hash (head ++ inner ++ List.replicate 4 0#8)

def collect {count : Nat} (part : Fin count → Option Bytes) : Option Bytes :=
  (List.finRange count).foldlM (fun acc position => do return acc ++ (← part position)) []

def nodeHash (hash : Hash) (key : Bytes) (layer : W8) (tree : W64) (kind : W8)
    (pair height position : Int) (payload : Bytes) :=
  (hash (key.take 16 ++ List.replicate 48 0#8 ++ [layer] ++ longBytes tree ++ [kind] ++
    intBytes pair ++ intBytes height ++ intBytes position ++ payload)).take 16

def endpoint (hash : Hash) (key signature : Bytes) (state : W64) (layer : Fin 7)
    (digits : List SInt) (chain : Fin 35) : Option Bytes := do
  let digit ← (← digits[chain.val + 1]?)
  let start ← pieceBytes signature (.wotsPart layer chain)
  runChain hash key start state layer.val chain.val digit.toNat

def wotsKey (hash : Hash) (key signature message : Bytes) (state : W64) (layer : Fin 7) : Option Bytes := do
  let octet ← signedByte (Int.ofNat layer.val)
  let pair ← child state
  let parts ← collect (endpoint hash key signature state layer (wotsOutput message))
  return nodeHash hash key octet (parent state) 1#8 pair 0 0 parts

def siblingStep (combine : Int → Int → Bytes → Bytes) (node sibling : Bytes) (index : Int)
    (level : Nat) : Option (Bytes × Int) := do
  let next ← (checkedDiv (some index) (some 2))
  let parity ← (checkedRem (some index) (some 2))
  let height ← (checkedAdd (some (Int.ofNat level)) (some 1))
  let data := if parity = 0 then node ++ sibling else sibling ++ node
  return (combine height next data, next)

def path {count : Nat} (combine : Int → Int → Bytes → Bytes) (signature : Bytes)
    (auth : Fin count → Piece) (start : Bytes) (index : Int) : Option Bytes := do
  let result ← (List.finRange count).foldlM (fun current level => do
    let sibling ← pieceBytes signature (auth level)
    siblingStep combine current.1 sibling current.2 level.val) (start, index)
  return result.1

def forsRoot (hash : Hash) (key signature : Bytes) (digest : Digest) (pair : Int)
    (lane : Fin 14) : Option Bytes := do
  let index ← indexedBase digest (BitVec.ofNat 32 lane.val)
  let secret ← pieceBytes signature (.forsSecret lane)
  let start := nodeHash hash key 0#8 (tree digest) 3#8 pair 0 index secret
  path (nodeHash hash key 0#8 (tree digest) 3#8 pair) signature (.forsAuth lane) start index

def forsKey (hash : Hash) (key signature : Bytes) (digest : Digest) (pair : Int) : Option Bytes := do
  let roots ← collect (forsRoot hash key signature digest pair)
  return nodeHash hash key 0#8 (tree digest) 4#8 pair 0 0 roots

def layerStep (hash : Hash) (key signature : Bytes) (current : Bytes × W64)
    (layer : Fin 7) : Option (Bytes × W64) := do
  let octet ← signedByte (Int.ofNat layer.val)
  let index ← child current.2
  let start ← wotsKey hash key signature current.1 current.2 layer
  let next ← path (nodeHash hash key octet (parent current.2) 2#8 0) signature
    (.xmssAuth layer) start index
  return (next, parent current.2)

def rebuild (hash : Hash) (key signature message : Bytes) : Option (Bytes × Bytes × Bytes) := do
  let block ← messageBlock hash key signature message
  let digest : Digest := fun position => block[position.val]?.getD 0#8
  let index ← leaf digest
  let auth ← forsKey hash key signature digest index
  let state := pack (tree digest) (BitVec.ofInt 32 index)
  let result ← (List.finRange 7).foldlM (layerStep hash key signature) (auth, state)
  return (block, auth, result.1)

def verify (hash : Hash) (key signature message : Bytes) : Option Bool := do
  if !signatureLength signature.length then return false
  let result ← rebuild hash key signature message
  return result.2.2 == keyRoot key

end Gen
end Slh
