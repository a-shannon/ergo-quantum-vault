import Layout
import Chain

open Slh

def natural (result : SInt) : Option Nat := do
  let value ← result
  if value < 0 then none else some value.toNat

def observe (digest : Digest) : Option (Array Nat) := do
  let tree := Gen.tree digest
  let leaf ← natural (Gen.leaf digest)
  let mut state := Gen.pack tree (BitVec.ofNat 32 leaf)
  let mut values := #[tree.toNat, leaf, state.toNat]
  for _ in [:7] do
    let child ← natural (Gen.child state)
    state := Gen.parent state
    values := (values.push child).push state.toNat
  for index in [:14] do
    let lane := BitVec.ofNat 32 index
    let offset ← natural (Gen.offset lane)
    if bound : offset + 2 < 21 then
      let base ← natural (Gen.forsBase lane (digest ⟨offset, by omega⟩)
        (digest ⟨offset + 1, by omega⟩) (digest ⟨offset + 2, by omega⟩))
      values := (values.push offset).push base
    else
      failure
  return values

def indexOutputs (numbers : List Nat) : Option (Array Nat) := do
  let octets := numbers.toArray
  unless octets.all (· < 256) do failure
  if size : octets.size = 32 then
    observe (fun position => BitVec.ofNat 8 (octets[position.val]'(by rw [size]; exact position.isLt)))
  else failure

def coordinate (limit value : Nat) : Option (Fin limit) :=
  if valid : value < limit then some ⟨value, valid⟩ else none

def layoutOutputs (numbers : List Nat) : Option (Array Nat) := do
  let [size, lane, level, layer, chain, height] := numbers | failure
  unless size ≤ 8192 do failure
  let lane ← coordinate 14 lane
  let layer ← coordinate 7 layer
  let pieces : List Piece := [.randomizer, .forsSecret lane, .forsAuth lane (← coordinate 12 level),
    .wotsPart layer (← coordinate 35 chain), .xmssAuth layer (← coordinate 9 height)]
  let mut values := #[if Gen.signatureLength size then 1 else 0]
  for piece in pieces do
    let (start, stop) := piece.bounds
    values := (values.push (← natural start)).push (← natural stop)
  return values

def wotsOutputs (numbers : List Nat) : Option (Array Nat) := do
  unless numbers.length == 16 && numbers.all (· < 256) do failure
  let node := numbers.map (BitVec.ofNat 8)
  let result ← (wotsOutput node).mapM natural
  return result.toArray

def chainOutputs (numbers : List Nat) : Option (Array Nat) := do
  let layer :: state :: chain :: probe :: octets := numbers | failure
  unless layer < 7 && state < 2^63 && chain < 35 && probe < 15 do failure
  unless octets.length == 64 && octets.all (· < 256) do failure
  let bytes := octets.map (BitVec.ofNat 8)
  let key := bytes.take 32
  let start := (bytes.drop 32).take 16
  let message := bytes.drop 48
  let digit ← natural (← (wotsOutput message)[chain + 1]?)
  unless digit < 16 do failure
  let steps := Gen.chainSteps digit
  let input ← Gen.chainInput key start (BitVec.ofNat 64 state) layer chain probe
  unless steps.length ≤ 15 && input.length == 102 do failure
  return ([digit, steps.length] ++ steps ++ List.replicate (15 - steps.length) 15 ++ input.map BitVec.toNat).toArray

def replay (path : String) (inputs outputs : Nat) (run : List Nat → Option (Array Nat)) : IO Unit := do
  let rows ← IO.FS.lines path
  unless rows.size = 5120 do throw (IO.userError s!"Expected 5120 rows, got {rows.size}")
  for row in rows, index in [:rows.size] do
    let some numbers := (row.splitOn " ").mapM String.toNat?
      | throw (IO.userError s!"Invalid decimal value in row {index}")
    unless numbers.length = inputs + outputs do
      throw (IO.userError s!"Invalid column count in row {index}")
    let some actual := run (numbers.take inputs) | throw (IO.userError s!"Invalid input in row {index}")
    unless actual == (numbers.drop inputs).toArray do
      throw (IO.userError s!"Compiled Sigma and Lean disagree in row {index}")
  IO.println s!"Matched {rows.size} rows of {outputs} observations in {path}."

def main (args : List String) : IO Unit := do
  let [indices, layout, wots, chains] := args | throw (IO.userError "Expected index, layout, WOTS+ and chain vector files")
  replay indices 32 45 indexOutputs
  replay layout 6 11 layoutOutputs
  replay wots 16 36 wotsOutputs
  replay chains 68 119 chainOutputs
