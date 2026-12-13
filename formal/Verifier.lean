import Paths

namespace Slh

def blockSpec (hash : Hash) (key signature message : Bytes) :=
  let salt := signature.take 16
  let inner := hash (salt ++ key ++ ([0#8, 0#8] ++ message))
  hash (salt ++ key.take 16 ++ inner ++ toByte 4 0)

theorem rootSlice (key : Bytes) (keySize : key.length = 32) :
    Gen.keyRoot key = key.drop 16 ∧ (key.drop 16).length = 16 := by
  rw [Gen.keyRoot, List.take_of_length_le (by omega), List.length_drop, keySize]
  exact ⟨rfl, rfl⟩

theorem blockExact (hash : Hash) (width : HashWidth hash) (key signature message : Bytes)
    (keySize : key.length = 32) (size : signature.length = 7856) :
    Gen.messageBlock hash key signature message = some (blockSpec hash key signature message) ∧
    (blockSpec hash key signature message).length = 32 ∧ ((blockSpec hash key signature message).take 30).length = 30 := by
  have length : (blockSpec hash key signature message).length = 32 := width _
  refine ⟨?_, length, by rw [List.length_take, length]; rfl⟩
  rw [Gen.messageBlock, (pieceExact signature size .randomizer).1, bindKnown, (rootSlice key keySize).1]
  have salt : pieceAt signature .randomizer = signature.take 16 := rfl
  simp only [salt, blockSpec, List.append_assoc, List.take_append_drop]
  rfl

def digestFrom (block : Bytes) : Digest := fun position => block[position.val]?.getD 0#8

theorem digestFields (block : Bytes) :
    let full := digestFrom block
    let short := digestFrom (block.take 30)
    bigEndian full 21 = bigEndian short 21 ∧ treeWord full = treeWord short ∧ leafValue full = leafValue short := by
  have same (position : Fin 32) (bound : position.val < 30) :
      digestFrom (block.take 30) position = digestFrom block position := by
    simp only [digestFrom, List.getElem?_take_of_lt bound]
  have leading (count : Nat) (bound : count ≤ 21) :
      bigEndian (digestFrom block) count = bigEndian (digestFrom (block.take 30)) count := by
    induction count with
    | zero => rfl
    | succ count previous =>
      have valid : count < 32 := by omega
      rw [bigEndian, bigEndian, previous (by omega), octet, octet, dif_pos valid, dif_pos valid,
        same _ (show count < 30 by omega)]
  refine ⟨leading _ (by decide), ?_, ?_⟩ <;> simp (disch := decide) only [treeWord, leafValue, same]

theorem trimDigest (hash : Hash) (key signature block : Bytes) :
    let full := digestFrom block
    let short := digestFrom (block.take 30)
    forsKeySpec hash key signature full = forsKeySpec hash key signature short ∧
    hypertreeSpec hash key signature full = hypertreeSpec hash key signature short := by
  obtain ⟨leading, tree, leaf⟩ := digestFields block
  have indices (depth : Nat) : layerIndices (digestFrom block) depth = layerIndices (digestFrom (block.take 30)) depth := by
    induction depth with
    | zero => simp only [layerIndices, tree, leaf]
    | succ depth previous => simp only [layerIndices, previous]
  have roots : forsRootSpec hash key signature (digestFrom block) =
      forsRootSpec hash key signature (digestFrom (block.take 30)) := by
    funext lane
    simp only [forsRootSpec, base12, leading, tree, leaf]
  have step : layerSpec hash key signature (digestFrom block) = layerSpec hash key signature (digestFrom (block.take 30)) := by
    funext message layer
    simp only [layerSpec, indices]
  constructor
  · simp only [forsKeySpec, forsPartsSpec, tree, leaf, roots]
  · funext message
    simp only [hypertreeSpec, step]

def reconstruction (hash : Hash) (key signature message : Bytes) :=
  let block := blockSpec hash key signature message
  let digest := digestFrom (block.take 30)
  let auth := forsKeySpec hash key signature digest
  (block, auth, hypertreeSpec hash key signature digest auth)

theorem rebuildExact (hash : Hash) (width : HashWidth hash) (key signature message : Bytes)
    (keySize : key.length = 32) (size : signature.length = 7856) :
    let result := reconstruction hash key signature message
    Gen.rebuild hash key signature message = some result ∧
      result.1.length = 32 ∧ result.2.1.length = 16 ∧ result.2.2.length = 16 := by
  let block := blockSpec hash key signature message
  let digest := digestFrom block
  have first := blockExact hash width key signature message keySize size
  have auth := forsKeyExact hash width key signature keySize size digest
  have layers := hypertreeExact hash width key signature keySize size digest _ auth.2.2.2
  have trimmed := trimDigest hash key signature block
  have init := (initialExact digest).1
  rw [leafExact, Option.map_some, Option.some.injEq] at init
  dsimp only [reconstruction]
  rw [← trimmed.1, ← trimmed.2]
  refine ⟨?_, first.2.1, auth.2.2.2, layers.2⟩
  rw [Gen.rebuild, first.1, bindKnown]
  dsimp only
  have read : (fun position : Fin 32 => (blockSpec hash key signature message)[position.val]?.getD 0#8) = digest := rfl
  rw [read, leafExact, bindKnown, auth.1, bindKnown, init, layers.1, bindKnown]
  rfl

def verifySpec (hash : Hash) (key signature message : Bytes) : Bool :=
  if signature.length = 7856 then (reconstruction hash key signature message).2.2 == key.drop 16 else false

theorem verifyExact (hash : Hash) (width : HashWidth hash) (key signature message : Bytes)
    (keySize : key.length = 32) :
    Gen.verify hash key signature message = some (verifySpec hash key signature message) := by
  by_cases size : signature.length = 7856
  · simp only [Gen.verify, Gen.signatureLength, size, beq_self_eq_true, Bool.not_true, Bool.false_eq_true,
      if_false, (rebuildExact hash width key signature message keySize size).1, bindKnown,
      (rootSlice key keySize).1, verifySpec, if_true]
    rfl
  · simp [Gen.verify, Gen.signatureLength, verifySpec, size]

end Slh
