import Assembly

namespace Slh

theorem orderedFold {count : Nat} {State : Type} (state : Nat → State)
    (actual : Bytes × State → Fin count → Option (Bytes × State)) (step : Bytes → Fin count → Bytes)
    (exactStep : ∀ node : Bytes, node.length = 16 → ∀ level : Fin count,
      actual (node, state level.val) level = some (step node level, state (level.val + 1)) ∧
        (step node level).length = 16) (start : Bytes) (startSize : start.length = 16) :
    (List.finRange count).foldlM actual (start, state 0) =
      some ((List.finRange count).foldl step start, state count) ∧
    ((List.finRange count).foldl step start).length = 16 := by
  have loop (levels : List (Fin count)) (offset : Nat)
      (order : levels.map Fin.val = List.range' offset levels.length) (node : Bytes) (size : node.length = 16) :
      levels.foldlM actual (node, state offset) = some (levels.foldl step node, state (offset + levels.length)) ∧
      (levels.foldl step node).length = 16 := by
    induction levels generalizing offset node with
    | nil => exact ⟨rfl, size⟩
    | cons level rest previous =>
      simp only [List.map_cons, List.length_cons, List.range'_succ, List.cons.injEq] at order
      obtain ⟨rfl, ordered⟩ := order
      have current := exactStep node size level
      rw [List.foldlM_cons, current.1, List.foldl_cons, List.length_cons,
        show level.val + (rest.length + 1) = level.val + 1 + rest.length by omega]
      exact previous _ ordered _ current.2
  have order : (List.finRange count).map Fin.val = List.range' 0 (List.finRange count).length := by
    apply List.ext_getElem <;> simp
  simpa only [Nat.zero_add, List.length_finRange] using loop _ 0 order start startSize

theorem pathParity (lane localIndex level : Nat) (bound : level < 12) :
    (lane * 4096 + localIndex) / 2^level % 2 = localIndex / 2^level % 2 := by
  have factor : 4096 = 2^(11 - level) * 2 * 2^level := by
    rw [← Nat.pow_succ, show (11 - level).succ = 12 - level by omega, Nat.pow_sub_mul_pow 2 (by omega)]
  rw [factor, Nat.add_comm, ← Nat.mul_assoc, Nat.add_mul_div_right _ _ (Nat.two_pow_pos _),
    ← Nat.mul_assoc, Nat.add_mul_mod_self_right]

def pathStep {count : Nat} (hash : Hash) (key signature : Bytes) (layer tree kind pair global localIndex : Nat)
    (auth : Fin count → Piece) (node : Bytes) (level : Fin count) :=
  let sibling := pieceAt signature (auth level)
  let data := if localIndex / 2^level.val % 2 = 0 then node ++ sibling else sibling ++ node
  nodeSpec hash key layer tree kind pair (level.val + 1) (global / 2^(level.val + 1)) data

def pathSpec {count : Nat} (hash : Hash) (key signature : Bytes) (layer tree kind pair global localIndex : Nat)
    (auth : Fin count → Piece) (start : Bytes) :=
  (List.finRange count).foldl (pathStep hash key signature layer tree kind pair global localIndex auth) start

theorem siblingExact (combine : Int → Int → Bytes → Bytes) (node sibling : Bytes) (index level : Nat)
    (indexBound : index < 57344) (levelBound : level < 12) :
    Gen.siblingStep combine node sibling (Int.ofNat index) level = some
      (combine (Int.ofNat (level + 1)) (Int.ofNat (index / 2))
        (if index % 2 = 0 then node ++ sibling else sibling ++ node), Int.ofNat (index / 2)) := by
  simp (disch := omega) [Gen.siblingStep, divSafe, remSafe, addSafe, Int.natCast_ediv]
  simp only [show (↑index % 2 = (0 : Int)) ↔ (index % 2 = 0) by omega]

theorem pathExact {count : Nat} (hash : Hash) (width : HashWidth hash) (key signature : Bytes)
    (size : signature.length = 7856) (layer : Nat) (tree : W64) (kind pair global localIndex : Nat)
    (auth : Fin count → Piece) (start : Bytes) (startSize : start.length = 16) (levels : count ≤ 12)
    (pairBound : pair < 512) (globalBound : global < 57344)
    (even : ∀ level : Fin count, global / 2^level.val % 2 = localIndex / 2^level.val % 2) :
    let result := pathSpec hash key signature layer tree.toNat kind pair global localIndex auth start
    Gen.path (Gen.nodeHash hash key (BitVec.ofNat 8 layer) tree (BitVec.ofNat 8 kind) (Int.ofNat pair))
      signature auth start (Int.ofNat global) = some result ∧ result.length = 16 := by
  let combine := Gen.nodeHash hash key (BitVec.ofNat 8 layer) tree (BitVec.ofNat 8 kind) (Int.ofNat pair)
  let actual (current : Bytes × Int) (level : Fin count) := do
    let sibling ← Gen.pieceBytes signature (auth level)
    Gen.siblingStep combine current.1 sibling current.2 level.val
  let state (level : Nat) := Int.ofNat (global / 2^level)
  let step := pathStep hash key signature layer tree.toNat kind pair global localIndex auth
  have single (node : Bytes) (_ : node.length = 16) (level : Fin count) :
      actual (node, state level.val) level = some (step node level, state (level.val + 1)) ∧
      (step node level).length = 16 := by
    refine ⟨?_, nodeWidth _ width ..⟩
    have bound (shift : Nat) : global / 2^shift < 57344 := Nat.lt_of_le_of_lt (Nat.div_le_self ..) globalBound
    simp only [actual, state, (pieceExact signature size (auth level)).1, bind, Option.bind]
    rw [siblingExact _ _ _ _ _ (bound _) (by omega), even level, Nat.div_div_eq_div_mul, ← Nat.pow_succ]
    unfold combine step pathStep
    rw [nodeHashExact _ _ _ _ _ _ _ _ _ pairBound (by omega) (bound _)]
  have result := orderedFold state actual step single start startSize
  have first : state 0 = Int.ofNat global := by simp [state]
  rw [first] at result
  change ((List.finRange count).foldlM actual (start, Int.ofNat global) >>= fun final => some final.1) = _ ∧ _
  rw [result.1]
  exact ⟨rfl, result.2⟩

def forsRootSpec (hash : Hash) (key signature : Bytes) (digest : Digest) (lane : Fin 14) :=
  let localIndex := base12 digest lane.val
  let global := lane.val * 4096 + localIndex
  let tree := treeWord digest % 2^54
  let start := nodeSpec hash key 0 tree 3 (leafValue digest) 0 global (pieceAt signature (.forsSecret lane))
  pathSpec hash key signature 0 tree 3 (leafValue digest) global localIndex (.forsAuth lane) start

theorem bindKnown {Input Output : Type} (value : Input) (next : Input → Option Output) :
    (some value >>= next) = next value := rfl

theorem forsRootExact (hash : Hash) (width : HashWidth hash) (key signature : Bytes)
    (size : signature.length = 7856) (digest : Digest) (lane : Fin 14) :
    let result := forsRootSpec hash key signature digest lane
    Gen.forsRoot hash key signature digest (Int.ofNat (leafValue digest)) lane = some result ∧
      result.length = 16 := by
  have pairBound : leafValue digest < 512 := Nat.mod_lt _ (by decide)
  have digitBound : base12 digest lane.val < 4096 := Nat.mod_lt _ (by decide)
  have globalBound : lane.val * 4096 + base12 digest lane.val < 57344 := by omega
  have cast : (BitVec.ofNat 32 lane.val).toNat = lane.val := by
    rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]
  have base := indexedBaseExact digest (BitVec.ofNat 32 lane.val) (by rw [cast]; exact lane.isLt)
  rw [cast] at base
  have start := nodeHashExact hash key 0 (Gen.tree digest) 3 (leafValue digest) 0 _
    (pieceAt signature (.forsSecret lane)) pairBound (by decide) globalBound
  have result := pathExact hash width key signature size 0 (Gen.tree digest) 3 (leafValue digest) _
    (base12 digest lane.val) (.forsAuth lane) _ (nodeWidth hash width key 0 (Gen.tree digest).toNat 3
      (leafValue digest) 0 (lane.val * 4096 + base12 digest lane.val) (pieceAt signature (.forsSecret lane)))
    (by decide) pairBound globalBound
    (fun level => pathParity _ _ _ level.isLt)
  rw [Gen.forsRoot, base, bindKnown, (pieceExact signature size (.forsSecret lane)).1, bindKnown]
  rw [show Int.ofNat 0 = 0 from rfl] at start
  rw [start, result.1]
  simp only [forsRootSpec, ← treeExact, true_and]
  exact result.2

def forsPartsSpec (hash : Hash) (key signature : Bytes) (digest : Digest) :=
  assemble (forsRootSpec hash key signature digest)

def forsKeySpec (hash : Hash) (key signature : Bytes) (digest : Digest) :=
  nodeSpec hash key 0 (treeWord digest % 2^54) 4 (leafValue digest) 0 0 (forsPartsSpec hash key signature digest)

theorem forsKeyExact (hash : Hash) (width : HashWidth hash) (key signature : Bytes)
    (keySize : key.length = 32) (size : signature.length = 7856) (digest : Digest) :
    let parts := forsPartsSpec hash key signature digest
    let result := forsKeySpec hash key signature digest
    Gen.forsKey hash key signature digest (Int.ofNat (leafValue digest)) = some result ∧
      parts.length = 224 ∧ (nodeInput key 0 (treeWord digest % 2^54) 4 (leafValue digest) 0 0 parts).length = 310 ∧
      result.length = 16 := by
  have all := collectExact _ _ (forsRootExact hash width key signature size digest)
  dsimp only [forsKeySpec, forsPartsSpec]
  refine ⟨?_, all.2, ?_, nodeWidth _ width ..⟩
  · have compressedKey := nodeHashExact hash key 0 (Gen.tree digest) 4 (leafValue digest) 0 0
      (forsPartsSpec hash key signature digest) (Nat.mod_lt _ (by decide)) (by decide) (by decide)
    rw [treeExact] at compressedKey
    simp only [Gen.forsKey, all.1, bind, Option.bind]
    exact congrArg some compressedKey
  · rw [nodeInputLength key keySize, all.2]

def layerSpec (hash : Hash) (key signature : Bytes) (digest : Digest) (message : Bytes) (layer : Fin 7) :=
  let indices := layerIndices digest layer.val
  let start := wotsKeySpec hash key signature message layer indices.2 indices.1
  pathSpec hash key signature layer.val indices.2 2 0 indices.1 indices.1 (.xmssAuth layer) start

theorem layerStepExact (hash : Hash) (width : HashWidth hash) (key signature : Bytes)
    (keySize : key.length = 32) (size : signature.length = 7856) (digest : Digest)
    (message : Bytes) (messageSize : message.length = 16) (layer : Fin 7) :
    let result := layerSpec hash key signature digest message layer
    Gen.layerStep hash key signature (message, ascend (initial digest) layer.val) layer =
      some (result, ascend (initial digest) (layer.val + 1)) ∧ result.length = 16 := by
  let state := ascend (initial digest) layer.val
  have valid := (ascendExact _ (initialExact digest).2.2 layer.val).2
  have split := splitExact state valid
  have indices := layerExact digest layer.val
  have pair : state.toNat % 512 = (layerIndices digest layer.val).1 := by
    have same := Option.some.inj (split.1.symm.trans indices.1)
    exact Int.ofNat_inj.mp same
  have tree : state.toNat / 512 = (layerIndices digest layer.val).2 := split.2.1.symm.trans indices.2
  have wots := wotsKeyExact hash width key signature message keySize size messageSize state valid layer
  dsimp only at wots
  rw [pair, tree] at wots
  have limit : (layerIndices digest layer.val).1 < 57344 := by rw [← pair]; omega
  have path := pathExact hash width key signature size layer.val (Gen.parent state) 2 0 _
    (layerIndices digest layer.val).1 (.xmssAuth layer) _ wots.2.2.2 (by decide) (by decide) limit (fun _ => rfl)
  dsimp only at path
  rw [show (Gen.parent state).toNat = _ from indices.2, show Int.ofNat 0 = 0 from rfl] at path
  simp only [Gen.layerStep, layerByteExact _ layer.isLt, indices.1, Option.bind_eq_bind, Option.bind_some]
  rw [wots.1, Option.bind_some, path.1, Option.bind_some]
  exact ⟨rfl, path.2⟩

def hypertreeSpec (hash : Hash) (key signature : Bytes) (digest : Digest) (message : Bytes) :=
  (List.finRange 7).foldl (layerSpec hash key signature digest) message

theorem hypertreeExact (hash : Hash) (width : HashWidth hash) (key signature : Bytes)
    (keySize : key.length = 32) (size : signature.length = 7856) (digest : Digest)
    (message : Bytes) (messageSize : message.length = 16) :
    let root := hypertreeSpec hash key signature digest message
    (List.finRange 7).foldlM (Gen.layerStep hash key signature) (message, initial digest) = some (root, 0#64) ∧
      root.length = 16 := by
  have result := orderedFold (ascend (initial digest)) _ _
    (layerStepExact hash width key signature keySize size digest) message messageSize
  rw [pathEnds] at result
  exact result

end Slh
