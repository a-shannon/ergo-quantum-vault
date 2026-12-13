import Proof

namespace Slh

inductive Piece where
  | randomizer
  | forsSecret (lane : Fin 14)
  | forsAuth (lane : Fin 14) (level : Fin 12)
  | wotsPart (layer : Fin 7) (chain : Fin 35)
  | xmssAuth (layer : Fin 7) (level : Fin 9)

def Piece.bounds : Piece → SInt × SInt
  | .randomizer => Gen.randomizer
  | .forsSecret lane => Gen.forsSecret lane.val
  | .forsAuth lane level => Gen.forsAuth lane.val level.val
  | .wotsPart layer chain => Gen.wotsPart layer.val chain.val
  | .xmssAuth layer level => Gen.xmssAuth layer.val level.val

def Piece.slot : Piece → Nat
  | .randomizer => 0
  | .forsSecret lane => 1 + 13 * lane.val
  | .forsAuth lane level => 2 + 13 * lane.val + level.val
  | .wotsPart layer chain => 183 + 44 * layer.val + chain.val
  | .xmssAuth layer level => 183 + 44 * layer.val + 35 + level.val

theorem lengthExact (length : Nat) : Gen.signatureLength length = true ↔
    length = (1 + 14 * (1 + 12) + 63 + 7 * 35) * 16 := by
  simp [Gen.signatureLength]

theorem boundsExact (piece : Piece) : piece.bounds =
    (some (Int.ofNat (16 * piece.slot)), some (Int.ofNat (16 * piece.slot + 16))) ∧ piece.slot < 491 := by
  cases piece <;>
    simp (disch := omega) [Piece.bounds, Piece.slot, Gen.randomizer, Gen.forsSecret, Gen.forsAuth,
      Gen.wotsPart, Gen.xmssAuth, addSafe, mulSafe] <;> omega

theorem slotInjective (left right : Piece) : left.slot = right.slot → left = right := by
  cases left <;> cases right <;> simp [Piece.slot] <;> omega

theorem slotComplete (slot : Nat) (valid : slot < 491) : ∃ piece : Piece, piece.slot = slot := by
  by_cases first : slot = 0
  · exact ⟨.randomizer, first.symm⟩
  by_cases fors : slot < 183
  · let lane : Fin 14 := ⟨(slot - 1) / 13, by omega⟩
    by_cases secret : (slot - 1) % 13 = 0
    · refine ⟨.forsSecret lane, ?_⟩
      simp only [Piece.slot, lane]; omega
    · refine ⟨.forsAuth lane ⟨(slot - 1) % 13 - 1, by omega⟩, ?_⟩
      simp only [Piece.slot, lane]; omega
  · let layer : Fin 7 := ⟨(slot - 183) / 44, by omega⟩
    by_cases wots : (slot - 183) % 44 < 35
    · refine ⟨.wotsPart layer ⟨(slot - 183) % 44, wots⟩, ?_⟩
      simp only [Piece.slot, layer]; omega
    · refine ⟨.xmssAuth layer ⟨(slot - 183) % 44 - 35, by omega⟩, ?_⟩
      simp only [Piece.slot, layer]; omega

def Piece.covers (piece : Piece) (position : Nat) : Prop :=
  ∃ start stop : Nat, piece.bounds = (some (Int.ofNat start), some (Int.ofNat stop)) ∧
    start ≤ position ∧ position < stop

theorem coversExact (piece : Piece) (position : Nat) :
    piece.covers position ↔ piece.slot = position / 16 := by
  constructor
  · rintro ⟨start, stop, bounds, inside⟩
    rw [(boundsExact piece).1] at bounds
    simp at bounds
    omega
  · intro atSlot
    exact ⟨16 * piece.slot, 16 * piece.slot + 16, (boundsExact piece).1, by omega, by omega⟩

theorem signaturePartition (position : Nat) : position < 7856 ↔
    ∃ piece : Piece, piece.covers position ∧ ∀ other : Piece, other.covers position → other = piece := by
  constructor
  · intro valid
    obtain ⟨piece, atSlot⟩ := slotComplete (position / 16) (by omega)
    refine ⟨piece, (coversExact _ _).mpr atSlot, ?_⟩
    intro other covered
    exact slotInjective _ _ (((coversExact _ _).mp covered).trans atSlot.symm)
  · rintro ⟨piece, covered, _⟩
    have slot := (coversExact _ _).mp covered
    have limit := (boundsExact piece).2
    omega

theorem outsideSignature (position : Nat) (outside : 7856 ≤ position) (piece : Piece) :
    ¬ piece.covers position := by
  rw [coversExact]
  have limit := (boundsExact piece).2
  omega

end Slh
