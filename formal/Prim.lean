import Std

namespace Slh

abbrev W8 := BitVec 8
abbrev W32 := BitVec 32
abbrev W64 := BitVec 64
abbrev Digest := Fin 32 → W8
abbrev SInt := Option Int

def checkedInt (raw : Int) : SInt :=
  if -2147483648 ≤ raw ∧ raw < 2147483648 then some raw else none

def checkedAdd (left right : SInt) : SInt := do
  checkedInt ((← left) + (← right))

def checkedSub (left right : SInt) : SInt := do
  checkedInt ((← left) - (← right))

def checkedMul (left right : SInt) : SInt := do
  checkedInt ((← left) * (← right))

def checkedDiv (left right : SInt) : SInt := do
  let value ← left
  let divisor ← right
  if divisor = 0 then none else checkedInt (value.tdiv divisor)

def checkedRem (left right : SInt) : SInt := do
  let value ← left
  let divisor ← right
  if divisor = 0 then none else checkedInt (value.tmod divisor)

def selectLT (left right yes no : SInt) : SInt := do
  if (← left) < (← right) then yes else no

def selectEq (left right yes no : SInt) : SInt := do
  if (← left) = (← right) then yes else no

def widenByte (raw : W8) : SInt := some (raw.signExtend 32).toInt
def widenInt (raw : W32) : W64 := raw.signExtend 64
def narrowLong (raw : W64) : SInt := checkedInt raw.toInt

def signedByte (value : Int) : Option W8 :=
  if -128 ≤ value ∧ value < 128 then some (BitVec.ofInt 8 value) else none

def wordBytes : Nat → Nat → List W8
  | 0, _ => []
  | width + 1, value => BitVec.ofNat 8 (value >>> (8 * width)) :: wordBytes width value

def longBytes (value : W64) := wordBytes 8 value.toNat
def intBytes (value : Int) := wordBytes 4 (BitVec.ofInt 32 value).toNat

end Slh
