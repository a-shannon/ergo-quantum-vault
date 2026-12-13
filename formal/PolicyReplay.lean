import Stub
import ReplayBlake
import ReplayHash

open Slh Slh.ReplayBlake Slh.ReplayHash

private def nibble (octet : UInt8) : Option UInt8 :=
  if 48 ≤ octet && octet ≤ 57 then some (octet - 48)
  else if 97 ≤ octet && octet ≤ 102 then some (octet - 87)
  else none

private def decode (text : String) : Option Bytes := do
  let encoded := text.toUTF8
  unless encoded.size % 2 == 0 do failure
  let mut result := []
  for index in [:encoded.size / 2] do
    let high ← nibble encoded[index * 2]!
    let low ← nibble encoded[index * 2 + 1]!
    result := (high * 16 + low).toBitVec :: result
  return result.reverse

private def checkHash : IO Unit := do
  let cases : List (Nat × String) := [
    (0, "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"),
    (1, "03170a2e7597b7b7e3d84c05391d139a62b157e78786d8c082f29dcf4c111314"),
    (127, "0f2dfeb03485c703d0c8584a40d135192ecb150247e9377595ed718d84b08a85"),
    (128, "378d0caaaa3855f1b38693c1d6ef004fd118691c95c959d4efa950d6d6fcf7c1"),
    (129, "baadfb64c3bd2cd187b54accc5e61a0720ed86bf48c28017873536cf9015d1b8"),
    (256, "2b69702a889248a4d6620475a105dccd5e0d4230aca8a492aaf6510e55d55b02"),
    (257, "a93d82fe42c85b6eb1dab95d264706993f6bd903aee5a3ca4a01adbe807c4ca3")]
  for (size, expected) in cases do
    unless some (blake (List.replicate size 0)) == decode expected do throw (IO.userError s!"BLAKE2b-256 length {size}")

private def entries (text separator : String) := if text.isEmpty then [] else text.splitOn separator

private def parseToken (text : String) : Option (Bytes × Int) := do
  let [token, count] := text.splitOn "=" | failure
  return (← decode token, ← count.toInt?)

private def parseView (text : String) : Option View := do
  let [boxId, script, raw, born, amount, register, assets] := text.splitOn ":" | failure
  unless register == "0" || register == "1" do failure
  return ⟨← decode boxId, ← decode script, ← decode raw, ← (entries assets "+").mapM parseToken,
    ← born.toInt?, ← amount.toInt?, register == "1"⟩

private def parseSignature (text : String) (full : Bool) : Option (Option Bytes) := do
  if text == "-" then return none
  if full then return some (← decode text)
  let [size, octet] := text.splitOn ":" | failure
  let count ← size.toNat?
  let value ← octet.toNat?
  unless count ≤ 7857 && value < 256 do failure
  return some (List.replicate count (BitVec.ofNat 8 value))

private def parse (line : String) (full : Bool) : Option (Tx × Witness × List String) := do
  let height :: index :: rawMode :: signature :: escape :: incoming :: data :: outgoing :: tail := line.splitOn "\t" | failure
  let inputs ← (entries incoming ",").mapM parseView
  let position ← index.toNat?
  let selfBox ← inputs[position]?
  let dataIds ← (entries data ",").mapM decode
  let outputs ← (entries outgoing ",").mapM parseView
  let tx : Tx := ⟨selfBox, inputs, dataIds.map (fun boxId => { emptyView with id := boxId }), outputs, ← height.toInt?⟩
  let number ← rawMode.toInt?
  unless -1 ≤ number && number ≤ 255 do failure
  let mode := if number == -1 then none else some (BitVec.ofInt 8 number)
  let cold ← if escape == "-" then some none else some <$> decode escape
  return (tx, ⟨mode, ← parseSignature signature full, cold⟩, tail)

private def point := decode "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"

private def outcome : Verdict → String
  | .deny => "0"
  | .allow => "1"
  | .prove key => if some key == point then "3" else "unexpected point"

private def fixtureKeys : Keys :=
  let primary := (List.range 32).map (BitVec.ofNat 8)
  let escape := (List.range 32).map (fun index => BitVec.ofNat 8 (255 - index))
  ⟨primary, point, blake escape⟩

private def checkProbes (line : String) (index : Nat) : Option String := do
  let (tx, witness, fields) ← parse line false
  let expectedMode := if index < 20480 then some (BitVec.ofNat 8 (index / 5120)) else
    if index == 20480 then none else some (BitVec.ofNat 8 (index - 20481))
  unless witness.mode == expectedMode && fields.length == 12 do failure
  for profile in [:4] do
    let hybrid := profile % 2 == 1
    let mainnet := profile ≥ 2
    let [msg, flag, active] := (fields.drop (3 * profile)).take 3 | failure
    let digest ← decode msg
    unless Gen.message blake (Gen.domain hybrid mainnet) (Gen.modeOf witness) tx == digest do
      return s!"profile {profile}: message"
    match Gen.route blake hybrid mainnet fixtureKeys witness tx with
    | .stop result =>
      unless flag == outcome result && active == "-" do return s!"profile {profile}: local decision"
    | .check key signature message success =>
      unless some key == decode active && some signature == witness.signature && message == digest do
        return s!"profile {profile}: verifier inputs"
      unless (flag == "2" && outcome success == "1") || (flag == "3" && outcome success == "3") do
        return s!"profile {profile}: success proposition"
  return ""

private def checkFull (line : String) (index : Nat) : Option String := do
  let (tx, witness, fields) ← parse line true
  let [slot, primary, commitment, msg, flag] := fields | failure
  let profile ← slot.toNat?
  let hybrid := profile % 2 == 1
  let mainnet := profile ≥ 2
  let base := #[0, 1, 1, 2, 3, 3][index / 6]!
  let mode : W8 := if index / 6 % 3 == 2 then 1 else 0
  let expected := if index % 6 != 0 then "0" else if hybrid && mode == 0 then "3" else "2"
  unless profile == (if index % 6 == 1 then (base + 2) % 4 else base) && witness.mode == some mode &&
    flag == expected && primary.length == 64 && commitment.length == 64 do failure
  let keys : Keys := ⟨← decode primary, point, ← decode commitment⟩
  let route := Gen.route blake hybrid mainnet keys witness tx
  let .check key signature message _ := route | return "missing verifier call"
  unless message == (← decode msg) && key.length == 32 && signature.length == 7856 do return "verifier inputs"
  let some result := route.resolve (Gen.verify sha256) | return "failed evaluation"
  unless outcome result == (if flag == "2" then "1" else flag) do return "end-to-end verdict"
  return ""

private def atSeven (data : Option Bytes) (slot : Nat) := if slot == 7 then data else none

private def checkGuard (line : String) (index : Nat) : Option String := do
  let [original, commitment, supplied, flag] := line.splitOn "\t" | failure
  let raw ← decode original
  let pin ← decode commitment
  let selected ← if supplied == "-" then some none else some <$> decode supplied
  unless blake raw == pin && selected.isNone == (index % 4 == 0) &&
      (selected == some raw) == (index % 4 == 1) do failure
  let execute := fun bytes => if bytes == raw then some Verdict.allow else none
  let some result := Gen.stub blake pin (atSeven selected) execute | return "unexpected execution"
  unless flag == (if index % 4 == 1 then "1" else "0") && flag == outcome result do return "guard"
  return ""

private def checkStub (line : String) (index : Nat) : Option String := do
  let (tx, witness, fields) ← parse line true
  let [slot, primary, commitment, program, digest, flag] := fields | failure
  let profile ← slot.toNat?
  let hybrid := profile % 2 == 1
  let position := index % 14
  let mode := #[0, 2, 3, 0, 1, 2, 3][position / 2]!
  let expected := if index % 2 == 1 then "0" else if hybrid && mode == 0 then "3" else "1"
  unless profile == index / 14 * 2 + (if position ≥ 6 then 1 else 0) &&
      witness.mode == some (BitVec.ofNat 8 mode) && flag == expected &&
      witness.signature.isSome == (mode < 2) && primary.length == 64 && commitment.length == 64 do failure
  let raw ← decode program
  let pin ← decode digest
  unless raw.length == (if hybrid then 1799 else 1660) && blake raw == pin &&
      tx.selfBox.script == (← decode ("1b3e020e20" ++ digest ++ "0100d801d601e3070e95ede6720193cbe472017300d40807d17301")) do
    return "wrapper or program commitment"
  let keys : Keys := ⟨← decode primary, point, ← decode commitment⟩
  let execute := fun bytes => if bytes == raw then
      (Gen.route blake hybrid (profile ≥ 2) keys witness tx).resolve (Gen.verify sha256) else none
  let some result := Gen.stub blake pin (atSeven (some raw)) execute | return "failed dispatch"
  unless outcome result == flag do return "wrapped decision"
  return ""

private def replay (path : String) (count : Nat) (check : String → Nat → Option String) : IO Unit := do
  IO.FS.withFile path .read fun handle => do
    for index in [:count] do
      let raw ← handle.getLine
      let line := (raw.stripSuffix "\n").stripSuffix "\r"
      let mismatch := (check line index).getD "malformed or missing row"
      unless mismatch.isEmpty do throw (IO.userError s!"{path} row {index + 1}: {mismatch}")
    unless (← handle.getLine).isEmpty do throw (IO.userError s!"Extra rows in {path}")
  IO.println s!"Matched {count} rows in {path}."

def main (args : List String) : IO Unit := do
  let [probes, full, guard, wrapped] := args | throw (IO.userError "Expected policy probes, full scripts, guards and wrapped scripts")
  checkHash
  replay guard 5120 checkGuard
  replay wrapped 28 checkStub
  replay full 36 checkFull
  replay probes 20737 checkProbes
