private def checkWire (line : String) (index : Nat) : Option String := do
  let (tx, witness, fields) ← parse line true
  let [label, primary, commitment, publicKey, program, digest, flag] := fields | failure
  let (expected, offset, count, firstMode) :=
    if index == 0 then ("pure", 0, 1, 0) else if index ≤ 10 then ("pureBatch", 1, 10, 0)
    else if index == 11 then ("pureRenew", 11, 1, 3) else if index == 12 then ("dual", 12, 1, 0)
    else if index == 13 then ("escape", 13, 1, 1) else if index ≤ 18 then ("hybridBatch", 14, 5, 1)
    else ("hybridRenew", 19, 1, 3)
  let hybrid := index ≥ 12
  let mode := if index == offset then firstMode else 2
  unless label == expected && tx.inputs.length == count && tx.height == 2000000 &&
    (line.splitOn "\t")[1]? == some (toString (index - offset)) &&
    witness.mode == some (BitVec.ofNat 8 mode) && primary.length == 64 do failure
  let raw ← decode program
  let pin ← decode digest
  let key ← decode publicKey
  unless key.length == 33 && raw.length == (if hybrid then 1799 else 1660) && blake raw == pin &&
    tx.selfBox.script == (← decode ("1b3e020e20" ++ digest ++ "0100d801d601e3070e95ede6720193cbe472017300d40807d17301")) do failure
  let keys : Keys := ⟨← decode primary, some key, ← decode commitment⟩
  let execute := fun bytes => if bytes == raw then
    (Gen.route blake hybrid true keys witness tx).resolve (Gen.verify sha256) else none
  let some result := Gen.stub blake pin (atSeven (some raw)) execute | failure
  match result with
  | .prove actual => unless index == 12 && flag == "3" && actual == key do return "DLog"
  | .allow => unless index != 12 && flag == "1" do return "allow"
  | .deny => return "deny"
  return ""

def main (args : List String) : IO Unit := do
  let [path] := args | throw (IO.userError "expected views.tsv")
  checkHash
  replay path 20 checkWire
