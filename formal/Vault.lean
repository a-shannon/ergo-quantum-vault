import Verifier

namespace Slh

structure View where
  id : Bytes
  script : Bytes
  raw : Bytes
  tokens : List (Bytes × Int)
  born : Int
  amount : Int
  hasR4 : Bool

def emptyView : View := ⟨[], [], [], [], 0, 0, false⟩

structure Tx where
  selfBox : View
  inputs : List View
  dataInputs : List View
  outputs : List View
  height : Int

structure Keys where
  primary : Bytes
  classical : Option Bytes
  commitment : Bytes

structure Witness where
  mode : Option W8
  signature : Option Bytes
  escape : Option Bytes

inductive Verdict where
  | deny
  | allow
  | prove (point : Bytes)

abbrev Choice := Bytes × Bytes × Verdict

inductive Route where
  | stop (decision : Verdict)
  | check (key signature message : Bytes) (success : Verdict)

def Route.resolve (verify : Bytes → Bytes → Bytes → Option Bool) : Route → Option Verdict
  | .stop result => some result
  | .check key signature message success => do
    if ← verify key signature message then return success else return .deny

def subLong (left right : Int) : Option Int :=
  if -9223372036854775808 ≤ left - right ∧ left - right < 9223372036854775808 then
    some (left - right) else none

structure Bounds (tx : Tx) : Prop where
  inputs : tx.inputs.length < 2147483648
  dataInputs : tx.dataInputs.length < 2147483648
  outputs : tx.outputs.length < 2147483648
  height : 0 ≤ tx.height ∧ tx.height < 2147483648
  selfBorn : tx.selfBox.born < 2147483648
  firstBorn : ((tx.inputs[0]?).getD emptyView).born < 2147483648
  value : 0 ≤ tx.selfBox.amount ∧ tx.selfBox.amount < 9223372036854775808
  size : tx.selfBox.raw.length < 2147483647

def domainSpec (hybrid mainnet : Bool) : Bytes :=
  let family := if hybrid then "hybrid" else "pure"
  let network := if mainnet then "mainnet" else "testnet"
  ("ergo-slhdsa-" ++ family ++ "-vault/v1/" ++ network).toList.map (fun char => BitVec.ofNat 8 char.toNat)

def feeCommitment : Bytes :=
  [229, 64, 204, 239, 253, 59, 141, 208, 244, 1, 25, 53, 118, 204, 65, 52,
   103, 3, 150, 149, 150, 148, 39, 223, 148, 69, 65, 147, 221, 223, 179, 117]

def headerSpec (hybrid mainnet : Bool) (mode : W8) (tx : Tx) : Bytes :=
  domainSpec hybrid mainnet ++ [mode] ++ tx.selfBox.id ++ tx.selfBox.script ++
  toByte 4 tx.inputs.length ++ toByte 4 tx.dataInputs.length ++ toByte 4 tx.outputs.length

def payloads (tx : Tx) : List Bytes :=
  tx.inputs.map View.id ++ tx.dataInputs.map View.id ++ tx.outputs.map View.raw

def messageSpec (blake : Hash) (hybrid mainnet : Bool) (mode : W8) (tx : Tx) :=
  (payloads tx).foldl (fun digest data => blake (digest ++ data)) (blake (headerSpec hybrid mainnet mode tx))

def delegation (tx : Tx) : Bool :=
  match tx.inputs with
  | first :: _ :: _ => first.id != tx.selfBox.id && first.script == tx.selfBox.script &&
    decide (0 ≤ first.born ∧ first.born ≤ tx.height ∧ tx.height - first.born < 1051200)
  | _ => false

def successor (tx : Tx) (next : View) : Bool :=
  next.script == tx.selfBox.script && next.tokens == tx.selfBox.tokens && !next.hasR4 &&
  decide (tx.height ≤ next.born + 5 ∧ tx.selfBox.amount - next.amount ≤ 2000000 ∧
    next.amount ≤ tx.selfBox.amount ∧ 2000000 ≤ next.amount ∧ next.raw.length ≤ tx.selfBox.raw.length + 1)

def renewal (blake : Hash) (tx : Tx) : Bool :=
  decide (tx.inputs.length = 1 ∧ 0 ≤ tx.selfBox.born ∧ tx.selfBox.born + 788400 ≤ tx.height) &&
  match tx.outputs with
  | [next] => successor tx next
  | [next, fee] => blake fee.script == feeCommitment && fee.tokens.isEmpty && successor tx next
  | _ => false

def chooseSpec (blake : Hash) (hybrid : Bool) (keys : Keys) (witness : Witness) (mode : W8) : Option Choice :=
  match witness.signature with
  | none => none
  | some signature =>
    if signature.length ≠ 7856 then none
    else if mode = 0#8 then
      if hybrid then keys.classical.map (fun point => (keys.primary, signature, .prove point))
      else some (keys.primary, signature, .allow)
    else if mode = 1#8 ∧ hybrid = true then
      match witness.escape with
      | some key => if key.length = 32 ∧ blake key = keys.commitment then some (key, signature, .allow) else none
      | none => none
    else none

def routeSpec (blake : Hash) (hybrid mainnet : Bool) (keys : Keys) (witness : Witness) (tx : Tx) : Route :=
  let mode := witness.mode.getD 255#8
  if mode = 2#8 then .stop (if delegation tx then .allow else .deny)
  else if mode = 3#8 then .stop (if renewal blake tx then .allow else .deny)
  else match chooseSpec blake hybrid keys witness mode with
    | none => .stop .deny
    | some (key, signature, success) => .check key signature (messageSpec blake hybrid mainnet mode tx) success

def policySpec (sha blake : Hash) (hybrid mainnet : Bool) (keys : Keys) (witness : Witness) (tx : Tx) : Verdict :=
  match routeSpec blake hybrid mainnet keys witness tx with
  | .stop decision => decision
  | .check key signature message success => if verifySpec sha key signature message then success else .deny

end Slh
