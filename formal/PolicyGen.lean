import Vault

namespace Slh.Gen

def pureMainSha256 := "030be543a14640e7642b77db8db59c0317b687ba6284967f8a30b1c6fa6bf595"
def hybridMainSha256 := "06eed602262e841bc4003de4df5ef4a42cd7e6541ec86663fff4474a07a61abe"

def domain (hybrid mainnet : Bool) : Bytes :=
  if hybrid then (if mainnet then [101#8, 114#8, 103#8, 111#8, 45#8, 115#8, 108#8, 104#8, 100#8, 115#8, 97#8, 45#8, 104#8, 121#8, 98#8, 114#8, 105#8, 100#8, 45#8, 118#8, 97#8, 117#8, 108#8, 116#8, 47#8, 118#8, 49#8, 47#8, 109#8, 97#8, 105#8, 110#8, 110#8, 101#8, 116#8] else [101#8, 114#8, 103#8, 111#8, 45#8, 115#8, 108#8, 104#8, 100#8, 115#8, 97#8, 45#8, 104#8, 121#8, 98#8, 114#8, 105#8, 100#8, 45#8, 118#8, 97#8, 117#8, 108#8, 116#8, 47#8, 118#8, 49#8, 47#8, 116#8, 101#8, 115#8, 116#8, 110#8, 101#8, 116#8])
  else (if mainnet then [101#8, 114#8, 103#8, 111#8, 45#8, 115#8, 108#8, 104#8, 100#8, 115#8, 97#8, 45#8, 112#8, 117#8, 114#8, 101#8, 45#8, 118#8, 97#8, 117#8, 108#8, 116#8, 47#8, 118#8, 49#8, 47#8, 109#8, 97#8, 105#8, 110#8, 110#8, 101#8, 116#8] else [101#8, 114#8, 103#8, 111#8, 45#8, 115#8, 108#8, 104#8, 100#8, 115#8, 97#8, 45#8, 112#8, 117#8, 114#8, 101#8, 45#8, 118#8, 97#8, 117#8, 108#8, 116#8, 47#8, 118#8, 49#8, 47#8, 116#8, 101#8, 115#8, 116#8, 110#8, 101#8, 116#8])

def modeOf (witness : Witness) : W8 := witness.mode.getD 255#8

def feeHash : Bytes := [229#8, 64#8, 204#8, 239#8, 253#8, 59#8, 141#8, 208#8, 244#8, 1#8, 25#8, 53#8, 118#8, 204#8, 65#8, 52#8, 103#8, 3#8, 150#8, 149#8, 150#8, 148#8, 39#8, 223#8, 148#8, 69#8, 65#8, 147#8, 221#8, 223#8, 179#8, 117#8]

def refresh (blake : Hash) (mode : W8) (tx : Tx) : Bool :=
  (if (mode == 3#8) then (if (((((decide ((Int.ofNat tx.outputs.length) ≥ 1)) && (decide ((Int.ofNat tx.outputs.length) ≤ 2))) && ((Int.ofNat tx.inputs.length) == 1)) && (decide (tx.selfBox.born ≥ 0))) && (decide (((checkedSub (some tx.height) (some tx.selfBox.born)).getD 0) ≥ 788400))) then (((((((((((Int.ofNat tx.outputs.length) == 1) || (((blake ((tx.outputs[1]?).getD emptyView).script) == feeHash) && ((Int.ofNat ((tx.outputs[1]?).getD emptyView).tokens.length) == 0))) && (((tx.outputs[0]?).getD emptyView).script == tx.selfBox.script)) && (((tx.outputs[0]?).getD emptyView).tokens == tx.selfBox.tokens)) && (!((tx.outputs[0]?).getD emptyView).hasR4)) && (decide (((tx.outputs[0]?).getD emptyView).born ≥ ((checkedSub (some tx.height) (some 5)).getD 0)))) && (decide (((tx.outputs[0]?).getD emptyView).amount ≥ ((subLong tx.selfBox.amount 2000000).getD 0)))) && (decide (((tx.outputs[0]?).getD emptyView).amount ≤ tx.selfBox.amount))) && (decide (((tx.outputs[0]?).getD emptyView).amount ≥ 2000000))) && (decide ((Int.ofNat ((tx.outputs[0]?).getD emptyView).raw.length) ≤ ((checkedAdd (some (Int.ofNat tx.selfBox.raw.length)) (some 1)).getD 0)))) else false) else false)

def batch (mode : W8) (tx : Tx) : Bool :=
  (if (mode == 2#8) then ((((((decide ((Int.ofNat tx.inputs.length) ≥ 2)) && (((tx.inputs[0]?).getD emptyView).id != tx.selfBox.id)) && (((tx.inputs[0]?).getD emptyView).script == tx.selfBox.script)) && (decide (((tx.inputs[0]?).getD emptyView).born ≥ 0))) && (decide (tx.height ≥ ((tx.inputs[0]?).getD emptyView).born))) && (decide (((checkedSub (some tx.height) (some ((tx.inputs[0]?).getD emptyView).born)).getD 0) < 1051200))) else false)

def message (blake : Hash) (tag : Bytes) (mode : W8) (tx : Tx) : Bytes :=
  (tx.outputs.foldl (fun acc box => blake (acc ++ box.raw))
    (tx.dataInputs.foldl (fun acc box => blake (acc ++ box.id))
    (tx.inputs.foldl (fun acc box => blake (acc ++ box.id))
    (blake ((((((tag ++ [mode]) ++ tx.selfBox.id) ++ tx.selfBox.script) ++ (intBytes (Int.ofNat tx.inputs.length))) ++ (intBytes (Int.ofNat tx.dataInputs.length))) ++ (intBytes (Int.ofNat tx.outputs.length)))))))

def pureChoice (keys : Keys) (witness : Witness) (mode : W8) : Option Choice :=
  if (mode == 0#8) then
    if ((true && witness.signature.isSome) && ((Int.ofNat (witness.signature.getD []).length) == 7856)) then
      some (keys.primary, (witness.signature.getD []), .allow)
    else none
  else none

def hybridChoice (blake : Hash) (keys : Keys) (witness : Witness) (mode : W8) : Option Choice :=
  let normal := (mode == 0#8)
  if (normal || (mode == 1#8)) then
    if (((if normal then (keys.classical.isSome && true) else ((witness.escape.isSome && ((Int.ofNat (witness.escape.getD []).length) == 32)) && ((blake (witness.escape.getD [])) == keys.commitment))) && witness.signature.isSome) && ((Int.ofNat (witness.signature.getD []).length) == 7856)) then
      some ((if normal then keys.primary else (witness.escape.getD [])), (witness.signature.getD []), (if normal then .prove (keys.classical.getD []) else .allow))
    else none
  else none

def route (blake : Hash) (hybrid mainnet : Bool) (keys : Keys) (witness : Witness) (tx : Tx) : Route :=
  let mode := modeOf witness
  if refresh blake mode tx || batch mode tx then .stop .allow else
  match (if hybrid then hybridChoice blake keys witness mode else pureChoice keys witness mode) with
  | none => .stop .deny
  | some (key, signature, success) => .check key signature (message blake (domain hybrid mainnet) mode tx) success

end Slh.Gen
