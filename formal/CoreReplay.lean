import ReplayHash

open Slh Slh.ReplayHash

private def nibble (octet : UInt8) : Option UInt8 :=
  if 48 ≤ octet && octet ≤ 57 then some (octet - 48)
  else if 97 ≤ octet && octet ≤ 102 then some (octet - 87)
  else none

private def decode (text : String) (size : Nat) : Option Bytes := do
  let encoded := text.toUTF8
  unless encoded.size == size * 2 do failure
  let mut result := []
  for index in [:size] do
    let high ← nibble encoded[index * 2]!
    let low ← nibble encoded[index * 2 + 1]!
    result := (high * 16 + low).toBitVec :: result
  return result.reverse

private def checkHash : IO Unit := do
  let cases : List (Bytes × String) := [
    ([], "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ([97, 98, 99], "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (List.replicate 55 0, "02779466cdec163811d078815c633f21901413081449002f24aa3e80f0b88ef7"),
    (List.replicate 56 0, "d4817aa5497628e7c77e6b606107042bbba3130888c5f47a375e6179be789fbb"),
    (List.replicate 64 0, "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b"),
    (List.replicate 102 0, "c419a92c7dce5225606f604f79d0d07009ebd882b5d5d41d234b71617b691774"),
    (List.replicate 118 0, "017ab4b70ea129c29e932d44baddc185ad136bf719c4ada63a10b5bf796af91e"),
    (List.replicate 310 0, "6929dc871287c5e3a2d9e99399f4bf688c63dc15b1a627e6cc8da68b423a028c"),
    (List.replicate 646 0, "4cebbf3fef3f240729fad5b11bb24397db5689875a81dfd3507a4238f79664ed")]
  for (input, expected) in cases do
    unless some (sha256 input) == decode expected 32 do throw (IO.userError s!"SHA-256 length {input.length}")

private def checkRow (line : String) (messageSize : Nat) (accepted : Bool) : Option String := do
  let [pk, sig, msg, digest, fors, root, flag] := line.splitOn " " | failure
  let key ← decode pk 32
  let signature ← decode sig 7856
  let message ← decode msg messageSize
  let expectedDigest ← decode digest 32
  let expectedFors ← decode fors 16
  let expectedRoot ← decode root 16
  unless flag == (if accepted then "1" else "0") do return "unexpected decision"
  let some (block, auth, final) := Gen.rebuild sha256 key signature message | return "projection failed"
  unless block == expectedDigest do return "message block"
  unless auth == expectedFors do return "FORS public key"
  unless final == expectedRoot do return "hypertree root"
  unless Gen.verify sha256 key signature message == some accepted do return "root comparison"
  if accepted then
    unless Gen.verify sha256 key (signature.take 7855) message == some false do return "short signature"
    unless Gen.verify sha256 key (signature ++ [0#8]) message == some false do return "long signature"
  return ""

private def replayFile (path : String) (acvp : Bool) : IO Unit := do
  let count := if acvp then 16 else 5121
  IO.FS.withFile path .read fun handle => do
    for index in [:count] do
      let raw ← handle.getLine
      let line := (raw.stripSuffix "\n").stripSuffix "\r"
      let size := if !acvp then (if index == 5120 then 0 else 32) else match index with
        | 0 => 762
        | 1 => 2176
        | 15 => 6704
        | _ => 1143
      let accepted := acvp && (index == 2 || index == 15)
      let mismatch := (checkRow line size accepted).getD "malformed or missing row"
      unless mismatch.isEmpty do throw (IO.userError s!"{path} row {index + 1}: {mismatch}")
    unless (← handle.getLine).isEmpty do throw (IO.userError s!"Extra rows in {path}")
  IO.println s!"Matched {count} message blocks, FORS keys, hypertree roots and decisions in {path}."

def main (args : List String) : IO Unit := do
  let [synthetic, acvp] := args | throw (IO.userError "Expected synthetic and ACVP vector files")
  checkHash
  replayFile acvp true
  replayFile synthetic false
