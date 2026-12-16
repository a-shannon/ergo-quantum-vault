import PolicyGen

namespace Slh

theorem domainExact (hybrid mainnet : Bool) : Gen.domain hybrid mainnet = domainSpec hybrid mainnet := by
  cases hybrid <;> cases mainnet <;> rfl

theorem countExact (count : Nat) (bound : count < 2147483648) :
    intBytes (Int.ofNat count) = toByte 4 count := by
  rw [intBytesExact count bound]
  simp only [wordBytes, toByte, Nat.shiftRight_eq_div_pow, Nat.div_div_eq_div_mul, List.cons_append,
    List.nil_append, Nat.mul_zero, Nat.pow_zero, Nat.div_one]

theorem messageWidth (blake : Hash) (width : HashWidth blake) (hybrid mainnet : Bool) (mode : W8) (tx : Tx) :
    (messageSpec blake hybrid mainnet mode tx).length = 32 := by
  have loop (parts : List Bytes) (start : Bytes) (size : start.length = 32) :
      (parts.foldl (fun digest data => blake (digest ++ data)) start).length = 32 := by
    induction parts generalizing start with
    | nil => exact size
    | cons head rest previous => exact previous _ (width _)
  exact loop _ _ (width _)

theorem messageExact (blake : Hash) (hybrid mainnet : Bool) (mode : W8)
    (tx : Tx) (bounds : Bounds tx) :
    Gen.message blake (Gen.domain hybrid mainnet) mode tx = messageSpec blake hybrid mainnet mode tx := by
  rw [Gen.message, domainExact, countExact _ bounds.inputs, countExact _ bounds.dataInputs,
    countExact _ bounds.outputs]
  simp only [messageSpec, headerSpec, payloads, List.foldl_append, List.foldl_map]

theorem batchExact (mode : W8) (tx : Tx) (bounds : Bounds tx) :
    Gen.batch mode tx = (mode == 2#8 && delegation tx) := by
  have limit := bounds.firstBorn
  have height := bounds.height
  by_cases enabled : mode = 2#8
  · subst mode
    cases inputs : tx.inputs with
    | nil => simp [Gen.batch, delegation, inputs]
    | cons first tail =>
      cases tail with
      | nil => simp [Gen.batch, delegation, inputs]
      | cons second rest =>
        simp [inputs] at limit
        by_cases nonnegative : 0 ≤ first.born
        · have safe := subSafe tx.height first.born (by omega) (by omega)
          have count : (2 : Int) ≤ Int.ofNat (first :: second :: rest).length := by simp; omega
          simp only [Gen.batch, inputs, safe, delegation, count, List.getElem?_cons_zero, Option.getD_some]
          simp [Bool.and_assoc, nonnegative, ge_iff_le]
        · simp [Gen.batch, delegation, inputs, ge_iff_le, nonnegative]
  · simp [Gen.batch, enabled]

theorem firstCannotDelegate (tx : Tx) (first : View) (rest : List View)
    (inputs : tx.inputs = first :: rest) (selfId : first.id = tx.selfBox.id) :
    delegation tx = false := by
  cases rest <;> simp [delegation, inputs, selfId]

theorem refreshArithmetic (tx : Tx) (bounds : Bounds tx) (nonnegative : 0 ≤ tx.selfBox.born) :
    checkedSub (some tx.height) (some tx.selfBox.born) = some (tx.height - tx.selfBox.born) ∧
    checkedSub (some tx.height) (some 5) = some (tx.height - 5) ∧
    subLong tx.selfBox.amount 2000000 = some (tx.selfBox.amount - 2000000) ∧
    checkedAdd (some (Int.ofNat tx.selfBox.raw.length)) (some 1) = some (Int.ofNat tx.selfBox.raw.length + 1) := by
  have height := bounds.height
  have born := bounds.selfBorn
  have value := bounds.value
  have size := bounds.size
  refine ⟨subSafe _ _ (by omega) (by omega), subSafe _ _ (by omega) (by omega), ?_,
    addSafe (↑tx.selfBox.raw.length) 1 (by omega) (by omega)⟩
  rw [subLong, if_pos (by omega)]

theorem feeHashExact : Gen.feeHash = feeCommitment := rfl

theorem successorExact (tx : Tx) (next : View) :
    (next.script == tx.selfBox.script && next.tokens == tx.selfBox.tokens && !next.hasR4 &&
     decide (next.born ≥ tx.height - 5) && decide (next.amount ≥ tx.selfBox.amount - 2000000) &&
     decide (next.amount ≤ tx.selfBox.amount) && decide (next.amount ≥ 2000000) &&
     decide (Int.ofNat next.raw.length ≤ Int.ofNat tx.selfBox.raw.length + 1)) = successor tx next := by
  have time : next.born ≥ tx.height - 5 ↔ tx.height ≤ next.born + 5 := by omega
  have value : next.amount ≥ tx.selfBox.amount - 2000000 ↔ tx.selfBox.amount - next.amount ≤ 2000000 := by omega
  have size : Int.ofNat next.raw.length ≤ Int.ofNat tx.selfBox.raw.length + 1 ↔
      next.raw.length ≤ tx.selfBox.raw.length + 1 := by simp; omega
  simp only [successor, time, value, size, Bool.decide_and, Bool.and_assoc]

theorem renewalExact (blake : Hash) (mode : W8) (tx : Tx) (bounds : Bounds tx) :
    Gen.refresh blake mode tx = (mode == 3#8 && renewal blake tx) := by
  by_cases enabled : mode = 3#8
  · subst mode
    by_cases nonnegative : 0 ≤ tx.selfBox.born
    · obtain ⟨age, created, value, size⟩ := refreshArithmetic tx bounds nonnegative
      have mature : tx.height - tx.selfBox.born ≥ 788400 ↔ tx.selfBox.born + 788400 ≤ tx.height := by omega
      have single : (Int.ofNat tx.inputs.length == 1) = decide (tx.inputs.length = 1) := by
        apply Bool.eq_iff_iff.mpr
        simp
        omega
      simp only [Gen.refresh, renewal, age, created, value, size, Option.getD_some, feeHashExact,
        single, mature, nonnegative, decide_true, beq_self_eq_true, if_true, Bool.true_and, Bool.and_true]
      cases outputs : tx.outputs with
      | nil => simp
      | cons next tail =>
        cases tail with
        | nil => simp [← successorExact, Bool.and_assoc]
        | cons fee rest =>
          cases rest with
          | nil =>
            have empty : (Int.ofNat fee.tokens.length == 0) = fee.tokens.isEmpty := by
              cases fee.tokens <;> simp <;> omega
            simp only [List.getElem?_cons_succ, List.getElem?_cons_zero, Option.getD_some, empty]
            simp [← successorExact, Bool.and_assoc]
          | cons extra rest =>
            have many : ¬ Int.ofNat (next :: fee :: extra :: rest).length ≤ 2 := by simp; omega
            simp only [many, decide_false, Bool.and_false, Bool.false_and, Bool.false_eq_true, if_false]
    · simp [Gen.refresh, renewal, ge_iff_le, nonnegative]
  · simp [Gen.refresh, enabled]

theorem batchCannotRenew (blake : Hash) (tx : Tx) (multiple : tx.inputs.length ≥ 2) :
    renewal blake tx = false := by
  have notSingle : tx.inputs.length ≠ 1 := by omega
  simp [renewal, notSingle]

theorem choiceExact (blake : Hash) (hybrid : Bool) (keys : Keys) (witness : Witness) (mode : W8) :
    (if hybrid then Gen.hybridChoice blake keys witness mode else Gen.pureChoice keys witness mode) =
      chooseSpec blake hybrid keys witness mode := by
  have sizeTest (size count : Nat) : (Int.ofNat size == Int.ofNat count) = decide (size = count) := by
    apply Bool.eq_iff_iff.mpr
    simp
    omega
  have sigSize := sizeTest (witness.signature.getD []).length 7856
  have escapeSize := sizeTest (witness.escape.getD []).length 32
  change (Int.ofNat (witness.signature.getD []).length == 7856) = _ at sigSize
  change (Int.ofNat (witness.escape.getD []).length == 32) = _ at escapeSize
  simp only [Gen.hybridChoice, Gen.pureChoice, sigSize, escapeSize]
  cases signature : witness.signature with
  | none => simp [chooseSpec, signature]
  | some bytes =>
    by_cases valid : bytes.length = 7856
    · by_cases normal : mode = 0#8
      · cases hybrid <;> cases point : keys.classical <;> simp [chooseSpec, signature, valid, normal, point]
      · cases hybrid <;> cases escape : witness.escape <;>
          simp [chooseSpec, signature, valid, normal, escape]
    · simp [chooseSpec, signature, valid]

theorem choiceSizes (blake : Hash) (hybrid : Bool) (keys : Keys) (witness : Witness) (mode : W8)
    (primarySize : keys.primary.length = 32) (key signature : Bytes) (success : Verdict)
    (chosen : chooseSpec blake hybrid keys witness mode = some (key, signature, success)) :
    key.length = 32 ∧ signature.length = 7856 ∧ witness.signature = some signature := by
  unfold chooseSpec at chosen
  split at chosen <;> try contradiction
  split at chosen <;> try contradiction
  split at chosen
  · cases hybrid <;> cases point : keys.classical <;> simp [point] at chosen <;> obtain ⟨rfl, rfl, rfl⟩ := chosen <;> simp_all
  · split at chosen <;> try contradiction
    split at chosen <;> try contradiction
    split at chosen <;> try contradiction
    simp only [Option.some.injEq, Prod.mk.injEq] at chosen
    obtain ⟨rfl, rfl, rfl⟩ := chosen
    simp_all

theorem routeExact (blake : Hash) (hybrid mainnet : Bool)
    (keys : Keys) (witness : Witness) (tx : Tx) (bounds : Bounds tx) :
    Gen.route blake hybrid mainnet keys witness tx = routeSpec blake hybrid mainnet keys witness tx := by
  unfold Gen.route routeSpec
  dsimp only [Gen.modeOf]
  rw [renewalExact _ _ tx bounds, batchExact _ tx bounds, choiceExact,
    messageExact blake hybrid mainnet _ tx bounds]
  generalize witness.mode.getD 255#8 = mode
  by_cases delegated : mode = 2#8
  · cases delegation tx <;> cases sig : witness.signature <;> simp [delegated, chooseSpec, sig]
  by_cases refresh : mode = 3#8
  · cases renewal blake tx <;> cases sig : witness.signature <;> simp [refresh, chooseSpec, sig]
  cases chooseSpec blake hybrid keys witness mode <;> simp [delegated, refresh]

theorem checkedRoute (blake : Hash) (width : HashWidth blake) (hybrid mainnet : Bool) (keys : Keys)
    (witness : Witness) (tx : Tx) (primarySize : keys.primary.length = 32)
    (key signature message : Bytes) (success : Verdict)
    (call : routeSpec blake hybrid mainnet keys witness tx = .check key signature message success) :
    key.length = 32 ∧ signature.length = 7856 ∧ witness.signature = some signature ∧ message.length = 32 := by
  unfold routeSpec at call
  dsimp only at call
  split at call <;> try contradiction
  split at call <;> try contradiction
  split at call <;> try contradiction
  next chosenKey raw decision chosen =>
    cases call
    obtain ⟨keySize, sigSize, source⟩ := choiceSizes _ _ _ _ _ primarySize _ _ _ chosen
    exact ⟨keySize, sigSize, source, messageWidth blake width _ _ _ _⟩

theorem firstBatchRoute (blake : Hash) (hybrid mainnet : Bool) (keys : Keys) (witness : Witness)
    (tx : Tx) (bounds : Bounds tx) (first second : View) (rest : List View)
    (inputs : tx.inputs = first :: second :: rest) (selfId : first.id = tx.selfBox.id)
    (decision : Verdict) (stopped : Gen.route blake hybrid mainnet keys witness tx = .stop decision) :
    decision = .deny := by
  have multiple : tx.inputs.length ≥ 2 := by rw [inputs]; simp
  rw [routeExact blake hybrid mainnet keys witness tx bounds, routeSpec] at stopped
  rw [firstCannotDelegate tx first _ inputs selfId, batchCannotRenew blake tx multiple] at stopped
  split at stopped <;> simp at stopped
  · exact stopped.symm
  split at stopped
  · exact Route.stop.inj stopped.symm
  split at stopped <;> simp_all

theorem vaultExact (sha blake : Hash) (shaWidth : HashWidth sha) (blakeWidth : HashWidth blake)
    (hybrid mainnet : Bool) (keys : Keys) (witness : Witness) (tx : Tx)
    (primarySize : keys.primary.length = 32) (bounds : Bounds tx) :
    (Gen.route blake hybrid mainnet keys witness tx).resolve (Gen.verify sha) =
      some (policySpec sha blake hybrid mainnet keys witness tx) := by
  rw [routeExact blake hybrid mainnet keys witness tx bounds, policySpec]
  cases call : routeSpec blake hybrid mainnet keys witness tx with
  | stop decision => rfl
  | check key signature message success =>
    have valid := checkedRoute blake blakeWidth hybrid mainnet keys witness tx primarySize _ _ _ _ call
    dsimp only
    rw [Route.resolve, verifyExact sha shaWidth key signature message valid.1, bindKnown]
    cases verifySpec sha key signature message <;> rfl

def passesWithoutDlog : Option Verdict → Prop
  | some .allow | some (.prove _) => True
  | some .deny | none => False

theorem hybridOrdinaryWithoutDlog (sha blake : Hash) (shaWidth : HashWidth sha) (blakeWidth : HashWidth blake)
    (mainnet : Bool) (keys : Keys) (witness : Witness) (tx : Tx)
    (primarySize : keys.primary.length = 32) (bounds : Bounds tx) (ordinary : witness.mode = some 0#8) :
    passesWithoutDlog ((Gen.route blake true mainnet keys witness tx).resolve (Gen.verify sha)) ↔
      keys.classical.isSome = true ∧ ∃ signature, witness.signature = some signature ∧
        signature.length = 7856 ∧
        verifySpec sha keys.primary signature (messageSpec blake true mainnet 0#8 tx) = true := by
  rw [vaultExact sha blake shaWidth blakeWidth true mainnet keys witness tx primarySize bounds]
  cases signed : witness.signature with
  | none => simp [policySpec, routeSpec, ordinary, chooseSpec, signed, passesWithoutDlog]
  | some signature =>
    by_cases sized : signature.length = 7856
    · cases point : keys.classical <;>
        cases verified : verifySpec sha keys.primary signature (messageSpec blake true mainnet 0#8 tx) <;>
        simp [policySpec, routeSpec, ordinary, chooseSpec, signed, sized, point, verified, passesWithoutDlog]
    · simp [policySpec, routeSpec, ordinary, chooseSpec, signed, sized, passesWithoutDlog]

theorem hybridRecoveryWithoutDlog (sha blake : Hash) (shaWidth : HashWidth sha) (blakeWidth : HashWidth blake)
    (mainnet : Bool) (keys : Keys) (witness : Witness) (tx : Tx)
    (primarySize : keys.primary.length = 32) (bounds : Bounds tx) (recovery : witness.mode = some 1#8) :
    passesWithoutDlog ((Gen.route blake true mainnet keys witness tx).resolve (Gen.verify sha)) ↔
      ∃ key signature, witness.escape = some key ∧ witness.signature = some signature ∧
        key.length = 32 ∧ blake key = keys.commitment ∧ signature.length = 7856 ∧
        verifySpec sha key signature (messageSpec blake true mainnet 1#8 tx) = true := by
  rw [vaultExact sha blake shaWidth blakeWidth true mainnet keys witness tx primarySize bounds]
  cases signed : witness.signature with
  | none => simp [policySpec, routeSpec, recovery, chooseSpec, signed, passesWithoutDlog]
  | some signature =>
    cases revealed : witness.escape with
    | none => simp [policySpec, routeSpec, recovery, chooseSpec, signed, revealed, passesWithoutDlog]
    | some key =>
      by_cases sized : signature.length = 7856
      · by_cases committed : key.length = 32 ∧ blake key = keys.commitment
        · cases verified : verifySpec sha key signature (messageSpec blake true mainnet 1#8 tx) <;>
            simp [policySpec, routeSpec, recovery, chooseSpec, signed, revealed, sized,
              committed.1, committed.2, verified, passesWithoutDlog]
        · simp [policySpec, routeSpec, recovery, chooseSpec, signed, revealed, sized, committed,
            passesWithoutDlog]
          exact fun length digest => (committed ⟨length, digest⟩).elim
      · simp [policySpec, routeSpec, recovery, chooseSpec, signed, sized, passesWithoutDlog]

end Slh
