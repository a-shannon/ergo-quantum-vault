import Std

namespace Slh

/-! Fixed-sum WOTS+C digits -/

def wotsCSum {L : Nat} (d : Fin L → Nat) : Nat := (List.ofFn d).sum

theorem wotsCSpernerAntichain {L : Nat} (d₁ d₂ : Fin L → Nat)
    (same : wotsCSum d₁ = wotsCSum d₂) (le : ∀ i, d₁ i ≤ d₂ i) : d₁ = d₂ := by
  suffices wotsCSum d₁ ≤ wotsCSum d₂ ∧ (wotsCSum d₁ = wotsCSum d₂ → d₁ = d₂) from
    this.2 same
  clear same
  induction L with
  | zero => exact ⟨by simp [wotsCSum], fun _ => funext (fun i => Fin.elim0 i)⟩
  | succ L ih =>
    have tail := ih (fun i => d₁ i.succ) (fun i => d₂ i.succ) (fun i => le i.succ)
    have head := le 0
    simp only [wotsCSum, List.ofFn_succ, List.sum_cons] at tail ⊢
    refine ⟨Nat.add_le_add head tail.1, fun eq => ?_⟩
    have tails := tail.2 (by omega)
    funext i
    exact Fin.cases (by omega) (fun j => congrFun tails j) i

theorem wotsCStrictIncreaseExists {L : Nat} (d₁ d₂ : Fin L → Nat)
    (same : wotsCSum d₁ = wotsCSum d₂) (distinct : d₁ ≠ d₂) :
    (∃ i, d₁ i < d₂ i) ∧ (∃ j, d₂ j < d₁ j) := by
  constructor
  · exact Classical.byContradiction fun h =>
      distinct (wotsCSpernerAntichain d₂ d₁ same.symm
        (fun i => Nat.le_of_not_gt fun lt => h ⟨i, lt⟩)).symm
  · exact Classical.byContradiction fun h =>
      distinct (wotsCSpernerAntichain d₁ d₂ same
        (fun i => Nat.le_of_not_gt fun lt => h ⟨i, lt⟩))

theorem wotsCConstantVerifierSteps {L w S : Nat} (d : Fin L → Nat)
    (bound : ∀ i, d i ≤ w - 1) (total : wotsCSum d = S) :
    wotsCSum (fun i => w - 1 - d i) = L * (w - 1) - S := by
  subst S
  suffices wotsCSum (fun i => w - 1 - d i) + wotsCSum d = L * (w - 1) by omega
  induction L with
  | zero => simp [wotsCSum]
  | succ L ih =>
    have tail := ih (fun i => d i.succ) (fun i => bound i.succ)
    have head := bound 0
    simp only [wotsCSum, List.ofFn_succ, List.sum_cons, Nat.succ_mul] at tail ⊢
    omega

theorem wotsCVerifierSteps32 (d : Fin 32 → Nat) (bound : ∀ i, d i ≤ 15) :
    let steps := wotsCSum (fun i => 15 - d i)
    (wotsCSum d = 240 → steps = 240) ∧ (wotsCSum d = 280 → steps = 200) ∧
    (wotsCSum d = 300 → steps = 180) ∧ (wotsCSum d = 320 → steps = 160) := by
  have law := wotsCConstantVerifierSteps (w := 16) d bound rfl
  change wotsCSum (fun i => 15 - d i) = 480 - wotsCSum d at law
  dsimp only
  omega

/-! Exact coefficients of (1 + x + ... + x^(w-1))^L -/

/-- The reference enumeration prepends each digit to every shorter word. -/
def wotsCWords (w : Nat) : Nat → List (List Nat)
  | 0 => [[]]
  | L + 1 => (List.range w).flatMap fun d => (wotsCWords w L).map (d :: ·)

theorem wotsCWordsExact (L w : Nat) :
    (wotsCWords w L).Nodup ∧
    ∀ ds, ds ∈ wotsCWords w L ↔ ds.length = L ∧ ∀ d ∈ ds, d < w := by
  induction L with
  | zero =>
    constructor
    · simp [wotsCWords]
    · intro ds
      cases ds <;> simp [wotsCWords]
  | succ L ih =>
    rw [wotsCWords]
    constructor
    · apply List.pairwise_flatMap.mpr
      constructor
      · intro d _
        exact List.pairwise_map.mpr (ih.1.imp fun h eq => h (List.cons.inj eq).2)
      · apply List.nodup_range.imp
        intro d e ne x hx y hy eq
        obtain ⟨xs, _, rfl⟩ := List.mem_map.mp hx
        obtain ⟨ys, _, rfl⟩ := List.mem_map.mp hy
        exact ne (List.cons.inj eq).1
    · intro ds
      cases ds <;> simp [ih.2, and_left_comm, and_assoc, and_comm]

def wotsCSums (L w : Nat) : List Nat := (wotsCWords w L).map List.sum

theorem wotsCSumsSucc (L w : Nat) :
    wotsCSums (L + 1) w =
      (List.range w).flatMap fun d => (wotsCSums L w).map (d + ·) := by
  simp [wotsCSums, wotsCWords, List.map_flatMap, Function.comp_def]

theorem wotsCSumsLength (L w : Nat) : (wotsCSums L w).length = w ^ L := by
  induction L with
  | zero => rfl
  | succ L ih =>
    rw [wotsCSumsSucc]
    simp only [List.length_flatMap, List.length_map, ih, List.map_const',
      List.sum_replicate_nat, List.length_range, Nat.pow_succ, Nat.mul_comm]

theorem wotsCSumsBound (L w x : Nat) (mem : x ∈ wotsCSums L w) : x ≤ L * (w - 1) := by
  induction L generalizing x with
  | zero => simp [wotsCSums, wotsCWords] at mem; omega
  | succ L ih =>
    rw [wotsCSumsSucc] at mem
    obtain ⟨d, hd, hx⟩ := List.mem_flatMap.mp mem
    obtain ⟨s, hs, rfl⟩ := List.mem_map.mp hx
    have ds := List.mem_range.mp hd
    have rest := ih s hs
    rw [Nat.succ_mul]
    omega

/-- A row of the convolution DP packed in base b. Multiplying by the one-digit
    row adds its w shifts. Taking b larger than the total prevents every carry. -/
def wotsCCount (L w S : Nat) : Nat :=
  let b := w ^ L + 1
  let row := ((List.range w).map (fun d => b ^ d)).sum
  row ^ L / b ^ S % b

/-- Weight of all exponents at least i, shifted down by i places. -/
def wotsCWeight (b i : Nat) (xs : List Nat) : Nat :=
  (xs.map (fun x => if i ≤ x then b ^ (x - i) else 0)).sum

theorem wotsCWeightSplit (b i : Nat) (xs : List Nat) :
    wotsCWeight b i xs = b * wotsCWeight b (i + 1) xs + xs.count i := by
  induction xs with
  | nil => simp [wotsCWeight]
  | cons x xs ih =>
    simp only [wotsCWeight, List.map_cons, List.sum_cons, List.count_cons,
      beq_iff_eq, Nat.mul_add] at ih ⊢
    rw [ih]
    by_cases h : i < x
    · rw [if_pos (Nat.le_of_lt h), if_pos (show i + 1 ≤ x from h), if_neg (by omega : x ≠ i),
          show x - i = x - (i + 1) + 1 by omega, Nat.pow_succ, Nat.mul_comm _ b]
      omega
    · split <;> split <;> split <;> first | omega | (subst x; simp; omega)

theorem wotsCWeightDigit (b S : Nat) (xs : List Nat) (room : xs.length < b) :
    wotsCWeight b 0 xs / b ^ S % b = xs.count S := by
  have small (i : Nat) : xs.count i < b := Nat.lt_of_le_of_lt List.count_le_length room
  have shift : wotsCWeight b 0 xs / b ^ S = wotsCWeight b S xs := by
    induction S with
    | zero => simp
    | succ i ih =>
      rw [Nat.pow_succ, ← Nat.div_div_eq_div_mul, ih, wotsCWeightSplit b i xs,
        Nat.mul_add_div (by omega : 0 < b), Nat.div_eq_of_lt (small i), Nat.add_zero]
  rw [shift, wotsCWeightSplit, Nat.mul_add_mod, Nat.mod_eq_of_lt (small S)]

theorem wotsCWeightPower (b L w : Nat) :
    wotsCWeight b 0 (wotsCSums L w) =
      ((List.range w).map (fun d => b ^ d)).sum ^ L := by
  simp only [wotsCWeight, Nat.zero_le, if_true, Nat.sub_zero]
  induction L with
  | zero => simp [wotsCSums, wotsCWords]
  | succ L ih =>
    rw [wotsCSumsSucc, Nat.pow_succ, ← ih]
    generalize wotsCSums L w = xs
    generalize List.range w = ds
    induction ds with
    | nil => simp
    | cons d ds rest =>
      rw [List.flatMap_cons, List.map_append, List.sum_append_nat, rest,
        List.map_cons, List.sum_cons, Nat.mul_add]
      apply congrArg (· + _)
      clear rest
      induction xs with
      | nil => simp
      | cons x xs tail =>
        simp only [List.map_cons, List.sum_cons, Nat.add_mul, Nat.pow_add]
        rw [tail, Nat.mul_comm (b ^ d)]

/-- The fast coefficient equals the number of bounded words with sum S. -/
theorem wotsCCountExact (L w S : Nat) : wotsCCount L w S = (wotsCSums L w).count S := by
  unfold wotsCCount
  dsimp only
  rw [← wotsCWeightPower, wotsCWeightDigit]
  rw [wotsCSumsLength]
  omega

theorem wotsCCountTotal (L w : Nat) :
    ((List.range (L * (w - 1) + 1)).map (wotsCCount L w)).sum = w ^ L := by
  have hist (k : Nat) (xs : List Nat) :
      ((List.range k).map (fun i => xs.count i)).sum = xs.countP (· < k) := by
    induction k with
    | zero => simp
    | succ k ih =>
      rw [List.range_succ, List.map_append, List.sum_append_nat, ih]
      simp only [List.map_cons, List.map_nil, List.sum_cons, List.sum_nil, Nat.add_zero]
      clear ih
      induction xs with
      | nil => simp
      | cons x xs rest =>
        simp only [List.countP_cons, List.count_cons, beq_iff_eq, decide_eq_true_eq]
        split <;> split <;> split <;> omega
  rw [show wotsCCount L w = fun i => (wotsCSums L w).count i from funext (wotsCCountExact L w),
    hist, List.countP_eq_length.mpr, wotsCSumsLength]
  intro x hx
  exact decide_eq_true (Nat.lt_succ_of_le (wotsCSumsBound L w x hx))

theorem wotsCSumsReverse (L w : Nat) :
    (wotsCSums L w).reverse = (wotsCSums L w).map (L * (w - 1) - ·) := by
  induction L with
  | zero => simp [wotsCSums, wotsCWords]
  | succ L ih =>
    have rev : (List.range w).reverse = (List.range w).map (w - 1 - ·) := by
      rw [List.range_eq_range', List.reverse_range', Nat.zero_add, ← List.range_eq_range']
    rw [wotsCSumsSucc, List.reverse_flatMap, rev, List.flatMap_map, List.map_flatMap]
    apply congrArg List.flatten
    apply List.map_congr_left
    intro d hd
    have digit := List.mem_range.mp hd
    simp only [Function.comp_apply, ← List.map_reverse, ih, List.map_map]
    apply List.map_congr_left
    intro s hs
    have bound := wotsCSumsBound L w s hs
    simp only [Function.comp_apply, Nat.succ_mul]
    omega

theorem wotsCCountSymmetry (L w S : Nat) (bound : S ≤ L * (w - 1)) :
    wotsCCount L w S = wotsCCount L w (L * (w - 1) - S) := by
  rw [wotsCCountExact, wotsCCountExact, ← List.count_reverse (a := S), wotsCSumsReverse,
    List.count_eq_countP, List.count_eq_countP, List.countP_map]
  apply List.countP_congr
  intro x hx
  have limit := wotsCSumsBound L w x hx
  simp only [Function.comp_apply, beq_iff_eq]
  omega

/-- The coefficient recurrence sums exactly the legal choices of first digit. -/
theorem wotsCCountSucc (L w S : Nat) :
    wotsCCount (L + 1) w S =
      ((List.range w).map (fun d => if d ≤ S then wotsCCount L w (S - d) else 0)).sum := by
  rw [wotsCCountExact, wotsCSumsSucc, List.count_flatMap]
  apply congrArg List.sum
  apply List.map_congr_left
  intro d _
  simp only [Function.comp_apply]
  rw [List.count_eq_countP, List.countP_map]
  split
  · rw [wotsCCountExact, List.count_eq_countP]
    apply List.countP_congr
    intro x _
    simp only [Function.comp_apply, beq_iff_eq]
    omega
  · apply List.countP_eq_zero.mpr
    intro x _
    simp only [Function.comp_apply, beq_iff_eq]
    omega

section
set_option exponentiation.threshold 480

theorem wotsCCounts32 :
    wotsCCount 32 16 240 = 5181241160064611531897369560287267312 ∧
    wotsCCount 32 16 280 = 1619633343100629956062147705693177788 ∧
    wotsCCount 32 16 300 = 369329028442074567439715946105417008 ∧
    wotsCCount 32 16 320 = 44383521204130784290044027201113527 := by decide

theorem wotsCCountMirror32 : wotsCCount 32 16 160 = wotsCCount 32 16 320 :=
  wotsCCountSymmetry 32 16 160 (by decide)

theorem wotsCTrials240 :
    65 * wotsCCount 32 16 240 < 16 ^ 32 ∧ 16 ^ 32 < 66 * wotsCCount 32 16 240 := by decide

theorem wotsCTrials280 :
    210 * wotsCCount 32 16 280 < 16 ^ 32 ∧ 16 ^ 32 < 211 * wotsCCount 32 16 280 := by decide

theorem wotsCTrials300 :
    921 * wotsCCount 32 16 300 < 16 ^ 32 ∧ 16 ^ 32 < 922 * wotsCCount 32 16 300 := by decide

theorem wotsCTrials320 :
    7666 * wotsCCount 32 16 320 < 16 ^ 32 ∧ 16 ^ 32 < 7667 * wotsCCount 32 16 320 := by decide

theorem wotsCEntropy320 :
    2 ^ 115 < wotsCCount 32 16 320 ∧ wotsCCount 32 16 320 < 2 ^ 116 := by decide

end

/-! A guard history records Leaf 0 batches under fixed XMSS roots, newest first.
    A skipped guard has no entry in that batch's projection. Guards may share
    the same numerical index. Leaf 1 recovery is outside this trace. -/

variable {n : Nat}

def GuardStep (deltaMax : Nat) (s s' : Fin n → Nat) (used : Fin n → Option Nat) : Prop :=
  ∀ g, match used g with
       | some idx => s g < idx ∧ idx ≤ s g + deltaMax ∧ s' g = idx
       | none => s' g = s g

inductive GuardTrace (deltaMax : Nat) :
    (Fin n → Nat) → (Fin n → Nat) → List (Fin n → Option Nat) → Prop where
  | start (s) : GuardTrace deltaMax s s []
  | step {initial s s' history used} :
      GuardTrace deltaMax initial s history → GuardStep deltaMax s s' used →
      GuardTrace deltaMax initial s' (used :: history)

def guardLeaves (history : List (Fin n → Option Nat)) (g : Fin n) : List Nat :=
  history.filterMap (fun used => used g)

section
variable {deltaMax : Nat} {initial s s' : Fin n → Nat}
  {used : Fin n → Option Nat} {history : List (Fin n → Option Nat)}

theorem guardStepMono (step : GuardStep deltaMax s s' used) (g : Fin n) :
    s g ≤ s' g ∧ ∀ idx, used g = some idx → s g < s' g := by
  have rule := step g
  cases h : used g <;> simp [h] at rule ⊢ <;> omega

theorem skipDeltaBound (step : GuardStep deltaMax s s' used) (g : Fin n) :
    s' g - s g ≤ deltaMax := by
  have rule := step g
  cases h : used g <;> simp [h] at rule <;> omega

theorem guardTraceBounded (trace : GuardTrace deltaMax initial s history)
    (g : Fin n) (idx : Nat) (mem : idx ∈ guardLeaves history g) : idx ≤ s g := by
  induction trace with
  | start => simp [guardLeaves] at mem
  | @step prev next hist batch _ step ih =>
    have rule := step g
    have mono := (guardStepMono step g).1
    cases h : batch g with
    | none =>
      simp only [guardLeaves, List.filterMap_cons, h] at mem
      exact Nat.le_trans (ih mem) mono
    | some i =>
      simp only [guardLeaves, List.filterMap_cons, h, List.mem_cons] at mem
      rcases mem with rfl | earlier
      · simp [h] at rule
        omega
      · exact Nat.le_trans (ih earlier) mono

/-- Two distinct accepted batches cannot use the same leaf for a given guard. -/
theorem guardTraceNoDuplicateLeaf (trace : GuardTrace deltaMax initial s history)
    (g : Fin n) : (guardLeaves history g).Nodup := by
  induction trace with
  | start => simp [guardLeaves]
  | @step prev next hist batch earlier step ih =>
    cases h : batch g with
    | none => simpa [guardLeaves, h] using ih
    | some idx =>
      have rule := step g
      simp [h] at rule
      have fresh : idx ∉ guardLeaves hist g :=
        fun mem => Nat.not_le_of_lt rule.1 (guardTraceBounded earlier g idx mem)
      simpa [guardLeaves, h] using And.intro fresh ih

end

/-! CandidateGenerator budget model. The mainnet limits at epoch height 1,934,336
    are 8,001,091 cost units and 1,271,009 B. The 6.0.8 miner reserves 500,000.
    The candidate-block-assembly-608 replay measured 14,059 units and 424 B for
    emission and 10,298 + 2,496 per user transaction for fee collection.
    The model uses inclusive bounds and omits fee-collection bytes.

    Transaction inputs to the mixed-cost proofs (wire bytes, block cost units)
    * P2MR Leaf 0: 1,365 B and 19,866, measured on unmodified ergo-6.0.8.jar
      (wave4-promoted-608, F2_P_p2mr_leaf0_Blake2b_S320, 138 B P2MR stub,
      528 B R*-folded WOTS+C signature).
    * Native fast path uses the token-free [Option A UXMSS ctr=0 row](../docs/SHRINCS-ERGO-FEASIBILITY-AND-BENCHMARK.md)
      in section 5. The projected wire size is 814 B = 548 B + 266 B for
      the signature and one-input, two-output overhead. The projected cost
      is 16,636 = 13,003 + 33 + 3,600, including the same 33-unit digest
      wrapper as the 0xBA fallback.
    * Native 0xBA soft-fork fallback: 8,106 B = 7,856 B SLH-DSA-SHA2-128s
      + 250 B Layer 2 overhead for one input and two outputs. Projected cost
      18,036 = 13,003 transaction overhead + 33 digest wrapper + 5,000 verifier.
    * Hypothetical compact fallback: 3,020 B = 2,754 B signature + 266 B
      conservative overhead, 16 B more than for 0xBA. Both parity proofs also
      check 3,004 B = 2,754 + 250. At equal cost (18,036), both compact sizes
      stay cost-bound. Only 8,106 B crosses maxBlockSize at the cutoffs.
    The zeroFork prefix describes the fast path only. Neither mixed proof
    models the zero-fork Leaf 1 verifier. -/

def maxBlockCost : Nat := 8001091
def reserve : Nat := 500000
def emissionCost : Nat := 14059
def feeBase : Nat := 10298
def feePerTx : Nat := 2496
def maxBlockSize : Nat := 1271009
def emissionSize : Nat := 424

def costFits (N cTx : Nat) : Prop :=
  reserve + emissionCost + feeBase + N * (cTx + feePerTx) ≤ maxBlockCost

/-- The caller supplies the counts. In a block with f fallbacks they are N - f and f. -/
def sizeFits (_N nFast nFallback sFast sFallback : Nat) : Prop :=
  emissionSize + nFast * sFast + nFallback * sFallback ≤ maxBlockSize

def blendedCostFits (N f cFast : Nat) : Prop :=
  f ≤ N ∧ reserve + emissionCost + feeBase + (N - f) * (cFast + feePerTx) +
    f * (18036 + feePerTx) ≤ maxBlockCost

def blockFits (N f cFast sFast sFallback : Nat) : Prop :=
  blendedCostFits N f cFast ∧ sizeFits N (N - f) f sFast sFallback

def isBlockMaximum (N f cFast sFast sFallback : Nat) : Prop :=
  blockFits N f cFast sFast sFallback ∧ ∀ M, blockFits M f cFast sFast sFallback → M ≤ N

theorem fastCostLimits (N : Nat) :
    (costFits N 19866 ↔ N ≤ 334) ∧ (costFits N 16636 ↔ N ≤ 390) ∧
    (costFits N 18036 ↔ N ≤ 364) := by
  unfold costFits reserve emissionCost feeBase feePerTx maxBlockCost
  omega

theorem zeroForkFixedThreshold (f : Nat) (count : f ≤ 334) :
    (sizeFits 334 (334 - f) f 1365 8106 ↔ f ≤ 120) ∧
    sizeFits 334 (334 - f) f 1365 3020 ∧ blendedCostFits 334 f 19866 := by
  unfold sizeFits emissionSize maxBlockSize blendedCostFits reserve emissionCost
    feeBase feePerTx maxBlockCost
  omega

/-- At 390 transactions, the 8,106 B fallback fits by size through 130
    fallbacks, but the mixed cost fits only through 10. -/
theorem nativeFixedThreshold (f : Nat) (count : f ≤ 390) :
    (sizeFits 390 (390 - f) f 814 8106 ↔ f ≤ 130) ∧
    sizeFits 390 (390 - f) f 814 3020 ∧ (blendedCostFits 390 f 16636 ↔ f ≤ 10) := by
  unfold sizeFits emissionSize maxBlockSize blendedCostFits reserve emissionCost
    feeBase feePerTx maxBlockCost
  omega

/-- Budget 7,476,734 = 8,001,091 - 500,000 - 14,059 - 10,298. A P2MR fast
    spend costs 19,866 + 2,496 = 22,362. Each fallback saves 19,866 - 18,036. -/
def zeroForkCapacity (f : Nat) : Nat := (7476734 + 1830 * f) / 22362

/-- A native fast spend costs 16,636 + 2,496 = 19,132 against the same budget.
    Each fallback adds 18,036 - 16,636 = 1,400. -/
def nativeCapacity (f : Nat) : Nat := (7476734 - 1400 * f) / 19132

theorem zeroForkCostLimit (N f : Nat) :
    blendedCostFits N f 19866 ↔ f ≤ N ∧ N ≤ zeroForkCapacity f := by
  unfold blendedCostFits reserve emissionCost feeBase feePerTx maxBlockCost zeroForkCapacity
  omega

theorem nativeCostLimit (N f : Nat) :
    blendedCostFits N f 16636 ↔ f ≤ N ∧ N ≤ nativeCapacity f := by
  unfold blendedCostFits reserve emissionCost feeBase feePerTx maxBlockCost nativeCapacity
  omega

theorem maximumAtCostLimit {N f cFast sFast sFallback : Nat}
    (limit : ∀ M, blendedCostFits M f cFast ↔ f ≤ M ∧ M ≤ N) (count : f ≤ N) :
    isBlockMaximum N f cFast sFast sFallback ↔ sizeFits N (N - f) f sFast sFallback := by
  refine ⟨fun h => h.1.2, fun size => ⟨⟨(limit N).mpr ⟨count, Nat.le_refl _⟩, size⟩, ?_⟩⟩
  exact fun M h => ((limit M).mp h.1).2

/-- A fixed per-transaction charge ignores cost differences between the two paths. -/
def uniformMaximum (N f cTx sFast sFallback : Nat) : Prop :=
  f ≤ N ∧ costFits N cTx ∧ sizeFits N (N - f) f sFast sFallback ∧
    ∀ M, f ≤ M → costFits M cTx → sizeFits M (M - f) f sFast sFallback → M ≤ N

theorem zeroForkUniformParity (f : Nat) (count : f ≤ 334) :
    uniformMaximum 334 f 19866 1365 3020 ∧
    (uniformMaximum 334 f 19866 1365 8106 ↔ f ≤ 120) := by
  have limits := zeroForkFixedThreshold f count
  have fit := (fastCostLimits 334).1.mpr (Nat.le_refl _)
  have cap (M : Nat) := (fastCostLimits M).1.mp
  exact ⟨⟨count, fit, limits.2.1, fun M _ h _ => cap M h⟩,
    fun h => limits.1.mp h.2.2.1,
    fun h => ⟨count, fit, limits.1.mpr h, fun M _ hm _ => cap M hm⟩⟩

theorem nativeUniformParity (f : Nat) (count : f ≤ 390) :
    uniformMaximum 390 f 16636 814 3020 ∧
    (uniformMaximum 390 f 16636 814 8106 ↔ f ≤ 130) := by
  have limits := nativeFixedThreshold f count
  have fit := (fastCostLimits 390).2.1.mpr (Nat.le_refl _)
  have cap (M : Nat) := (fastCostLimits M).2.1.mp
  exact ⟨⟨count, fit, limits.2.1, fun M _ h _ => cap M h⟩,
    fun h => limits.1.mp h.2.2.1,
    fun h => ⟨count, fit, limits.1.mpr h, fun M _ hm _ => cap M hm⟩⟩

/-- At fixed fallback count, all three sizes attain the same maximum through 118/344. -/
theorem zeroForkFallbackParity (f : Nat) (feasible : f ≤ 364) :
    let N := zeroForkCapacity f
    isBlockMaximum N f 19866 1365 3020 ∧ isBlockMaximum N f 19866 1365 3004 ∧
    (isBlockMaximum N f 19866 1365 8106 ↔ f ≤ 118) ∧ (f ≤ 118 ↔ 344 * f ≤ 118 * N) := by
  dsimp only
  have count : f ≤ zeroForkCapacity f := by unfold zeroForkCapacity; omega
  simp only [maximumAtCostLimit (fun M => zeroForkCostLimit M f) count]
  by_cases boundary : f = 118
  · subst f
    unfold sizeFits emissionSize maxBlockSize zeroForkCapacity
    decide
  unfold sizeFits emissionSize maxBlockSize zeroForkCapacity
  omega

/-- All three sizes attain the same maximum through 131/381 (34.38%).
    At 132 fallbacks the 8,106 B case fits 378 transactions vs 381 for either compact size. -/
theorem nativeFallbackParity (f : Nat) (feasible : f ≤ 364) :
    let N := nativeCapacity f
    isBlockMaximum N f 16636 814 3020 ∧ isBlockMaximum N f 16636 814 3004 ∧
    (isBlockMaximum N f 16636 814 8106 ↔ f ≤ 131) ∧ (f ≤ 131 ↔ 381 * f ≤ 131 * N) := by
  dsimp only
  have count : f ≤ nativeCapacity f := by unfold nativeCapacity; omega
  simp only [maximumAtCostLimit (fun M => nativeCostLimit M f) count]
  by_cases boundary : f = 131
  · subst f
    unfold sizeFits emissionSize maxBlockSize nativeCapacity
    decide
  unfold sizeFits emissionSize maxBlockSize nativeCapacity
  omega

theorem fallbackBoundaryCapacities :
    zeroForkCapacity 118 = 344 ∧ zeroForkCapacity 119 = 344 ∧
    nativeCapacity 131 = 381 ∧ nativeCapacity 132 = 381 ∧
    isBlockMaximum 343 119 19866 1365 8106 ∧ isBlockMaximum 378 132 16636 814 8106 := by
  unfold zeroForkCapacity nativeCapacity isBlockMaximum blockFits blendedCostFits
    reserve emissionCost feeBase feePerTx maxBlockCost sizeFits emissionSize maxBlockSize
  refine ⟨by decide, by decide, by decide, by decide, ⟨by decide, ?_⟩, ⟨by decide, ?_⟩⟩
  all_goals intro M fits; omega

/-! Vault reachability for one box. The model tracks heights and balances and
    abstracts away witnesses. In ZeroForkBurnAndZeroJoin.scala anyone can arm
    or burn at expiry. Reveal needs the preimage and refunds the bond net of
    the fee to the proposition committed in R6, so principal plus bond is a
    conservative upper bound. The owner's SLH-DSA signature authorizes fallback.
    Funding a new vault after that spend is outside this state machine. -/

inductive VaultState where
  | unarmed (principal : Nat)
  | armed (armH principal bond : Nat)
  | slhDsaOnly (principal : Nat)

def VaultState.balance : VaultState → Nat
  | .unarmed p | .slhDsaOnly p => p
  | .armed _ p bond => p + bond

inductive VaultStep (k tExpire : Nat) : VaultState → VaultState → Prop where
  | arm (armH p bond : Nat) : VaultStep k tExpire (.unarmed p) (.armed armH p bond)
  | reveal {armH p bond remaining : Nat} (h : Nat)
      (window : armH + k ≤ h ∧ h < armH + tExpire) (funds : remaining ≤ p + bond) :
      VaultStep k tExpire (.armed armH p bond) (.unarmed remaining)
  | burnOnExpire {armH p bond : Nat} (h fee : Nat) (expired : armH + tExpire ≤ h) :
      VaultStep k tExpire (.armed armH p bond) (.slhDsaOnly (p + bond - fee))
  | ownerSlhReclaim {s : VaultState} {remaining : Nat} (funds : remaining ≤ s.balance) :
      VaultStep k tExpire s (.slhDsaOnly remaining)

inductive VaultTrace (k tExpire : Nat) : VaultState → VaultState → Prop where
  | start (s) : VaultTrace k tExpire s s
  | step {initial s s'} : VaultTrace k tExpire initial s → VaultStep k tExpire s s' →
      VaultTrace k tExpire initial s'

theorem revealAndExpireDisjoint (armH k tExpire h : Nat) :
    ¬ (armH + k ≤ h ∧ h < armH + tExpire ∧ h ≥ armH + tExpire) :=
  fun both => Nat.not_le_of_lt both.2.1 both.2.2

theorem slhDsaOnlyAbsorbing {k tExpire p : Nat} {s : VaultState}
    (trace : VaultTrace k tExpire (.slhDsaOnly p) s) :
    ∃ q, s = .slhDsaOnly q ∧ q ≤ p := by
  induction trace with
  | start => exact ⟨p, rfl, Nat.le_refl _⟩
  | step _ transition ih =>
    obtain ⟨q, rfl, bound⟩ := ih
    cases transition with
    | ownerSlhReclaim funds => exact ⟨_, rfl, Nat.le_trans funds bound⟩

theorem slhDsaOnlyIrreversible {k tExpire p : Nat} {s : VaultState}
    (trace : VaultTrace k tExpire (.slhDsaOnly p) s) :
    (∀ q, s ≠ .unarmed q) ∧ (∀ armH q bond, s ≠ .armed armH q bond) := by
  obtain ⟨_, rfl, _⟩ := slhDsaOnlyAbsorbing trace
  simp

theorem burnOnExpirePrincipalGain (principal bond fee : Nat) (covered : fee ≤ bond) :
    principal ≤ principal + bond - fee := by omega

theorem burnOnExpireReachable (armH k tExpire h principal bond fee : Nat)
    (expired : armH + tExpire ≤ h) (covered : fee ≤ bond) :
    VaultTrace k tExpire (.unarmed principal) (.slhDsaOnly (principal + bond - fee)) ∧
    principal ≤ principal + bond - fee :=
  ⟨.step (.step (.start _) (.arm armH principal bond)) (.burnOnExpire h fee expired),
    burnOnExpirePrincipalGain principal bond fee covered⟩

end Slh
