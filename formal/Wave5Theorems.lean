import Wave4Theorems

/-!
# Wave 5

Lean proves exact combinatorial and arithmetic bounds and invariants of abstract
state machines. These are not QROM or EUF-CMA reductions. Counts describe a
uniform digit space. The single-prefix identities do not establish randomness,
independence or security of the hash function, the device or the signer.
-/

namespace Slh

/-! ## Split-R* -/

abbrev N320 : Nat := wotsCCount 32 16 320

theorem splitRCount : N320 = 44383521204130784290044027201113527 :=
  wotsCCounts32.2.2.2

/-- Cross-multiplied hit expectations for a uniform 128-bit string. -/
theorem splitRHits :
    (8 * 2^128 < 2^16 * N320 ∧ 2^16 * N320 < 9 * 2^128) ∧
    (17 * 2^128 < 2^17 * N320 ∧ 2^17 * N320 < 18 * 2^128) ∧
    (34 * 2^128 < 2^18 * N320 ∧ 2^18 * N320 < 35 * 2^128) := by
  rw [splitRCount]
  decide

/-- One online prefix. The offline exponent counts 96 prefix and 128 target bits. -/
theorem splitRTargetFactors :
    2^16 * 2^112 = 2^128 ∧ 2^17 * 2^111 = 2^128 ∧ 2^18 * 2^110 = 2^128 ∧
    96 + 128 = 224 ∧ 2^96 * 2^128 = 2^224 := by decide

set_option exponentiation.threshold 320 in
theorem splitRMissFraction :
    2^128 < 7667 * N320 ∧ (2^128 - N320) * 7667 < 2^128 * 7666 := by
  have h : 2^128 < 7667 * N320 := wotsCTrials320.2
  exact ⟨h, by omega⟩

/-- Integer certificates for the exponential proxy with log 2 bounded by
7/10 for the first two rows and 6931472/10000000 for the third. -/
theorem splitRFailureProxies :
    12 * 7 * 7667 < 65536 * 10 ∧ 24 * 7 * 7667 < 131072 * 10 ∧
    262144 * 10000000 > 7667 * 49 * 6931472 := by decide

/-- A direct rational bound avoids any assumption about logarithms. -/
theorem splitRPowerBound (c b : Nat) (cert : 7666^c * 2^b < 7667^c) :
    (2^128 - N320)^c * 2^b < (2^128)^c := by
  have h := Nat.pow_le_pow_left (Nat.le_of_lt splitRMissFraction.2) c
  rw [Nat.mul_pow, Nat.mul_pow] at h
  apply Nat.lt_of_mul_lt_mul_right (a := 7667^c)
  rw [Nat.mul_right_comm]
  exact Nat.lt_of_le_of_lt (Nat.mul_le_mul_right _ h) (by
    rw [Nat.mul_assoc]
    exact Nat.mul_lt_mul_of_pos_left cert (Nat.pow_pos (by decide)))

set_option exponentiation.threshold 262144 in
/-- For independent uniform trials, the miss probabilities are strictly
below 2^(-12), 2^(-24) and 2^(-49), respectively. -/
theorem splitRFailureBounds :
    (2^128 - N320)^65536 * 2^12 < (2^128)^65536 ∧
    (2^128 - N320)^131072 * 2^24 < (2^128)^131072 ∧
    (2^128 - N320)^262144 * 2^49 < (2^128)^262144 := by
  exact ⟨splitRPowerBound _ _ (by decide), splitRPowerBound _ _ (by decide),
    splitRPowerBound _ _ (by decide)⟩

/-- Square of the accepted-set birthday scale, not a probability quantile. -/
theorem splitRCollisionScale :
    2^140 * N320 < (2^128)^2 ∧ (2^128)^2 < 2^141 * N320 := by
  rw [splitRCount]
  decide

theorem splitRDeviceHashes :
    1 + 320 = 321 ∧ 321 * 23 < 7667 ∧ 7667 < 321 * 24 ∧
    321 * 23 * N320 < 2^128 ∧ 2^128 < 321 * 24 * N320 := by
  rw [splitRCount]
  decide

/-- One device and one leaf namespace. Indices record the current leaf,
retry count, R_dev, durable consumption bit and releases (leaf, retries),
newest first. A failed trial changes only R_dev and the retry count.
Only persistence enables release. Losing a pending signature skips its leaf.
No rollback or cloning of durable state is modeled. -/
inductive SplitTrace (rMax : Nat) :
    Nat → Nat → Fin (2^96) → Bool → List (Nat × Nat) → Prop where
  | start (first r) : SplitTrace rMax first 0 r false []
  | retry {i t r log} (prior : SplitTrace rMax i t r false log)
      (room : t < rMax) (r' : Fin (2^96)) (fresh : r' ≠ r) :
      SplitTrace rMax i (t + 1) r' false log
  | persist {i t r log} (prior : SplitTrace rMax i t r false log) :
      SplitTrace rMax i t r true log
  | release {i t r log} (prior : SplitTrace rMax i t r true log) (next : Fin (2^96)) :
      SplitTrace rMax (i + 1) 0 next false ((i, t) :: log)
  | discard {i t r log} (prior : SplitTrace rMax i t r true log) (next : Fin (2^96)) :
      SplitTrace rMax (i + 1) 0 next false log

/-- Every finite prefix, including any interrupted session, respects the cap.
Each released leaf is below the current one and occurs only once. -/
theorem splitRNoReuse {rMax i t r consumed log}
    (tr : SplitTrace rMax i t r consumed log) :
    t ≤ rMax ∧ (log.map Prod.fst).Nodup ∧
    ∀ x ∈ log, x.1 < i ∧ x.2 ≤ rMax := by
  induction tr with
  | start => simp
  | retry _ room _ _ ih => exact ⟨room, ih.2⟩
  | persist _ ih => exact ih
  | @release i t r log _ _ ih =>
    refine ⟨Nat.zero_le _, List.nodup_cons.mpr ⟨?_, ih.2.1⟩, ?_⟩
    · intro mem
      obtain ⟨x, hx, eq⟩ := List.mem_map.mp mem
      exact Nat.ne_of_lt (ih.2.2 x hx).1 eq
    · intro x hx
      rcases List.mem_cons.mp hx with rfl | old
      · exact ⟨Nat.lt_succ_self _, ih.1⟩
      · exact ⟨Nat.lt_succ_of_lt (ih.2.2 x old).1, (ih.2.2 x old).2⟩
  | discard _ _ ih =>
    exact ⟨Nat.zero_le _, ih.2.1, fun x hx =>
      ⟨Nat.lt_succ_of_lt (ih.2.2 x hx).1, (ih.2.2 x hx).2⟩⟩

/-- A retry, one release, a lost signature and a second release. -/
theorem splitRTraceWitness : SplitTrace 1 3 0 4 false [(2, 0), (0, 1)] :=
  .release (.persist (.discard (.persist (.release
    (.persist (.retry (.start 0 0) (by decide) 1 (by decide))) 2)) 3)) 4

/-! ## Mode J3

The model assumes a trusted J3 program with a 32-byte segregated key slot.
A program matching its fixed bytes dispatches to the Leader branch at input
zero. Rent is overapproximated by the age threshold alone. The hash function
is an arbitrary common computation on earlier outputs and the carrier prefix.
Authentication here means agreement on the digest used by the script. It
does not assert collision resistance or verification of compiled ErgoTree.
-/

def storageRentPeriod : Nat := 1051200

structure J3Template where
  beforeKey : List UInt8
  afterKey : List UInt8

def J3Template.matchesCode (t : J3Template) (p : List UInt8) : Prop :=
  p.length = t.beforeKey.length + 32 + t.afterKey.length ∧
  p.take t.beforeKey.length = t.beforeKey ∧
  p.drop (t.beforeKey.length + 32) = t.afterKey

def j3SameTemplate (pkOffset : Nat) (p0 ps : List UInt8) : Prop :=
  p0.length = ps.length ∧ p0.take pkOffset = ps.take pkOffset ∧
  p0.drop (pkOffset + 32) = ps.drop (pkOffset + 32)

theorem j3TemplateDelegation {t : J3Template} {p0 ps : List UInt8}
    (trusted : t.matchesCode ps) (same : j3SameTemplate t.beforeKey.length p0 ps) :
    t.matchesCode p0 :=
  ⟨same.1.trans trusted.1, same.2.1.trans trusted.2.1, same.2.2.trans trusted.2.2⟩

structure J3Context where
  height : Nat
  created : Nat
  inputZero : List UInt8
  earlierOutputs : List (List UInt8)
  carrier : List UInt8
  r4 : Option (List UInt8)
  tokens : Nat

abbrev J3Hash := List (List UInt8) → List UInt8 → List UInt8

def J3Context.hOutputs (x : J3Context) (hash : J3Hash) : List UInt8 :=
  hash x.earlierOutputs (x.carrier.take (x.carrier.length - 36))

def J3Context.tailBytes (x : J3Context) : List UInt8 :=
  x.carrier.drop (x.carrier.length - 36)

def J3Context.leaderChecks (x : J3Context) (hash : J3Hash) : Prop :=
  x.tokens = 0 ∧ 36 < x.carrier.length ∧
  x.tailBytes = [0x00, 0x01, 0x0e, 0x20] ++ x.hOutputs hash ∧
  x.r4 = some (x.hOutputs hash)

def J3Context.followerChecks (x : J3Context) (t : J3Template)
    (ps h : List UInt8) : Prop :=
  t.matchesCode ps ∧ j3SameTemplate t.beforeKey.length x.inputZero ps ∧
  x.created ≤ x.height ∧ x.height - x.created < storageRentPeriod ∧
  x.r4 = some h ∧ h.length = 32

inductive J3Route where
  | rent
  | leader
  | other

/-- Only necessary conditions for successful evaluation. Arbitrary code
outside the template may succeed without checking the carrier. -/
def J3Context.acceptedZero (x : J3Context) (t : J3Template) (hash : J3Hash) :
    J3Route → Prop
  | .rent => x.created + storageRentPeriod ≤ x.height
  | .leader => t.matchesCode x.inputZero ∧ x.leaderChecks hash
  | .other => ¬ t.matchesCode x.inputZero

theorem j3NonRent (c0 H : Nat) (valid : c0 ≤ H) :
    H - c0 < storageRentPeriod ↔ ¬ (c0 + 1051200 ≤ H) := by
  unfold storageRentPeriod
  omega

theorem j3RentBoundary (c0 : Nat) :
    (c0 + 1051199) - c0 < storageRentPeriod ∧
    ¬ ((c0 + 1051200) - c0 < storageRentPeriod) := by
  unfold storageRentPeriod
  omega

/-- For any checking Follower in an accepted transaction, input zero ran
the Leader and its recomputed output digest is exactly the Follower's R4. -/
theorem j3LeaderSoundness {x : J3Context} {t : J3Template} {hash : J3Hash}
    {route : J3Route} {ps h : List UInt8}
    (accepted : x.acceptedZero t hash route) (follower : x.followerChecks t ps h) :
    ¬ x.acceptedZero t hash .rent ∧ route = .leader ∧ x.leaderChecks hash ∧
    h = x.hOutputs hash ∧ x.tailBytes = [0x00, 0x01, 0x0e, 0x20] ++ h ∧
    x.tailBytes.length = 36 := by
  obtain ⟨trusted, same, valid, young, readR4, len⟩ := follower
  have fresh := (j3NonRent _ _ valid).mp young
  refine ⟨fresh, ?_⟩
  cases route with
  | rent => exact False.elim (fresh accepted)
  | other => exact False.elim (accepted (j3TemplateDelegation trusted same))
  | leader =>
    have checks := accepted.2
    have eq := Option.some.inj (readR4.symm.trans checks.2.2.2)
    have tail := checks.2.2.1
    rw [← eq] at tail
    exact ⟨rfl, checks, eq, tail, by simp [tail, len]⟩

theorem j3FollowersAgree {x : J3Context} {t : J3Template} {hash : J3Hash}
    {route : J3Route} {pa pb ha hb : List UInt8}
    (accepted : x.acceptedZero t hash route)
    (a : x.followerChecks t pa ha) (b : x.followerChecks t pb hb) :
    ha = hb ∧ hb = x.hOutputs hash := by
  have ea := (j3LeaderSoundness accepted a).2.2.2.1
  have eb := (j3LeaderSoundness accepted b).2.2.2.1
  exact ⟨ea.trans eb.symm, eb⟩

/-- Affine models for the boundary calculation. Serialization lengths can
change at other counts and measured block costs vary across transactions. -/
def j3Wire (k : Nat) : Nat := 152 + 782 * k
def j3Cost (k : Nat) : Nat := 10300 + 7151 * k

theorem j3LinearLimits (k : Nat) :
    (j3Wire k ≤ 98304 ↔ k ≤ 125) ∧ (j3Cost k ≤ 1000000 ↔ k ≤ 138) ∧
    (j3Wire k ≤ 98304 ∧ j3Cost k ≤ 1000000 ↔ k ≤ 125) := by
  unfold j3Wire j3Cost
  omega

theorem j3BoundaryValues :
    j3Wire 125 = 97902 ∧ 97902 ≤ 98304 ∧ j3Wire 126 = 98684 ∧ 98304 < 98684 ∧
    j3Cost 125 = 904175 ∧ 904175 ≤ 1000000 ∧
    j3Cost 138 = 997138 ∧ 997138 ≤ 1000000 ∧
    j3Cost 139 = 1004289 ∧ 1000000 < 1004289 := by decide

/-- Pack 3 measured `J3_sweep_k125` at 904,168 block cost units,
`M_J3_k138` at 997,129 and `M_J3_k139` at 1,004,279. -/
theorem j3MeasuredCosts :
    904168 + 7 = j3Cost 125 ∧ 904168 ≤ 1000000 ∧
    997129 + 9 = j3Cost 138 ∧ 997129 ≤ 1000000 ∧
    1004279 + 10 = j3Cost 139 ∧ 1000000 < 1004279 := by decide

/-! ## Consolidation under the Wave 4 CandidateGenerator model

These inclusive checks use a 500,000-unit reserve and count emission bytes
but omit fee-collection bytes. The fixed transaction costs and wire sizes
come from Pack 4 rows `p2pk40`, `wv2c_opt40`, `wv2c_opt200` and `wv2c_49M`,
in theorem order. The two `opt` rows use the Zero-Copy anchor.
-/

theorem wave5Budget :
    maxBlockCost - reserve - emissionCost - feeBase = 7476734 ∧
    feePerTx = 2496 ∧ maxBlockSize - emissionSize = 1270585 := by decide

theorem wave5CostFits (n c : Nat) :
    costFits n c ↔ n * (c + 2496) ≤ 7476734 := by
  unfold costFits reserve emissionCost feeBase feePerTx maxBlockCost
  omega

/-- At fixed cost and size, the next cost failure bounds every larger block. -/
theorem wave5UniformMax {n c s : Nat}
    (fits : n * (c + 2496) ≤ 7476734)
    (over : 7476734 < (n + 1) * (c + 2496))
    (size : emissionSize + n * s ≤ maxBlockSize) : uniformMaximum n 0 c s 0 := by
  refine ⟨Nat.zero_le _, (wave5CostFits n c).mpr fits, by simpa [sizeFits] using size, ?_⟩
  intro m _ cost _
  have bound := (wave5CostFits m c).mp cost
  exact Nat.le_of_not_gt fun h =>
    Nat.not_lt_of_le bound (Nat.lt_of_lt_of_le over (Nat.mul_le_mul_right _ h))

theorem classicalP2PK40 :
    59 * (122996 + 2496) ≤ 7476734 ∧ 7476734 < 60 * (122996 + 2496) ∧
    uniformMaximum 59 0 122996 3792 0 ∧ 59 * 40 = 2360 := by
  exact ⟨by decide, by decide, wave5UniformMax (by decide) (by decide) (by decide), by decide⟩

theorem zeroCopyConsolidation40 :
    63 * (114523 + 2496) ≤ 7476734 ∧ 7476734 < 64 * (114523 + 2496) ∧
    uniformMaximum 63 0 114523 4098 0 ∧ 63 * 40 = 2520 ∧ 2360 < 63 * 40 := by
  exact ⟨by decide, by decide, wave5UniformMax (by decide) (by decide) (by decide), by decide⟩

theorem zeroCopyConsolidation200 :
    14 * (511100 + 2496) ≤ 7476734 ∧ 7476734 < 15 * (511100 + 2496) ∧
    uniformMaximum 14 0 511100 15139 0 ∧ 14 * 200 = 2800 ∧ 2360 < 14 * 200 := by
  exact ⟨by decide, by decide, wave5UniformMax (by decide) (by decide) (by decide), by decide⟩

/-- This baseline anchor requires the 4.9M transaction cost limit. -/
theorem baselineConsolidation1404 :
    2 * (3699612 + 2496) ≤ 7476734 ∧ 7476734 < 3 * (3699612 + 2496) ∧
    uniformMaximum 2 0 3699612 98277 0 ∧ 2 * 1404 = 2808 ∧ 2360 < 2 * 1404 ∧
    98277 ≤ 98304 ∧ 98304 < 98346 ∧ 1000000 < 3699612 ∧ 3699612 ≤ 4900000 := by
  exact ⟨by decide, by decide, wave5UniformMax (by decide) (by decide) (by decide), by decide⟩

/-! ## Zero-copy P2MR with mixed fallback charges

Pack 4 row `B1_P2MR_Opt3_zeroCopy_winner` supplies the fast transaction
size of 1,304 bytes and cost of 17,856 block cost units. As in Wave 4,
the projected native 0xBA fallback (8,106 bytes) and hypothetical compact
fallbacks (3,020 and 3,004 bytes) each cost 18,036 block cost units before
fee collection. The model excludes the zero-fork Leaf 1 verifier.
-/

theorem zeroCopyFastLimit (n : Nat) :
    7476734 / (17856 + 2496) = 367 ∧ (costFits n 17856 ↔ n ≤ 367) ∧
    uniformMaximum 367 0 17856 1304 0 := by
  rw [wave5CostFits]
  exact ⟨by decide, by omega, wave5UniformMax (by decide) (by decide) (by decide)⟩

/-- Each fallback adds 180 block cost units. -/
def zeroCopyCapacity (f : Nat) : Nat := (7476734 - 180 * f) / 20352

theorem zeroCopyCostLimit (n f : Nat) :
    blendedCostFits n f 17856 ↔ f ≤ n ∧ n ≤ zeroCopyCapacity f := by
  unfold blendedCostFits reserve emissionCost feeBase feePerTx maxBlockCost zeroCopyCapacity
  omega

theorem zeroCopyFeasible (f : Nat) :
    (∃ n, blendedCostFits n f 17856) ↔ f ≤ 364 := by
  simp only [zeroCopyCostLimit]
  constructor
  · rintro ⟨n, low, high⟩
    unfold zeroCopyCapacity at high
    omega
  · intro feasible
    exact ⟨f, Nat.le_refl _, by unfold zeroCopyCapacity; omega⟩

/-- All feasible fallback counts, including those for which the large
fallback cannot fit even by itself. The ratio test uses the compact maximum
as denominator and is exact at 116/366 = 58/183. -/
theorem zeroCopyFallbackParity (f : Nat) (feasible : f ≤ 364) :
    let n := zeroCopyCapacity f
    isBlockMaximum n f 17856 1304 3020 ∧ isBlockMaximum n f 17856 1304 3004 ∧
    (isBlockMaximum n f 17856 1304 8106 ↔ f ≤ 116) ∧
    (f ≤ 116 ↔ 183 * f ≤ 58 * n) := by
  dsimp only
  have count : f ≤ zeroCopyCapacity f := by unfold zeroCopyCapacity; omega
  simp only [maximumAtCostLimit (fun m => zeroCopyCostLimit m f) count]
  by_cases boundary : f = 116
  · subst f
    unfold sizeFits emissionSize maxBlockSize zeroCopyCapacity
    decide
  unfold sizeFits emissionSize maxBlockSize zeroCopyCapacity
  omega

/-- No later feasible large-fallback block regains the compact maximum. -/
theorem zeroCopyStrictLoss {n f : Nat} (past : 116 < f)
    (fits : blockFits n f 17856 1304 8106) : n < zeroCopyCapacity f := by
  have feasible := (zeroCopyFeasible f).mp ⟨n, fits.1⟩
  have cap := (zeroCopyCostLimit n f).mp fits.1
  apply Nat.lt_of_le_of_ne cap.2
  intro eq
  subst n
  have maximum := (maximumAtCostLimit (sFast := 1304) (sFallback := 8106)
    (fun m => zeroCopyCostLimit m f) cap.1).mpr fits.2
  exact Nat.not_le_of_lt past ((zeroCopyFallbackParity f feasible).2.2.1.mp maximum)

/-- Last parity at exactly (5800/183) percent. At 117 fallbacks the
large version loses two transactions and both compact versions retain 366. -/
theorem zeroCopyBoundaryCapacities :
    zeroCopyCapacity 116 = 366 ∧ 116 * 100 * 183 = 5800 * 366 ∧
    isBlockMaximum 366 116 17856 1304 8106 ∧
    isBlockMaximum 366 116 17856 1304 3020 ∧ isBlockMaximum 366 116 17856 1304 3004 ∧
    zeroCopyCapacity 117 = 366 ∧ isBlockMaximum 364 117 17856 1304 8106 ∧
    isBlockMaximum 366 117 17856 1304 3020 ∧ isBlockMaximum 366 117 17856 1304 3004 := by
  have last := zeroCopyFallbackParity 116 (by decide)
  have next := zeroCopyFallbackParity 117 (by decide)
  refine ⟨by decide, by decide, last.2.2.1.mpr (by decide), last.1, last.2.1,
    by decide, ?_, next.1, next.2.1⟩
  unfold isBlockMaximum blockFits blendedCostFits reserve emissionCost feeBase feePerTx
    maxBlockCost sizeFits emissionSize maxBlockSize
  exact ⟨by decide, fun m fits => by omega⟩

/-! ## Fixed-sum Winternitz profiles at n = 16 bytes

Wave 4 proves the packed coefficient equals the multiplicity in the word
enumeration (wotsCCountExact) and satisfies the digit DP (wotsCCountSucc).
Here Fin w enforces the digit range at every coordinate.
-/

theorem winternitzAntichain {w L : Nat} (_width : 2 ≤ w) (a b : Fin L → Fin w)
    (same : wotsCSum (fun i => (a i).val) = wotsCSum (fun i => (b i).val)) :
    (∀ i, a i ≤ b i) ↔ a = b := by
  constructor
  · intro le
    have eq := wotsCSpernerAntichain _ _ same (fun i => le i)
    exact funext fun i => Fin.ext (congrFun eq i)
  · rintro rfl i
    exact Fin.le_refl _

/-- An exact count, full sample space, strict trial bracket and step count
for every word with the prescribed sum. The trial interpretation assumes
independent uniform draws over all w^L words, including any extra bits. -/
def WinternitzProfile (w L S bits steps count lo hi : Nat) : Prop :=
  w^L = 2^bits ∧ wotsCCount L w S = count ∧ (wotsCSums L w).count S = count ∧
  lo * count < w^L ∧ w^L < hi * count ∧
  ∀ d : Fin L → Fin w, wotsCSum (fun i => (d i).val) = S →
    wotsCSum (fun i => w - 1 - (d i).val) = steps

theorem winternitzProfileOfCount {w L S bits steps count lo hi : Nat}
    (packed : wotsCCount L w S = count)
    (bounds : w^L = 2^bits ∧ lo * count < w^L ∧ w^L < hi * count ∧
      L * (w - 1) - S = steps) : WinternitzProfile w L S bits steps count lo hi := by
  obtain ⟨space, lower, upper, work⟩ := bounds
  refine ⟨space, packed, (wotsCCountExact L w S).symm.trans packed, lower, upper, ?_⟩
  intro d total
  exact (wotsCConstantVerifierSteps (w := w) (fun i => (d i).val)
    (fun i => Nat.le_sub_one_of_lt (d i).isLt) total).trans work

section
set_option exponentiation.threshold 570

theorem winternitz16Sum344 :
    WinternitzProfile 16 32 344 128 136 1380068283921956377946093925910180 246569 246570 :=
  winternitzProfileOfCount (by decide) (by decide)

theorem winternitz16Sum352 :
    WinternitzProfile 16 32 352 128 128 338373970096169670558110016453565 1005639 1005640 :=
  winternitzProfileOfCount (by decide) (by decide)

theorem winternitz8Sum205 :
    WinternitzProfile 8 43 205 129 96 22169393903687611906220091621190388 30698 30699 :=
  winternitzProfileOfCount (by decide) (by decide)

theorem winternitz4Sum128 :
    WinternitzProfile 4 64 128 128 64 23195210617839120199658819909693679 14670 14671 :=
  winternitzProfileOfCount (by decide) (by decide)

theorem winternitz32Sum570 :
    WinternitzProfile 32 26 570 130 236 17779119166364115931774429682973616 76557 76558 :=
  winternitzProfileOfCount (by decide) (by decide)

end
end Slh
