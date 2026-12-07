import Hegemon.Consensus.Asert

/-!
Native ASERT interval feasibility for FlyClient. Times below are in whole
seconds relative to genesis. The deployed ASERT model takes milliseconds.
These results concern difficulty and work, independent of a hash oracle.
-/
namespace Hegemon.Consensus.FlyClient

open Asert

def atParent (origin referenceTime bits height second : Nat) : Input :=
  ⟨origin, referenceTime, bits, height, second * 1000, 60000, 3600000⟩

/-- Exact for the integer implementation model, including invalid compact
targets, cubic approximation, compact rounding, both clamps and tdiv. -/
theorem run_bits (origin referenceTime bits height second skip : Nat)
    (hOrigin : 0 < origin) (hHeight : origin ≤ height)
    (hEnd : height + skip < maxU64) :
    nextBits (atParent origin referenceTime bits (height+skip) (second+60*skip)) =
    nextBits (atParent origin referenceTime bits height second) := by
  have h0 : origin ≠ 0 := by omega
  have h1 : ¬ height < origin := by omega
  have h2 : ¬ height + skip < origin := by omega
  have h3 : height ≠ maxU64 := by omega
  have h4 : height + skip ≠ maxU64 := by omega
  have hd : height + skip - origin = height - origin + skip := by omega
  simp only [nextBits, atParent, h0,h1,h2,h3,h4,hd, Nat.reduceEqDiff,
    or_self, ↓reduceIte]
  split <;> rename_i h
  · rfl
  · have eqDev :
        Int.ofNat ((second + 60 * skip) * 1000) - Int.ofNat referenceTime -
            Int.ofNat (60000 * (height-origin + skip + 1)) =
        Int.ofNat (second * 1000) - Int.ofNat referenceTime -
            Int.ofNat (60000 * (height-origin + 1)) := by
          simp only [Int.ofNat_eq_natCast, Int.natCast_mul, Int.natCast_add]
          omega
    have fits (n : Nat) (bound : n ≤ maxU64) : inI128 (Int.ofNat (60000*n)) = true := by
      simp only [inI128, decide_eq_true_eq, minI128, maxI128, Int.ofNat_eq_natCast, Int.natCast_mul]
      unfold maxU64 at bound
      omega
    rw [eqDev, fits _ (by omega), fits _ (by omega)]

/-- Count work using the expanded *canonical compact* target. -/
def nativeWork (bits : Nat) : Option Nat := do
  let target ← compactTarget bits
  return 2^256 / (target + 1)

def workAt (origin referenceTime bits height second : Nat) : Option Nat := do
  let nbits ← (nextBits (atParent origin referenceTime bits height second)).toOption
  nativeWork nbits

/-- Replaying every target in a run gives the same exact integer work as
one target evaluation and multiplication by the run length. -/
theorem run_exact_work (origin referenceTime bits height second count work : Nat)
    (hOrigin : 0 < origin) (hHeight : origin ≤ height)
    (hEnd : height + count ≤ maxU64)
    (hWork : workAt origin referenceTime bits height second = some work) :
    (List.range count).mapM (fun i =>
      workAt origin referenceTime bits (height+i) (second+60*i)) =
        some (List.replicate count work) := by
  induction count with
  | zero => rfl
  | succ n ih =>
    rw [List.range_succ, List.mapM_append, ih (by omega)]
    have hi : workAt origin referenceTime bits (height+n) (second+60*n) = some work := by
      unfold workAt
      rw [run_bits _ _ _ _ _ _ hOrigin hHeight (by omega)]
      exact hWork
    simp [hi, List.replicate_succ']

theorem run_sum (count work : Nat) :
    (List.replicate count work).sum = count * work := by
  induction count with
  | zero => simp
  | succ n ih => simp [List.replicate_succ, ih, Nat.succ_mul, Nat.add_comm]

def childBits (parentHeight parentSecond : Nat) : Option Nat :=
  (nextBits ⟨1, 0, 0x1e10c6f7, parentHeight, parentSecond * 1000, 60000, 3600000⟩).toOption

/-- Four leaves at heights 4 through 7. Their parent at H3 is at second 180,
H4 is at 240, H7 is at 244. Only H5 and H6 can vary. The tuple contains
first, last and next difficulty and exact interval work. -/
def fourLeaves (t5 t6 : Nat) : Option (Nat × Nat × Nat × Nat) := do
  let first ← childBits 3 180
  let b5 ← childBits 4 240
  let b6 ← childBits 5 t5
  let last ← childBits 6 t6
  let next ← childBits 7 244
  let w4 ← nativeWork first
  let w5 ← nativeWork b5
  let w6 ← nativeWork b6
  let w7 ← nativeWork last
  return (first, last, next, w4 + w5 + w6 + w7)

def endpoints (work : Nat) := do
  let next ← childBits 7 244
  return (0x1e10c6f7, 0x1e10678b, next, work)

theorem same_boundaries_two_sums :
    fourLeaves 241 243 = endpoints 4034119 ∧
    fourLeaves 242 243 = endpoints 4033916 := by decide

/-- Even the exact attainable minimum and maximum, both boundary targets,
the next target, height range and times do not decide realizability.
Enumerating these three cases covers *every* canonically rounded timestamp
schedule between the fixed endpoints, independent of proof of work. -/
theorem interior_work_gap (t5 t6 : Nat)
    (h4 : 240 < t5) (h5 : t5 < t6) (h6 : t6 < 244) :
    fourLeaves t5 t6 ≠ endpoints 4034118 := by
  have cases : (t5 = 241 ∧ t6 = 242) ∨ (t5 = 241 ∧ t6 = 243) ∨
      (t5 = 242 ∧ t6 = 243) := by omega
  rcases cases with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;> decide

theorem endpoint_range_is_insufficient :
    (4033916 < 4034118 ∧ 4034118 < 4034119) ∧
    fourLeaves 241 243 = endpoints 4034119 ∧
    fourLeaves 242 243 = endpoints 4033916 ∧
    ¬ ∃ t5 t6, 240 < t5 ∧ t5 < t6 ∧ t6 < 244 ∧
      fourLeaves t5 t6 = endpoints 4034118 := by
  refine ⟨by decide, same_boundaries_two_sums.1, same_boundaries_two_sums.2, ?_⟩
  rintro ⟨t5,t6,h4,h5,h6,hw⟩
  exact interior_work_gap t5 t6 h4 h5 h6 hw

end Hegemon.Consensus.FlyClient
