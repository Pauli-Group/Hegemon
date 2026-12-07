import Hegemon.Consensus.FlyClientHistory

/-! Accounting for a fixed commitment in the binding-hash abstraction.
A missing opening supplies a claimed weight and passes no coordinates.
A mined leaf has passed its native PoW, target, cumulative work and prefix
checks. A branch may claim an arbitrary sum. This model places an upper
bound on the passing mass even in trees containing unopened subtrees.
It does not identify a fake history with a legal ASERT fork.
-/
namespace Hegemon.Consensus.FlyClient.Accounting
open Hegemon.Consensus.FlyClient.History

set_option exponentiation.threshold 2048

inductive Claim where
  | unavailable (claimed : Nat)
  | mined (nativeWork : Nat)
  | branch (claimed : Nat) (left right : Claim)

def Claim.weight : Claim → Nat
  | .unavailable n | .mined n | .branch n _ _ => n

def Claim.paid : Claim → Nat
  | .unavailable _ => 0
  | .mined n => n
  | .branch _ l r => l.paid + r.paid

def Claim.pass (t : Claim) (q : Nat) : Bool :=
  match t with
  | .unavailable _ => false
  | .mined w => decide (q < w)
  | .branch w l r =>
    if w != l.weight + r.weight then false
    else if q < l.weight then l.pass q else r.pass (q-l.weight)

def Claim.mass (t : Claim) : Nat := ((List.range t.weight).filter t.pass).length

/-- Summing the accepted coordinates counts a mined leaf at most once per
unit of native work. Child weights are checked on every opened path. -/
theorem passing_mass_le_paid (t : Claim) : t.mass ≤ t.paid := by
  induction t with
  | unavailable n => simp [Claim.mass,Claim.paid,Claim.pass]
  | mined n =>
    simpa [Claim.mass,Claim.weight,Claim.paid] using
      List.length_filter_le (Claim.pass (.mined n)) (List.range n)
  | branch w l r hl hr =>
    by_cases eq : w = l.weight + r.weight
    · subst w
      have left : ((List.range l.weight).filter
          (Claim.pass (.branch (l.weight+r.weight) l r))) =
          (List.range l.weight).filter l.pass := by
        apply List.filter_congr
        intro q hq
        have small : q < l.weight := List.mem_range.mp hq
        simp [Claim.pass,small]
      have right : (((List.range r.weight).map (l.weight + ·)).filter
          (Claim.pass (.branch (l.weight+r.weight) l r))).length =
          ((List.range r.weight).filter r.pass).length := by
        rw [List.filter_map]
        have never (x : Nat) : ¬ l.weight + x < l.weight := by omega
        simp [Function.comp_def,Claim.pass,never]
      change ((List.range (l.weight+r.weight)).filter (Claim.pass (.branch (l.weight+r.weight) l r))).length ≤ l.paid + r.paid
      rw [List.range_add, List.filter_append, List.length_append]
      rw [left,right]
      exact Nat.add_le_add hl hr
    · change ((List.range w).filter (Claim.pass (.branch w l r))).length ≤ l.paid + r.paid
      have none (xs : List Nat) : xs.filter (fun _ => false) = [] := by
        induction xs <;> simp_all
      simp [Claim.pass, eq, none]

/-- A post-divergence budget on all distinct paid openings, even those in
unreachable histories, is sufficient for a fixed candidate. A bound on
valid competing chains alone does not imply this stronger premise. -/
theorem fixed_candidate_bound (tail : Claim) (honest width : Nat)
    (competitive : honest ≤ tail.weight) (budget : 2*tail.paid ≤ honest)
    (covers : tail.weight ≤ width) (fits : width ≤ 2*tail.weight) :
    2^256 * (width - (tail.weight-tail.mass))^1024 ≤ width^1024 := by
  have paid := passing_mass_le_paid tail
  apply independent_window_error
  apply window_bad_mass tail.weight width (tail.weight-tail.mass) covers fits <;> omega

/-- Union counting for at most 2^128 attempted transcripts of equal sample
space size. Independence among candidates is unnecessary for a union bound.
A random-oracle reduction must justify each transcript's bound when the
candidate is chosen adaptively, including by a quantum prover. -/
theorem attempts_bound (attempts bad outcomes : Nat)
    (tries : attempts ≤ 2^128) (each : 2^256 * bad ≤ outcomes) :
    2^128 * (attempts * bad) ≤ outcomes := by
  have c : 2^128 * 2^128 = (2^256 : Nat) := by decide
  rw [← Nat.mul_assoc]
  calc
    _ ≤ (2^128 * 2^128) * bad := Nat.mul_le_mul_right _ (Nat.mul_le_mul_left _ tries)
    _ ≤ outcomes := by rwa [c]

end Hegemon.Consensus.FlyClient.Accounting
