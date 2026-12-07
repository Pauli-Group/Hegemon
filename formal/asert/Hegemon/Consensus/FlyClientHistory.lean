import Std

namespace Hegemon.Consensus.FlyClient.History

inductive Tree where
  | leaf (work : Nat)
  | branch (left right : Tree)

def Tree.weights : Tree → List Nat
  | .leaf w => [w]
  | .branch l r => l.weights ++ r.weights

def Tree.work : Tree → Nat
  | .leaf w => w
  | .branch l r => l.work + r.work

theorem work_sum (t : Tree) : t.work = t.weights.sum := by
  induction t with
  | leaf => simp [Tree.weights, Tree.work]
  | branch l r hl hr => simp [Tree.weights, Tree.work, hl, hr]

/-- Splits an ordered history around the selected work coordinate. -/
def locate : Tree → Nat → List Nat × Nat × List Nat
  | .leaf w, _ => ([], w, [])
  | .branch l r, q =>
    if q < l.work then
      let (pre,w,post) := locate l q
      (pre,w,post ++ r.weights)
    else
      let (pre,w,post) := locate r (q-l.work)
      (l.weights ++ pre,w,post)

theorem locate_exact (t : Tree) (q : Nat) (bound : q < t.work) :
    let (pre,w,post) := locate t q
    t.weights = pre ++ w :: post ∧ pre.sum ≤ q ∧ q < pre.sum + w := by
  induction t generalizing q with
  | leaf w => simpa [locate,Tree.work,Tree.weights] using bound
  | branch l r hl hr =>
    unfold Tree.work at bound
    simp only [locate, Tree.weights]
    split
    · rename_i left
      generalize h : locate l q = selection
      obtain ⟨pre,w,post⟩ := selection
      have ih := hl q left
      rw [h] at ih
      obtain ⟨shape,lo,hi⟩ := ih
      exact ⟨by simp [shape],lo,hi⟩
    · rename_i right
      generalize h : locate r (q-l.work) = selection
      obtain ⟨pre,w,post⟩ := selection
      have ih := hr (q-l.work) (by omega)
      rw [h] at ih
      obtain ⟨shape,lo,hi⟩ := ih
      refine ⟨by simp [shape], ?_, ?_⟩ <;>
        simp only [List.sum_append_nat, ← work_sum] <;> omega

/-- Every post-fork suffix is covered by a dyadic work window at most twice
its size. This lemma does not assume uniform distribution of block heights. -/
theorem dyadic_cover (s : Nat) (pos : 0 < s) :
    ∃ j, s ≤ 2^j ∧ 2^j ≤ 2*s := by
  refine ⟨s.log2 + 1, ?_⟩
  constructor
  · exact Nat.le_of_lt ((Nat.log2_lt (by omega)).mp (by omega))
  · rw [Nat.pow_succ]
    have := Nat.log2_self_le (Nat.ne_of_gt pos)
    omega

/-- Conditional finite counting bound. If at least half the divergent
suffix work would be rejected, a covering window of width ≤ 2*s detects at
least one quarter of its coordinates. Good^draws counts independent ordered
transcripts exactly. The premise on rejected work needs a separate reduction. -/
theorem window_bad_mass (s width bad : Nat) (covers : s ≤ width)
    (fits : width ≤ 2*s) (honestGap : s ≤ 2*bad) (subset : bad ≤ s) :
    4*(width-bad) ≤ 3*width := by omega

theorem transcript_count (good width draws : Nat) (mass : 4*good ≤ 3*width) :
    4^draws * good^draws ≤ 3^draws * width^draws := by
  simpa only [Nat.mul_pow] using Nat.pow_le_pow_left mass draws

set_option exponentiation.threshold 2048 in
theorem independent_window_error (good width : Nat) (mass : 4*good ≤ 3*width) :
    2^256 * good^1024 ≤ width^1024 := by
  have c : 2^256 * 3^1024 ≤ 4^1024 := by decide
  have h := Nat.mul_le_mul_left (2^256) (transcript_count good width 1024 mass)
  have bound := Nat.le_trans h (by
    rw [← Nat.mul_assoc]
    exact Nat.mul_le_mul_right _ c)
  rw [← Nat.mul_assoc, Nat.mul_comm (2^256) (4^1024), Nat.mul_assoc] at bound
  exact Nat.le_of_mul_le_mul_left bound (by decide : 0 < 4^1024)

end Hegemon.Consensus.FlyClient.History
