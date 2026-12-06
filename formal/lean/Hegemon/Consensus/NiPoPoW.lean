import Std

/-!
The finite superblock table omits levels above the highest observed one.
The native encoding appends the explicit genesis entry to this table.
Histories below are in most-recent-first order and exclude synthetic genesis.
-/
namespace Hegemon.Consensus.NiPoPoW

/-- Unsigned target division and the usual work inequality agree at equality as well. -/
theorem level_test (hash target μ : Nat) :
    hash ≤ target / 2 ^ μ ↔ hash * 2 ^ μ ≤ target :=
  Nat.le_div_iff_mul_le (Nat.pow_pos (by decide))

theorem qualifies_below {hash target low high : Nat} (levels : low ≤ high)
    (qualified : hash ≤ target / 2 ^ high) : hash ≤ target / 2 ^ low := by
  apply (level_test _ _ _).mpr
  exact Nat.le_trans (Nat.mul_le_mul_left hash (Nat.pow_le_pow_right (by decide) levels))
    ((level_test _ _ _).mp qualified)

theorem suffix_depth (subject k tip : Nat) :
    (k ≤ tip ∧ subject ≤ tip - k) ↔ subject + k ≤ tip := by omega

structure Block (α : Type) where
  id : α
  level : Fin 256

def update (previous : List α) (parent : Block α) : List α :=
  let n := parent.level.val + 1
  List.replicate n parent.id ++ previous.drop n

def frontier : List (Block α) → List α
  | [] => []
  | parent :: rest => update (frontier rest) parent

def latest (genesis : α) (μ : Nat) : List (Block α) → α
  | [] => genesis
  | b :: rest => if μ ≤ b.level.val then b.id else latest genesis μ rest

theorem update_lookup (previous : List α) (b : Block α) (i : Nat) :
    (update previous b)[i]? = if i ≤ b.level.val then some b.id else previous[i]? := by
  by_cases h : i ≤ b.level.val
  · have bound : i < (List.replicate (b.level.val + 1) b.id).length := by simp; omega
    simp [update, List.getElem?_append_left bound, h, Nat.lt_succ_of_le h]
  · have bound : (List.replicate (b.level.val + 1) b.id).length ≤ i := by simp; omega
    simp [update, List.getElem?_append_right bound, List.getElem?_drop, h]
    congr 1
    omega

/-- Every entry names the most recent qualifying ancestor, with an explicit genesis fallback. -/
theorem frontier_refines_history (genesis : α) (μ : Nat) (chain : List (Block α)) :
    ((frontier chain)[μ]?).getD genesis = latest genesis μ chain := by
  induction chain with
  | nil => rfl
  | cons b rest ih =>
    simp only [frontier, latest, update_lookup]
    split <;> simp_all

theorem level_zero_is_parent (b : Block α) (chain : List (Block α)) :
    (frontier (b :: chain))[0]? = some b.id := by simp [frontier, update_lookup]

/-- Identical branch prefixes yield the same table regardless of competing forks. -/
theorem append_refinement (suffix shared : List (Block α)) :
    frontier (suffix ++ shared) = suffix.foldr (fun b prior => update prior b) (frontier shared) := by
  induction suffix with
  | nil => rfl
  | cons b rest ih => simp [frontier, ih]

theorem frontier_bound (chain : List (Block α)) : (frontier chain).length ≤ 256 := by
  induction chain with
  | nil => simp [frontier]
  | cons b rest ih =>
    have := b.level.isLt
    simp [frontier, update, List.length_append, List.length_drop]
    omega

theorem wire_bound (genesis : α) (chain : List (Block α)) :
    (frontier chain ++ [genesis]).length ≤ 257 := by
  have := frontier_bound chain
  simp
  omega

end Hegemon.Consensus.NiPoPoW
