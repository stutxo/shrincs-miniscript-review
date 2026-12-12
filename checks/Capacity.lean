import Std

/- Each column in a row is one distinct, independent signer. A row spends
   exactly k slots, at most one per column, and never overdraws.
   We model fresh independent rounds with no extra constraints. -/
namespace Capacity

inductive Row : Nat → List Nat → List Nat → Prop
  | nil : Row 0 [] []
  | skip {k c cs ds} : Row k cs ds → Row k (c :: cs) (c :: ds)
  | take {k c cs ds} : Row k cs ds → Row (k+1) ((c+1) :: cs) (c :: ds)

inductive Plan (k : Nat) : Nat → List Nat → Prop
  | nil {cs} : Plan k 0 cs
  | cons {r cs ds} : Row k cs ds → Plan k r ds → Plan k (r+1) cs

def total (r : Nat) : List Nat → Nat
  | [] => 0
  | c :: cs => min c r + total r cs

def active : List Nat → Nat
  | [] => 0
  | c :: cs => (if 0 < c then 1 else 0) + active cs

def full (r : Nat) : List Nat → Nat
  | [] => 0
  | c :: cs => (if r < c then 1 else 0) + full r cs

theorem counts (r : Nat) (cs : List Nat) :
    total (r+1) cs = total r cs + full r cs ∧
    r * full r cs ≤ total r cs ∧ full r cs ≤ active cs ∧
    total (r+1) cs ≤ (r+1) * active cs ∧ active cs ≤ total (r+1) cs := by
  induction cs with
  | nil => simp [full, active, total]
  | cons c cs ih =>
    simp only [total, full, active, Nat.mul_add]
    split <;> split <;> simp only [Nat.mul_zero, Nat.mul_one] <;> omega

theorem unused (cs : List Nat) : Row 0 cs cs := by
  induction cs with
  | nil => exact .nil
  | cons _ _ ih => exact .skip ih

/- A round can first use signers with more than r slots. Any further
   choices have an equal effect on the total capped at r. -/
theorem choose (r k : Nat) (cs : List Nat) (h : k ≤ active cs) :
    ∃ ds, Row k cs ds ∧
      min (total (r+1) cs - k) (total r cs) ≤ total r ds := by
  induction cs generalizing k with
  | nil =>
    simp only [active] at h
    obtain rfl : k = 0 := by omega
    exact ⟨[], .nil, Nat.min_le_right _ _⟩
  | cons c cs ih =>
    have metrics := counts r cs
    cases k with
    | zero => exact ⟨_, unused _, Nat.min_le_right _ _⟩
    | succ k =>
      simp only [active] at h
      by_cases prefer : r < c ∨ active cs ≤ k
      · have hc : 0 < c := by split at h <;> omega
        obtain ⟨d, rfl⟩ := Nat.exists_eq_succ_of_ne_zero (by omega : c ≠ 0)
        obtain ⟨ds, step, bound⟩ := ih k (by split at h <;> omega)
        refine ⟨d :: ds, .take step, ?_⟩
        simp only [total]
        omega
      · obtain ⟨ds, step, bound⟩ := ih (k+1) (by omega)
        refine ⟨c :: ds, .skip step, ?_⟩
        simp only [total]
        omega

theorem upper {k : Nat} {cs ds : List Nat} (r : Nat) (step : Row k cs ds) :
    total r ds + k ≤ total (r+1) cs := by
  induction step with
  | nil => simp [total]
  | skip ih => simp only [total]; omega
  | take ih => simp only [total]; omega

theorem necessary {k r : Nat} {cs : List Nat} (plan : Plan k r cs) :
    r * k ≤ total r cs := by
  induction plan with
  | nil => simp
  | @cons r cs ds step _ ih =>
    rw [Nat.succ_mul]
    exact Nat.le_trans (Nat.add_le_add_right ih _) (upper r step)

theorem sufficient {k r : Nat} {cs : List Nat} (h : r * k ≤ total r cs) :
    Plan k r cs := by
  induction r generalizing cs with
  | zero => exact .nil
  | succ r ih =>
    have metrics := counts r cs
    have act : k ≤ active cs := by
      by_cases hk : k ≤ active cs
      · exact hk
      · have := Nat.mul_lt_mul_of_pos_left (by omega : active cs < k) (by omega : 0 < r+1)
        omega
    have room : r * k ≤ total r cs := by
      by_cases hf : k ≤ full r cs
      · exact Nat.le_trans (Nat.mul_le_mul_left r hf) metrics.2.1
      · rw [Nat.succ_mul] at h
        omega
    obtain ⟨ds, step, bound⟩ := choose r k cs act
    rw [Nat.succ_mul] at h
    exact .cons step (ih (cs := ds) (by omega))

theorem exact_capacity (k r : Nat) (cs : List Nat) :
    Plan k r cs ↔ r * k ≤ total r cs := ⟨necessary, sufficient⟩

#print axioms exact_capacity

/- Each pair holds F and L capacities for one owner. Allocate at most
   b extra L slots before planning. For each owner place their F slots
   first, then their allocated L slots. Each vote consumes the next slot.
   This is a horizon-wide budget. Per-round caps are a different problem. -/
inductive Allocate : List (Nat × Nat) → Nat → List Nat → Prop
  | nil : Allocate [] 0 []
  | cons {f l d fees cs slots} : d ≤ l → Allocate cs fees slots →
      Allocate ((f,l) :: cs) (d + fees) ((f+d) :: slots)

def onlyF (cs : List (Nat × Nat)) := cs.map Prod.fst
def both (cs : List (Nat × Nat)) := cs.map (fun p => p.1 + p.2)

theorem mono_total (r : Nat) (cs : List (Nat × Nat)) :
    total r (onlyF cs) ≤ total r (both cs) := by
  induction cs with
  | nil => simp [onlyF, both]
  | cons y ys step =>
    simp only [onlyF, both, List.map_cons, total] at *
    omega

theorem allocation_upper {cs fees slots} (r : Nat) (a : Allocate cs fees slots) :
    total r slots ≤ total r (both cs) ∧ total r slots ≤ total r (onlyF cs) + fees := by
  induction a with
  | nil => simp [onlyF, both, total]
  | cons _ _ ih =>
    simp only [onlyF, both, List.map_cons, total] at *
    omega

theorem allocate (r b : Nat) (cs : List (Nat × Nat)) :
    ∃ fees slots, Allocate cs fees slots ∧ fees ≤ b ∧
      total r slots = min (total r (both cs)) (total r (onlyF cs) + b) := by
  induction cs generalizing b with
  | nil => exact ⟨0, [], .nil, Nat.zero_le _, by simp [both, onlyF, total]⟩
  | cons x cs ih =>
    obtain ⟨f, l⟩ := x
    let d := min b (min (f+l) r - min f r)
    obtain ⟨fees, slots, a, h, eq⟩ := ih (b-d)
    refine ⟨d + fees, (f+d) :: slots, .cons (by dsimp [d]; omega) a, ?_, ?_⟩
    · dsimp [d] at *
      omega
    · have mono := mono_total r cs
      simp only [onlyF, both, List.map_cons, total, d] at *
      omega

def Mixed (k r b : Nat) (cs : List (Nat × Nat)) : Prop :=
  ∃ fees slots, Allocate cs fees slots ∧ fees ≤ b ∧ Plan k r slots

theorem exact_mixed (k r b : Nat) (cs : List (Nat × Nat)) :
    Mixed k r b cs ↔ r*k ≤ total r (both cs) ∧
        r*k - total r (onlyF cs) ≤ b := by
  constructor
  · rintro ⟨fees, slots, a, h, plan⟩
    have := allocation_upper r a
    have := necessary plan
    omega
  · intro ok
    obtain ⟨fees, slots, a, h, eq⟩ := allocate r b cs
    exact ⟨_, _, a, h, sufficient (by omega)⟩

#print axioms exact_mixed
end Capacity
