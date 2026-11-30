/-!
  O12 (striped versions) and O20 (changelog positions).

  A tenant's version is the sum of its stripes. A transaction that changes tuples bumps the stripe
  of its connection and holds that row's lock until it commits, so the commits of one stripe are
  totally ordered and their changelog sequences grow in that order. A snapshot sees a prefix of the
  commit history, and a later snapshot sees a longer one.
-/

namespace Warded.Stripes

/-- A committed transaction that changed tuples. -/
structure Commit (α : Type) where
  stripe : Nat
  sequence : Nat
  change : α

variable {α : Type}

def total : Nat → (Nat → Nat) → Nat
  | 0, _ => 0
  | n + 1, f => total n f + f n

def stripeVersion (h : List (Commit α)) (i : Nat) : Nat :=
  h.countP (fun c => c.stripe == i)

/-- The version a snapshot that sees history `h` reads: the sum over `n` stripes. -/
def version (n : Nat) (h : List (Commit α)) : Nat := total n (stripeVersion h)

def InStripes (n : Nat) (h : List (Commit α)) : Prop := ∀ c ∈ h, c.stripe < n

theorem total_congr (n : Nat) {f g : Nat → Nat} (h : ∀ i, f i = g i) : total n f = total n g := by
  induction n with
  | zero => rfl
  | succ n ih => simp only [total, ih, h n]

theorem total_mono (n : Nat) {f g : Nat → Nat} (h : ∀ i, f i ≤ g i) : total n f ≤ total n g := by
  induction n with
  | zero => exact Nat.le_refl _
  | succ n ih => exact Nat.add_le_add ih (h n)

theorem total_indicator (n k : Nat) (f : Nat → Nat) :
    total n (fun i => f i + if k = i then 1 else 0) = total n f + if k < n then 1 else 0 := by
  induction n with
  | zero => simp [total]
  | succ n ih =>
    simp only [total, ih]
    by_cases h1 : k < n
    · simp only [h1, show k ≠ n by omega, show k < n + 1 by omega, ite_true, ite_false]
      omega
    · by_cases h2 : k = n
      · simp only [h2, Nat.lt_succ_self, ite_true]
        subst h2
        simp
        omega
      · simp only [h1, h2, show ¬ k < n + 1 by omega, ite_false]
        omega

theorem version_cons (n : Nat) (c : Commit α) (h : List (Commit α)) (hc : c.stripe < n) :
    version n (c :: h) = version n h + 1 := by
  unfold version
  have hStep : ∀ i, stripeVersion (c :: h) i = stripeVersion h i + if c.stripe = i then 1 else 0 := by
    intro i
    simp only [stripeVersion, List.countP_cons, beq_iff_eq]
  rw [total_congr n hStep, total_indicator]
  simp [hc]

/-- The sum counts the commits, so it is the single version O12 reasons about. -/
theorem version_eq_length (n : Nat) (h : List (Commit α)) (hs : InStripes n h) :
    version n h = h.length := by
  induction h with
  | nil =>
    have : ∀ n, total n (stripeVersion ([] : List (Commit α))) = 0 := by
      intro n
      induction n with
      | zero => rfl
      | succ n ih => simp [total, ih, stripeVersion]
    exact this n
  | cons c rest ih =>
    rw [version_cons n c rest (hs c (List.mem_cons_self ..)),
      ih (fun d hd => hs d (List.mem_cons_of_mem _ hd)), List.length_cons]

/-- O12: two snapshots with the same version saw the same commits, and so the same tuples. -/
theorem striped_equal_version_same_history (n : Nat) (h1 h2 : List (Commit α))
    (hs : InStripes n h2) (hPrefix : h1 <+: h2) (hVersion : version n h1 = version n h2) :
    h1 = h2 := by
  have hs1 : InStripes n h1 := fun c hc => hs c (hPrefix.subset hc)
  rw [version_eq_length n h1 hs1, version_eq_length n h2 hs] at hVersion
  exact hPrefix.eq_of_length hVersion

/-- O12: each commit that changes tuples moves the version by exactly one. -/
theorem striped_commit_adds_one (n : Nat) (h : List (Commit α)) (c : Commit α)
    (hs : InStripes n (h ++ [c])) : version n (h ++ [c]) = version n h + 1 := by
  rw [version_eq_length n _ hs,
    version_eq_length n h (fun d hd => hs d (List.mem_append_left _ hd))]
  simp

theorem stripeVersion_mono {h1 h2 : List (Commit α)} (hPrefix : h1 <+: h2) (i : Nat) :
    stripeVersion h1 i ≤ stripeVersion h2 i :=
  hPrefix.sublist.countP_le

/-- The token of a write adds its own stripe after the bump to the other stripes as its statement
    saw them. Every snapshot that includes the write reads at least that version. -/
theorem striped_token_covered (n own : Nat) (view committed later : List (Commit α))
    (hView : view <+: committed) (hLater : committed <+: later) :
    total n (fun i => if i = own then stripeVersion committed i else stripeVersion view i) ≤
      version n later := by
  refine total_mono n (fun i => ?_)
  split
  · exact stripeVersion_mono hLater i
  · exact Nat.le_trans (stripeVersion_mono hView i) (stripeVersion_mono hLater i)

/-! ## O20: a per-stripe changelog position never skips a row -/

/-- Within a stripe, sequence order is commit order. Nothing is assumed across stripes. -/
def Ordered (h : List (Commit α)) : Prop :=
  h.Pairwise (fun a b => a.stripe = b.stripe → a.sequence < b.sequence)

/-- Each position is the start or the sequence of a delivered row of that stripe. -/
def Positions (cursor : Nat → Nat) (delivered : List (Commit α)) : Prop :=
  ∀ s, cursor s = 0 ∨ ∃ d ∈ delivered, d.stripe = s ∧ cursor s = d.sequence

/-- O20: a row that commits after the reader's snapshot is still ahead of the reader's position. -/
theorem late_commit_not_skipped (seen later : List (Commit α)) (cursor : Nat → Nat)
    (delivered : List (Commit α)) (hOrdered : Ordered (seen ++ later))
    (hDelivered : ∀ d ∈ delivered, d ∈ seen) (hPositions : Positions cursor delivered)
    (c : Commit α) (hc : c ∈ later) (hPos : 0 < c.sequence) :
    cursor c.stripe < c.sequence := by
  rcases hPositions c.stripe with h0 | ⟨d, hd, hStripe, hSeq⟩
  · omega
  · rw [hSeq]
    exact (List.pairwise_append.1 hOrdered).2.2 d (hDelivered d hd) c hc hStripe

/-- O20: a visible row that did not fit in the page, which takes the smallest sequences first, is
    still ahead of the position after the page. -/
theorem unread_row_not_skipped (cursor : Nat → Nat) (page : List (Commit α))
    (hPositions : Positions cursor page) (c : Commit α)
    (hSmallest : ∀ d ∈ page, d.sequence < c.sequence) (hPos : 0 < c.sequence) :
    cursor c.stripe < c.sequence := by
  rcases hPositions c.stripe with h0 | ⟨d, hd, _, hSeq⟩
  · omega
  · rw [hSeq]
    exact hSmallest d hd

/-- A single position for the whole tenant does skip: stripe 2 commits sequence 2 and is read, then
    stripe 1 commits sequence 1. -/
theorem single_position_skips :
    ∃ (seen later : List (Commit Unit)), Ordered (seen ++ later) ∧
      ∃ d ∈ seen, ∃ c ∈ later, c.sequence ≤ d.sequence := by
  refine ⟨[⟨2, 2, ()⟩], [⟨1, 1, ()⟩], ?_, ⟨2, 2, ()⟩, by simp, ⟨1, 1, ()⟩, by simp, by simp⟩
  simp [Ordered]

end Warded.Stripes
