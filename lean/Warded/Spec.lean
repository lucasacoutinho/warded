import Warded.Types

namespace Warded.Spec

open Warded

/-- Whether tuple `t` matches query `(u, o, r)` as a direct or wildcard tuple under `relDef`. -/
def DirectTupleMatches (relDef : RelationDef) (u : UserRef) (o : ObjectRef) (r : String) (t : Tuple) : Prop :=
  t.object = o ∧ t.relation = r ∧
  allowsDirectUser relDef.directRestrictions t.user t.conditionName = true ∧
  (t.user = u ∨ ∃ ut uid, u = .direct ⟨ut, uid⟩ ∧ t.user = .wildcard ut)

/-- A matching direct/wildcard tuple exists in `ts` and its condition is satisfied. -/
def DirectMatch (relDef : RelationDef) (ts : List Tuple) (ce : CondEval)
    (u : UserRef) (o : ObjectRef) (r : String) : Prop :=
  ∃ t ∈ ts, DirectTupleMatches relDef u o r t ∧ evalTupleCond ce t = .satisfied

/-- Every matching direct/wildcard tuple in `ts` has an unsatisfied condition (none satisfied, none erroring). -/
def DirectRefuted (relDef : RelationDef) (ts : List Tuple) (ce : CondEval)
    (u : UserRef) (o : ObjectRef) (r : String) : Prop :=
  ∀ t ∈ ts, DirectTupleMatches relDef u o r t → evalTupleCond ce t = .unsatisfied

/-- Concrete userset indirection tuple `t ∈ ts` permitted by `relDef`. -/
def ValidUsersetTuple (relDef : RelationDef) (ts : List Tuple)
    (o : ObjectRef) (r : String) (t : Tuple) (o' : ObjectRef) (r' : String) : Prop :=
  t ∈ ts ∧ t.object = o ∧ t.relation = r ∧ t.user = .userset o' r' ∧
  allowsDirectUser relDef.directRestrictions (.userset o' r') t.conditionName = true

/-- Concrete TTU target tuple `t ∈ ts` permitted by `m` where `o'` defines `computedRel`. -/
def ValidTtuEdge (m : AuthModel) (ts : List Tuple)
    (o : ObjectRef) (tupleset computedRel : String) (t : Tuple) (o' : ObjectRef) : Prop :=
  t ∈ ts ∧ t.object = o ∧ t.relation = tupleset ∧ t.user = .direct o' ∧
  isValidTtuTarget m o tupleset (.direct o') t.conditionName = some o' ∧
  (m.findRelation o'.typeName computedRel).isSome = true

inductive Polarity where
  | allow
  | deny
  deriving Repr, DecidableEq

def Polarity.flip : Polarity → Polarity
  | .allow => .deny
  | .deny => .allow

inductive Judgment where
  | node (o : ObjectRef) (r : String)
  | expr (o : ObjectRef) (r : String) (relDef : RelationDef) (e : UsersetExpr)

/-- Independent well-founded inductive authorization & refutation semantics with conditional tuples.
    Completely independent of fuel, visited sets, and traversal order.
    Neither cycles nor condition errors can produce a finite derivation of either polarity. -/
inductive Derives (m : AuthModel) (ts : List Tuple) (ce : CondEval) (u : UserRef) :
    Polarity → Judgment → Prop where
  | reflexive (o : ObjectRef) (r : String) (relDef : RelationDef) :
      m.findRelation o.typeName r = some relDef →
      u = .userset o r →
      Derives m ts ce u .allow (.node o r)
  | allowNode (o : ObjectRef) (r : String) (relDef : RelationDef) :
      m.findRelation o.typeName r = some relDef →
      Derives m ts ce u .allow (.expr o r relDef relDef.rewrite) →
      Derives m ts ce u .allow (.node o r)
  | denyMissing (o : ObjectRef) (r : String) :
      m.findRelation o.typeName r = none →
      Derives m ts ce u .deny (.node o r)
  | denyNode (o : ObjectRef) (r : String) (relDef : RelationDef) :
      u ≠ .userset o r →
      m.findRelation o.typeName r = some relDef →
      Derives m ts ce u .deny (.expr o r relDef relDef.rewrite) →
      Derives m ts ce u .deny (.node o r)
  | allowDirect (o : ObjectRef) (r : String) (relDef : RelationDef) :
      DirectMatch relDef ts ce u o r →
      Derives m ts ce u .allow (.expr o r relDef .this)
  | allowUserset (o : ObjectRef) (r : String) (relDef : RelationDef)
      (t : Tuple) (o' : ObjectRef) (r' : String) :
      ValidUsersetTuple relDef ts o r t o' r' →
      evalTupleCond ce t = .satisfied →
      Derives m ts ce u .allow (.node o' r') →
      Derives m ts ce u .allow (.expr o r relDef .this)
  | denyThis (o : ObjectRef) (r : String) (relDef : RelationDef) :
      DirectRefuted relDef ts ce u o r →
      (∀ t o' r', ValidUsersetTuple relDef ts o r t o' r' →
        evalTupleCond ce t ≠ .unsatisfied → Derives m ts ce u .deny (.node o' r')) →
      Derives m ts ce u .deny (.expr o r relDef .this)
  | computed (p : Polarity) (o : ObjectRef) (r : String) (relDef : RelationDef) (targetRel : String) :
      Derives m ts ce u p (.node o targetRel) →
      Derives m ts ce u p (.expr o r relDef (.computed targetRel))
  | allowTtu (o : ObjectRef) (r : String) (relDef : RelationDef)
      (tupleset computedRel : String) (t : Tuple) (o' : ObjectRef) :
      ValidTtuEdge m ts o tupleset computedRel t o' →
      evalTupleCond ce t = .satisfied →
      Derives m ts ce u .allow (.node o' computedRel) →
      Derives m ts ce u .allow (.expr o r relDef (.tupleToUserset tupleset computedRel))
  | denyTtu (o : ObjectRef) (r : String) (relDef : RelationDef)
      (tupleset computedRel : String) :
      (∀ t o', ValidTtuEdge m ts o tupleset computedRel t o' →
        evalTupleCond ce t ≠ .unsatisfied → Derives m ts ce u .deny (.node o' computedRel)) →
      Derives m ts ce u .deny (.expr o r relDef (.tupleToUserset tupleset computedRel))
  | allowUnionLeft (o : ObjectRef) (r : String) (relDef : RelationDef) (e1 e2 : UsersetExpr) :
      Derives m ts ce u .allow (.expr o r relDef e1) →
      Derives m ts ce u .allow (.expr o r relDef (.union e1 e2))
  | allowUnionRight (o : ObjectRef) (r : String) (relDef : RelationDef) (e1 e2 : UsersetExpr) :
      Derives m ts ce u .allow (.expr o r relDef e2) →
      Derives m ts ce u .allow (.expr o r relDef (.union e1 e2))
  | denyUnion (o : ObjectRef) (r : String) (relDef : RelationDef) (e1 e2 : UsersetExpr) :
      Derives m ts ce u .deny (.expr o r relDef e1) →
      Derives m ts ce u .deny (.expr o r relDef e2) →
      Derives m ts ce u .deny (.expr o r relDef (.union e1 e2))
  | allowIntersection (o : ObjectRef) (r : String) (relDef : RelationDef) (e1 e2 : UsersetExpr) :
      Derives m ts ce u .allow (.expr o r relDef e1) →
      Derives m ts ce u .allow (.expr o r relDef e2) →
      Derives m ts ce u .allow (.expr o r relDef (.intersection e1 e2))
  | denyIntersectionLeft (o : ObjectRef) (r : String) (relDef : RelationDef) (e1 e2 : UsersetExpr) :
      Derives m ts ce u .deny (.expr o r relDef e1) →
      Derives m ts ce u .deny (.expr o r relDef (.intersection e1 e2))
  | denyIntersectionRight (o : ObjectRef) (r : String) (relDef : RelationDef) (e1 e2 : UsersetExpr) :
      Derives m ts ce u .deny (.expr o r relDef e2) →
      Derives m ts ce u .deny (.expr o r relDef (.intersection e1 e2))
  | allowExclusion (o : ObjectRef) (r : String) (relDef : RelationDef) (base sub : UsersetExpr) :
      Derives m ts ce u .allow (.expr o r relDef base) →
      Derives m ts ce u .deny (.expr o r relDef sub) →
      Derives m ts ce u .allow (.expr o r relDef (.exclusion base sub))
  | denyExclusionBase (o : ObjectRef) (r : String) (relDef : RelationDef) (base sub : UsersetExpr) :
      Derives m ts ce u .deny (.expr o r relDef base) →
      Derives m ts ce u .deny (.expr o r relDef (.exclusion base sub))
  | denyExclusionSub (o : ObjectRef) (r : String) (relDef : RelationDef) (base sub : UsersetExpr) :
      Derives m ts ce u .allow (.expr o r relDef sub) →
      Derives m ts ce u .deny (.expr o r relDef (.exclusion base sub))

abbrev Allows (m : AuthModel) (ts : List Tuple) (ce : CondEval) (u : UserRef) (o : ObjectRef) (r : String) : Prop :=
  Derives m ts ce u .allow (.node o r)

abbrev Denies (m : AuthModel) (ts : List Tuple) (ce : CondEval) (u : UserRef) (o : ObjectRef) (r : String) : Prop :=
  Derives m ts ce u .deny (.node o r)

abbrev AllowsExpr (m : AuthModel) (ts : List Tuple) (ce : CondEval) (u : UserRef) (o : ObjectRef) (r : String)
    (relDef : RelationDef) (e : UsersetExpr) : Prop :=
  Derives m ts ce u .allow (.expr o r relDef e)

abbrev DeniesExpr (m : AuthModel) (ts : List Tuple) (ce : CondEval) (u : UserRef) (o : ObjectRef) (r : String)
    (relDef : RelationDef) (e : UsersetExpr) : Prop :=
  Derives m ts ce u .deny (.expr o r relDef e)

def ExprPositive : UsersetExpr → Prop
  | .this => True
  | .computed _ => True
  | .tupleToUserset _ _ => True
  | .union e1 e2 => ExprPositive e1 ∧ ExprPositive e2
  | .intersection e1 e2 => ExprPositive e1 ∧ ExprPositive e2
  | .exclusion _ _ => False

def ModelPositive (m : AuthModel) : Prop :=
  ∀ t r relDef, m.findRelation t r = some relDef → ExprPositive relDef.rewrite

def JudgmentPositive : Judgment → Prop
  | .node _ _ => True
  | .expr _ _ _ e => ExprPositive e

/-- O1: Consistency of the independent specification — no judgment is both allowed and denied. -/
theorem derives_disjoint {m : AuthModel} {ts : List Tuple} {ce : CondEval} {u : UserRef}
    {p : Polarity} {j : Judgment}
    (h1 : Derives m ts ce u p j) (h2 : Derives m ts ce u p.flip j) : False := by
  induction h1 with
  | reflexive o r relDef hFind hEq =>
    cases h2 with
    | denyMissing _ _ hNone => rw [hFind] at hNone; cases hNone
    | denyNode _ _ _ hNe _ _ => exact hNe hEq
  | allowNode o r relDef hFind _ ih =>
    cases h2 with
    | denyMissing _ _ hNone => rw [hFind] at hNone; cases hNone
    | denyNode _ _ relDef' _ hFind' hD =>
      rw [hFind] at hFind'; cases hFind'
      exact ih hD
  | denyMissing o r hNone =>
    cases h2 with
    | reflexive _ _ _ hFind _ => rw [hNone] at hFind; cases hFind
    | allowNode _ _ _ hFind _ => rw [hNone] at hFind; cases hFind
  | denyNode o r relDef hNe hFind _ ih =>
    cases h2 with
    | reflexive _ _ _ _ hEq => exact hNe hEq
    | allowNode _ _ relDef' hFind' hA =>
      rw [hFind] at hFind'; cases hFind'
      exact ih hA
  | allowDirect _ _ _ hDM =>
    cases h2 with
    | denyThis _ _ _ hRef _ =>
      rcases hDM with ⟨t, hMem, hMatch, hSat⟩
      have hUnsat := hRef t hMem hMatch
      rw [hSat] at hUnsat
      cases hUnsat
  | allowUserset _ _ _ t o' r' hValid hSat _ ih =>
    cases h2 with
    | denyThis _ _ _ _ hAll =>
      exact ih (hAll t o' r' hValid (by rw [hSat]; decide))
  | denyThis _ _ _ hRef _ ih =>
    cases h2 with
    | allowDirect _ _ _ hDM =>
      rcases hDM with ⟨t, hMem, hMatch, hSat⟩
      have hUnsat := hRef t hMem hMatch
      rw [hSat] at hUnsat
      cases hUnsat
    | allowUserset _ _ _ t o' r' hValid hSat hSub =>
      exact ih t o' r' hValid (by rw [hSat]; decide) hSub
  | computed p o r relDef targetRel _ ih =>
    cases p <;> cases h2 with
    | computed _ _ _ _ _ hOpp => exact ih hOpp
  | allowTtu _ _ _ tupleset computedRel t o' hEdge hSat _ ih =>
    cases h2 with
    | denyTtu _ _ _ _ _ hAll =>
      exact ih (hAll t o' hEdge (by rw [hSat]; decide))
  | denyTtu _ _ _ tupleset computedRel _ ih =>
    cases h2 with
    | allowTtu _ _ _ _ _ t o' hEdge hSat hSub =>
      exact ih t o' hEdge (by rw [hSat]; decide) hSub
  | allowUnionLeft _ _ _ _ _ _ ih =>
    cases h2 with
    | denyUnion _ _ _ _ _ hD1 _ => exact ih hD1
  | allowUnionRight _ _ _ _ _ _ ih =>
    cases h2 with
    | denyUnion _ _ _ _ _ _ hD2 => exact ih hD2
  | denyUnion _ _ _ _ _ _ _ ih1 ih2 =>
    cases h2 with
    | allowUnionLeft _ _ _ _ _ h1 => exact ih1 h1
    | allowUnionRight _ _ _ _ _ h2' => exact ih2 h2'
  | allowIntersection _ _ _ _ _ _ _ ih1 ih2 =>
    cases h2 with
    | denyIntersectionLeft _ _ _ _ _ hD1 => exact ih1 hD1
    | denyIntersectionRight _ _ _ _ _ hD2 => exact ih2 hD2
  | denyIntersectionLeft _ _ _ _ _ _ ih =>
    cases h2 with
    | allowIntersection _ _ _ _ _ h1 _ => exact ih h1
  | denyIntersectionRight _ _ _ _ _ _ ih =>
    cases h2 with
    | allowIntersection _ _ _ _ _ _ h2' => exact ih h2'
  | allowExclusion _ _ _ _ _ _ _ ihBase ihSub =>
    cases h2 with
    | denyExclusionBase _ _ _ _ _ hDBase => exact ihBase hDBase
    | denyExclusionSub _ _ _ _ _ hASub => exact ihSub hASub
  | denyExclusionBase _ _ _ _ _ _ ih =>
    cases h2 with
    | allowExclusion _ _ _ _ _ hABase _ => exact ih hABase
  | denyExclusionSub _ _ _ _ _ _ ih =>
    cases h2 with
    | allowExclusion _ _ _ _ _ _ hDSub => exact ih hDSub

theorem allows_denies_disjoint {m : AuthModel} {ts : List Tuple} {ce : CondEval}
    {u : UserRef} {o : ObjectRef} {r : String}
    (hA : Allows m ts ce u o r) (hD : Denies m ts ce u o r) : False :=
  derives_disjoint hA hD

/-- O10a: Monotonicity on exclusion-free models — extending the tuple store preserves `Allows`. -/
theorem derives_allow_monotone_positive {m : AuthModel} {ts1 ts2 : List Tuple} {ce : CondEval} {u : UserRef}
    (hPos : ModelPositive m) (hSub : ∀ t, t ∈ ts1 → t ∈ ts2)
    {p : Polarity} {j : Judgment}
    (hD : Derives m ts1 ce u p j) :
    p = .allow → JudgmentPositive j → Derives m ts2 ce u .allow j := by
  induction hD with
  | reflexive o r relDef hFind hEq =>
    intro _ _; exact Derives.reflexive o r relDef hFind hEq
  | allowNode o r relDef hFind _ ih =>
    intro _ _; exact Derives.allowNode o r relDef hFind (ih rfl (hPos o.typeName r relDef hFind))
  | denyMissing _ _ _ => intro h; cases h
  | denyNode _ _ _ _ _ _ => intro h; cases h
  | allowDirect o r relDef hDM =>
    intro _ _
    rcases hDM with ⟨t, hMem, hMatch, hSat⟩
    exact Derives.allowDirect o r relDef ⟨t, hSub t hMem, hMatch, hSat⟩
  | allowUserset o r relDef t o' r' hValid hSat _ ih =>
    intro _ _
    exact Derives.allowUserset o r relDef t o' r'
      ⟨hSub t hValid.1, hValid.2⟩ hSat (ih rfl trivial)
  | denyThis _ _ _ _ _ => intro h; cases h
  | computed p o r relDef targetRel _ ih =>
    intro hp _
    subst hp
    exact Derives.computed .allow o r relDef targetRel (ih rfl trivial)
  | allowTtu o r relDef tupleset computedRel t o' hEdge hSat _ ih =>
    intro _ _
    exact Derives.allowTtu o r relDef tupleset computedRel t o'
      ⟨hSub t hEdge.1, hEdge.2⟩ hSat (ih rfl trivial)
  | denyTtu _ _ _ _ _ _ => intro h; cases h
  | allowUnionLeft o r relDef e1 e2 _ ih =>
    intro _ hJP; exact Derives.allowUnionLeft o r relDef e1 e2 (ih rfl hJP.1)
  | allowUnionRight o r relDef e1 e2 _ ih =>
    intro _ hJP; exact Derives.allowUnionRight o r relDef e1 e2 (ih rfl hJP.2)
  | denyUnion _ _ _ _ _ _ _ => intro h; cases h
  | allowIntersection o r relDef e1 e2 _ _ ih1 ih2 =>
    intro _ hJP; exact Derives.allowIntersection o r relDef e1 e2 (ih1 rfl hJP.1) (ih2 rfl hJP.2)
  | denyIntersectionLeft _ _ _ _ _ _ => intro h; cases h
  | denyIntersectionRight _ _ _ _ _ _ => intro h; cases h
  | allowExclusion _ _ _ _ _ _ _ => intro _ hJP; exact False.elim hJP
  | denyExclusionBase _ _ _ _ _ _ => intro h; cases h
  | denyExclusionSub _ _ _ _ _ _ => intro h; cases h

theorem allows_monotone_positive {m : AuthModel} {ts1 ts2 : List Tuple} {ce : CondEval}
    (hPos : ModelPositive m) (hSub : ∀ t, t ∈ ts1 → t ∈ ts2)
    {u : UserRef} {o : ObjectRef} {r : String}
    (hA : Allows m ts1 ce u o r) : Allows m ts2 ce u o r :=
  derives_allow_monotone_positive hPos hSub hA rfl trivial

/-- Bounded, cycle-free derivation witness for conditional evaluator completeness. -/
inductive DerivesWithin (m : AuthModel) (ts : List Tuple) (ce : CondEval) (u : UserRef) :
    Nat → List CheckNode → Polarity → Judgment → Prop where
  | reflexive (fuel : Nat) (visited : List CheckNode) (o : ObjectRef) (r : String) (relDef : RelationDef) :
      visited.contains ⟨o, r⟩ = false →
      m.findRelation o.typeName r = some relDef →
      u = .userset o r →
      DerivesWithin m ts ce u (fuel + 1) visited .allow (.node o r)
  | allowNode (fuel : Nat) (visited : List CheckNode) (o : ObjectRef) (r : String) (relDef : RelationDef) :
      visited.contains ⟨o, r⟩ = false →
      m.findRelation o.typeName r = some relDef →
      DerivesWithin m ts ce u fuel (⟨o, r⟩ :: visited) .allow (.expr o r relDef relDef.rewrite) →
      DerivesWithin m ts ce u (fuel + 1) visited .allow (.node o r)
  | denyMissing (fuel : Nat) (visited : List CheckNode) (o : ObjectRef) (r : String) :
      visited.contains ⟨o, r⟩ = false →
      m.findRelation o.typeName r = none →
      DerivesWithin m ts ce u (fuel + 1) visited .deny (.node o r)
  | denyNode (fuel : Nat) (visited : List CheckNode) (o : ObjectRef) (r : String) (relDef : RelationDef) :
      visited.contains ⟨o, r⟩ = false →
      u ≠ .userset o r →
      m.findRelation o.typeName r = some relDef →
      DerivesWithin m ts ce u fuel (⟨o, r⟩ :: visited) .deny (.expr o r relDef relDef.rewrite) →
      DerivesWithin m ts ce u (fuel + 1) visited .deny (.node o r)
  | allowDirect (fuel : Nat) (visited : List CheckNode) (o : ObjectRef) (r : String) (relDef : RelationDef) :
      DirectMatch relDef ts ce u o r →
      DerivesWithin m ts ce u fuel visited .allow (.expr o r relDef .this)
  | allowUserset (fuel : Nat) (visited : List CheckNode) (o : ObjectRef) (r : String) (relDef : RelationDef)
      (t : Tuple) (o' : ObjectRef) (r' : String) :
      ValidUsersetTuple relDef ts o r t o' r' →
      evalTupleCond ce t = .satisfied →
      DerivesWithin m ts ce u fuel visited .allow (.node o' r') →
      DerivesWithin m ts ce u fuel visited .allow (.expr o r relDef .this)
  | denyThis (fuel : Nat) (visited : List CheckNode) (o : ObjectRef) (r : String) (relDef : RelationDef) :
      DirectRefuted relDef ts ce u o r →
      (∀ t o' r', ValidUsersetTuple relDef ts o r t o' r' →
        evalTupleCond ce t ≠ .unsatisfied →
        DerivesWithin m ts ce u fuel visited .deny (.node o' r')) →
      DerivesWithin m ts ce u fuel visited .deny (.expr o r relDef .this)
  | computed (fuel : Nat) (visited : List CheckNode) (p : Polarity)
      (o : ObjectRef) (r : String) (relDef : RelationDef) (targetRel : String) :
      DerivesWithin m ts ce u fuel visited p (.node o targetRel) →
      DerivesWithin m ts ce u fuel visited p (.expr o r relDef (.computed targetRel))
  | allowTtu (fuel : Nat) (visited : List CheckNode) (o : ObjectRef) (r : String) (relDef : RelationDef)
      (tupleset computedRel : String) (t : Tuple) (o' : ObjectRef) :
      ValidTtuEdge m ts o tupleset computedRel t o' →
      evalTupleCond ce t = .satisfied →
      DerivesWithin m ts ce u fuel visited .allow (.node o' computedRel) →
      DerivesWithin m ts ce u fuel visited .allow (.expr o r relDef (.tupleToUserset tupleset computedRel))
  | denyTtu (fuel : Nat) (visited : List CheckNode) (o : ObjectRef) (r : String) (relDef : RelationDef)
      (tupleset computedRel : String) :
      (∀ t o', ValidTtuEdge m ts o tupleset computedRel t o' →
        evalTupleCond ce t ≠ .unsatisfied →
        DerivesWithin m ts ce u fuel visited .deny (.node o' computedRel)) →
      DerivesWithin m ts ce u fuel visited .deny (.expr o r relDef (.tupleToUserset tupleset computedRel))
  | allowUnionLeft (fuel : Nat) (visited : List CheckNode) (o : ObjectRef) (r : String)
      (relDef : RelationDef) (e1 e2 : UsersetExpr) :
      DerivesWithin m ts ce u fuel visited .allow (.expr o r relDef e1) →
      DerivesWithin m ts ce u fuel visited .allow (.expr o r relDef (.union e1 e2))
  | allowUnionRight (fuel : Nat) (visited : List CheckNode) (o : ObjectRef) (r : String)
      (relDef : RelationDef) (e1 e2 : UsersetExpr) :
      DerivesWithin m ts ce u fuel visited .allow (.expr o r relDef e2) →
      DerivesWithin m ts ce u fuel visited .allow (.expr o r relDef (.union e1 e2))
  | denyUnion (fuel : Nat) (visited : List CheckNode) (o : ObjectRef) (r : String)
      (relDef : RelationDef) (e1 e2 : UsersetExpr) :
      DerivesWithin m ts ce u fuel visited .deny (.expr o r relDef e1) →
      DerivesWithin m ts ce u fuel visited .deny (.expr o r relDef e2) →
      DerivesWithin m ts ce u fuel visited .deny (.expr o r relDef (.union e1 e2))
  | allowIntersection (fuel : Nat) (visited : List CheckNode) (o : ObjectRef) (r : String)
      (relDef : RelationDef) (e1 e2 : UsersetExpr) :
      DerivesWithin m ts ce u fuel visited .allow (.expr o r relDef e1) →
      DerivesWithin m ts ce u fuel visited .allow (.expr o r relDef e2) →
      DerivesWithin m ts ce u fuel visited .allow (.expr o r relDef (.intersection e1 e2))
  | denyIntersectionLeft (fuel : Nat) (visited : List CheckNode) (o : ObjectRef) (r : String)
      (relDef : RelationDef) (e1 e2 : UsersetExpr) :
      DerivesWithin m ts ce u fuel visited .deny (.expr o r relDef e1) →
      DerivesWithin m ts ce u fuel visited .deny (.expr o r relDef (.intersection e1 e2))
  | denyIntersectionRight (fuel : Nat) (visited : List CheckNode) (o : ObjectRef) (r : String)
      (relDef : RelationDef) (e1 e2 : UsersetExpr) :
      DerivesWithin m ts ce u fuel visited .deny (.expr o r relDef e2) →
      DerivesWithin m ts ce u fuel visited .deny (.expr o r relDef (.intersection e1 e2))
  | allowExclusion (fuel : Nat) (visited : List CheckNode) (o : ObjectRef) (r : String)
      (relDef : RelationDef) (base sub : UsersetExpr) :
      DerivesWithin m ts ce u fuel visited .allow (.expr o r relDef base) →
      DerivesWithin m ts ce u fuel visited .deny (.expr o r relDef sub) →
      DerivesWithin m ts ce u fuel visited .allow (.expr o r relDef (.exclusion base sub))
  | denyExclusionBase (fuel : Nat) (visited : List CheckNode) (o : ObjectRef) (r : String)
      (relDef : RelationDef) (base sub : UsersetExpr) :
      DerivesWithin m ts ce u fuel visited .deny (.expr o r relDef base) →
      DerivesWithin m ts ce u fuel visited .deny (.expr o r relDef (.exclusion base sub))
  | denyExclusionSub (fuel : Nat) (visited : List CheckNode) (o : ObjectRef) (r : String)
      (relDef : RelationDef) (base sub : UsersetExpr) :
      DerivesWithin m ts ce u fuel visited .allow (.expr o r relDef sub) →
      DerivesWithin m ts ce u fuel visited .deny (.expr o r relDef (.exclusion base sub))

end Warded.Spec
