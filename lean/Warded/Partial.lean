import Warded.Types
import Warded.Eval
import Warded.Proofs

/-!
  O14 (subject-filtered reads), O18 (demand-loaded evaluation) and O19 (time windows).

  `evalPartial` evaluates with whatever has been read so far. A lookup or a condition that is not
  available yet makes the result `none`. The theorems say that a `some` result equals the result
  over the whole tenant, so an engine may stop reading as soon as it gets one.
-/

namespace Warded.Partial

open Warded Warded.Eval Warded.Proofs

abbrev PartialLookup := ObjectRef → String → Option (List Tuple)
abbrev PartialCond := Tuple → Option CondOutcome
abbrev PartialStep := ObjectRef → String → Option CheckOutcome

/-! ## Short-circuit combinators -/

def orP (a : Option CheckOutcome) (b : Unit → Option CheckOutcome) : Option CheckOutcome :=
  match a with
  | none => none
  | some .allowed => some .allowed
  | some x => (b ()).map (CheckOutcome.or x)

def andP (a : Option CheckOutcome) (b : Unit → Option CheckOutcome) : Option CheckOutcome :=
  match a with
  | none => none
  | some .denied => some .denied
  | some x => (b ()).map (CheckOutcome.and x)

def excludeP (a : Option CheckOutcome) (b : Unit → Option CheckOutcome) : Option CheckOutcome :=
  match a with
  | none => none
  | some .denied => some .denied
  | some x => (b ()).map (CheckOutcome.exclude x)

/-- `p` never disagrees with `v`. -/
def Agrees (p : Option CheckOutcome) (v : CheckOutcome) : Prop := ∀ out, p = some out → v = out

theorem orP_agrees {a : Option CheckOutcome} {b : Unit → Option CheckOutcome} {x y : CheckOutcome}
    (ha : Agrees a x) (hb : Agrees (b ()) y) : Agrees (orP a b) (CheckOutcome.or x y) := by
  intro out h
  cases a with
  | none => simp [orP] at h
  | some v =>
    have hx := ha v rfl
    subst hx
    cases hbv : b () with
    | none => cases x <;> simp_all [orP, CheckOutcome.or]
    | some w =>
      have hy := hb w hbv
      subst hy
      cases x <;> simp_all [orP, CheckOutcome.or]

theorem andP_agrees {a : Option CheckOutcome} {b : Unit → Option CheckOutcome} {x y : CheckOutcome}
    (ha : Agrees a x) (hb : Agrees (b ()) y) : Agrees (andP a b) (CheckOutcome.and x y) := by
  intro out h
  cases a with
  | none => simp [andP] at h
  | some v =>
    have hx := ha v rfl
    subst hx
    cases hbv : b () with
    | none => cases x <;> simp_all [andP, CheckOutcome.and]
    | some w =>
      have hy := hb w hbv
      subst hy
      cases x <;> simp_all [andP, CheckOutcome.and]

theorem excludeP_agrees {a : Option CheckOutcome} {b : Unit → Option CheckOutcome}
    {x y : CheckOutcome}
    (ha : Agrees a x) (hb : Agrees (b ()) y) : Agrees (excludeP a b) (CheckOutcome.exclude x y) := by
  intro out h
  cases a with
  | none => simp [excludeP] at h
  | some v =>
    have hx := ha v rfl
    subst hx
    cases hbv : b () with
    | none => cases x <;> simp_all [excludeP, CheckOutcome.exclude]
    | some w =>
      have hy := hb w hbv
      subst hy
      cases x <;> simp_all [excludeP, CheckOutcome.exclude]

/-! ## Partial folds -/

def evalTupleCondP (cp : PartialCond) (t : Tuple) : Option CheckOutcome :=
  match t.conditionName with
  | none => some .allowed
  | some _ => (cp t).map CheckOutcome.fromCond

def evalDirectTuplesP (relDef : RelationDef) (cp : PartialCond)
    (u : UserRef) (o : ObjectRef) (r : String) : List Tuple → Option CheckOutcome
  | [] => some .denied
  | t :: rest =>
    let cur :=
      if t.object == o && t.relation == r &&
         allowsDirectUser relDef.directRestrictions t.user t.conditionName &&
         userMatchesDirectOrWildcard u t.user then
        evalTupleCondP cp t
      else some .denied
    orP cur (fun _ => evalDirectTuplesP relDef cp u o r rest)

def evalUsersetTuplesP (relDef : RelationDef) (cp : PartialCond) (o : ObjectRef) (r : String)
    (step : PartialStep) : List Tuple → Option CheckOutcome
  | [] => some .denied
  | t :: rest =>
    let cur :=
      if t.object == o && t.relation == r then
        match t.user with
        | .userset o' r' =>
          if allowsDirectUser relDef.directRestrictions (.userset o' r') t.conditionName then
            andP (evalTupleCondP cp t) (fun _ => step o' r')
          else some .denied
        | _ => some .denied
      else some .denied
    orP cur (fun _ => evalUsersetTuplesP relDef cp o r step rest)

def evalTtuTuplesP (m : AuthModel) (cp : PartialCond) (o : ObjectRef) (tupleset computedRel : String)
    (step : PartialStep) : List Tuple → Option CheckOutcome
  | [] => some .denied
  | t :: rest =>
    let cur :=
      if t.object == o && t.relation == tupleset then
        match isValidTtuTarget m o tupleset t.user t.conditionName with
        | some o' =>
          if (m.findRelation o'.typeName computedRel).isSome then
            andP (evalTupleCondP cp t) (fun _ => step o' computedRel)
          else some .denied
        | none => some .denied
      else some .denied
    orP cur (fun _ => evalTtuTuplesP m cp o tupleset computedRel step rest)

/-- `thisL` answers direct reads and `ttuL` answers tupleset reads. They are separate because a
    direct read may be filtered by subject and a tupleset read may not. -/
def evalExprP (m : AuthModel) (thisL ttuL : PartialLookup) (cp : PartialCond)
    (u : UserRef) (o : ObjectRef) (r : String)
    (relDef : RelationDef) (step : PartialStep) : UsersetExpr → Option CheckOutcome
  | .this =>
    match thisL o r with
    | none => none
    | some l =>
      orP (evalDirectTuplesP relDef cp u o r l)
        (fun _ => evalUsersetTuplesP relDef cp o r step l)
  | .computed targetRel => step o targetRel
  | .tupleToUserset tupleset computedRel =>
    match ttuL o tupleset with
    | none => none
    | some l => evalTtuTuplesP m cp o tupleset computedRel step l
  | .union e1 e2 =>
    orP (evalExprP m thisL ttuL cp u o r relDef step e1)
      (fun _ => evalExprP m thisL ttuL cp u o r relDef step e2)
  | .intersection e1 e2 =>
    andP (evalExprP m thisL ttuL cp u o r relDef step e1)
      (fun _ => evalExprP m thisL ttuL cp u o r relDef step e2)
  | .exclusion base sub =>
    excludeP (evalExprP m thisL ttuL cp u o r relDef step base)
      (fun _ => evalExprP m thisL ttuL cp u o r relDef step sub)

def evalPartial (m : AuthModel) (thisL ttuL : PartialLookup) (cp : PartialCond) :
    Nat → List CheckNode → UserRef → ObjectRef → String → Option CheckOutcome
  | 0, visited, _, o, r =>
    if visited.contains ⟨o, r⟩ then some .cycle else some .depthExceeded
  | fuel + 1, visited, u, o, r =>
    if visited.contains ⟨o, r⟩ then some .cycle
    else
      match m.findRelation o.typeName r with
      | none => some .denied
      | some relDef =>
        if u == .userset o r then some .allowed
        else
          evalExprP m thisL ttuL cp u o r relDef
            (fun o' r' => evalPartial m thisL ttuL cp fuel (⟨o, r⟩ :: visited) u o' r')
            relDef.rewrite

/-! ## Faithful reads -/

/-- Every condition outcome that is available is the true one. -/
def CondFaithful (cp : PartialCond) (ce : CondEval) : Prop := ∀ t c, cp t = some c → ce t = c

/-- Every direct read that is available yields the same direct and userset folds as the tenant. -/
def ThisFaithful (thisL : PartialLookup) (ts : List Tuple) (u : UserRef) : Prop :=
  ∀ o r l, thisL o r = some l →
    (∀ relDef ce, evalDirectTuples relDef ce u o r l = evalDirectTuples relDef ce u o r ts) ∧
    (∀ relDef ce step, evalUsersetTuples relDef ce o r step l = evalUsersetTuples relDef ce o r step ts)

/-- Every tupleset read that is available yields the same TTU fold as the tenant. -/
def TtuFaithful (m : AuthModel) (ttuL : PartialLookup) (ts : List Tuple) : Prop :=
  ∀ o r l, ttuL o r = some l →
    ∀ ce computedRel step,
      evalTtuTuples m ce o r computedRel step l = evalTtuTuples m ce o r computedRel step ts

def StepAgrees (stepP : PartialStep) (step : ObjectRef → String → CheckOutcome) : Prop :=
  ∀ o r, Agrees (stepP o r) (step o r)

theorem agrees_some (v : CheckOutcome) : Agrees (some v) v := by
  intro out h; cases h; rfl

theorem evalTupleCondP_agrees {cp : PartialCond} {ce : CondEval} (h : CondFaithful cp ce) (t : Tuple) :
    Agrees (evalTupleCondP cp t) (CheckOutcome.fromCond (evalTupleCond ce t)) := by
  intro out hOut
  unfold evalTupleCondP at hOut
  unfold evalTupleCond
  cases hName : t.conditionName with
  | none => simp [hName] at hOut; simp [CheckOutcome.fromCond, hOut]
  | some n =>
    simp only [hName] at hOut
    cases hc : cp t with
    | none => simp [hc] at hOut
    | some c =>
      simp only [hc, Option.map_some, Option.some.injEq] at hOut
      simp only [h t c hc, hOut]

theorem evalDirectTuplesP_agrees (relDef : RelationDef) {cp : PartialCond} {ce : CondEval}
    (h : CondFaithful cp ce) (u : UserRef) (o : ObjectRef) (r : String) (l : List Tuple) :
    Agrees (evalDirectTuplesP relDef cp u o r l) (evalDirectTuples relDef ce u o r l) := by
  induction l with
  | nil => exact agrees_some _
  | cons t rest ih =>
    simp only [evalDirectTuplesP, evalDirectTuples]
    refine orP_agrees ?_ ih
    split
    · exact evalTupleCondP_agrees h t
    · exact agrees_some _

theorem evalUsersetTuplesP_agrees (relDef : RelationDef) {cp : PartialCond} {ce : CondEval}
    (h : CondFaithful cp ce) (o : ObjectRef) (r : String) {stepP : PartialStep}
    {step : ObjectRef → String → CheckOutcome} (hStep : StepAgrees stepP step) (l : List Tuple) :
    Agrees (evalUsersetTuplesP relDef cp o r stepP l) (evalUsersetTuples relDef ce o r step l) := by
  induction l with
  | nil => exact agrees_some _
  | cons t rest ih =>
    simp only [evalUsersetTuplesP, evalUsersetTuples]
    refine orP_agrees ?_ ih
    split
    · cases t.user with
      | userset o' r' =>
        simp only
        split
        · exact andP_agrees (evalTupleCondP_agrees h t) (hStep o' r')
        · exact agrees_some _
      | direct ref => exact agrees_some _
      | wildcard w => exact agrees_some _
    · exact agrees_some _

theorem evalTtuTuplesP_agrees (m : AuthModel) {cp : PartialCond} {ce : CondEval}
    (h : CondFaithful cp ce) (o : ObjectRef) (tupleset computedRel : String) {stepP : PartialStep}
    {step : ObjectRef → String → CheckOutcome} (hStep : StepAgrees stepP step) (l : List Tuple) :
    Agrees (evalTtuTuplesP m cp o tupleset computedRel stepP l)
      (evalTtuTuples m ce o tupleset computedRel step l) := by
  induction l with
  | nil => exact agrees_some _
  | cons t rest ih =>
    simp only [evalTtuTuplesP, evalTtuTuples]
    refine orP_agrees ?_ ih
    split
    · cases isValidTtuTarget m o tupleset t.user t.conditionName with
      | some o' =>
        simp only
        split
        · exact andP_agrees (evalTupleCondP_agrees h t) (hStep o' computedRel)
        · exact agrees_some _
      | none => exact agrees_some _
    · exact agrees_some _

theorem evalExprP_agrees (m : AuthModel) {thisL ttuL : PartialLookup} {cp : PartialCond}
    {ce : CondEval} {ts : List Tuple} {u : UserRef}
    (hCond : CondFaithful cp ce) (hThis : ThisFaithful thisL ts u) (hTtu : TtuFaithful m ttuL ts)
    (o : ObjectRef) (r : String) (relDef : RelationDef) {stepP : PartialStep}
    {step : ObjectRef → String → CheckOutcome} (hStep : StepAgrees stepP step) (e : UsersetExpr) :
    Agrees (evalExprP m thisL ttuL cp u o r relDef stepP e)
      (evalExprWith m (fullScanLookup ts) ce u o r relDef step e) := by
  induction e with
  | this =>
    simp only [evalExprP, evalExprWith, fullScanLookup]
    cases hL : thisL o r with
    | none => intro out hOut; cases hOut
    | some l =>
      have hf := hThis o r l hL
      rw [← hf.1 relDef ce, ← hf.2 relDef ce step]
      exact orP_agrees (evalDirectTuplesP_agrees relDef hCond u o r l)
        (evalUsersetTuplesP_agrees relDef hCond o r hStep l)
  | computed targetRel => exact hStep o targetRel
  | tupleToUserset tupleset computedRel =>
    simp only [evalExprP, evalExprWith, fullScanLookup]
    cases hL : ttuL o tupleset with
    | none => intro out hOut; cases hOut
    | some l =>
      rw [← hTtu o tupleset l hL ce computedRel step]
      exact evalTtuTuplesP_agrees m hCond o tupleset computedRel hStep l
  | union e1 e2 ih1 ih2 => exact orP_agrees ih1 ih2
  | intersection e1 e2 ih1 ih2 => exact andP_agrees ih1 ih2
  | exclusion base sub ihB ihS => exact excludeP_agrees ihB ihS

/-- O18: a result computed from the tuples read so far equals the result over the whole tenant. -/
theorem evalPartial_agrees (m : AuthModel) {thisL ttuL : PartialLookup} {cp : PartialCond}
    {ce : CondEval} {ts : List Tuple} {u : UserRef}
    (hCond : CondFaithful cp ce) (hThis : ThisFaithful thisL ts u) (hTtu : TtuFaithful m ttuL ts)
    (fuel : Nat) (visited : List CheckNode) (o : ObjectRef) (r : String) :
    Agrees (evalPartial m thisL ttuL cp fuel visited u o r)
      (evalCheck m ts ce fuel visited u o r) := by
  unfold evalCheck
  induction fuel generalizing visited o r with
  | zero =>
    simp only [evalPartial, evalCheckScoped]
    split <;> exact agrees_some _
  | succ fuel ih =>
    simp only [evalPartial, evalCheckScoped]
    split
    · exact agrees_some _
    · cases m.findRelation o.typeName r with
      | none => exact agrees_some _
      | some relDef =>
        simp only
        split
        · exact agrees_some _
        · exact evalExprP_agrees m hCond hThis hTtu o r relDef
            (fun o' r' => ih (⟨o, r⟩ :: visited) o' r') relDef.rewrite

theorem evalPartial_sound (m : AuthModel) {thisL ttuL : PartialLookup} {cp : PartialCond}
    {ce : CondEval} {ts : List Tuple} {u : UserRef}
    (hCond : CondFaithful cp ce) (hThis : ThisFaithful thisL ts u) (hTtu : TtuFaithful m ttuL ts)
    {fuel : Nat} {visited : List CheckNode} {o : ObjectRef} {r : String} {out : CheckOutcome}
    (h : evalPartial m thisL ttuL cp fuel visited u o r = some out) :
    evalCheck m ts ce fuel visited u o r = out :=
  evalPartial_agrees m hCond hThis hTtu fuel visited o r out h

/-! ## O14 (filtered): reading only the tuples that can match one subject -/

def isUserset : UserRef → Bool
  | .userset _ _ => true
  | _ => false

/-- The tuples a direct read needs for subject `u`: the exact subject, the wildcard of its type,
    and every userset. Mirrors the point and userset reads of the Postgres store. -/
def subjectFilter (u : UserRef) (o : ObjectRef) (r : String) (t : Tuple) : Bool :=
  t.object == o && t.relation == r && (userMatchesDirectOrWildcard u t.user || isUserset t.user)

def subjectLookup (ts : List Tuple) (u : UserRef) : PartialLookup :=
  fun o r => some (ts.filter (subjectFilter u o r))

def tuplesetLookup (ts : List Tuple) : PartialLookup :=
  fun o r => some (indexedLookup ts o r)

theorem evalDirectTuples_subjectFilter (relDef : RelationDef) (ce : CondEval)
    (u : UserRef) (o : ObjectRef) (r : String) (ts : List Tuple) :
    evalDirectTuples relDef ce u o r (ts.filter (subjectFilter u o r)) =
    evalDirectTuples relDef ce u o r ts := by
  induction ts with
  | nil => rfl
  | cons t rest ih =>
    simp only [List.filter_cons]
    split
    · simp only [evalDirectTuples, ih]
    · rename_i hF
      have hSkip : (t.object == o && t.relation == r &&
          allowsDirectUser relDef.directRestrictions t.user t.conditionName &&
          userMatchesDirectOrWildcard u t.user) = false := by
        unfold subjectFilter at hF
        cases h1 : t.object == o <;> cases h2 : t.relation == r <;>
          cases h3 : userMatchesDirectOrWildcard u t.user <;> simp_all
      simp only [evalDirectTuples, hSkip, Bool.false_eq_true, ↓reduceIte, ih,
        CheckOutcome.or_denied_left]

theorem evalUsersetTuples_subjectFilter (relDef : RelationDef) (ce : CondEval)
    (u : UserRef) (o : ObjectRef) (r : String) (step : ObjectRef → String → CheckOutcome)
    (ts : List Tuple) :
    evalUsersetTuples relDef ce o r step (ts.filter (subjectFilter u o r)) =
    evalUsersetTuples relDef ce o r step ts := by
  induction ts with
  | nil => rfl
  | cons t rest ih =>
    simp only [List.filter_cons]
    split
    · simp only [evalUsersetTuples, ih]
    · rename_i hF
      unfold subjectFilter at hF
      simp only [evalUsersetTuples, ih]
      cases hU : t.user with
      | userset o' r' =>
        have hSkip : (t.object == o && t.relation == r) = false := by
          cases h1 : t.object == o <;> cases h2 : t.relation == r <;>
            simp_all [isUserset]
        simp only [hSkip, Bool.false_eq_true, ↓reduceIte, CheckOutcome.or_denied_left]
      | direct ref => simp only [ite_self, CheckOutcome.or_denied_left]
      | wildcard w => simp only [ite_self, CheckOutcome.or_denied_left]

theorem subjectLookup_faithful (ts : List Tuple) (u : UserRef) :
    ThisFaithful (subjectLookup ts u) ts u := by
  intro o r l h
  simp only [subjectLookup, Option.some.injEq] at h
  subst h
  exact ⟨fun relDef ce => evalDirectTuples_subjectFilter relDef ce u o r ts,
    fun relDef ce step => evalUsersetTuples_subjectFilter relDef ce u o r step ts⟩

theorem tuplesetLookup_faithful (m : AuthModel) (ts : List Tuple) :
    TtuFaithful m (tuplesetLookup ts) ts := by
  intro o r l h ce computedRel step
  simp only [tuplesetLookup, indexedLookup, Option.some.injEq] at h
  subst h
  exact evalTtuTuples_filter m ce o r computedRel step ts

/-! ### Totality: with every read available the partial evaluator always answers -/

theorem orP_isSome {a : Option CheckOutcome} {b : Unit → Option CheckOutcome}
    (ha : a.isSome) (hb : (b ()).isSome) : (orP a b).isSome := by
  cases a with
  | none => simp at ha
  | some v => cases v <;> simp_all [orP]

theorem andP_isSome {a : Option CheckOutcome} {b : Unit → Option CheckOutcome}
    (ha : a.isSome) (hb : (b ()).isSome) : (andP a b).isSome := by
  cases a with
  | none => simp at ha
  | some v => cases v <;> simp_all [andP]

theorem excludeP_isSome {a : Option CheckOutcome} {b : Unit → Option CheckOutcome}
    (ha : a.isSome) (hb : (b ()).isSome) : (excludeP a b).isSome := by
  cases a with
  | none => simp at ha
  | some v => cases v <;> simp_all [excludeP]

theorem evalTupleCondP_isSome {cp : PartialCond} (h : ∀ t, (cp t).isSome) (t : Tuple) :
    (evalTupleCondP cp t).isSome := by
  unfold evalTupleCondP
  split
  · rfl
  · simpa using h t

theorem evalDirectTuplesP_isSome (relDef : RelationDef) {cp : PartialCond}
    (h : ∀ t, (cp t).isSome) (u : UserRef) (o : ObjectRef) (r : String) (l : List Tuple) :
    (evalDirectTuplesP relDef cp u o r l).isSome := by
  induction l with
  | nil => rfl
  | cons t rest ih =>
    simp only [evalDirectTuplesP]
    refine orP_isSome ?_ ih
    split
    · exact evalTupleCondP_isSome h t
    · rfl

theorem evalUsersetTuplesP_isSome (relDef : RelationDef) {cp : PartialCond}
    (h : ∀ t, (cp t).isSome) (o : ObjectRef) (r : String) {step : PartialStep}
    (hStep : ∀ o r, (step o r).isSome) (l : List Tuple) :
    (evalUsersetTuplesP relDef cp o r step l).isSome := by
  induction l with
  | nil => rfl
  | cons t rest ih =>
    simp only [evalUsersetTuplesP]
    refine orP_isSome ?_ ih
    split
    · split
      · split
        · exact andP_isSome (evalTupleCondP_isSome h t) (hStep _ _)
        · rfl
      · rfl
    · rfl

theorem evalTtuTuplesP_isSome (m : AuthModel) {cp : PartialCond}
    (h : ∀ t, (cp t).isSome) (o : ObjectRef) (tupleset computedRel : String) {step : PartialStep}
    (hStep : ∀ o r, (step o r).isSome) (l : List Tuple) :
    (evalTtuTuplesP m cp o tupleset computedRel step l).isSome := by
  induction l with
  | nil => rfl
  | cons t rest ih =>
    simp only [evalTtuTuplesP]
    refine orP_isSome ?_ ih
    split
    · split
      · split
        · exact andP_isSome (evalTupleCondP_isSome h t) (hStep _ _)
        · rfl
      · rfl
    · rfl

theorem evalExprP_isSome (m : AuthModel) {thisL ttuL : PartialLookup} {cp : PartialCond}
    (hC : ∀ t, (cp t).isSome) (hT : ∀ o r, (thisL o r).isSome) (hU : ∀ o r, (ttuL o r).isSome)
    (u : UserRef) (o : ObjectRef) (r : String) (relDef : RelationDef) {step : PartialStep}
    (hStep : ∀ o r, (step o r).isSome) (e : UsersetExpr) :
    (evalExprP m thisL ttuL cp u o r relDef step e).isSome := by
  induction e with
  | this =>
    have := hT o r
    simp only [evalExprP]
    cases hL : thisL o r with
    | none => simp [hL] at this
    | some l =>
      exact orP_isSome (evalDirectTuplesP_isSome relDef hC u o r l)
        (evalUsersetTuplesP_isSome relDef hC o r hStep l)
  | computed targetRel => exact hStep o targetRel
  | tupleToUserset tupleset computedRel =>
    have := hU o tupleset
    simp only [evalExprP]
    cases hL : ttuL o tupleset with
    | none => simp [hL] at this
    | some l => exact evalTtuTuplesP_isSome m hC o tupleset computedRel hStep l
  | union e1 e2 ih1 ih2 => exact orP_isSome ih1 ih2
  | intersection e1 e2 ih1 ih2 => exact andP_isSome ih1 ih2
  | exclusion base sub ihB ihS => exact excludeP_isSome ihB ihS

theorem evalPartial_isSome (m : AuthModel) {thisL ttuL : PartialLookup} {cp : PartialCond}
    (hC : ∀ t, (cp t).isSome) (hT : ∀ o r, (thisL o r).isSome) (hU : ∀ o r, (ttuL o r).isSome)
    (fuel : Nat) (visited : List CheckNode) (u : UserRef) (o : ObjectRef) (r : String) :
    (evalPartial m thisL ttuL cp fuel visited u o r).isSome := by
  induction fuel generalizing visited o r with
  | zero => simp only [evalPartial]; split <;> rfl
  | succ fuel ih =>
    simp only [evalPartial]
    split
    · rfl
    · cases m.findRelation o.typeName r with
      | none => rfl
      | some relDef =>
        simp only
        split
        · rfl
        · exact evalExprP_isSome m hC hT hU u o r relDef
            (fun o' r' => ih (⟨o, r⟩ :: visited) o' r') relDef.rewrite

/-- O14 (filtered): reading only the subject's own tuples and the usersets for direct relations,
    with whole tupleset buckets, gives the full-tenant outcome. -/
theorem evalFiltered_eq_evalCheck (m : AuthModel) (ts : List Tuple) (ce : CondEval)
    (fuel : Nat) (visited : List CheckNode) (u : UserRef) (o : ObjectRef) (r : String) :
    evalPartial m (subjectLookup ts u) (tuplesetLookup ts) (fun t => some (ce t)) fuel visited u o r =
      some (evalCheck m ts ce fuel visited u o r) := by
  have hSome := evalPartial_isSome m (thisL := subjectLookup ts u) (ttuL := tuplesetLookup ts)
    (cp := fun t => some (ce t)) (fun _ => rfl) (fun _ _ => rfl) (fun _ _ => rfl) fuel visited u o r
  cases hOut : evalPartial m (subjectLookup ts u) (tuplesetLookup ts) (fun t => some (ce t))
      fuel visited u o r with
  | none => simp [hOut] at hSome
  | some out =>
    have := evalPartial_sound m (ce := ce) (ts := ts)
      (fun t c h => by simpa using h)
      (subjectLookup_faithful ts u) (tuplesetLookup_faithful m ts) hOut
    rw [this]

/-! ## O19: time windows for cached verdicts -/

/-- Comparison of the request time with a fixed deadline. -/
inductive TimeOp where
  | lt | le | gt | ge
  deriving Repr, DecidableEq

def TimeOp.holds (op : TimeOp) (now deadline : Nat) : Bool :=
  match op with
  | .lt => decide (now < deadline)
  | .le => decide (now ≤ deadline)
  | .gt => decide (deadline < now)
  | .ge => decide (deadline ≤ now)

/-- First instant after `from_` at which the comparison changes, or `none` if it never does. -/
def TimeOp.until (op : TimeOp) (from_ deadline : Nat) : Option Nat :=
  match op with
  | .lt => if from_ < deadline then some deadline else none
  | .le => if from_ ≤ deadline then some (deadline + 1) else none
  | .gt => if from_ ≤ deadline then some (deadline + 1) else none
  | .ge => if from_ < deadline then some deadline else none

def InWindow (from_ : Nat) (until_ : Option Nat) (now : Nat) : Prop :=
  from_ ≤ now ∧ ∀ u, until_ = some u → now < u

theorem timeOp_constant_in_window (op : TimeOp) (from_ deadline now : Nat)
    (h : InWindow from_ (op.until from_ deadline) now) :
    op.holds now deadline = op.holds from_ deadline := by
  obtain ⟨hFrom, hUntil⟩ := h
  cases op <;> simp only [TimeOp.until] at hUntil <;> simp only [TimeOp.holds] <;>
    (split at hUntil <;>
      first
        | (have := hUntil _ rfl; apply decide_eq_decide.2; constructor <;> intro _ <;> omega)
        | (apply decide_eq_decide.2; constructor <;> intro _ <;> omega))

/-- O19: a verdict evaluated at some instant holds at every instant of a window on which each
    condition it evaluated keeps its outcome, including conditions under `but not`. -/
theorem windowed_verdict_sound (m : AuthModel) (ts : List Tuple) (ce : Nat → CondEval)
    {thisL ttuL : PartialLookup} {cp : PartialCond} {u : UserRef}
    (from_ : Nat) (until_ : Option Nat)
    (hWindow : ∀ t c, cp t = some c → ∀ now, InWindow from_ until_ now → ce now t = c)
    (hThis : ThisFaithful thisL ts u) (hTtu : TtuFaithful m ttuL ts)
    {fuel : Nat} {visited : List CheckNode} {o : ObjectRef} {r : String} {out : CheckOutcome}
    (h : evalPartial m thisL ttuL cp fuel visited u o r = some out)
    (now : Nat) (hNow : InWindow from_ until_ now) :
    evalCheck m ts (ce now) fuel visited u o r = out :=
  evalPartial_sound m (fun t c hc => hWindow t c hc now hNow) hThis hTtu h

structure WindowedEntry where
  from_ : Nat
  until_ : Option Nat
  outcome : CheckOutcome

def lookupWindowed (e : WindowedEntry) (now : Nat) : Option CheckOutcome :=
  if e.from_ ≤ now then
    match e.until_ with
    | none => some e.outcome
    | some u => if now < u then some e.outcome else none
  else none

theorem lookupWindowed_hit {e : WindowedEntry} {now : Nat} {out : CheckOutcome}
    (h : lookupWindowed e now = some out) : InWindow e.from_ e.until_ now ∧ e.outcome = out := by
  unfold lookupWindowed at h
  split at h
  · rename_i hFrom
    cases hU : e.until_ with
    | none =>
      simp only [hU, Option.some.injEq] at h
      exact ⟨⟨hFrom, fun u hu => by cases hu⟩, h⟩
    | some u =>
      simp only [hU] at h
      split at h
      · rename_i hLt
        simp only [Option.some.injEq] at h
        exact ⟨⟨hFrom, fun u' hu' => by cases hu'; exact hLt⟩, h⟩
      · cases h
  · cases h

/-- A clock that reads earlier than the entry never hits it. -/
theorem lookupWindowed_earlier_miss (e : WindowedEntry) (now : Nat) (h : now < e.from_) :
    lookupWindowed e now = none := by
  unfold lookupWindowed
  rw [ite_eq_right (by omega)]

/-- A clock at or past the end of the window never hits it. -/
theorem lookupWindowed_expired_miss (e : WindowedEntry) (now u : Nat)
    (hU : e.until_ = some u) (h : u ≤ now) : lookupWindowed e now = none := by
  unfold lookupWindowed
  simp only [hU]
  rw [ite_eq_right (show ¬ now < u by omega)]
  simp

end Warded.Partial
