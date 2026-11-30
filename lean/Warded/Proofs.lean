import Warded.Types
import Warded.Spec
import Warded.Eval

namespace Warded.Proofs

open Warded
open Warded.Spec
open Warded.Eval

/-! ## Helper correspondence lemmas for direct, userset, and TTU folds -/

theorem userMatchesDirectOrWildcard_iff (u tUser : UserRef) :
    userMatchesDirectOrWildcard u tUser = true ↔
    (tUser = u ∨ ∃ ut uid, u = .direct ⟨ut, uid⟩ ∧ tUser = .wildcard ut) := by
  unfold userMatchesDirectOrWildcard
  cases u with
  | direct ref =>
    simp only [Bool.or_eq_true, beq_iff_eq]
    constructor
    · rintro (hEq | hW)
      · exact Or.inl hEq
      · exact Or.inr ⟨ref.typeName, ref.id, rfl, hW⟩
    · rintro (hEq | ⟨ut, uid, hEq, hW⟩)
      · exact Or.inl hEq
      · cases hEq; exact Or.inr hW
  | wildcard wt =>
    simp only [Bool.or_false, beq_iff_eq]
    constructor
    · intro h; exact Or.inl h
    · rintro (h | ⟨_, _, hEq, _⟩)
      · exact h
      · cases hEq
  | userset obj rel =>
    simp only [Bool.or_false, beq_iff_eq]
    constructor
    · intro h; exact Or.inl h
    · rintro (h | ⟨_, _, hEq, _⟩)
      · exact h
      · cases hEq

theorem directTupleCond_iff (relDef : RelationDef) (u : UserRef) (o : ObjectRef) (r : String) (t : Tuple) :
    (t.object == o && t.relation == r &&
     allowsDirectUser relDef.directRestrictions t.user t.conditionName &&
     userMatchesDirectOrWildcard u t.user) = true ↔
    DirectTupleMatches relDef u o r t := by
  simp only [Bool.and_eq_true, beq_iff_eq, userMatchesDirectOrWildcard_iff, DirectTupleMatches, and_assoc]

theorem evalDirectTuples_allowed (relDef : RelationDef) (ce : CondEval)
    (u : UserRef) (o : ObjectRef) (r : String) (ts : List Tuple)
    (h : evalDirectTuples relDef ce u o r ts = .allowed) :
    DirectMatch relDef ts ce u o r := by
  induction ts with
  | nil => simp [evalDirectTuples] at h
  | cons t rest ih =>
    simp only [evalDirectTuples, CheckOutcome.or_eq_allowed] at h
    rcases h with hCur | hRest
    · split at hCur
      · rename_i hCond
        exact ⟨t, List.mem_cons_self ..,
          (directTupleCond_iff relDef u o r t).mp hCond,
          CheckOutcome.fromCond_eq_allowed.mp hCur⟩
      · cases hCur
    · rcases ih hRest with ⟨t', hMem, hMatch, hSat⟩
      exact ⟨t', List.mem_cons_of_mem t hMem, hMatch, hSat⟩

theorem evalDirectTuples_denied (relDef : RelationDef) (ce : CondEval)
    (u : UserRef) (o : ObjectRef) (r : String) (ts : List Tuple)
    (h : evalDirectTuples relDef ce u o r ts = .denied) :
    DirectRefuted relDef ts ce u o r := by
  induction ts with
  | nil =>
    intro t hMem; cases hMem
  | cons t rest ih =>
    simp only [evalDirectTuples, CheckOutcome.or_eq_denied] at h
    rcases h with ⟨hCur, hRest⟩
    intro t' hMem hMatch
    rcases List.mem_cons.mp hMem with hEq | hInRest
    · subst hEq
      have hCond := (directTupleCond_iff relDef u o r t').mpr hMatch
      simp only [hCond, ↓reduceIte] at hCur
      exact CheckOutcome.fromCond_eq_denied.mp hCur
    · exact ih hRest t' hInRest hMatch

theorem evalDirectTuples_complete_allowed (relDef : RelationDef) (ce : CondEval)
    (u : UserRef) (o : ObjectRef) (r : String) (ts : List Tuple)
    (h : DirectMatch relDef ts ce u o r) :
    evalDirectTuples relDef ce u o r ts = .allowed := by
  rcases h with ⟨t, hMem, hMatch, hSat⟩
  induction ts with
  | nil => cases hMem
  | cons hd rest ih =>
    simp only [evalDirectTuples, CheckOutcome.or_eq_allowed]
    rcases List.mem_cons.mp hMem with hEq | hInRest
    · left
      subst hEq
      have hCond := (directTupleCond_iff relDef u o r t).mpr hMatch
      simp [hCond, hSat, CheckOutcome.fromCond]
    · right
      exact ih hInRest

theorem evalDirectTuples_complete_denied (relDef : RelationDef) (ce : CondEval)
    (u : UserRef) (o : ObjectRef) (r : String) (ts : List Tuple)
    (h : DirectRefuted relDef ts ce u o r) :
    evalDirectTuples relDef ce u o r ts = .denied := by
  induction ts with
  | nil => rfl
  | cons hd rest ih =>
    simp only [evalDirectTuples, CheckOutcome.or_eq_denied]
    constructor
    · split
      · rename_i hCond
        have hMatch := (directTupleCond_iff relDef u o r hd).mp hCond
        have hUnsat := h hd (List.mem_cons_self ..) hMatch
        simp [hUnsat, CheckOutcome.fromCond]
      · rfl
    · exact ih (fun t' hMem hMatch => h t' (List.mem_cons_of_mem hd hMem) hMatch)

theorem evalUsersetTuples_allowed (relDef : RelationDef) (ce : CondEval) (o : ObjectRef) (r : String)
    (step : ObjectRef → String → CheckOutcome) (ts : List Tuple)
    (h : evalUsersetTuples relDef ce o r step ts = .allowed) :
    ∃ t o' r', ValidUsersetTuple relDef ts o r t o' r' ∧
      evalTupleCond ce t = .satisfied ∧ step o' r' = .allowed := by
  induction ts with
  | nil => simp [evalUsersetTuples] at h
  | cons t rest ih =>
    simp only [evalUsersetTuples, CheckOutcome.or_eq_allowed] at h
    rcases h with hCur | hRest
    · cases hObj : (t.object == o && t.relation == r)
      · simp [hObj] at hCur
      · simp only [hObj, ↓reduceIte] at hCur
        cases hUser : t.user with
        | direct _ => simp [hUser] at hCur
        | wildcard _ => simp [hUser] at hCur
        | userset o' r' =>
          simp only [hUser] at hCur
          cases hAllow : allowsDirectUser relDef.directRestrictions (.userset o' r') t.conditionName
          · simp [hAllow] at hCur
          · simp only [hAllow, ↓reduceIte, CheckOutcome.and_eq_allowed] at hCur
            simp only [Bool.and_eq_true, beq_iff_eq] at hObj
            exact ⟨t, o', r',
              ⟨List.mem_cons_self .., hObj.1, hObj.2, hUser, hAllow⟩,
              CheckOutcome.fromCond_eq_allowed.mp hCur.1,
              hCur.2⟩
    · rcases ih hRest with ⟨t', o', r', hV, hSat, hStep⟩
      exact ⟨t', o', r', ⟨List.mem_cons_of_mem t hV.1, hV.2⟩, hSat, hStep⟩

theorem evalUsersetTuples_denied (relDef : RelationDef) (ce : CondEval) (o : ObjectRef) (r : String)
    (step : ObjectRef → String → CheckOutcome) (ts : List Tuple)
    (h : evalUsersetTuples relDef ce o r step ts = .denied) :
    ∀ t o' r', ValidUsersetTuple relDef ts o r t o' r' →
      evalTupleCond ce t ≠ .unsatisfied → step o' r' = .denied := by
  induction ts with
  | nil => intro t _ _ hV; cases hV.1
  | cons hd rest ih =>
    simp only [evalUsersetTuples, CheckOutcome.or_eq_denied] at h
    rcases h with ⟨hCur, hRest⟩
    intro t o' r' hV hNotUnsat
    rcases List.mem_cons.mp hV.1 with hEq | hInRest
    · subst hEq
      rcases hV with ⟨_, hO, hR, hU, hAllow⟩
      simp only [hO, hR, beq_self_eq_true, Bool.and_self, ↓reduceIte, hU, hAllow,
        CheckOutcome.and_eq_denied, CheckOutcome.fromCond_eq_denied] at hCur
      rcases hCur with hUnsat | hStepD
      · exact False.elim (hNotUnsat hUnsat)
      · exact hStepD
    · exact ih hRest t o' r' ⟨hInRest, hV.2⟩ hNotUnsat

theorem evalUsersetTuples_complete_allowed (relDef : RelationDef) (ce : CondEval) (o : ObjectRef) (r : String)
    (step : ObjectRef → String → CheckOutcome) (ts : List Tuple)
    {t : Tuple} {o' : ObjectRef} {r' : String}
    (hV : ValidUsersetTuple relDef ts o r t o' r')
    (hSat : evalTupleCond ce t = .satisfied) (hStep : step o' r' = .allowed) :
    evalUsersetTuples relDef ce o r step ts = .allowed := by
  induction ts with
  | nil => cases hV.1
  | cons hd rest ih =>
    simp only [evalUsersetTuples, CheckOutcome.or_eq_allowed]
    rcases List.mem_cons.mp hV.1 with hEq | hInRest
    · left
      subst hEq
      rcases hV with ⟨_, hO, hR, hU, hAllow⟩
      simp [hO, hR, hU, hAllow, hSat, hStep, CheckOutcome.fromCond, CheckOutcome.and]
    · right
      exact ih ⟨hInRest, hV.2⟩

theorem evalUsersetTuples_complete_denied (relDef : RelationDef) (ce : CondEval) (o : ObjectRef) (r : String)
    (step : ObjectRef → String → CheckOutcome) (ts : List Tuple)
    (hAll : ∀ t o' r', ValidUsersetTuple relDef ts o r t o' r' →
      evalTupleCond ce t ≠ .unsatisfied → step o' r' = .denied) :
    evalUsersetTuples relDef ce o r step ts = .denied := by
  induction ts with
  | nil => rfl
  | cons hd rest ih =>
    simp only [evalUsersetTuples, CheckOutcome.or_eq_denied]
    constructor
    · cases hObj : (hd.object == o && hd.relation == r)
      · simp
      · simp only [↓reduceIte]
        cases hUser : hd.user with
        | direct _ => rfl
        | wildcard _ => rfl
        | userset o' r' =>
          cases hAllow : allowsDirectUser relDef.directRestrictions (.userset o' r') hd.conditionName
          · simp [hAllow]
          · simp only [hAllow, ↓reduceIte, CheckOutcome.and_eq_denied, CheckOutcome.fromCond_eq_denied]
            by_cases hUnsat : evalTupleCond ce hd = .unsatisfied
            · exact Or.inl hUnsat
            · right
              simp only [Bool.and_eq_true, beq_iff_eq] at hObj
              exact hAll hd o' r' ⟨List.mem_cons_self .., hObj.1, hObj.2, hUser, hAllow⟩ hUnsat
    · exact ih (fun t o' r' hV hNU => hAll t o' r' ⟨List.mem_cons_of_mem hd hV.1, hV.2⟩ hNU)

theorem evalTtuTuples_allowed (m : AuthModel) (ce : CondEval) (o : ObjectRef) (tupleset computedRel : String)
    (step : ObjectRef → String → CheckOutcome) (ts : List Tuple)
    (h : evalTtuTuples m ce o tupleset computedRel step ts = .allowed) :
    ∃ t o', ValidTtuEdge m ts o tupleset computedRel t o' ∧
      evalTupleCond ce t = .satisfied ∧ step o' computedRel = .allowed := by
  induction ts with
  | nil => simp [evalTtuTuples] at h
  | cons t rest ih =>
    simp only [evalTtuTuples, CheckOutcome.or_eq_allowed] at h
    rcases h with hCur | hRest
    · cases hObj : (t.object == o && t.relation == tupleset)
      · simp [hObj] at hCur
      · simp only [hObj, ↓reduceIte] at hCur
        cases hTarget : isValidTtuTarget m o tupleset t.user t.conditionName with
        | none => simp [hTarget] at hCur
        | some o' =>
          simp only [hTarget] at hCur
          cases hRel : (m.findRelation o'.typeName computedRel).isSome
          · simp [hRel] at hCur
          · simp only [hRel, ↓reduceIte, CheckOutcome.and_eq_allowed] at hCur
            simp only [Bool.and_eq_true, beq_iff_eq] at hObj
            cases hUser : t.user with
            | wildcard _ => simp [isValidTtuTarget, hUser] at hTarget
            | userset _ _ => simp [isValidTtuTarget, hUser] at hTarget
            | direct ref =>
              have hRefEq : ref = o' := by
                have hTarget' := hTarget
                simp only [isValidTtuTarget, hUser] at hTarget'
                cases hFR : m.findRelation o.typeName tupleset with
                | none => simp [hFR] at hTarget'
                | some rd =>
                  simp only [hFR] at hTarget'
                  cases hA : allowsDirectUser rd.directRestrictions (.direct ref) t.conditionName
                  · simp [hA] at hTarget'
                  · simp only [hA, ↓reduceIte, Option.some.injEq] at hTarget'
                    exact hTarget'
              subst hRefEq
              rw [hUser] at hTarget
              exact ⟨t, ref,
                ⟨List.mem_cons_self .., hObj.1, hObj.2, hUser, hTarget, hRel⟩,
                CheckOutcome.fromCond_eq_allowed.mp hCur.1,
                hCur.2⟩
    · rcases ih hRest with ⟨t', o', hEdge, hSat, hStep⟩
      exact ⟨t', o', ⟨List.mem_cons_of_mem t hEdge.1, hEdge.2⟩, hSat, hStep⟩

theorem evalTtuTuples_denied (m : AuthModel) (ce : CondEval) (o : ObjectRef) (tupleset computedRel : String)
    (step : ObjectRef → String → CheckOutcome) (ts : List Tuple)
    (h : evalTtuTuples m ce o tupleset computedRel step ts = .denied) :
    ∀ t o', ValidTtuEdge m ts o tupleset computedRel t o' →
      evalTupleCond ce t ≠ .unsatisfied → step o' computedRel = .denied := by
  induction ts with
  | nil => intro t _ hE; cases hE.1
  | cons hd rest ih =>
    simp only [evalTtuTuples, CheckOutcome.or_eq_denied] at h
    rcases h with ⟨hCur, hRest⟩
    intro t o' hE hNotUnsat
    rcases List.mem_cons.mp hE.1 with hEq | hInRest
    · subst hEq
      rcases hE with ⟨_, hO, hR, hU, hValid, hRel⟩
      simp only [hO, hR, beq_self_eq_true, Bool.and_self, ↓reduceIte, hU, hValid, hRel,
        CheckOutcome.and_eq_denied, CheckOutcome.fromCond_eq_denied] at hCur
      rcases hCur with hUnsat | hStepD
      · exact False.elim (hNotUnsat hUnsat)
      · exact hStepD
    · exact ih hRest t o' ⟨hInRest, hE.2⟩ hNotUnsat

theorem evalTtuTuples_complete_allowed (m : AuthModel) (ce : CondEval) (o : ObjectRef) (tupleset computedRel : String)
    (step : ObjectRef → String → CheckOutcome) (ts : List Tuple)
    {t : Tuple} {o' : ObjectRef}
    (hE : ValidTtuEdge m ts o tupleset computedRel t o')
    (hSat : evalTupleCond ce t = .satisfied) (hStep : step o' computedRel = .allowed) :
    evalTtuTuples m ce o tupleset computedRel step ts = .allowed := by
  induction ts with
  | nil => cases hE.1
  | cons hd rest ih =>
    simp only [evalTtuTuples, CheckOutcome.or_eq_allowed]
    rcases List.mem_cons.mp hE.1 with hEq | hInRest
    · left
      subst hEq
      rcases hE with ⟨_, hO, hR, hU, hValid, hRel⟩
      simp [hO, hR, hU, hValid, hRel, hSat, hStep, CheckOutcome.fromCond, CheckOutcome.and]
    · right
      exact ih ⟨hInRest, hE.2⟩

theorem evalTtuTuples_complete_denied (m : AuthModel) (ce : CondEval) (o : ObjectRef) (tupleset computedRel : String)
    (step : ObjectRef → String → CheckOutcome) (ts : List Tuple)
    (hAll : ∀ t o', ValidTtuEdge m ts o tupleset computedRel t o' →
      evalTupleCond ce t ≠ .unsatisfied → step o' computedRel = .denied) :
    evalTtuTuples m ce o tupleset computedRel step ts = .denied := by
  induction ts with
  | nil => rfl
  | cons hd rest ih =>
    simp only [evalTtuTuples, CheckOutcome.or_eq_denied]
    constructor
    · cases hObj : (hd.object == o && hd.relation == tupleset)
      · simp
      · simp only [↓reduceIte]
        cases hTarget : isValidTtuTarget m o tupleset hd.user hd.conditionName with
        | none => rfl
        | some o' =>
          cases hRel : (m.findRelation o'.typeName computedRel).isSome
          · simp [hRel]
          · simp only [hRel, ↓reduceIte, CheckOutcome.and_eq_denied, CheckOutcome.fromCond_eq_denied]
            by_cases hUnsat : evalTupleCond ce hd = .unsatisfied
            · exact Or.inl hUnsat
            · right
              simp only [Bool.and_eq_true, beq_iff_eq] at hObj
              cases hUser : hd.user with
              | wildcard _ => simp [isValidTtuTarget, hUser] at hTarget
              | userset _ _ => simp [isValidTtuTarget, hUser] at hTarget
              | direct ref =>
                have hRefEq : ref = o' := by
                  have hTarget' := hTarget
                  simp only [isValidTtuTarget, hUser] at hTarget'
                  cases hFR : m.findRelation o.typeName tupleset with
                  | none => simp [hFR] at hTarget'
                  | some rd =>
                    simp only [hFR] at hTarget'
                    cases hA : allowsDirectUser rd.directRestrictions (.direct ref) hd.conditionName
                    · simp [hA] at hTarget'
                    · simp only [hA, ↓reduceIte, Option.some.injEq] at hTarget'
                      exact hTarget'
                subst hRefEq
                rw [hUser] at hTarget
                exact hAll hd ref ⟨List.mem_cons_self .., hObj.1, hObj.2, hUser, hTarget, hRel⟩ hUnsat
    · exact ih (fun t o' hE hNU => hAll t o' ⟨List.mem_cons_of_mem hd hE.1, hE.2⟩ hNU)

/-! ## O2 & O3: Soundness of `evalExprWith` and `evalCheck` (with conditions) -/

theorem evalExprWith_sound (m : AuthModel) (ts : List Tuple) (ce : CondEval)
    (u : UserRef) (o : ObjectRef) (r : String) (relDef : RelationDef)
    (step : ObjectRef → String → CheckOutcome)
    (hStepA : ∀ o' r', step o' r' = .allowed → Allows m ts ce u o' r')
    (hStepD : ∀ o' r', step o' r' = .denied → Denies m ts ce u o' r')
    (e : UsersetExpr) :
    (evalExprWith m (fullScanLookup ts) ce u o r relDef step e = .allowed → AllowsExpr m ts ce u o r relDef e) ∧
    (evalExprWith m (fullScanLookup ts) ce u o r relDef step e = .denied → DeniesExpr m ts ce u o r relDef e) := by
  induction e with
  | this =>
    constructor
    · intro h
      simp only [evalExprWith, fullScanLookup, CheckOutcome.or_eq_allowed] at h
      rcases h with hDirect | hUserset
      · exact Derives.allowDirect o r relDef (evalDirectTuples_allowed relDef ce u o r ts hDirect)
      · rcases evalUsersetTuples_allowed relDef ce o r step ts hUserset with ⟨t, o', r', hV, hSat, hStep⟩
        exact Derives.allowUserset o r relDef t o' r' hV hSat (hStepA o' r' hStep)
    · intro h
      simp only [evalExprWith, fullScanLookup, CheckOutcome.or_eq_denied] at h
      exact Derives.denyThis o r relDef
        (evalDirectTuples_denied relDef ce u o r ts h.1)
        (fun t o' r' hV hNU => hStepD o' r' (evalUsersetTuples_denied relDef ce o r step ts h.2 t o' r' hV hNU))
  | computed targetRel =>
    constructor
    · intro h; exact Derives.computed .allow o r relDef targetRel (hStepA o targetRel h)
    · intro h; exact Derives.computed .deny o r relDef targetRel (hStepD o targetRel h)
  | tupleToUserset tupleset computedRel =>
    constructor
    · intro h
      simp only [evalExprWith, fullScanLookup] at h
      rcases evalTtuTuples_allowed m ce o tupleset computedRel step ts h with ⟨t, o', hEdge, hSat, hStep⟩
      exact Derives.allowTtu o r relDef tupleset computedRel t o' hEdge hSat (hStepA o' computedRel hStep)
    · intro h
      simp only [evalExprWith, fullScanLookup] at h
      exact Derives.denyTtu o r relDef tupleset computedRel
        (fun t o' hEdge hNU => hStepD o' computedRel
          (evalTtuTuples_denied m ce o tupleset computedRel step ts h t o' hEdge hNU))
  | union e1 e2 ih1 ih2 =>
    constructor
    · intro h
      simp only [evalExprWith, CheckOutcome.or_eq_allowed] at h
      rcases h with h1 | h2
      · exact Derives.allowUnionLeft o r relDef e1 e2 (ih1.1 h1)
      · exact Derives.allowUnionRight o r relDef e1 e2 (ih2.1 h2)
    · intro h
      simp only [evalExprWith, CheckOutcome.or_eq_denied] at h
      exact Derives.denyUnion o r relDef e1 e2 (ih1.2 h.1) (ih2.2 h.2)
  | intersection e1 e2 ih1 ih2 =>
    constructor
    · intro h
      simp only [evalExprWith, CheckOutcome.and_eq_allowed] at h
      exact Derives.allowIntersection o r relDef e1 e2 (ih1.1 h.1) (ih2.1 h.2)
    · intro h
      simp only [evalExprWith, CheckOutcome.and_eq_denied] at h
      rcases h with h1 | h2
      · exact Derives.denyIntersectionLeft o r relDef e1 e2 (ih1.2 h1)
      · exact Derives.denyIntersectionRight o r relDef e1 e2 (ih2.2 h2)
  | exclusion base sub ihBase ihSub =>
    constructor
    · intro h
      simp only [evalExprWith, CheckOutcome.exclude_eq_allowed] at h
      exact Derives.allowExclusion o r relDef base sub (ihBase.1 h.1) (ihSub.2 h.2)
    · intro h
      simp only [evalExprWith, CheckOutcome.exclude_eq_denied] at h
      rcases h with hB | hS
      · exact Derives.denyExclusionBase o r relDef base sub (ihBase.2 hB)
      · exact Derives.denyExclusionSub o r relDef base sub (ihSub.1 hS)

theorem evalCheck_sound (m : AuthModel) (ts : List Tuple) (ce : CondEval) (fuel : Nat)
    (visited : List CheckNode) (u : UserRef) (o : ObjectRef) (r : String) :
    (evalCheck m ts ce fuel visited u o r = .allowed → Allows m ts ce u o r) ∧
    (evalCheck m ts ce fuel visited u o r = .denied → Denies m ts ce u o r) := by
  unfold evalCheck
  induction fuel generalizing visited o r with
  | zero =>
    constructor
    · intro h; simp only [evalCheckScoped] at h; split at h <;> cases h
    · intro h; simp only [evalCheckScoped] at h; split at h <;> cases h
  | succ fuel ih =>
    constructor
    · intro h
      simp only [evalCheckScoped] at h
      cases hVis : visited.contains ⟨o, r⟩
      · simp only [hVis, Bool.false_eq_true, ↓reduceIte] at h
        cases hFind : m.findRelation o.typeName r with
        | none => simp [hFind] at h
        | some relDef =>
          simp only [hFind] at h
          cases hRefl : (u == .userset o r)
          · simp only [hRefl, Bool.false_eq_true, ↓reduceIte] at h
            have hExpr := (evalExprWith_sound m ts ce u o r relDef
              (fun o' r' => evalCheckScoped m (fullScanLookup ts) ce fuel (⟨o, r⟩ :: visited) u o' r')
              (fun o' r' => (ih (⟨o, r⟩ :: visited) o' r').1)
              (fun o' r' => (ih (⟨o, r⟩ :: visited) o' r').2)
              relDef.rewrite).1 h
            exact Derives.allowNode o r relDef hFind hExpr
          · exact Derives.reflexive o r relDef hFind (beq_iff_eq.mp hRefl)
      · simp only [hVis, ↓reduceIte] at h; cases h
    · intro h
      simp only [evalCheckScoped] at h
      cases hVis : visited.contains ⟨o, r⟩
      · simp only [hVis, Bool.false_eq_true, ↓reduceIte] at h
        cases hFind : m.findRelation o.typeName r with
        | none => exact Derives.denyMissing o r hFind
        | some relDef =>
          simp only [hFind] at h
          cases hRefl : (u == .userset o r)
          · simp only [hRefl, Bool.false_eq_true, ↓reduceIte] at h
            have hExpr := (evalExprWith_sound m ts ce u o r relDef
              (fun o' r' => evalCheckScoped m (fullScanLookup ts) ce fuel (⟨o, r⟩ :: visited) u o' r')
              (fun o' r' => (ih (⟨o, r⟩ :: visited) o' r').1)
              (fun o' r' => (ih (⟨o, r⟩ :: visited) o' r').2)
              relDef.rewrite).2 h
            have hNe : u ≠ .userset o r := by
              intro hEq; rw [hEq] at hRefl; simp at hRefl
            exact Derives.denyNode o r relDef hNe hFind hExpr
          · simp [hRefl] at h
      · simp only [hVis, ↓reduceIte] at h; cases h

theorem evalCheck_sound_allowed {m : AuthModel} {ts : List Tuple} {ce : CondEval} {fuel : Nat}
    {visited : List CheckNode} {u : UserRef} {o : ObjectRef} {r : String}
    (h : evalCheck m ts ce fuel visited u o r = .allowed) : Allows m ts ce u o r :=
  (evalCheck_sound m ts ce fuel visited u o r).1 h

theorem evalCheck_sound_denied {m : AuthModel} {ts : List Tuple} {ce : CondEval} {fuel : Nat}
    {visited : List CheckNode} {u : UserRef} {o : ObjectRef} {r : String}
    (h : evalCheck m ts ce fuel visited u o r = .denied) : Denies m ts ce u o r :=
  (evalCheck_sound m ts ce fuel visited u o r).2 h

theorem check_sound {m : AuthModel} {ts : List Tuple} {ce : CondEval} {fuel : Nat}
    {u : UserRef} {o : ObjectRef} {r : String}
    (h : check m ts ce fuel u o r = true) : Allows m ts ce u o r := by
  unfold check at h
  cases hRes : evalCheck m ts ce fuel [] u o r with
  | allowed => exact evalCheck_sound_allowed hRes
  | denied => simp [hRes, CheckOutcome.toBool] at h
  | cycle => simp [hRes, CheckOutcome.toBool] at h
  | depthExceeded => simp [hRes, CheckOutcome.toBool] at h
  | conditionError => simp [hRes, CheckOutcome.toBool] at h

/-! ## O4: Completeness of `evalCheck` on every bounded cycle-free derivation -/

def polarityOutcome : Polarity → CheckOutcome
  | .allow => .allowed
  | .deny => .denied

theorem evalCheck_complete {m : AuthModel} {ts : List Tuple} {ce : CondEval} {u : UserRef}
    {fuel : Nat} {visited : List CheckNode} {p : Polarity} {j : Judgment}
    (h : DerivesWithin m ts ce u fuel visited p j) :
    match j with
    | .node o r => evalCheck m ts ce fuel visited u o r = polarityOutcome p
    | .expr o r relDef e =>
      evalExprWith m (fullScanLookup ts) ce u o r relDef
        (fun o' r' => evalCheck m ts ce fuel visited u o' r') e = polarityOutcome p := by
  induction h with
  | reflexive fuel visited o r relDef hVis hFind hEq =>
    simp only [evalCheck, evalCheckScoped, hVis, Bool.false_eq_true, ↓reduceIte, hFind, hEq,
      beq_self_eq_true, polarityOutcome]
  | allowNode fuel visited o r relDef hVis hFind _ ih =>
    simp only [evalCheck, evalCheckScoped, hVis, Bool.false_eq_true, ↓reduceIte, hFind]
    cases (u == .userset o r)
    · simp only [Bool.false_eq_true, ↓reduceIte]
      exact ih
    · rfl
  | denyMissing fuel visited o r hVis hNone =>
    simp only [evalCheck, evalCheckScoped, hVis, Bool.false_eq_true, ↓reduceIte, hNone, polarityOutcome]
  | denyNode fuel visited o r relDef hVis hNe hFind _ ih =>
    have hBeq : (u == .userset o r) = false := beq_false_of_ne hNe
    simp only [evalCheck, evalCheckScoped, hVis, Bool.false_eq_true, ↓reduceIte, hFind, hBeq]
    exact ih
  | allowDirect fuel visited o r relDef hDM =>
    simp only [evalExprWith, fullScanLookup, CheckOutcome.or_eq_allowed, polarityOutcome]
    exact Or.inl (evalDirectTuples_complete_allowed relDef ce u o r ts hDM)
  | allowUserset fuel visited o r relDef t o' r' hV hSat _ ih =>
    simp only [evalExprWith, fullScanLookup, CheckOutcome.or_eq_allowed, polarityOutcome]
    exact Or.inr (evalUsersetTuples_complete_allowed relDef ce o r _ ts hV hSat ih)
  | denyThis fuel visited o r relDef hRef _ ih =>
    simp only [evalExprWith, fullScanLookup, CheckOutcome.or_eq_denied, polarityOutcome]
    exact ⟨evalDirectTuples_complete_denied relDef ce u o r ts hRef,
           evalUsersetTuples_complete_denied relDef ce o r _ ts ih⟩
  | computed fuel visited p o r relDef targetRel _ ih =>
    simp only [evalExprWith]; exact ih
  | allowTtu fuel visited o r relDef tupleset computedRel t o' hEdge hSat _ ih =>
    simp only [evalExprWith, fullScanLookup, polarityOutcome]
    exact evalTtuTuples_complete_allowed m ce o tupleset computedRel _ ts hEdge hSat ih
  | denyTtu fuel visited o r relDef tupleset computedRel _ ih =>
    simp only [evalExprWith, fullScanLookup, polarityOutcome]
    exact evalTtuTuples_complete_denied m ce o tupleset computedRel _ ts ih
  | allowUnionLeft fuel visited o r relDef e1 e2 _ ih =>
    simp only [evalExprWith, CheckOutcome.or_eq_allowed, polarityOutcome]; exact Or.inl ih
  | allowUnionRight fuel visited o r relDef e1 e2 _ ih =>
    simp only [evalExprWith, CheckOutcome.or_eq_allowed, polarityOutcome]; exact Or.inr ih
  | denyUnion fuel visited o r relDef e1 e2 _ _ ih1 ih2 =>
    simp only [evalExprWith, CheckOutcome.or_eq_denied, polarityOutcome]; exact ⟨ih1, ih2⟩
  | allowIntersection fuel visited o r relDef e1 e2 _ _ ih1 ih2 =>
    simp only [evalExprWith, CheckOutcome.and_eq_allowed, polarityOutcome]; exact ⟨ih1, ih2⟩
  | denyIntersectionLeft fuel visited o r relDef e1 e2 _ ih =>
    simp only [evalExprWith, CheckOutcome.and_eq_denied, polarityOutcome]; exact Or.inl ih
  | denyIntersectionRight fuel visited o r relDef e1 e2 _ ih =>
    simp only [evalExprWith, CheckOutcome.and_eq_denied, polarityOutcome]; exact Or.inr ih
  | allowExclusion fuel visited o r relDef base sub _ _ ihB ihS =>
    simp only [evalExprWith, CheckOutcome.exclude_eq_allowed, polarityOutcome]; exact ⟨ihB, ihS⟩
  | denyExclusionBase fuel visited o r relDef base sub _ ih =>
    simp only [evalExprWith, CheckOutcome.exclude_eq_denied, polarityOutcome]; exact Or.inl ih
  | denyExclusionSub fuel visited o r relDef base sub _ ih =>
    simp only [evalExprWith, CheckOutcome.exclude_eq_denied, polarityOutcome]; exact Or.inr ih

theorem evalCheck_complete_allows {m : AuthModel} {ts : List Tuple} {ce : CondEval} {u : UserRef}
    {fuel : Nat} {visited : List CheckNode} {o : ObjectRef} {r : String}
    (h : DerivesWithin m ts ce u fuel visited .allow (.node o r)) :
    evalCheck m ts ce fuel visited u o r = .allowed :=
  evalCheck_complete h

theorem evalCheck_complete_denies {m : AuthModel} {ts : List Tuple} {ce : CondEval} {u : UserRef}
    {fuel : Nat} {visited : List CheckNode} {o : ObjectRef} {r : String}
    (h : DerivesWithin m ts ce u fuel visited .deny (.node o r)) :
    evalCheck m ts ce fuel visited u o r = .denied :=
  evalCheck_complete h

/-! ## O6: Cycle, depth, and condition-error safety through exclusion (`but not`) -/

theorem exclusion_cycle_safe (m : AuthModel) (lookup : ScopedLookup) (ce : CondEval)
    (u : UserRef) (o : ObjectRef) (r : String) (relDef : RelationDef)
    (step : ObjectRef → String → CheckOutcome) (base sub : UsersetExpr)
    (hSubCycle : evalExprWith m lookup ce u o r relDef step sub = .cycle) :
    (evalExprWith m lookup ce u o r relDef step (.exclusion base sub)).toBool = false := by
  simp only [evalExprWith, hSubCycle]
  exact CheckOutcome.exclude_cycle_toBool_false _

theorem exclusion_depth_safe (m : AuthModel) (lookup : ScopedLookup) (ce : CondEval)
    (u : UserRef) (o : ObjectRef) (r : String) (relDef : RelationDef)
    (step : ObjectRef → String → CheckOutcome) (base sub : UsersetExpr)
    (hSubDepth : evalExprWith m lookup ce u o r relDef step sub = .depthExceeded) :
    (evalExprWith m lookup ce u o r relDef step (.exclusion base sub)).toBool = false := by
  simp only [evalExprWith, hSubDepth]
  exact CheckOutcome.exclude_depth_toBool_false _

theorem exclusion_condError_safe (m : AuthModel) (lookup : ScopedLookup) (ce : CondEval)
    (u : UserRef) (o : ObjectRef) (r : String) (relDef : RelationDef)
    (step : ObjectRef → String → CheckOutcome) (base sub : UsersetExpr)
    (hSubErr : evalExprWith m lookup ce u o r relDef step sub = .conditionError) :
    (evalExprWith m lookup ce u o r relDef step (.exclusion base sub)).toBool = false := by
  simp only [evalExprWith, hSubErr]
  exact CheckOutcome.exclude_condError_toBool_false _

def trueButNotCycleModel : AuthModel :=
  { types := [
      { name := "user", relations := [] },
      { name := "document", relations := [
          { name := "restricted", rewrite := .this,
            directRestrictions := [.directType "user", .usersetType "document" "viewer"] },
          { name := "viewer", rewrite := .exclusion .this (.computed "restricted"),
            directRestrictions := [.directType "user"] }
        ] }
    ] }

def trueButNotCycleTuples : List Tuple :=
  [ { object := ⟨"document", "1"⟩, relation := "viewer", user := .direct ⟨"user", "jon"⟩ },
    { object := ⟨"document", "1"⟩, relation := "restricted", user := .userset ⟨"document", "1"⟩ "viewer" } ]

theorem true_butnot_cycle_returns_false :
    check trueButNotCycleModel trueButNotCycleTuples alwaysSatisfiedCond defaultMaxDepth
      (.direct ⟨"user", "jon"⟩) ⟨"document", "1"⟩ "viewer" = false := by
  decide

/-! ## O7 & O8: `Check` ↔ `ListObjects` and `Check` ↔ `ListUsers` equivalence -/

theorem listObjects_iff_check (m : AuthModel) (ts : List Tuple) (ce : CondEval) (fuel : Nat)
    (u : UserRef) (targetType r : String) (o : ObjectRef) :
    o ∈ listObjects m ts ce fuel u targetType r ↔
    o ∈ candidateObjectsOfType ts targetType ∧ check m ts ce fuel u o r = true := by
  unfold listObjects
  exact List.mem_filter

theorem listUsersConcrete_iff_check (m : AuthModel) (ts : List Tuple) (ce : CondEval) (fuel : Nat)
    (o : ObjectRef) (r targetType : String) (u : ObjectRef) :
    u ∈ listUsersConcrete m ts ce fuel o r targetType ↔
    u ∈ candidateUsersOfType ts targetType ∧ check m ts ce fuel (.direct u) o r = true := by
  unfold listUsersConcrete
  exact List.mem_filter

/-! ## O9: Multi-tenant isolation (write, delete, and atomic batch) -/

theorem tuplesForTenant_write_other (store : List TenantTuple)
    {tenantA tenantB : String} (hNe : tenantA ≠ tenantB) (t : Tuple) :
    tuplesForTenant (writeTenant store tenantB t) tenantA = tuplesForTenant store tenantA := by
  unfold writeTenant tuplesForTenant
  dsimp only
  split
  · rfl
  · have hEq : (tenantB == tenantA) = false := beq_false_of_ne (Ne.symm hNe)
    simp [hEq]

theorem tuplesForTenant_delete_other (store : List TenantTuple)
    {tenantA tenantB : String} (hNe : tenantA ≠ tenantB) (t : Tuple) :
    tuplesForTenant (deleteTenant store tenantB t) tenantA = tuplesForTenant store tenantA := by
  unfold deleteTenant tuplesForTenant
  congr 1
  induction store with
  | nil => rfl
  | cons tt rest ih =>
    simp only [List.filter_cons]
    by_cases hMatch : tt = ⟨tenantB, t⟩
    · subst hMatch
      have hT : (tenantB == tenantA) = false := beq_false_of_ne (Ne.symm hNe)
      simp [hT, ih]
    · have hNeB : (tt != ⟨tenantB, t⟩) = true := bne_iff_ne.mpr hMatch
      simp only [hNeB, ↓reduceIte, List.filter_cons]
      cases (tt.tenantId == tenantA) <;> simp [ih]

theorem tuplesForTenant_foldl_delete_other (deletes : List Tuple) (store : List TenantTuple)
    {tenantA tenantB : String} (hNe : tenantA ≠ tenantB) :
    tuplesForTenant (deletes.foldl (fun acc t => deleteTenant acc tenantB t) store) tenantA =
    tuplesForTenant store tenantA := by
  induction deletes generalizing store with
  | nil => rfl
  | cons d rest ih =>
    simp only [List.foldl_cons]
    rw [ih (deleteTenant store tenantB d), tuplesForTenant_delete_other store hNe d]

theorem tuplesForTenant_foldl_write_other (writes : List Tuple) (store : List TenantTuple)
    {tenantA tenantB : String} (hNe : tenantA ≠ tenantB) :
    tuplesForTenant (writes.foldl (fun acc t => writeTenant acc tenantB t) store) tenantA =
    tuplesForTenant store tenantA := by
  induction writes generalizing store with
  | nil => rfl
  | cons w rest ih =>
    simp only [List.foldl_cons]
    rw [ih (writeTenant store tenantB w), tuplesForTenant_write_other store hNe w]

theorem tuplesForTenant_batch_other (store : List TenantTuple)
    {tenantA tenantB : String} (hNe : tenantA ≠ tenantB) (writes deletes : List Tuple) :
    tuplesForTenant (mutateBatchTenant store tenantB writes deletes) tenantA =
    tuplesForTenant store tenantA := by
  unfold mutateBatchTenant
  rw [tuplesForTenant_foldl_write_other writes _ hNe, tuplesForTenant_foldl_delete_other deletes store hNe]

theorem tenant_isolation_write (m : AuthModel) (store : List TenantTuple) (ce : CondEval)
    {tenantA tenantB : String} (hNe : tenantA ≠ tenantB) (t : Tuple)
    (fuel : Nat) (u : UserRef) (o : ObjectRef) (r : String) :
    checkTenant m (writeTenant store tenantB t) ce tenantA fuel u o r =
    checkTenant m store ce tenantA fuel u o r := by
  unfold checkTenant
  rw [tuplesForTenant_write_other store hNe t]

theorem tenant_isolation_delete (m : AuthModel) (store : List TenantTuple) (ce : CondEval)
    {tenantA tenantB : String} (hNe : tenantA ≠ tenantB) (t : Tuple)
    (fuel : Nat) (u : UserRef) (o : ObjectRef) (r : String) :
    checkTenant m (deleteTenant store tenantB t) ce tenantA fuel u o r =
    checkTenant m store ce tenantA fuel u o r := by
  unfold checkTenant
  rw [tuplesForTenant_delete_other store hNe t]

theorem tenant_isolation_batch (m : AuthModel) (store : List TenantTuple) (ce : CondEval)
    {tenantA tenantB : String} (hNe : tenantA ≠ tenantB) (writes deletes : List Tuple)
    (fuel : Nat) (u : UserRef) (o : ObjectRef) (r : String) :
    checkTenant m (mutateBatchTenant store tenantB writes deletes) ce tenantA fuel u o r =
    checkTenant m store ce tenantA fuel u o r := by
  unfold checkTenant
  rw [tuplesForTenant_batch_other store hNe writes deletes]

theorem tenant_isolation_listObjects_write (m : AuthModel) (store : List TenantTuple) (ce : CondEval)
    {tenantA tenantB : String} (hNe : tenantA ≠ tenantB) (t : Tuple)
    (fuel : Nat) (u : UserRef) (targetType r : String) :
    listObjectsTenant m (writeTenant store tenantB t) ce tenantA fuel u targetType r =
    listObjectsTenant m store ce tenantA fuel u targetType r := by
  unfold listObjectsTenant
  rw [tuplesForTenant_write_other store hNe t]

theorem tenant_isolation_listUsers_write (m : AuthModel) (store : List TenantTuple) (ce : CondEval)
    {tenantA tenantB : String} (hNe : tenantA ≠ tenantB) (t : Tuple)
    (fuel : Nat) (o : ObjectRef) (r targetType : String) :
    listUsersTenant m (writeTenant store tenantB t) ce tenantA fuel o r targetType =
    listUsersTenant m store ce tenantA fuel o r targetType := by
  unfold listUsersTenant
  rw [tuplesForTenant_write_other store hNe t]

/-! ## O10b: Direct grant & immediate revocation witness -/

def simpleDirectModel : AuthModel :=
  { types := [
      { name := "user", relations := [] },
      { name := "document", relations := [
          { name := "viewer", rewrite := .this, directRestrictions := [.directType "user"] }
        ] }
    ] }

theorem direct_write_grants_and_delete_revokes :
    let t : Tuple := { object := ⟨"document", "1"⟩, relation := "viewer", user := .direct ⟨"user", "alice"⟩ }
    let s0 : List TenantTuple := []
    let s1 := writeTenant s0 "acme" t
    let s2 := deleteTenant s1 "acme" t
    checkTenant simpleDirectModel s0 alwaysSatisfiedCond "acme" defaultMaxDepth (.direct ⟨"user", "alice"⟩) ⟨"document", "1"⟩ "viewer" = false ∧
    checkTenant simpleDirectModel s1 alwaysSatisfiedCond "acme" defaultMaxDepth (.direct ⟨"user", "alice"⟩) ⟨"document", "1"⟩ "viewer" = true ∧
    checkTenant simpleDirectModel s2 alwaysSatisfiedCond "acme" defaultMaxDepth (.direct ⟨"user", "alice"⟩) ⟨"document", "1"⟩ "viewer" = false := by
  decide

/-! ## O11: Type- and condition-restriction non-escalation -/

theorem evalDirectTuples_cons_invalid (m : AuthModel) (t : Tuple) (ts : List Tuple) (ce : CondEval)
    (hInv : isDirectlyPermitted m t = false)
    (u : UserRef) (o : ObjectRef) (r : String) (relDef : RelationDef)
    (hFind : m.findRelation o.typeName r = some relDef) :
    evalDirectTuples relDef ce u o r (t :: ts) = evalDirectTuples relDef ce u o r ts := by
  simp only [evalDirectTuples]
  have hHead : (if t.object == o && t.relation == r &&
      allowsDirectUser relDef.directRestrictions t.user t.conditionName &&
      userMatchesDirectOrWildcard u t.user then
      CheckOutcome.fromCond (evalTupleCond ce t) else .denied) = .denied := by
    cases hO : (t.object == o)
    · simp
    · cases hR : (t.relation == r)
      · simp
      · have hOEq := beq_iff_eq.mp hO
        have hREq := beq_iff_eq.mp hR
        have hAllowF : allowsDirectUser relDef.directRestrictions t.user t.conditionName = false := by
          simp only [isDirectlyPermitted, hOEq, hREq, hFind] at hInv
          exact hInv
        simp [hAllowF]
  exact (congrArg (fun x => CheckOutcome.or x (evalDirectTuples relDef ce u o r ts)) hHead).trans
    (CheckOutcome.or_denied_left _)

theorem evalUsersetTuples_cons_invalid (m : AuthModel) (t : Tuple) (ts : List Tuple) (ce : CondEval)
    (hInv : isDirectlyPermitted m t = false)
    (o : ObjectRef) (r : String) (relDef : RelationDef)
    (hFind : m.findRelation o.typeName r = some relDef)
    (step : ObjectRef → String → CheckOutcome) :
    evalUsersetTuples relDef ce o r step (t :: ts) = evalUsersetTuples relDef ce o r step ts := by
  simp only [evalUsersetTuples]
  have hHead : (if t.object == o && t.relation == r then
      match t.user with
      | .userset o' r' =>
        if allowsDirectUser relDef.directRestrictions (.userset o' r') t.conditionName then
          CheckOutcome.and (CheckOutcome.fromCond (evalTupleCond ce t)) (step o' r')
        else .denied
      | _ => .denied
    else .denied) = .denied := by
    cases hObj : (t.object == o && t.relation == r)
    · simp
    · simp only [↓reduceIte]
      simp only [Bool.and_eq_true, beq_iff_eq] at hObj
      rcases hObj with ⟨hO, hR⟩
      cases hU : t.user with
      | direct _ => rfl
      | wildcard _ => rfl
      | userset o' r' =>
        have hInv' : allowsDirectUser relDef.directRestrictions (.userset o' r') t.conditionName = false := by
          simp only [isDirectlyPermitted, hO, hR, hFind, hU] at hInv
          exact hInv
        simp [hInv']
  exact (congrArg (fun x => CheckOutcome.or x (evalUsersetTuples relDef ce o r step ts)) hHead).trans
    (CheckOutcome.or_denied_left _)

theorem evalTtuTuples_cons_invalid (m : AuthModel) (t : Tuple) (ts : List Tuple) (ce : CondEval)
    (hInv : isDirectlyPermitted m t = false)
    (o : ObjectRef) (tupleset computedRel : String)
    (step : ObjectRef → String → CheckOutcome) :
    evalTtuTuples m ce o tupleset computedRel step (t :: ts) =
    evalTtuTuples m ce o tupleset computedRel step ts := by
  simp only [evalTtuTuples]
  have hHead : (if t.object == o && t.relation == tupleset then
      match isValidTtuTarget m o tupleset t.user t.conditionName with
      | some o' =>
        if (m.findRelation o'.typeName computedRel).isSome then
          CheckOutcome.and (CheckOutcome.fromCond (evalTupleCond ce t)) (step o' computedRel)
        else .denied
      | none => .denied
    else .denied) = .denied := by
    cases hObj : (t.object == o && t.relation == tupleset)
    · simp
    · simp only [↓reduceIte]
      simp only [Bool.and_eq_true, beq_iff_eq] at hObj
      rcases hObj with ⟨hO, hR⟩
      cases hU : t.user with
      | wildcard _ => simp [isValidTtuTarget]
      | userset _ _ => simp [isValidTtuTarget]
      | direct target =>
        simp only [isDirectlyPermitted, hO, hR, hU] at hInv
        simp only [isValidTtuTarget]
        cases hFind : m.findRelation o.typeName tupleset with
        | none => rfl
        | some rd =>
          simp only [hFind] at hInv
          simp [hInv]
  exact (congrArg (fun x => CheckOutcome.or x (evalTtuTuples m ce o tupleset computedRel step ts)) hHead).trans
    (CheckOutcome.or_denied_left _)

theorem evalExprWith_cons_invalid (m : AuthModel) (t : Tuple) (ts : List Tuple) (ce : CondEval)
    (hInv : isDirectlyPermitted m t = false)
    (u : UserRef) (o : ObjectRef) (r : String) (relDef : RelationDef)
    (hFind : m.findRelation o.typeName r = some relDef)
    (step1 step2 : ObjectRef → String → CheckOutcome)
    (hStep : ∀ o' r', step1 o' r' = step2 o' r') (e : UsersetExpr) :
    evalExprWith m (fullScanLookup (t :: ts)) ce u o r relDef step1 e =
    evalExprWith m (fullScanLookup ts) ce u o r relDef step2 e := by
  induction e with
  | this =>
    simp only [evalExprWith, fullScanLookup]
    rw [evalDirectTuples_cons_invalid m t ts ce hInv u o r relDef hFind]
    rw [evalUsersetTuples_cons_invalid m t ts ce hInv o r relDef hFind step1]
    have hFun : step1 = step2 := funext fun o' => funext fun r' => hStep o' r'
    rw [hFun]
  | computed targetRel =>
    simp only [evalExprWith]; exact hStep o targetRel
  | tupleToUserset tupleset computedRel =>
    simp only [evalExprWith, fullScanLookup]
    rw [evalTtuTuples_cons_invalid m t ts ce hInv o tupleset computedRel step1]
    have hFun : step1 = step2 := funext fun o' => funext fun r' => hStep o' r'
    rw [hFun]
  | union e1 e2 ih1 ih2 => simp only [evalExprWith, ih1, ih2]
  | intersection e1 e2 ih1 ih2 => simp only [evalExprWith, ih1, ih2]
  | exclusion base sub ihB ihS => simp only [evalExprWith, ihB, ihS]

theorem invalid_direct_tuple_no_escalation_eval (m : AuthModel) (t : Tuple) (ts : List Tuple) (ce : CondEval)
    (hInv : isDirectlyPermitted m t = false)
    (fuel : Nat) (visited : List CheckNode) (u : UserRef) (o : ObjectRef) (r : String) :
    evalCheck m (t :: ts) ce fuel visited u o r = evalCheck m ts ce fuel visited u o r := by
  unfold evalCheck
  induction fuel generalizing visited o r with
  | zero => rfl
  | succ fuel ih =>
    simp only [evalCheckScoped]
    cases visited.contains ⟨o, r⟩
    · simp only [Bool.false_eq_true, ↓reduceIte]
      cases hFind : m.findRelation o.typeName r with
      | none => rfl
      | some relDef =>
        cases (u == .userset o r)
        · simp only [Bool.false_eq_true, ↓reduceIte]
          exact evalExprWith_cons_invalid m t ts ce hInv u o r relDef hFind
            (fun o' r' => evalCheckScoped m (fullScanLookup (t :: ts)) ce fuel (⟨o, r⟩ :: visited) u o' r')
            (fun o' r' => evalCheckScoped m (fullScanLookup ts) ce fuel (⟨o, r⟩ :: visited) u o' r')
            (fun o' r' => ih (⟨o, r⟩ :: visited) o' r')
            relDef.rewrite
        · rfl
    · rfl

theorem invalid_direct_tuple_no_escalation (m : AuthModel) (t : Tuple) (ts : List Tuple) (ce : CondEval)
    (hInv : isDirectlyPermitted m t = false)
    (fuel : Nat) (u : UserRef) (o : ObjectRef) (r : String) :
    check m (t :: ts) ce fuel u o r = check m ts ce fuel u o r := by
  unfold check
  rw [invalid_direct_tuple_no_escalation_eval m t ts ce hInv fuel [] u o r]

/-! ## O12: Consistency token monotonicity & stale-cache rejection -/

theorem versioned_commit_tuples (s : VersionedStore) (next : List TenantTuple) :
    (s.commit next).tuples = next := by
  unfold VersionedStore.commit
  split
  · rename_i h; exact h.symm
  · rfl

/-- The version is strictly larger exactly when the tuples changed. -/
theorem versioned_commit_increases_iff (s : VersionedStore) (next : List TenantTuple) :
    s.version < (s.commit next).version ↔ next ≠ s.tuples := by
  unfold VersionedStore.commit
  split <;> simp_all

theorem versioned_commit_noop (s : VersionedStore) : s.commit s.tuples = s := by
  simp [VersionedStore.commit]

theorem versioned_write_strictly_increases (s : VersionedStore) (tenantId : String) (t : Tuple)
    (hChanged : writeTenant s.tuples tenantId t ≠ s.tuples) :
    s.version < (s.write tenantId t).version :=
  (versioned_commit_increases_iff s _).2 hChanged

/-- Writing a tuple that is already stored leaves the version and the tuples alone. -/
theorem versioned_duplicate_write_noop (s : VersionedStore) (tenantId : String) (t : Tuple)
    (hPresent : s.tuples.contains ⟨tenantId, t⟩ = true) :
    s.write tenantId t = s := by
  unfold VersionedStore.write
  have : writeTenant s.tuples tenantId t = s.tuples := by
    simp only [writeTenant, hPresent, ↓reduceIte]
  rw [this]
  exact versioned_commit_noop s

theorem versioned_delete_strictly_increases (s : VersionedStore) (tenantId : String) (t : Tuple)
    (hChanged : deleteTenant s.tuples tenantId t ≠ s.tuples) :
    s.version < (s.delete tenantId t).version :=
  (versioned_commit_increases_iff s _).2 hChanged

/-- Deleting a tuple that is not stored leaves the version and the tuples alone. -/
theorem versioned_missing_delete_noop (s : VersionedStore) (tenantId : String) (t : Tuple)
    (hMissing : (⟨tenantId, t⟩ : TenantTuple) ∉ s.tuples) :
    s.delete tenantId t = s := by
  unfold VersionedStore.delete
  have : deleteTenant s.tuples tenantId t = s.tuples := by
    unfold deleteTenant
    rw [List.filter_eq_self]
    intro tt hMem
    simp only [bne_iff_ne, ne_eq]
    intro hEq
    exact hMissing (hEq ▸ hMem)
  rw [this]
  exact versioned_commit_noop s

theorem versioned_batch_strictly_increases (s : VersionedStore) (tenantId : String)
    (writes deletes : List Tuple)
    (hChanged : mutateBatchTenant s.tuples tenantId writes deletes ≠ s.tuples) :
    s.version < (s.mutateBatch tenantId writes deletes).version :=
  (versioned_commit_increases_iff s _).2 hChanged

theorem versioned_empty_batch_noop (s : VersionedStore) (tenantId : String) :
    s.mutateBatch tenantId [] [] = s :=
  versioned_commit_noop s

/-- A cached verdict that was valid before a commit is valid after it: either nothing changed, or
    the version moved and the entry no longer matches. -/
theorem versioned_commit_preserves_validity (m : AuthModel) (ce : CondEval) (s : VersionedStore)
    (next : List TenantTuple) (entry : CacheEntry)
    (hOld : entry.version ≤ s.version)
    (hValid : CacheEntryValidFor m ce s entry) :
    CacheEntryValidFor m ce (s.commit next) entry := by
  unfold VersionedStore.commit
  split
  · exact hValid
  · intro hVer
    simp only at hVer
    omega

theorem versioned_cache_no_stale_read (m : AuthModel) (ce : CondEval) (s : VersionedStore)
    (minToken : Nat) (entry : CacheEntry)
    (tenantId : String) (fuel : Nat) (u : UserRef) (o : ObjectRef) (r : String)
    (v : Bool)
    (hValid : CacheEntryValidFor m ce s entry)
    (hHit : lookupCachedCheck s minToken entry tenantId fuel u o r = some v) :
    v = checkTenant m s.tuples ce tenantId fuel u o r ∧ minToken ≤ entry.version := by
  unfold lookupCachedCheck at hHit
  split at hHit
  · rename_i hCond
    cases hHit
    simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at hCond
    rcases hCond with ⟨⟨⟨⟨⟨⟨hTenant, hFuel⟩, hUser⟩, hObj⟩, hRel⟩, hMin⟩, hVer⟩
    have hFresh := hValid hVer
    rw [hTenant, hFuel, hUser, hObj, hRel] at hFresh
    exact ⟨hFresh, hMin⟩
  · cases hHit

theorem versioned_cache_invalidated_after_delete (s : VersionedStore) (tenantId : String) (t : Tuple)
    (minToken : Nat) (entry : CacheEntry)
    (hOld : entry.version = s.version)
    (hChanged : deleteTenant s.tuples tenantId t ≠ s.tuples)
    (qTenant : String) (fuel : Nat) (u : UserRef) (o : ObjectRef) (r : String) :
    lookupCachedCheck (s.delete tenantId t) minToken entry qTenant fuel u o r = none := by
  have hLt := versioned_delete_strictly_increases s tenantId t hChanged
  unfold lookupCachedCheck
  have hNe : (entry.version == (s.delete tenantId t).version) = false :=
    beq_false_of_ne (by omega)
  simp [hNe]

/-! ## O13: Expand direct leaf soundness -/

theorem expand_direct_leaf_sound (m : AuthModel) (ts : List Tuple) (o : ObjectRef) (r : String)
    (relDef : RelationDef) (users : List UserRef) (u : UserRef)
    (hFind : m.findRelation o.typeName r = some relDef)
    (hThis : relDef.rewrite = .this)
    (hExp : expand m ts o r = some (.leaf users))
    (hMem : u ∈ users) :
    ∃ t ∈ ts, t.object = o ∧ t.relation = r ∧ t.user = u ∧
      allowsDirectUser relDef.directRestrictions u t.conditionName = true := by
  simp only [expand, hFind, hThis, expandExpr, Option.some.injEq, ExpandTree.leaf.injEq] at hExp
  subst hExp
  unfold directUsersFor at hMem
  rw [List.mem_map] at hMem
  rcases hMem with ⟨t, hFilt, hUserEq⟩
  rw [List.mem_filter] at hFilt
  rcases hFilt with ⟨hInTs, hPred⟩
  simp only [Bool.and_eq_true, beq_iff_eq] at hPred
  rcases hPred with ⟨⟨hO, hR⟩, hAllow⟩
  subst hUserEq
  exact ⟨t, hInTs, hO, hR, rfl, hAllow⟩

/-! ## O14: Scoped indexed `(object, relation)` lookup equals full-list evaluation -/

theorem evalDirectTuples_filter (relDef : RelationDef) (ce : CondEval)
    (u : UserRef) (o : ObjectRef) (r : String) (ts : List Tuple) :
    evalDirectTuples relDef ce u o r (ts.filter (fun t => t.object == o && t.relation == r)) =
    evalDirectTuples relDef ce u o r ts := by
  induction ts with
  | nil => rfl
  | cons t rest ih =>
    simp only [List.filter_cons]
    cases hMatch : (t.object == o && t.relation == r)
    · simp only [Bool.false_eq_true, ↓reduceIte, evalDirectTuples]
      have hHead : (if t.object == o && t.relation == r &&
          allowsDirectUser relDef.directRestrictions t.user t.conditionName &&
          userMatchesDirectOrWildcard u t.user then
          CheckOutcome.fromCond (evalTupleCond ce t) else .denied) = .denied := by
        simp [hMatch]
      rw [ih]
      exact ((congrArg (fun x => CheckOutcome.or x (evalDirectTuples relDef ce u o r rest)) hHead).trans
        (CheckOutcome.or_denied_left _)).symm
    · simp only [↓reduceIte, evalDirectTuples, ih]

theorem evalUsersetTuples_filter (relDef : RelationDef) (ce : CondEval) (o : ObjectRef) (r : String)
    (step : ObjectRef → String → CheckOutcome) (ts : List Tuple) :
    evalUsersetTuples relDef ce o r step (ts.filter (fun t => t.object == o && t.relation == r)) =
    evalUsersetTuples relDef ce o r step ts := by
  induction ts with
  | nil => rfl
  | cons t rest ih =>
    simp only [List.filter_cons]
    cases hMatch : (t.object == o && t.relation == r)
    · simp only [Bool.false_eq_true, ↓reduceIte, evalUsersetTuples]
      have hHead : (if t.object == o && t.relation == r then
          match t.user with
          | .userset o' r' =>
            if allowsDirectUser relDef.directRestrictions (.userset o' r') t.conditionName then
              CheckOutcome.and (CheckOutcome.fromCond (evalTupleCond ce t)) (step o' r')
            else .denied
          | _ => .denied
        else .denied) = .denied := by
        simp [hMatch]
      rw [ih]
      exact ((congrArg (fun x => CheckOutcome.or x (evalUsersetTuples relDef ce o r step rest)) hHead).trans
        (CheckOutcome.or_denied_left _)).symm
    · simp only [↓reduceIte, evalUsersetTuples, ih]

theorem evalTtuTuples_filter (m : AuthModel) (ce : CondEval) (o : ObjectRef) (tupleset computedRel : String)
    (step : ObjectRef → String → CheckOutcome) (ts : List Tuple) :
    evalTtuTuples m ce o tupleset computedRel step (ts.filter (fun t => t.object == o && t.relation == tupleset)) =
    evalTtuTuples m ce o tupleset computedRel step ts := by
  induction ts with
  | nil => rfl
  | cons t rest ih =>
    simp only [List.filter_cons]
    cases hMatch : (t.object == o && t.relation == tupleset)
    · simp only [Bool.false_eq_true, ↓reduceIte, evalTtuTuples]
      have hHead : (if t.object == o && t.relation == tupleset then
          match isValidTtuTarget m o tupleset t.user t.conditionName with
          | some o' =>
            if (m.findRelation o'.typeName computedRel).isSome then
              CheckOutcome.and (CheckOutcome.fromCond (evalTupleCond ce t)) (step o' computedRel)
            else .denied
          | none => .denied
        else .denied) = .denied := by
        simp [hMatch]
      rw [ih]
      exact ((congrArg (fun x => CheckOutcome.or x (evalTtuTuples m ce o tupleset computedRel step rest)) hHead).trans
        (CheckOutcome.or_denied_left _)).symm
    · simp only [↓reduceIte, evalTtuTuples, ih]

theorem evalExprWith_indexed_eq_full (m : AuthModel) (ts : List Tuple) (ce : CondEval)
    (u : UserRef) (o : ObjectRef) (r : String) (relDef : RelationDef)
    (step1 step2 : ObjectRef → String → CheckOutcome)
    (hStep : ∀ o' r', step1 o' r' = step2 o' r') (e : UsersetExpr) :
    evalExprWith m (indexedLookup ts) ce u o r relDef step1 e =
    evalExprWith m (fullScanLookup ts) ce u o r relDef step2 e := by
  induction e with
  | this =>
    simp only [evalExprWith, indexedLookup, fullScanLookup]
    rw [evalDirectTuples_filter, evalUsersetTuples_filter]
    have hFun : step1 = step2 := funext fun o' => funext fun r' => hStep o' r'
    rw [hFun]
  | computed targetRel =>
    simp only [evalExprWith]; exact hStep o targetRel
  | tupleToUserset tupleset computedRel =>
    simp only [evalExprWith, indexedLookup, fullScanLookup]
    rw [evalTtuTuples_filter]
    have hFun : step1 = step2 := funext fun o' => funext fun r' => hStep o' r'
    rw [hFun]
  | union e1 e2 ih1 ih2 => simp only [evalExprWith, ih1, ih2]
  | intersection e1 e2 ih1 ih2 => simp only [evalExprWith, ih1, ih2]
  | exclusion base sub ihB ihS => simp only [evalExprWith, ihB, ihS]

/-- O14: Indexed `(object, relation)` SQL lookup produces the exact same 5-valued `CheckOutcome`
    as full-tenant tuple evaluation for every model, tuple store, condition oracle, and query. -/
theorem evalCheckIndexed_eq_evalCheck (m : AuthModel) (ts : List Tuple) (ce : CondEval)
    (fuel : Nat) (visited : List CheckNode) (u : UserRef) (o : ObjectRef) (r : String) :
    evalCheckIndexed m ts ce fuel visited u o r = evalCheck m ts ce fuel visited u o r := by
  unfold evalCheckIndexed evalCheck
  induction fuel generalizing visited o r with
  | zero => rfl
  | succ fuel ih =>
    simp only [evalCheckScoped]
    cases visited.contains ⟨o, r⟩
    · simp only [Bool.false_eq_true, ↓reduceIte]
      cases hFind : m.findRelation o.typeName r with
      | none => rfl
      | some relDef =>
        cases (u == .userset o r)
        · simp only [Bool.false_eq_true, ↓reduceIte]
          exact evalExprWith_indexed_eq_full m ts ce u o r relDef
            (fun o' r' => evalCheckScoped m (indexedLookup ts) ce fuel (⟨o, r⟩ :: visited) u o' r')
            (fun o' r' => evalCheckScoped m (fullScanLookup ts) ce fuel (⟨o, r⟩ :: visited) u o' r')
            (fun o' r' => ih (⟨o, r⟩ :: visited) o' r')
            relDef.rewrite
        · rfl
    · rfl

/-! ## O15: Tenant/Store purge completeness and multi-tenant isolation -/

theorem purge_tenant_clears_target (store : List TenantTuple) (t : String) :
    tuplesForTenant (purgeTenant store t) t = [] := by
  unfold tuplesForTenant purgeTenant
  have hEmpty : List.filter (fun tt => tt.tenantId == t)
      (List.filter (fun tt => tt.tenantId != t) store) = [] := by
    induction store with
    | nil => rfl
    | cons x rest ih =>
      simp only [List.filter_cons]
      by_cases hEq : x.tenantId = t
      · simp [hEq, ih]
      · simp [hEq, ih]
  rw [hEmpty]
  rfl

theorem purge_tenant_isolation (store : List TenantTuple) (t1 t2 : String) (hNe : t1 ≠ t2) :
    tuplesForTenant (purgeTenant store t2) t1 = tuplesForTenant store t1 := by
  unfold tuplesForTenant purgeTenant
  congr 1
  induction store with
  | nil => rfl
  | cons x rest ih =>
    simp only [List.filter_cons]
    by_cases h2 : x.tenantId = t2
    · have h1 : (x.tenantId == t1) = false := beq_false_of_ne (fun heq => hNe (heq.symm.trans h2))
      have h2b : (x.tenantId != t2) = false := by simp [h2]
      simp only [h2b, h1, Bool.false_eq_true, ↓reduceIte]
      exact ih
    · have h2b : (x.tenantId != t2) = true := bne_iff_ne.mpr h2
      simp only [h2b, ↓reduceIte, List.filter_cons]
      cases (x.tenantId == t1)
      · simp only [Bool.false_eq_true, ↓reduceIte]; exact ih
      · simp only [↓reduceIte]; exact congrArg (x :: ·) ih

theorem tenant_isolation_purge_check (m : AuthModel) (store : List TenantTuple) (ce : CondEval)
    (t1 t2 : String) (hNe : t1 ≠ t2) (fuel : Nat) (u : UserRef) (o : ObjectRef) (r : String) :
    checkTenant m (purgeTenant store t2) ce t1 fuel u o r =
    checkTenant m store ce t1 fuel u o r := by
  unfold checkTenant
  rw [purge_tenant_isolation store t1 t2 hNe]

theorem versioned_purge_strictly_increases (s : VersionedStore) (tenantId : String) :
    s.version < (s.purge tenantId).version :=
  Nat.lt_succ_self s.version

/-! ## O16: BatchCheck consistency with indexed & full evaluation and soundness -/

theorem batchCheck_item_sound_allowed (m : AuthModel) (ts : List Tuple) (ce : CondEval)
    (fuel : Nat) (item : BatchCheckItem)
    (h : evalCheckIndexed m (ts ++ item.contextual) ce fuel [] item.user item.object item.relation = .allowed) :
    Allows m (ts ++ item.contextual) ce item.user item.object item.relation := by
  rw [evalCheckIndexed_eq_evalCheck] at h
  exact evalCheck_sound_allowed h

theorem batchCheck_eq_full_map (m : AuthModel) (ts : List Tuple) (ce : CondEval)
    (fuel : Nat) (items : List BatchCheckItem) :
    batchCheck m ts ce fuel items =
    items.map (fun item => evalCheck m (ts ++ item.contextual) ce fuel [] item.user item.object item.relation) := by
  unfold batchCheck
  apply List.map_congr_left
  intro item _
  exact evalCheckIndexed_eq_evalCheck m (ts ++ item.contextual) ce fuel [] item.user item.object item.relation

/-! ## O17: Contextual tuple evaluation soundness & tenant non-interference -/

theorem contextual_check_sound_allowed (m : AuthModel) (store : List TenantTuple) (ce : CondEval)
    (tid : String) (fuel : Nat) (ctx : List Tuple) (u : UserRef) (o : ObjectRef) (r : String)
    (h : evalCheckWithContextual m store ce tid fuel ctx u o r = .allowed) :
    Allows m (tuplesForTenant store tid ++ ctx) ce u o r := by
  unfold evalCheckWithContextual at h
  rw [evalCheckIndexed_eq_evalCheck] at h
  exact evalCheck_sound_allowed h

theorem contextual_check_tenant_isolated (m : AuthModel) (store : List TenantTuple) (ce : CondEval)
    (t1 t2 : String) (hNe : t1 ≠ t2) (t : Tuple) (fuel : Nat) (ctx : List Tuple)
    (u : UserRef) (o : ObjectRef) (r : String) :
    evalCheckWithContextual m (writeTenant store t2 t) ce t1 fuel ctx u o r =
    evalCheckWithContextual m store ce t1 fuel ctx u o r := by
  unfold evalCheckWithContextual
  rw [tuplesForTenant_write_other store hNe t]

end Warded.Proofs
