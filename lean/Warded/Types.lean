namespace Warded

structure ObjectRef where
  typeName : String
  id : String
  deriving Repr, DecidableEq, Inhabited

inductive UserRef where
  | direct (ref : ObjectRef)
  | wildcard (typeName : String)
  | userset (object : ObjectRef) (relation : String)
  deriving Repr, DecidableEq, Inhabited

/-- A relationship tuple, optionally guarded by a named condition (or `$expression`).
    `conditionCtxId` distinguishes tuples carrying different condition contexts. -/
structure Tuple where
  object : ObjectRef
  relation : String
  user : UserRef
  conditionName : Option String := none
  conditionCtxId : Nat := 0
  deriving Repr, DecidableEq, Inhabited

structure TenantTuple where
  tenantId : String
  tuple : Tuple
  deriving Repr, DecidableEq, Inhabited

/-- Allowed direct user facet on a relation, optionally bound to a specific condition name. -/
inductive DirectRestriction where
  | directType (typeName : String) (conditionName : Option String := none)
  | wildcardType (typeName : String) (conditionName : Option String := none)
  | usersetType (typeName : String) (relation : String) (conditionName : Option String := none)
  deriving Repr, DecidableEq, Inhabited

inductive UsersetExpr where
  | this
  | computed (relation : String)
  | tupleToUserset (tupleset : String) (computedUserset : String)
  | union (lhs rhs : UsersetExpr)
  | intersection (lhs rhs : UsersetExpr)
  | exclusion (base subtract : UsersetExpr)
  deriving Repr, DecidableEq, Inhabited

structure RelationDef where
  name : String
  rewrite : UsersetExpr
  directRestrictions : List DirectRestriction
  deriving Repr, DecidableEq, Inhabited

structure TypeDef where
  name : String
  relations : List RelationDef
  deriving Repr, DecidableEq, Inhabited

structure AuthModel where
  types : List TypeDef
  deriving Repr, DecidableEq, Inhabited

structure CheckNode where
  object : ObjectRef
  relation : String
  deriving Repr, DecidableEq, Inhabited

/-- Result of evaluating a conditional tuple's predicate against runtime context. -/
inductive CondOutcome where
  | satisfied
  | unsatisfied
  | error
  deriving Repr, DecidableEq, Inhabited

/-- Abstract condition oracle parameterized over tuples.
    Unconditional tuples (`conditionName = none`) always evaluate to `satisfied`. -/
abbrev CondEval := Tuple → CondOutcome

def evalTupleCond (ce : CondEval) (t : Tuple) : CondOutcome :=
  match t.conditionName with
  | none => .satisfied
  | some _ => ce t

def alwaysSatisfiedCond : CondEval := fun _ => .satisfied

/-- 5-valued Kleene cycle-, depth-, and condition-error-aware check outcome.
    `cycle`, `depthExceeded`, and `conditionError` are indeterminate: none may be
    negated into `allowed` by an `exclusion` (`but not`) branch. -/
inductive CheckOutcome where
  | allowed
  | denied
  | cycle
  | depthExceeded
  | conditionError
  deriving Repr, DecidableEq, Inhabited

namespace CheckOutcome

def toBool : CheckOutcome → Bool
  | .allowed => true
  | .denied => false
  | .cycle => false
  | .depthExceeded => false
  | .conditionError => false

def fromCond : CondOutcome → CheckOutcome
  | .satisfied => .allowed
  | .unsatisfied => .denied
  | .error => .conditionError

def or (a b : CheckOutcome) : CheckOutcome :=
  match a, b with
  | .allowed, _ => .allowed
  | _, .allowed => .allowed
  | .depthExceeded, _ => .depthExceeded
  | _, .depthExceeded => .depthExceeded
  | .conditionError, _ => .conditionError
  | _, .conditionError => .conditionError
  | .denied, .denied => .denied
  | _, _ => .cycle

def and (a b : CheckOutcome) : CheckOutcome :=
  match a, b with
  | .denied, _ => .denied
  | _, .denied => .denied
  | .depthExceeded, _ => .depthExceeded
  | _, .depthExceeded => .depthExceeded
  | .conditionError, _ => .conditionError
  | _, .conditionError => .conditionError
  | .allowed, .allowed => .allowed
  | _, _ => .cycle

def exclude (base sub : CheckOutcome) : CheckOutcome :=
  match base, sub with
  | .denied, _ => .denied
  | _, .allowed => .denied
  | .depthExceeded, _ => .depthExceeded
  | _, .depthExceeded => .depthExceeded
  | .conditionError, _ => .conditionError
  | _, .conditionError => .conditionError
  | .allowed, .denied => .allowed
  | _, _ => .cycle

theorem or_eq_allowed {a b : CheckOutcome} :
    or a b = .allowed ↔ a = .allowed ∨ b = .allowed := by
  cases a <;> cases b <;> simp [or]

theorem or_eq_denied {a b : CheckOutcome} :
    or a b = .denied ↔ a = .denied ∧ b = .denied := by
  cases a <;> cases b <;> simp [or]

theorem and_eq_allowed {a b : CheckOutcome} :
    and a b = .allowed ↔ a = .allowed ∧ b = .allowed := by
  cases a <;> cases b <;> simp [and]

theorem and_eq_denied {a b : CheckOutcome} :
    and a b = .denied ↔ a = .denied ∨ b = .denied := by
  cases a <;> cases b <;> simp [and]

theorem exclude_eq_allowed {a b : CheckOutcome} :
    exclude a b = .allowed ↔ a = .allowed ∧ b = .denied := by
  cases a <;> cases b <;> simp [exclude]

theorem exclude_eq_denied {a b : CheckOutcome} :
    exclude a b = .denied ↔ a = .denied ∨ b = .allowed := by
  cases a <;> cases b <;> simp [exclude]

theorem fromCond_eq_allowed {c : CondOutcome} :
    fromCond c = .allowed ↔ c = .satisfied := by
  cases c <;> simp [fromCond]

theorem fromCond_eq_denied {c : CondOutcome} :
    fromCond c = .denied ↔ c = .unsatisfied := by
  cases c <;> simp [fromCond]

theorem or_comm (a b : CheckOutcome) : or a b = or b a := by
  cases a <;> cases b <;> rfl

theorem and_comm (a b : CheckOutcome) : and a b = and b a := by
  cases a <;> cases b <;> rfl

theorem or_assoc (a b c : CheckOutcome) : or (or a b) c = or a (or b c) := by
  cases a <;> cases b <;> cases c <;> rfl

theorem and_assoc (a b c : CheckOutcome) : and (and a b) c = and a (and b c) := by
  cases a <;> cases b <;> cases c <;> rfl

theorem or_denied_left (a : CheckOutcome) : or .denied a = a := by
  cases a <;> rfl

theorem or_denied_right (a : CheckOutcome) : or a .denied = a := by
  cases a <;> rfl

theorem exclude_cycle_toBool_false (base : CheckOutcome) :
    (exclude base .cycle).toBool = false := by
  cases base <;> rfl

theorem exclude_depth_toBool_false (base : CheckOutcome) :
    (exclude base .depthExceeded).toBool = false := by
  cases base <;> rfl

theorem exclude_condError_toBool_false (base : CheckOutcome) :
    (exclude base .conditionError).toBool = false := by
  cases base <;> rfl

end CheckOutcome

def AuthModel.findType (m : AuthModel) (typeName : String) : Option TypeDef :=
  m.types.find? (fun td => td.name == typeName)

def TypeDef.findRelation (td : TypeDef) (relName : String) : Option RelationDef :=
  td.relations.find? (fun rd => rd.name == relName)

def AuthModel.findRelation (m : AuthModel) (typeName relName : String) : Option RelationDef :=
  match m.findType typeName with
  | some td => td.findRelation relName
  | none => none

/-- Whether a stored `(user, conditionName)` pair matches a single `DirectRestriction`.
    Both user facet AND condition binding must match (prevents stale/wrong-facet condition escalation). -/
def matchesRestriction (r : DirectRestriction) (u : UserRef) (condName : Option String) : Bool :=
  match r, u with
  | .directType t c, .direct ref => ref.typeName == t && condName == c
  | .wildcardType t c, .wildcard wt => wt == t && condName == c
  | .usersetType t rel c, .userset obj r' => obj.typeName == t && r' == rel && condName == c
  | _, _ => false

/-- Whether `(u, condName)` satisfies at least one restriction in `restrictions`. -/
def allowsDirectUser (restrictions : List DirectRestriction) (u : UserRef)
    (condName : Option String := none) : Bool :=
  restrictions.any (fun r => matchesRestriction r u condName)

/-- Whether a stored tuple `t` is permitted by model `m`'s type and condition restrictions. -/
def isDirectlyPermitted (m : AuthModel) (t : Tuple) : Bool :=
  match m.findRelation t.object.typeName t.relation with
  | some relDef => allowsDirectUser relDef.directRestrictions t.user t.conditionName
  | none => false

/-- Whether `t` is a valid concrete TTU target for `(o, tupleset)` under model `m`. -/
def isValidTtuTarget (m : AuthModel) (o : ObjectRef) (tupleset : String)
    (u : UserRef) (condName : Option String := none) : Option ObjectRef :=
  match u with
  | .direct target =>
    match m.findRelation o.typeName tupleset with
    | some relDef =>
      if allowsDirectUser relDef.directRestrictions (.direct target) condName then some target else none
    | none => none
  | _ => none

/-- OpenFGA `Expand` userset tree structure. -/
inductive ExpandTree where
  | leaf (users : List UserRef)
  | computed (relation : String)
  | tupleToUserset (tupleset : String) (computedUserset : String) (targets : List ObjectRef)
  | union (lhs rhs : ExpandTree)
  | intersection (lhs rhs : ExpandTree)
  | difference (base subtract : ExpandTree)
  deriving Repr, DecidableEq, Inhabited

end Warded
