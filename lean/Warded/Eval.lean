import Warded.Types

namespace Warded.Eval

open Warded

/-- Boolean check whether `t.user` matches query user `u` directly or via type-bound wildcard. -/
def userMatchesDirectOrWildcard (u : UserRef) (tUser : UserRef) : Bool :=
  (tUser == u) ||
  match u with
  | .direct ref => tUser == .wildcard ref.typeName
  | _ => false

/-- Evaluate all direct and wildcard tuples matching `(u, o, r)` under `relDef`, folding with `CheckOutcome.or`. -/
def evalDirectTuples (relDef : RelationDef) (ce : CondEval)
    (u : UserRef) (o : ObjectRef) (r : String) : List Tuple → CheckOutcome
  | [] => .denied
  | t :: rest =>
    let cur :=
      if t.object == o && t.relation == r &&
         allowsDirectUser relDef.directRestrictions t.user t.conditionName &&
         userMatchesDirectOrWildcard u t.user then
        CheckOutcome.fromCond (evalTupleCond ce t)
      else .denied
    CheckOutcome.or cur (evalDirectTuples relDef ce u o r rest)

/-- Evaluate all userset-indirection tuples matching `(o, r)` under `relDef`, guarded by tuple conditions. -/
def evalUsersetTuples (relDef : RelationDef) (ce : CondEval) (o : ObjectRef) (r : String)
    (step : ObjectRef → String → CheckOutcome) : List Tuple → CheckOutcome
  | [] => .denied
  | t :: rest =>
    let cur :=
      if t.object == o && t.relation == r then
        match t.user with
        | .userset o' r' =>
          if allowsDirectUser relDef.directRestrictions (.userset o' r') t.conditionName then
            CheckOutcome.and (CheckOutcome.fromCond (evalTupleCond ce t)) (step o' r')
          else .denied
        | _ => .denied
      else .denied
    CheckOutcome.or cur (evalUsersetTuples relDef ce o r step rest)

/-- Evaluate all TTU tuples matching `(o, tupleset)` under `m`, guarded by tuple conditions. -/
def evalTtuTuples (m : AuthModel) (ce : CondEval) (o : ObjectRef) (tupleset computedRel : String)
    (step : ObjectRef → String → CheckOutcome) : List Tuple → CheckOutcome
  | [] => .denied
  | t :: rest =>
    let cur :=
      if t.object == o && t.relation == tupleset then
        match isValidTtuTarget m o tupleset t.user t.conditionName with
        | some o' =>
          if (m.findRelation o'.typeName computedRel).isSome then
            CheckOutcome.and (CheckOutcome.fromCond (evalTupleCond ce t)) (step o' computedRel)
          else .denied
        | none => .denied
      else .denied
    CheckOutcome.or cur (evalTtuTuples m ce o tupleset computedRel step rest)

/-- Scoped lookup function returning tuples for a specific `(object, relation)` edge.
    Models indexed SQL queries `WHERE tenant_id = ? AND object_type = ? AND object_id = ? AND relation = ?`. -/
abbrev ScopedLookup := ObjectRef → String → List Tuple

def fullScanLookup (ts : List Tuple) : ScopedLookup :=
  fun _ _ => ts

def indexedLookup (ts : List Tuple) : ScopedLookup :=
  fun o r => ts.filter (fun t => t.object == o && t.relation == r)

/-- Pure structurally recursive evaluator for `UsersetExpr`, parameterized by a scoped tuple lookup
    and a graph-hop callback `step`. -/
def evalExprWith (m : AuthModel) (lookup : ScopedLookup) (ce : CondEval)
    (u : UserRef) (o : ObjectRef) (r : String)
    (relDef : RelationDef) (step : ObjectRef → String → CheckOutcome) : UsersetExpr → CheckOutcome
  | .this =>
    let relTuples := lookup o r
    CheckOutcome.or
      (evalDirectTuples relDef ce u o r relTuples)
      (evalUsersetTuples relDef ce o r step relTuples)
  | .computed targetRel =>
    step o targetRel
  | .tupleToUserset tupleset computedRel =>
    evalTtuTuples m ce o tupleset computedRel step (lookup o tupleset)
  | .union e1 e2 =>
    CheckOutcome.or
      (evalExprWith m lookup ce u o r relDef step e1)
      (evalExprWith m lookup ce u o r relDef step e2)
  | .intersection e1 e2 =>
    CheckOutcome.and
      (evalExprWith m lookup ce u o r relDef step e1)
      (evalExprWith m lookup ce u o r relDef step e2)
  | .exclusion base sub =>
    CheckOutcome.exclude
      (evalExprWith m lookup ce u o r relDef step base)
      (evalExprWith m lookup ce u o r relDef step sub)

/-- Total, structurally terminating 5-valued evaluator parameterized by a scoped lookup. -/
def evalCheckScoped (m : AuthModel) (lookup : ScopedLookup) (ce : CondEval) :
    Nat → List CheckNode → UserRef → ObjectRef → String → CheckOutcome
  | 0, visited, _, o, r =>
    if visited.contains ⟨o, r⟩ then .cycle else .depthExceeded
  | fuel + 1, visited, u, o, r =>
    if visited.contains ⟨o, r⟩ then .cycle
    else
      match m.findRelation o.typeName r with
      | none => .denied
      | some relDef =>
        if u == .userset o r then .allowed
        else
          evalExprWith m lookup ce u o r relDef
            (fun o' r' => evalCheckScoped m lookup ce fuel (⟨o, r⟩ :: visited) u o' r')
            relDef.rewrite

/-- Full-list evaluator (`fullScanLookup`). -/
def evalCheck (m : AuthModel) (ts : List Tuple) (ce : CondEval)
    (fuel : Nat) (visited : List CheckNode) (u : UserRef) (o : ObjectRef) (r : String) : CheckOutcome :=
  evalCheckScoped m (fullScanLookup ts) ce fuel visited u o r

/-- Indexed `(object, relation)` evaluator (`indexedLookup`, mirroring Postgres indexed SQL). -/
def evalCheckIndexed (m : AuthModel) (ts : List Tuple) (ce : CondEval)
    (fuel : Nat) (visited : List CheckNode) (u : UserRef) (o : ObjectRef) (r : String) : CheckOutcome :=
  evalCheckScoped m (indexedLookup ts) ce fuel visited u o r

def defaultMaxDepth : Nat := 26

def check (m : AuthModel) (ts : List Tuple) (ce : CondEval) (fuel : Nat)
    (u : UserRef) (o : ObjectRef) (r : String) : Bool :=
  (evalCheck m ts ce fuel [] u o r).toBool

def candidateObjectsOfType (ts : List Tuple) (targetType : String) : List ObjectRef :=
  let raw := ts.foldr (fun t acc =>
    let acc1 := if t.object.typeName == targetType then t.object :: acc else acc
    match t.user with
    | .direct ref => if ref.typeName == targetType then ref :: acc1 else acc1
    | .userset obj _ => if obj.typeName == targetType then obj :: acc1 else acc1
    | .wildcard _ => acc1
  ) []
  raw.eraseDups

def candidateUsersOfType (ts : List Tuple) (targetType : String) : List ObjectRef :=
  let raw := ts.foldr (fun t acc =>
    match t.user with
    | .direct ref => if ref.typeName == targetType then ref :: acc else acc
    | _ => acc
  ) []
  raw.eraseDups

def listObjects (m : AuthModel) (ts : List Tuple) (ce : CondEval) (fuel : Nat)
    (u : UserRef) (targetType r : String) : List ObjectRef :=
  (candidateObjectsOfType ts targetType).filter (fun o => check m ts ce fuel u o r)

def listUsersConcrete (m : AuthModel) (ts : List Tuple) (ce : CondEval) (fuel : Nat)
    (o : ObjectRef) (r targetType : String) : List ObjectRef :=
  (candidateUsersOfType ts targetType).filter (fun u => check m ts ce fuel (.direct u) o r)

/-! ## OpenFGA `Expand` userset tree builder -/

def directUsersFor (relDef : RelationDef) (ts : List Tuple) (o : ObjectRef) (r : String) : List UserRef :=
  (ts.filter (fun t =>
    t.object == o && t.relation == r &&
    allowsDirectUser relDef.directRestrictions t.user t.conditionName)).map (fun t => t.user)

def ttuTargetsFor (m : AuthModel) (ts : List Tuple) (o : ObjectRef) (tupleset : String) : List ObjectRef :=
  ts.filterMap (fun t =>
    if t.object == o && t.relation == tupleset then
      isValidTtuTarget m o tupleset t.user t.conditionName
    else none)

def expandExpr (m : AuthModel) (ts : List Tuple) (o : ObjectRef) (r : String) (relDef : RelationDef) :
    UsersetExpr → ExpandTree
  | .this => .leaf (directUsersFor relDef ts o r)
  | .computed targetRel => .computed targetRel
  | .tupleToUserset tupleset computedRel =>
    .tupleToUserset tupleset computedRel (ttuTargetsFor m ts o tupleset)
  | .union e1 e2 => .union (expandExpr m ts o r relDef e1) (expandExpr m ts o r relDef e2)
  | .intersection e1 e2 => .intersection (expandExpr m ts o r relDef e1) (expandExpr m ts o r relDef e2)
  | .exclusion base sub => .difference (expandExpr m ts o r relDef base) (expandExpr m ts o r relDef sub)

def expand (m : AuthModel) (ts : List Tuple) (o : ObjectRef) (r : String) : Option ExpandTree :=
  match m.findRelation o.typeName r with
  | none => none
  | some relDef => some (expandExpr m ts o r relDef relDef.rewrite)

/-! ## Multi-tenant store, atomic batch mutations, and monotonic consistency tokens -/

def tuplesForTenant (store : List TenantTuple) (tenantId : String) : List Tuple :=
  (store.filter (fun tt => tt.tenantId == tenantId)).map (fun tt => tt.tuple)

def writeTenant (store : List TenantTuple) (tenantId : String) (t : Tuple) : List TenantTuple :=
  let entry : TenantTuple := ⟨tenantId, t⟩
  if store.contains entry then store else entry :: store

def deleteTenant (store : List TenantTuple) (tenantId : String) (t : Tuple) : List TenantTuple :=
  let entry : TenantTuple := ⟨tenantId, t⟩
  store.filter (fun tt => tt != entry)

def mutateBatchTenant (store : List TenantTuple) (tenantId : String)
    (writes deletes : List Tuple) : List TenantTuple :=
  let afterDeletes := deletes.foldl (fun acc t => deleteTenant acc tenantId t) store
  writes.foldl (fun acc t => writeTenant acc tenantId t) afterDeletes

def purgeTenant (store : List TenantTuple) (tenantId : String) : List TenantTuple :=
  store.filter (fun tt => tt.tenantId != tenantId)

def checkTenant (m : AuthModel) (store : List TenantTuple) (ce : CondEval) (tenantId : String)
    (fuel : Nat) (u : UserRef) (o : ObjectRef) (r : String) : Bool :=
  check m (tuplesForTenant store tenantId) ce fuel u o r

def evalCheckWithContextual (m : AuthModel) (store : List TenantTuple) (ce : CondEval)
    (tenantId : String) (fuel : Nat) (ctx : List Tuple)
    (u : UserRef) (o : ObjectRef) (r : String) : CheckOutcome :=
  evalCheckIndexed m (tuplesForTenant store tenantId ++ ctx) ce fuel [] u o r

structure BatchCheckItem where
  user : UserRef
  object : ObjectRef
  relation : String
  contextual : List Tuple
  deriving Repr, DecidableEq

def batchCheck (m : AuthModel) (ts : List Tuple) (ce : CondEval) (fuel : Nat)
    (items : List BatchCheckItem) : List CheckOutcome :=
  items.map (fun item => evalCheckIndexed m (ts ++ item.contextual) ce fuel [] item.user item.object item.relation)

def listObjectsTenant (m : AuthModel) (store : List TenantTuple) (ce : CondEval) (tenantId : String)
    (fuel : Nat) (u : UserRef) (targetType r : String) : List ObjectRef :=
  listObjects m (tuplesForTenant store tenantId) ce fuel u targetType r

def listUsersTenant (m : AuthModel) (store : List TenantTuple) (ce : CondEval) (tenantId : String)
    (fuel : Nat) (o : ObjectRef) (r targetType : String) : List ObjectRef :=
  listUsersConcrete m (tuplesForTenant store tenantId) ce fuel o r targetType

structure VersionedStore where
  version : Nat
  tuples : List TenantTuple
  deriving Repr, DecidableEq

def VersionedStore.empty : VersionedStore :=
  { version := 0, tuples := [] }

/-- Commit a candidate tuple list. A batch that changes nothing keeps the version, so cached
    verdicts stay usable; any other batch moves to the next version. -/
def VersionedStore.commit (s : VersionedStore) (next : List TenantTuple) : VersionedStore :=
  if next = s.tuples then s else { version := s.version + 1, tuples := next }

def VersionedStore.write (s : VersionedStore) (tenantId : String) (t : Tuple) : VersionedStore :=
  s.commit (writeTenant s.tuples tenantId t)

def VersionedStore.delete (s : VersionedStore) (tenantId : String) (t : Tuple) : VersionedStore :=
  s.commit (deleteTenant s.tuples tenantId t)

def VersionedStore.mutateBatch (s : VersionedStore) (tenantId : String)
    (writes deletes : List Tuple) : VersionedStore :=
  s.commit (mutateBatchTenant s.tuples tenantId writes deletes)

def VersionedStore.purge (s : VersionedStore) (tenantId : String) : VersionedStore :=
  { version := s.version + 1, tuples := purgeTenant s.tuples tenantId }

structure CacheEntry where
  tenantId : String
  user : UserRef
  object : ObjectRef
  relation : String
  fuel : Nat
  version : Nat
  verdict : Bool
  deriving Repr, DecidableEq

def CacheEntryValidFor (m : AuthModel) (ce : CondEval) (s : VersionedStore) (entry : CacheEntry) : Prop :=
  entry.version = s.version →
    entry.verdict = checkTenant m s.tuples ce entry.tenantId entry.fuel entry.user entry.object entry.relation

def lookupCachedCheck (s : VersionedStore) (minToken : Nat) (entry : CacheEntry)
    (tenantId : String) (fuel : Nat) (u : UserRef) (o : ObjectRef) (r : String) : Option Bool :=
  if entry.tenantId == tenantId &&
     entry.fuel == fuel &&
     entry.user == u &&
     entry.object == o &&
     entry.relation == r &&
     minToken ≤ entry.version &&
     entry.version == s.version then
    some entry.verdict
  else
    none

end Warded.Eval
