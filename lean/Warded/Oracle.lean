import Lean.Data.Json
import Warded.Types
import Warded.Eval

open Lean (Json FromJson ToJson fromJson? toJson)
open Warded
open Warded.Eval

namespace Warded.Oracle

instance : FromJson ObjectRef where
  fromJson? j := do
    let typeName ← j.getObjValAs? String "typeName"
    let id ← j.getObjValAs? String "id"
    pure { typeName, id }

instance : ToJson ObjectRef where
  toJson o := Json.mkObj [("typeName", toJson o.typeName), ("id", toJson o.id)]

instance : FromJson UserRef where
  fromJson? j := do
    let kind ← j.getObjValAs? String "kind"
    match kind with
    | "direct" =>
      let ref ← j.getObjValAs? ObjectRef "ref"
      pure (.direct ref)
    | "wildcard" =>
      let typeName ← j.getObjValAs? String "typeName"
      pure (.wildcard typeName)
    | "userset" =>
      let object ← j.getObjValAs? ObjectRef "object"
      let relation ← j.getObjValAs? String "relation"
      pure (.userset object relation)
    | other => throw s!"unknown UserRef kind: {other}"

instance : FromJson Tuple where
  fromJson? j := do
    let object ← j.getObjValAs? ObjectRef "object"
    let relation ← j.getObjValAs? String "relation"
    let user ← j.getObjValAs? UserRef "user"
    let conditionName := (j.getObjValAs? String "conditionName").toOption
    let conditionCtxId := (j.getObjValAs? Nat "conditionCtxId").toOption.getD 0
    pure { object, relation, user, conditionName, conditionCtxId }

instance : FromJson DirectRestriction where
  fromJson? j := do
    let kind ← j.getObjValAs? String "kind"
    let conditionName := (j.getObjValAs? String "conditionName").toOption
    match kind with
    | "direct" =>
      let typeName ← j.getObjValAs? String "typeName"
      pure (.directType typeName conditionName)
    | "wildcard" =>
      let typeName ← j.getObjValAs? String "typeName"
      pure (.wildcardType typeName conditionName)
    | "userset" =>
      let typeName ← j.getObjValAs? String "typeName"
      let relation ← j.getObjValAs? String "relation"
      pure (.usersetType typeName relation conditionName)
    | other => throw s!"unknown DirectRestriction kind: {other}"

partial def parseUsersetExpr (j : Json) : Except String UsersetExpr := do
  let kind ← j.getObjValAs? String "kind"
  match kind with
  | "this" => pure .this
  | "computed" =>
    let relation ← j.getObjValAs? String "relation"
    pure (.computed relation)
  | "ttu" =>
    let tupleset ← j.getObjValAs? String "tupleset"
    let computedUserset ← j.getObjValAs? String "computedUserset"
    pure (.tupleToUserset tupleset computedUserset)
  | "union" =>
    let lhs ← j.getObjVal? "lhs" >>= parseUsersetExpr
    let rhs ← j.getObjVal? "rhs" >>= parseUsersetExpr
    pure (.union lhs rhs)
  | "intersection" =>
    let lhs ← j.getObjVal? "lhs" >>= parseUsersetExpr
    let rhs ← j.getObjVal? "rhs" >>= parseUsersetExpr
    pure (.intersection lhs rhs)
  | "exclusion" =>
    let base ← j.getObjVal? "base" >>= parseUsersetExpr
    let subtract ← j.getObjVal? "subtract" >>= parseUsersetExpr
    pure (.exclusion base subtract)
  | other => throw s!"unknown UsersetExpr kind: {other}"

instance : FromJson UsersetExpr where
  fromJson? := parseUsersetExpr

instance : FromJson RelationDef where
  fromJson? j := do
    let name ← j.getObjValAs? String "name"
    let rewrite ← j.getObjValAs? UsersetExpr "rewrite"
    let directRestrictions ← j.getObjValAs? (List DirectRestriction) "directRestrictions"
    pure { name, rewrite, directRestrictions }

instance : FromJson TypeDef where
  fromJson? j := do
    let name ← j.getObjValAs? String "name"
    let relations ← j.getObjValAs? (List RelationDef) "relations"
    pure { name, relations }

instance : FromJson AuthModel where
  fromJson? j := do
    let types ← j.getObjValAs? (List TypeDef) "types"
    pure { types }

def parseCondOutcome (s : String) : CondOutcome :=
  match s with
  | "satisfied" => .satisfied
  | "unsatisfied" => .unsatisfied
  | _ => .error

/-- Build a `CondEval` oracle from an optional list of `"satisfied" | "unsatisfied" | "error"`
    per tuple index (by `conditionCtxId`). Defaults to `alwaysSatisfiedCond`. -/
def makeCondEval (outcomes : List String) : CondEval :=
  match outcomes with
  | [] => alwaysSatisfiedCond
  | xs => fun t =>
    match xs[t.conditionCtxId]? with
    | some s => parseCondOutcome s
    | none => .error

def outcomeToString : CheckOutcome → String
  | .allowed => "allowed"
  | .denied => "denied"
  | .cycle => "cycle"
  | .depthExceeded => "depthExceeded"
  | .conditionError => "conditionError"

def handleLine (line : String) : String :=
  match Json.parse line with
  | .error err => (Json.mkObj [("error", toJson err)]).compress
  | .ok j =>
    match (do
      let op ← j.getObjValAs? String "op"
      let model ← j.getObjValAs? AuthModel "model"
      let tuples ← j.getObjValAs? (List Tuple) "tuples"
      let fuel := (j.getObjValAs? Nat "maxDepth").toOption.getD defaultMaxDepth
      let condOutcomes := (j.getObjValAs? (List String) "condOutcomes").toOption.getD []
      let ce := makeCondEval condOutcomes
      match op with
      | "check" =>
        let user ← j.getObjValAs? UserRef "user"
        let object ← j.getObjValAs? ObjectRef "object"
        let relation ← j.getObjValAs? String "relation"
        let outcome := evalCheck model tuples ce fuel [] user object relation
        pure (Json.mkObj [
          ("allowed", toJson outcome.toBool),
          ("outcome", toJson (outcomeToString outcome))
        ])
      | "checkIndexed" =>
        let user ← j.getObjValAs? UserRef "user"
        let object ← j.getObjValAs? ObjectRef "object"
        let relation ← j.getObjValAs? String "relation"
        let outcome := evalCheckIndexed model tuples ce fuel [] user object relation
        pure (Json.mkObj [
          ("allowed", toJson outcome.toBool),
          ("outcome", toJson (outcomeToString outcome))
        ])
      | "listObjects" =>
        let user ← j.getObjValAs? UserRef "user"
        let targetType ← j.getObjValAs? String "type"
        let relation ← j.getObjValAs? String "relation"
        let objs := listObjects model tuples ce fuel user targetType relation
        pure (Json.mkObj [("objects", toJson objs)])
      | "listUsers" =>
        let object ← j.getObjValAs? ObjectRef "object"
        let relation ← j.getObjValAs? String "relation"
        let targetType ← j.getObjValAs? String "type"
        let users := listUsersConcrete model tuples ce fuel object relation targetType
        pure (Json.mkObj [("users", toJson users)])
      | other => throw s!"unknown op: {other}"
    ) with
    | .error err => (Json.mkObj [("error", toJson err)]).compress
    | .ok out => out.compress

end Warded.Oracle

def main : IO Unit := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  let mut line ← stdin.getLine
  while !line.isEmpty do
    let trimmed := line.trimAscii.toString
    if !trimmed.isEmpty then
      stdout.putStrLn (Warded.Oracle.handleLine trimmed)
      stdout.flush
    line ← stdin.getLine
