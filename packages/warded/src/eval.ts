import * as Effect from "effect/Effect";
import { alwaysSatisfiedCondEval, createConditionEvaluator } from "./cel.ts";
import { ResolutionTooComplexError, WardedValidationError } from "./errors.ts";
import {
  formatObjectRef,
  formatUserRef,
  objectRefEq,
  userRefEq,
  type AuthModel,
  type CheckNode,
  type CheckOutcome,
  type CondEval,
  type CondOutcome,
  type DirectRestriction,
  type ExpandTree,
  type ObjectRef,
  type RelationDef,
  type Tuple,
  type TypeDef,
  type UserFilter,
  type UserRef,
  type UsersetExpr,
} from "./types.ts";

/**
 * Default max resolution depth matching OpenFGA 1.1 (`25` recursive hops + root call)
 * and `Warded.Eval.defaultMaxDepth` in `lean/Warded/Eval.lean`.
 */
export const DEFAULT_MAX_DEPTH = 26;

/* -------------------------------------------------------------------------- */
/*  5-valued Kleene cycle/depth/condition algebra (mirrors Warded/Types.lean) */
/* -------------------------------------------------------------------------- */

export const outcomeToBool = (o: CheckOutcome): boolean => o === "allowed";

export const outcomeFromCond = (c: CondOutcome): CheckOutcome => {
  if (c === "satisfied") return "allowed";
  if (c === "unsatisfied") return "denied";
  return "conditionError";
};

export const outcomeOr = (a: CheckOutcome, b: CheckOutcome): CheckOutcome => {
  if (a === "allowed" || b === "allowed") return "allowed";
  if (a === "depthExceeded" || b === "depthExceeded") return "depthExceeded";
  if (a === "conditionError" || b === "conditionError") return "conditionError";
  if (a === "denied" && b === "denied") return "denied";
  return "cycle";
};

export const outcomeAnd = (a: CheckOutcome, b: CheckOutcome): CheckOutcome => {
  if (a === "denied" || b === "denied") return "denied";
  if (a === "depthExceeded" || b === "depthExceeded") return "depthExceeded";
  if (a === "conditionError" || b === "conditionError") return "conditionError";
  if (a === "allowed" && b === "allowed") return "allowed";
  return "cycle";
};

export const outcomeExclude = (base: CheckOutcome, sub: CheckOutcome): CheckOutcome => {
  if (base === "denied" || sub === "allowed") return "denied";
  if (base === "depthExceeded" || sub === "depthExceeded") return "depthExceeded";
  if (base === "conditionError" || sub === "conditionError") return "conditionError";
  if (base === "allowed" && sub === "denied") return "allowed";
  return "cycle";
};

/* -------------------------------------------------------------------------- */
/*  Compiled AuthModel cache (O(1) type, relation, restriction & rev-edges)   */
/* -------------------------------------------------------------------------- */

interface CompiledRelation {
  readonly def: RelationDef;
  readonly allowedKeys: ReadonlySet<string>;
  readonly allowedShapes: ReadonlySet<string>;
  hasNonMonotone: boolean;
}

interface TtuReverseEdge {
  readonly ownerType: string;
  readonly tupleset: string;
  readonly ownerRel: string;
}

interface CompiledModel {
  readonly types: ReadonlyMap<string, TypeDef>;
  readonly relations: ReadonlyMap<string, ReadonlyMap<string, CompiledRelation>>;
  /** `${typeName}#${childRel}` -> parent relation names on `typeName` referencing `computed(childRel)` */
  readonly computedReverse: ReadonlyMap<string, readonly string[]>;
  /** `${computedRel}` -> TTU edges `(ownerType, tupleset, ownerRel)` referencing `computedRel from tupleset` */
  readonly ttuReverse: ReadonlyMap<string, readonly TtuReverseEdge[]>;
}

const restrictionKey = (r: DirectRestriction): string => {
  const cond = r.conditionName ?? "";
  if (r.kind === "direct") return `d:${r.typeName}\0${cond}`;
  if (r.kind === "wildcard") return `w:${r.typeName}\0${cond}`;
  return `u:${r.typeName}#${r.relation}\0${cond}`;
};

const restrictionShapeKey = (r: DirectRestriction): string => {
  if (r.kind === "direct") return `d:${r.typeName}`;
  if (r.kind === "wildcard") return `w:${r.typeName}`;
  return `u:${r.typeName}#${r.relation}`;
};

const userRestrictionKey = (u: UserRef, condName?: string): string => {
  const cond = condName ?? "";
  if (u.kind === "direct") return `d:${u.ref.typeName}\0${cond}`;
  if (u.kind === "wildcard") return `w:${u.typeName}\0${cond}`;
  return `u:${u.object.typeName}#${u.relation}\0${cond}`;
};

const userRestrictionShapeKey = (u: UserRef): string => {
  if (u.kind === "direct") return `d:${u.ref.typeName}`;
  if (u.kind === "wildcard") return `w:${u.typeName}`;
  return `u:${u.object.typeName}#${u.relation}`;
};

const compiledModelCache = new WeakMap<AuthModel, CompiledModel>();

function compileModel(m: AuthModel): CompiledModel {
  const existing = compiledModelCache.get(m);
  if (existing) return existing;

  const types = new Map<string, TypeDef>();
  const relations = new Map<string, Map<string, CompiledRelation>>();
  const computedReverse = new Map<string, string[]>();
  const ttuReverse = new Map<string, TtuReverseEdge[]>();

  const collectExprReverse = (ownerType: string, ownerRel: string, e: UsersetExpr): void => {
    switch (e.kind) {
      case "this":
        return;
      case "computed": {
        const key = `${ownerType}#${e.relation}`;
        let list = computedReverse.get(key);
        if (!list) {
          list = [];
          computedReverse.set(key, list);
        }
        if (!list.includes(ownerRel)) list.push(ownerRel);
        return;
      }
      case "ttu": {
        let list = ttuReverse.get(e.computedUserset);
        if (!list) {
          list = [];
          ttuReverse.set(e.computedUserset, list);
        }
        list.push({ ownerType, tupleset: e.tupleset, ownerRel });
        return;
      }
      case "union":
      case "intersection":
        collectExprReverse(ownerType, ownerRel, e.lhs);
        collectExprReverse(ownerType, ownerRel, e.rhs);
        return;
      case "exclusion":
        collectExprReverse(ownerType, ownerRel, e.base);
        collectExprReverse(ownerType, ownerRel, e.subtract);
        return;
    }
  };

  const exprHasNonMonotone = (e: UsersetExpr): boolean => {
    switch (e.kind) {
      case "this":
      case "computed":
      case "ttu":
        return false;
      case "union":
        return exprHasNonMonotone(e.lhs) || exprHasNonMonotone(e.rhs);
      case "intersection":
      case "exclusion":
        return true;
    }
  };

  for (const td of m.types) {
    types.set(td.name, td);
    const relMap = new Map<string, CompiledRelation>();
    for (const rd of td.relations) {
      const allowedKeys = new Set<string>();
      const allowedShapes = new Set<string>();
      for (const r of rd.directRestrictions) {
        allowedKeys.add(restrictionKey(r));
        allowedShapes.add(restrictionShapeKey(r));
      }
      relMap.set(rd.name, {
        def: rd,
        allowedKeys,
        allowedShapes,
        hasNonMonotone: exprHasNonMonotone(rd.rewrite),
      });
      collectExprReverse(td.name, rd.name, rd.rewrite);
    }
    relations.set(td.name, relMap);
  }

  // Propagate `hasNonMonotone` transitively through computed, userset, and TTU references.
  const collectExprDeps = (
    ownerType: string,
    e: UsersetExpr,
    rel: CompiledRelation,
    deps: CompiledRelation[],
  ): void => {
    switch (e.kind) {
      case "this":
        for (const r of rel.def.directRestrictions) {
          if (r.kind === "userset") {
            const target = relations.get(r.typeName)?.get(r.relation);
            if (target) deps.push(target);
          }
        }
        return;
      case "computed": {
        const target = relations.get(ownerType)?.get(e.relation);
        if (target) deps.push(target);
        return;
      }
      case "ttu": {
        for (const relMap of relations.values()) {
          const target = relMap.get(e.computedUserset);
          if (target) deps.push(target);
        }
        return;
      }
      case "union":
      case "intersection":
        collectExprDeps(ownerType, e.lhs, rel, deps);
        collectExprDeps(ownerType, e.rhs, rel, deps);
        return;
      case "exclusion":
        collectExprDeps(ownerType, e.base, rel, deps);
        collectExprDeps(ownerType, e.subtract, rel, deps);
        return;
    }
  };

  const allRels: { rel: CompiledRelation; deps: CompiledRelation[] }[] = [];
  for (const [typeName, relMap] of relations) {
    for (const rel of relMap.values()) {
      const deps: CompiledRelation[] = [];
      collectExprDeps(typeName, rel.def.rewrite, rel, deps);
      allRels.push({ rel, deps });
    }
  }
  let changed = true;
  while (changed) {
    changed = false;
    for (let i = 0; i < allRels.length; i++) {
      const entry = allRels[i]!;
      if (entry.rel.hasNonMonotone) continue;
      for (let j = 0; j < entry.deps.length; j++) {
        if (entry.deps[j]!.hasNonMonotone) {
          entry.rel.hasNonMonotone = true;
          changed = true;
          break;
        }
      }
    }
  }

  const compiled: CompiledModel = { types, relations, computedReverse, ttuReverse };
  compiledModelCache.set(m, compiled);
  return compiled;
}

const getCompiledRelation = (
  cm: CompiledModel,
  typeName: string,
  relName: string,
): CompiledRelation | undefined => cm.relations.get(typeName)?.get(relName);

const allowsCompiledDirectUser = (
  rel: CompiledRelation,
  u: UserRef,
  condName?: string,
): boolean => {
  const list = rel.def.directRestrictions;
  const len = list.length;
  if (len <= 4) {
    for (let i = 0; i < len; i++) {
      const r = list[i]!;
      if ((r.conditionName ?? undefined) !== (condName ?? undefined)) continue;
      if (r.kind === "direct") {
        if (u.kind === "direct" && u.ref.typeName === r.typeName) return true;
      } else if (r.kind === "wildcard") {
        if (u.kind === "wildcard" && u.typeName === r.typeName) return true;
      } else if (
        u.kind === "userset" &&
        u.object.typeName === r.typeName &&
        u.relation === r.relation
      ) {
        return true;
      }
    }
    return false;
  }
  return rel.allowedKeys.has(userRestrictionKey(u, condName));
};

/* -------------------------------------------------------------------------- */
/*  Model lookup and direct-restriction predicates (mirrors Warded/Types.lean) */
/* -------------------------------------------------------------------------- */

export const findType = (m: AuthModel, typeName: string): TypeDef | undefined =>
  compileModel(m).types.get(typeName);

export const findRelation = (
  m: AuthModel,
  typeName: string,
  relName: string,
): RelationDef | undefined => compileModel(m).relations.get(typeName)?.get(relName)?.def;

export const matchesRestriction = (
  r: DirectRestriction,
  u: UserRef,
  condName?: string,
): boolean => {
  if ((r.conditionName ?? undefined) !== (condName ?? undefined)) return false;
  if (r.kind === "direct" && u.kind === "direct") return u.ref.typeName === r.typeName;
  if (r.kind === "wildcard" && u.kind === "wildcard") return u.typeName === r.typeName;
  if (r.kind === "userset" && u.kind === "userset") {
    return u.object.typeName === r.typeName && u.relation === r.relation;
  }
  return false;
};

export const allowsDirectUser = (
  restrictions: readonly DirectRestriction[],
  u: UserRef,
  condName?: string,
): boolean => restrictions.some((r) => matchesRestriction(r, u, condName));

export const isDirectlyPermitted = (m: AuthModel, t: Tuple): boolean => {
  const rel = getCompiledRelation(compileModel(m), t.object.typeName, t.relation);
  return rel !== undefined && allowsCompiledDirectUser(rel, t.user, t.condition?.name);
};

export const isValidTtuTarget = (
  m: AuthModel,
  o: ObjectRef,
  tupleset: string,
  u: UserRef,
  condName?: string,
): ObjectRef | undefined => {
  if (u.kind !== "direct") return undefined;
  const rel = getCompiledRelation(compileModel(m), o.typeName, tupleset);
  if (!rel) return undefined;
  return allowsCompiledDirectUser(rel, u, condName) ? u.ref : undefined;
};

/* -------------------------------------------------------------------------- */
/*  Bucketed TupleIndex (O(1) direct, wildcard, userset, TTU & reverse index) */
/* -------------------------------------------------------------------------- */

interface ObjectRelationBucket {
  readonly all: Tuple[];
  readonly byExactUser: Map<string, Tuple[]>;
  readonly wildcardsByType: Map<string, Tuple[]>;
  readonly usersets: Tuple[];
  readonly directObjects: Tuple[];
}

const createBucket = (): ObjectRelationBucket => ({
  all: [],
  byExactUser: new Map(),
  wildcardsByType: new Map(),
  usersets: [],
  directObjects: [],
});

const removeFromList = (arr: Tuple[], target: Tuple): void => {
  const idx = arr.indexOf(target);
  if (idx !== -1) arr.splice(idx, 1);
};

const removeUnordered = (arr: Tuple[], target: Tuple): void => {
  const idx = arr.indexOf(target);
  if (idx === -1) return;
  const last = arr.length - 1;
  if (idx !== last) arr[idx] = arr[last]!;
  arr.pop();
};

const INTERNAL_INDEX_MAP = new WeakMap<ReadonlyTupleIndex, TupleIndex>();
const TUPLE_INDEX_BUCKETS = new WeakMap<TupleIndex, Map<string, ObjectRelationBucket>>();

/**
 * Read-only view over a tenant's tuple index.
 * Store snapshots expose only immutable lookup operations (never internal mutable
 * buckets, arrays, Maps, or mutators) so callers cannot modify store internals.
 */
export interface ReadonlyTupleIndex {
  readonly size: number;
  getTuples(o: ObjectRef, r: string): readonly Tuple[];
  getByUserKey(uKey: string): readonly Tuple[];
  hasObject(ref: ObjectRef): boolean;
  getObjectsOfType(typeName: string): readonly ObjectRef[];
}

const cloneObjectRefImmutable = (ref: ObjectRef): ObjectRef =>
  Object.freeze({ typeName: ref.typeName, id: ref.id });

const cloneTupleImmutable = (t: Tuple): Tuple => {
  const user: UserRef =
    t.user.kind === "direct"
      ? Object.freeze({ kind: "direct", ref: cloneObjectRefImmutable(t.user.ref) })
      : t.user.kind === "wildcard"
        ? Object.freeze({ kind: "wildcard", typeName: t.user.typeName })
        : Object.freeze({
            kind: "userset",
            object: cloneObjectRefImmutable(t.user.object),
            relation: t.user.relation,
          });
  const condition = t.condition
    ? Object.freeze({
        name: t.condition.name,
        ...(t.condition.context !== undefined
          ? { context: Object.freeze({ ...t.condition.context }) }
          : {}),
      })
    : undefined;
  return Object.freeze({
    object: cloneObjectRefImmutable(t.object),
    relation: t.relation,
    user,
    ...(condition !== undefined ? { condition } : {}),
  });
};

const resolveInternalIndex = (index: ReadonlyTupleIndex): TupleIndex | undefined => {
  if (index instanceof TupleIndex) return index;
  return INTERNAL_INDEX_MAP.get(index);
};

const lookupInternalBucket = (
  index: ReadonlyTupleIndex,
  o: ObjectRef,
  r: string,
): ObjectRelationBucket | undefined => {
  const internal = resolveInternalIndex(index);
  if (internal) {
    return TUPLE_INDEX_BUCKETS.get(internal)?.get(`${o.typeName}:${o.id}#${r}`);
  }
  const tuples = index.getTuples(o, r);
  if (tuples.length === 0) return undefined;
  const bucket = createBucket();
  for (let i = 0; i < tuples.length; i++) {
    const t = tuples[i]!;
    bucket.all.push(t);
    const uKey = formatUserRef(t.user);
    let exact = bucket.byExactUser.get(uKey);
    if (!exact) {
      exact = [];
      bucket.byExactUser.set(uKey, exact);
    }
    exact.push(t);
    if (t.user.kind === "wildcard") {
      let wc = bucket.wildcardsByType.get(t.user.typeName);
      if (!wc) {
        wc = [];
        bucket.wildcardsByType.set(t.user.typeName, wc);
      }
      wc.push(t);
    } else if (t.user.kind === "userset") {
      bucket.usersets.push(t);
    } else {
      bucket.directObjects.push(t);
    }
  }
  return bucket;
};

/**
 * Create a runtime-enforced read-only facade over a mutable `TupleIndex`.
 * External callers receive frozen defensive copies and cannot reflect or access mutable
 * buckets or mutators; internal evaluators retain zero-copy access via module-private WeakMaps.
 */
export const asReadonlyTupleIndex = (index: TupleIndex): ReadonlyTupleIndex => {
  const facade: ReadonlyTupleIndex = Object.freeze<ReadonlyTupleIndex>({
    get size() {
      return index.size;
    },
    getTuples: (o, r) => index.getTuples(o, r).map(cloneTupleImmutable),
    getByUserKey: (uKey) => index.getByUserKey(uKey).map(cloneTupleImmutable),
    hasObject: (ref) => index.hasObject(ref),
    getObjectsOfType: (typeName) => index.getObjectsOfType(typeName).map(cloneObjectRefImmutable),
  });
  INTERNAL_INDEX_MAP.set(facade, index);
  return facade;
};

/**
 * Mutable incremental index over a tenant's tuple set providing:
 * - O(1) exact-user and wildcard lookup per `(object, relation)`
 * - Pre-filtered `usersets` and `directObjects` arrays per `(object, relation)`
 * - Reverse `byUser` lookup for reverse-reachability `ListObjects`
 * - Object existence and per-type candidate maps
 */
export class TupleIndex implements ReadonlyTupleIndex {
  private readonly buckets = new Map<string, ObjectRelationBucket>();
  private readonly byUser = new Map<string, Tuple[]>();
  private readonly objectsByType = new Map<string, Map<string, { ref: ObjectRef; count: number }>>();
  private _size = 0;

  constructor() {
    TUPLE_INDEX_BUCKETS.set(this, this.buckets);
  }

  get size(): number {
    return this._size;
  }

  private addObjectRef(ref: ObjectRef): void {
    let typeMap = this.objectsByType.get(ref.typeName);
    if (!typeMap) {
      typeMap = new Map();
      this.objectsByType.set(ref.typeName, typeMap);
    }
    const existing = typeMap.get(ref.id);
    if (existing) {
      existing.count++;
    } else {
      typeMap.set(ref.id, { ref, count: 1 });
    }
  }

  private removeObjectRef(ref: ObjectRef): void {
    const typeMap = this.objectsByType.get(ref.typeName);
    if (!typeMap) return;
    const existing = typeMap.get(ref.id);
    if (!existing) return;
    existing.count--;
    if (existing.count <= 0) typeMap.delete(ref.id);
  }

  add(t: Tuple): void {
    this._size++;
    const key = `${t.object.typeName}:${t.object.id}#${t.relation}`;
    let bucket = this.buckets.get(key);
    if (!bucket) {
      bucket = createBucket();
      this.buckets.set(key, bucket);
    }
    bucket.all.push(t);

    const uKey = formatUserRef(t.user);
    let exactList = bucket.byExactUser.get(uKey);
    if (!exactList) {
      exactList = [];
      bucket.byExactUser.set(uKey, exactList);
    }
    exactList.push(t);

    if (t.user.kind === "wildcard") {
      let wcList = bucket.wildcardsByType.get(t.user.typeName);
      if (!wcList) {
        wcList = [];
        bucket.wildcardsByType.set(t.user.typeName, wcList);
      }
      wcList.push(t);
    } else if (t.user.kind === "userset") {
      bucket.usersets.push(t);
      this.addObjectRef(t.user.object);
    } else {
      bucket.directObjects.push(t);
      this.addObjectRef(t.user.ref);
    }
    this.addObjectRef(t.object);

    let revList = this.byUser.get(uKey);
    if (!revList) {
      revList = [];
      this.byUser.set(uKey, revList);
    }
    revList.push(t);
  }

  remove(t: Tuple): void {
    this._size--;
    const key = `${t.object.typeName}:${t.object.id}#${t.relation}`;
    const bucket = this.buckets.get(key);
    if (bucket) {
      removeFromList(bucket.all, t);
      const uKey = formatUserRef(t.user);
      const exactList = bucket.byExactUser.get(uKey);
      if (exactList) {
        removeUnordered(exactList, t);
        if (exactList.length === 0) bucket.byExactUser.delete(uKey);
      }
      if (t.user.kind === "wildcard") {
        const wcList = bucket.wildcardsByType.get(t.user.typeName);
        if (wcList) {
          removeUnordered(wcList, t);
          if (wcList.length === 0) bucket.wildcardsByType.delete(t.user.typeName);
        }
      } else if (t.user.kind === "userset") {
        removeUnordered(bucket.usersets, t);
      } else {
        removeUnordered(bucket.directObjects, t);
      }
      if (bucket.all.length === 0) this.buckets.delete(key);
    }

    const uKey = formatUserRef(t.user);
    const revList = this.byUser.get(uKey);
    if (revList) {
      removeUnordered(revList, t);
      if (revList.length === 0) this.byUser.delete(uKey);
    }

    this.removeObjectRef(t.object);
    if (t.user.kind === "direct") this.removeObjectRef(t.user.ref);
    else if (t.user.kind === "userset") this.removeObjectRef(t.user.object);
  }

  getTuples(o: ObjectRef, r: string): readonly Tuple[] {
    return this.buckets.get(`${o.typeName}:${o.id}#${r}`)?.all ?? EMPTY_TUPLES;
  }

  getByUserKey(uKey: string): readonly Tuple[] {
    return this.byUser.get(uKey) ?? EMPTY_TUPLES;
  }

  hasObject(ref: ObjectRef): boolean {
    return this.objectsByType.get(ref.typeName)?.has(ref.id) ?? false;
  }

  getObjectsOfType(typeName: string): ObjectRef[] {
    const typeMap = this.objectsByType.get(typeName);
    if (!typeMap) return [];
    const out: ObjectRef[] = [];
    for (const entry of typeMap.values()) out.push(entry.ref);
    return out;
  }

  clear(): void {
    this.buckets.clear();
    this.byUser.clear();
    this.objectsByType.clear();
    this._size = 0;
  }
}

const EMPTY_TUPLES: readonly Tuple[] = [];

const arrayIndexCache = new WeakMap<readonly Tuple[], TupleIndex>();

/**
 * Retrieve or build a `TupleIndex` for a tuple array.
 * Only caches arrays sealed via `Object.freeze(...)` so in-place caller
 * mutations on ordinary mutable arrays can never return a stale index.
 */
export function getOrBuildTupleIndex(ts: readonly Tuple[]): TupleIndex {
  const isFrozen = Object.isFrozen(ts);
  if (isFrozen) {
    const cached = arrayIndexCache.get(ts);
    if (cached) return cached;
  }

  const index = new TupleIndex();
  for (let i = 0; i < ts.length; i++) {
    index.add(ts[i]!);
  }
  if (isFrozen) {
    arrayIndexCache.set(ts, index);
  }
  return index;
}

/* -------------------------------------------------------------------------- */
/*  Bucketed, Kleene-memoized evaluator (verified against Warded/Eval.lean)   */
/* -------------------------------------------------------------------------- */

export type ScopedTupleLookup = (o: ObjectRef, r: string) => readonly Tuple[];

export const fullScanLookup = (ts: readonly Tuple[]): ScopedTupleLookup => () => ts;

export const indexedTupleLookup = (ts: readonly Tuple[]): ScopedTupleLookup => {
  const idx = getOrBuildTupleIndex(ts);
  return (o, r) => idx.getTuples(o, r);
};

const evalTupleCond = (ce: CondEval, t: Tuple): CondOutcome =>
  t.condition === undefined ? "satisfied" : ce(t);

const userMatchesDirectOrWildcard = (u: UserRef, tUser: UserRef): boolean =>
  userRefEq(tUser, u) ||
  (u.kind === "direct" && tUser.kind === "wildcard" && tUser.typeName === u.ref.typeName);

export const evalDirectTuples = (
  relDef: RelationDef,
  ce: CondEval,
  u: UserRef,
  o: ObjectRef,
  r: string,
  ts: readonly Tuple[],
): CheckOutcome => {
  let acc: CheckOutcome = "denied";
  for (let i = 0; i < ts.length; i++) {
    const t = ts[i]!;
    let cur: CheckOutcome = "denied";
    if (
      objectRefEq(t.object, o) &&
      t.relation === r &&
      allowsDirectUser(relDef.directRestrictions, t.user, t.condition?.name) &&
      userMatchesDirectOrWildcard(u, t.user)
    ) {
      cur = outcomeFromCond(evalTupleCond(ce, t));
    }
    acc = outcomeOr(acc, cur);
    if (acc === "allowed") return "allowed";
  }
  return acc;
};

export const evalUsersetTuples = (
  relDef: RelationDef,
  ce: CondEval,
  o: ObjectRef,
  r: string,
  step: (oNext: ObjectRef, rNext: string) => CheckOutcome,
  ts: readonly Tuple[],
): CheckOutcome => {
  let acc: CheckOutcome = "denied";
  for (let i = 0; i < ts.length; i++) {
    const t = ts[i]!;
    let cur: CheckOutcome = "denied";
    if (objectRefEq(t.object, o) && t.relation === r && t.user.kind === "userset") {
      if (allowsDirectUser(relDef.directRestrictions, t.user, t.condition?.name)) {
        const condOut = outcomeFromCond(evalTupleCond(ce, t));
        if (condOut === "denied") {
          cur = "denied";
        } else {
          cur = outcomeAnd(condOut, step(t.user.object, t.user.relation));
        }
      }
    }
    acc = outcomeOr(acc, cur);
    if (acc === "allowed") return "allowed";
  }
  return acc;
};

export const evalTtuTuples = (
  m: AuthModel,
  ce: CondEval,
  o: ObjectRef,
  tupleset: string,
  computedRel: string,
  step: (oNext: ObjectRef, rNext: string) => CheckOutcome,
  ts: readonly Tuple[],
): CheckOutcome => {
  const cm = compileModel(m);
  const tsRel = getCompiledRelation(cm, o.typeName, tupleset);
  if (!tsRel) return "denied";
  let acc: CheckOutcome = "denied";
  for (let i = 0; i < ts.length; i++) {
    const t = ts[i]!;
    let cur: CheckOutcome = "denied";
    if (objectRefEq(t.object, o) && t.relation === tupleset && t.user.kind === "direct") {
      if (
        allowsCompiledDirectUser(tsRel, t.user, t.condition?.name) &&
        getCompiledRelation(cm, t.user.ref.typeName, computedRel) !== undefined
      ) {
        const condOut = outcomeFromCond(evalTupleCond(ce, t));
        if (condOut === "denied") {
          cur = "denied";
        } else {
          cur = outcomeAnd(condOut, step(t.user.ref, computedRel));
        }
      }
    }
    acc = outcomeOr(acc, cur);
    if (acc === "allowed") return "allowed";
  }
  return acc;
};

/* -------------------------------------------------------------------------- */
/*  Optimized bucketed + Kleene-memoized evaluator (O14 & Kleene-invariant)   */
/* -------------------------------------------------------------------------- */

const evalDirectFromBucket = (
  rel: CompiledRelation,
  ce: CondEval,
  u: UserRef,
  uKey: string,
  bucket: ObjectRelationBucket | undefined,
): CheckOutcome => {
  if (!bucket) return "denied";
  let acc: CheckOutcome = "denied";

  const exact = bucket.byExactUser.get(uKey);
  if (exact) {
    for (let i = 0; i < exact.length; i++) {
      const t = exact[i]!;
      if (allowsCompiledDirectUser(rel, t.user, t.condition?.name)) {
        const cur = outcomeFromCond(evalTupleCond(ce, t));
        acc = outcomeOr(acc, cur);
        if (acc === "allowed") return "allowed";
      }
    }
  }

  if (u.kind === "direct") {
    const wildcards = bucket.wildcardsByType.get(u.ref.typeName);
    if (wildcards) {
      for (let i = 0; i < wildcards.length; i++) {
        const t = wildcards[i]!;
        if (allowsCompiledDirectUser(rel, t.user, t.condition?.name)) {
          const cur = outcomeFromCond(evalTupleCond(ce, t));
          acc = outcomeOr(acc, cur);
          if (acc === "allowed") return "allowed";
        }
      }
    }
  }

  return acc;
};

const evalUsersetsFromBucket = (
  rel: CompiledRelation,
  ce: CondEval,
  step: (oNext: ObjectRef, rNext: string) => CheckOutcome,
  bucket: ObjectRelationBucket | undefined,
): CheckOutcome => {
  if (!bucket || bucket.usersets.length === 0) return "denied";
  let acc: CheckOutcome = "denied";
  const list = bucket.usersets;
  for (let i = 0; i < list.length; i++) {
    const t = list[i]!;
    if (t.user.kind === "userset" && allowsCompiledDirectUser(rel, t.user, t.condition?.name)) {
      const condOut = outcomeFromCond(evalTupleCond(ce, t));
      if (condOut !== "denied") {
        const cur = outcomeAnd(condOut, step(t.user.object, t.user.relation));
        acc = outcomeOr(acc, cur);
        if (acc === "allowed") return "allowed";
      }
    }
  }
  return acc;
};

const evalTtuFromBucket = (
  cm: CompiledModel,
  tsRel: CompiledRelation,
  ce: CondEval,
  computedRel: string,
  step: (oNext: ObjectRef, rNext: string) => CheckOutcome,
  bucket: ObjectRelationBucket | undefined,
): CheckOutcome => {
  if (!bucket || bucket.directObjects.length === 0) return "denied";
  let acc: CheckOutcome = "denied";
  const list = bucket.directObjects;
  for (let i = 0; i < list.length; i++) {
    const t = list[i]!;
    if (
      t.user.kind === "direct" &&
      allowsCompiledDirectUser(tsRel, t.user, t.condition?.name) &&
      getCompiledRelation(cm, t.user.ref.typeName, computedRel) !== undefined
    ) {
      const condOut = outcomeFromCond(evalTupleCond(ce, t));
      if (condOut !== "denied") {
        const cur = outcomeAnd(condOut, step(t.user.ref, computedRel));
        acc = outcomeOr(acc, cur);
        if (acc === "allowed") return "allowed";
      }
    }
  }
  return acc;
};

const evalExprFast = (
  cm: CompiledModel,
  index: ReadonlyTupleIndex,
  ctxIndex: ReadonlyTupleIndex | undefined,
  ce: CondEval,
  u: UserRef,
  uKey: string,
  o: ObjectRef,
  r: string,
  rel: CompiledRelation,
  step: (oNext: ObjectRef, rNext: string) => CheckOutcome,
  e: UsersetExpr,
): CheckOutcome => {
  switch (e.kind) {
    case "this": {
      const b1 = lookupInternalBucket(index, o, r);
      const b2 = ctxIndex ? lookupInternalBucket(ctxIndex, o, r) : undefined;
      let acc = evalDirectFromBucket(rel, ce, u, uKey, b1);
      if (acc === "allowed") return "allowed";
      if (b2) {
        acc = outcomeOr(acc, evalDirectFromBucket(rel, ce, u, uKey, b2));
        if (acc === "allowed") return "allowed";
      }
      acc = outcomeOr(acc, evalUsersetsFromBucket(rel, ce, step, b1));
      if (acc === "allowed") return "allowed";
      if (b2) {
        acc = outcomeOr(acc, evalUsersetsFromBucket(rel, ce, step, b2));
      }
      return acc;
    }
    case "computed":
      return step(o, e.relation);
    case "ttu": {
      const tsRel = getCompiledRelation(cm, o.typeName, e.tupleset);
      if (!tsRel) return "denied";
      let acc = evalTtuFromBucket(
        cm,
        tsRel,
        ce,
        e.computedUserset,
        step,
        lookupInternalBucket(index, o, e.tupleset),
      );
      if (acc === "allowed") return "allowed";
      if (ctxIndex) {
        acc = outcomeOr(
          acc,
          evalTtuFromBucket(
            cm,
            tsRel,
            ce,
            e.computedUserset,
            step,
            lookupInternalBucket(ctxIndex, o, e.tupleset),
          ),
        );
      }
      return acc;
    }
    case "union": {
      const lhs = evalExprFast(cm, index, ctxIndex, ce, u, uKey, o, r, rel, step, e.lhs);
      if (lhs === "allowed") return "allowed";
      const rhs = evalExprFast(cm, index, ctxIndex, ce, u, uKey, o, r, rel, step, e.rhs);
      return outcomeOr(lhs, rhs);
    }
    case "intersection": {
      const lhs = evalExprFast(cm, index, ctxIndex, ce, u, uKey, o, r, rel, step, e.lhs);
      if (lhs === "denied") return "denied";
      const rhs = evalExprFast(cm, index, ctxIndex, ce, u, uKey, o, r, rel, step, e.rhs);
      return outcomeAnd(lhs, rhs);
    }
    case "exclusion": {
      const base = evalExprFast(cm, index, ctxIndex, ce, u, uKey, o, r, rel, step, e.base);
      if (base === "denied") return "denied";
      const sub = evalExprFast(cm, index, ctxIndex, ce, u, uKey, o, r, rel, step, e.subtract);
      return outcomeExclude(base, sub);
    }
  }
};

/**
 * Bucketed, backtrack-visited, Kleene-memoized evaluator.
 * Mathematically equivalent to `evalCheck` (Lean O1/O2/O3/O14):
 * - Uses O(1) mutable backtrack `Set` for path-scoped cycle detection
 * - Caches only definite Kleene verdicts (`"allowed"` | `"denied"`) keyed by `(o, r, fuel)`
 */
export const evalCheckWithIndex = (
  m: AuthModel,
  index: ReadonlyTupleIndex,
  ctxIndex: ReadonlyTupleIndex | undefined,
  ce: CondEval,
  fuel: number,
  u: UserRef,
  o: ObjectRef,
  r: string,
  initialVisited?: readonly CheckNode[],
): CheckOutcome => {
  const cm = compileModel(m);
  const uKey = formatUserRef(u);

  const hasInitialVisited = initialVisited !== undefined && initialVisited.length > 0;
  let visited: Set<string> | undefined;
  let memo: Map<string, "allowed" | "denied"> | undefined;

  if (hasInitialVisited) {
    visited = new Set<string>();
    for (let i = 0; i < initialVisited.length; i++) {
      const n = initialVisited[i]!;
      visited.add(`${n.object.typeName}:${n.object.id}#${n.relation}`);
    }
    memo = new Map<string, "allowed" | "denied">();
  }

  const walk = (remFuel: number, curO: ObjectRef, curR: string): CheckOutcome => {
    const nodeKey = `${curO.typeName}:${curO.id}#${curR}`;
    if (visited!.has(nodeKey)) return "cycle";
    if (remFuel <= 0) return "depthExceeded";
    const rel = getCompiledRelation(cm, curO.typeName, curR);
    if (!rel) return "denied";
    if (u.kind === "userset" && u.relation === curR && objectRefEq(u.object, curO)) {
      return "allowed";
    }

    const memoKey = `${nodeKey}@${remFuel}`;
    const cached = memo!.get(memoKey);
    if (cached !== undefined) return cached;

    visited!.add(nodeKey);
    let result: CheckOutcome;
    try {
      result = evalExprFast(
        cm,
        index,
        ctxIndex,
        ce,
        u,
        uKey,
        curO,
        curR,
        rel,
        (oNext, rNext) => walk(remFuel - 1, oNext, rNext),
        rel.def.rewrite,
      );
    } finally {
      visited!.delete(nodeKey);
    }

    if (result === "allowed" || result === "denied") {
      memo!.set(memoKey, result);
    }
    return result;
  };

  if (hasInitialVisited) {
    return walk(fuel, o, r);
  }

  if (fuel <= 0) return "depthExceeded";
  const rootRel = getCompiledRelation(cm, o.typeName, r);
  if (!rootRel) return "denied";
  if (u.kind === "userset" && u.relation === r && objectRefEq(u.object, o)) {
    return "allowed";
  }

  // Zero-allocation leaf fast path for direct-only checks (no visited Set / memo Map)
  if (rootRel.def.rewrite.kind === "this") {
    const b1 = lookupInternalBucket(index, o, r);
    const b2 = ctxIndex ? lookupInternalBucket(ctxIndex, o, r) : undefined;
    let acc = evalDirectFromBucket(rootRel, ce, u, uKey, b1);
    if (acc === "allowed") return "allowed";
    if (b2) {
      acc = outcomeOr(acc, evalDirectFromBucket(rootRel, ce, u, uKey, b2));
      if (acc === "allowed") return "allowed";
    }
    if ((!b1 || b1.usersets.length === 0) && (!b2 || b2.usersets.length === 0)) {
      return acc;
    }
  }

  const rootStep = (oNext: ObjectRef, rNext: string): CheckOutcome => {
    if (visited === undefined) {
      visited = new Set<string>();
      visited.add(`${o.typeName}:${o.id}#${r}`);
      memo = new Map<string, "allowed" | "denied">();
    }
    return walk(fuel - 1, oNext, rNext);
  };

  return evalExprFast(
    cm,
    index,
    ctxIndex,
    ce,
    u,
    uKey,
    o,
    r,
    rootRel,
    rootStep,
    rootRel.def.rewrite,
  );
};

export const evalExprWith = (
  m: AuthModel,
  lookup: ScopedTupleLookup,
  ce: CondEval,
  u: UserRef,
  o: ObjectRef,
  r: string,
  relDef: RelationDef,
  step: (oNext: ObjectRef, rNext: string) => CheckOutcome,
  e: UsersetExpr,
): CheckOutcome => {
  switch (e.kind) {
    case "this": {
      const relTuples = lookup(o, r);
      const direct = evalDirectTuples(relDef, ce, u, o, r, relTuples);
      if (direct === "allowed") return "allowed";
      const userset = evalUsersetTuples(relDef, ce, o, r, step, relTuples);
      return outcomeOr(direct, userset);
    }
    case "computed":
      return step(o, e.relation);
    case "ttu":
      return evalTtuTuples(m, ce, o, e.tupleset, e.computedUserset, step, lookup(o, e.tupleset));
    case "union": {
      const lhs = evalExprWith(m, lookup, ce, u, o, r, relDef, step, e.lhs);
      if (lhs === "allowed") return "allowed";
      const rhs = evalExprWith(m, lookup, ce, u, o, r, relDef, step, e.rhs);
      return outcomeOr(lhs, rhs);
    }
    case "intersection": {
      const lhs = evalExprWith(m, lookup, ce, u, o, r, relDef, step, e.lhs);
      if (lhs === "denied") return "denied";
      const rhs = evalExprWith(m, lookup, ce, u, o, r, relDef, step, e.rhs);
      return outcomeAnd(lhs, rhs);
    }
    case "exclusion": {
      const base = evalExprWith(m, lookup, ce, u, o, r, relDef, step, e.base);
      if (base === "denied") return "denied";
      const sub = evalExprWith(m, lookup, ce, u, o, r, relDef, step, e.subtract);
      return outcomeExclude(base, sub);
    }
  }
};

export const evalCheckScoped = (
  m: AuthModel,
  lookup: ScopedTupleLookup,
  ce: CondEval,
  fuel: number,
  visited: readonly CheckNode[],
  u: UserRef,
  o: ObjectRef,
  r: string,
): CheckOutcome => {
  const cm = compileModel(m);
  const visitedSet = new Set<string>();
  for (let i = 0; i < visited.length; i++) {
    const n = visited[i]!;
    visitedSet.add(`${n.object.typeName}:${n.object.id}#${n.relation}`);
  }
  const memo = new Map<string, "allowed" | "denied">();

  const walk = (remFuel: number, curO: ObjectRef, curR: string): CheckOutcome => {
    const nodeKey = `${curO.typeName}:${curO.id}#${curR}`;
    if (visitedSet.has(nodeKey)) return "cycle";
    if (remFuel <= 0) return "depthExceeded";
    const rel = getCompiledRelation(cm, curO.typeName, curR);
    if (!rel) return "denied";
    if (u.kind === "userset" && u.relation === curR && objectRefEq(u.object, curO)) {
      return "allowed";
    }
    const memoKey = `${nodeKey}@${remFuel}`;
    const cached = memo.get(memoKey);
    if (cached !== undefined) return cached;

    visitedSet.add(nodeKey);
    let result: CheckOutcome;
    try {
      result = evalExprWith(
        m,
        lookup,
        ce,
        u,
        curO,
        curR,
        rel.def,
        (oNext, rNext) => walk(remFuel - 1, oNext, rNext),
        rel.def.rewrite,
      );
    } finally {
      visitedSet.delete(nodeKey);
    }

    if (result === "allowed" || result === "denied") {
      memo.set(memoKey, result);
    }
    return result;
  };

  return walk(fuel, o, r);
};

/**
 * Total 5-valued authorization evaluator structurally mirroring `Warded.Eval.evalCheck`.
 */
export const evalCheck = (
  m: AuthModel,
  ts: readonly Tuple[],
  fuel: number,
  visited: readonly CheckNode[],
  u: UserRef,
  o: ObjectRef,
  r: string,
  ce: CondEval = alwaysSatisfiedCondEval,
): CheckOutcome => evalCheckWithIndex(m, getOrBuildTupleIndex(ts), undefined, ce, fuel, u, o, r, visited);

/**
 * Indexed `(object, relation)` evaluator proved equivalent to `evalCheck` in Lean O14.
 */
export const evalCheckIndexed = evalCheck;

/* -------------------------------------------------------------------------- */
/*  Async & Native Effect indexed evaluators (Lean O14)                       */
/* -------------------------------------------------------------------------- */

export type AsyncScopedTupleLookup = (o: ObjectRef, r: string) => Promise<readonly Tuple[]>;

const evalUsersetTuplesAsync = async (
  rel: CompiledRelation,
  ce: CondEval,
  o: ObjectRef,
  r: string,
  step: (oNext: ObjectRef, rNext: string) => Promise<CheckOutcome>,
  ts: readonly Tuple[],
): Promise<CheckOutcome> => {
  let acc: CheckOutcome = "denied";
  for (let i = 0; i < ts.length; i++) {
    const t = ts[i]!;
    if (
      objectRefEq(t.object, o) &&
      t.relation === r &&
      t.user.kind === "userset" &&
      allowsCompiledDirectUser(rel, t.user, t.condition?.name)
    ) {
      const condOut = outcomeFromCond(evalTupleCond(ce, t));
      if (condOut !== "denied") {
        acc = outcomeOr(acc, outcomeAnd(condOut, await step(t.user.object, t.user.relation)));
        if (acc === "allowed") return "allowed";
      }
    }
  }
  return acc;
};

const evalTtuTuplesAsync = async (
  cm: CompiledModel,
  tsRel: CompiledRelation,
  ce: CondEval,
  o: ObjectRef,
  tupleset: string,
  computedRel: string,
  step: (oNext: ObjectRef, rNext: string) => Promise<CheckOutcome>,
  ts: readonly Tuple[],
): Promise<CheckOutcome> => {
  let acc: CheckOutcome = "denied";
  for (let i = 0; i < ts.length; i++) {
    const t = ts[i]!;
    if (
      objectRefEq(t.object, o) &&
      t.relation === tupleset &&
      t.user.kind === "direct" &&
      allowsCompiledDirectUser(tsRel, t.user, t.condition?.name) &&
      getCompiledRelation(cm, t.user.ref.typeName, computedRel) !== undefined
    ) {
      const condOut = outcomeFromCond(evalTupleCond(ce, t));
      if (condOut !== "denied") {
        acc = outcomeOr(acc, outcomeAnd(condOut, await step(t.user.ref, computedRel)));
        if (acc === "allowed") return "allowed";
      }
    }
  }
  return acc;
};

const evalExprWithAsync = async (
  cm: CompiledModel,
  lookup: AsyncScopedTupleLookup,
  ce: CondEval,
  u: UserRef,
  o: ObjectRef,
  r: string,
  rel: CompiledRelation,
  step: (oNext: ObjectRef, rNext: string) => Promise<CheckOutcome>,
  e: UsersetExpr,
): Promise<CheckOutcome> => {
  switch (e.kind) {
    case "this": {
      const relTuples = await lookup(o, r);
      const direct = evalDirectTuples(rel.def, ce, u, o, r, relTuples);
      if (direct === "allowed") return "allowed";
      const userset = await evalUsersetTuplesAsync(rel, ce, o, r, step, relTuples);
      return outcomeOr(direct, userset);
    }
    case "computed":
      return step(o, e.relation);
    case "ttu": {
      const tsRel = getCompiledRelation(cm, o.typeName, e.tupleset);
      if (!tsRel) return "denied";
      return evalTtuTuplesAsync(
        cm,
        tsRel,
        ce,
        o,
        e.tupleset,
        e.computedUserset,
        step,
        await lookup(o, e.tupleset),
      );
    }
    case "union": {
      const lhs = await evalExprWithAsync(cm, lookup, ce, u, o, r, rel, step, e.lhs);
      if (lhs === "allowed") return "allowed";
      const rhs = await evalExprWithAsync(cm, lookup, ce, u, o, r, rel, step, e.rhs);
      return outcomeOr(lhs, rhs);
    }
    case "intersection": {
      const lhs = await evalExprWithAsync(cm, lookup, ce, u, o, r, rel, step, e.lhs);
      if (lhs === "denied") return "denied";
      const rhs = await evalExprWithAsync(cm, lookup, ce, u, o, r, rel, step, e.rhs);
      return outcomeAnd(lhs, rhs);
    }
    case "exclusion": {
      const base = await evalExprWithAsync(cm, lookup, ce, u, o, r, rel, step, e.base);
      if (base === "denied") return "denied";
      const sub = await evalExprWithAsync(cm, lookup, ce, u, o, r, rel, step, e.subtract);
      return outcomeExclude(base, sub);
    }
  }
};

export const evalCheckScopedAsync = async (
  m: AuthModel,
  lookup: AsyncScopedTupleLookup,
  ce: CondEval,
  fuel: number,
  visited: readonly CheckNode[],
  u: UserRef,
  o: ObjectRef,
  r: string,
): Promise<CheckOutcome> => {
  const cm = compileModel(m);
  const visitedSet = new Set<string>();
  for (let i = 0; i < visited.length; i++) {
    const n = visited[i]!;
    visitedSet.add(`${n.object.typeName}:${n.object.id}#${n.relation}`);
  }
  const memo = new Map<string, "allowed" | "denied">();

  const walk = async (remFuel: number, curO: ObjectRef, curR: string): Promise<CheckOutcome> => {
    const nodeKey = `${curO.typeName}:${curO.id}#${curR}`;
    if (visitedSet.has(nodeKey)) return "cycle";
    if (remFuel <= 0) return "depthExceeded";
    const rel = getCompiledRelation(cm, curO.typeName, curR);
    if (!rel) return "denied";
    if (u.kind === "userset" && u.relation === curR && objectRefEq(u.object, curO)) {
      return "allowed";
    }
    const memoKey = `${nodeKey}@${remFuel}`;
    const cached = memo.get(memoKey);
    if (cached !== undefined) return cached;

    visitedSet.add(nodeKey);
    let result: CheckOutcome;
    try {
      result = await evalExprWithAsync(
        cm,
        lookup,
        ce,
        u,
        curO,
        curR,
        rel,
        (oNext, rNext) => walk(remFuel - 1, oNext, rNext),
        rel.def.rewrite,
      );
    } finally {
      visitedSet.delete(nodeKey);
    }
    if (result === "allowed" || result === "denied") memo.set(memoKey, result);
    return result;
  };

  return walk(fuel, o, r);
};

export type EffectScopedTupleLookup<E = never, R = never> = (
  o: ObjectRef,
  r: string,
) => Effect.Effect<readonly Tuple[], E, R>;

const evalUsersetTuplesEffect = <E, R>(
  rel: CompiledRelation,
  ce: CondEval,
  o: ObjectRef,
  r: string,
  step: (oNext: ObjectRef, rNext: string) => Effect.Effect<CheckOutcome, E, R>,
  ts: readonly Tuple[],
): Effect.Effect<CheckOutcome, E, R> =>
  Effect.gen(function* () {
    let acc: CheckOutcome = "denied";
    for (let i = 0; i < ts.length; i++) {
      const t = ts[i]!;
      if (
        objectRefEq(t.object, o) &&
        t.relation === r &&
        t.user.kind === "userset" &&
        allowsCompiledDirectUser(rel, t.user, t.condition?.name)
      ) {
        const condOut = outcomeFromCond(evalTupleCond(ce, t));
        if (condOut !== "denied") {
          acc = outcomeOr(acc, outcomeAnd(condOut, yield* step(t.user.object, t.user.relation)));
          if (acc === "allowed") return "allowed";
        }
      }
    }
    return acc;
  });

const evalTtuTuplesEffect = <E, R>(
  cm: CompiledModel,
  tsRel: CompiledRelation,
  ce: CondEval,
  o: ObjectRef,
  tupleset: string,
  computedRel: string,
  step: (oNext: ObjectRef, rNext: string) => Effect.Effect<CheckOutcome, E, R>,
  ts: readonly Tuple[],
): Effect.Effect<CheckOutcome, E, R> =>
  Effect.gen(function* () {
    let acc: CheckOutcome = "denied";
    for (let i = 0; i < ts.length; i++) {
      const t = ts[i]!;
      if (
        objectRefEq(t.object, o) &&
        t.relation === tupleset &&
        t.user.kind === "direct" &&
        allowsCompiledDirectUser(tsRel, t.user, t.condition?.name) &&
        getCompiledRelation(cm, t.user.ref.typeName, computedRel) !== undefined
      ) {
        const condOut = outcomeFromCond(evalTupleCond(ce, t));
        if (condOut !== "denied") {
          acc = outcomeOr(acc, outcomeAnd(condOut, yield* step(t.user.ref, computedRel)));
          if (acc === "allowed") return "allowed";
        }
      }
    }
    return acc;
  });

const evalExprWithEffect = <E, R>(
  cm: CompiledModel,
  lookup: EffectScopedTupleLookup<E, R>,
  ce: CondEval,
  u: UserRef,
  o: ObjectRef,
  r: string,
  rel: CompiledRelation,
  step: (oNext: ObjectRef, rNext: string) => Effect.Effect<CheckOutcome, E, R>,
  e: UsersetExpr,
): Effect.Effect<CheckOutcome, E, R> =>
  Effect.suspend(() => {
    switch (e.kind) {
      case "this":
        return Effect.gen(function* () {
          const relTuples = yield* lookup(o, r);
          const direct = evalDirectTuples(rel.def, ce, u, o, r, relTuples);
          if (direct === "allowed") return "allowed";
          const userset = yield* evalUsersetTuplesEffect(rel, ce, o, r, step, relTuples);
          return outcomeOr(direct, userset);
        });
      case "computed":
        return step(o, e.relation);
      case "ttu": {
        const tsRel = getCompiledRelation(cm, o.typeName, e.tupleset);
        if (!tsRel) return Effect.succeed("denied" as const);
        return Effect.flatMap(lookup(o, e.tupleset), (tuples) =>
          evalTtuTuplesEffect(cm, tsRel, ce, o, e.tupleset, e.computedUserset, step, tuples),
        );
      }
      case "union":
        return Effect.gen(function* () {
          const lhs = yield* evalExprWithEffect(cm, lookup, ce, u, o, r, rel, step, e.lhs);
          if (lhs === "allowed") return "allowed";
          const rhs = yield* evalExprWithEffect(cm, lookup, ce, u, o, r, rel, step, e.rhs);
          return outcomeOr(lhs, rhs);
        });
      case "intersection":
        return Effect.gen(function* () {
          const lhs = yield* evalExprWithEffect(cm, lookup, ce, u, o, r, rel, step, e.lhs);
          if (lhs === "denied") return "denied";
          const rhs = yield* evalExprWithEffect(cm, lookup, ce, u, o, r, rel, step, e.rhs);
          return outcomeAnd(lhs, rhs);
        });
      case "exclusion":
        return Effect.gen(function* () {
          const base = yield* evalExprWithEffect(cm, lookup, ce, u, o, r, rel, step, e.base);
          if (base === "denied") return "denied";
          const sub = yield* evalExprWithEffect(cm, lookup, ce, u, o, r, rel, step, e.subtract);
          return outcomeExclude(base, sub);
        });
    }
  });

/**
 * Native Effect indexed `(object, relation)` evaluator isomorphic to `evalCheckIndexed` (Lean O14).
 * Uses mutable backtrack visited set and Kleene-safe DAG memoization.
 */
export const evalCheckScopedEffect = <E, R>(
  m: AuthModel,
  lookup: EffectScopedTupleLookup<E, R>,
  ce: CondEval,
  fuel: number,
  visited: readonly CheckNode[],
  u: UserRef,
  o: ObjectRef,
  r: string,
): Effect.Effect<CheckOutcome, E, R> =>
  Effect.suspend(() => {
    const cm = compileModel(m);
    const visitedSet = new Set<string>();
    for (let i = 0; i < visited.length; i++) {
      const n = visited[i]!;
      visitedSet.add(`${n.object.typeName}:${n.object.id}#${n.relation}`);
    }
    const memo = new Map<string, "allowed" | "denied">();

    const walk = (remFuel: number, curO: ObjectRef, curR: string): Effect.Effect<CheckOutcome, E, R> =>
      Effect.suspend(() => {
        const nodeKey = `${curO.typeName}:${curO.id}#${curR}`;
        if (visitedSet.has(nodeKey)) return Effect.succeed("cycle" as const);
        if (remFuel <= 0) return Effect.succeed("depthExceeded" as const);
        const rel = getCompiledRelation(cm, curO.typeName, curR);
        if (!rel) return Effect.succeed("denied" as const);
        if (u.kind === "userset" && u.relation === curR && objectRefEq(u.object, curO)) {
          return Effect.succeed("allowed" as const);
        }
        const memoKey = `${nodeKey}@${remFuel}`;
        const cached = memo.get(memoKey);
        if (cached !== undefined) return Effect.succeed(cached);

        visitedSet.add(nodeKey);
        return evalExprWithEffect(
          cm,
          lookup,
          ce,
          u,
          curO,
          curR,
          rel,
          (oNext, rNext) => walk(remFuel - 1, oNext, rNext),
          rel.def.rewrite,
        ).pipe(
          Effect.tap((result) =>
            Effect.sync(() => {
              if (result === "allowed" || result === "denied") memo.set(memoKey, result);
            }),
          ),
          Effect.ensuring(
            Effect.sync(() => {
              visitedSet.delete(nodeKey);
            }),
          ),
        );
      });

    return walk(fuel, o, r);
  });

export const check = (
  m: AuthModel,
  ts: readonly Tuple[],
  fuel: number,
  u: UserRef,
  o: ObjectRef,
  r: string,
  ce: CondEval = alwaysSatisfiedCondEval,
): boolean => outcomeToBool(evalCheck(m, ts, fuel, [], u, o, r, ce));

const dedupeObjectRefs = (refs: readonly ObjectRef[]): ObjectRef[] => {
  const seen = new Set<string>();
  const out: ObjectRef[] = [];
  for (let i = 0; i < refs.length; i++) {
    const ref = refs[i]!;
    const key = `${ref.typeName}:${ref.id}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(ref);
    }
  }
  return out;
};

export const candidateObjectsOfType = (ts: readonly Tuple[], targetType: string): ObjectRef[] =>
  getOrBuildTupleIndex(ts).getObjectsOfType(targetType);

export const candidateUsersOfType = (ts: readonly Tuple[], targetType: string): ObjectRef[] => {
  const seen = new Set<string>();
  const out: ObjectRef[] = [];
  for (let i = 0; i < ts.length; i++) {
    const t = ts[i]!;
    if (t.user.kind === "direct" && t.user.ref.typeName === targetType) {
      if (!seen.has(t.user.ref.id)) {
        seen.add(t.user.ref.id);
        out.push(t.user.ref);
      }
    }
  }
  return out;
};

/**
 * Reverse-reachability candidate collector for `ListObjects`:
 * walks backwards from `{ u, wildcard(u.type), reflexive(u) }` through reverse
 * tuple and model edges (`computed`, `userset`, `ttu`), yielding a strict
 * superset of all `(targetType, targetRel)` objects that can evaluate to
 * `allowed` or `conditionError`.
 */
export const collectReverseReachableObjects = (
  m: AuthModel,
  index: ReadonlyTupleIndex,
  ctxIndex: ReadonlyTupleIndex | undefined,
  u: UserRef,
  targetType: string,
  targetRel: string,
): ObjectRef[] => {
  const cm = compileModel(m);
  const visitedNodes = new Set<string>();
  const queue: { o: ObjectRef; r: string }[] = [];
  const candidates: ObjectRef[] = [];
  const seenCandidates = new Set<string>();

  const enqueue = (o: ObjectRef, r: string): void => {
    const key = `${o.typeName}:${o.id}#${r}`;
    if (visitedNodes.has(key)) return;
    visitedNodes.add(key);
    queue.push({ o, r });
    if (o.typeName === targetType && r === targetRel) {
      const objKey = `${o.typeName}:${o.id}`;
      if (!seenCandidates.has(objKey)) {
        seenCandidates.add(objKey);
        candidates.push(o);
      }
    }
  };

  const seedFromUserKey = (uKey: string): void => {
    const list1 = index.getByUserKey(uKey);
    for (let i = 0; i < list1.length; i++) {
      const t = list1[i]!;
      const rel = getCompiledRelation(cm, t.object.typeName, t.relation);
      if (rel && allowsCompiledDirectUser(rel, t.user, t.condition?.name)) {
        enqueue(t.object, t.relation);
      }
    }
    if (ctxIndex) {
      const list2 = ctxIndex.getByUserKey(uKey);
      for (let i = 0; i < list2.length; i++) {
        const t = list2[i]!;
        const rel = getCompiledRelation(cm, t.object.typeName, t.relation);
        if (rel && allowsCompiledDirectUser(rel, t.user, t.condition?.name)) {
          enqueue(t.object, t.relation);
        }
      }
    }
  };

  seedFromUserKey(formatUserRef(u));
  if (u.kind === "direct") {
    seedFromUserKey(`${u.ref.typeName}:*`);
  } else if (u.kind === "userset") {
    if (index.hasObject(u.object) || ctxIndex?.hasObject(u.object)) {
      enqueue(u.object, u.relation);
    }
  }

  let head = 0;
  while (head < queue.length) {
    const cur = queue[head++]!;
    const curObjStr = `${cur.o.typeName}:${cur.o.id}`;

    // 1. Computed userset reverse edges on the same object
    const compParents = cm.computedReverse.get(`${cur.o.typeName}#${cur.r}`);
    if (compParents) {
      for (let i = 0; i < compParents.length; i++) {
        enqueue(cur.o, compParents[i]!);
      }
    }

    // 2. Userset indirection reverse edges (`t.user == cur.o#cur.r`)
    const usersetKey = `${curObjStr}#${cur.r}`;
    seedFromUserKey(usersetKey);

    // 3. TTU reverse edges (`t.user == direct(cur.o)` where `ownerRel` uses `cur.r from t.relation`)
    const ttuEdges = cm.ttuReverse.get(cur.r);
    if (ttuEdges) {
      const scanTtuTuples = (tuples: readonly Tuple[]): void => {
        for (let i = 0; i < tuples.length; i++) {
          const t = tuples[i]!;
          if (t.user.kind !== "direct") continue;
          const tsRel = getCompiledRelation(cm, t.object.typeName, t.relation);
          if (!tsRel || !allowsCompiledDirectUser(tsRel, t.user, t.condition?.name)) continue;
          for (let j = 0; j < ttuEdges.length; j++) {
            const edge = ttuEdges[j]!;
            if (edge.ownerType === t.object.typeName && edge.tupleset === t.relation) {
              enqueue(t.object, edge.ownerRel);
            }
          }
        }
      };
      scanTtuTuples(index.getByUserKey(curObjStr));
      if (ctxIndex) scanTtuTuples(ctxIndex.getByUserKey(curObjStr));
    }
  }

  return candidates;
};

export const listObjects = (
  m: AuthModel,
  ts: readonly Tuple[],
  fuel: number,
  u: UserRef,
  targetType: string,
  r: string,
  ce: CondEval = alwaysSatisfiedCondEval,
): ObjectRef[] => {
  const index = getOrBuildTupleIndex(ts);
  const candidates = collectReverseReachableObjects(m, index, undefined, u, targetType, r);
  const out: ObjectRef[] = [];
  for (let i = 0; i < candidates.length; i++) {
    const o = candidates[i]!;
    if (evalCheckWithIndex(m, index, undefined, ce, fuel, u, o, r) === "allowed") {
      out.push(o);
    }
  }
  return out;
};

export const listUsersConcrete = (
  m: AuthModel,
  ts: readonly Tuple[],
  fuel: number,
  o: ObjectRef,
  r: string,
  targetType: string,
  ce: CondEval = alwaysSatisfiedCondEval,
): ObjectRef[] => {
  const index = getOrBuildTupleIndex(ts);
  return candidateUsersOfType(ts, targetType).filter(
    (u) => evalCheckWithIndex(m, index, undefined, ce, fuel, { kind: "direct", ref: u }, o, r) === "allowed",
  );
};

/* -------------------------------------------------------------------------- */
/*  OpenFGA `Expand` userset tree (mirrors Warded.Eval.expand, Lean O13)      */
/* -------------------------------------------------------------------------- */

const expandExpr = (
  cm: CompiledModel,
  index: ReadonlyTupleIndex,
  ctxIndex: ReadonlyTupleIndex | undefined,
  o: ObjectRef,
  r: string,
  rel: CompiledRelation,
  e: UsersetExpr,
): ExpandTree => {
  switch (e.kind) {
    case "this": {
      const users: UserRef[] = [];
      const pushValid = (tuples: readonly Tuple[]) => {
        for (let i = 0; i < tuples.length; i++) {
          const t = tuples[i]!;
          if (allowsCompiledDirectUser(rel, t.user, t.condition?.name)) {
            users.push(t.user);
          }
        }
      };
      pushValid(index.getTuples(o, r));
      if (ctxIndex) pushValid(ctxIndex.getTuples(o, r));
      return { kind: "leaf", users };
    }
    case "computed":
      return { kind: "computed", relation: e.relation };
    case "ttu": {
      const targets: ObjectRef[] = [];
      const tsRel = getCompiledRelation(cm, o.typeName, e.tupleset);
      if (tsRel) {
        const pushTargets = (tuples: readonly Tuple[]) => {
          for (let i = 0; i < tuples.length; i++) {
            const t = tuples[i]!;
            if (t.user.kind === "direct" && allowsCompiledDirectUser(tsRel, t.user, t.condition?.name)) {
              targets.push(t.user.ref);
            }
          }
        };
        pushTargets(lookupInternalBucket(index, o, e.tupleset)?.directObjects ?? EMPTY_TUPLES);
        if (ctxIndex) {
          pushTargets(lookupInternalBucket(ctxIndex, o, e.tupleset)?.directObjects ?? EMPTY_TUPLES);
        }
      }
      return { kind: "ttu", tupleset: e.tupleset, computedUserset: e.computedUserset, targets };
    }
    case "union":
      return {
        kind: "union",
        lhs: expandExpr(cm, index, ctxIndex, o, r, rel, e.lhs),
        rhs: expandExpr(cm, index, ctxIndex, o, r, rel, e.rhs),
      };
    case "intersection":
      return {
        kind: "intersection",
        lhs: expandExpr(cm, index, ctxIndex, o, r, rel, e.lhs),
        rhs: expandExpr(cm, index, ctxIndex, o, r, rel, e.rhs),
      };
    case "exclusion":
      return {
        kind: "difference",
        base: expandExpr(cm, index, ctxIndex, o, r, rel, e.base),
        subtract: expandExpr(cm, index, ctxIndex, o, r, rel, e.subtract),
      };
  }
};

export const expandWithIndex = (
  m: AuthModel,
  index: ReadonlyTupleIndex,
  ctxIndex: ReadonlyTupleIndex | undefined,
  o: ObjectRef,
  r: string,
): ExpandTree => {
  const cm = compileModel(m);
  if (!cm.types.has(o.typeName)) {
    throw new WardedValidationError({
      code: 2021,
      message: `Object type '${o.typeName}' is not defined in model`,
    });
  }
  const rel = getCompiledRelation(cm, o.typeName, r);
  if (!rel) {
    throw new WardedValidationError({
      code: 2022,
      message: `Relation '${o.typeName}#${r}' is not defined in model`,
    });
  }
  return expandExpr(cm, index, ctxIndex, o, r, rel, rel.def.rewrite);
};

export const expandStrict = (
  m: AuthModel,
  ts: readonly Tuple[],
  o: ObjectRef,
  r: string,
): ExpandTree => expandWithIndex(m, getOrBuildTupleIndex(ts), undefined, o, r);

export interface OpenFgaUsersetTreeNode {
  readonly name: string;
  readonly leaf?: {
    readonly users?: { readonly users: readonly string[] };
    readonly computed?: { readonly userset: string };
    readonly tupleToUserset?: {
      readonly tupleset: string;
      readonly computed: readonly { readonly userset: string }[];
    };
  };
  readonly union?: { readonly nodes: readonly OpenFgaUsersetTreeNode[] };
  readonly intersection?: { readonly nodes: readonly OpenFgaUsersetTreeNode[] };
  readonly difference?: {
    readonly base: OpenFgaUsersetTreeNode;
    readonly subtract: OpenFgaUsersetTreeNode;
  };
}

export interface OpenFgaExpandTreeJson {
  readonly root: OpenFgaUsersetTreeNode;
}

const expandTreeToNode = (
  object: ObjectRef,
  relation: string,
  tree: ExpandTree,
): OpenFgaUsersetTreeNode => {
  const objStr = formatObjectRef(object);
  const name = `${objStr}#${relation}`;
  switch (tree.kind) {
    case "leaf":
      return { name, leaf: { users: { users: tree.users.map(formatUserRef) } } };
    case "computed":
      return { name, leaf: { computed: { userset: `${objStr}#${tree.relation}` } } };
    case "ttu":
      return {
        name,
        leaf: {
          tupleToUserset: {
            tupleset: `${objStr}#${tree.tupleset}`,
            computed: tree.targets.map((t) => ({
              userset: `${formatObjectRef(t)}#${tree.computedUserset}`,
            })),
          },
        },
      };
    case "union":
      return {
        name,
        union: {
          nodes: [
            expandTreeToNode(object, relation, tree.lhs),
            expandTreeToNode(object, relation, tree.rhs),
          ],
        },
      };
    case "intersection":
      return {
        name,
        intersection: {
          nodes: [
            expandTreeToNode(object, relation, tree.lhs),
            expandTreeToNode(object, relation, tree.rhs),
          ],
        },
      };
    case "difference":
      return {
        name,
        difference: {
          base: expandTreeToNode(object, relation, tree.base),
          subtract: expandTreeToNode(object, relation, tree.subtract),
        },
      };
  }
};

/**
 * Convert Warded's `ExpandTree` into OpenFGA 1.1's `UsersetTree` wire JSON format.
 */
export const toOpenFgaExpandTree = (
  object: ObjectRef,
  relation: string,
  tree: ExpandTree,
): OpenFgaExpandTreeJson => ({
  root: expandTreeToNode(object, relation, tree),
});

/* -------------------------------------------------------------------------- */
/*  OpenFGA 1.1 API validation & full Check / ListObjects / ListUsers         */
/* -------------------------------------------------------------------------- */

const validateUserRefInModel = (
  cm: CompiledModel,
  u: UserRef,
  codeForMissingType: 2000 | 2021,
): void => {
  switch (u.kind) {
    case "direct":
      if (!cm.types.has(u.ref.typeName)) {
        throw new WardedValidationError({
          code: codeForMissingType,
          message: `User type '${u.ref.typeName}' is not defined in model`,
        });
      }
      return;
    case "wildcard":
      if (!cm.types.has(u.typeName)) {
        throw new WardedValidationError({
          code: codeForMissingType,
          message: `Wildcard user type '${u.typeName}' is not defined in model`,
        });
      }
      return;
    case "userset":
      if (!cm.types.has(u.object.typeName)) {
        throw new WardedValidationError({
          code: codeForMissingType,
          message: `Userset type '${u.object.typeName}' is not defined in model`,
        });
      }
      if (!getCompiledRelation(cm, u.object.typeName, u.relation)) {
        throw new WardedValidationError({
          code: 2000,
          message: `Userset relation '${u.object.typeName}#${u.relation}' is not defined in model`,
        });
      }
      return;
  }
};

export const validateTupleAgainstModel = (
  m: AuthModel,
  t: Tuple,
  errorCode: 2000 | 2027,
  conditionMismatchCode: 2000 | 2027 = errorCode,
): void => {
  const cm = compileModel(m);
  if (!cm.types.has(t.object.typeName)) {
    throw new WardedValidationError({
      code: errorCode,
      message: `Tuple object type '${t.object.typeName}' not found in model`,
    });
  }
  const rel = getCompiledRelation(cm, t.object.typeName, t.relation);
  if (!rel) {
    throw new WardedValidationError({
      code: errorCode,
      message: `Tuple relation '${t.object.typeName}#${t.relation}' not found in model`,
    });
  }
  if (!rel.allowedShapes.has(userRestrictionShapeKey(t.user))) {
    throw new WardedValidationError({
      code: errorCode,
      message: `Tuple user '${formatUserRef(t.user)}' is not allowed on '${t.object.typeName}#${t.relation}'`,
    });
  }
  if (!allowsCompiledDirectUser(rel, t.user, t.condition?.name)) {
    throw new WardedValidationError({
      code: conditionMismatchCode,
      message: `Tuple user '${formatUserRef(t.user)}'${t.condition ? ` with '${t.condition.name}'` : ""} is not allowed on '${t.object.typeName}#${t.relation}'`,
    });
  }
  if (t.user.kind === "userset" && !getCompiledRelation(cm, t.user.object.typeName, t.user.relation)) {
    throw new WardedValidationError({
      code: errorCode,
      message: `Tuple userset '${formatUserRef(t.user)}' not found in model`,
    });
  }
};

export const validateContextualTuples = (
  m: AuthModel,
  contextualTuples: readonly Tuple[],
  conditionMismatchCode: 2000 | 2027 = 2027,
): void => {
  for (let i = 0; i < contextualTuples.length; i++) {
    validateTupleAgainstModel(m, contextualTuples[i]!, 2027, conditionMismatchCode);
  }
};

const raiseIndeterminateError = (
  outcome: CheckOutcome,
  maxDepth: number,
  getLastCondError: () => string | undefined,
): void => {
  if (outcome === "depthExceeded") {
    throw new ResolutionTooComplexError({
      code: 2002,
      maxDepth,
      message: `Resolution exceeded max depth (${maxDepth})`,
    });
  }
  if (outcome === "conditionError") {
    throw new WardedValidationError({
      code: 2000,
      message: getLastCondError() ?? "Condition evaluation failed",
    });
  }
};

export const validateCheckInputs = (
  m: AuthModel,
  u: UserRef,
  o: ObjectRef,
  r: string,
  contextualTuples: readonly Tuple[] = [],
): void => {
  const cm = compileModel(m);
  if (!cm.types.has(o.typeName)) {
    throw new WardedValidationError({
      code: 2000,
      message: `Object type '${o.typeName}' is not defined in model`,
    });
  }
  if (!getCompiledRelation(cm, o.typeName, r)) {
    throw new WardedValidationError({
      code: 2000,
      message: `Relation '${o.typeName}#${r}' is not defined in model`,
    });
  }
  validateUserRefInModel(cm, u, 2000);
  validateContextualTuples(m, contextualTuples, 2027);
};

export const checkStrictWithIndex = (
  m: AuthModel,
  index: ReadonlyTupleIndex,
  u: UserRef,
  o: ObjectRef,
  r: string,
  contextualTuples: readonly Tuple[] = [],
  maxDepth: number = DEFAULT_MAX_DEPTH,
  context?: Readonly<Record<string, unknown>>,
): { readonly allowed: boolean; readonly outcome: CheckOutcome } => {
  validateCheckInputs(m, u, o, r, contextualTuples);
  const ctxIndex = contextualTuples.length > 0 ? getOrBuildTupleIndex(contextualTuples) : undefined;
  const { evalCond, getLastError } = createConditionEvaluator(m, context);
  const outcome = evalCheckWithIndex(m, index, ctxIndex, evalCond, maxDepth, u, o, r);
  raiseIndeterminateError(outcome, maxDepth, getLastError);
  return { allowed: outcome === "allowed", outcome };
};

export const checkStrict = (
  m: AuthModel,
  storedTuples: readonly Tuple[],
  u: UserRef,
  o: ObjectRef,
  r: string,
  contextualTuples: readonly Tuple[] = [],
  maxDepth: number = DEFAULT_MAX_DEPTH,
  context?: Readonly<Record<string, unknown>>,
): { readonly allowed: boolean; readonly outcome: CheckOutcome } =>
  checkStrictWithIndex(
    m,
    getOrBuildTupleIndex(storedTuples),
    u,
    o,
    r,
    contextualTuples,
    maxDepth,
    context,
  );

export const checkStrictAsync = async (
  m: AuthModel,
  lookupByObjectRelation: AsyncScopedTupleLookup,
  u: UserRef,
  o: ObjectRef,
  r: string,
  contextualTuples: readonly Tuple[] = [],
  maxDepth: number = DEFAULT_MAX_DEPTH,
  context?: Readonly<Record<string, unknown>>,
): Promise<{ readonly allowed: boolean; readonly outcome: CheckOutcome }> => {
  validateCheckInputs(m, u, o, r, contextualTuples);

  const memo = new Map<string, readonly Tuple[]>();
  const ctxIndex = contextualTuples.length > 0 ? getOrBuildTupleIndex(contextualTuples) : undefined;
  const cachedLookup: AsyncScopedTupleLookup = async (obj, rel) => {
    const key = `${obj.typeName}:${obj.id}#${rel}`;
    const existing = memo.get(key);
    if (existing !== undefined) return existing;
    const fetched = await lookupByObjectRelation(obj, rel);
    const extra = ctxIndex ? ctxIndex.getTuples(obj, rel) : EMPTY_TUPLES;
    const combined = extra.length > 0 ? [...fetched, ...extra] : fetched;
    memo.set(key, combined);
    return combined;
  };

  const { evalCond, getLastError } = createConditionEvaluator(m, context);
  const outcome = await evalCheckScopedAsync(m, cachedLookup, evalCond, maxDepth, [], u, o, r);
  raiseIndeterminateError(outcome, maxDepth, getLastError);
  return { allowed: outcome === "allowed", outcome };
};

export interface PrefetchedTupleBucket {
  readonly object: ObjectRef;
  readonly relation: string;
  readonly tuples: readonly Tuple[];
}

export const checkStrictEffect = <E, R>(
  m: AuthModel,
  lookupByObjectRelation: EffectScopedTupleLookup<E, R>,
  u: UserRef,
  o: ObjectRef,
  r: string,
  contextualTuples: readonly Tuple[] = [],
  maxDepth: number = DEFAULT_MAX_DEPTH,
  context?: Readonly<Record<string, unknown>>,
  prefetchedBuckets?: readonly PrefetchedTupleBucket[],
): Effect.Effect<
  { readonly allowed: boolean; readonly outcome: CheckOutcome; readonly fetchedBuckets: number },
  E | WardedValidationError | ResolutionTooComplexError,
  R
> =>
  Effect.gen(function* () {
    yield* Effect.try({
      try: () => validateCheckInputs(m, u, o, r, contextualTuples),
      catch: (e) =>
        e instanceof WardedValidationError
          ? e
          : new WardedValidationError({ code: 2000, message: String(e) }),
    });

    const memo = new Map<string, readonly Tuple[]>();
    let fetchedBuckets = 0;
    const ctxIndex = contextualTuples.length > 0 ? getOrBuildTupleIndex(contextualTuples) : undefined;
    if (prefetchedBuckets) {
      for (let i = 0; i < prefetchedBuckets.length; i++) {
        const bucket = prefetchedBuckets[i]!;
        const key = `${bucket.object.typeName}:${bucket.object.id}#${bucket.relation}`;
        fetchedBuckets++;
        const extra = ctxIndex ? ctxIndex.getTuples(bucket.object, bucket.relation) : EMPTY_TUPLES;
        memo.set(key, extra.length > 0 ? [...bucket.tuples, ...extra] : bucket.tuples);
      }
    }
    const cachedLookup: EffectScopedTupleLookup<E, R> = (obj, rel) =>
      Effect.suspend(() => {
        const key = `${obj.typeName}:${obj.id}#${rel}`;
        const existing = memo.get(key);
        if (existing !== undefined) return Effect.succeed(existing);
        return Effect.map(lookupByObjectRelation(obj, rel), (fetched) => {
          fetchedBuckets++;
          const extra = ctxIndex ? ctxIndex.getTuples(obj, rel) : EMPTY_TUPLES;
          const combined = extra.length > 0 ? [...fetched, ...extra] : fetched;
          memo.set(key, combined);
          return combined;
        });
      });

    const { evalCond, getLastError } = createConditionEvaluator(m, context);
    const outcome = yield* evalCheckScopedEffect(m, cachedLookup, evalCond, maxDepth, [], u, o, r);
    yield* Effect.try({
      try: () => raiseIndeterminateError(outcome, maxDepth, getLastError),
      catch: (e) =>
        e instanceof WardedValidationError || e instanceof ResolutionTooComplexError
          ? e
          : new WardedValidationError({ code: 2000, message: String(e) }),
    });
    return { allowed: outcome === "allowed", outcome, fetchedBuckets };
  });

export const validateListObjectsInputs = (
  m: AuthModel,
  u: UserRef,
  targetType: string,
  r: string,
  contextualTuples: readonly Tuple[] = [],
): void => {
  const cm = compileModel(m);
  if (!cm.types.has(targetType)) {
    throw new WardedValidationError({
      code: 2021,
      message: `Type '${targetType}' is not defined in model`,
    });
  }
  if (!getCompiledRelation(cm, targetType, r)) {
    throw new WardedValidationError({
      code: 2022,
      message: `Relation '${targetType}#${r}' is not defined in model`,
    });
  }
  validateUserRefInModel(cm, u, 2000);
  validateContextualTuples(m, contextualTuples, 2000);
};

export const listObjectsStrictWithIndex = (
  m: AuthModel,
  index: ReadonlyTupleIndex,
  u: UserRef,
  targetType: string,
  r: string,
  contextualTuples: readonly Tuple[] = [],
  maxDepth: number = DEFAULT_MAX_DEPTH,
  context?: Readonly<Record<string, unknown>>,
): ObjectRef[] => {
  validateListObjectsInputs(m, u, targetType, r, contextualTuples);
  const ctxIndex = contextualTuples.length > 0 ? getOrBuildTupleIndex(contextualTuples) : undefined;
  const { evalCond, getLastError } = createConditionEvaluator(m, context);
  const candidates = collectReverseReachableObjects(m, index, ctxIndex, u, targetType, r);
  const result: ObjectRef[] = [];
  for (let i = 0; i < candidates.length; i++) {
    const obj = candidates[i]!;
    const outcome = evalCheckWithIndex(m, index, ctxIndex, evalCond, maxDepth, u, obj, r);
    raiseIndeterminateError(outcome, maxDepth, getLastError);
    if (outcome === "allowed") result.push(obj);
  }
  return result;
};

export const listObjectsStrict = (
  m: AuthModel,
  storedTuples: readonly Tuple[],
  u: UserRef,
  targetType: string,
  r: string,
  contextualTuples: readonly Tuple[] = [],
  maxDepth: number = DEFAULT_MAX_DEPTH,
  context?: Readonly<Record<string, unknown>>,
): ObjectRef[] =>
  listObjectsStrictWithIndex(
    m,
    getOrBuildTupleIndex(storedTuples),
    u,
    targetType,
    r,
    contextualTuples,
    maxDepth,
    context,
  );

const walkReachableForListUsers = (
  cm: CompiledModel,
  index: ReadonlyTupleIndex,
  ctxIndex: ReadonlyTupleIndex | undefined,
  ce: CondEval,
  rootObj: ObjectRef,
  rootRel: string,
  filter: UserFilter,
  maxDepth: number,
): { readonly concreteUsers: ObjectRef[]; readonly conditionError: boolean } => {
  const found: ObjectRef[] = [];
  const seenUsers = new Set<string>();
  const bestRemaining = new Map<string, number>();
  let conditionError = false;

  const addUser = (ref: ObjectRef) => {
    if (!seenUsers.has(ref.id)) {
      seenUsers.add(ref.id);
      found.push(ref);
    }
  };

  const walkNode = (o: ObjectRef, r: string, remaining: number, checkErrors: boolean): void => {
    if (remaining <= 0) return;
    const key = `${o.typeName}:${o.id}#${r}:${checkErrors ? "1" : "0"}`;
    const prevRem = bestRemaining.get(key);
    if (prevRem !== undefined && prevRem >= remaining) return;
    const rel = getCompiledRelation(cm, o.typeName, r);
    if (!rel) return;
    bestRemaining.set(key, remaining);

    const scanBucket = (tuples: readonly Tuple[], propagateErr: boolean): void => {
      for (let i = 0; i < tuples.length; i++) {
        const t = tuples[i]!;
        if (!allowsCompiledDirectUser(rel, t.user, t.condition?.name)) continue;
        if (t.user.kind === "direct") {
          if (filter.relation === undefined && t.user.ref.typeName === filter.typeName) {
            if (propagateErr) {
              const c = evalTupleCond(ce, t);
              if (c === "error") {
                conditionError = true;
                addUser(t.user.ref);
              } else if (c === "satisfied") {
                addUser(t.user.ref);
              }
            } else {
              addUser(t.user.ref);
            }
          }
        } else if (t.user.kind === "wildcard") {
          if (propagateErr && filter.relation === undefined && t.user.typeName === filter.typeName) {
            const c = evalTupleCond(ce, t);
            if (c === "error") {
              conditionError = true;
            }
          }
        } else if (t.user.kind === "userset") {
          if (propagateErr) {
            const c = evalTupleCond(ce, t);
            if (c === "error") {
              conditionError = true;
              walkNode(t.user.object, t.user.relation, remaining - 1, true);
            } else if (c === "satisfied") {
              walkNode(t.user.object, t.user.relation, remaining - 1, true);
            }
          } else {
            walkNode(t.user.object, t.user.relation, remaining - 1, false);
          }
        }
      }
    };

    const scanTtu = (
      tsRel: CompiledRelation,
      tuples: readonly Tuple[],
      computedUserset: string,
      propagateErr: boolean,
    ): void => {
      for (let i = 0; i < tuples.length; i++) {
        const t = tuples[i]!;
        if (
          t.user.kind === "direct" &&
          allowsCompiledDirectUser(tsRel, t.user, t.condition?.name) &&
          getCompiledRelation(cm, t.user.ref.typeName, computedUserset) !== undefined
        ) {
          if (propagateErr) {
            const c = evalTupleCond(ce, t);
            if (c === "error") {
              conditionError = true;
              walkNode(t.user.ref, computedUserset, remaining - 1, true);
            } else if (c === "satisfied") {
              walkNode(t.user.ref, computedUserset, remaining - 1, true);
            }
          } else {
            walkNode(t.user.ref, computedUserset, remaining - 1, false);
          }
        }
      }
    };

    const walkExpr = (e: UsersetExpr, propagateErr: boolean): void => {
      switch (e.kind) {
        case "this":
          scanBucket(index.getTuples(o, r), propagateErr);
          if (ctxIndex) scanBucket(ctxIndex.getTuples(o, r), propagateErr);
          return;
        case "computed":
          walkNode(o, e.relation, remaining - 1, propagateErr);
          return;
        case "ttu": {
          const tsRel = getCompiledRelation(cm, o.typeName, e.tupleset);
          if (!tsRel) return;
          scanTtu(
            tsRel,
            lookupInternalBucket(index, o, e.tupleset)?.directObjects ?? EMPTY_TUPLES,
            e.computedUserset,
            propagateErr,
          );
          if (ctxIndex) {
            scanTtu(
              tsRel,
              lookupInternalBucket(ctxIndex, o, e.tupleset)?.directObjects ?? EMPTY_TUPLES,
              e.computedUserset,
              propagateErr,
            );
          }
          return;
        }
        case "union":
        case "intersection":
          walkExpr(e.lhs, propagateErr);
          walkExpr(e.rhs, propagateErr);
          return;
        case "exclusion":
          walkExpr(e.base, propagateErr);
          walkExpr(e.subtract, false);
          return;
      }
    };

    walkExpr(rel.def.rewrite, checkErrors);
  };

  walkNode(rootObj, rootRel, maxDepth, true);
  return { concreteUsers: found, conditionError };
};

const makeFreshWildcardProbe = (
  index: ReadonlyTupleIndex,
  ctxIndex: ReadonlyTupleIndex | undefined,
  typeName: string,
): UserRef => {
  let id = "__warded_probe_wildcard";
  while (
    index.hasObject({ typeName, id }) ||
    (ctxIndex !== undefined && ctxIndex.hasObject({ typeName, id }))
  ) {
    id += "_x";
  }
  return { kind: "direct", ref: { typeName, id } };
};

export const listUsersStrictWithIndex = (
  m: AuthModel,
  index: ReadonlyTupleIndex,
  o: ObjectRef,
  r: string,
  filters: readonly UserFilter[],
  contextualTuples: readonly Tuple[] = [],
  maxDepth: number = DEFAULT_MAX_DEPTH,
  context?: Readonly<Record<string, unknown>>,
): UserRef[] => {
  const cm = compileModel(m);
  if (!cm.types.has(o.typeName)) {
    throw new WardedValidationError({
      code: 2021,
      message: `Object type '${o.typeName}' is not defined in model`,
    });
  }
  const rootRel = getCompiledRelation(cm, o.typeName, r);
  if (!rootRel) {
    throw new WardedValidationError({
      code: 2022,
      message: `Relation '${o.typeName}#${r}' is not defined in model`,
    });
  }
  for (let i = 0; i < filters.length; i++) {
    const f = filters[i]!;
    if (!cm.types.has(f.typeName)) {
      throw new WardedValidationError({
        code: 2021,
        message: `Filter type '${f.typeName}' is not defined in model`,
      });
    }
    if (f.relation !== undefined && !getCompiledRelation(cm, f.typeName, f.relation)) {
      throw new WardedValidationError({
        code: 2022,
        message: `Filter relation '${f.typeName}#${f.relation}' is not defined in model`,
      });
    }
  }
  validateContextualTuples(m, contextualTuples, 2000);

  const ctxIndex = contextualTuples.length > 0 ? getOrBuildTupleIndex(contextualTuples) : undefined;
  const { evalCond, getLastError } = createConditionEvaluator(m, context);
  const results: UserRef[] = [];
  const seen = new Set<string>();
  const addUnique = (ref: UserRef) => {
    const key = formatUserRef(ref);
    if (!seen.has(key)) {
      seen.add(key);
      results.push(ref);
    }
  };

  for (let fi = 0; fi < filters.length; fi++) {
    const filter = filters[fi]!;
    const walked = walkReachableForListUsers(cm, index, ctxIndex, evalCond, o, r, filter, maxDepth);
    // Per OpenFGA 1.1 (`abac_tests.yaml` `relation_through_ttu_with_condition`), ListUsers must
    // fail with code 2000 whenever any reachable conditional edge cannot be evaluated, because
    // an unresolved branch could grant access to additional users beyond other union branches.
    if (walked.conditionError) {
      raiseIndeterminateError("conditionError", maxDepth, getLastError);
    }

    if (filter.relation !== undefined) {
      const objCandidates = dedupeObjectRefs([
        ...(o.typeName === filter.typeName ? [o] : []),
        ...index.getObjectsOfType(filter.typeName),
        ...(ctxIndex ? ctxIndex.getObjectsOfType(filter.typeName) : []),
      ]);
      for (let i = 0; i < objCandidates.length; i++) {
        const usersetRef: UserRef = {
          kind: "userset",
          object: objCandidates[i]!,
          relation: filter.relation,
        };
        const outcome = evalCheckWithIndex(m, index, ctxIndex, evalCond, maxDepth, usersetRef, o, r);
        raiseIndeterminateError(outcome, maxDepth, getLastError);
        if (outcome === "allowed") addUnique(usersetRef);
      }
    } else {
      const probe = makeFreshWildcardProbe(index, ctxIndex, filter.typeName);
      const probeOutcome = evalCheckWithIndex(m, index, ctxIndex, evalCond, maxDepth, probe, o, r);
      raiseIndeterminateError(probeOutcome, maxDepth, getLastError);
      if (probeOutcome === "allowed") {
        addUnique({ kind: "wildcard", typeName: filter.typeName });
      }

      const concreteUsers = walked.concreteUsers;
      if (!rootRel.hasNonMonotone && !walked.conditionError) {
        // Positive-only rewrite graph without condition errors: every concrete user reached
        // within maxDepth with satisfied conditions is guaranteed allowed without per-user re-check.
        if (filters.length === 1) {
          for (let i = 0; i < concreteUsers.length; i++) {
            results.push({ kind: "direct", ref: concreteUsers[i]! });
          }
        } else {
          for (let i = 0; i < concreteUsers.length; i++) {
            addUnique({ kind: "direct", ref: concreteUsers[i]! });
          }
        }
      } else {
        for (let i = 0; i < concreteUsers.length; i++) {
          const userRef: UserRef = { kind: "direct", ref: concreteUsers[i]! };
          const outcome = evalCheckWithIndex(m, index, ctxIndex, evalCond, maxDepth, userRef, o, r);
          raiseIndeterminateError(outcome, maxDepth, getLastError);
          if (outcome === "allowed") addUnique(userRef);
        }
      }
    }
  }

  return results;
};

export const listUsersStrict = (
  m: AuthModel,
  storedTuples: readonly Tuple[],
  o: ObjectRef,
  r: string,
  filters: readonly UserFilter[],
  contextualTuples: readonly Tuple[] = [],
  maxDepth: number = DEFAULT_MAX_DEPTH,
  context?: Readonly<Record<string, unknown>>,
): UserRef[] =>
  listUsersStrictWithIndex(
    m,
    getOrBuildTupleIndex(storedTuples),
    o,
    r,
    filters,
    contextualTuples,
    maxDepth,
    context,
  );
