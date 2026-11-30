import {
  alwaysSatisfiedCondEval,
  createConditionEvaluator,
  getClockParams,
  type ClockTracker,
} from "./cel.ts";
import { AbortedError, ResolutionTooComplexError, WardedValidationError } from "./errors.ts";
import {
  formatObjectRef,
  formatUserRef,
  freezeTupleImmutable,
  objectRefEq,
  userRefEq,
  type AuthModel,
  type CheckNode,
  type CheckOutcome,
  type CondEval,
  type ConditionDef,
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

export interface CompiledRelation {
  readonly def: RelationDef;
  readonly allowedKeys: ReadonlySet<string>;
  readonly allowedShapes: ReadonlySet<string>;
  readonly hasUnconditionalDirectShortcut: boolean;
  isReverseSink: boolean;
  hasUsersetConsumers: boolean;
  hasTtuConsumers: boolean;
  hasNonMonotone: boolean;
  hasConditions: boolean;
  hasDynamicConditions: boolean;
  reachableConditionNames: readonly string[];
  reachableContextKeys: readonly string[];
  isAcyclicSubgraph: boolean;
  maxAcyclicDepth: number;
  /** @internal */
  positiveDeps: CompiledRelation[];
}

export interface TtuReverseEdge {
  readonly ownerType: string;
  readonly tupleset: string;
  readonly ownerRel: string;
}

interface ReverseTargetPlan {
  readonly cone: ReadonlySet<CompiledRelation>;
  readonly computedOnlyToTarget: ReadonlySet<CompiledRelation>;
  readonly ttuTargetEdgesByRel: ReadonlyMap<string, readonly { readonly ownerType: string; readonly tupleset: string; readonly ownerRel: string; readonly ownerCompiled: CompiledRelation }[]>;
  /** Reverse-read scopes, by restriction shape (seeds) and by `type#relation` (TTU parents). */
  readonly seedScopes: Map<string, ReverseScope>;
  readonly ttuScopes: Map<string, ReverseScope>;
}

export interface CompiledModel {
  readonly types: ReadonlyMap<string, TypeDef>;
  readonly relations: ReadonlyMap<string, ReadonlyMap<string, CompiledRelation>>;
  readonly computedReverse: ReadonlyMap<string, readonly string[]>;
  readonly ttuReverse: ReadonlyMap<string, readonly TtuReverseEdge[]>;
  /** @internal */
  readonly reverseTargetPlans: Map<string, ReverseTargetPlan>;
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

export const userRestrictionShapeKey = (u: UserRef): string => {
  if (u.kind === "direct") return `d:${u.ref.typeName}`;
  if (u.kind === "wildcard") return `w:${u.typeName}`;
  return `u:${u.object.typeName}#${u.relation}`;
};

const compiledModelCache = new WeakMap<AuthModel, CompiledModel>();

export function compileModel(m: AuthModel): CompiledModel {
  const existing = compiledModelCache.get(m);
  if (existing) return existing;

  const types = new Map<string, TypeDef>();
  const relations = new Map<string, Map<string, CompiledRelation>>();
  const computedReverse = new Map<string, string[]>();
  const ttuReverse = new Map<string, TtuReverseEdge[]>();
  const usersetReferencedTargets = new Set<string>();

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

  const exprHasUnconditionalDirectShortcut = (e: UsersetExpr): boolean => {
    switch (e.kind) {
      case "this":
        return true;
      case "union":
        return (
          exprHasUnconditionalDirectShortcut(e.lhs) ||
          exprHasUnconditionalDirectShortcut(e.rhs)
        );
      case "computed":
      case "ttu":
      case "intersection":
      case "exclusion":
        return false;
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
        if (r.kind === "userset") {
          usersetReferencedTargets.add(`${r.typeName}#${r.relation}`);
        }
      }
      relMap.set(rd.name, {
        def: rd,
        allowedKeys,
        allowedShapes,
        hasUnconditionalDirectShortcut: exprHasUnconditionalDirectShortcut(rd.rewrite),
        isReverseSink: true,
        hasUsersetConsumers: false,
        hasTtuConsumers: false,
        hasNonMonotone: exprHasNonMonotone(rd.rewrite),
        hasConditions: false,
        hasDynamicConditions: false,
        reachableConditionNames: [],
        reachableContextKeys: [],
        isAcyclicSubgraph: false,
        maxAcyclicDepth: Number.POSITIVE_INFINITY,
        positiveDeps: [],
      });
      collectExprReverse(td.name, rd.name, rd.rewrite);
    }
    relations.set(td.name, relMap);
  }

  interface RelGraphNode {
    readonly rel: CompiledRelation;
    readonly deps: CompiledRelation[];
    readonly parents: number[];
    readonly condNames: Set<string>;
    readonly condKeys: Set<string>;
    hasMissingEdge: boolean;
  }

  const recordConditionName = (node: RelGraphNode, condName: string): void => {
    node.rel.hasConditions = true;
    node.condNames.add(condName);
    if (condName === "$expression") {
      node.rel.hasDynamicConditions = true;
      return;
    }
    const condDef =
      m.conditions && Object.hasOwn(m.conditions, condName) ? m.conditions[condName] : undefined;
    if (condDef) {
      for (const key of Object.keys(condDef.parameters)) {
        node.condKeys.add(key);
      }
    }
  };

  const collectExprDeps = (
    ownerType: string,
    e: UsersetExpr,
    node: RelGraphNode,
    inPositiveBranch: boolean,
  ): void => {
    switch (e.kind) {
      case "this":
        for (const r of node.rel.def.directRestrictions) {
          if (r.conditionName !== undefined) {
            recordConditionName(node, r.conditionName);
          }
          if (r.kind === "userset") {
            const target = relations.get(r.typeName)?.get(r.relation);
            if (target) {
              if (!node.deps.includes(target)) node.deps.push(target);
              if (inPositiveBranch && !node.rel.positiveDeps.includes(target)) {
                node.rel.positiveDeps.push(target);
              }
            } else {
              node.hasMissingEdge = true;
            }
          }
        }
        return;
      case "computed": {
        const target = relations.get(ownerType)?.get(e.relation);
        if (target) {
          if (!node.deps.includes(target)) node.deps.push(target);
          if (inPositiveBranch && !node.rel.positiveDeps.includes(target)) {
            node.rel.positiveDeps.push(target);
          }
        } else {
          node.hasMissingEdge = true;
        }
        return;
      }
      case "ttu": {
        const tsRel = relations.get(ownerType)?.get(e.tupleset);
        if (!tsRel) return;
        for (const r of tsRel.def.directRestrictions) {
          if (r.kind !== "direct") continue;
          if (r.conditionName !== undefined) {
            recordConditionName(node, r.conditionName);
          }
          const target = relations.get(r.typeName)?.get(e.computedUserset);
          if (target) {
            if (!node.deps.includes(target)) node.deps.push(target);
            if (inPositiveBranch && !node.rel.positiveDeps.includes(target)) {
              node.rel.positiveDeps.push(target);
            }
          }
        }
        return;
      }
      case "union":
      case "intersection":
        collectExprDeps(ownerType, e.lhs, node, inPositiveBranch);
        collectExprDeps(ownerType, e.rhs, node, inPositiveBranch);
        return;
      case "exclusion":
        collectExprDeps(ownerType, e.base, node, inPositiveBranch);
        collectExprDeps(ownerType, e.subtract, node, false);
        return;
    }
  };

  const allNodes: RelGraphNode[] = [];
  const relToNodeIdx = new Map<CompiledRelation, number>();
  for (const [typeName, relMap] of relations) {
    for (const [relName, rel] of relMap) {
      const fullKey = `${typeName}#${relName}`;
      const hasUserset = usersetReferencedTargets.has(fullKey);
      let hasTtu = false;
      const ttuEdges = ttuReverse.get(relName);
      if (ttuEdges) {
        for (let i = 0; i < ttuEdges.length; i++) {
          const edge = ttuEdges[i]!;
          const tsRel = relations.get(edge.ownerType)?.get(edge.tupleset);
          if (tsRel && tsRel.allowedShapes.has(`d:${typeName}`)) {
            hasTtu = true;
            break;
          }
        }
      }
      rel.hasUsersetConsumers = hasUserset;
      rel.hasTtuConsumers = hasTtu;
      rel.isReverseSink = !computedReverse.has(fullKey) && !hasUserset && !hasTtu;

      const node: RelGraphNode = {
        rel,
        deps: [],
        parents: [],
        condNames: new Set<string>(),
        condKeys: new Set<string>(),
        hasMissingEdge: false,
      };
      relToNodeIdx.set(rel, allNodes.length);
      allNodes.push(node);
      collectExprDeps(typeName, rel.def.rewrite, node, true);
    }
  }

  // Build reverse adjacency for Kahn's acyclicity & exact max-depth pass.
  const outDeg = new Int32Array(allNodes.length);
  for (let i = 0; i < allNodes.length; i++) {
    const node = allNodes[i]!;
    outDeg[i] = node.deps.length;
    for (let j = 0; j < node.deps.length; j++) {
      const depIdx = relToNodeIdx.get(node.deps[j]!)!;
      allNodes[depIdx]!.parents.push(i);
    }
  }

  // Fixpoint propagation for hasNonMonotone, hasConditions, hasDynamicConditions, condNames, condKeys.
  let changed = true;
  while (changed) {
    changed = false;
    for (let i = 0; i < allNodes.length; i++) {
      const node = allNodes[i]!;
      const rel = node.rel;
      for (let j = 0; j < node.deps.length; j++) {
        const depNode = allNodes[relToNodeIdx.get(node.deps[j]!)!]!;
        const depRel = depNode.rel;
        if (!rel.hasNonMonotone && depRel.hasNonMonotone) {
          rel.hasNonMonotone = true;
          changed = true;
        }
        if (!rel.hasConditions && depRel.hasConditions) {
          rel.hasConditions = true;
          changed = true;
        }
        if (!rel.hasDynamicConditions && depRel.hasDynamicConditions) {
          rel.hasDynamicConditions = true;
          changed = true;
        }
        if (depNode.condNames.size > 0) {
          for (const cn of depNode.condNames) {
            if (!node.condNames.has(cn)) {
              node.condNames.add(cn);
              changed = true;
            }
          }
        }
        if (!rel.hasDynamicConditions && depNode.condKeys.size > 0) {
          for (const k of depNode.condKeys) {
            if (!node.condKeys.has(k)) {
              node.condKeys.add(k);
              changed = true;
            }
          }
        }
      }
    }
  }

  for (let i = 0; i < allNodes.length; i++) {
    const node = allNodes[i]!;
    if (node.condNames.size > 0) {
      node.rel.reachableConditionNames = Array.from(node.condNames).sort();
    }
    if (!node.rel.hasDynamicConditions && node.condKeys.size > 0) {
      node.rel.reachableContextKeys = Array.from(node.condKeys).sort();
    }
  }

  // Reverse Kahn's algorithm: nodes whose outDeg reaches 0 have zero cycles in their subgraph
  // and exact finite maxAcyclicDepth.
  const kahnQueue: number[] = [];
  for (let i = 0; i < allNodes.length; i++) {
    if (outDeg[i] === 0) {
      const node = allNodes[i]!;
      node.rel.isAcyclicSubgraph = true;
      node.rel.maxAcyclicDepth = node.hasMissingEdge ? 1 : 0;
      kahnQueue.push(i);
    }
  }
  let qHead = 0;
  while (qHead < kahnQueue.length) {
    const idx = kahnQueue[qHead++]!;
    const node = allNodes[idx]!;
    const childDepth = node.rel.maxAcyclicDepth + 1;
    const parents = node.parents;
    for (let i = 0; i < parents.length; i++) {
      const pIdx = parents[i]!;
      const pNode = allNodes[pIdx]!;
      if (pNode.rel.maxAcyclicDepth === Number.POSITIVE_INFINITY) {
        pNode.rel.maxAcyclicDepth = pNode.hasMissingEdge ? Math.max(1, childDepth) : childDepth;
      } else if (childDepth > pNode.rel.maxAcyclicDepth) {
        pNode.rel.maxAcyclicDepth = childDepth;
      }
      outDeg[pIdx] = outDeg[pIdx]! - 1;
      if (outDeg[pIdx] === 0) {
        pNode.rel.isAcyclicSubgraph = true;
        kahnQueue.push(pIdx);
      }
    }
  }
  for (let i = 0; i < allNodes.length; i++) {
    const rel = allNodes[i]!.rel;
    if (!rel.isAcyclicSubgraph) {
      rel.maxAcyclicDepth = Number.POSITIVE_INFINITY;
    }
  }

  const compiled: CompiledModel = {
    types,
    relations,
    computedReverse,
    ttuReverse,
    reverseTargetPlans: new Map(),
  };
  compiledModelCache.set(m, compiled);
  return compiled;
}

export const getCompiledRelation = (
  cm: CompiledModel,
  typeName: string,
  relName: string,
): CompiledRelation | undefined => cm.relations.get(typeName)?.get(relName);

export const allowsCompiledDirectUser = (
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

const BUCKET_INDEX_THRESHOLD = 4;

/** @internal */
export interface ObjectRelationBucket {
  readonly all: Tuple[];
  byExactUser: Map<string, Tuple | Tuple[]> | undefined;
  wildcardsByType: Map<string, Tuple | Tuple[]> | undefined;
  usersets: Tuple[] | undefined;
  directObjects: Tuple[] | undefined;
}

const createBucket = (): ObjectRelationBucket => ({
  all: [],
  byExactUser: undefined,
  wildcardsByType: undefined,
  usersets: undefined,
  directObjects: undefined,
});

const removeUnordered = (arr: Tuple[], target: Tuple): void => {
  const idx = arr.indexOf(target);
  if (idx === -1) return;
  const last = arr.length - 1;
  if (idx !== last) arr[idx] = arr[last]!;
  arr.pop();
};

const addToMapList = (map: Map<string, Tuple | Tuple[]>, key: string, t: Tuple): void => {
  const existing = map.get(key);
  if (existing === undefined) {
    map.set(key, t);
  } else if (Array.isArray(existing)) {
    existing.push(t);
  } else {
    map.set(key, [existing, t]);
  }
};

const removeFromMapList = (map: Map<string, Tuple | Tuple[]>, key: string, t: Tuple): void => {
  const existing = map.get(key);
  if (existing === undefined) return;
  if (!Array.isArray(existing)) {
    if (existing === t) map.delete(key);
    return;
  }
  removeUnordered(existing, t);
  if (existing.length === 0) map.delete(key);
  else if (existing.length === 1) map.set(key, existing[0]!);
};

const addTupleToBucket = (bucket: ObjectRelationBucket, t: Tuple, uKey?: string): void => {
  bucket.all.push(t);
  if (bucket.byExactUser === undefined) {
    if (bucket.all.length <= BUCKET_INDEX_THRESHOLD) return;
    const byExactUser = new Map<string, Tuple | Tuple[]>();
    const wildcardsByType = new Map<string, Tuple | Tuple[]>();
    const usersets: Tuple[] = [];
    const directObjects: Tuple[] = [];
    const all = bucket.all;
    for (let i = 0; i < all.length; i++) {
      const item = all[i]!;
      addToMapList(byExactUser, formatUserRef(item.user), item);
      if (item.user.kind === "wildcard") {
        addToMapList(wildcardsByType, item.user.typeName, item);
      } else if (item.user.kind === "userset") {
        usersets.push(item);
      } else {
        directObjects.push(item);
      }
    }
    bucket.byExactUser = byExactUser;
    bucket.wildcardsByType = wildcardsByType;
    bucket.usersets = usersets;
    bucket.directObjects = directObjects;
    return;
  }
  addToMapList(bucket.byExactUser, uKey ?? formatUserRef(t.user), t);
  if (t.user.kind === "wildcard") {
    addToMapList(bucket.wildcardsByType!, t.user.typeName, t);
  } else if (t.user.kind === "userset") {
    bucket.usersets!.push(t);
  } else {
    bucket.directObjects!.push(t);
  }
};

const removeTupleFromBucket = (bucket: ObjectRelationBucket, t: Tuple, uKey: string): void => {
  if (bucket.all.length === 1) {
    if (bucket.all[0] === t) bucket.all.length = 0;
  } else {
    removeUnordered(bucket.all, t);
  }
  if (bucket.byExactUser === undefined) return;
  removeFromMapList(bucket.byExactUser, uKey, t);
  if (t.user.kind === "wildcard") {
    removeFromMapList(bucket.wildcardsByType!, t.user.typeName, t);
  } else if (t.user.kind === "userset") {
    removeUnordered(bucket.usersets!, t);
  } else {
    removeUnordered(bucket.directObjects!, t);
  }
};

const bucketHasUsersets = (bucket: ObjectRelationBucket | undefined): boolean => {
  if (!bucket) return false;
  if (bucket.usersets !== undefined) return bucket.usersets.length > 0;
  const all = bucket.all;
  for (let i = 0; i < all.length; i++) {
    if (all[i]!.user.kind === "userset") return true;
  }
  return false;
};

const INTERNAL_INDEX_MAP = new WeakMap<ReadonlyTupleIndex, TupleIndex>();
const READONLY_INDEX_BUCKETS = new WeakMap<ReadonlyTupleIndex, Map<string, ObjectRelationBucket>>();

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
  const frozen = freezeTupleImmutable(t);
  if (!frozen.ok) {
    throw new WardedValidationError({ code: 2000, message: frozen.message });
  }
  return frozen.value;
};

const resolveInternalIndex = (index: ReadonlyTupleIndex): TupleIndex | undefined => {
  if (index instanceof TupleIndex) return index;
  return INTERNAL_INDEX_MAP.get(index);
};

/** @internal */
export const bucketFromTuples = (tuples: readonly Tuple[]): ObjectRelationBucket | undefined => {
  if (tuples.length === 0) return undefined;
  const bucket = createBucket();
  for (let i = 0; i < tuples.length; i++) {
    addTupleToBucket(bucket, tuples[i]!);
  }
  return bucket;
};

/** The `(objectType, relation)` pairs a reverse read by user is limited to. */
export interface ReverseScope {
  readonly key: string;
  readonly pairs: readonly { readonly objectType: string; readonly relation: string }[];
}

/**
 * Index that holds only part of a tenant. A lookup it cannot answer returns nothing and is recorded
 * as a pending read, so a result is valid only when no read is pending after the evaluation
 * (Lean O18, `evalPartial_sound`).
 *
 * @internal
 */
export abstract class LazyTupleIndex implements ReadonlyTupleIndex {
  readonly size = 0;
  /** Tuples that can match subject `u` on `(o, r)`, plus the usersets. Never valid for a tupleset. */
  abstract directBucket(o: ObjectRef, r: string, u: UserRef): ObjectRelationBucket | undefined;
  /** Every tuple of `(o, r)`. */
  abstract wholeBucket(o: ObjectRef, r: string): ObjectRelationBucket | undefined;
  abstract getTuples(o: ObjectRef, r: string): readonly Tuple[];
  abstract tuplesOfUser(uKey: string, scope: ReverseScope): readonly Tuple[];
  /** Whether a stored tuple of the tenant mentions `ref`. */
  abstract objectExists(ref: ObjectRef): boolean;
  /** Whether a tuple read so far mentions `ref`. */
  abstract hasObject(ref: ObjectRef): boolean;
  abstract readonly pendingCount: number;
  /** Stop the current evaluation early when a read is pending. */
  abstract checkpoint(): void;
  getByUserKey(): readonly Tuple[] {
    return EMPTY_TUPLES;
  }
  getObjectsOfType(): readonly ObjectRef[] {
    return [];
  }
}

/** Bucket for the direct (`this`) part of a relation, as seen by subject `u`. */
const lookupDirectBucket = (
  index: ReadonlyTupleIndex,
  o: ObjectRef,
  r: string,
  u: UserRef,
): ObjectRelationBucket | undefined => {
  const buckets = READONLY_INDEX_BUCKETS.get(index);
  if (buckets) return buckets.get(`${o.typeName}:${o.id}#${r}`);
  return index instanceof LazyTupleIndex
    ? index.directBucket(o, r, u)
    : bucketFromTuples(index.getTuples(o, r));
};

/** Whole bucket, used for tuplesets: filtering one by subject would lose parents. */
const lookupWholeBucket = (
  index: ReadonlyTupleIndex,
  o: ObjectRef,
  r: string,
): ObjectRelationBucket | undefined => {
  const buckets = READONLY_INDEX_BUCKETS.get(index);
  if (buckets) return buckets.get(`${o.typeName}:${o.id}#${r}`);
  return index instanceof LazyTupleIndex
    ? index.wholeBucket(o, r)
    : bucketFromTuples(index.getTuples(o, r));
};

/**
 * A side that is waiting for reads looks denied. Evaluating the other side anyway lets both sides'
 * reads go out together; the outcome of such a run is discarded.
 */
const pendingReads = (index: ReadonlyTupleIndex): number =>
  index instanceof LazyTupleIndex ? index.pendingCount : 0;

const checkpointReads = (index: ReadonlyTupleIndex): void => {
  if (index instanceof LazyTupleIndex) index.checkpoint();
};

const buildForwardTupleIndex = (ts: readonly Tuple[]): ReadonlyTupleIndex => {
  const buckets = new Map<string, ObjectRelationBucket>();
  for (let i = 0; i < ts.length; i++) {
    const t = ts[i]!;
    const key = `${t.object.typeName}:${t.object.id}#${t.relation}`;
    let bucket = buckets.get(key);
    if (!bucket) {
      bucket = createBucket();
      buckets.set(key, bucket);
    }
    addTupleToBucket(bucket, t);
  }
  const idx: ReadonlyTupleIndex = {
    size: ts.length,
    getTuples: (o, r) => buckets.get(`${o.typeName}:${o.id}#${r}`)?.all ?? EMPTY_TUPLES,
    getByUserKey: () => EMPTY_TUPLES,
    hasObject: () => false,
    getObjectsOfType: () => [],
  };
  READONLY_INDEX_BUCKETS.set(idx, buckets);
  return idx;
};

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
  const buckets = READONLY_INDEX_BUCKETS.get(index);
  if (buckets) READONLY_INDEX_BUCKETS.set(facade, buckets);
  return facade;
};

export class TupleIndex implements ReadonlyTupleIndex {
  private readonly buckets = new Map<string, ObjectRelationBucket>();
  private readonly byUser = new Map<string, Tuple | Tuple[]>();
  private readonly objectsByType = new Map<string, Map<string, { ref: ObjectRef; count: number }>>();
  private readonly conditionCounts = new Map<string, number>();
  private _size = 0;

  constructor() {
    READONLY_INDEX_BUCKETS.set(this, this.buckets);
  }

  get size(): number {
    return this._size;
  }

  /** @internal */
  get activeConditionTypeCount(): number {
    return this.conditionCounts.size;
  }

  /** @internal */
  hasCondition(name: string): boolean {
    return this.conditionCounts.has(name);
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
    if (t.condition !== undefined) {
      const cName = t.condition.name;
      this.conditionCounts.set(cName, (this.conditionCounts.get(cName) ?? 0) + 1);
    }
    const key = `${t.object.typeName}:${t.object.id}#${t.relation}`;
    let bucket = this.buckets.get(key);
    if (!bucket) {
      bucket = createBucket();
      this.buckets.set(key, bucket);
    }
    const uKey = formatUserRef(t.user);
    addTupleToBucket(bucket, t, uKey);

    if (t.user.kind === "userset") {
      this.addObjectRef(t.user.object);
    } else if (t.user.kind === "direct") {
      this.addObjectRef(t.user.ref);
    }
    this.addObjectRef(t.object);

    addToMapList(this.byUser, uKey, t);
  }

  remove(t: Tuple): void {
    this._size--;
    if (t.condition !== undefined) {
      const cName = t.condition.name;
      const prev = this.conditionCounts.get(cName);
      if (prev !== undefined) {
        if (prev <= 1) this.conditionCounts.delete(cName);
        else this.conditionCounts.set(cName, prev - 1);
      }
    }
    const key = `${t.object.typeName}:${t.object.id}#${t.relation}`;
    const uKey = formatUserRef(t.user);
    const bucket = this.buckets.get(key);
    if (bucket) {
      removeTupleFromBucket(bucket, t, uKey);
      if (bucket.all.length === 0) this.buckets.delete(key);
    }

    removeFromMapList(this.byUser, uKey, t);

    this.removeObjectRef(t.object);
    if (t.user.kind === "direct") this.removeObjectRef(t.user.ref);
    else if (t.user.kind === "userset") this.removeObjectRef(t.user.object);
  }

  getTuples(o: ObjectRef, r: string): readonly Tuple[] {
    return this.buckets.get(`${o.typeName}:${o.id}#${r}`)?.all ?? EMPTY_TUPLES;
  }

  /** @internal */
  getByUserKeyEntry(uKey: string): Tuple | Tuple[] | undefined {
    return this.byUser.get(uKey);
  }

  getByUserKey(uKey: string): readonly Tuple[] {
    const entry = this.byUser.get(uKey);
    if (entry === undefined) return EMPTY_TUPLES;
    return Array.isArray(entry) ? entry : [entry];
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
    this.conditionCounts.clear();
    this._size = 0;
  }
}

const EMPTY_STRING_LIST: readonly string[] = [];
const conditionParamKeysCache = new WeakMap<ConditionDef, readonly string[]>();

const getConditionParamKeys = (condDef: ConditionDef): readonly string[] => {
  let keys = conditionParamKeysCache.get(condDef);
  if (!keys) {
    const raw = Object.keys(condDef.parameters);
    keys = raw.length === 0 ? EMPTY_STRING_LIST : raw.sort();
    conditionParamKeysCache.set(condDef, keys);
  }
  return keys;
};

/** Request context keys a verdict can depend on. */
export interface ContextPlan {
  readonly keys: readonly string[];
  /**
   * Keys that every reachable condition only orders against a deadline, so a cached verdict can
   * carry a validity window instead of the exact value.
   */
  readonly clockKeys: readonly string[];
}

const EMPTY_CONTEXT_PLAN: ContextPlan = { keys: EMPTY_STRING_LIST, clockKeys: EMPTY_STRING_LIST };
const conditionPlanCache = new WeakMap<ConditionDef, ContextPlan>();
const relationPlanCache = new WeakMap<CompiledRelation, ContextPlan>();

const makeContextPlan = (keys: readonly string[], conds: readonly ConditionDef[]): ContextPlan => {
  if (keys.length === 0) return EMPTY_CONTEXT_PLAN;
  const clockKeys = keys.filter((k) =>
    conds.every((c) => !Object.hasOwn(c.parameters, k) || getClockParams(c).has(k)),
  );
  return { keys, clockKeys };
};

const findConditionDefs = (model: AuthModel, names: readonly string[]): ConditionDef[] => {
  const out: ConditionDef[] = [];
  for (let i = 0; i < names.length; i++) {
    const def =
      model.conditions && Object.hasOwn(model.conditions, names[i]!)
        ? model.conditions[names[i]!]
        : undefined;
    if (def) out.push(def);
  }
  return out;
};

/**
 * Resolve the runtime context keys that can be read when evaluating `(objectType, relation)`
 * against `index` (with no contextual tuples). Returns `undefined` when an inline `$expression`
 * condition is active (dynamic keys) or when `(objectType, relation)` is not defined in `model`.
 */
export const getActiveContextPlan = (
  model: AuthModel,
  index: ReadonlyTupleIndex | undefined,
  objectType: string,
  relation: string,
): ContextPlan | undefined => {
  const cm = compileModel(model);
  const rel = getCompiledRelation(cm, objectType, relation);
  if (!rel) return undefined;
  if (!rel.hasConditions) return EMPTY_CONTEXT_PLAN;

  const fullPlan = (): ContextPlan => {
    let plan = relationPlanCache.get(rel);
    if (!plan) {
      plan = makeContextPlan(
        rel.reachableContextKeys,
        findConditionDefs(model, rel.reachableConditionNames),
      );
      relationPlanCache.set(rel, plan);
    }
    return plan;
  };

  const internal = index ? resolveInternalIndex(index) : undefined;
  if (!internal) return rel.hasDynamicConditions ? undefined : fullPlan();
  if (internal.activeConditionTypeCount === 0) return EMPTY_CONTEXT_PLAN;

  const condNames = rel.reachableConditionNames;
  const active: string[] = [];
  for (let i = 0; i < condNames.length; i++) {
    const cn = condNames[i]!;
    if (!internal.hasCondition(cn)) continue;
    if (cn === "$expression") return undefined;
    active.push(cn);
  }
  if (active.length === 0) return EMPTY_CONTEXT_PLAN;
  if (active.length === condNames.length && !rel.hasDynamicConditions) return fullPlan();

  const defs = findConditionDefs(model, active);
  if (defs.length === 0) return EMPTY_CONTEXT_PLAN;
  if (defs.length === 1) {
    const def = defs[0]!;
    let plan = conditionPlanCache.get(def);
    if (!plan) {
      plan = makeContextPlan(getConditionParamKeys(def), defs);
      conditionPlanCache.set(def, plan);
    }
    return plan;
  }
  const keySet = new Set<string>();
  for (const def of defs) for (const k of getConditionParamKeys(def)) keySet.add(k);
  return makeContextPlan(Array.from(keySet).sort(), defs);
};

export const getActiveReachableContextKeys = (
  model: AuthModel,
  index: ReadonlyTupleIndex | undefined,
  objectType: string,
  relation: string,
): readonly string[] | undefined => getActiveContextPlan(model, index, objectType, relation)?.keys;

export const EMPTY_TUPLES: readonly Tuple[] = [];

const arrayIndexCache = new WeakMap<readonly Tuple[], TupleIndex>();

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

export const evalTupleCond = (ce: CondEval, t: Tuple): CondOutcome =>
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
  getUKey: () => string,
  bucket: ObjectRelationBucket | undefined,
): CheckOutcome => {
  if (!bucket) return "denied";
  let acc: CheckOutcome = "denied";

  if (bucket.byExactUser === undefined) {
    const all = bucket.all;
    for (let i = 0; i < all.length; i++) {
      const t = all[i]!;
      if (
        userMatchesDirectOrWildcard(u, t.user) &&
        allowsCompiledDirectUser(rel, t.user, t.condition?.name)
      ) {
        const cur = outcomeFromCond(evalTupleCond(ce, t));
        acc = outcomeOr(acc, cur);
        if (acc === "allowed") return "allowed";
      }
    }
    return acc;
  }

  const exact = bucket.byExactUser.get(getUKey());
  if (exact !== undefined) {
    if (Array.isArray(exact)) {
      for (let i = 0; i < exact.length; i++) {
        const t = exact[i]!;
        if (allowsCompiledDirectUser(rel, t.user, t.condition?.name)) {
          const cur = outcomeFromCond(evalTupleCond(ce, t));
          acc = outcomeOr(acc, cur);
          if (acc === "allowed") return "allowed";
        }
      }
    } else if (allowsCompiledDirectUser(rel, exact.user, exact.condition?.name)) {
      const cur = outcomeFromCond(evalTupleCond(ce, exact));
      acc = outcomeOr(acc, cur);
      if (acc === "allowed") return "allowed";
    }
  }

  if (u.kind === "direct" && bucket.wildcardsByType !== undefined) {
    const wildcards = bucket.wildcardsByType.get(u.ref.typeName);
    if (wildcards !== undefined) {
      if (Array.isArray(wildcards)) {
        for (let i = 0; i < wildcards.length; i++) {
          const t = wildcards[i]!;
          if (allowsCompiledDirectUser(rel, t.user, t.condition?.name)) {
            const cur = outcomeFromCond(evalTupleCond(ce, t));
            acc = outcomeOr(acc, cur);
            if (acc === "allowed") return "allowed";
          }
        }
      } else if (allowsCompiledDirectUser(rel, wildcards.user, wildcards.condition?.name)) {
        const cur = outcomeFromCond(evalTupleCond(ce, wildcards));
        acc = outcomeOr(acc, cur);
        if (acc === "allowed") return "allowed";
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
  if (!bucket) return "denied";
  const list = bucket.usersets ?? bucket.all;
  if (list.length === 0) return "denied";
  let acc: CheckOutcome = "denied";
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
  if (!bucket) return "denied";
  const list = bucket.directObjects ?? bucket.all;
  if (list.length === 0) return "denied";
  let acc: CheckOutcome = "denied";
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
  getUKey: () => string,
  o: ObjectRef,
  r: string,
  rel: CompiledRelation,
  remFuel: number,
  walk: (nextFuel: number, oNext: ObjectRef, rNext: string) => CheckOutcome,
  e: UsersetExpr,
): CheckOutcome => {
  switch (e.kind) {
    case "this": {
      const b1 = lookupDirectBucket(index, o, r, u);
      const b2 = ctxIndex ? lookupDirectBucket(ctxIndex, o, r, u) : undefined;
      let acc = evalDirectFromBucket(rel, ce, u, getUKey, b1);
      if (acc === "allowed") return "allowed";
      if (b2) {
        acc = outcomeOr(acc, evalDirectFromBucket(rel, ce, u, getUKey, b2));
        if (acc === "allowed") return "allowed";
      }
      if (bucketHasUsersets(b1) || bucketHasUsersets(b2)) {
        const nextFuel = remFuel - 1;
        const step = (oNext: ObjectRef, rNext: string) => walk(nextFuel, oNext, rNext);
        acc = outcomeOr(acc, evalUsersetsFromBucket(rel, ce, step, b1));
        if (acc === "allowed") return "allowed";
        if (b2) {
          acc = outcomeOr(acc, evalUsersetsFromBucket(rel, ce, step, b2));
        }
      }
      return acc;
    }
    case "computed":
      return walk(remFuel - 1, o, e.relation);
    case "ttu": {
      const tsRel = getCompiledRelation(cm, o.typeName, e.tupleset);
      if (!tsRel) return "denied";
      const b1 = lookupWholeBucket(index, o, e.tupleset);
      const b2 = ctxIndex ? lookupWholeBucket(ctxIndex, o, e.tupleset) : undefined;
      if (!b1 && !b2) return "denied";
      const nextFuel = remFuel - 1;
      const step = (oNext: ObjectRef, rNext: string) => walk(nextFuel, oNext, rNext);
      let acc = evalTtuFromBucket(cm, tsRel, ce, e.computedUserset, step, b1);
      if (acc === "allowed") return "allowed";
      if (b2) {
        acc = outcomeOr(acc, evalTtuFromBucket(cm, tsRel, ce, e.computedUserset, step, b2));
      }
      return acc;
    }
    case "union": {
      const lhs = evalExprFast(cm, index, ctxIndex, ce, u, getUKey, o, r, rel, remFuel, walk, e.lhs);
      if (lhs === "allowed") return "allowed";
      const rhs = evalExprFast(cm, index, ctxIndex, ce, u, getUKey, o, r, rel, remFuel, walk, e.rhs);
      return outcomeOr(lhs, rhs);
    }
    case "intersection": {
      const pending = pendingReads(index);
      const lhs = evalExprFast(cm, index, ctxIndex, ce, u, getUKey, o, r, rel, remFuel, walk, e.lhs);
      if (lhs === "denied" && pendingReads(index) === pending) return "denied";
      const rhs = evalExprFast(cm, index, ctxIndex, ce, u, getUKey, o, r, rel, remFuel, walk, e.rhs);
      return outcomeAnd(lhs, rhs);
    }
    case "exclusion": {
      const pending = pendingReads(index);
      const base = evalExprFast(cm, index, ctxIndex, ce, u, getUKey, o, r, rel, remFuel, walk, e.base);
      if (base === "denied" && pendingReads(index) === pending) return "denied";
      const sub = evalExprFast(cm, index, ctxIndex, ce, u, getUKey, o, r, rel, remFuel, walk, e.subtract);
      return outcomeExclude(base, sub);
    }
  }
};

const evalCheckCompiled = (
  cm: CompiledModel,
  rootRel: CompiledRelation | undefined,
  index: ReadonlyTupleIndex,
  ctxIndex: ReadonlyTupleIndex | undefined,
  ce: CondEval,
  fuel: number,
  u: UserRef,
  o: ObjectRef,
  r: string,
  initialVisited?: readonly CheckNode[],
  sharedMemo?: Map<string, "allowed" | "denied">,
): CheckOutcome => {
  const hasInitialVisited = initialVisited !== undefined && initialVisited.length > 0;
  let uKeyCache: string | undefined;
  const getUKey = (): string => (uKeyCache ??= formatUserRef(u));

  if (!hasInitialVisited) {
    if (fuel <= 0) return "depthExceeded";
    if (!rootRel) return "denied";
    if (u.kind === "userset" && u.relation === r && objectRefEq(u.object, o)) {
      return "allowed";
    }

    const rootAcyclic = rootRel.isAcyclicSubgraph && fuel > rootRel.maxAcyclicDepth;
    let rootKey: string | undefined;
    if (sharedMemo && rootAcyclic) {
      rootKey = `${o.typeName}:${o.id}#${r}`;
      const cached = sharedMemo.get(rootKey);
      if (cached !== undefined) return cached;
    }

    if (rootRel.def.rewrite.kind === "this") {
      const b1 = lookupDirectBucket(index, o, r, u);
      const b2 = ctxIndex ? lookupDirectBucket(ctxIndex, o, r, u) : undefined;
      let acc = evalDirectFromBucket(rootRel, ce, u, getUKey, b1);
      if (acc !== "allowed" && b2) {
        acc = outcomeOr(acc, evalDirectFromBucket(rootRel, ce, u, getUKey, b2));
      }
      if (acc === "allowed" || (!bucketHasUsersets(b1) && !bucketHasUsersets(b2))) {
        if (sharedMemo && rootKey !== undefined && (acc === "allowed" || acc === "denied")) {
          sharedMemo.set(rootKey, acc);
        }
        return acc;
      }
    }
  }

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
    const rel = getCompiledRelation(cm, curO.typeName, curR);
    if (!hasInitialVisited && rel !== undefined && rel.isAcyclicSubgraph && remFuel > rel.maxAcyclicDepth) {
      if (u.kind === "userset" && u.relation === curR && objectRefEq(u.object, curO)) {
        return "allowed";
      }
      const nodeKey = `${curO.typeName}:${curO.id}#${curR}`;
      const memoMap = sharedMemo ?? (memo ??= new Map<string, "allowed" | "denied">());
      const cached = memoMap.get(nodeKey);
      if (cached !== undefined) return cached;
      const result = evalExprFast(
        cm,
        index,
        ctxIndex,
        ce,
        u,
        getUKey,
        curO,
        curR,
        rel,
        remFuel,
        walk,
        rel.def.rewrite,
      );
      if (result === "allowed" || result === "denied") {
        memoMap.set(nodeKey, result);
      }
      return result;
    }

    if (visited === undefined) {
      visited = new Set<string>();
      visited.add(`${o.typeName}:${o.id}#${r}`);
      memo ??= new Map<string, "allowed" | "denied">();
    } else if (memo === undefined) {
      memo = new Map<string, "allowed" | "denied">();
    }

    const nodeKey = `${curO.typeName}:${curO.id}#${curR}`;
    if (visited.has(nodeKey)) return "cycle";
    if (remFuel <= 0) return "depthExceeded";
    if (!rel) return "denied";
    if (u.kind === "userset" && u.relation === curR && objectRefEq(u.object, curO)) {
      return "allowed";
    }

    const memoKey = `${nodeKey}\0${remFuel}`;
    const cached = memo.get(memoKey);
    if (cached !== undefined) return cached;

    visited.add(nodeKey);
    let result: CheckOutcome;
    try {
      result = evalExprFast(
        cm,
        index,
        ctxIndex,
        ce,
        u,
        getUKey,
        curO,
        curR,
        rel,
        remFuel,
        walk,
        rel.def.rewrite,
      );
    } finally {
      visited.delete(nodeKey);
    }

    if (result === "allowed" || result === "denied") {
      memo.set(memoKey, result);
    }
    return result;
  };

  if (hasInitialVisited) {
    return walk(fuel, o, r);
  }

  const rootAcyclic = rootRel!.isAcyclicSubgraph && fuel > rootRel!.maxAcyclicDepth;
  const rootKey = sharedMemo && rootAcyclic ? `${o.typeName}:${o.id}#${r}` : undefined;

  if (rootRel!.def.rewrite.kind === "this") {
    const b1 = lookupDirectBucket(index, o, r, u);
    const b2 = ctxIndex ? lookupDirectBucket(ctxIndex, o, r, u) : undefined;
    let acc = evalDirectFromBucket(rootRel!, ce, u, getUKey, b1);
    if (acc !== "allowed" && b2) {
      acc = outcomeOr(acc, evalDirectFromBucket(rootRel!, ce, u, getUKey, b2));
    }
    if (acc !== "allowed") {
      const nextFuel = fuel - 1;
      const step = (oNext: ObjectRef, rNext: string) => walk(nextFuel, oNext, rNext);
      acc = outcomeOr(acc, evalUsersetsFromBucket(rootRel!, ce, step, b1));
      if (acc !== "allowed" && b2) {
        acc = outcomeOr(acc, evalUsersetsFromBucket(rootRel!, ce, step, b2));
      }
    }
    if (sharedMemo && rootKey !== undefined && (acc === "allowed" || acc === "denied")) {
      sharedMemo.set(rootKey, acc);
    }
    return acc;
  }

  const result = evalExprFast(
    cm,
    index,
    ctxIndex,
    ce,
    u,
    getUKey,
    o,
    r,
    rootRel!,
    fuel,
    walk,
    rootRel!.def.rewrite,
  );
  if (sharedMemo && rootKey !== undefined && (result === "allowed" || result === "denied")) {
    sharedMemo.set(rootKey, result);
  }
  return result;
};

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
  sharedMemo?: Map<string, "allowed" | "denied">,
): CheckOutcome => {
  const cm = compileModel(m);
  const rootRel = getCompiledRelation(cm, o.typeName, r);
  return evalCheckCompiled(cm, rootRel, index, ctxIndex, ce, fuel, u, o, r, initialVisited, sharedMemo);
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

export const evalCheckIndexed = evalCheck;

/* -------------------------------------------------------------------------- */
/*  Async indexed evaluator (Lean O14) with optional AbortSignal              */
/* -------------------------------------------------------------------------- */

export type AsyncScopedTupleLookup = (o: ObjectRef, r: string) => Promise<readonly Tuple[]>;

const assertNotAborted = (signal?: AbortSignal): void => {
  if (signal?.aborted) {
    throw new AbortedError({
      message: "Authorization operation aborted",
      cause: signal.reason,
    });
  }
};

const evalUsersetTuplesAsync = async (
  rel: CompiledRelation,
  ce: CondEval,
  o: ObjectRef,
  r: string,
  step: (oNext: ObjectRef, rNext: string) => Promise<CheckOutcome>,
  ts: readonly Tuple[],
  signal?: AbortSignal,
): Promise<CheckOutcome> => {
  let acc: CheckOutcome = "denied";
  for (let i = 0; i < ts.length; i++) {
    assertNotAborted(signal);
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
  signal?: AbortSignal,
): Promise<CheckOutcome> => {
  let acc: CheckOutcome = "denied";
  for (let i = 0; i < ts.length; i++) {
    assertNotAborted(signal);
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
  signal?: AbortSignal,
): Promise<CheckOutcome> => {
  assertNotAborted(signal);
  switch (e.kind) {
    case "this": {
      const relTuples = await lookup(o, r);
      const direct = evalDirectTuples(rel.def, ce, u, o, r, relTuples);
      if (direct === "allowed") return "allowed";
      const userset = await evalUsersetTuplesAsync(rel, ce, o, r, step, relTuples, signal);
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
        signal,
      );
    }
    case "union": {
      const lhs = await evalExprWithAsync(cm, lookup, ce, u, o, r, rel, step, e.lhs, signal);
      if (lhs === "allowed") return "allowed";
      const rhs = await evalExprWithAsync(cm, lookup, ce, u, o, r, rel, step, e.rhs, signal);
      return outcomeOr(lhs, rhs);
    }
    case "intersection": {
      const lhs = await evalExprWithAsync(cm, lookup, ce, u, o, r, rel, step, e.lhs, signal);
      if (lhs === "denied") return "denied";
      const rhs = await evalExprWithAsync(cm, lookup, ce, u, o, r, rel, step, e.rhs, signal);
      return outcomeAnd(lhs, rhs);
    }
    case "exclusion": {
      const base = await evalExprWithAsync(cm, lookup, ce, u, o, r, rel, step, e.base, signal);
      if (base === "denied") return "denied";
      const sub = await evalExprWithAsync(cm, lookup, ce, u, o, r, rel, step, e.subtract, signal);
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
  signal?: AbortSignal,
): Promise<CheckOutcome> => {
  const cm = compileModel(m);
  const visitedSet = new Set<string>();
  for (let i = 0; i < visited.length; i++) {
    const n = visited[i]!;
    visitedSet.add(`${n.object.typeName}:${n.object.id}#${n.relation}`);
  }
  const memo = new Map<string, "allowed" | "denied">();

  const walk = async (remFuel: number, curO: ObjectRef, curR: string): Promise<CheckOutcome> => {
    assertNotAborted(signal);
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
        signal,
      );
    } finally {
      visitedSet.delete(nodeKey);
    }
    if (result === "allowed" || result === "denied") memo.set(memoKey, result);
    return result;
  };

  return walk(fuel, o, r);
};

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

const getReverseTargetPlan = (
  cm: CompiledModel,
  targetType: string,
  targetRel: string,
): ReverseTargetPlan | undefined => {
  const planKey = `${targetType}#${targetRel}`;
  const cached = cm.reverseTargetPlans.get(planKey);
  if (cached) return cached;

  const targetCompiled = getCompiledRelation(cm, targetType, targetRel);
  if (!targetCompiled) return undefined;

  const cone = new Set<CompiledRelation>([targetCompiled]);
  const bfs: CompiledRelation[] = [targetCompiled];
  for (let i = 0; i < bfs.length; i++) {
    const cur = bfs[i]!;
    const deps = cur.positiveDeps;
    for (let j = 0; j < deps.length; j++) {
      const dep = deps[j]!;
      if (!cone.has(dep)) {
        cone.add(dep);
        bfs.push(dep);
      }
    }
  }

  const computedOnlyToTarget = new Set<CompiledRelation>();
  const targetTypeRels = cm.relations.get(targetType);
  if (targetTypeRels) {
    for (const [relName, rel] of targetTypeRels) {
      if (!cone.has(rel)) continue;
      const seen = new Set<string>([relName]);
      const stack: string[] = [relName];
      let reachesTarget = false;
      let hasExternalEdge = false;
      while (stack.length > 0) {
        const curName = stack.pop()!;
        const curRel = targetTypeRels.get(curName);
        if (!curRel || !cone.has(curRel)) continue;
        if (curName === targetRel) reachesTarget = true;
        if (curRel.hasUsersetConsumers || curRel.hasTtuConsumers) {
          hasExternalEdge = true;
          break;
        }
        const compParents = cm.computedReverse.get(`${targetType}#${curName}`);
        if (compParents) {
          for (let i = 0; i < compParents.length; i++) {
            const pName = compParents[i]!;
            if (!seen.has(pName)) {
              seen.add(pName);
              stack.push(pName);
            }
          }
        }
      }
      if (reachesTarget && !hasExternalEdge) {
        computedOnlyToTarget.add(rel);
      }
    }
  }

  const ttuTargetEdgesByRel = new Map<
    string,
    { readonly ownerType: string; readonly tupleset: string; readonly ownerRel: string; readonly ownerCompiled: CompiledRelation }[]
  >();
  for (const [relName, edges] of cm.ttuReverse) {
    let filtered:
      | { readonly ownerType: string; readonly tupleset: string; readonly ownerRel: string; readonly ownerCompiled: CompiledRelation }[]
      | undefined;
    for (let i = 0; i < edges.length; i++) {
      const edge = edges[i]!;
      const ownerCompiled = getCompiledRelation(cm, edge.ownerType, edge.ownerRel);
      if (ownerCompiled && cone.has(ownerCompiled)) {
        (filtered ??= []).push({
          ownerType: edge.ownerType,
          tupleset: edge.tupleset,
          ownerRel: edge.ownerRel,
          ownerCompiled,
        });
      }
    }
    if (filtered) ttuTargetEdgesByRel.set(relName, filtered);
  }

  const plan: ReverseTargetPlan = {
    cone,
    computedOnlyToTarget,
    ttuTargetEdgesByRel,
    seedScopes: new Map(),
    ttuScopes: new Map(),
  };
  cm.reverseTargetPlans.set(planKey, plan);
  return plan;
};

const makeReverseScope = (pairs: ReverseScope["pairs"]): ReverseScope => ({
  key: pairs.map((p) => `${p.objectType}#${p.relation}`).join(","),
  pairs,
});

const seedScopeFor = (cm: CompiledModel, plan: ReverseTargetPlan, shape: string): ReverseScope => {
  let scope = plan.seedScopes.get(shape);
  if (!scope) {
    const pairs: { objectType: string; relation: string }[] = [];
    for (const [objectType, rels] of cm.relations) {
      for (const [relation, rel] of rels) {
        if (plan.cone.has(rel) && rel.allowedShapes.has(shape)) pairs.push({ objectType, relation });
      }
    }
    scope = makeReverseScope(pairs);
    plan.seedScopes.set(shape, scope);
  }
  return scope;
};

const ttuScopeFor = (
  cm: CompiledModel,
  plan: ReverseTargetPlan,
  parentType: string,
  parentRel: string,
): ReverseScope => {
  const key = `${parentType}#${parentRel}`;
  let scope = plan.ttuScopes.get(key);
  if (!scope) {
    const pairs = new Map<string, { objectType: string; relation: string }>();
    for (const edge of plan.ttuTargetEdgesByRel.get(parentRel) ?? []) {
      const tsRel = getCompiledRelation(cm, edge.ownerType, edge.tupleset);
      if (tsRel?.allowedShapes.has(`d:${parentType}`)) {
        pairs.set(`${edge.ownerType}#${edge.tupleset}`, {
          objectType: edge.ownerType,
          relation: edge.tupleset,
        });
      }
    }
    scope = makeReverseScope([...pairs.values()]);
    plan.ttuScopes.set(key, scope);
  }
  return scope;
};

export const collectReverseReachableObjects = (
  m: AuthModel,
  index: ReadonlyTupleIndex,
  ctxIndex: ReadonlyTupleIndex | undefined,
  u: UserRef,
  targetType: string,
  targetRel: string,
): ObjectRef[] => {
  const baseIndex = resolveInternalIndex(index) ?? index;
  const extraIndex = ctxIndex ? (resolveInternalIndex(ctxIndex) ?? ctxIndex) : undefined;
  const cm = compileModel(m);
  const plan = getReverseTargetPlan(cm, targetType, targetRel);
  if (!plan) return [];

  const { cone, computedOnlyToTarget, ttuTargetEdgesByRel } = plan;
  const visitedNodes = new Set<string>();
  const queue: { o: ObjectRef; r: string; rel: CompiledRelation }[] = [];
  const candidates: ObjectRef[] = [];
  const seenCandidates = new Set<string>();

  const enqueue = (o: ObjectRef, r: string, rel?: CompiledRelation): void => {
    const resolved = rel ?? getCompiledRelation(cm, o.typeName, r);
    if (!resolved || !cone.has(resolved)) return;
    if (o.typeName === targetType && computedOnlyToTarget.has(resolved)) {
      const prevSize = seenCandidates.size;
      seenCandidates.add(o.id);
      if (seenCandidates.size !== prevSize) {
        candidates.push(o);
      }
      return;
    }
    const key = `${o.typeName}:${o.id}#${r}`;
    if (visitedNodes.has(key)) return;
    visitedNodes.add(key);
    queue.push({ o, r, rel: resolved });
    if (o.typeName === targetType && r === targetRel) {
      const prevSize = seenCandidates.size;
      seenCandidates.add(o.id);
      if (seenCandidates.size !== prevSize) {
        candidates.push(o);
      }
    }
  };

  const visitUserTuples = (
    idx: ReadonlyTupleIndex,
    uKey: string,
    getScope: () => ReverseScope,
    fn: (t: Tuple) => void,
  ): void => {
    if (idx instanceof TupleIndex) {
      const entry = idx.getByUserKeyEntry(uKey);
      if (entry === undefined) return;
      if (Array.isArray(entry)) {
        for (let i = 0; i < entry.length; i++) fn(entry[i]!);
      } else {
        fn(entry);
      }
      return;
    }
    const list =
      idx instanceof LazyTupleIndex ? idx.tuplesOfUser(uKey, getScope()) : idx.getByUserKey(uKey);
    for (let i = 0; i < list.length; i++) fn(list[i]!);
  };

  const handleSeedTuple = (t: Tuple): void => {
    const rel = getCompiledRelation(cm, t.object.typeName, t.relation);
    if (rel && cone.has(rel) && allowsCompiledDirectUser(rel, t.user, t.condition?.name)) {
      enqueue(t.object, t.relation, rel);
    }
  };

  const seedFromUserKey = (uKey: string, getShape: () => string): void => {
    const getScope = () => seedScopeFor(cm, plan, getShape());
    visitUserTuples(baseIndex, uKey, getScope, handleSeedTuple);
    if (extraIndex) visitUserTuples(extraIndex, uKey, getScope, handleSeedTuple);
  };

  seedFromUserKey(formatUserRef(u), () => userRestrictionShapeKey(u));
  if (u.kind === "direct") {
    seedFromUserKey(`${u.ref.typeName}:*`, () => `w:${u.ref.typeName}`);
  } else if (u.kind === "userset") {
    if (
      extraIndex?.hasObject(u.object) ||
      (baseIndex instanceof LazyTupleIndex
        ? baseIndex.objectExists(u.object)
        : baseIndex.hasObject(u.object))
    ) {
      enqueue(u.object, u.relation);
    }
  }

  let head = 0;
  while (head < queue.length) {
    const cur = queue[head++]!;

    const compParents = cm.computedReverse.get(`${cur.o.typeName}#${cur.r}`);
    if (compParents) {
      for (let i = 0; i < compParents.length; i++) {
        enqueue(cur.o, compParents[i]!);
      }
    }

    if (cur.rel.hasUsersetConsumers) {
      const usersetKey = `${cur.o.typeName}:${cur.o.id}#${cur.r}`;
      seedFromUserKey(usersetKey, () => `u:${cur.o.typeName}#${cur.r}`);
    }

    if (cur.rel.hasTtuConsumers) {
      const ttuEdges = ttuTargetEdgesByRel.get(cur.r);
      if (ttuEdges) {
        const curObjStr = `${cur.o.typeName}:${cur.o.id}`;
        const handleTtuTuple = (t: Tuple): void => {
          if (t.user.kind !== "direct") return;
          for (let j = 0; j < ttuEdges.length; j++) {
            const edge = ttuEdges[j]!;
            if (edge.ownerType !== t.object.typeName || edge.tupleset !== t.relation) continue;
            if (
              edge.ownerType === targetType &&
              computedOnlyToTarget.has(edge.ownerCompiled) &&
              seenCandidates.has(t.object.id)
            ) {
              continue;
            }
            const tsRel = getCompiledRelation(cm, t.object.typeName, t.relation);
            if (!tsRel || !allowsCompiledDirectUser(tsRel, t.user, t.condition?.name)) return;
            enqueue(t.object, edge.ownerRel, edge.ownerCompiled);
          }
        };
        const getScope = () => ttuScopeFor(cm, plan, cur.o.typeName, cur.r);
        visitUserTuples(baseIndex, curObjStr, getScope, handleTtuTuple);
        if (extraIndex) visitUserTuples(extraIndex, curObjStr, getScope, handleTtuTuple);
      }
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
  const sharedMemo = new Map<string, "allowed" | "denied">();
  const out: ObjectRef[] = [];
  for (let i = 0; i < candidates.length; i++) {
    const o = candidates[i]!;
    if (evalCheckWithIndex(m, index, undefined, ce, fuel, u, o, r, undefined, sharedMemo) === "allowed") {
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

const bucketDirectObjects = (bucket: ObjectRelationBucket | undefined): readonly Tuple[] =>
  bucket === undefined ? EMPTY_TUPLES : (bucket.directObjects ?? bucket.all);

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
        pushTargets(bucketDirectObjects(lookupWholeBucket(index, o, e.tupleset)));
        if (ctxIndex) {
          pushTargets(bucketDirectObjects(lookupWholeBucket(ctxIndex, o, e.tupleset)));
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
  const baseIndex = resolveInternalIndex(index) ?? index;
  const extraIndex = ctxIndex ? (resolveInternalIndex(ctxIndex) ?? ctxIndex) : undefined;
  return expandExpr(cm, baseIndex, extraIndex, o, r, rel, rel.def.rewrite);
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
  if (!allowsCompiledDirectUser(rel, t.user, t.condition?.name)) {
    if (!rel.allowedShapes.has(userRestrictionShapeKey(t.user))) {
      throw new WardedValidationError({
        code: errorCode,
        message: `Tuple user '${formatUserRef(t.user)}' is not allowed on '${t.object.typeName}#${t.relation}'`,
      });
    }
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

export const raiseIndeterminateError = (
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

const validateCheckInputsCompiled = (
  cm: CompiledModel,
  m: AuthModel,
  u: UserRef,
  o: ObjectRef,
  r: string,
  contextualTuples: readonly Tuple[],
): CompiledRelation => {
  const relMap = cm.relations.get(o.typeName);
  if (!relMap) {
    throw new WardedValidationError({
      code: 2000,
      message: `Object type '${o.typeName}' is not defined in model`,
    });
  }
  const rootRel = relMap.get(r);
  if (!rootRel) {
    throw new WardedValidationError({
      code: 2000,
      message: `Relation '${o.typeName}#${r}' is not defined in model`,
    });
  }
  validateUserRefInModel(cm, u, 2000);
  if (contextualTuples.length > 0) {
    validateContextualTuples(m, contextualTuples, 2027);
  }
  return rootRel;
};

export const validateCheckInputs = (
  m: AuthModel,
  u: UserRef,
  o: ObjectRef,
  r: string,
  contextualTuples: readonly Tuple[] = [],
): void => {
  validateCheckInputsCompiled(compileModel(m), m, u, o, r, contextualTuples);
};

const noCondError = (): string | undefined => undefined;

export const checkStrictWithIndex = (
  m: AuthModel,
  index: ReadonlyTupleIndex,
  u: UserRef,
  o: ObjectRef,
  r: string,
  contextualTuples: readonly Tuple[] = [],
  maxDepth: number = DEFAULT_MAX_DEPTH,
  context?: Readonly<Record<string, unknown>>,
  sharedMemo?: Map<string, "allowed" | "denied">,
  clock?: ClockTracker,
): { readonly allowed: boolean; readonly outcome: CheckOutcome } => {
  const cm = compileModel(m);
  const rootRel = validateCheckInputsCompiled(cm, m, u, o, r, contextualTuples);
  const ctxIndex = contextualTuples.length > 0 ? getOrBuildTupleIndex(contextualTuples) : undefined;
  let evalCond: CondEval = alwaysSatisfiedCondEval;
  let getLastError: () => string | undefined = noCondError;
  if (rootRel.hasConditions) {
    const ce = createConditionEvaluator(m, context, clock);
    evalCond = ce.evalCond;
    getLastError = ce.getLastError;
  }
  const outcome = evalCheckCompiled(
    cm,
    rootRel,
    index,
    ctxIndex,
    evalCond,
    maxDepth,
    u,
    o,
    r,
    undefined,
    sharedMemo,
  );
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
): { readonly allowed: boolean; readonly outcome: CheckOutcome } => {
  if (Object.isFrozen(storedTuples)) {
    return checkStrictWithIndex(
      m,
      getOrBuildTupleIndex(storedTuples),
      u,
      o,
      r,
      contextualTuples,
      maxDepth,
      context,
    );
  }

  const cm = compileModel(m);
  const rootRel = validateCheckInputsCompiled(cm, m, u, o, r, contextualTuples);
  if (maxDepth <= 0) {
    raiseIndeterminateError("depthExceeded", maxDepth, noCondError);
  }
  if (u.kind === "userset" && u.relation === r && objectRefEq(u.object, o)) {
    return { allowed: true, outcome: "allowed" };
  }

  let evalCond: CondEval = alwaysSatisfiedCondEval;
  let getLastError: () => string | undefined = noCondError;
  if (rootRel.hasConditions) {
    const ce = createConditionEvaluator(m, context);
    evalCond = ce.evalCond;
    getLastError = ce.getLastError;
  }

  if (rootRel.def.rewrite.kind === "this") {
    let acc: CheckOutcome = "denied";
    let hasUsersets = false;
    const oType = o.typeName;
    const oId = o.id;

    const scanDirect = (list: readonly Tuple[]): CheckOutcome | undefined => {
      if (u.kind === "direct") {
        const uType = u.ref.typeName;
        const uId = u.ref.id;
        for (let i = 0; i < list.length; i++) {
          const t = list[i]!;
          if (t.relation !== r || t.object.id !== oId || t.object.typeName !== oType) continue;
          const tu = t.user;
          if (tu.kind === "direct") {
            if (tu.ref.id !== uId || tu.ref.typeName !== uType) continue;
            if (allowsCompiledDirectUser(rootRel, tu, t.condition?.name)) {
              const cur = outcomeFromCond(evalTupleCond(evalCond, t));
              acc = outcomeOr(acc, cur);
              if (acc === "allowed") return "allowed";
            }
          } else if (tu.kind === "wildcard") {
            if (tu.typeName === uType && allowsCompiledDirectUser(rootRel, tu, t.condition?.name)) {
              const cur = outcomeFromCond(evalTupleCond(evalCond, t));
              acc = outcomeOr(acc, cur);
              if (acc === "allowed") return "allowed";
            }
          } else if (allowsCompiledDirectUser(rootRel, tu, t.condition?.name)) {
            hasUsersets = true;
          }
        }
        return undefined;
      }

      for (let i = 0; i < list.length; i++) {
        const t = list[i]!;
        if (t.relation !== r || t.object.id !== oId || t.object.typeName !== oType) continue;
        if (userMatchesDirectOrWildcard(u, t.user)) {
          if (allowsCompiledDirectUser(rootRel, t.user, t.condition?.name)) {
            const cur = outcomeFromCond(evalTupleCond(evalCond, t));
            acc = outcomeOr(acc, cur);
            if (acc === "allowed") return "allowed";
          }
        } else if (
          t.user.kind === "userset" &&
          allowsCompiledDirectUser(rootRel, t.user, t.condition?.name)
        ) {
          hasUsersets = true;
        }
      }
      return undefined;
    };

    if (scanDirect(storedTuples) === "allowed") {
      return { allowed: true, outcome: "allowed" };
    }
    if (contextualTuples.length > 0 && scanDirect(contextualTuples) === "allowed") {
      return { allowed: true, outcome: "allowed" };
    }
    if (!hasUsersets) {
      raiseIndeterminateError(acc, maxDepth, getLastError);
      return { allowed: false, outcome: acc };
    }
  }

  const fwdIndex = buildForwardTupleIndex(storedTuples);
  const ctxIndex = contextualTuples.length > 0 ? buildForwardTupleIndex(contextualTuples) : undefined;
  const outcome = evalCheckCompiled(cm, rootRel, fwdIndex, ctxIndex, evalCond, maxDepth, u, o, r);
  raiseIndeterminateError(outcome, maxDepth, getLastError);
  return { allowed: outcome === "allowed", outcome };
};

export interface PrefetchedTupleBucket {
  readonly object: ObjectRef;
  readonly relation: string;
  readonly tuples: readonly Tuple[];
}

export const checkStrictAsync = async (
  m: AuthModel,
  lookupByObjectRelation: AsyncScopedTupleLookup,
  u: UserRef,
  o: ObjectRef,
  r: string,
  contextualTuples: readonly Tuple[] = [],
  maxDepth: number = DEFAULT_MAX_DEPTH,
  context?: Readonly<Record<string, unknown>>,
  prefetchedBuckets?: readonly PrefetchedTupleBucket[],
  signal?: AbortSignal,
): Promise<{ readonly allowed: boolean; readonly outcome: CheckOutcome; readonly fetchedBuckets: number }> => {
  assertNotAborted(signal);
  validateCheckInputs(m, u, o, r, contextualTuples);
  const cm = compileModel(m);
  const rootRel = getCompiledRelation(cm, o.typeName, r)!;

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
  const cachedLookup: AsyncScopedTupleLookup = async (obj, rel) => {
    assertNotAborted(signal);
    const key = `${obj.typeName}:${obj.id}#${rel}`;
    const existing = memo.get(key);
    if (existing !== undefined) return existing;
    const fetched = await lookupByObjectRelation(obj, rel);
    fetchedBuckets++;
    const extra = ctxIndex ? ctxIndex.getTuples(obj, rel) : EMPTY_TUPLES;
    const combined = extra.length > 0 ? [...fetched, ...extra] : fetched;
    memo.set(key, combined);
    return combined;
  };

  let evalCond: CondEval = alwaysSatisfiedCondEval;
  let getLastError: () => string | undefined = noCondError;
  if (rootRel.hasConditions) {
    const ce = createConditionEvaluator(m, context);
    evalCond = ce.evalCond;
    getLastError = ce.getLastError;
  }
  const outcome = await evalCheckScopedAsync(m, cachedLookup, evalCond, maxDepth, [], u, o, r, signal);
  raiseIndeterminateError(outcome, maxDepth, getLastError);
  return { allowed: outcome === "allowed", outcome, fetchedBuckets };
};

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

/** Yield each allowed object as its check finishes. Throws on the first indeterminate check. */
export function* streamObjectsStrictWithIndex(
  m: AuthModel,
  index: ReadonlyTupleIndex,
  u: UserRef,
  targetType: string,
  r: string,
  contextualTuples: readonly Tuple[] = [],
  maxDepth: number = DEFAULT_MAX_DEPTH,
  context?: Readonly<Record<string, unknown>>,
  clock?: ClockTracker,
): Generator<ObjectRef, void, undefined> {
  validateListObjectsInputs(m, u, targetType, r, contextualTuples);
  const cm = compileModel(m);
  const targetRel = getCompiledRelation(cm, targetType, r)!;
  const ctxIndex = contextualTuples.length > 0 ? getOrBuildTupleIndex(contextualTuples) : undefined;
  let evalCond: CondEval = alwaysSatisfiedCondEval;
  let getLastError: () => string | undefined = noCondError;
  if (targetRel.hasConditions) {
    const ce = createConditionEvaluator(m, context, clock);
    evalCond = ce.evalCond;
    getLastError = ce.getLastError;
  }
  const candidates = collectReverseReachableObjects(m, index, ctxIndex, u, targetType, r);
  checkpointReads(index);
  const sharedMemo = new Map<string, "allowed" | "denied">();
  for (let i = 0; i < candidates.length; i++) {
    const obj = candidates[i]!;
    const outcome = evalCheckWithIndex(
      m,
      index,
      ctxIndex,
      evalCond,
      maxDepth,
      u,
      obj,
      r,
      undefined,
      sharedMemo,
    );
    raiseIndeterminateError(outcome, maxDepth, getLastError);
    if (outcome === "allowed") yield obj;
  }
}

export const listObjectsStrictWithIndex = (
  ...args: Parameters<typeof streamObjectsStrictWithIndex>
): ObjectRef[] => Array.from(streamObjectsStrictWithIndex(...args));

export const listObjectsStrict = (
  m: AuthModel,
  storedTuples: readonly Tuple[],
  u: UserRef,
  targetType: string,
  r: string,
  contextualTuples: readonly Tuple[] = [],
  maxDepth: number = DEFAULT_MAX_DEPTH,
  context?: Readonly<Record<string, unknown>>,
): ObjectRef[] => {
  if (Object.isFrozen(storedTuples)) {
    return listObjectsStrictWithIndex(
      m,
      getOrBuildTupleIndex(storedTuples),
      u,
      targetType,
      r,
      contextualTuples,
      maxDepth,
      context,
    );
  }

  validateListObjectsInputs(m, u, targetType, r, contextualTuples);

  if (u.kind !== "userset") {
    const cm = compileModel(m);
    const targetRel = getCompiledRelation(cm, targetType, r)!;
    const directCandidates: ObjectRef[] = [];
    let seenIds: Set<string> | undefined;
    let needsReverseWalk = false;
    let allDirectlyAllowed = maxDepth > 0 && targetRel.hasUnconditionalDirectShortcut;

    const scanSeeds = (list: readonly Tuple[]): void => {
      if (u.kind === "direct") {
        const uType = u.ref.typeName;
        const uId = u.ref.id;
        for (let i = 0; i < list.length; i++) {
          const t = list[i]!;
          const tu = t.user;
          if (tu.kind === "direct") {
            if (tu.ref.id !== uId || tu.ref.typeName !== uType) continue;
          } else if (tu.kind === "wildcard") {
            if (tu.typeName !== uType) continue;
          } else {
            continue;
          }
          const rel = getCompiledRelation(cm, t.object.typeName, t.relation);
          if (!rel || !allowsCompiledDirectUser(rel, tu, t.condition?.name)) continue;
          if (!rel.isReverseSink) {
            needsReverseWalk = true;
            return;
          }
          if (t.object.typeName === targetType && t.relation === r) {
            if (t.condition !== undefined) {
              allDirectlyAllowed = false;
            }
            const id = t.object.id;
            if (!seenIds) {
              seenIds = new Set<string>();
              seenIds.add(id);
              directCandidates.push(t.object);
            } else {
              const prev = seenIds.size;
              seenIds.add(id);
              if (seenIds.size !== prev) directCandidates.push(t.object);
            }
          }
        }
        return;
      }

      for (let i = 0; i < list.length; i++) {
        const t = list[i]!;
        if (!userMatchesDirectOrWildcard(u, t.user)) continue;
        const rel = getCompiledRelation(cm, t.object.typeName, t.relation);
        if (!rel || !allowsCompiledDirectUser(rel, t.user, t.condition?.name)) continue;
        if (!rel.isReverseSink) {
          needsReverseWalk = true;
          return;
        }
        if (t.object.typeName === targetType && t.relation === r) {
          if (t.condition !== undefined) {
            allDirectlyAllowed = false;
          }
          const id = t.object.id;
          if (!seenIds) {
            seenIds = new Set<string>();
            seenIds.add(id);
            directCandidates.push(t.object);
          } else if (!seenIds.has(id)) {
            seenIds.add(id);
            directCandidates.push(t.object);
          }
        }
      }
    };

    scanSeeds(storedTuples);
    if (!needsReverseWalk && contextualTuples.length > 0) {
      scanSeeds(contextualTuples);
    }

    if (!needsReverseWalk) {
      if (directCandidates.length === 0 || allDirectlyAllowed) {
        return directCandidates;
      }
      let evalCond: CondEval = alwaysSatisfiedCondEval;
      let getLastError: () => string | undefined = noCondError;
      if (targetRel.hasConditions) {
        const ce = createConditionEvaluator(m, context);
        evalCond = ce.evalCond;
        getLastError = ce.getLastError;
      }
      const fwdIndex = buildForwardTupleIndex(storedTuples);
      const ctxIndex =
        contextualTuples.length > 0 ? buildForwardTupleIndex(contextualTuples) : undefined;
      const sharedMemo = new Map<string, "allowed" | "denied">();
      const result: ObjectRef[] = [];
      for (let i = 0; i < directCandidates.length; i++) {
        const obj = directCandidates[i]!;
        const outcome = evalCheckWithIndex(
          m,
          fwdIndex,
          ctxIndex,
          evalCond,
          maxDepth,
          u,
          obj,
          r,
          undefined,
          sharedMemo,
        );
        raiseIndeterminateError(outcome, maxDepth, getLastError);
        if (outcome === "allowed") result.push(obj);
      }
      return result;
    }
  }

  return listObjectsStrictWithIndex(
    m,
    getOrBuildTupleIndex(storedTuples),
    u,
    targetType,
    r,
    contextualTuples,
    maxDepth,
    context,
  );
};

const walkReachableForListUsers = (
  cm: CompiledModel,
  index: ReadonlyTupleIndex,
  ctxIndex: ReadonlyTupleIndex | undefined,
  ce: CondEval,
  rootObj: ObjectRef,
  rootRel: string,
  filter: UserFilter,
  maxDepth: number,
): {
  readonly concreteUsers: ObjectRef[];
  /** Objects whose `#filter.relation` userset can match: a visited node or a userset tuple. */
  readonly usersetObjects: ObjectRef[];
  readonly conditionError: boolean;
} => {
  const baseIndex = resolveInternalIndex(index) ?? index;
  const extraIndex = ctxIndex ? (resolveInternalIndex(ctxIndex) ?? ctxIndex) : undefined;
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

  const usersetObjects: ObjectRef[] = [];
  const addUserset = (o: ObjectRef, r: string): void => {
    if (filter.relation === r && filter.typeName === o.typeName) usersetObjects.push(o);
  };

  const walkNode = (o: ObjectRef, r: string, remaining: number, checkErrors: boolean): void => {
    addUserset(o, r);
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
          scanBucket(baseIndex.getTuples(o, r), propagateErr);
          if (extraIndex) scanBucket(extraIndex.getTuples(o, r), propagateErr);
          return;
        case "computed":
          walkNode(o, e.relation, remaining - 1, propagateErr);
          return;
        case "ttu": {
          const tsRel = getCompiledRelation(cm, o.typeName, e.tupleset);
          if (!tsRel) return;
          scanTtu(
            tsRel,
            bucketDirectObjects(lookupWholeBucket(baseIndex, o, e.tupleset)),
            e.computedUserset,
            propagateErr,
          );
          if (extraIndex) {
            scanTtu(
              tsRel,
              bucketDirectObjects(lookupWholeBucket(extraIndex, o, e.tupleset)),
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
  return { concreteUsers: found, usersetObjects, conditionError };
};

/** An object that no tuple in reach mentions. */
const makeFreshProbe = (
  index: ReadonlyTupleIndex,
  ctxIndex: ReadonlyTupleIndex | undefined,
  typeName: string,
): ObjectRef => {
  let id = "__warded_probe";
  while (
    index.hasObject({ typeName, id }) ||
    (ctxIndex !== undefined && ctxIndex.hasObject({ typeName, id }))
  ) {
    id += "_x";
  }
  return { typeName, id };
};

const validateListUsersInputs = (
  cm: CompiledModel,
  m: AuthModel,
  o: ObjectRef,
  r: string,
  filters: readonly UserFilter[],
  contextualTuples: readonly Tuple[],
): CompiledRelation => {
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
  return rootRel;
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
  const rootRel = validateListUsersInputs(cm, m, o, r, filters, contextualTuples);

  const baseIndex = resolveInternalIndex(index) ?? index;
  const ctxIndex = contextualTuples.length > 0 ? getOrBuildTupleIndex(contextualTuples) : undefined;
  let evalCond: CondEval = alwaysSatisfiedCondEval;
  let getLastError: () => string | undefined = noCondError;
  if (rootRel.hasConditions) {
    const ce = createConditionEvaluator(m, context);
    evalCond = ce.evalCond;
    getLastError = ce.getLastError;
  }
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
    const walked = walkReachableForListUsers(cm, baseIndex, ctxIndex, evalCond, o, r, filter, maxDepth);
    checkpointReads(baseIndex);
    if (walked.conditionError) {
      raiseIndeterminateError("conditionError", maxDepth, getLastError);
    }

    if (filter.relation !== undefined) {
      // Any userset outside the walk evaluates like a fresh one, so one probe stands for all of
      // them and surfaces the same indeterminate outcome without listing the tenant's objects.
      const objCandidates = dedupeObjectRefs([
        ...walked.usersetObjects,
        makeFreshProbe(baseIndex, ctxIndex, filter.typeName),
      ]);
      for (let i = 0; i < objCandidates.length; i++) {
        const usersetRef: UserRef = {
          kind: "userset",
          object: objCandidates[i]!,
          relation: filter.relation,
        };
        const outcome = evalCheckWithIndex(m, baseIndex, ctxIndex, evalCond, maxDepth, usersetRef, o, r);
        raiseIndeterminateError(outcome, maxDepth, getLastError);
        if (outcome === "allowed") addUnique(usersetRef);
      }
    } else {
      const probe: UserRef = {
        kind: "direct",
        ref: makeFreshProbe(baseIndex, ctxIndex, filter.typeName),
      };
      const probeOutcome = evalCheckWithIndex(m, baseIndex, ctxIndex, evalCond, maxDepth, probe, o, r);
      raiseIndeterminateError(probeOutcome, maxDepth, getLastError);
      if (probeOutcome === "allowed") {
        addUnique({ kind: "wildcard", typeName: filter.typeName });
      }

      const concreteUsers = walked.concreteUsers;
      if (!rootRel.hasNonMonotone && !walked.conditionError) {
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
          const outcome = evalCheckWithIndex(m, baseIndex, ctxIndex, evalCond, maxDepth, userRef, o, r);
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
): UserRef[] => {
  if (!Object.isFrozen(storedTuples) && maxDepth > 0 && filters.length === 1 && filters[0]!.relation === undefined) {
    const cm = compileModel(m);
    const rootRel = validateListUsersInputs(cm, m, o, r, filters, contextualTuples);
    if (rootRel.def.rewrite.kind === "this") {
      const filterType = filters[0]!.typeName;
      let evalCond: CondEval = alwaysSatisfiedCondEval;
      let getLastError: () => string | undefined = noCondError;
      if (rootRel.hasConditions) {
        const ce = createConditionEvaluator(m, context);
        evalCond = ce.evalCond;
        getLastError = ce.getLastError;
      }

      const oType = o.typeName;
      const oId = o.id;
      const seenIds = new Set<string>();
      const concrete: UserRef[] = [];
      let hasWildcard = false;
      let hasUserset = false;
      const allowsUncondDirectFilter = allowsCompiledDirectUser(
        rootRel,
        { kind: "direct", ref: { typeName: filterType, id: "_" } },
        undefined,
      );

      const scan = (list: readonly Tuple[]): void => {
        for (let i = 0; i < list.length; i++) {
          const t = list[i]!;
          if (t.relation !== r || t.object.id !== oId || t.object.typeName !== oType) continue;
          const tu = t.user;
          if (tu.kind === "direct") {
            if (tu.ref.typeName !== filterType) continue;
            if (t.condition === undefined) {
              if (!allowsUncondDirectFilter) continue;
            } else {
              if (!allowsCompiledDirectUser(rootRel, tu, t.condition.name)) continue;
              const c = evalCond(t);
              if (c === "error") raiseIndeterminateError("conditionError", maxDepth, getLastError);
              if (c === "unsatisfied") continue;
            }
            const id = tu.ref.id;
            const prevSize = seenIds.size;
            seenIds.add(id);
            if (seenIds.size !== prevSize) {
              concrete.push(tu);
            }
          } else if (tu.kind === "userset") {
            if (allowsCompiledDirectUser(rootRel, tu, t.condition?.name)) {
              hasUserset = true;
              return;
            }
          } else if (
            tu.typeName === filterType &&
            allowsCompiledDirectUser(rootRel, tu, t.condition?.name)
          ) {
            if (t.condition !== undefined) {
              const c = evalCond(t);
              if (c === "error") raiseIndeterminateError("conditionError", maxDepth, getLastError);
              if (c === "unsatisfied") continue;
            }
            hasWildcard = true;
          }
        }
      };

      scan(storedTuples);
      if (!hasUserset && contextualTuples.length > 0) {
        scan(contextualTuples);
      }
      if (!hasUserset) {
        if (hasWildcard) {
          concrete.unshift({ kind: "wildcard", typeName: filterType });
        }
        return concrete;
      }
    }
  }

  return listUsersStrictWithIndex(
    m,
    getOrBuildTupleIndex(storedTuples),
    o,
    r,
    filters,
    contextualTuples,
    maxDepth,
    context,
  );
};
