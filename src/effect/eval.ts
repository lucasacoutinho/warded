import * as Effect from "effect/Effect";
import { createConditionEvaluator } from "../cel.ts";
import { ResolutionTooComplexError, WardedValidationError } from "../errors.ts";
import {
  allowsCompiledDirectUser,
  compileModel,
  DEFAULT_MAX_DEPTH,
  EMPTY_TUPLES,
  evalDirectTuples,
  evalTupleCond,
  getCompiledRelation,
  getOrBuildTupleIndex,
  outcomeAnd,
  outcomeExclude,
  outcomeFromCond,
  outcomeOr,
  raiseIndeterminateError,
  validateCheckInputs,
  type CompiledModel,
  type CompiledRelation,
  type PrefetchedTupleBucket,
} from "../eval.ts";
import {
  objectRefEq,
  type AuthModel,
  type CheckNode,
  type CheckOutcome,
  type CondEval,
  type ObjectRef,
  type Tuple,
  type UserRef,
  type UsersetExpr,
} from "../types.ts";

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
