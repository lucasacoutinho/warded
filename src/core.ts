/**
 * Decision core shared by the Promise engine and the Effect service.
 *
 * Every operation is a generator that yields opaque asynchronous values (a Promise or an Effect)
 * and is resumed with their result. The engines differ only in how they run the generator.
 */

import { CheckCache, encodeReachableContextKey, NO_CONTEXT_KEY, type ClockWindow, type ContextCacheKey } from "./cache.ts";
import { ClockTracker, parseClockNs } from "./cel.ts";
import { DemandTupleIndex, evaluateOnDemand } from "./demand.ts";
import {
  AbortedError,
  ModelParseError,
  ModelValidationError,
  ResolutionTooComplexError,
  StoreError,
  TupleConflictError,
  UnauthorizedError,
  WardedValidationError,
} from "./errors.ts";
import {
  checkStrictWithIndex,
  DEFAULT_MAX_DEPTH,
  expandWithIndex,
  getActiveContextPlan,
  getOrBuildTupleIndex,
  listObjectsStrictWithIndex,
  listUsersStrictWithIndex,
  streamObjectsStrictWithIndex,
  validateTupleAgainstModel,
  type ContextPlan,
  type ReadonlyTupleIndex,
} from "./eval.ts";
import type {
  BatchCheckRequest,
  BatchCheckResponse,
  BatchCheckSingleResult,
  CheckRequest,
  CheckResponse,
  ExpandRequest,
  ListObjectsRequest,
  ListUsersRequest,
} from "./runtime.ts";
import type {
  CheckBootstrapResult,
  TenantSnapshot,
  TupleRead,
  TupleReadResult,
} from "./store.ts";
import {
  describeRefInput,
  formatObjectRef,
  formatUserRef,
  isValidRefSegment,
  normalizeObjectRef,
  normalizeTupleWithReason,
  normalizeUserRef,
  parseUserFilter,
  type AuthModel,
  type CheckOutcome,
  type ExpandTree,
  type ModelRecord,
  type ObjectRef,
  type Tuple,
  type TupleInput,
  type UserFilter,
  type UserRef,
} from "./types.ts";

/* -------------------------------------------------------------------------- */
/*  1. Operations and store ports                                             */
/* -------------------------------------------------------------------------- */

export type Op<A> = Generator<unknown, A, unknown>;

/** Yield an asynchronous value of the engine in use and resume with its result. */
export function* suspend<A>(payload: unknown): Op<A> {
  return (yield payload) as A;
}

export interface SnapshotIndex {
  readonly index: ReadonlyTupleIndex;
  readonly version: number;
}

type ReadTupleSets = (
  reads: readonly TupleRead[],
  options?: { readonly includeModelId?: boolean },
) => Op<TupleReadResult>;

export interface CoreStore {
  readonly getSnapshotIndexSync?: (tenantId: string) => SnapshotIndex;
  readonly getModelSync?: (tenantId: string, modelId?: string) => ModelRecord | undefined;
  readonly getSnapshotIndex?: (tenantId: string) => Op<SnapshotIndex>;
  readonly getModel: (tenantId: string, modelId?: string) => Op<ModelRecord | undefined>;
  readonly getVersion: (tenantId: string) => Op<number>;
  readonly readTuples: (tenantId: string) => Op<TenantSnapshot>;
  readonly readBuckets: (
    tenantId: string,
    buckets: readonly { readonly object: ObjectRef; readonly relation: string }[],
  ) => Op<readonly (readonly Tuple[])[]>;
  readonly readCheckBootstrap?: (
    tenantId: string,
    object: ObjectRef,
    relation: string,
    modelId?: string,
  ) => Op<CheckBootstrapResult>;
  readonly readVersionAndLatestModelId?: (
    tenantId: string,
    includeModelId: boolean,
  ) => Op<{ readonly version: number; readonly modelId?: string }>;
  /** Present only when the store has both bounded reads and snapshots. */
  readonly bounded?: {
    readonly read: (tenantId: string) => ReadTupleSets;
    readonly withSnapshot: <A>(tenantId: string, use: (read: ReadTupleSets) => Op<A>) => Op<A>;
  };
}

/* -------------------------------------------------------------------------- */
/*  2. Request validation                                                     */
/* -------------------------------------------------------------------------- */

export const assertSignal = (signal?: AbortSignal): void => {
  if (signal?.aborted) {
    throw new AbortedError({ message: "Authorization operation aborted", cause: signal.reason });
  }
};

/** Wrap anything but a Warded error in a `StoreError`. */
export const toEvalError = (e: unknown): Error =>
  e instanceof WardedValidationError ||
  e instanceof ResolutionTooComplexError ||
  e instanceof StoreError ||
  e instanceof AbortedError ||
  e instanceof UnauthorizedError ||
  e instanceof TupleConflictError ||
  e instanceof ModelParseError ||
  e instanceof ModelValidationError
    ? e
    : new StoreError({
        message: `Unexpected authorization evaluation error: ${e instanceof Error ? e.message : String(e)}`,
        cause: e,
      });

export const parseTupleInputs = (
  inputs: readonly TupleInput[] | undefined,
  errorCode: 2000 | 2027,
  label: string,
): Tuple[] => {
  if (!inputs || inputs.length === 0) return [];
  const out: Tuple[] = new Array(inputs.length);
  for (let i = 0; i < inputs.length; i++) {
    const res = normalizeTupleWithReason(inputs[i]!);
    if (!res.ok) {
      throw new WardedValidationError({
        code: errorCode,
        message: `Invalid ${label}: ${res.message}`,
      });
    }
    out[i] = res.value;
  }
  return out;
};

export const modelNotFoundError = (tenantId: string, modelId?: string): WardedValidationError =>
  new WardedValidationError({
    code: 2000,
    message: modelId
      ? `Authorization model '${modelId}' not found for tenant '${tenantId}'`
      : `No authorization model registered for tenant '${tenantId}'`,
  });

export const validateWritesAgainstModel = (model: AuthModel, writes: readonly Tuple[]): void => {
  try {
    for (let i = 0; i < writes.length; i++) {
      validateTupleAgainstModel(model, writes[i]!, 2000);
    }
  } catch (e) {
    throw toEvalError(e);
  }
};

const validateToken = (token?: number): void => {
  if (token !== undefined && (!Number.isSafeInteger(token) || token < 0)) {
    throw new WardedValidationError({
      code: 2000,
      message: `Invalid minConsistencyToken '${String(token)}'`,
    });
  }
};

const verifyMinConsistency = (version: number, minConsistencyToken?: number): void => {
  if (minConsistencyToken !== undefined && version < minConsistencyToken) {
    throw new WardedValidationError({
      code: 2000,
      message: `Store consistency token (${version}) is behind requested minConsistencyToken (${minConsistencyToken})`,
    });
  }
};

interface PreparedCheck {
  readonly user: UserRef;
  readonly object: ObjectRef;
  readonly userRaw: string;
  readonly objectRaw: string;
  readonly contextual: readonly Tuple[];
  readonly maxDepth: number;
  readonly cacheable: boolean;
}

const prepareCheck = (req: CheckRequest): PreparedCheck => {
  assertSignal(req.signal);
  const user = normalizeUserRef(req.user);
  const object = normalizeObjectRef(req.object);
  if (!user || !object || !isValidRefSegment(req.relation)) {
    throw new WardedValidationError({
      code: 2000,
      message: `Invalid check request tuple (${describeRefInput(req.user)}, ${describeRefInput(req.relation)}, ${describeRefInput(req.object)})`,
    });
  }
  validateToken(req.minConsistencyToken);
  const contextual = parseTupleInputs(req.contextualTuples, 2027, "contextual tuple");
  return {
    user,
    object,
    userRaw: typeof req.user === "string" ? req.user : formatUserRef(user),
    objectRaw: typeof req.object === "string" ? req.object : formatObjectRef(object),
    contextual,
    maxDepth: req.maxDepth ?? DEFAULT_MAX_DEPTH,
    cacheable: req.consistency !== "HIGHER_CONSISTENCY" && contextual.length === 0,
  };
};

const parseListUser = (raw: string | UserRef): UserRef => {
  const user = normalizeUserRef(raw);
  if (!user) {
    throw new WardedValidationError({
      code: 2000,
      message: `Invalid user reference ${describeRefInput(raw)}`,
    });
  }
  return user;
};

/* -------------------------------------------------------------------------- */
/*  3. Context cache keys                                                     */
/* -------------------------------------------------------------------------- */

const restKeysCache = new WeakMap<ContextPlan, Map<string, readonly string[]>>();

const keysWithout = (plan: ContextPlan, param: string): readonly string[] => {
  let byParam = restKeysCache.get(plan);
  if (!byParam) restKeysCache.set(plan, (byParam = new Map()));
  let rest = byParam.get(param);
  if (!rest) byParam.set(param, (rest = plan.keys.filter((k) => k !== param)));
  return rest;
};

/**
 * Cache identity of `context` for a relation, or `undefined` when the request cannot be cached.
 * When the request supplies exactly one parameter that conditions only order against deadlines,
 * that parameter moves from the key to the window of the entry.
 */
const resolveContextKey = (
  model: AuthModel,
  objectType: string,
  relation: string,
  context: Readonly<Record<string, unknown>> | undefined,
  index?: ReadonlyTupleIndex,
): ContextCacheKey | undefined => {
  if (context === undefined) return NO_CONTEXT_KEY;
  const plan = getActiveContextPlan(model, index, objectType, relation);
  if (plan === undefined) return undefined;

  let param: string | undefined;
  let count = 0;
  for (let i = 0; i < plan.clockKeys.length; i++) {
    const k = plan.clockKeys[i]!;
    if (Object.hasOwn(context, k) && context[k] !== undefined) {
      param = k;
      count++;
    }
  }
  const now = count === 1 ? parseClockNs(context[param!]) : undefined;
  if (param !== undefined && now !== undefined) {
    const rest = encodeReachableContextKey(keysWithout(plan, param), context);
    return rest === undefined
      ? undefined
      : { key: `@${param.length}:${param}${rest}`, clock: { param, now } };
  }
  const key = encodeReachableContextKey(plan.keys, context);
  if (key === undefined) return undefined;
  return key === "" ? NO_CONTEXT_KEY : { key };
};

/** Window for a verdict, `null` when it must not be cached. */
const windowFor = (
  contextKey: ContextCacheKey,
  tracker: ClockTracker | undefined,
): { readonly window?: ClockWindow } | null => {
  const clock = contextKey.clock;
  if (clock === undefined) return {};
  if (tracker === undefined || tracker.failed) return null;
  const until = tracker.until(clock.param);
  return { window: { from: clock.now, ...(until !== undefined ? { until } : {}) } };
};

const trackerFor = (context?: Readonly<Record<string, unknown>>): ClockTracker | undefined =>
  context === undefined ? undefined : new ClockTracker();

/* -------------------------------------------------------------------------- */
/*  4. Core                                                                   */
/* -------------------------------------------------------------------------- */

/** Attempts on separate statements before a read falls back to one pinned snapshot. */
const OPTIMISTIC_ATTEMPTS = 2;

const VERSION_MOVED = Symbol("warded.core.versionMoved");

class StaleModelHint {
  constructor(readonly modelId: string | undefined) {}
}

interface ReadRequest<A> {
  readonly tenantId: string;
  readonly modelId?: string | undefined;
  readonly minConsistencyToken?: number | undefined;
  readonly signal?: AbortSignal | undefined;
  /** `snapshot` pins every read; `optimistic` validates the version of each statement instead. */
  readonly mode: "optimistic" | "snapshot";
  /** Look the answer up at a version before any tuple is read. */
  readonly fromCache?:
    | ((model: ModelRecord, version: number, index?: ReadonlyTupleIndex) => A | undefined)
    | undefined;
  /** `evaluate` looks parts of the answer up itself and needs a version to do so. */
  readonly cachesParts?: boolean | undefined;
  /** `version` is set when cached parts of that version may be used. */
  readonly evaluate: (model: ModelRecord, index: ReadonlyTupleIndex, version?: number) => A;
  /** Single-bucket path for stores that only read whole `(object, relation)` buckets. */
  readonly legacyRoot?: { readonly object: ObjectRef; readonly relation: string } | undefined;
}

interface Answer<A> {
  readonly value: A;
  readonly version: number;
  readonly model: ModelRecord;
  /** The index the value came from, unless it came from the cache before one was read. */
  readonly index?: ReadonlyTupleIndex;
}

export interface DecisionCore {
  readonly cache: CheckCache;
  readonly cacheModelRecord: (record: ModelRecord) => void;
  readonly noteLatestModel: (record: ModelRecord) => void;
  readonly forgetTenant: (tenantId: string) => void;
  readonly requireModelRecord: (tenantId: string, modelId?: string) => Op<ModelRecord>;
  /** Set when the store answers without waiting. Throws on invalid or indeterminate requests. */
  readonly checkSync?: (req: CheckRequest) => CheckResponse;
  readonly check: (req: CheckRequest) => Op<CheckResponse>;
  readonly batchCheck: (req: BatchCheckRequest) => Op<BatchCheckResponse>;
  readonly expand: (
    req: ExpandRequest,
  ) => Op<{ readonly tree: ExpandTree; readonly consistencyToken: number }>;
  readonly listObjects: (
    req: ListObjectsRequest,
  ) => Op<{ readonly objects: readonly ObjectRef[]; readonly consistencyToken: number }>;
  /** Objects as their checks finish. Iterating throws on the first indeterminate check. */
  readonly streamObjects: (req: ListObjectsRequest) => Op<Iterable<ObjectRef>>;
  readonly listUsers: (
    req: ListUsersRequest,
  ) => Op<{ readonly users: readonly UserRef[]; readonly consistencyToken: number }>;
}

export function createCore(store: CoreStore, cacheMaxEntries?: number): DecisionCore {
  const cache = new CheckCache(cacheMaxEntries);
  const modelCache = new Map<string, Map<string, ModelRecord>>();
  const latestModelHint = new Map<string, string>();
  let cachedModelCount = 0;

  const cacheModelRecord = (record: ModelRecord): void => {
    let tenantMap = modelCache.get(record.tenantId);
    if (!tenantMap) {
      tenantMap = new Map();
      modelCache.set(record.tenantId, tenantMap);
    }
    const existed = tenantMap.has(record.id);
    if (!existed && cachedModelCount >= 2048) {
      for (const [tid, m] of modelCache) {
        const oldest = m.keys().next().value;
        if (oldest !== undefined) {
          m.delete(oldest);
          cachedModelCount--;
          if (m.size === 0) {
            modelCache.delete(tid);
            latestModelHint.delete(tid);
          }
          break;
        }
      }
    }
    tenantMap.set(record.id, record);
    if (!existed) cachedModelCount++;
  };

  const noteLatestModel = (record: ModelRecord): void => {
    cacheModelRecord(record);
    latestModelHint.set(record.tenantId, record.id);
  };

  const forgetTenant = (tenantId: string): void => {
    const tenantMap = modelCache.get(tenantId);
    if (tenantMap) {
      cachedModelCount -= tenantMap.size;
      modelCache.delete(tenantId);
    }
    latestModelHint.delete(tenantId);
    cache.invalidateTenant(tenantId);
  };

  function* resolveModelById(tenantId: string, modelId: string): Op<ModelRecord> {
    const cached = modelCache.get(tenantId)?.get(modelId);
    if (cached) return cached;
    const record = yield* store.getModel(tenantId, modelId);
    if (!record) throw modelNotFoundError(tenantId, modelId);
    cacheModelRecord(record);
    return record;
  }

  function* requireModelRecord(tenantId: string, modelId?: string): Op<ModelRecord> {
    if (modelId !== undefined) return yield* resolveModelById(tenantId, modelId);
    const record = yield* store.getModel(tenantId, undefined);
    if (!record) throw modelNotFoundError(tenantId);
    noteLatestModel(record);
    return record;
  }

  function* resolveLatestModel(tenantId: string, modelId: string | undefined): Op<ModelRecord> {
    if (modelId === undefined) throw modelNotFoundError(tenantId);
    const record = yield* resolveModelById(tenantId, modelId);
    latestModelHint.set(tenantId, modelId);
    return record;
  }

  /* ---------------------------- bounded reads ---------------------------- */

  function* answerBounded<A>(
    bounded: NonNullable<CoreStore["bounded"]>,
    r: ReadRequest<A>,
  ): Op<Answer<A>> {
    const wantsLatest = r.modelId === undefined;
    let model: ModelRecord | undefined =
      r.modelId !== undefined ? yield* resolveModelById(r.tenantId, r.modelId) : undefined;
    let speculative = false;
    let metaVersion: number | undefined;

    // Without a cache lookup the version is not needed up front, so the last known model is used
    // and the first read confirms that it is still the latest.
    const needsVersion = r.fromCache !== undefined || r.cachesParts === true;
    if (wantsLatest && r.mode === "optimistic" && !needsVersion) {
      const hint = latestModelHint.get(r.tenantId);
      model = hint !== undefined ? modelCache.get(r.tenantId)?.get(hint) : undefined;
      speculative = model !== undefined;
    }
    if (!model || needsVersion) {
      const meta = store.readVersionAndLatestModelId
        ? yield* store.readVersionAndLatestModelId(r.tenantId, wantsLatest)
        : yield* bounded.read(r.tenantId)([], { includeModelId: wantsLatest });
      verifyMinConsistency(meta.version, r.minConsistencyToken);
      metaVersion = meta.version;
      model ??= yield* resolveLatestModel(r.tenantId, meta.modelId);
      const hit = r.fromCache?.(model, meta.version);
      if (hit !== undefined) return { value: hit, version: meta.version, model };
    }

    function* attempt(
      readSets: ReadTupleSets,
      record: ModelRecord,
      partsVersion?: number,
    ): Op<Answer<A>> {
      // Cached parts fix the version, so a read that sees another one restarts without them.
      let version = partsVersion;
      function* read(reads: readonly TupleRead[]): Op<readonly (readonly Tuple[])[]> {
        assertSignal(r.signal);
        const verifyModel = speculative && version === undefined;
        const res = yield* readSets(reads, { includeModelId: verifyModel });
        if (verifyModel && res.modelId !== record.id) throw new StaleModelHint(res.modelId);
        if (version === undefined) version = res.version;
        else if (res.version !== version) throw VERSION_MOVED;
        return res.tuples;
      }
      const index = new DemandTupleIndex(record.model);
      let value: A;
      try {
        value = yield* evaluateOnDemand(index, read, (i) => r.evaluate(record, i, partsVersion));
      } catch (e) {
        // An error from a model that was never confirmed may come from a model that was replaced.
        if (speculative && version === undefined && !(e instanceof StaleModelHint)) yield* read([]);
        throw e;
      }
      if (version === undefined && (speculative || metaVersion === undefined)) yield* read([]);
      return { value, version: version ?? metaVersion!, model: record, index };
    }

    let attempts = r.mode === "snapshot" ? OPTIMISTIC_ATTEMPTS : 0;
    while (attempts < OPTIMISTIC_ATTEMPTS) {
      try {
        const partsVersion = r.cachesParts && attempts === 0 ? metaVersion : undefined;
        return yield* attempt(bounded.read(r.tenantId), model, partsVersion);
      } catch (e) {
        if (e instanceof StaleModelHint) {
          speculative = false;
          model = yield* resolveLatestModel(r.tenantId, e.modelId);
        } else if (e === VERSION_MOVED) {
          attempts++;
        } else {
          throw e;
        }
      }
    }

    // Errors cross the snapshot as values: the store must see a clean commit, and its own error
    // handling must not rewrap ours.
    const pinned = model;
    speculative = false;
    const settled = yield* bounded.withSnapshot(r.tenantId, function* (readSets) {
      try {
        return { ok: yield* attempt(readSets, pinned) };
      } catch (error) {
        return { error };
      }
    });
    if ("error" in settled) throw settled.error;
    return settled.ok;
  }

  /* ----------------------- stores without bounded reads ------------------ */

  function* answerFromFullSnapshot<A>(r: ReadRequest<A>, model: ModelRecord): Op<Answer<A>> {
    if (r.fromCache) {
      const version = yield* store.getVersion(r.tenantId);
      const hit = r.fromCache(model, version);
      if (hit !== undefined) return { value: hit, version, model };
    }
    const snapshot = yield* store.readTuples(r.tenantId);
    const index = getOrBuildTupleIndex(snapshot.tuples);
    return { value: r.evaluate(model, index), version: snapshot.version, model };
  }

  function* answerFromBuckets<A>(
    r: ReadRequest<A>,
    root: { readonly object: ObjectRef; readonly relation: string },
  ): Op<Answer<A>> {
    let model: ModelRecord;
    let version: number;
    let boot: CheckBootstrapResult | undefined;

    if (store.readCheckBootstrap) {
      if (r.fromCache && cache.hasTenant(r.tenantId) && store.readVersionAndLatestModelId) {
        const meta = yield* store.readVersionAndLatestModelId(r.tenantId, r.modelId === undefined);
        verifyMinConsistency(meta.version, r.minConsistencyToken);
        const modelId = r.modelId ?? meta.modelId;
        const known = modelId !== undefined ? modelCache.get(r.tenantId)?.get(modelId) : undefined;
        const hit = known && r.fromCache(known, meta.version);
        if (known && hit !== undefined) return { value: hit, version: meta.version, model: known };
      }
      boot = yield* store.readCheckBootstrap(r.tenantId, root.object, root.relation, r.modelId);
      model = yield* resolveLatestModel(r.tenantId, r.modelId ?? boot.modelId);
      version = boot.version;
    } else {
      model = yield* requireModelRecord(r.tenantId, r.modelId);
      version = yield* store.getVersion(r.tenantId);
    }
    const hit = r.fromCache?.(model, version);
    if (hit !== undefined) return { value: hit, version, model };

    const index = new DemandTupleIndex(model.model, true);
    if (boot) index.absorb([{ kind: "bucket", ...root }], [boot.tuples]);
    let readMore = false;
    function* read(reads: readonly TupleRead[]): Op<readonly (readonly Tuple[])[]> {
      assertSignal(r.signal);
      readMore = true;
      return yield* store.readBuckets(
        r.tenantId,
        reads as readonly { readonly object: ObjectRef; readonly relation: string }[],
      );
    }
    const value = yield* evaluateOnDemand(index, read, (i) => r.evaluate(model, i));
    if (readMore) {
      assertSignal(r.signal);
      if ((yield* store.getVersion(r.tenantId)) !== version) {
        return yield* answerFromFullSnapshot({ ...r, fromCache: undefined }, model);
      }
    }
    return { value, version, model };
  }

  function* answer<A>(request: ReadRequest<A>): Op<Answer<A>> {
    const r: ReadRequest<A> = {
      ...request,
      evaluate: (model, index, version) => {
        try {
          return request.evaluate(model, index, version);
        } catch (e) {
          // `evaluateOnDemand` discards this unless every read was available.
          throw toEvalError(e);
        }
      },
    };
    let res: Answer<A>;
    if (store.getSnapshotIndexSync || store.getSnapshotIndex) {
      const model =
        store.getModelSync?.(r.tenantId, r.modelId) ??
        (yield* requireModelRecord(r.tenantId, r.modelId));
      const { index, version } = store.getSnapshotIndexSync
        ? store.getSnapshotIndexSync(r.tenantId)
        : yield* store.getSnapshotIndex!(r.tenantId);
      verifyMinConsistency(version, r.minConsistencyToken);
      const hit = r.fromCache?.(model, version, index);
      const value = hit !== undefined ? hit : r.evaluate(model, index, version);
      return { value, version, model, index };
    } else if (store.bounded) {
      res = yield* answerBounded(store.bounded, r);
    } else if (r.legacyRoot) {
      res = yield* answerFromBuckets(r, r.legacyRoot);
    } else {
      res = yield* answerFromFullSnapshot(r, yield* requireModelRecord(r.tenantId, r.modelId));
    }
    verifyMinConsistency(res.version, r.minConsistencyToken);
    return res;
  }

  /* ------------------------------- check --------------------------------- */

  const lookupVerdict = (
    req: CheckRequest,
    p: PreparedCheck,
    modelId: string,
    version: number,
    contextKey: ContextCacheKey,
  ): CheckResponse | undefined => {
    const hit = cache.lookupRaw(
      req.tenantId,
      modelId,
      p.userRaw,
      p.objectRaw,
      req.relation,
      p.maxDepth,
      version,
      req.minConsistencyToken ?? 0,
      contextKey.key,
      contextKey.clock,
    );
    return (
      hit && { allowed: hit.allowed, outcome: hit.outcome, consistencyToken: hit.version, cached: true }
    );
  };

  const storeVerdict = (
    req: { readonly tenantId: string; readonly relation: string },
    p: Pick<PreparedCheck, "user" | "object" | "userRaw" | "objectRaw" | "maxDepth">,
    modelId: string,
    version: number,
    res: { readonly allowed: boolean; readonly outcome: CheckOutcome },
    contextKey: ContextCacheKey,
    tracker: ClockTracker | undefined,
  ): void => {
    const windowed = windowFor(contextKey, tracker);
    if (windowed === null) return;
    cache.putRaw(
      p.userRaw,
      p.objectRaw,
      {
        tenantId: req.tenantId,
        modelId,
        user: p.user,
        object: p.object,
        relation: req.relation,
        maxDepth: p.maxDepth,
        version,
        outcome: res.outcome,
        allowed: res.allowed,
        ...windowed,
      },
      contextKey.key,
    );
  };

  const checkSync =
    store.getSnapshotIndexSync && store.getModelSync
      ? (req: CheckRequest): CheckResponse => {
          const getIndex = store.getSnapshotIndexSync!;
          const getModel = store.getModelSync!;
          assertSignal(req.signal);
          const minToken = req.minConsistencyToken;
          validateToken(minToken);

          // Only validated requests are ever stored, so a hit needs no reference parsing.
          if (
            req.context === undefined &&
            req.consistency !== "HIGHER_CONSISTENCY" &&
            (req.contextualTuples === undefined || req.contextualTuples.length === 0) &&
            typeof req.user === "string" &&
            typeof req.object === "string"
          ) {
            const model = getModel(req.tenantId, req.modelId);
            if (model) {
              const { version } = getIndex(req.tenantId);
              verifyMinConsistency(version, minToken);
              const hit = cache.lookupRaw(
                req.tenantId,
                model.id,
                req.user,
                req.object,
                req.relation,
                req.maxDepth ?? DEFAULT_MAX_DEPTH,
                version,
                minToken ?? 0,
              );
              if (hit) {
                return {
                  allowed: hit.allowed,
                  outcome: hit.outcome,
                  consistencyToken: hit.version,
                  cached: true,
                };
              }
            }
          }

          const p = prepareCheck(req);
          const model = getModel(req.tenantId, req.modelId);
          if (!model) throw modelNotFoundError(req.tenantId, req.modelId);
          const { index, version } = getIndex(req.tenantId);
          verifyMinConsistency(version, minToken);
          const contextKey = p.cacheable
            ? resolveContextKey(model.model, p.object.typeName, req.relation, req.context, index)
            : undefined;
          const hit = contextKey && lookupVerdict(req, p, model.id, version, contextKey);
          if (hit) return hit;

          const tracker = contextKey?.clock ? new ClockTracker() : undefined;
          try {
            const res = checkStrictWithIndex(
              model.model,
              index,
              p.user,
              p.object,
              req.relation,
              p.contextual,
              p.maxDepth,
              req.context,
              undefined,
              tracker,
            );
            if (contextKey) storeVerdict(req, p, model.id, version, res, contextKey, tracker);
            return {
              allowed: res.allowed,
              outcome: res.outcome,
              consistencyToken: version,
              cached: false,
            };
          } catch (e) {
            throw toEvalError(e);
          }
        }
      : undefined;

  function* check(req: CheckRequest): Op<CheckResponse> {
    if (checkSync) return checkSync(req);
    const p = prepareCheck(req);
    const keyFor = (model: ModelRecord, index?: ReadonlyTupleIndex): ContextCacheKey | undefined =>
      p.cacheable
        ? resolveContextKey(model.model, p.object.typeName, req.relation, req.context, index)
        : undefined;
    let tracker: ClockTracker | undefined;

    const res = yield* answer<CheckResponse | { readonly allowed: boolean; readonly outcome: CheckOutcome }>({
      tenantId: req.tenantId,
      modelId: req.modelId,
      minConsistencyToken: req.minConsistencyToken,
      signal: req.signal,
      mode: "optimistic",
      legacyRoot: { object: p.object, relation: req.relation },
      fromCache:
        p.cacheable && cache.hasTenant(req.tenantId)
          ? (model, version, index) => {
              const contextKey = keyFor(model, index);
              return contextKey && lookupVerdict(req, p, model.id, version, contextKey);
            }
          : undefined,
      evaluate: (model, index) => {
        tracker = trackerFor(req.context);
        return checkStrictWithIndex(
          model.model,
          index,
          p.user,
          p.object,
          req.relation,
          p.contextual,
          p.maxDepth,
          req.context,
          undefined,
          tracker,
        );
      },
    });
    if ("cached" in res.value) return res.value;
    const contextKey = keyFor(res.model, res.index);
    if (contextKey) storeVerdict(req, p, res.model.id, res.version, res.value, contextKey, tracker);
    return {
      allowed: res.value.allowed,
      outcome: res.value.outcome,
      consistencyToken: res.version,
      cached: false,
    };
  }

  /* ---------------------------- batchCheck ------------------------------- */

  function* batchCheck(req: BatchCheckRequest): Op<BatchCheckResponse> {
    assertSignal(req.signal);
    validateToken(req.minConsistencyToken);
    if (!Array.isArray(req.checks)) {
      throw new WardedValidationError({ code: 2000, message: "BatchCheck checks must be an array" });
    }
    const seenCorrelationIds = new Set<string>();
    for (let i = 0; i < req.checks.length; i++) {
      const item = req.checks[i];
      if (!item || typeof item !== "object") {
        throw new WardedValidationError({
          code: 2000,
          message: `Invalid BatchCheck item at index ${i}: expected object`,
        });
      }
      if (typeof item.correlationId !== "string" || !item.correlationId) {
        throw new WardedValidationError({
          code: 2000,
          message: "BatchCheck correlationId must be a non-empty string",
        });
      }
      if (seenCorrelationIds.has(item.correlationId)) {
        throw new WardedValidationError({
          code: 2000,
          message: `Duplicate BatchCheck correlationId '${item.correlationId}'`,
        });
      }
      seenCorrelationIds.add(item.correlationId);
    }

    const maxDepth = req.maxDepth ?? DEFAULT_MAX_DEPTH;
    const allowCache = req.consistency !== "HIGHER_CONSISTENCY";
    const minToken = req.minConsistencyToken ?? 0;

    interface Outcome {
      readonly results: Record<string, BatchCheckSingleResult>;
      readonly verdicts: ((version: number) => void)[];
    }

    const evaluateItems = (
      model: ModelRecord,
      index: ReadonlyTupleIndex,
      lookupVersion: number | undefined,
    ): Outcome => {
      const results = Object.create(null) as Record<string, BatchCheckSingleResult>;
      const verdicts: ((version: number) => void)[] = [];
      let memoUser: string | undefined;
      let memoContext: Readonly<Record<string, unknown>> | undefined;
      let memo: Map<string, "allowed" | "denied"> | undefined;
      let memoTracker: ClockTracker | undefined;

      for (let i = 0; i < req.checks.length; i++) {
        const item = req.checks[i]!;
        assertSignal(req.signal);
        const user = normalizeUserRef(item.user);
        const object = normalizeObjectRef(item.object);
        if (!user || !object || !isValidRefSegment(item.relation)) {
          results[item.correlationId] = {
            error: {
              code: 2000,
              message: `Invalid tuple (${describeRefInput(item.user)}, ${describeRefInput(item.relation)}, ${describeRefInput(item.object)})`,
            },
          };
          continue;
        }
        let contextual: Tuple[];
        try {
          contextual = parseTupleInputs(item.contextualTuples, 2027, "contextual tuple");
        } catch (err) {
          if (err instanceof WardedValidationError) {
            results[item.correlationId] = { error: { code: err.code, message: err.message } };
            continue;
          }
          throw err;
        }

        const userRaw = typeof item.user === "string" ? item.user : formatUserRef(user);
        const objectRaw = typeof item.object === "string" ? item.object : formatObjectRef(object);
        const contextKey =
          allowCache && contextual.length === 0
            ? resolveContextKey(model.model, object.typeName, item.relation, item.context, index)
            : undefined;
        if (contextKey && lookupVersion !== undefined) {
          const hit = cache.lookupRaw(
            req.tenantId,
            model.id,
            userRaw,
            objectRaw,
            item.relation,
            maxDepth,
            lookupVersion,
            minToken,
            contextKey.key,
            contextKey.clock,
          );
          if (hit) {
            results[item.correlationId] = { allowed: hit.allowed, outcome: hit.outcome };
            continue;
          }
        }

        // A memo is only valid for one user and context. Its tracker covers every condition that
        // produced it, so a verdict that reuses a memoized branch keeps that branch's deadline.
        let itemMemo: Map<string, "allowed" | "denied"> | undefined;
        let tracker: ClockTracker | undefined;
        if (contextual.length === 0) {
          if (memo === undefined || userRaw !== memoUser || item.context !== memoContext) {
            memoUser = userRaw;
            memoContext = item.context;
            memo = new Map();
            memoTracker = trackerFor(item.context);
          }
          itemMemo = memo;
          tracker = memoTracker;
        }

        try {
          const res = checkStrictWithIndex(
            model.model,
            index,
            user,
            object,
            item.relation,
            contextual,
            maxDepth,
            item.context,
            itemMemo,
            tracker,
          );
          if (contextKey) {
            verdicts.push((version) =>
              storeVerdict(
                { tenantId: req.tenantId, relation: item.relation },
                { user, object, userRaw, objectRaw, maxDepth },
                model.id,
                version,
                res,
                contextKey,
                tracker,
              ),
            );
          }
          results[item.correlationId] = { allowed: res.allowed, outcome: res.outcome };
        } catch (err) {
          if (err instanceof WardedValidationError || err instanceof ResolutionTooComplexError) {
            results[item.correlationId] = { error: { code: err.code, message: err.message } };
          } else if (err instanceof AbortedError) {
            throw err;
          } else {
            throw new StoreError({
              message: `Unexpected error during batchCheck item '${item.correlationId}'`,
              cause: err,
            });
          }
        }
      }
      return { results, verdicts };
    };

    const res = yield* answer<Outcome>({
      tenantId: req.tenantId,
      modelId: req.modelId,
      minConsistencyToken: req.minConsistencyToken,
      signal: req.signal,
      mode: "optimistic",
      cachesParts: allowCache && cache.hasTenant(req.tenantId),
      evaluate: evaluateItems,
    });
    for (const remember of res.value.verdicts) remember(res.version);
    return { consistencyToken: res.version, results: res.value.results };
  }

  /* ------------------------------ expand --------------------------------- */

  function* expand(
    req: ExpandRequest,
  ): Op<{ readonly tree: ExpandTree; readonly consistencyToken: number }> {
    assertSignal(req.signal);
    const object = normalizeObjectRef(req.object);
    if (!object || !isValidRefSegment(req.relation)) {
      throw new WardedValidationError({
        code: 2000,
        message: `Invalid expand target (${describeRefInput(req.object)}, ${describeRefInput(req.relation)})`,
      });
    }
    const contextual = parseTupleInputs(req.contextualTuples, 2027, "contextual tuple");
    const ctxIndex = contextual.length > 0 ? getOrBuildTupleIndex(contextual) : undefined;
    const res = yield* answer({
      tenantId: req.tenantId,
      modelId: req.modelId,
      signal: req.signal,
      mode: "optimistic",
      evaluate: (model, index) => expandWithIndex(model.model, index, ctxIndex, object, req.relation),
    });
    return { tree: res.value, consistencyToken: res.version };
  }

  /* ---------------------------- listObjects ------------------------------ */

  function* listObjects(
    req: ListObjectsRequest,
  ): Op<{ readonly objects: readonly ObjectRef[]; readonly consistencyToken: number }> {
    assertSignal(req.signal);
    const user = parseListUser(req.user);
    const contextual = parseTupleInputs(req.contextualTuples, 2027, "contextual tuple");
    const maxDepth = req.maxDepth ?? DEFAULT_MAX_DEPTH;
    const cacheable = req.consistency !== "HIGHER_CONSISTENCY" && contextual.length === 0;
    const userRaw = typeof req.user === "string" ? req.user : formatUserRef(user);
    const keyFor = (model: ModelRecord, index?: ReadonlyTupleIndex): ContextCacheKey | undefined =>
      cacheable
        ? resolveContextKey(model.model, req.type, req.relation, req.context, index)
        : undefined;
    let tracker: ClockTracker | undefined;

    const res = yield* answer<{ readonly objects: readonly ObjectRef[]; readonly cached: boolean }>({
      tenantId: req.tenantId,
      modelId: req.modelId,
      signal: req.signal,
      mode: "snapshot",
      fromCache: cacheable
        ? (model, version, index) => {
            const contextKey = keyFor(model, index);
            const objects =
              contextKey &&
              cache.lookupListObjects(
                req.tenantId,
                model.id,
                userRaw,
                req.type,
                req.relation,
                maxDepth,
                version,
                0,
                contextKey.key,
                contextKey.clock,
              );
            return objects && { objects, cached: true };
          }
        : undefined,
      evaluate: (model, index) => {
        tracker = trackerFor(req.context);
        return {
          objects: listObjectsStrictWithIndex(
            model.model,
            index,
            user,
            req.type,
            req.relation,
            contextual,
            maxDepth,
            req.context,
            tracker,
          ),
          cached: false,
        };
      },
    });
    const contextKey = res.value.cached ? undefined : keyFor(res.model, res.index);
    const windowed = contextKey && windowFor(contextKey, tracker);
    if (contextKey && windowed) {
      cache.putListObjects(
        req.tenantId,
        res.model.id,
        userRaw,
        req.type,
        req.relation,
        maxDepth,
        res.version,
        res.value.objects,
        contextKey.key,
        windowed.window,
      );
    }
    return { objects: res.value.objects.slice(), consistencyToken: res.version };
  }

  function* streamObjects(req: ListObjectsRequest): Op<Iterable<ObjectRef>> {
    assertSignal(req.signal);
    const user = parseListUser(req.user);
    const contextual = parseTupleInputs(req.contextualTuples, 2027, "contextual tuple");
    const maxDepth = req.maxDepth ?? DEFAULT_MAX_DEPTH;

    function* checked(source: Iterable<ObjectRef>): Generator<ObjectRef, void, undefined> {
      const it = source[Symbol.iterator]();
      for (;;) {
        assertSignal(req.signal);
        let next: IteratorResult<ObjectRef, unknown>;
        try {
          next = it.next();
        } catch (e) {
          throw toEvalError(e);
        }
        if (next.done) return;
        yield next.value;
      }
    }

    const res = yield* answer<Iterable<ObjectRef>>({
      tenantId: req.tenantId,
      modelId: req.modelId,
      signal: req.signal,
      mode: "snapshot",
      evaluate: (model, index) => {
        const objects = streamObjectsStrictWithIndex(
          model.model,
          index,
          user,
          req.type,
          req.relation,
          contextual,
          maxDepth,
          req.context,
        );
        if (!(index instanceof DemandTupleIndex)) return objects;
        // The snapshot cannot stay open while a consumer iterates, so finish the reads here and
        // replay what was found, including the error that ended the stream.
        const found: ObjectRef[] = [];
        let failure: { readonly error: unknown } | undefined;
        try {
          for (const o of objects) found.push(o);
        } catch (error) {
          if (found.length === 0) throw error;
          failure = { error };
        }
        return (function* () {
          yield* found;
          if (failure) throw failure.error;
        })();
      },
    });
    return checked(res.value);
  }

  /* ----------------------------- listUsers ------------------------------- */

  function* listUsers(
    req: ListUsersRequest,
  ): Op<{ readonly users: readonly UserRef[]; readonly consistencyToken: number }> {
    assertSignal(req.signal);
    const object = normalizeObjectRef(req.object);
    if (!object) {
      throw new WardedValidationError({
        code: 2000,
        message: `Invalid object reference ${describeRefInput(req.object)}`,
      });
    }
    if (!Array.isArray(req.filters)) {
      throw new WardedValidationError({
        code: 2021,
        message: "Invalid user filters: expected array",
      });
    }
    const filters: UserFilter[] = [];
    for (const raw of req.filters) {
      const parsed = parseUserFilter(raw);
      if (!parsed) {
        throw new WardedValidationError({
          code: 2021,
          message: `Invalid user filter ${describeRefInput(raw)}`,
        });
      }
      filters.push(parsed);
    }
    const contextual = parseTupleInputs(req.contextualTuples, 2027, "contextual tuple");
    const res = yield* answer({
      tenantId: req.tenantId,
      modelId: req.modelId,
      signal: req.signal,
      mode: "snapshot",
      evaluate: (model, index) =>
        listUsersStrictWithIndex(
          model.model,
          index,
          object,
          req.relation,
          filters,
          contextual,
          req.maxDepth ?? DEFAULT_MAX_DEPTH,
          req.context,
        ),
    });
    return { users: res.value, consistencyToken: res.version };
  }

  return {
    cache,
    cacheModelRecord,
    noteLatestModel,
    forgetTenant,
    requireModelRecord,
    ...(checkSync ? { checkSync } : {}),
    check,
    batchCheck,
    expand,
    listObjects,
    streamObjects,
    listUsers,
  };
}
