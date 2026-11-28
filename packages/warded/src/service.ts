import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Stream from "effect/Stream";
import { CheckCache } from "./cache.ts";
import {
  createTypedWarded,
  type TypedAuthModel,
  type TypedWardedService,
} from "./builder.ts";
import { createConditionEvaluator } from "./cel.ts";
import { parseDslEffect, validateModelEffect } from "./dsl.ts";
import {
  ModelParseError,
  ModelValidationError,
  ResolutionTooComplexError,
  StoreError,
  TupleConflictError,
  UnauthorizedError,
  WardedValidationError,
} from "./errors.ts";
import {
  checkStrict,
  checkStrictEffect,
  checkStrictWithIndex,
  collectReverseReachableObjects,
  DEFAULT_MAX_DEPTH,
  evalCheckWithIndex,
  expandStrict,
  expandWithIndex,
  getOrBuildTupleIndex,
  listObjectsStrict,
  listObjectsStrictWithIndex,
  listUsersStrict,
  listUsersStrictWithIndex,
  validateListObjectsInputs,
  validateTupleAgainstModel,
} from "./eval.ts";
import {
  AssertionsStore,
  MemoryAssertionsStoreLive,
  MemoryModelStoreLive,
  MemoryStoreRegistryLive,
  MemoryTupleStoreLive,
  ModelStore,
  StoreRegistry,
  TupleStore,
  WardedBackendFastPath,
  type ListStoresOptions,
  type PaginationOptions,
  type ReadChangesOptions,
  type TupleFilter,
  type WardedBackendFastPathShape,
} from "./store.ts";
import {
  formatObjectRef,
  formatUserRef,
  isValidRefSegment,
  normalizeObjectRef,
  normalizeTuple,
  normalizeUserRef,
  parseUserFilter,
  validateConditionContext,
  type AssertionInput,
  type AssertionResult,
  type AuthModel,
  type CheckOutcome,
  type ConsistencyPreference,
  type ExpandTree,
  type ModelRecord,
  type ObjectRef,
  type StoreRecord,
  type Tuple,
  type TupleChange,
  type TupleInput,
  type UserFilter,
  type UserRef,
} from "./types.ts";

export interface CheckRequest {
  readonly tenantId: string;
  readonly user: string | UserRef;
  readonly relation: string;
  readonly object: string | ObjectRef;
  readonly context?: Readonly<Record<string, unknown>>;
  readonly contextualTuples?: readonly TupleInput[];
  readonly modelId?: string;
  readonly minConsistencyToken?: number;
  readonly consistency?: ConsistencyPreference;
  readonly maxDepth?: number;
}

export interface CheckResponse {
  readonly allowed: boolean;
  readonly outcome: CheckOutcome;
  readonly consistencyToken: number;
  readonly cached: boolean;
}

export interface BatchCheckItem {
  readonly correlationId: string;
  readonly user: string | UserRef;
  readonly relation: string;
  readonly object: string | ObjectRef;
  readonly context?: Readonly<Record<string, unknown>>;
  readonly contextualTuples?: readonly TupleInput[];
}

export interface BatchCheckRequest {
  readonly tenantId: string;
  readonly checks: readonly BatchCheckItem[];
  readonly modelId?: string;
  readonly minConsistencyToken?: number;
  readonly consistency?: ConsistencyPreference;
  readonly maxDepth?: number;
}

export type BatchCheckSingleResult =
  | { readonly allowed: boolean; readonly outcome: CheckOutcome }
  | { readonly error: { readonly code: number; readonly message: string } };

export interface BatchCheckResponse {
  readonly consistencyToken: number;
  readonly results: Readonly<Record<string, BatchCheckSingleResult>>;
}

export interface ExpandRequest {
  readonly tenantId: string;
  readonly object: string | ObjectRef;
  readonly relation: string;
  readonly modelId?: string;
  readonly consistency?: ConsistencyPreference;
  readonly contextualTuples?: readonly TupleInput[];
}

export interface ListObjectsRequest {
  readonly tenantId: string;
  readonly user: string | UserRef;
  readonly type: string;
  readonly relation: string;
  readonly context?: Readonly<Record<string, unknown>>;
  readonly contextualTuples?: readonly TupleInput[];
  readonly modelId?: string;
  readonly consistency?: ConsistencyPreference;
  readonly maxDepth?: number;
}

export interface ListUsersRequest {
  readonly tenantId: string;
  readonly object: string | ObjectRef;
  readonly relation: string;
  readonly filters: readonly (string | UserFilter)[];
  readonly context?: Readonly<Record<string, unknown>>;
  readonly contextualTuples?: readonly TupleInput[];
  readonly modelId?: string;
  readonly consistency?: ConsistencyPreference;
  readonly maxDepth?: number;
}

export interface WriteRequest {
  readonly tenantId: string;
  readonly writes?: readonly TupleInput[];
  readonly deletes?: readonly TupleInput[];
  readonly modelId?: string;
  readonly validate?: boolean;
  readonly onDuplicate?: "ignore" | "error";
  readonly onMissing?: "ignore" | "error";
}

export interface ReadRequest extends PaginationOptions {
  readonly tenantId: string;
  readonly user?: string | UserRef;
  readonly relation?: string;
  readonly object?: string | ObjectRef;
  readonly objectType?: string;
  readonly consistency?: ConsistencyPreference;
}

export interface ReadChangesRequest extends ReadChangesOptions {
  readonly tenantId: string;
}

export interface WriteAssertionsRequest {
  readonly tenantId: string;
  readonly modelId?: string;
  readonly assertions: readonly AssertionInput[];
}

export interface ReadAssertionsRequest {
  readonly tenantId: string;
  readonly modelId?: string;
}

export interface RunAssertionsRequest {
  readonly tenantId: string;
  readonly modelId?: string;
  readonly maxDepth?: number;
}

export interface WardedServiceShape {
  readonly createStore: (name: string, id?: string) => Effect.Effect<StoreRecord, StoreError>;
  readonly getStore: (storeId: string) => Effect.Effect<StoreRecord | undefined, StoreError>;
  readonly listStores: (
    options?: ListStoresOptions,
  ) => Effect.Effect<
    { readonly stores: readonly StoreRecord[]; readonly continuationToken?: string },
    WardedValidationError | StoreError
  >;
  readonly deleteStore: (storeId: string) => Effect.Effect<boolean, StoreError>;
  readonly writeAuthorizationModel: (
    tenantId: string,
    model: string | AuthModel,
  ) => Effect.Effect<ModelRecord, ModelParseError | ModelValidationError | StoreError>;
  readonly setModel: (
    tenantId: string,
    model: string | AuthModel,
  ) => Effect.Effect<AuthModel, ModelParseError | ModelValidationError | StoreError>;
  readonly readAuthorizationModel: (
    tenantId: string,
    modelId?: string,
  ) => Effect.Effect<ModelRecord | undefined, StoreError>;
  readonly readAuthorizationModels: (
    tenantId: string,
    pagination?: PaginationOptions,
  ) => Effect.Effect<
    { readonly models: readonly ModelRecord[]; readonly continuationToken?: string },
    WardedValidationError | StoreError
  >;
  readonly getModel: (
    tenantId: string,
    modelId?: string,
  ) => Effect.Effect<AuthModel | undefined, StoreError>;
  readonly write: (
    req: WriteRequest,
  ) => Effect.Effect<
    { readonly consistencyToken: number },
    WardedValidationError | TupleConflictError | StoreError
  >;
  readonly read: (
    req: ReadRequest,
  ) => Effect.Effect<
    { readonly tuples: readonly Tuple[]; readonly continuationToken?: string },
    WardedValidationError | StoreError
  >;
  readonly readChanges: (
    req: ReadChangesRequest,
  ) => Effect.Effect<
    { readonly changes: readonly TupleChange[]; readonly continuationToken?: string },
    WardedValidationError | StoreError
  >;
  readonly check: (
    req: CheckRequest,
  ) => Effect.Effect<CheckResponse, WardedValidationError | ResolutionTooComplexError | StoreError>;
  readonly batchCheck: (
    req: BatchCheckRequest,
  ) => Effect.Effect<BatchCheckResponse, WardedValidationError | StoreError>;
  readonly expand: (
    req: ExpandRequest,
  ) => Effect.Effect<
    { readonly tree: ExpandTree; readonly consistencyToken: number },
    WardedValidationError | StoreError
  >;
  readonly allowed: (
    req: CheckRequest,
  ) => Effect.Effect<
    CheckResponse,
    UnauthorizedError | WardedValidationError | ResolutionTooComplexError | StoreError
  >;
  readonly listObjects: (
    req: ListObjectsRequest,
  ) => Effect.Effect<
    { readonly objects: readonly ObjectRef[]; readonly consistencyToken: number },
    WardedValidationError | ResolutionTooComplexError | StoreError
  >;
  readonly streamListObjects: (
    req: ListObjectsRequest,
  ) => Stream.Stream<ObjectRef, WardedValidationError | ResolutionTooComplexError | StoreError>;
  readonly listUsers: (
    req: ListUsersRequest,
  ) => Effect.Effect<
    { readonly users: readonly UserRef[]; readonly consistencyToken: number },
    WardedValidationError | ResolutionTooComplexError | StoreError
  >;
  readonly writeAssertions: (
    req: WriteAssertionsRequest,
  ) => Effect.Effect<void, WardedValidationError | StoreError>;
  readonly readAssertions: (
    req: ReadAssertionsRequest,
  ) => Effect.Effect<
    { readonly modelId: string; readonly assertions: readonly AssertionInput[] },
    WardedValidationError | StoreError
  >;
  readonly runAssertions: (
    req: RunAssertionsRequest,
  ) => Effect.Effect<
    {
      readonly modelId: string;
      readonly passed: boolean;
      readonly results: readonly AssertionResult[];
    },
    WardedValidationError | StoreError
  >;
  readonly forModel: <M extends TypedAuthModel<any, any>>(model: M) => TypedWardedService<M>;
}

export class Warded extends Context.Service<Warded, WardedServiceShape>()("warded/Warded") {
  /**
   * Resolve a schema-typed Warded client bound to `model` inside an `Effect.gen` block:
   * `const authz = yield* Warded.forModel(model)`.
   */
  static readonly forModel = <M extends TypedAuthModel<any, any>>(
    model: M,
  ): Effect.Effect<TypedWardedService<M>, never, Warded> =>
    Effect.map(Warded, (service) => service.forModel(model));
}

const parseTupleInputs = (
  inputs: readonly TupleInput[] | undefined,
  errorCode: 2000 | 2027,
  label: string,
): Tuple[] | WardedValidationError => {
  if (!inputs || inputs.length === 0) return [];
  const out: Tuple[] = new Array(inputs.length);
  for (let i = 0; i < inputs.length; i++) {
    const item = inputs[i]!;
    if (item.condition?.context !== undefined) {
      const ctxCheck = validateConditionContext(item.condition.context);
      if (!ctxCheck.ok) {
        return new WardedValidationError({
          code: errorCode,
          message: `Invalid ${label}: ${ctxCheck.message}`,
        });
      }
    }
    const tuple = normalizeTuple(item);
    if (!tuple) {
      return new WardedValidationError({
        code: errorCode,
        message: `Invalid ${label} (${String(item.user)}, ${String(item.relation)}, ${String(item.object)})`,
      });
    }
    out[i] = tuple;
  }
  return out;
};

const parseContextual = (
  inputs?: readonly TupleInput[],
): Effect.Effect<readonly Tuple[], WardedValidationError> => {
  const res = parseTupleInputs(inputs, 2027, "contextual tuple");
  return res instanceof WardedValidationError ? Effect.fail(res) : Effect.succeed(res);
};

const mapUnexpectedEvalError = (
  e: unknown,
): WardedValidationError | ResolutionTooComplexError | StoreError => {
  if (
    e instanceof WardedValidationError ||
    e instanceof ResolutionTooComplexError ||
    e instanceof StoreError
  ) {
    return e;
  }
  return new StoreError({
    message: `Unexpected authorization evaluation error: ${e instanceof Error ? e.message : String(e)}`,
    cause: e,
  });
};

const wrapEvalErrors = <A>(
  fn: () => A,
): Effect.Effect<A, WardedValidationError | ResolutionTooComplexError | StoreError> =>
  Effect.try({
    try: fn,
    catch: mapUnexpectedEvalError,
  });

const hasRuntimeContext = (ctx?: Readonly<Record<string, unknown>>): boolean =>
  ctx !== undefined && Object.keys(ctx).length > 0;

interface PreparedCheckRequest {
  readonly tenantId: string;
  readonly user: UserRef;
  readonly object: ObjectRef;
  readonly relation: string;
  readonly userRaw: string;
  readonly objectRaw: string;
  readonly contextual: readonly Tuple[];
  readonly context?: Readonly<Record<string, unknown>>;
  readonly modelId?: string;
  readonly minConsistencyToken?: number;
  readonly maxDepth: number;
  readonly canCache: boolean;
}

const prepareCheckRequest = (req: CheckRequest): PreparedCheckRequest | WardedValidationError => {
  const user = normalizeUserRef(req.user);
  const object = normalizeObjectRef(req.object);
  if (!user || !object || !isValidRefSegment(req.relation)) {
    return new WardedValidationError({
      code: 2000,
      message: `Invalid check request tuple (${String(req.user)}, ${req.relation}, ${String(req.object)})`,
    });
  }
  if (
    req.minConsistencyToken !== undefined &&
    (!Number.isSafeInteger(req.minConsistencyToken) || req.minConsistencyToken < 0)
  ) {
    return new WardedValidationError({
      code: 2000,
      message: `Invalid minConsistencyToken '${String(req.minConsistencyToken)}'`,
    });
  }
  const contextual = parseTupleInputs(req.contextualTuples, 2027, "contextual tuple");
  if (contextual instanceof WardedValidationError) return contextual;

  const maxDepth = req.maxDepth ?? DEFAULT_MAX_DEPTH;
  const bypassCache = req.consistency === "HIGHER_CONSISTENCY";
  const canCache = !bypassCache && contextual.length === 0 && !hasRuntimeContext(req.context);
  return {
    tenantId: req.tenantId,
    user,
    object,
    relation: req.relation,
    userRaw: formatUserRef(user),
    objectRaw: formatObjectRef(object),
    contextual,
    ...(req.context !== undefined ? { context: req.context } : {}),
    ...(req.modelId !== undefined ? { modelId: req.modelId } : {}),
    ...(req.minConsistencyToken !== undefined ? { minConsistencyToken: req.minConsistencyToken } : {}),
    maxDepth,
    canCache,
  };
};

const verifyMinConsistency = (
  version: number,
  minConsistencyToken?: number,
): WardedValidationError | undefined => {
  if (minConsistencyToken !== undefined && version < minConsistencyToken) {
    return new WardedValidationError({
      code: 2000,
      message: `Store consistency token (${version}) is behind requested minConsistencyToken (${minConsistencyToken})`,
    });
  }
  return undefined;
};

const modelNotFoundError = (tenantId: string, modelId?: string): WardedValidationError =>
  new WardedValidationError({
    code: 2000,
    message: modelId
      ? `Authorization model '${modelId}' not found for tenant '${tenantId}'`
      : `No authorization model registered for tenant '${tenantId}'`,
  });

const validateWritesAgainstModel = (
  model: AuthModel,
  writes: readonly Tuple[],
): WardedValidationError | StoreError | undefined => {
  try {
    for (let i = 0; i < writes.length; i++) {
      validateTupleAgainstModel(model, writes[i]!, 2000);
    }
    return undefined;
  } catch (e) {
    if (e instanceof WardedValidationError || e instanceof StoreError) return e;
    return new StoreError({
      message: `Unexpected error validating tuples: ${e instanceof Error ? e.message : String(e)}`,
      cause: e,
    });
  }
};

export const makeWardedService = Effect.gen(function* () {
  const storeRegistry = yield* StoreRegistry;
  const tupleStore = yield* TupleStore;
  const modelStore = yield* ModelStore;
  const assertionsStore = yield* AssertionsStore;
  const fastPath = Option.getOrUndefined(yield* Effect.serviceOption(WardedBackendFastPath));

  const cache = new CheckCache();
  // Authorization models are immutable by `(tenantId, modelId)`.
  const immutableModelCache = new Map<string, Map<string, ModelRecord>>();
  let cachedModelCount = 0;

  const getCachedModel = (tenantId: string, modelId: string): ModelRecord | undefined =>
    immutableModelCache.get(tenantId)?.get(modelId);

  const cacheModelRecord = (record: ModelRecord): void => {
    let tenantMap = immutableModelCache.get(record.tenantId);
    if (!tenantMap) {
      tenantMap = new Map();
      immutableModelCache.set(record.tenantId, tenantMap);
    }
    const existed = tenantMap.has(record.id);
    if (!existed && cachedModelCount >= 2048) {
      for (const [tid, m] of immutableModelCache) {
        const oldest = m.keys().next().value;
        if (oldest !== undefined) {
          m.delete(oldest);
          cachedModelCount--;
          if (m.size === 0) immutableModelCache.delete(tid);
          break;
        }
      }
    }
    tenantMap.set(record.id, record);
    if (!existed) cachedModelCount++;
  };

  const invalidateTenantModels = (tenantId: string): void => {
    const tenantMap = immutableModelCache.get(tenantId);
    if (tenantMap) {
      cachedModelCount -= tenantMap.size;
      immutableModelCache.delete(tenantId);
    }
  };

  const resolveModelById = (
    tenantId: string,
    modelId: string,
  ): Effect.Effect<ModelRecord, WardedValidationError | StoreError> => {
    const cached = getCachedModel(tenantId, modelId);
    if (cached) return Effect.succeed(cached);
    return Effect.flatMap(modelStore.getModel(tenantId, modelId), (record) => {
      if (!record) return Effect.fail(modelNotFoundError(tenantId, modelId));
      cacheModelRecord(record);
      return Effect.succeed(record);
    });
  };

  const requireModelRecord = (
    tenantId: string,
    modelId?: string,
  ): Effect.Effect<ModelRecord, WardedValidationError | StoreError> => {
    if (modelId !== undefined) return resolveModelById(tenantId, modelId);
    return Effect.flatMap(modelStore.getModel(tenantId, undefined), (record) => {
      if (!record) return Effect.fail(modelNotFoundError(tenantId));
      cacheModelRecord(record);
      return Effect.succeed(record);
    });
  };

  const lookupCachedVerdict = (
    prepared: PreparedCheckRequest,
    modelId: string,
    version: number,
  ): CheckResponse | undefined => {
    if (!prepared.canCache) return undefined;
    const hit = cache.lookupRaw(
      prepared.tenantId,
      modelId,
      prepared.userRaw,
      prepared.objectRaw,
      prepared.relation,
      prepared.maxDepth,
      version,
      prepared.minConsistencyToken ?? 0,
    );
    if (!hit) return undefined;
    return {
      allowed: hit.allowed,
      outcome: hit.outcome,
      consistencyToken: hit.version,
      cached: true,
    };
  };

  const storeCachedVerdict = (
    prepared: PreparedCheckRequest,
    modelId: string,
    version: number,
    res: { readonly allowed: boolean; readonly outcome: CheckOutcome },
  ): void => {
    if (!prepared.canCache) return;
    cache.putRaw(prepared.userRaw, prepared.objectRaw, {
      tenantId: prepared.tenantId,
      modelId,
      user: prepared.user,
      object: prepared.object,
      relation: prepared.relation,
      maxDepth: prepared.maxDepth,
      version,
      outcome: res.outcome,
      allowed: res.allowed,
    });
  };

  const checkMemorySync = (
    req: CheckRequest,
    getSnapSync: NonNullable<typeof tupleStore.getSnapshotIndexSync>,
    getModelSync: NonNullable<typeof modelStore.getModelSync>,
  ): Effect.Effect<CheckResponse, WardedValidationError | ResolutionTooComplexError | StoreError> =>
    Effect.suspend(() => {
      const prepared = prepareCheckRequest(req);
      if (prepared instanceof WardedValidationError) return Effect.fail(prepared);

      const modelRecord = getModelSync(prepared.tenantId, prepared.modelId);
      if (!modelRecord) return Effect.fail(modelNotFoundError(prepared.tenantId, prepared.modelId));

      const { index, version } = getSnapSync(prepared.tenantId);
      const consistencyErr = verifyMinConsistency(version, prepared.minConsistencyToken);
      if (consistencyErr) return Effect.fail(consistencyErr);

      const hit = lookupCachedVerdict(prepared, modelRecord.id, version);
      if (hit) return Effect.succeed(hit);

      try {
        const res = checkStrictWithIndex(
          modelRecord.model,
          index,
          prepared.user,
          prepared.object,
          prepared.relation,
          prepared.contextual,
          prepared.maxDepth,
          prepared.context,
        );
        storeCachedVerdict(prepared, modelRecord.id, version, res);
        return Effect.succeed({
          allowed: res.allowed,
          outcome: res.outcome,
          consistencyToken: version,
          cached: false,
        });
      } catch (e) {
        return Effect.fail(mapUnexpectedEvalError(e));
      }
    });

  const checkMemoryAsync = (
    prepared: PreparedCheckRequest,
    getSnapshotIndex: NonNullable<typeof tupleStore.getSnapshotIndex>,
  ): Effect.Effect<CheckResponse, WardedValidationError | ResolutionTooComplexError | StoreError> =>
    Effect.gen(function* () {
      const modelRecord = yield* requireModelRecord(prepared.tenantId, prepared.modelId);
      const { index, version } = yield* getSnapshotIndex(prepared.tenantId);
      const consistencyErr = verifyMinConsistency(version, prepared.minConsistencyToken);
      if (consistencyErr) return yield* Effect.fail(consistencyErr);

      const hit = lookupCachedVerdict(prepared, modelRecord.id, version);
      if (hit) return hit;

      const res = yield* wrapEvalErrors(() =>
        checkStrictWithIndex(
          modelRecord.model,
          index,
          prepared.user,
          prepared.object,
          prepared.relation,
          prepared.contextual,
          prepared.maxDepth,
          prepared.context,
        ),
      );
      storeCachedVerdict(prepared, modelRecord.id, version, res);
      return {
        allowed: res.allowed,
        outcome: res.outcome,
        consistencyToken: version,
        cached: false,
      };
    });

  const finalizeRemoteCheck = (
    prepared: PreparedCheckRequest,
    modelRecord: ModelRecord,
    indexed: { readonly allowed: boolean; readonly outcome: CheckOutcome },
    baseVersion: number,
    readOutsideInitialSnapshot: boolean,
  ): Effect.Effect<CheckResponse, WardedValidationError | ResolutionTooComplexError | StoreError> =>
    Effect.gen(function* () {
      let finalRes: { readonly allowed: boolean; readonly outcome: CheckOutcome } = indexed;
      let finalVersion = baseVersion;

      if (readOutsideInitialSnapshot) {
        const versionAfter = yield* tupleStore.getVersion(prepared.tenantId);
        if (versionAfter !== baseVersion) {
          const snapshot = yield* tupleStore.readTuples(prepared.tenantId);
          finalRes = yield* wrapEvalErrors(() =>
            checkStrict(
              modelRecord.model,
              snapshot.tuples,
              prepared.user,
              prepared.object,
              prepared.relation,
              prepared.contextual,
              prepared.maxDepth,
              prepared.context,
            ),
          );
          finalVersion = snapshot.version;
        }
      }

      const consistencyErr = verifyMinConsistency(finalVersion, prepared.minConsistencyToken);
      if (consistencyErr) return yield* Effect.fail(consistencyErr);

      storeCachedVerdict(prepared, modelRecord.id, finalVersion, finalRes);
      return {
        allowed: finalRes.allowed,
        outcome: finalRes.outcome,
        consistencyToken: finalVersion,
        cached: false,
      };
    });

  const checkWithFastPath = (
    prepared: PreparedCheckRequest,
    readCheckBootstrap: NonNullable<WardedBackendFastPathShape["readCheckBootstrap"]>,
    readVersionAndLatestModelId: WardedBackendFastPathShape["readVersionAndLatestModelId"],
  ): Effect.Effect<CheckResponse, WardedValidationError | ResolutionTooComplexError | StoreError> =>
    Effect.gen(function* () {
      if (prepared.canCache && cache.hasTenant(prepared.tenantId) && readVersionAndLatestModelId) {
        const meta = yield* readVersionAndLatestModelId(
          prepared.tenantId,
          prepared.modelId === undefined,
        );
        const consistencyErr = verifyMinConsistency(meta.version, prepared.minConsistencyToken);
        if (consistencyErr) return yield* Effect.fail(consistencyErr);

        const effectiveModelId = prepared.modelId ?? meta.modelId;
        if (effectiveModelId !== undefined) {
          const hit = lookupCachedVerdict(prepared, effectiveModelId, meta.version);
          if (hit) return hit;
        }
      }

      const boot = yield* readCheckBootstrap(
        prepared.tenantId,
        prepared.object,
        prepared.relation,
        prepared.modelId,
      );
      const effectiveModelId = prepared.modelId ?? boot.modelId;
      if (!effectiveModelId) {
        return yield* Effect.fail(modelNotFoundError(prepared.tenantId));
      }
      const modelRecord = yield* resolveModelById(prepared.tenantId, effectiveModelId);

      const hit = lookupCachedVerdict(prepared, modelRecord.id, boot.version);
      if (hit) return hit;

      const indexed = yield* checkStrictEffect(
        modelRecord.model,
        (o, r) => tupleStore.readTuplesByObjectRelation(prepared.tenantId, o, r),
        prepared.user,
        prepared.object,
        prepared.relation,
        prepared.contextual,
        prepared.maxDepth,
        prepared.context,
        [{ object: prepared.object, relation: prepared.relation, tuples: boot.tuples }],
      );

      // Root bucket + version came from one SQL MVCC statement; extra hops (> 1 bucket) read outside it.
      return yield* finalizeRemoteCheck(
        prepared,
        modelRecord,
        indexed,
        boot.version,
        indexed.fetchedBuckets > 1,
      );
    });

  const checkGenericRemote = (
    prepared: PreparedCheckRequest,
  ): Effect.Effect<CheckResponse, WardedValidationError | ResolutionTooComplexError | StoreError> =>
    Effect.gen(function* () {
      const modelRecord = yield* requireModelRecord(prepared.tenantId, prepared.modelId);
      const versionBefore = yield* tupleStore.getVersion(prepared.tenantId);

      const hit = lookupCachedVerdict(prepared, modelRecord.id, versionBefore);
      if (hit) return hit;

      const indexed = yield* checkStrictEffect(
        modelRecord.model,
        (o, r) => tupleStore.readTuplesByObjectRelation(prepared.tenantId, o, r),
        prepared.user,
        prepared.object,
        prepared.relation,
        prepared.contextual,
        prepared.maxDepth,
        prepared.context,
      );

      // Generic remote stores fetch version and tuple buckets in separate calls.
      return yield* finalizeRemoteCheck(
        prepared,
        modelRecord,
        indexed,
        versionBefore,
        indexed.fetchedBuckets > 0,
      );
    });

  const writeAuthorizationModel: WardedServiceShape["writeAuthorizationModel"] = (
    tenantId,
    modelOrDsl,
  ) =>
    Effect.gen(function* () {
      const dsl = typeof modelOrDsl === "string" ? modelOrDsl : undefined;
      const parsed = typeof modelOrDsl === "string" ? yield* parseDslEffect(modelOrDsl) : modelOrDsl;
      const validated = yield* validateModelEffect(parsed);
      const record = yield* modelStore.writeModel(tenantId, validated, dsl);
      cacheModelRecord(record);
      cache.invalidateTenant(tenantId);
      return record;
    });

  const check: WardedServiceShape["check"] = (req) => {
    if (tupleStore.getSnapshotIndexSync && modelStore.getModelSync) {
      return checkMemorySync(req, tupleStore.getSnapshotIndexSync, modelStore.getModelSync);
    }
    return Effect.suspend(() => {
      const prepared = prepareCheckRequest(req);
      if (prepared instanceof WardedValidationError) return Effect.fail(prepared);
      if (tupleStore.getSnapshotIndex) {
        return checkMemoryAsync(prepared, tupleStore.getSnapshotIndex);
      }
      if (fastPath?.readCheckBootstrap) {
        return checkWithFastPath(
          prepared,
          fastPath.readCheckBootstrap,
          fastPath.readVersionAndLatestModelId,
        );
      }
      return checkGenericRemote(prepared);
    });
  };

  const service: WardedServiceShape = {
    createStore: (name, id) => storeRegistry.createStore(name, id),
    getStore: (storeId) => storeRegistry.getStore(storeId),
    listStores: (options) => storeRegistry.listStores(options),
    deleteStore: (storeId) =>
      Effect.gen(function* () {
        if (fastPath?.deleteStoreAtomic) {
          const existed = yield* fastPath.deleteStoreAtomic(storeId);
          if (existed) {
            invalidateTenantModels(storeId);
            cache.invalidateTenant(storeId);
          }
          return existed;
        }
        const existing = yield* storeRegistry.getStore(storeId);
        if (!existing) return false;
        yield* tupleStore.purgeTenant(storeId);
        yield* modelStore.purgeTenant(storeId);
        yield* assertionsStore.purgeTenant(storeId);
        const deleted = yield* storeRegistry.deleteStore(storeId);
        invalidateTenantModels(storeId);
        cache.invalidateTenant(storeId);
        return deleted;
      }),

    writeAuthorizationModel,

    setModel: (tenantId, modelOrDsl) =>
      writeAuthorizationModel(tenantId, modelOrDsl).pipe(Effect.map((r) => r.model)),

    readAuthorizationModel: (tenantId, modelId) => modelStore.getModel(tenantId, modelId),

    readAuthorizationModels: (tenantId, pagination) => modelStore.listModels(tenantId, pagination),

    getModel: (tenantId, modelId) =>
      modelStore.getModel(tenantId, modelId).pipe(Effect.map((r) => r?.model)),

    write: (req) =>
      Effect.suspend(() => {
        const writes = parseTupleInputs(req.writes, 2000, "tuple");
        if (writes instanceof WardedValidationError) return Effect.fail(writes);
        const deletes = parseTupleInputs(req.deletes, 2000, "tuple");
        if (deletes instanceof WardedValidationError) return Effect.fail(deletes);

        const mutateAndInvalidate = () =>
          Effect.map(
            tupleStore.mutate(req.tenantId, {
              writes,
              deletes,
              ...(req.onDuplicate !== undefined ? { onDuplicate: req.onDuplicate } : {}),
              ...(req.onMissing !== undefined ? { onMissing: req.onMissing } : {}),
            }),
            ({ version }) => {
              cache.invalidateTenant(req.tenantId);
              return { consistencyToken: version };
            },
          );

        if (req.validate === false || writes.length === 0) {
          return mutateAndInvalidate();
        }

        if (modelStore.getModelSync) {
          const modelRecord = modelStore.getModelSync(req.tenantId, req.modelId);
          if (!modelRecord) {
            return Effect.fail(modelNotFoundError(req.tenantId, req.modelId));
          }
          const validationErr = validateWritesAgainstModel(modelRecord.model, writes);
          if (validationErr) return Effect.fail(validationErr);
          return mutateAndInvalidate();
        }

        return Effect.gen(function* () {
          const modelRecord = yield* requireModelRecord(req.tenantId, req.modelId);
          const validationErr = validateWritesAgainstModel(modelRecord.model, writes);
          if (validationErr) return yield* Effect.fail(validationErr);
          return yield* mutateAndInvalidate();
        });
      }),

    read: (req) =>
      Effect.gen(function* () {
        let user: UserRef | undefined;
        let object: ObjectRef | undefined;
        if (req.user !== undefined) {
          user = normalizeUserRef(req.user);
          if (!user) {
            return yield* Effect.fail(
              new WardedValidationError({
                code: 2000,
                message: `Invalid user filter '${String(req.user)}'`,
              }),
            );
          }
        }
        if (req.object !== undefined) {
          object = normalizeObjectRef(req.object);
          if (!object) {
            return yield* Effect.fail(
              new WardedValidationError({
                code: 2000,
                message: `Invalid object filter '${String(req.object)}'`,
              }),
            );
          }
        }
        const filter: TupleFilter = {
          ...(user !== undefined ? { user } : {}),
          ...(req.relation !== undefined ? { relation: req.relation } : {}),
          ...(object !== undefined ? { object } : {}),
          ...(req.objectType !== undefined ? { objectType: req.objectType } : {}),
        };
        const pagination: PaginationOptions = {
          ...(req.pageSize !== undefined ? { pageSize: req.pageSize } : {}),
          ...(req.continuationToken !== undefined
            ? { continuationToken: req.continuationToken }
            : {}),
        };
        return yield* tupleStore.readTuplesFiltered(req.tenantId, filter, pagination);
      }),

    readChanges: (req) =>
      tupleStore.readChanges(req.tenantId, {
        ...(req.type !== undefined ? { type: req.type } : {}),
        ...(req.startTime !== undefined ? { startTime: req.startTime } : {}),
        ...(req.pageSize !== undefined ? { pageSize: req.pageSize } : {}),
        ...(req.continuationToken !== undefined ? { continuationToken: req.continuationToken } : {}),
      }),

    check,

    batchCheck: (req) =>
      Effect.gen(function* () {
        if (
          req.minConsistencyToken !== undefined &&
          (!Number.isSafeInteger(req.minConsistencyToken) || req.minConsistencyToken < 0)
        ) {
          return yield* Effect.fail(
            new WardedValidationError({
              code: 2000,
              message: `Invalid minConsistencyToken '${String(req.minConsistencyToken)}'`,
            }),
          );
        }
        const seenCorrelationIds = new Set<string>();
        for (const item of req.checks) {
          if (!item.correlationId) {
            return yield* Effect.fail(
              new WardedValidationError({
                code: 2000,
                message: "BatchCheck correlationId must be a non-empty string",
              }),
            );
          }
          if (seenCorrelationIds.has(item.correlationId)) {
            return yield* Effect.fail(
              new WardedValidationError({
                code: 2000,
                message: `Duplicate BatchCheck correlationId '${item.correlationId}'`,
              }),
            );
          }
          seenCorrelationIds.add(item.correlationId);
        }

        const modelRecord = yield* requireModelRecord(req.tenantId, req.modelId);
        const snap = tupleStore.getSnapshotIndex
          ? yield* tupleStore.getSnapshotIndex(req.tenantId)
          : yield* Effect.map(tupleStore.readTuples(req.tenantId), (s) => ({
              index: getOrBuildTupleIndex(s.tuples),
              version: s.version,
            }));
        const consistencyErr = verifyMinConsistency(snap.version, req.minConsistencyToken);
        if (consistencyErr) return yield* Effect.fail(consistencyErr);

        const maxDepth = req.maxDepth ?? DEFAULT_MAX_DEPTH;
        const results = Object.create(null) as Record<string, BatchCheckSingleResult>;

        for (const item of req.checks) {
          const user = normalizeUserRef(item.user);
          const object = normalizeObjectRef(item.object);
          if (!user || !object || !isValidRefSegment(item.relation)) {
            results[item.correlationId] = {
              error: {
                code: 2000,
                message: `Invalid tuple (${String(item.user)}, ${item.relation}, ${String(item.object)})`,
              },
            };
            continue;
          }
          const contextual = parseTupleInputs(item.contextualTuples, 2027, "contextual tuple");
          if (contextual instanceof WardedValidationError) {
            results[item.correlationId] = {
              error: { code: contextual.code, message: contextual.message },
            };
            continue;
          }
          try {
            const res = checkStrictWithIndex(
              modelRecord.model,
              snap.index,
              user,
              object,
              item.relation,
              contextual,
              maxDepth,
              item.context,
            );
            results[item.correlationId] = { allowed: res.allowed, outcome: res.outcome };
          } catch (err) {
            if (err instanceof WardedValidationError || err instanceof ResolutionTooComplexError) {
              results[item.correlationId] = { error: { code: err.code, message: err.message } };
            } else {
              return yield* Effect.fail(
                new StoreError({
                  message: `Unexpected error during batchCheck item '${item.correlationId}'`,
                  cause: err,
                }),
              );
            }
          }
        }

        return { consistencyToken: snap.version, results };
      }),

    expand: (req) =>
      Effect.gen(function* () {
        const object = normalizeObjectRef(req.object);
        if (!object || !isValidRefSegment(req.relation)) {
          return yield* Effect.fail(
            new WardedValidationError({
              code: 2000,
              message: `Invalid expand target (${String(req.object)}, ${req.relation})`,
            }),
          );
        }
        const contextual = yield* parseContextual(req.contextualTuples);
        const modelRecord = yield* requireModelRecord(req.tenantId, req.modelId);
        if (tupleStore.getSnapshotIndex) {
          const { index, version } = yield* tupleStore.getSnapshotIndex(req.tenantId);
          const ctxIndex = contextual.length > 0 ? getOrBuildTupleIndex(contextual) : undefined;
          const tree = yield* Effect.try({
            try: () => expandWithIndex(modelRecord.model, index, ctxIndex, object, req.relation),
            catch: (e) =>
              e instanceof WardedValidationError
                ? e
                : new StoreError({ message: "Unexpected expand evaluation error", cause: e }),
          });
          return { tree, consistencyToken: version };
        }
        const snapshot = yield* tupleStore.readTuples(req.tenantId);
        const allTuples = contextual.length > 0 ? [...snapshot.tuples, ...contextual] : snapshot.tuples;
        const tree = yield* Effect.try({
          try: () => expandStrict(modelRecord.model, allTuples, object, req.relation),
          catch: (e) =>
            e instanceof WardedValidationError
              ? e
              : new StoreError({ message: "Unexpected expand evaluation error", cause: e }),
        });
        return { tree, consistencyToken: snapshot.version };
      }),

    allowed: (req) =>
      Effect.gen(function* () {
        const res = yield* check(req);
        if (!res.allowed) {
          const userStr = typeof req.user === "string" ? req.user : formatUserRef(req.user);
          const objStr = typeof req.object === "string" ? req.object : formatObjectRef(req.object);
          return yield* Effect.fail(
            new UnauthorizedError({
              user: userStr,
              relation: req.relation,
              object: objStr,
              message: `Access denied: ${userStr} lacks '${req.relation}' on ${objStr}`,
            }),
          );
        }
        return res;
      }),

    listObjects: (req) =>
      Effect.gen(function* () {
        const user = normalizeUserRef(req.user);
        if (!user) {
          return yield* Effect.fail(
            new WardedValidationError({
              code: 2000,
              message: `Invalid user reference '${String(req.user)}'`,
            }),
          );
        }
        const contextual = yield* parseContextual(req.contextualTuples);
        const modelRecord = yield* requireModelRecord(req.tenantId, req.modelId);
        if (tupleStore.getSnapshotIndex) {
          const { index, version } = yield* tupleStore.getSnapshotIndex(req.tenantId);
          const objects = yield* wrapEvalErrors(() =>
            listObjectsStrictWithIndex(
              modelRecord.model,
              index,
              user,
              req.type,
              req.relation,
              contextual,
              req.maxDepth ?? DEFAULT_MAX_DEPTH,
              req.context,
            ),
          );
          return { objects, consistencyToken: version };
        }
        const snapshot = yield* tupleStore.readTuples(req.tenantId);
        const objects = yield* wrapEvalErrors(() =>
          listObjectsStrict(
            modelRecord.model,
            snapshot.tuples,
            user,
            req.type,
            req.relation,
            contextual,
            req.maxDepth ?? DEFAULT_MAX_DEPTH,
            req.context,
          ),
        );
        return { objects, consistencyToken: snapshot.version };
      }),

    streamListObjects: (req) =>
      Stream.unwrap(
        Effect.gen(function* () {
          const user = normalizeUserRef(req.user);
          if (!user) {
            return yield* Effect.fail(
              new WardedValidationError({
                code: 2000,
                message: `Invalid user reference '${String(req.user)}'`,
              }),
            );
          }
          const contextual = yield* parseContextual(req.contextualTuples);
          const modelRecord = yield* requireModelRecord(req.tenantId, req.modelId);
          const maxDepth = req.maxDepth ?? DEFAULT_MAX_DEPTH;
          yield* wrapEvalErrors(() =>
            validateListObjectsInputs(modelRecord.model, user, req.type, req.relation, contextual),
          );
          // Materialize an immutable tenant snapshot once so candidate discovery and every
          // yielded verdict evaluate against the same tuple version across async pulls.
          const snapshot = yield* tupleStore.readTuples(req.tenantId);
          const snapIndex = getOrBuildTupleIndex(snapshot.tuples);
          const ctxIndex = contextual.length > 0 ? getOrBuildTupleIndex(contextual) : undefined;
          const { evalCond, getLastError } = createConditionEvaluator(
            modelRecord.model,
            req.context,
          );
          const candidates = collectReverseReachableObjects(
            modelRecord.model,
            snapIndex,
            ctxIndex,
            user,
            req.type,
            req.relation,
          );

          return Stream.fromIterable(candidates).pipe(
            Stream.mapEffect((obj) =>
              wrapEvalErrors(() => {
                const outcome = evalCheckWithIndex(
                  modelRecord.model,
                  snapIndex,
                  ctxIndex,
                  evalCond,
                  maxDepth,
                  user,
                  obj,
                  req.relation,
                );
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
                    message: getLastError() ?? "Condition evaluation failed",
                  });
                }
                return outcome === "allowed" ? obj : undefined;
              }),
            ),
            Stream.filter((o): o is ObjectRef => o !== undefined),
          );
        }),
      ),

    listUsers: (req) =>
      Effect.gen(function* () {
        const object = normalizeObjectRef(req.object);
        if (!object) {
          return yield* Effect.fail(
            new WardedValidationError({
              code: 2000,
              message: `Invalid object reference '${String(req.object)}'`,
            }),
          );
        }
        const filters: UserFilter[] = [];
        for (const raw of req.filters) {
          const parsed = parseUserFilter(raw);
          if (!parsed) {
            return yield* Effect.fail(
              new WardedValidationError({
                code: 2021,
                message: `Invalid user filter '${String(raw)}'`,
              }),
            );
          }
          filters.push(parsed);
        }
        const contextual = yield* parseContextual(req.contextualTuples);
        const modelRecord = yield* requireModelRecord(req.tenantId, req.modelId);
        if (tupleStore.getSnapshotIndex) {
          const { index, version } = yield* tupleStore.getSnapshotIndex(req.tenantId);
          const users = yield* wrapEvalErrors(() =>
            listUsersStrictWithIndex(
              modelRecord.model,
              index,
              object,
              req.relation,
              filters,
              contextual,
              req.maxDepth ?? DEFAULT_MAX_DEPTH,
              req.context,
            ),
          );
          return { users, consistencyToken: version };
        }
        const snapshot = yield* tupleStore.readTuples(req.tenantId);
        const users = yield* wrapEvalErrors(() =>
          listUsersStrict(
            modelRecord.model,
            snapshot.tuples,
            object,
            req.relation,
            filters,
            contextual,
            req.maxDepth ?? DEFAULT_MAX_DEPTH,
            req.context,
          ),
        );
        return { users, consistencyToken: snapshot.version };
      }),

    writeAssertions: (req) =>
      Effect.gen(function* () {
        const modelRecord = yield* requireModelRecord(req.tenantId, req.modelId);
        yield* assertionsStore.writeAssertions(req.tenantId, modelRecord.id, req.assertions);
      }),

    readAssertions: (req) =>
      Effect.gen(function* () {
        const modelRecord = yield* requireModelRecord(req.tenantId, req.modelId);
        const assertions = yield* assertionsStore.readAssertions(req.tenantId, modelRecord.id);
        return { modelId: modelRecord.id, assertions };
      }),

    runAssertions: (req) =>
      Effect.gen(function* () {
        const modelRecord = yield* requireModelRecord(req.tenantId, req.modelId);
        const assertions = yield* assertionsStore.readAssertions(req.tenantId, modelRecord.id);
        const results: AssertionResult[] = [];
        let allPassed = true;

        for (const assertion of assertions) {
          const itemResult: AssertionResult = yield* check({
            tenantId: req.tenantId,
            modelId: modelRecord.id,
            user: assertion.user,
            relation: assertion.relation,
            object: assertion.object,
            ...(assertion.contextualTuples !== undefined
              ? { contextualTuples: assertion.contextualTuples }
              : {}),
            ...(assertion.context !== undefined ? { context: assertion.context } : {}),
            ...(req.maxDepth !== undefined ? { maxDepth: req.maxDepth } : {}),
          }).pipe(
            Effect.match({
              onFailure: (err): AssertionResult => ({
                assertion,
                passed: false,
                error: err.message,
              }),
              onSuccess: (res): AssertionResult => ({
                assertion,
                passed: res.allowed === assertion.expectation,
                actual: res.allowed,
              }),
            }),
          );
          if (!itemResult.passed) allPassed = false;
          results.push(itemResult);
        }

        return { modelId: modelRecord.id, passed: allPassed, results };
      }),

    forModel: (model) => createTypedWarded(service, model),
  };

  return service;
});

export const WardedLive: Layer.Layer<
  Warded,
  never,
  StoreRegistry | TupleStore | ModelStore | AssertionsStore
> = Layer.effect(Warded, makeWardedService);

export const WardedMemoryLive: Layer.Layer<Warded> = WardedLive.pipe(
  Layer.provide(
    Layer.mergeAll(
      MemoryStoreRegistryLive,
      MemoryTupleStoreLive,
      MemoryModelStoreLive,
      MemoryAssertionsStoreLive,
    ),
  ),
);
