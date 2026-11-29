import { CheckCache, encodeReachableContextKey } from "./cache.ts";
import { alwaysSatisfiedCondEval, createConditionEvaluator } from "./cel.ts";
import { parseDsl, validateModel } from "./dsl.ts";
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
  checkStrict,
  checkStrictAsync,
  checkStrictWithIndex,
  collectReverseReachableObjects,
  compileModel,
  DEFAULT_MAX_DEPTH,
  evalCheckWithIndex,
  expandStrict,
  expandWithIndex,
  getActiveReachableContextKeys,
  getCompiledRelation,
  getOrBuildTupleIndex,
  listObjectsStrict,
  listObjectsStrictWithIndex,
  listUsersStrict,
  listUsersStrictWithIndex,
  validateListObjectsInputs,
  validateTupleAgainstModel,
  type ReadonlyTupleIndex,
} from "./eval.ts";
import {
  normalizeUserFilterInput,
  type ContextFor,
  type EntityRelationHandle,
  type ObjectRelationTarget,
  type SchemaAnyContext,
  type SchemaRelationName,
  type SchemaRevokeTuple,
  type SchemaTypeName,
  type SchemaTypesWithRelations,
  type SchemaUserFilterInput,
  type SchemaUserInput,
  type SchemaWriteTuple,
  type TypedObjectInput,
  type UserRefForFilter,
  type WardedSchema,
} from "./schema.ts";
import {
  memory as makeMemoryStore,
  type BackendFastPath,
  type ListStoresOptions,
  type PaginationOptions,
  type ReadChangesOptions,
  type TupleFilter,
  type WardedStore,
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

/* -------------------------------------------------------------------------- */
/*  1. Untyped OpenFGA 1.1 Engine types                                       */
/* -------------------------------------------------------------------------- */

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
  readonly signal?: AbortSignal;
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
  readonly signal?: AbortSignal;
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
  readonly signal?: AbortSignal;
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
  readonly signal?: AbortSignal;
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
  readonly signal?: AbortSignal;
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

export interface WardedEngine {
  readonly store: WardedStore;
  readonly createStore: (name: string, id?: string) => Promise<StoreRecord>;
  readonly getStore: (storeId: string) => Promise<StoreRecord | undefined>;
  readonly listStores: (
    options?: ListStoresOptions,
  ) => Promise<{ readonly stores: readonly StoreRecord[]; readonly continuationToken?: string }>;
  readonly deleteStore: (storeId: string) => Promise<boolean>;
  readonly writeAuthorizationModel: (
    tenantId: string,
    model: string | AuthModel,
  ) => Promise<ModelRecord>;
  readonly setModel: (tenantId: string, model: string | AuthModel) => Promise<AuthModel>;
  readonly readAuthorizationModel: (
    tenantId: string,
    modelId?: string,
  ) => Promise<ModelRecord | undefined>;
  readonly readAuthorizationModels: (
    tenantId: string,
    pagination?: PaginationOptions,
  ) => Promise<{ readonly models: readonly ModelRecord[]; readonly continuationToken?: string }>;
  readonly getModel: (tenantId: string, modelId?: string) => Promise<AuthModel | undefined>;
  readonly write: (req: WriteRequest) => Promise<{ readonly consistencyToken: number }>;
  readonly read: (
    req: ReadRequest,
  ) => Promise<{ readonly tuples: readonly Tuple[]; readonly continuationToken?: string }>;
  readonly readChanges: (
    req: ReadChangesRequest,
  ) => Promise<{ readonly changes: readonly TupleChange[]; readonly continuationToken?: string }>;
  readonly check: (req: CheckRequest) => Promise<CheckResponse>;
  readonly allowed: (req: CheckRequest) => Promise<CheckResponse>;
  readonly assert: (req: CheckRequest) => Promise<CheckResponse>;
  readonly batchCheck: (req: BatchCheckRequest) => Promise<BatchCheckResponse>;
  readonly expand: (
    req: ExpandRequest,
  ) => Promise<{ readonly tree: ExpandTree; readonly consistencyToken: number }>;
  readonly listObjects: (
    req: ListObjectsRequest,
  ) => Promise<{ readonly objects: readonly ObjectRef[]; readonly consistencyToken: number }>;
  readonly streamListObjects: (req: ListObjectsRequest) => AsyncIterable<ObjectRef>;
  readonly listUsers: (
    req: ListUsersRequest,
  ) => Promise<{ readonly users: readonly UserRef[]; readonly consistencyToken: number }>;
  readonly writeAssertions: (req: WriteAssertionsRequest) => Promise<void>;
  readonly readAssertions: (
    req: ReadAssertionsRequest,
  ) => Promise<{ readonly modelId: string; readonly assertions: readonly AssertionInput[] }>;
  readonly runAssertions: (req: RunAssertionsRequest) => Promise<{
    readonly modelId: string;
    readonly passed: boolean;
    readonly results: readonly AssertionResult[];
  }>;
  readonly forSchema: <S extends WardedSchema<any, any>>(
    schema: S,
    options?: { readonly tenant?: string },
  ) => WardedClient<S>;
  readonly dispose: () => Promise<void>;
}

/* -------------------------------------------------------------------------- */
/*  2. Internal helpers                                                       */
/* -------------------------------------------------------------------------- */

const assertSignal = (signal?: AbortSignal): void => {
  if (signal?.aborted) {
    throw new AbortedError({
      message: "Authorization operation aborted",
      cause: signal.reason,
    });
  }
};

const parseTupleInputs = (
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

const rethrowEvalError = (e: unknown): never => {
  if (
    e instanceof WardedValidationError ||
    e instanceof ResolutionTooComplexError ||
    e instanceof StoreError ||
    e instanceof AbortedError ||
    e instanceof UnauthorizedError ||
    e instanceof TupleConflictError ||
    e instanceof ModelParseError ||
    e instanceof ModelValidationError
  ) {
    throw e;
  }
  throw new StoreError({
    message: `Unexpected authorization evaluation error: ${e instanceof Error ? e.message : String(e)}`,
    cause: e,
  });
};

const hasRuntimeContext = (ctx?: Readonly<Record<string, unknown>>): boolean =>
  ctx !== undefined && Object.keys(ctx).length > 0;

const resolveContextCacheKey = (
  model: AuthModel,
  objectType: string,
  relation: string,
  context?: Readonly<Record<string, unknown>>,
  index?: ReadonlyTupleIndex,
): string | undefined => {
  const keys = getActiveReachableContextKeys(model, index, objectType, relation);
  if (keys === undefined) return undefined;
  return encodeReachableContextKey(keys, context);
};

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
  readonly canCacheBase: boolean;
  readonly signal?: AbortSignal;
}

const prepareCheckRequest = (req: CheckRequest): PreparedCheckRequest => {
  assertSignal(req.signal);
  const user = normalizeUserRef(req.user);
  const object = normalizeObjectRef(req.object);
  if (!user || !object || !isValidRefSegment(req.relation)) {
    throw new WardedValidationError({
      code: 2000,
      message: `Invalid check request tuple (${describeRefInput(req.user)}, ${describeRefInput(req.relation)}, ${describeRefInput(req.object)})`,
    });
  }
  if (
    req.minConsistencyToken !== undefined &&
    (!Number.isSafeInteger(req.minConsistencyToken) || req.minConsistencyToken < 0)
  ) {
    throw new WardedValidationError({
      code: 2000,
      message: `Invalid minConsistencyToken '${String(req.minConsistencyToken)}'`,
    });
  }
  const contextual = parseTupleInputs(req.contextualTuples, 2027, "contextual tuple");
  const maxDepth = req.maxDepth ?? DEFAULT_MAX_DEPTH;
  const bypassCache = req.consistency === "HIGHER_CONSISTENCY";
  const canCacheBase = !bypassCache && contextual.length === 0;
  return {
    tenantId: req.tenantId,
    user,
    object,
    relation: req.relation,
    userRaw: typeof req.user === "string" ? req.user : formatUserRef(user),
    objectRaw: typeof req.object === "string" ? req.object : formatObjectRef(object),
    contextual,
    ...(req.context !== undefined ? { context: req.context } : {}),
    ...(req.modelId !== undefined ? { modelId: req.modelId } : {}),
    ...(req.minConsistencyToken !== undefined ? { minConsistencyToken: req.minConsistencyToken } : {}),
    ...(req.signal !== undefined ? { signal: req.signal } : {}),
    maxDepth,
    canCacheBase,
  };
};

const verifyMinConsistency = (version: number, minConsistencyToken?: number): void => {
  if (minConsistencyToken !== undefined && version < minConsistencyToken) {
    throw new WardedValidationError({
      code: 2000,
      message: `Store consistency token (${version}) is behind requested minConsistencyToken (${minConsistencyToken})`,
    });
  }
};

const modelNotFoundError = (tenantId: string, modelId?: string): WardedValidationError =>
  new WardedValidationError({
    code: 2000,
    message: modelId
      ? `Authorization model '${modelId}' not found for tenant '${tenantId}'`
      : `No authorization model registered for tenant '${tenantId}'`,
  });

const validateWritesAgainstModel = (model: AuthModel, writes: readonly Tuple[]): void => {
  try {
    for (let i = 0; i < writes.length; i++) {
      validateTupleAgainstModel(model, writes[i]!, 2000);
    }
  } catch (e) {
    rethrowEvalError(e);
  }
};

/* -------------------------------------------------------------------------- */
/*  3. Pure-Promise Engine implementation                                     */
/* -------------------------------------------------------------------------- */

export function createEngine(options?: {
  readonly store?: WardedStore;
  readonly cacheMaxEntries?: number;
}): WardedEngine {
  const store = options?.store ?? makeMemoryStore();
  const { stores: storeRegistry, tuples: tupleStore, models: modelStore, assertions: assertionsStore } = store;
  const fastPath: BackendFastPath | undefined = store.fastPath;

  const cache = new CheckCache(options?.cacheMaxEntries);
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

  const resolveModelById = async (tenantId: string, modelId: string): Promise<ModelRecord> => {
    const cached = getCachedModel(tenantId, modelId);
    if (cached) return cached;
    const record = await modelStore.getModel(tenantId, modelId);
    if (!record) throw modelNotFoundError(tenantId, modelId);
    cacheModelRecord(record);
    return record;
  };

  const requireModelRecord = async (tenantId: string, modelId?: string): Promise<ModelRecord> => {
    if (modelId !== undefined) return resolveModelById(tenantId, modelId);
    const record = await modelStore.getModel(tenantId, undefined);
    if (!record) throw modelNotFoundError(tenantId);
    cacheModelRecord(record);
    return record;
  };

  const lookupCachedVerdict = (
    prepared: PreparedCheckRequest,
    modelId: string,
    version: number,
    contextKey: string | undefined,
  ): CheckResponse | undefined => {
    if (!prepared.canCacheBase || contextKey === undefined) return undefined;
    const hit = cache.lookupRaw(
      prepared.tenantId,
      modelId,
      prepared.userRaw,
      prepared.objectRaw,
      prepared.relation,
      prepared.maxDepth,
      version,
      prepared.minConsistencyToken ?? 0,
      contextKey,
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
    contextKey: string | undefined,
  ): void => {
    if (!prepared.canCacheBase || contextKey === undefined) return;
    cache.putRaw(
      prepared.userRaw,
      prepared.objectRaw,
      {
        tenantId: prepared.tenantId,
        modelId,
        user: prepared.user,
        object: prepared.object,
        relation: prepared.relation,
        maxDepth: prepared.maxDepth,
        version,
        outcome: res.outcome,
        allowed: res.allowed,
      },
      contextKey,
    );
  };

  const finalizeRemoteCheck = async (
    prepared: PreparedCheckRequest,
    modelRecord: ModelRecord,
    indexed: { readonly allowed: boolean; readonly outcome: CheckOutcome },
    baseVersion: number,
    readOutsideInitialSnapshot: boolean,
    contextKey: string | undefined,
  ): Promise<CheckResponse> => {
    let finalRes: { readonly allowed: boolean; readonly outcome: CheckOutcome } = indexed;
    let finalVersion = baseVersion;

    if (readOutsideInitialSnapshot) {
      assertSignal(prepared.signal);
      const versionAfter = await tupleStore.getVersion(prepared.tenantId);
      if (versionAfter !== baseVersion) {
        const snapshot = await tupleStore.readTuples(prepared.tenantId);
        try {
          finalRes = checkStrict(
            modelRecord.model,
            snapshot.tuples,
            prepared.user,
            prepared.object,
            prepared.relation,
            prepared.contextual,
            prepared.maxDepth,
            prepared.context,
          );
        } catch (e) {
          throw rethrowEvalError(e);
        }
        finalVersion = snapshot.version;
      }
    }

    verifyMinConsistency(finalVersion, prepared.minConsistencyToken);
    storeCachedVerdict(prepared, modelRecord.id, finalVersion, finalRes, contextKey);
    return {
      allowed: finalRes.allowed,
      outcome: finalRes.outcome,
      consistencyToken: finalVersion,
      cached: false,
    };
  };

  const check = async (req: CheckRequest): Promise<CheckResponse> => {
    // 1. Zero-yield in-memory fast path (zero ref parsing on cache hit)
    if (tupleStore.getSnapshotIndexSync && modelStore.getModelSync) {
      assertSignal(req.signal);
      const minToken = req.minConsistencyToken;
      if (minToken !== undefined && (!Number.isSafeInteger(minToken) || minToken < 0)) {
        throw new WardedValidationError({
          code: 2000,
          message: `Invalid minConsistencyToken '${String(minToken)}'`,
        });
      }
      const maxDepth = req.maxDepth ?? DEFAULT_MAX_DEPTH;
      const hasContextual = req.contextualTuples !== undefined && req.contextualTuples.length > 0;
      const canCacheBase = req.consistency !== "HIGHER_CONSISTENCY" && !hasContextual;

      // Ultra-fast string cache hit path when no runtime context is supplied:
      // only validated requests are ever stored in CheckCache, so a hit proves validity.
      if (
        canCacheBase &&
        req.context === undefined &&
        typeof req.user === "string" &&
        typeof req.object === "string"
      ) {
        const modelRecord = modelStore.getModelSync(req.tenantId, req.modelId);
        if (modelRecord) {
          const { version } = tupleStore.getSnapshotIndexSync(req.tenantId);
          verifyMinConsistency(version, minToken);
          const hit = cache.lookupRaw(
            req.tenantId,
            modelRecord.id,
            req.user,
            req.object,
            req.relation,
            maxDepth,
            version,
            minToken ?? 0,
            "",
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

      const user = normalizeUserRef(req.user);
      const object = normalizeObjectRef(req.object);
      if (!user || !object || !isValidRefSegment(req.relation)) {
        throw new WardedValidationError({
          code: 2000,
          message: `Invalid check request tuple (${describeRefInput(req.user)}, ${describeRefInput(req.relation)}, ${describeRefInput(req.object)})`,
        });
      }
      const contextual = hasContextual
        ? parseTupleInputs(req.contextualTuples, 2027, "contextual tuple")
        : [];
      const modelRecord = modelStore.getModelSync(req.tenantId, req.modelId);
      if (!modelRecord) throw modelNotFoundError(req.tenantId, req.modelId);
      const { index, version } = tupleStore.getSnapshotIndexSync(req.tenantId);
      verifyMinConsistency(version, minToken);

      const contextKey = canCacheBase
        ? req.context === undefined
          ? ""
          : resolveContextCacheKey(modelRecord.model, object.typeName, req.relation, req.context, index)
        : undefined;
      let userRaw: string | undefined;
      let objectRaw: string | undefined;

      if (contextKey !== undefined) {
        userRaw = typeof req.user === "string" ? req.user : formatUserRef(user);
        objectRaw = typeof req.object === "string" ? req.object : formatObjectRef(object);
        const hit = cache.lookupRaw(
          req.tenantId,
          modelRecord.id,
          userRaw,
          objectRaw,
          req.relation,
          maxDepth,
          version,
          minToken ?? 0,
          contextKey,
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

      try {
        const res = checkStrictWithIndex(
          modelRecord.model,
          index,
          user,
          object,
          req.relation,
          contextual,
          maxDepth,
          req.context,
        );
        if (contextKey !== undefined) {
          cache.putRaw(
            userRaw!,
            objectRaw!,
            {
              tenantId: req.tenantId,
              modelId: modelRecord.id,
              user,
              object,
              relation: req.relation,
              maxDepth,
              version,
              outcome: res.outcome,
              allowed: res.allowed,
            },
            contextKey,
          );
        }
        return {
          allowed: res.allowed,
          outcome: res.outcome,
          consistencyToken: version,
          cached: false,
        };
      } catch (e) {
        throw rethrowEvalError(e);
      }
    }

    const prepared = prepareCheckRequest(req);

    // 2. Async snapshot-index fast path
    if (tupleStore.getSnapshotIndex) {
      const modelRecord = await requireModelRecord(prepared.tenantId, prepared.modelId);
      const { index, version } = await tupleStore.getSnapshotIndex(prepared.tenantId);
      verifyMinConsistency(version, prepared.minConsistencyToken);
      const contextKey = prepared.canCacheBase
        ? resolveContextCacheKey(
            modelRecord.model,
            prepared.object.typeName,
            prepared.relation,
            prepared.context,
            index,
          )
        : undefined;
      const hit = lookupCachedVerdict(prepared, modelRecord.id, version, contextKey);
      if (hit) return hit;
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
        storeCachedVerdict(prepared, modelRecord.id, version, res, contextKey);
        return {
          allowed: res.allowed,
          outcome: res.outcome,
          consistencyToken: version,
          cached: false,
        };
      } catch (e) {
        throw rethrowEvalError(e);
      }
    }

    // 3. Single-roundtrip SQL MVCC bootstrap fast path
    if (fastPath?.readCheckBootstrap) {
      if (prepared.canCacheBase && cache.hasTenant(prepared.tenantId) && fastPath.readVersionAndLatestModelId) {
        const meta = await fastPath.readVersionAndLatestModelId(
          prepared.tenantId,
          prepared.modelId === undefined,
        );
        verifyMinConsistency(meta.version, prepared.minConsistencyToken);
        const effectiveModelId = prepared.modelId ?? meta.modelId;
        if (effectiveModelId !== undefined) {
          let preContextKey: string | undefined;
          if (!hasRuntimeContext(prepared.context)) {
            preContextKey = "";
          } else {
            const cachedModel = getCachedModel(prepared.tenantId, effectiveModelId);
            if (cachedModel) {
              preContextKey = resolveContextCacheKey(
                cachedModel.model,
                prepared.object.typeName,
                prepared.relation,
                prepared.context,
              );
            }
          }
          const hit = lookupCachedVerdict(prepared, effectiveModelId, meta.version, preContextKey);
          if (hit) return hit;
        }
      }

      const boot = await fastPath.readCheckBootstrap(
        prepared.tenantId,
        prepared.object,
        prepared.relation,
        prepared.modelId,
      );
      const effectiveModelId = prepared.modelId ?? boot.modelId;
      if (!effectiveModelId) throw modelNotFoundError(prepared.tenantId);
      const modelRecord = await resolveModelById(prepared.tenantId, effectiveModelId);

      const contextKey = prepared.canCacheBase
        ? resolveContextCacheKey(modelRecord.model, prepared.object.typeName, prepared.relation, prepared.context)
        : undefined;
      const hit = lookupCachedVerdict(prepared, modelRecord.id, boot.version, contextKey);
      if (hit) return hit;

      const indexed = await checkStrictAsync(
        modelRecord.model,
        (o, r) => tupleStore.readTuplesByObjectRelation(prepared.tenantId, o, r),
        prepared.user,
        prepared.object,
        prepared.relation,
        prepared.contextual,
        prepared.maxDepth,
        prepared.context,
        [{ object: prepared.object, relation: prepared.relation, tuples: boot.tuples }],
        prepared.signal,
      );

      return finalizeRemoteCheck(
        prepared,
        modelRecord,
        indexed,
        boot.version,
        indexed.fetchedBuckets > 1,
        contextKey,
      );
    }

    // 4. Generic remote store fallback
    const modelRecord = await requireModelRecord(prepared.tenantId, prepared.modelId);
    const versionBefore = await tupleStore.getVersion(prepared.tenantId);
    const contextKey = prepared.canCacheBase
      ? resolveContextCacheKey(modelRecord.model, prepared.object.typeName, prepared.relation, prepared.context)
      : undefined;
    const hit = lookupCachedVerdict(prepared, modelRecord.id, versionBefore, contextKey);
    if (hit) return hit;

    const indexed = await checkStrictAsync(
      modelRecord.model,
      (o, r) => tupleStore.readTuplesByObjectRelation(prepared.tenantId, o, r),
      prepared.user,
      prepared.object,
      prepared.relation,
      prepared.contextual,
      prepared.maxDepth,
      prepared.context,
      undefined,
      prepared.signal,
    );

    return finalizeRemoteCheck(
      prepared,
      modelRecord,
      indexed,
      versionBefore,
      indexed.fetchedBuckets > 0,
      contextKey,
    );
  };

  const allowed = async (req: CheckRequest): Promise<CheckResponse> => {
    const res = await check(req);
    if (!res.allowed) {
      const userStr = typeof req.user === "string" ? req.user : formatUserRef(req.user);
      const objStr = typeof req.object === "string" ? req.object : formatObjectRef(req.object);
      throw new UnauthorizedError({
        user: userStr,
        relation: req.relation,
        object: objStr,
        message: `Access denied: ${userStr} lacks '${req.relation}' on ${objStr}`,
      });
    }
    return res;
  };

  const writeAuthorizationModel = async (
    tenantId: string,
    modelOrDsl: string | AuthModel,
  ): Promise<ModelRecord> => {
    const dsl = typeof modelOrDsl === "string" ? modelOrDsl : undefined;
    const parsed = typeof modelOrDsl === "string" ? parseDsl(modelOrDsl) : modelOrDsl;
    const issues = validateModel(parsed);
    if (issues.length > 0) {
      throw new ModelValidationError({
        message: `Invalid authorization model: ${issues[0]}`,
        issues,
      });
    }
    const record = await modelStore.writeModel(tenantId, parsed, dsl);
    cacheModelRecord(record);
    cache.invalidateTenant(tenantId);
    return record;
  };

  const engine: WardedEngine = {
    store,
    createStore: (name, id) => storeRegistry.createStore(name, id),
    getStore: (storeId) => storeRegistry.getStore(storeId),
    listStores: (opts) => storeRegistry.listStores(opts),
    async deleteStore(storeId) {
      if (fastPath?.deleteStoreAtomic) {
        const existed = await fastPath.deleteStoreAtomic(storeId);
        if (existed) {
          invalidateTenantModels(storeId);
          cache.invalidateTenant(storeId);
        }
        return existed;
      }
      const existing = await storeRegistry.getStore(storeId);
      if (!existing) return false;
      await tupleStore.purgeTenant(storeId);
      await modelStore.purgeTenant(storeId);
      await assertionsStore.purgeTenant(storeId);
      const deleted = await storeRegistry.deleteStore(storeId);
      invalidateTenantModels(storeId);
      cache.invalidateTenant(storeId);
      return deleted;
    },

    writeAuthorizationModel,

    async setModel(tenantId, modelOrDsl) {
      const record = await writeAuthorizationModel(tenantId, modelOrDsl);
      return record.model;
    },

    readAuthorizationModel: (tenantId, modelId) => modelStore.getModel(tenantId, modelId),
    readAuthorizationModels: (tenantId, pagination) => modelStore.listModels(tenantId, pagination),
    async getModel(tenantId, modelId) {
      const rec = await modelStore.getModel(tenantId, modelId);
      return rec?.model;
    },

    async write(req) {
      const writes = parseTupleInputs(req.writes, 2000, "tuple");
      const deletes = parseTupleInputs(req.deletes, 2000, "tuple");

      if (req.validate !== false && writes.length > 0) {
        const modelRecord = modelStore.getModelSync
          ? modelStore.getModelSync(req.tenantId, req.modelId)
          : await requireModelRecord(req.tenantId, req.modelId);
        if (!modelRecord) throw modelNotFoundError(req.tenantId, req.modelId);
        validateWritesAgainstModel(modelRecord.model, writes);
      }

      const { version } = await tupleStore.mutate(req.tenantId, {
        writes,
        deletes,
        ...(req.onDuplicate !== undefined ? { onDuplicate: req.onDuplicate } : {}),
        ...(req.onMissing !== undefined ? { onMissing: req.onMissing } : {}),
      });
      cache.invalidateTenant(req.tenantId);
      return { consistencyToken: version };
    },

    async read(req) {
      let user: UserRef | undefined;
      let object: ObjectRef | undefined;
      if (req.user !== undefined) {
        user = normalizeUserRef(req.user);
        if (!user) {
          throw new WardedValidationError({
            code: 2000,
            message: `Invalid user filter ${describeRefInput(req.user)}`,
          });
        }
      }
      if (req.object !== undefined) {
        object = normalizeObjectRef(req.object);
        if (!object) {
          throw new WardedValidationError({
            code: 2000,
            message: `Invalid object filter ${describeRefInput(req.object)}`,
          });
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
        ...(req.continuationToken !== undefined ? { continuationToken: req.continuationToken } : {}),
      };
      return tupleStore.readTuplesFiltered(req.tenantId, filter, pagination);
    },

    readChanges: (req) =>
      tupleStore.readChanges(req.tenantId, {
        ...(req.type !== undefined ? { type: req.type } : {}),
        ...(req.startTime !== undefined ? { startTime: req.startTime } : {}),
        ...(req.pageSize !== undefined ? { pageSize: req.pageSize } : {}),
        ...(req.continuationToken !== undefined ? { continuationToken: req.continuationToken } : {}),
      }),

    check,
    allowed,
    assert: allowed,

    async batchCheck(req) {
      assertSignal(req.signal);
      if (
        req.minConsistencyToken !== undefined &&
        (!Number.isSafeInteger(req.minConsistencyToken) || req.minConsistencyToken < 0)
      ) {
        throw new WardedValidationError({
          code: 2000,
          message: `Invalid minConsistencyToken '${String(req.minConsistencyToken)}'`,
        });
      }
      if (!Array.isArray(req.checks)) {
        throw new WardedValidationError({
          code: 2000,
          message: "BatchCheck checks must be an array",
        });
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

      let modelRecord: ModelRecord;
      let snap: { readonly index: ReturnType<typeof getOrBuildTupleIndex> | Awaited<ReturnType<NonNullable<typeof tupleStore.getSnapshotIndex>>>["index"]; readonly version: number };
      if (tupleStore.getSnapshotIndexSync && modelStore.getModelSync) {
        const syncModel = modelStore.getModelSync(req.tenantId, req.modelId);
        if (!syncModel) throw modelNotFoundError(req.tenantId, req.modelId);
        modelRecord = syncModel;
        snap = tupleStore.getSnapshotIndexSync(req.tenantId);
      } else {
        modelRecord = await requireModelRecord(req.tenantId, req.modelId);
        snap = tupleStore.getSnapshotIndex
          ? await tupleStore.getSnapshotIndex(req.tenantId)
          : await tupleStore.readTuples(req.tenantId).then((s) => ({
              index: getOrBuildTupleIndex(s.tuples),
              version: s.version,
            }));
      }
      verifyMinConsistency(snap.version, req.minConsistencyToken);

      const maxDepth = req.maxDepth ?? DEFAULT_MAX_DEPTH;
      const allowCache = req.consistency !== "HIGHER_CONSISTENCY";
      const minToken = req.minConsistencyToken ?? 0;
      const results = Object.create(null) as Record<string, BatchCheckSingleResult>;

      let lastMemoUserRaw: string | undefined;
      let lastMemoContext: Readonly<Record<string, unknown>> | undefined;
      let sharedMemo: Map<string, "allowed" | "denied"> | undefined;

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
          contextual =
            item.contextualTuples && item.contextualTuples.length > 0
              ? parseTupleInputs(item.contextualTuples, 2027, "contextual tuple")
              : [];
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
            ? resolveContextCacheKey(
                modelRecord.model,
                object.typeName,
                item.relation,
                item.context,
                snap.index,
              )
            : undefined;
        if (contextKey !== undefined) {
          const hit = cache.lookupRaw(
            req.tenantId,
            modelRecord.id,
            userRaw,
            objectRaw,
            item.relation,
            maxDepth,
            snap.version,
            minToken,
            contextKey,
          );
          if (hit) {
            results[item.correlationId] = { allowed: hit.allowed, outcome: hit.outcome };
            continue;
          }
        }

        let itemMemo: Map<string, "allowed" | "denied"> | undefined;
        if (contextual.length === 0) {
          if (userRaw !== lastMemoUserRaw || item.context !== lastMemoContext) {
            lastMemoUserRaw = userRaw;
            lastMemoContext = item.context;
            sharedMemo = new Map<string, "allowed" | "denied">();
          }
          itemMemo = sharedMemo;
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
            itemMemo,
          );
          if (contextKey !== undefined) {
            cache.putRaw(
              userRaw,
              objectRaw,
              {
                tenantId: req.tenantId,
                modelId: modelRecord.id,
                user,
                object,
                relation: item.relation,
                maxDepth,
                version: snap.version,
                outcome: res.outcome,
                allowed: res.allowed,
              },
              contextKey,
            );
          }
          results[item.correlationId] = { allowed: res.allowed, outcome: res.outcome };
        } catch (err) {
          if (err instanceof WardedValidationError || err instanceof ResolutionTooComplexError) {
            results[item.correlationId] = { error: { code: err.code, message: err.message } };
          } else {
            throw new StoreError({
              message: `Unexpected error during batchCheck item '${item.correlationId}'`,
              cause: err,
            });
          }
        }
      }

      return { consistencyToken: snap.version, results };
    },

    async expand(req) {
      assertSignal(req.signal);
      const object = normalizeObjectRef(req.object);
      if (!object || !isValidRefSegment(req.relation)) {
        throw new WardedValidationError({
          code: 2000,
          message: `Invalid expand target (${describeRefInput(req.object)}, ${describeRefInput(req.relation)})`,
        });
      }
      const contextual = parseTupleInputs(req.contextualTuples, 2027, "contextual tuple");
      const modelRecord = await requireModelRecord(req.tenantId, req.modelId);
      if (tupleStore.getSnapshotIndex) {
        const { index, version } = await tupleStore.getSnapshotIndex(req.tenantId);
        const ctxIndex = contextual.length > 0 ? getOrBuildTupleIndex(contextual) : undefined;
        try {
          const tree = expandWithIndex(modelRecord.model, index, ctxIndex, object, req.relation);
          return { tree, consistencyToken: version };
        } catch (e) {
          throw rethrowEvalError(e);
        }
      }
      const snapshot = await tupleStore.readTuples(req.tenantId);
      const allTuples = contextual.length > 0 ? [...snapshot.tuples, ...contextual] : snapshot.tuples;
      try {
        const tree = expandStrict(modelRecord.model, allTuples, object, req.relation);
        return { tree, consistencyToken: snapshot.version };
      } catch (e) {
        throw rethrowEvalError(e);
      }
    },

    async listObjects(req) {
      assertSignal(req.signal);
      const user = normalizeUserRef(req.user);
      if (!user) {
        throw new WardedValidationError({
          code: 2000,
          message: `Invalid user reference ${describeRefInput(req.user)}`,
        });
      }
      const contextual =
        req.contextualTuples && req.contextualTuples.length > 0
          ? parseTupleInputs(req.contextualTuples, 2027, "contextual tuple")
          : [];
      const maxDepth = req.maxDepth ?? DEFAULT_MAX_DEPTH;
      const canCacheBase = req.consistency !== "HIGHER_CONSISTENCY" && contextual.length === 0;
      const userRaw = typeof req.user === "string" ? req.user : formatUserRef(user);

      // 1. Zero-yield in-memory fast path
      if (tupleStore.getSnapshotIndexSync && modelStore.getModelSync) {
        const modelRecord = modelStore.getModelSync(req.tenantId, req.modelId);
        if (!modelRecord) throw modelNotFoundError(req.tenantId, req.modelId);
        const { index, version } = tupleStore.getSnapshotIndexSync(req.tenantId);
        const contextKey = canCacheBase
          ? resolveContextCacheKey(modelRecord.model, req.type, req.relation, req.context, index)
          : undefined;
        if (contextKey !== undefined) {
          const cached = cache.lookupListObjects(
            req.tenantId,
            modelRecord.id,
            userRaw,
            req.type,
            req.relation,
            maxDepth,
            version,
            0,
            contextKey,
          );
          if (cached !== undefined) {
            return { objects: cached.slice(), consistencyToken: version };
          }
        }
        try {
          const objects = listObjectsStrictWithIndex(
            modelRecord.model,
            index,
            user,
            req.type,
            req.relation,
            contextual,
            maxDepth,
            req.context,
          );
          if (contextKey !== undefined) {
            cache.putListObjects(
              req.tenantId,
              modelRecord.id,
              userRaw,
              req.type,
              req.relation,
              maxDepth,
              version,
              objects,
              contextKey,
            );
            return { objects: objects.slice(), consistencyToken: version };
          }
          return { objects, consistencyToken: version };
        } catch (e) {
          throw rethrowEvalError(e);
        }
      }

      const modelRecord = await requireModelRecord(req.tenantId, req.modelId);
      const contextKey = canCacheBase
        ? resolveContextCacheKey(modelRecord.model, req.type, req.relation, req.context)
        : undefined;
      if (tupleStore.getSnapshotIndex) {
        const { index, version } = await tupleStore.getSnapshotIndex(req.tenantId);
        if (contextKey !== undefined) {
          const cached = cache.lookupListObjects(
            req.tenantId,
            modelRecord.id,
            userRaw,
            req.type,
            req.relation,
            maxDepth,
            version,
            0,
            contextKey,
          );
          if (cached !== undefined) {
            return { objects: cached.slice(), consistencyToken: version };
          }
        }
        try {
          const objects = listObjectsStrictWithIndex(
            modelRecord.model,
            index,
            user,
            req.type,
            req.relation,
            contextual,
            maxDepth,
            req.context,
          );
          if (contextKey !== undefined) {
            cache.putListObjects(
              req.tenantId,
              modelRecord.id,
              userRaw,
              req.type,
              req.relation,
              maxDepth,
              version,
              objects,
              contextKey,
            );
            return { objects: objects.slice(), consistencyToken: version };
          }
          return { objects, consistencyToken: version };
        } catch (e) {
          throw rethrowEvalError(e);
        }
      }
      const snapshot = await tupleStore.readTuples(req.tenantId);
      if (contextKey !== undefined) {
        const cached = cache.lookupListObjects(
          req.tenantId,
          modelRecord.id,
          userRaw,
          req.type,
          req.relation,
          maxDepth,
          snapshot.version,
          0,
          contextKey,
        );
        if (cached !== undefined) {
          return { objects: cached.slice(), consistencyToken: snapshot.version };
        }
      }
      try {
        const objects = listObjectsStrict(
          modelRecord.model,
          snapshot.tuples,
          user,
          req.type,
          req.relation,
          contextual,
          maxDepth,
          req.context,
        );
        if (contextKey !== undefined) {
          cache.putListObjects(
            req.tenantId,
            modelRecord.id,
            userRaw,
            req.type,
            req.relation,
            maxDepth,
            snapshot.version,
            objects,
            contextKey,
          );
          return { objects: objects.slice(), consistencyToken: snapshot.version };
        }
        return { objects, consistencyToken: snapshot.version };
      } catch (e) {
        throw rethrowEvalError(e);
      }
    },

    streamListObjects(req) {
      return {
        async *[Symbol.asyncIterator]() {
          assertSignal(req.signal);
          const user = normalizeUserRef(req.user);
          if (!user) {
            throw new WardedValidationError({
              code: 2000,
              message: `Invalid user reference ${describeRefInput(req.user)}`,
            });
          }
          const contextual = parseTupleInputs(req.contextualTuples, 2027, "contextual tuple");
          const modelRecord = await requireModelRecord(req.tenantId, req.modelId);
          const maxDepth = req.maxDepth ?? DEFAULT_MAX_DEPTH;
          try {
            validateListObjectsInputs(modelRecord.model, user, req.type, req.relation, contextual);
          } catch (e) {
            throw rethrowEvalError(e);
          }
          const snapIndex = tupleStore.getSnapshotIndexSync
            ? tupleStore.getSnapshotIndexSync(req.tenantId).index
            : tupleStore.getSnapshotIndex
              ? (await tupleStore.getSnapshotIndex(req.tenantId)).index
              : getOrBuildTupleIndex((await tupleStore.readTuples(req.tenantId)).tuples);
          const ctxIndex = contextual.length > 0 ? getOrBuildTupleIndex(contextual) : undefined;
          const cm = compileModel(modelRecord.model);
          const targetRel = getCompiledRelation(cm, req.type, req.relation)!;
          let evalCond = alwaysSatisfiedCondEval;
          let getLastError: () => string | undefined = () => undefined;
          if (targetRel.hasConditions) {
            const ce = createConditionEvaluator(modelRecord.model, req.context);
            evalCond = ce.evalCond;
            getLastError = ce.getLastError;
          }
          const candidates = collectReverseReachableObjects(
            modelRecord.model,
            snapIndex,
            ctxIndex,
            user,
            req.type,
            req.relation,
          );
          const sharedMemo = new Map<string, "allowed" | "denied">();

          for (let i = 0; i < candidates.length; i++) {
            assertSignal(req.signal);
            const obj = candidates[i]!;
            let outcome: CheckOutcome;
            try {
              outcome = evalCheckWithIndex(
                modelRecord.model,
                snapIndex,
                ctxIndex,
                evalCond,
                maxDepth,
                user,
                obj,
                req.relation,
                undefined,
                sharedMemo,
              );
            } catch (e) {
              throw rethrowEvalError(e);
            }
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
            if (outcome === "allowed") {
              yield obj;
            }
          }
        },
      };
    },

    async listUsers(req) {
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
      const modelRecord = await requireModelRecord(req.tenantId, req.modelId);
      if (tupleStore.getSnapshotIndex) {
        const { index, version } = await tupleStore.getSnapshotIndex(req.tenantId);
        try {
          const users = listUsersStrictWithIndex(
            modelRecord.model,
            index,
            object,
            req.relation,
            filters,
            contextual,
            req.maxDepth ?? DEFAULT_MAX_DEPTH,
            req.context,
          );
          return { users, consistencyToken: version };
        } catch (e) {
          throw rethrowEvalError(e);
        }
      }
      const snapshot = await tupleStore.readTuples(req.tenantId);
      try {
        const users = listUsersStrict(
          modelRecord.model,
          snapshot.tuples,
          object,
          req.relation,
          filters,
          contextual,
          req.maxDepth ?? DEFAULT_MAX_DEPTH,
          req.context,
        );
        return { users, consistencyToken: snapshot.version };
      } catch (e) {
        throw rethrowEvalError(e);
      }
    },

    async writeAssertions(req) {
      const modelRecord = await requireModelRecord(req.tenantId, req.modelId);
      await assertionsStore.writeAssertions(req.tenantId, modelRecord.id, req.assertions);
    },

    async readAssertions(req) {
      const modelRecord = await requireModelRecord(req.tenantId, req.modelId);
      const assertions = await assertionsStore.readAssertions(req.tenantId, modelRecord.id);
      return { modelId: modelRecord.id, assertions };
    },

    async runAssertions(req) {
      const modelRecord = await requireModelRecord(req.tenantId, req.modelId);
      const assertions = await assertionsStore.readAssertions(req.tenantId, modelRecord.id);
      const results: AssertionResult[] = [];
      let allPassed = true;

      for (const assertion of assertions) {
        try {
          const res = await check({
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
          });
          const passed = res.allowed === assertion.expectation;
          if (!passed) allPassed = false;
          results.push({ assertion, passed, actual: res.allowed });
        } catch (err) {
          allPassed = false;
          results.push({
            assertion,
            passed: false,
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }

      return { modelId: modelRecord.id, passed: allPassed, results };
    },

    forSchema: (schema, opts) => createTypedClient(engine, schema, opts),

    async dispose() {
      if (store.dispose) await store.dispose();
    },
  };

  return engine;
}

/* -------------------------------------------------------------------------- */
/*  4. Schema-typed Promise Client (`Warded.make({ schema, store?, tenant? })`)*/
/* -------------------------------------------------------------------------- */

export interface TypedCheckOptions<
  S extends WardedSchema<any, any>,
  T extends SchemaTypeName<S>,
  R extends string,
> {
  readonly context?: ContextFor<S, T, R>;
  readonly contextualTuples?: readonly SchemaWriteTuple<S>[];
  readonly modelId?: string;
  readonly minConsistencyToken?: number;
  readonly consistency?: ConsistencyPreference;
  readonly maxDepth?: number;
  readonly signal?: AbortSignal;
}

export interface TypedListOptions<
  S extends WardedSchema<any, any>,
  T extends SchemaTypeName<S>,
  R extends string,
> {
  readonly context?: ContextFor<S, T, R>;
  readonly contextualTuples?: readonly SchemaWriteTuple<S>[];
  readonly modelId?: string;
  readonly consistency?: ConsistencyPreference;
  readonly maxDepth?: number;
  readonly signal?: AbortSignal;
}

export interface TypedExpandOptions<S extends WardedSchema<any, any>> {
  readonly contextualTuples?: readonly SchemaWriteTuple<S>[];
  readonly modelId?: string;
  readonly consistency?: ConsistencyPreference;
  readonly signal?: AbortSignal;
}

export type BatchCanEntry<S extends WardedSchema<any, any>> = {
  [T in SchemaTypesWithRelations<S>]: {
    [R in SchemaRelationName<S, T>]:
      | ObjectRelationTarget<T, R>
      | {
          readonly target: ObjectRelationTarget<T, R>;
          readonly context?: ContextFor<S, T, R>;
          readonly contextualTuples?: readonly SchemaWriteTuple<S>[];
        };
  }[SchemaRelationName<S, T>];
}[SchemaTypesWithRelations<S>];

export interface BatchCanOptions<S extends WardedSchema<any, any>> {
  readonly context?: SchemaAnyContext<S>;
  readonly contextualTuples?: readonly SchemaWriteTuple<S>[];
  readonly modelId?: string;
  readonly minConsistencyToken?: number;
  readonly consistency?: ConsistencyPreference;
  readonly maxDepth?: number;
  readonly signal?: AbortSignal;
}

export type TypedBatchCheckItem<S extends WardedSchema<any, any>> = {
  [T in SchemaTypesWithRelations<S>]: {
    [R in SchemaRelationName<S, T>]:
      | {
          readonly correlationId: string;
          readonly target: ObjectRelationTarget<T, R>;
          readonly user: SchemaUserInput<S>;
          readonly context?: ContextFor<S, T, R>;
          readonly contextualTuples?: readonly SchemaWriteTuple<S>[];
        }
      | {
          readonly correlationId: string;
          readonly object: TypedObjectInput<T>;
          readonly relation: R;
          readonly user: SchemaUserInput<S>;
          readonly context?: ContextFor<S, T, R>;
          readonly contextualTuples?: readonly SchemaWriteTuple<S>[];
        };
  }[SchemaRelationName<S, T>];
}[SchemaTypesWithRelations<S>];

export interface BatchCheckOptions {
  readonly modelId?: string;
  readonly minConsistencyToken?: number;
  readonly consistency?: ConsistencyPreference;
  readonly maxDepth?: number;
  readonly signal?: AbortSignal;
}

export interface TenantClient<S extends WardedSchema<any, any>> {
  readonly tenantId: string;
  readonly schema: S;
  readonly entities: S["entities"];
  readonly conditions: S["conditions"];

  /** Ensure this tenant's persisted authorization model matches `schema`. */
  readonly sync: () => Promise<ModelRecord>;

  /** Grant one or more typed relationship tuples atomically. */
  readonly grant: (
    ...tuples: readonly (SchemaWriteTuple<S> | readonly SchemaWriteTuple<S>[])[]
  ) => Promise<{ readonly consistencyToken: number }>;

  /** Revoke one or more typed relationship tuples atomically. */
  readonly revoke: (
    ...tuples: readonly (SchemaRevokeTuple<S> | readonly SchemaRevokeTuple<S>[])[]
  ) => Promise<{ readonly consistencyToken: number }>;

  /** Atomically write and/or delete typed tuples with conflict control. */
  readonly write: (req: {
    readonly writes?: readonly SchemaWriteTuple<S>[];
    readonly deletes?: readonly SchemaRevokeTuple<S>[];
    readonly modelId?: string;
    readonly validate?: boolean;
    readonly onDuplicate?: "ignore" | "error";
    readonly onMissing?: "ignore" | "error";
  }) => Promise<{ readonly consistencyToken: number }>;

  /** Read stored tuples filtered by typed user, relation, or object. */
  readonly read: (req?: {
    readonly user?: SchemaUserInput<S>;
    readonly relation?: string;
    readonly object?: TypedObjectInput<SchemaTypeName<S>>;
    readonly objectType?: SchemaTypeName<S>;
    readonly consistency?: ConsistencyPreference;
    readonly pageSize?: number;
    readonly continuationToken?: string;
  }) => Promise<{ readonly tuples: readonly Tuple[]; readonly continuationToken?: string }>;

  /** Read the append-only tuple changelog for this tenant. */
  readonly readChanges: (
    options?: ReadChangesOptions,
  ) => Promise<{ readonly changes: readonly TupleChange[]; readonly continuationToken?: string }>;

  /** Return `true` if `user` holds `target`, `false` otherwise. */
  readonly can: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    user: SchemaUserInput<S>,
    target: ObjectRelationTarget<T, R>,
    options?: TypedCheckOptions<S, T, R>,
  ) => Promise<boolean>;

  /** Evaluate an authorization check and return full decision metadata. */
  readonly check: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    user: SchemaUserInput<S>,
    target: ObjectRelationTarget<T, R>,
    options?: TypedCheckOptions<S, T, R>,
  ) => Promise<CheckResponse>;

  /** Assert that `user` holds `target`, throwing `UnauthorizedError` if denied. */
  readonly assert: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    user: SchemaUserInput<S>,
    target: ObjectRelationTarget<T, R>,
    options?: TypedCheckOptions<S, T, R>,
  ) => Promise<CheckResponse>;

  /** Evaluate a keyed record of targets against a single snapshot and return exact-key booleans. */
  readonly batchCan: <const TTargets extends Readonly<Record<string, BatchCanEntry<S>>>>(
    user: SchemaUserInput<S>,
    targets: TTargets,
    options?: BatchCanOptions<S>,
  ) => Promise<{ readonly [K in keyof TTargets]: boolean }>;

  /** Evaluate an OpenFGA-style batch of checks against a single snapshot. */
  readonly batchCheck: (
    checks: readonly TypedBatchCheckItem<S>[],
    options?: BatchCheckOptions,
  ) => Promise<BatchCheckResponse>;

  /** Expand the userset tree for `target`. */
  readonly expand: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    target: ObjectRelationTarget<T, R>,
    options?: TypedExpandOptions<S>,
  ) => Promise<{ readonly tree: ExpandTree; readonly consistencyToken: number }>;

  /** List all objects of `target`'s type for which `user` holds `target`'s relation. */
  readonly listObjects: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    user: SchemaUserInput<S>,
    target: EntityRelationHandle<T, R> | { readonly type: T; readonly relation: R },
    options?: TypedListOptions<S, T, R>,
  ) => Promise<{
    readonly ids: readonly string[];
    readonly objects: readonly ObjectRef<T>[];
    readonly consistencyToken: number;
  }>;

  /** Stream all objects of `target`'s type for which `user` holds `target`'s relation. */
  readonly streamObjects: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    user: SchemaUserInput<S>,
    target: EntityRelationHandle<T, R> | { readonly type: T; readonly relation: R },
    options?: TypedListOptions<S, T, R>,
  ) => AsyncIterable<ObjectRef<T>>;

  /** List all users matching `filters` who hold `target`. Return types narrow to the exact filters. */
  readonly listUsers: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
    const TFilters extends readonly [SchemaUserFilterInput<S>, ...SchemaUserFilterInput<S>[]],
  >(
    target: ObjectRelationTarget<T, R>,
    filters: TFilters,
    options?: TypedListOptions<S, T, R>,
  ) => Promise<{
    readonly ids: readonly string[];
    readonly users: readonly UserRefForFilter<TFilters[number]>[];
    readonly wildcard: boolean;
    readonly consistencyToken: number;
  }>;

  readonly assertions: {
    readonly write: (
      assertions: readonly AssertionInput[],
      options?: { readonly modelId?: string },
    ) => Promise<void>;
    readonly read: (options?: {
      readonly modelId?: string;
    }) => Promise<{ readonly modelId: string; readonly assertions: readonly AssertionInput[] }>;
    readonly run: (options?: {
      readonly modelId?: string;
      readonly maxDepth?: number;
    }) => Promise<{
      readonly modelId: string;
      readonly passed: boolean;
      readonly results: readonly AssertionResult[];
    }>;
  };
}

export interface WardedClient<S extends WardedSchema<any, any>> extends TenantClient<S> {
  /** Scope all operations to a specific tenant/store ID with automatic schema sync. */
  readonly tenant: (tenantId: string) => TenantClient<S>;
  /** Underlying untyped OpenFGA 1.1 engine escape hatch. */
  readonly engine: WardedEngine;
  /** Store registry operations. */
  readonly stores: {
    readonly create: (name: string, id?: string) => Promise<StoreRecord>;
    readonly get: (storeId: string) => Promise<StoreRecord | undefined>;
    readonly list: (
      options?: ListStoresOptions,
    ) => Promise<{ readonly stores: readonly StoreRecord[]; readonly continuationToken?: string }>;
    readonly delete: (storeId: string) => Promise<boolean>;
  };
  /** Release underlying store resources (such as Postgres connection pools). */
  readonly dispose: () => Promise<void>;
}

const canonicalModelKey = (model: AuthModel): string => JSON.stringify(model);

function createTypedClient<S extends WardedSchema<any, any>>(
  engine: WardedEngine,
  schema: S,
  options?: { readonly tenant?: string },
): WardedClient<S> {
  const defaultTenant = options?.tenant ?? "default";
  const expectedModelKey = canonicalModelKey(schema.model);
  const syncedTenants = new Map<string, ModelRecord>();
  const inflightSyncs = new Map<string, Promise<ModelRecord>>();

  const ensureSynced = (tenantId: string): Promise<ModelRecord> => {
    const existing = syncedTenants.get(tenantId);
    if (existing) return Promise.resolve(existing);
    const inflight = inflightSyncs.get(tenantId);
    if (inflight) return inflight;

    const p = (async () => {
      const current = await engine.readAuthorizationModel(tenantId);
      if (current && canonicalModelKey(current.model) === expectedModelKey) {
        syncedTenants.set(tenantId, current);
        return current;
      }
      const written = await engine.writeAuthorizationModel(tenantId, schema.model);
      syncedTenants.set(tenantId, written);
      return written;
    })().finally(() => {
      inflightSyncs.delete(tenantId);
    });

    inflightSyncs.set(tenantId, p);
    return p;
  };

  const makeTenantClient = (tenantId: string): TenantClient<S> => {
    const sync = async (): Promise<ModelRecord> => {
      syncedTenants.delete(tenantId);
      return ensureSynced(tenantId);
    };

    const write: TenantClient<S>["write"] = async (req) => {
      if (req.modelId === undefined && !syncedTenants.has(tenantId)) await ensureSynced(tenantId);
      return engine.write({
        tenantId,
        ...(req.writes !== undefined ? { writes: req.writes as readonly TupleInput[] } : {}),
        ...(req.deletes !== undefined ? { deletes: req.deletes as readonly TupleInput[] } : {}),
        ...(req.modelId !== undefined ? { modelId: req.modelId } : {}),
        ...(req.validate !== undefined ? { validate: req.validate } : {}),
        ...(req.onDuplicate !== undefined ? { onDuplicate: req.onDuplicate } : {}),
        ...(req.onMissing !== undefined ? { onMissing: req.onMissing } : {}),
      });
    };

    const check: TenantClient<S>["check"] = async (user, target, opts) => {
      if (opts?.modelId === undefined && !syncedTenants.has(tenantId)) await ensureSynced(tenantId);
      return engine.check({
        tenantId,
        user: user as string | UserRef,
        object: target.object,
        relation: target.relation,
        ...(opts?.context !== undefined ? { context: opts.context } : {}),
        ...(opts?.contextualTuples !== undefined
          ? { contextualTuples: opts.contextualTuples as readonly TupleInput[] }
          : {}),
        ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
        ...(opts?.minConsistencyToken !== undefined
          ? { minConsistencyToken: opts.minConsistencyToken }
          : {}),
        ...(opts?.consistency !== undefined ? { consistency: opts.consistency } : {}),
        ...(opts?.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
        ...(opts?.signal !== undefined ? { signal: opts.signal } : {}),
      });
    };

    const assertFn: TenantClient<S>["assert"] = async (user, target, opts) => {
      if (opts?.modelId === undefined && !syncedTenants.has(tenantId)) await ensureSynced(tenantId);
      return engine.allowed({
        tenantId,
        user: user as string | UserRef,
        object: target.object,
        relation: target.relation,
        ...(opts?.context !== undefined ? { context: opts.context } : {}),
        ...(opts?.contextualTuples !== undefined
          ? { contextualTuples: opts.contextualTuples as readonly TupleInput[] }
          : {}),
        ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
        ...(opts?.minConsistencyToken !== undefined
          ? { minConsistencyToken: opts.minConsistencyToken }
          : {}),
        ...(opts?.consistency !== undefined ? { consistency: opts.consistency } : {}),
        ...(opts?.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
        ...(opts?.signal !== undefined ? { signal: opts.signal } : {}),
      });
    };

    return {
      tenantId,
      schema,
      entities: schema.entities,
      conditions: schema.conditions,
      sync,
      grant: (...tuples) => write({ writes: tuples.flat() as readonly SchemaWriteTuple<S>[] }),
      revoke: (...tuples) => write({ deletes: tuples.flat() as readonly SchemaRevokeTuple<S>[] }),
      write,
      read: (req) =>
        engine.read({
          tenantId,
          ...(req?.user !== undefined ? { user: req.user as string | UserRef } : {}),
          ...(req?.relation !== undefined ? { relation: req.relation } : {}),
          ...(req?.object !== undefined ? { object: req.object as string | ObjectRef } : {}),
          ...(req?.objectType !== undefined ? { objectType: req.objectType } : {}),
          ...(req?.consistency !== undefined ? { consistency: req.consistency } : {}),
          ...(req?.pageSize !== undefined ? { pageSize: req.pageSize } : {}),
          ...(req?.continuationToken !== undefined
            ? { continuationToken: req.continuationToken }
            : {}),
        }),
      readChanges: (opts) =>
        engine.readChanges({
          tenantId,
          ...(opts?.type !== undefined ? { type: opts.type } : {}),
          ...(opts?.startTime !== undefined ? { startTime: opts.startTime } : {}),
          ...(opts?.pageSize !== undefined ? { pageSize: opts.pageSize } : {}),
          ...(opts?.continuationToken !== undefined
            ? { continuationToken: opts.continuationToken }
            : {}),
        }),
      can: async (user, target, opts) => (await check(user, target, opts)).allowed,
      check,
      assert: assertFn,
      async batchCan(user, targets, opts) {
        if (opts?.modelId === undefined && !syncedTenants.has(tenantId)) await ensureSynced(tenantId);
        const entries = Object.entries(targets as Record<string, any>);
        const sharedContext = opts?.context;
        const sharedTuples = opts?.contextualTuples as readonly TupleInput[] | undefined;
        const checks: BatchCheckItem[] = new Array(entries.length);
        for (let i = 0; i < entries.length; i++) {
          const [key, entry] = entries[i]!;
          const isWrapped =
            entry && typeof entry === "object" && "target" in entry && entry.target !== undefined;
          const target: ObjectRelationTarget<string, string> = isWrapped ? entry.target : entry;
          const hasEntryContext = isWrapped && entry.context !== undefined;
          const mergedContext = hasEntryContext
            ? sharedContext !== undefined
              ? { ...sharedContext, ...entry.context }
              : entry.context
            : sharedContext;
          const hasEntryTuples = isWrapped && entry.contextualTuples !== undefined;
          const mergedTuples = hasEntryTuples
            ? sharedTuples !== undefined
              ? [...sharedTuples, ...(entry.contextualTuples as readonly TupleInput[])]
              : (entry.contextualTuples as readonly TupleInput[])
            : sharedTuples;
          checks[i] = {
            correlationId: key,
            user: user as string | UserRef,
            object: target.object,
            relation: target.relation,
            ...(mergedContext !== undefined ? { context: mergedContext } : {}),
            ...(mergedTuples !== undefined && mergedTuples.length > 0
              ? { contextualTuples: mergedTuples }
              : {}),
          };
        }

        const res = await engine.batchCheck({
          tenantId,
          checks,
          ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
          ...(opts?.minConsistencyToken !== undefined
            ? { minConsistencyToken: opts.minConsistencyToken }
            : {}),
          ...(opts?.consistency !== undefined ? { consistency: opts.consistency } : {}),
          ...(opts?.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
          ...(opts?.signal !== undefined ? { signal: opts.signal } : {}),
        });

        const out = Object.create(null) as Record<string, boolean>;
        for (let i = 0; i < entries.length; i++) {
          const key = entries[i]![0];
          const item = res.results[key];
          if (!item || "error" in item) {
            const err = item && "error" in item ? item.error : { code: 2000, message: `Missing result for '${key}'` };
            if (err.code === 2002) {
              throw new ResolutionTooComplexError({
                code: 2002,
                maxDepth: opts?.maxDepth ?? DEFAULT_MAX_DEPTH,
                message: err.message,
              });
            }
            const code =
              err.code === 2021 || err.code === 2022 || err.code === 2027 ? err.code : 2000;
            throw new WardedValidationError({ code, message: err.message });
          }
          out[key] = item.allowed;
        }
        return out as any;
      },

      async batchCheck(checks, opts) {
        if (opts?.modelId === undefined && !syncedTenants.has(tenantId)) await ensureSynced(tenantId);
        return engine.batchCheck({
          tenantId,
          checks: checks.map((item) => {
            const hasTarget = "target" in item && item.target !== undefined;
            const object = hasTarget ? item.target.object : (item as { object: string | ObjectRef }).object;
            const relation = hasTarget ? item.target.relation : (item as { relation: string }).relation;
            return {
              correlationId: item.correlationId,
              user: item.user as string | UserRef,
              object,
              relation,
              ...(item.context !== undefined ? { context: item.context } : {}),
              ...(item.contextualTuples !== undefined
                ? { contextualTuples: item.contextualTuples as readonly TupleInput[] }
                : {}),
            };
          }),
          ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
          ...(opts?.minConsistencyToken !== undefined
            ? { minConsistencyToken: opts.minConsistencyToken }
            : {}),
          ...(opts?.consistency !== undefined ? { consistency: opts.consistency } : {}),
          ...(opts?.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
          ...(opts?.signal !== undefined ? { signal: opts.signal } : {}),
        });
      },

      async expand(target, opts) {
        if (opts?.modelId === undefined && !syncedTenants.has(tenantId)) await ensureSynced(tenantId);
        return engine.expand({
          tenantId,
          object: target.object,
          relation: target.relation,
          ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
          ...(opts?.consistency !== undefined ? { consistency: opts.consistency } : {}),
          ...(opts?.contextualTuples !== undefined
            ? { contextualTuples: opts.contextualTuples as readonly TupleInput[] }
            : {}),
          ...(opts?.signal !== undefined ? { signal: opts.signal } : {}),
        });
      },

      async listObjects(user, target, opts) {
        if (opts?.modelId === undefined && !syncedTenants.has(tenantId)) await ensureSynced(tenantId);
        const typeName = "typeName" in target ? target.typeName : target.type;
        const res = await engine.listObjects({
          tenantId,
          user: user as string | UserRef,
          type: typeName,
          relation: target.relation,
          ...(opts?.context !== undefined ? { context: opts.context } : {}),
          ...(opts?.contextualTuples !== undefined
            ? { contextualTuples: opts.contextualTuples as readonly TupleInput[] }
            : {}),
          ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
          ...(opts?.consistency !== undefined ? { consistency: opts.consistency } : {}),
          ...(opts?.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
          ...(opts?.signal !== undefined ? { signal: opts.signal } : {}),
        });
        const len = res.objects.length;
        const ids: string[] = new Array(len);
        for (let i = 0; i < len; i++) ids[i] = res.objects[i]!.id;
        return {
          ids,
          objects: res.objects as readonly ObjectRef<any>[],
          consistencyToken: res.consistencyToken,
        };
      },

      streamObjects(user, target, opts) {
        return {
          async *[Symbol.asyncIterator]() {
            if (opts?.modelId === undefined && !syncedTenants.has(tenantId)) await ensureSynced(tenantId);
            const typeName = "typeName" in target ? target.typeName : target.type;
            const iterable = engine.streamListObjects({
              tenantId,
              user: user as string | UserRef,
              type: typeName,
              relation: target.relation,
              ...(opts?.context !== undefined ? { context: opts.context } : {}),
              ...(opts?.contextualTuples !== undefined
                ? { contextualTuples: opts.contextualTuples as readonly TupleInput[] }
                : {}),
              ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
              ...(opts?.consistency !== undefined ? { consistency: opts.consistency } : {}),
              ...(opts?.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
              ...(opts?.signal !== undefined ? { signal: opts.signal } : {}),
            });
            for await (const obj of iterable) {
              yield obj as ObjectRef<any>;
            }
          },
        };
      },

      async listUsers(target, filters, opts) {
        if (opts?.modelId === undefined && !syncedTenants.has(tenantId)) await ensureSynced(tenantId);
        const res = await engine.listUsers({
          tenantId,
          object: target.object,
          relation: target.relation,
          filters: filters.map(normalizeUserFilterInput),
          ...(opts?.context !== undefined ? { context: opts.context } : {}),
          ...(opts?.contextualTuples !== undefined
            ? { contextualTuples: opts.contextualTuples as readonly TupleInput[] }
            : {}),
          ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
          ...(opts?.consistency !== undefined ? { consistency: opts.consistency } : {}),
          ...(opts?.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
          ...(opts?.signal !== undefined ? { signal: opts.signal } : {}),
        });
        const ids: string[] = [];
        let wildcard = false;
        for (const u of res.users) {
          if (u.kind === "direct") ids.push(u.ref.id);
          else if (u.kind === "wildcard") wildcard = true;
        }
        return {
          ids,
          users: res.users as readonly any[],
          wildcard,
          consistencyToken: res.consistencyToken,
        };
      },

      assertions: {
        async write(assertions, opts) {
          if (opts?.modelId === undefined && !syncedTenants.has(tenantId)) await ensureSynced(tenantId);
          return engine.writeAssertions({
            tenantId,
            assertions,
            ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
          });
        },
        async read(opts) {
          if (opts?.modelId === undefined && !syncedTenants.has(tenantId)) await ensureSynced(tenantId);
          return engine.readAssertions({
            tenantId,
            ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
          });
        },
        async run(opts) {
          if (opts?.modelId === undefined && !syncedTenants.has(tenantId)) await ensureSynced(tenantId);
          return engine.runAssertions({
            tenantId,
            ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
            ...(opts?.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
          });
        },
      },
    };
  };

  const defaultClient = makeTenantClient(defaultTenant);
  const tenantCache = new Map<string, TenantClient<S>>([[defaultTenant, defaultClient]]);

  return {
    ...defaultClient,
    tenant(tenantId: string): TenantClient<S> {
      let client = tenantCache.get(tenantId);
      if (!client) {
        client = makeTenantClient(tenantId);
        tenantCache.set(tenantId, client);
      }
      return client;
    },
    engine,
    stores: {
      create: (name, id) => engine.createStore(name, id),
      get: (storeId) => engine.getStore(storeId),
      list: (opts) => engine.listStores(opts),
      async delete(storeId) {
        const deleted = await engine.deleteStore(storeId);
        syncedTenants.delete(storeId);
        tenantCache.delete(storeId);
        return deleted;
      },
    },
    dispose: () => engine.dispose(),
  };
}

/* -------------------------------------------------------------------------- */
/*  5. `Warded` namespace entrypoints (`Warded.make`, `Warded.engine`)        */
/* -------------------------------------------------------------------------- */

/**
 * Create a Warded authorization instance.
 *
 * - With `schema`: returns a fully type-checked `WardedClient<S>` with automatic per-tenant
 *   schema sync, callable `entities`/`conditions`, `tenant(id)` scoping, relation-scoped `context`,
 *   exact-key `batchCan`, and narrowed `listObjects` / `listUsers`.
 * - Without `schema`: returns an untyped OpenFGA 1.1 `WardedEngine` for dynamic DSL / JSON models.
 */
export function make<S extends WardedSchema<any, any>>(options: {
  readonly schema: S;
  readonly store?: WardedStore;
  readonly tenant?: string;
  readonly cacheMaxEntries?: number;
}): WardedClient<S>;
export function make(options?: {
  readonly schema?: undefined;
  readonly store?: WardedStore;
  readonly cacheMaxEntries?: number;
}): WardedEngine;
export function make(options?: {
  readonly schema?: WardedSchema<any, any> | undefined;
  readonly store?: WardedStore;
  readonly tenant?: string;
  readonly cacheMaxEntries?: number;
}): WardedClient<any> | WardedEngine {
  const eng = createEngine({
    ...(options?.store !== undefined ? { store: options.store } : {}),
    ...(options?.cacheMaxEntries !== undefined ? { cacheMaxEntries: options.cacheMaxEntries } : {}),
  });
  if (options?.schema) {
    return createTypedClient(eng, options.schema, {
      ...(options.tenant !== undefined ? { tenant: options.tenant } : {}),
    });
  }
  return eng;
}

export const engine = createEngine;
