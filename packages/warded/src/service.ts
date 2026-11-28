import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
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
  type ListStoresOptions,
  type PaginationOptions,
  type ReadChangesOptions,
  type TupleFilter,
} from "./store.ts";
import {
  formatObjectRef,
  formatUserRef,
  normalizeObjectRef,
  normalizeTuple,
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
    StoreError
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
    StoreError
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
    StoreError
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

const parseContextual = (
  inputs?: readonly TupleInput[],
): Effect.Effect<readonly Tuple[], WardedValidationError> =>
  Effect.try({
    try: () => {
      if (!inputs || inputs.length === 0) return [];
      return inputs.map((item) => {
        const tuple = normalizeTuple(item);
        if (!tuple) {
          throw new WardedValidationError({
            code: 2027,
            message: `Invalid contextual tuple: ${JSON.stringify(item)}`,
          });
        }
        return tuple;
      });
    },
    catch: (e) =>
      e instanceof WardedValidationError
        ? e
        : new WardedValidationError({ code: 2027, message: String(e) }),
  });

const parseWriteTuples = (
  inputs?: readonly TupleInput[],
): Effect.Effect<readonly Tuple[], WardedValidationError> =>
  Effect.try({
    try: () => {
      if (!inputs || inputs.length === 0) return [];
      return inputs.map((item) => {
        const tuple = normalizeTuple(item);
        if (!tuple) {
          throw new WardedValidationError({
            code: 2000,
            message: `Invalid tuple: ${JSON.stringify(item)}`,
          });
        }
        return tuple;
      });
    },
    catch: (e) =>
      e instanceof WardedValidationError
        ? e
        : new WardedValidationError({ code: 2000, message: String(e) }),
  });

const wrapEvalErrors = <A>(
  fn: () => A,
): Effect.Effect<A, WardedValidationError | ResolutionTooComplexError> =>
  Effect.try({
    try: fn,
    catch: (e) => {
      if (e instanceof WardedValidationError || e instanceof ResolutionTooComplexError) {
        return e;
      }
      return new WardedValidationError({ code: 2000, message: String(e) });
    },
  });

const hasRuntimeContext = (ctx?: Readonly<Record<string, unknown>>): boolean =>
  ctx !== undefined && Object.keys(ctx).length > 0;

export const makeWardedService = Effect.gen(function* () {
  const storeRegistry = yield* StoreRegistry;
  const tupleStore = yield* TupleStore;
  const modelStore = yield* ModelStore;
  const assertionsStore = yield* AssertionsStore;
  const cache = new CheckCache();
  // Authorization models are immutable by `(tenantId, modelId)`, safe to cache across requests.
  const immutableModelCache = new Map<string, ModelRecord>();
  const cacheModelRecord = (record: ModelRecord): void => {
    const key = `${record.tenantId}\0${record.id}`;
    if (immutableModelCache.size >= 2048 && !immutableModelCache.has(key)) {
      const oldest = immutableModelCache.keys().next().value;
      if (oldest !== undefined) immutableModelCache.delete(oldest);
    }
    immutableModelCache.set(key, record);
  };
  const invalidateTenantModels = (tenantId: string): void => {
    const prefix = `${tenantId}\0`;
    for (const k of immutableModelCache.keys()) {
      if (k.startsWith(prefix)) immutableModelCache.delete(k);
    }
  };

  const resolveModelById = (
    tenantId: string,
    modelId: string,
  ): Effect.Effect<ModelRecord, WardedValidationError | StoreError> => {
    const cached = immutableModelCache.get(`${tenantId}\0${modelId}`);
    if (cached) return Effect.succeed(cached);
    return Effect.flatMap(modelStore.getModel(tenantId, modelId), (record) => {
      if (!record) {
        return Effect.fail(
          new WardedValidationError({
            code: 2000,
            message: `Authorization model '${modelId}' not found for tenant '${tenantId}'`,
          }),
        );
      }
      cacheModelRecord(record);
      return Effect.succeed(record);
    });
  };

  const requireModelRecord = (tenantId: string, modelId?: string) => {
    if (modelId !== undefined) return resolveModelById(tenantId, modelId);
    return Effect.flatMap(modelStore.getModel(tenantId, undefined), (record) => {
      if (!record) {
        return Effect.fail(
          new WardedValidationError({
            code: 2000,
            message: `No authorization model registered for tenant '${tenantId}'`,
          }),
        );
      }
      cacheModelRecord(record);
      return Effect.succeed(record);
    });
  };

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
    // Zero-yield synchronous fast path for in-memory stores
    if (tupleStore.getSnapshotIndexSync && modelStore.getModelSync) {
      const getSnapSync = tupleStore.getSnapshotIndexSync;
      const getModelSync = modelStore.getModelSync;
      return Effect.suspend<
        CheckResponse,
        WardedValidationError | ResolutionTooComplexError | StoreError,
        never
      >(() => {
        if (!req.relation) {
          return Effect.fail(
            new WardedValidationError({
              code: 2000,
              message: `Invalid check request tuple (${String(req.user)}, ${req.relation}, ${String(req.object)})`,
            }),
          );
        }
        const modelRecord = getModelSync(req.tenantId, req.modelId);
        if (!modelRecord) {
          const uCheck = normalizeUserRef(req.user);
          const oCheck = normalizeObjectRef(req.object);
          if (!uCheck || !oCheck) {
            return Effect.fail(
              new WardedValidationError({
                code: 2000,
                message: `Invalid check request tuple (${String(req.user)}, ${req.relation}, ${String(req.object)})`,
              }),
            );
          }
          return Effect.fail(
            new WardedValidationError({
              code: 2000,
              message: req.modelId
                ? `Authorization model '${req.modelId}' not found for tenant '${req.tenantId}'`
                : `No authorization model registered for tenant '${req.tenantId}'`,
            }),
          );
        }

        const hasCtxTuples = req.contextualTuples !== undefined && req.contextualTuples.length > 0;
        const maxDepth = req.maxDepth ?? DEFAULT_MAX_DEPTH;
        const bypassCache = req.consistency === "HIGHER_CONSISTENCY";
        const canCache = !bypassCache && !hasCtxTuples && !hasRuntimeContext(req.context);
        const { index, version } = getSnapSync(req.tenantId);

        let userRaw = "";
        let objectRaw = "";
        if (canCache && typeof req.user === "string" && typeof req.object === "string") {
          userRaw = req.user;
          objectRaw = req.object;
          const hit = cache.lookupRaw(
            req.tenantId,
            modelRecord.id,
            userRaw,
            objectRaw,
            req.relation,
            maxDepth,
            version,
            req.minConsistencyToken ?? 0,
          );
          if (hit) {
            return Effect.succeed({
              allowed: hit.allowed,
              outcome: hit.outcome,
              consistencyToken: hit.version,
              cached: true,
            });
          }
        }

        const user = normalizeUserRef(req.user);
        const object = normalizeObjectRef(req.object);
        if (!user || !object) {
          return Effect.fail(
            new WardedValidationError({
              code: 2000,
              message: `Invalid check request tuple (${String(req.user)}, ${req.relation}, ${String(req.object)})`,
            }),
          );
        }

        if (canCache && (typeof req.user !== "string" || typeof req.object !== "string")) {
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
            req.minConsistencyToken ?? 0,
          );
          if (hit) {
            return Effect.succeed({
              allowed: hit.allowed,
              outcome: hit.outcome,
              consistencyToken: hit.version,
              cached: true,
            });
          }
        }

        let contextual: readonly Tuple[] = [];
        if (hasCtxTuples) {
          const parsed: Tuple[] = [];
          for (let i = 0; i < req.contextualTuples!.length; i++) {
            const item = req.contextualTuples![i]!;
            const tuple = normalizeTuple(item);
            if (!tuple) {
              return Effect.fail(
                new WardedValidationError({
                  code: 2027,
                  message: `Invalid contextual tuple: ${JSON.stringify(item)}`,
                }),
              );
            }
            parsed.push(tuple);
          }
          contextual = parsed;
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
          if (canCache) {
            cache.putRaw(userRaw, objectRaw, {
              tenantId: req.tenantId,
              modelId: modelRecord.id,
              user,
              object,
              relation: req.relation,
              maxDepth,
              version,
              outcome: res.outcome,
              allowed: res.allowed,
            });
          }
          return Effect.succeed({
            allowed: res.allowed,
            outcome: res.outcome,
            consistencyToken: version,
            cached: false,
          });
        } catch (e) {
          if (e instanceof WardedValidationError || e instanceof ResolutionTooComplexError) {
            return Effect.fail(e);
          }
          return Effect.fail(new WardedValidationError({ code: 2000, message: String(e) }));
        }
      });
    }

    return Effect.gen(function* () {
      const user = normalizeUserRef(req.user);
      const object = normalizeObjectRef(req.object);
      if (!user || !object || !req.relation) {
        return yield* Effect.fail(
          new WardedValidationError({
            code: 2000,
            message: `Invalid check request tuple (${String(req.user)}, ${req.relation}, ${String(req.object)})`,
          }),
        );
      }
      const hasCtxTuples = req.contextualTuples !== undefined && req.contextualTuples.length > 0;
      const contextual = hasCtxTuples ? yield* parseContextual(req.contextualTuples) : [];
      const maxDepth = req.maxDepth ?? DEFAULT_MAX_DEPTH;
      const bypassCache = req.consistency === "HIGHER_CONSISTENCY";
      const canCache = !bypassCache && contextual.length === 0 && !hasRuntimeContext(req.context);

      // Fast path when store exposes a live O(1) TupleIndex (async)
      if (tupleStore.getSnapshotIndex) {
        const modelRecord = yield* requireModelRecord(req.tenantId, req.modelId);
        const { index, version } = yield* tupleStore.getSnapshotIndex(req.tenantId);
        const userRaw = canCache
          ? typeof req.user === "string"
            ? req.user
            : formatUserRef(user)
          : "";
        const objectRaw = canCache
          ? typeof req.object === "string"
            ? req.object
            : formatObjectRef(object)
          : "";
        if (canCache) {
          const hit = cache.lookupRaw(
            req.tenantId,
            modelRecord.id,
            userRaw,
            objectRaw,
            req.relation,
            maxDepth,
            version,
            req.minConsistencyToken ?? 0,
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
        const res = yield* wrapEvalErrors(() =>
          checkStrictWithIndex(
            modelRecord.model,
            index,
            user,
            object,
            req.relation,
            contextual,
            maxDepth,
            req.context,
          ),
        );
        if (canCache) {
          cache.putRaw(userRaw, objectRaw, {
            tenantId: req.tenantId,
            modelId: modelRecord.id,
            user,
            object,
            relation: req.relation,
            maxDepth,
            version,
            outcome: res.outcome,
            allowed: res.allowed,
          });
        }
        return {
          allowed: res.allowed,
          outcome: res.outcome,
          consistencyToken: version,
          cached: false,
        };
      }

      // Single-roundtrip MVCC-atomic bootstrap path for SQL stores (e.g. @warded/pg)
      if (tupleStore.readCheckBootstrap) {
        const userRaw = canCache
          ? typeof req.user === "string"
            ? req.user
            : formatUserRef(user)
          : "";
        const objectRaw = canCache
          ? typeof req.object === "string"
            ? req.object
            : formatObjectRef(object)
          : "";

        if (canCache && cache.hasTenant(req.tenantId) && tupleStore.readVersionAndLatestModelId) {
          const meta = yield* tupleStore.readVersionAndLatestModelId(
            req.tenantId,
            req.modelId === undefined,
          );
          const effectiveModelId = req.modelId ?? meta.modelId;
          if (effectiveModelId !== undefined) {
            const hit = cache.lookupRaw(
              req.tenantId,
              effectiveModelId,
              userRaw,
              objectRaw,
              req.relation,
              maxDepth,
              meta.version,
              req.minConsistencyToken ?? 0,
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

        const boot = yield* tupleStore.readCheckBootstrap(
          req.tenantId,
          object,
          req.relation,
          req.modelId,
        );
        const effectiveModelId = req.modelId ?? boot.modelId;
        if (!effectiveModelId) {
          return yield* Effect.fail(
            new WardedValidationError({
              code: 2000,
              message: `No authorization model registered for tenant '${req.tenantId}'`,
            }),
          );
        }
        const modelRecord = yield* resolveModelById(req.tenantId, effectiveModelId);

        if (canCache) {
          const hit = cache.lookupRaw(
            req.tenantId,
            modelRecord.id,
            userRaw,
            objectRaw,
            req.relation,
            maxDepth,
            boot.version,
            req.minConsistencyToken ?? 0,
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

        const prefetched = new Map<string, readonly Tuple[]>();
        prefetched.set(`${object.typeName}:${object.id}#${req.relation}`, boot.tuples);

        let finalRes: { readonly allowed: boolean; readonly outcome: CheckOutcome };
        let finalVersion = boot.version;

        const indexed = yield* checkStrictEffect(
          modelRecord.model,
          (o, r) => tupleStore.readTuplesByObjectRelation(req.tenantId, o, r),
          user,
          object,
          req.relation,
          contextual,
          maxDepth,
          req.context,
          prefetched,
        );
        finalRes = indexed;

        if (indexed.fetchedBuckets > 1) {
          const versionAfter = yield* tupleStore.getVersion(req.tenantId);
          if (versionAfter !== boot.version) {
            const snapshot = yield* tupleStore.readTuples(req.tenantId);
            finalRes = yield* wrapEvalErrors(() =>
              checkStrict(
                modelRecord.model,
                snapshot.tuples,
                user,
                object,
                req.relation,
                contextual,
                maxDepth,
                req.context,
              ),
            );
            finalVersion = snapshot.version;
          }
        }

        if (canCache) {
          cache.putRaw(userRaw, objectRaw, {
            tenantId: req.tenantId,
            modelId: modelRecord.id,
            user,
            object,
            relation: req.relation,
            maxDepth,
            version: finalVersion,
            outcome: finalRes.outcome,
            allowed: finalRes.allowed,
          });
        }

        return {
          allowed: finalRes.allowed,
          outcome: finalRes.outcome,
          consistencyToken: finalVersion,
          cached: false,
        };
      }

      // Generic remote store path: fetch version ONCE and reuse across cache check & O14 traversal
      const modelRecord = yield* requireModelRecord(req.tenantId, req.modelId);
      const versionBefore = yield* tupleStore.getVersion(req.tenantId);
      if (canCache) {
        const hit = cache.lookup({
          tenantId: req.tenantId,
          modelId: modelRecord.id,
          user,
          object,
          relation: req.relation,
          maxDepth,
          currentVersion: versionBefore,
          ...(req.minConsistencyToken !== undefined
            ? { minToken: req.minConsistencyToken }
            : {}),
        });
        if (hit) {
          return {
            allowed: hit.allowed,
            outcome: hit.outcome,
            consistencyToken: hit.version,
            cached: true,
          };
        }
      }

      let finalRes: { readonly allowed: boolean; readonly outcome: CheckOutcome };
      let finalVersion = versionBefore;

      const indexed = yield* checkStrictEffect(
        modelRecord.model,
        (o, r) => tupleStore.readTuplesByObjectRelation(req.tenantId, o, r),
        user,
        object,
        req.relation,
        contextual,
        maxDepth,
        req.context,
      );
      finalRes = indexed;

      if (indexed.fetchedBuckets > 1) {
        const versionAfter = yield* tupleStore.getVersion(req.tenantId);
        if (versionAfter !== versionBefore) {
          const snapshot = yield* tupleStore.readTuples(req.tenantId);
          finalRes = yield* wrapEvalErrors(() =>
            checkStrict(
              modelRecord.model,
              snapshot.tuples,
              user,
              object,
              req.relation,
              contextual,
              maxDepth,
              req.context,
            ),
          );
          finalVersion = snapshot.version;
        }
      }

      if (canCache) {
        cache.put({
          tenantId: req.tenantId,
          modelId: modelRecord.id,
          user,
          object,
          relation: req.relation,
          maxDepth,
          version: finalVersion,
          outcome: finalRes.outcome,
          allowed: finalRes.allowed,
        });
      }

      return {
        allowed: finalRes.allowed,
        outcome: finalRes.outcome,
        consistencyToken: finalVersion,
        cached: false,
      };
    });
  };

  const service: WardedServiceShape = {
    createStore: (name, id) => storeRegistry.createStore(name, id),
    getStore: (storeId) => storeRegistry.getStore(storeId),
    listStores: (options) => storeRegistry.listStores(options),
    deleteStore: (storeId) =>
      Effect.gen(function* () {
        const existed = yield* storeRegistry.deleteStore(storeId);
        yield* tupleStore.purgeTenant(storeId);
        yield* modelStore.purgeTenant(storeId);
        yield* assertionsStore.purgeTenant(storeId);
        invalidateTenantModels(storeId);
        cache.invalidateTenant(storeId);
        return existed;
      }),

    writeAuthorizationModel,

    setModel: (tenantId, modelOrDsl) =>
      writeAuthorizationModel(tenantId, modelOrDsl).pipe(Effect.map((r) => r.model)),

    readAuthorizationModel: (tenantId, modelId) => modelStore.getModel(tenantId, modelId),

    readAuthorizationModels: (tenantId, pagination) => modelStore.listModels(tenantId, pagination),

    getModel: (tenantId, modelId) =>
      modelStore.getModel(tenantId, modelId).pipe(Effect.map((r) => r?.model)),

    write: (req) => {
      if (modelStore.getModelSync) {
        const getModelSync = modelStore.getModelSync;
        return Effect.suspend<
          { readonly consistencyToken: number },
          WardedValidationError | TupleConflictError | StoreError,
          never
        >(() => {
          const writes: Tuple[] = [];
          if (req.writes) {
            for (let i = 0; i < req.writes.length; i++) {
              const item = req.writes[i]!;
              const tuple = normalizeTuple(item);
              if (!tuple) {
                return Effect.fail(
                  new WardedValidationError({
                    code: 2000,
                    message: `Invalid tuple: ${JSON.stringify(item)}`,
                  }),
                );
              }
              writes.push(tuple);
            }
          }
          const deletes: Tuple[] = [];
          if (req.deletes) {
            for (let i = 0; i < req.deletes.length; i++) {
              const item = req.deletes[i]!;
              const tuple = normalizeTuple(item);
              if (!tuple) {
                return Effect.fail(
                  new WardedValidationError({
                    code: 2000,
                    message: `Invalid tuple: ${JSON.stringify(item)}`,
                  }),
                );
              }
              deletes.push(tuple);
            }
          }
          if (req.validate !== false && writes.length > 0) {
            const modelRecord = getModelSync(req.tenantId, req.modelId);
            if (modelRecord) {
              try {
                for (let i = 0; i < writes.length; i++) {
                  validateTupleAgainstModel(modelRecord.model, writes[i]!, 2000);
                }
              } catch (e) {
                return Effect.fail(
                  e instanceof WardedValidationError
                    ? e
                    : new WardedValidationError({ code: 2000, message: String(e) }),
                );
              }
            }
          }
          return Effect.map(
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
        });
      }

      return Effect.gen(function* () {
        const writes = req.writes && req.writes.length > 0 ? yield* parseWriteTuples(req.writes) : [];
        const deletes =
          req.deletes && req.deletes.length > 0 ? yield* parseWriteTuples(req.deletes) : [];

        if (req.validate !== false && writes.length > 0) {
          const modelRecord = yield* modelStore.getModel(req.tenantId, req.modelId);
          if (modelRecord) {
            yield* Effect.try({
              try: () => {
                for (let i = 0; i < writes.length; i++) {
                  validateTupleAgainstModel(modelRecord.model, writes[i]!, 2000);
                }
              },
              catch: (e) =>
                e instanceof WardedValidationError
                  ? e
                  : new WardedValidationError({ code: 2000, message: String(e) }),
            });
          }
        }

        const { version } = yield* tupleStore.mutate(req.tenantId, {
          writes,
          deletes,
          ...(req.onDuplicate !== undefined ? { onDuplicate: req.onDuplicate } : {}),
          ...(req.onMissing !== undefined ? { onMissing: req.onMissing } : {}),
        });
        cache.invalidateTenant(req.tenantId);
        return { consistencyToken: version };
      });
    },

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
        const modelRecord = yield* requireModelRecord(req.tenantId, req.modelId);
        const snap = tupleStore.getSnapshotIndex
          ? yield* tupleStore.getSnapshotIndex(req.tenantId)
          : yield* Effect.map(tupleStore.readTuples(req.tenantId), (s) => ({
              index: getOrBuildTupleIndex(s.tuples),
              version: s.version,
            }));
        const maxDepth = req.maxDepth ?? DEFAULT_MAX_DEPTH;
        const results: Record<string, BatchCheckSingleResult> = {};

        for (const item of req.checks) {
          const user = normalizeUserRef(item.user);
          const object = normalizeObjectRef(item.object);
          if (!user || !object || !item.relation) {
            results[item.correlationId] = {
              error: {
                code: 2000,
                message: `Invalid tuple (${String(item.user)}, ${item.relation}, ${String(item.object)})`,
              },
            };
            continue;
          }
          try {
            const contextual: Tuple[] = [];
            for (const ct of item.contextualTuples ?? []) {
              const norm = normalizeTuple(ct);
              if (!norm) {
                throw new WardedValidationError({
                  code: 2027,
                  message: `Invalid contextual tuple: ${JSON.stringify(ct)}`,
                });
              }
              contextual.push(norm);
            }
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
              results[item.correlationId] = { error: { code: 2000, message: String(err) } };
            }
          }
        }

        return { consistencyToken: snap.version, results };
      }),

    expand: (req) =>
      Effect.gen(function* () {
        const object = normalizeObjectRef(req.object);
        if (!object || !req.relation) {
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
                : new WardedValidationError({ code: 2000, message: String(e) }),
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
              : new WardedValidationError({ code: 2000, message: String(e) }),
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
          const snap = tupleStore.getSnapshotIndex
            ? yield* tupleStore.getSnapshotIndex(req.tenantId)
            : yield* Effect.map(tupleStore.readTuples(req.tenantId), (s) => ({
                index: getOrBuildTupleIndex(s.tuples),
                version: s.version,
              }));
          const ctxIndex = contextual.length > 0 ? getOrBuildTupleIndex(contextual) : undefined;
          const { evalCond, getLastError } = createConditionEvaluator(
            modelRecord.model,
            req.context,
          );
          const candidates = collectReverseReachableObjects(
            modelRecord.model,
            snap.index,
            ctxIndex,
            user,
            req.type,
            req.relation,
          );

          return Stream.fromIterable(candidates).pipe(
            Stream.mapEffect((obj) =>
              Effect.try({
                try: () => {
                  const outcome = evalCheckWithIndex(
                    modelRecord.model,
                    snap.index,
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
                },
                catch: (e) =>
                  e instanceof WardedValidationError || e instanceof ResolutionTooComplexError
                    ? e
                    : new WardedValidationError({ code: 2000, message: String(e) }),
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
