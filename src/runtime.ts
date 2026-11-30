import {
  createCore,
  modelNotFoundError,
  parseTupleInputs,
  suspend,
  validateWritesAgainstModel,
  type CoreStore,
  type Op,
} from "./core.ts";
import { parseDsl, validateModel } from "./dsl.ts";
import {
  ModelValidationError,
  ResolutionTooComplexError,
  UnauthorizedError,
  WardedValidationError,
} from "./errors.ts";
import { DEFAULT_MAX_DEPTH } from "./eval.ts";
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
  normalizeObjectRef,
  normalizeUserRef,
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
/*  2. Promise driver for the shared core                                     */
/* -------------------------------------------------------------------------- */

const run = async <A>(op: Op<A>): Promise<A> => {
  let step = op.next();
  while (!step.done) {
    let value: unknown;
    try {
      value = await step.value;
    } catch (error) {
      step = op.throw(error);
      continue;
    }
    step = op.next(value);
  }
  return step.value;
};

const toCoreStore = ({ tuples, models, fastPath }: WardedStore): CoreStore => {
  const { getSnapshotIndex, getSnapshotIndexSync } = tuples;
  const { readCheckBootstrap, readVersionAndLatestModelId, readTupleSets, withSnapshot } =
    fastPath ?? {};
  return {
    ...(getSnapshotIndexSync ? { getSnapshotIndexSync } : {}),
    ...(models.getModelSync ? { getModelSync: models.getModelSync } : {}),
    ...(getSnapshotIndex ? { getSnapshotIndex: (t) => suspend(getSnapshotIndex(t)) } : {}),
    getModel: (t, id) => suspend(models.getModel(t, id)),
    getVersion: (t) => suspend(tuples.getVersion(t)),
    readTuples: (t) => suspend(tuples.readTuples(t)),
    readBuckets: (t, buckets) =>
      suspend(
        Promise.all(buckets.map((b) => tuples.readTuplesByObjectRelation(t, b.object, b.relation))),
      ),
    ...(readCheckBootstrap
      ? { readCheckBootstrap: (t, o, r, id) => suspend(readCheckBootstrap(t, o, r, id)) }
      : {}),
    ...(readVersionAndLatestModelId
      ? { readVersionAndLatestModelId: (t, m) => suspend(readVersionAndLatestModelId(t, m)) }
      : {}),
    ...(readTupleSets && withSnapshot
      ? {
          bounded: {
            read: (t) => (reads, options) => suspend(readTupleSets(t, reads, options)),
            withSnapshot: (t, use) =>
              suspend(withSnapshot(t, (read) => run(use((reads) => suspend(read(reads)))))),
          },
        }
      : {}),
  };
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
  const fastPath = store.fastPath;
  const core = createCore(toCoreStore(store), options?.cacheMaxEntries);
  const { cache, checkSync } = core;

  const requireModelRecord = (tenantId: string, modelId?: string): Promise<ModelRecord> =>
    run(core.requireModelRecord(tenantId, modelId));

  const check = async (req: CheckRequest): Promise<CheckResponse> =>
    checkSync ? checkSync(req) : run(core.check(req));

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
    core.noteLatestModel(record);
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
          core.forgetTenant(storeId);
        }
        return existed;
      }
      const existing = await storeRegistry.getStore(storeId);
      if (!existing) return false;
      await tupleStore.purgeTenant(storeId);
      await modelStore.purgeTenant(storeId);
      await assertionsStore.purgeTenant(storeId);
      const deleted = await storeRegistry.deleteStore(storeId);
      core.forgetTenant(storeId);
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

      const { version, changed } = await tupleStore.mutate(req.tenantId, {
        writes,
        deletes,
        ...(req.onDuplicate !== undefined ? { onDuplicate: req.onDuplicate } : {}),
        ...(req.onMissing !== undefined ? { onMissing: req.onMissing } : {}),
      });
      if (changed !== false) cache.invalidateTenant(req.tenantId);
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

    batchCheck: (req) => run(core.batchCheck(req)),
    expand: (req) => run(core.expand(req)),
    listObjects: (req) => run(core.listObjects(req)),
    streamListObjects: (req) => ({
      async *[Symbol.asyncIterator]() {
        yield* await run(core.streamObjects(req));
      },
    }),
    listUsers: (req) => run(core.listUsers(req)),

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
