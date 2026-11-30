import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Stream from "effect/Stream";
import {
  createCore,
  modelNotFoundError,
  parseTupleInputs,
  suspend,
  toEvalError,
  validateWritesAgainstModel,
  type CoreStore,
  type Op,
} from "../core.ts";
import {
  ModelParseError,
  ModelValidationError,
  ResolutionTooComplexError,
  StoreError,
  TupleConflictError,
  UnauthorizedError,
  WardedValidationError,
} from "../errors.ts";
import { DEFAULT_MAX_DEPTH } from "../eval.ts";
import type {
  BatchCanEntry,
  BatchCanOptions,
  BatchCheckItem,
  BatchCheckOptions,
  BatchCheckRequest,
  BatchCheckResponse,
  CheckRequest,
  CheckResponse,
  ExpandRequest,
  ListObjectsRequest,
  ListUsersRequest,
  ReadAssertionsRequest,
  ReadChangesRequest,
  ReadRequest,
  RunAssertionsRequest,
  TypedBatchCheckItem,
  TypedCheckOptions,
  TypedExpandOptions,
  TypedListOptions,
  WriteAssertionsRequest,
  WriteRequest,
} from "../runtime.ts";
import {
  normalizeUserFilterInput,
  type EntityRelationHandle,
  type ObjectRelationTarget,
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
} from "../schema.ts";
import type {
  ListStoresOptions,
  PaginationOptions,
  ReadChangesOptions,
  TupleFilter,
  WardedStore,
} from "../store.ts";
import {
  describeRefInput,
  formatObjectRef,
  formatUserRef,
  normalizeObjectRef,
  normalizeUserRef,
  type AssertionInput,
  type AssertionResult,
  type AuthModel,
  type ConsistencyPreference,
  type ExpandTree,
  type ModelRecord,
  type ObjectRef,
  type StoreRecord,
  type Tuple,
  type TupleChange,
  type TupleInput,
  type UserRef,
} from "../types.ts";
import { parseDslEffect, validateModelEffect } from "./dsl.ts";
import {
  AssertionsStore,
  MemoryStoreLive,
  ModelStore,
  StoreFromBackend,
  StoreRegistry,
  TupleStore,
  WardedBackendFastPath,
  type ModelStoreShape,
  type TupleStoreShape,
  type WardedBackendFastPathShape,
} from "./store.ts";

/* -------------------------------------------------------------------------- */
/*  1. Typed Effect Client interfaces                                         */
/* -------------------------------------------------------------------------- */

export interface EffectTenantClient<S extends WardedSchema<any, any>> {
  readonly tenantId: string;
  readonly schema: S;
  readonly entities: S["entities"];
  readonly conditions: S["conditions"];

  readonly sync: () => Effect.Effect<ModelRecord, ModelParseError | ModelValidationError | StoreError>;

  readonly grant: (
    ...tuples: readonly (SchemaWriteTuple<S> | readonly SchemaWriteTuple<S>[])[]
  ) => Effect.Effect<
    { readonly consistencyToken: number },
    WardedValidationError | TupleConflictError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly revoke: (
    ...tuples: readonly (SchemaRevokeTuple<S> | readonly SchemaRevokeTuple<S>[])[]
  ) => Effect.Effect<
    { readonly consistencyToken: number },
    WardedValidationError | TupleConflictError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly write: (req: {
    readonly writes?: readonly SchemaWriteTuple<S>[];
    readonly deletes?: readonly SchemaRevokeTuple<S>[];
    readonly modelId?: string;
    readonly validate?: boolean;
    readonly onDuplicate?: "ignore" | "error";
    readonly onMissing?: "ignore" | "error";
  }) => Effect.Effect<
    { readonly consistencyToken: number },
    WardedValidationError | TupleConflictError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly read: (req?: {
    readonly user?: SchemaUserInput<S>;
    readonly relation?: string;
    readonly object?: TypedObjectInput<SchemaTypeName<S>>;
    readonly objectType?: SchemaTypeName<S>;
    readonly consistency?: ConsistencyPreference;
    readonly pageSize?: number;
    readonly continuationToken?: string;
  }) => Effect.Effect<
    { readonly tuples: readonly Tuple[]; readonly continuationToken?: string },
    WardedValidationError | StoreError
  >;

  readonly readChanges: (
    options?: ReadChangesOptions,
  ) => Effect.Effect<
    { readonly changes: readonly TupleChange[]; readonly continuationToken?: string },
    WardedValidationError | StoreError
  >;

  readonly can: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    user: SchemaUserInput<S>,
    target: ObjectRelationTarget<T, R>,
    options?: Omit<TypedCheckOptions<S, T, R>, "signal">,
  ) => Effect.Effect<
    boolean,
    WardedValidationError | ResolutionTooComplexError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly check: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    user: SchemaUserInput<S>,
    target: ObjectRelationTarget<T, R>,
    options?: Omit<TypedCheckOptions<S, T, R>, "signal">,
  ) => Effect.Effect<
    CheckResponse,
    WardedValidationError | ResolutionTooComplexError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly assert: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    user: SchemaUserInput<S>,
    target: ObjectRelationTarget<T, R>,
    options?: Omit<TypedCheckOptions<S, T, R>, "signal">,
  ) => Effect.Effect<
    CheckResponse,
    | UnauthorizedError
    | WardedValidationError
    | ResolutionTooComplexError
    | ModelParseError
    | ModelValidationError
    | StoreError
  >;

  readonly batchCan: <const TTargets extends Readonly<Record<string, BatchCanEntry<S>>>>(
    user: SchemaUserInput<S>,
    targets: TTargets,
    options?: Omit<BatchCanOptions<S>, "signal">,
  ) => Effect.Effect<
    { readonly [K in keyof TTargets]: boolean },
    WardedValidationError | ResolutionTooComplexError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly batchCheck: (
    checks: readonly TypedBatchCheckItem<S>[],
    options?: Omit<BatchCheckOptions, "signal">,
  ) => Effect.Effect<
    BatchCheckResponse,
    WardedValidationError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly expand: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    target: ObjectRelationTarget<T, R>,
    options?: Omit<TypedExpandOptions<S>, "signal">,
  ) => Effect.Effect<
    { readonly tree: ExpandTree; readonly consistencyToken: number },
    WardedValidationError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly listObjects: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    user: SchemaUserInput<S>,
    target: EntityRelationHandle<T, R> | { readonly type: T; readonly relation: R },
    options?: Omit<TypedListOptions<S, T, R>, "signal">,
  ) => Effect.Effect<
    {
      readonly ids: readonly string[];
      readonly objects: readonly ObjectRef<T>[];
      readonly consistencyToken: number;
    },
    WardedValidationError | ResolutionTooComplexError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly streamObjects: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    user: SchemaUserInput<S>,
    target: EntityRelationHandle<T, R> | { readonly type: T; readonly relation: R },
    options?: Omit<TypedListOptions<S, T, R>, "signal">,
  ) => Stream.Stream<
    ObjectRef<T>,
    WardedValidationError | ResolutionTooComplexError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly listUsers: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
    const TFilters extends readonly [SchemaUserFilterInput<S>, ...SchemaUserFilterInput<S>[]],
  >(
    target: ObjectRelationTarget<T, R>,
    filters: TFilters,
    options?: Omit<TypedListOptions<S, T, R>, "signal">,
  ) => Effect.Effect<
    {
      readonly ids: readonly string[];
      readonly users: readonly UserRefForFilter<TFilters[number]>[];
      readonly wildcard: boolean;
      readonly consistencyToken: number;
    },
    WardedValidationError | ResolutionTooComplexError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly assertions: {
    readonly write: (
      assertions: readonly AssertionInput[],
      options?: { readonly modelId?: string },
    ) => Effect.Effect<void, WardedValidationError | ModelParseError | ModelValidationError | StoreError>;
    readonly read: (options?: {
      readonly modelId?: string;
    }) => Effect.Effect<
      { readonly modelId: string; readonly assertions: readonly AssertionInput[] },
      WardedValidationError | ModelParseError | ModelValidationError | StoreError
    >;
    readonly run: (options?: {
      readonly modelId?: string;
      readonly maxDepth?: number;
    }) => Effect.Effect<
      {
        readonly modelId: string;
        readonly passed: boolean;
        readonly results: readonly AssertionResult[];
      },
      WardedValidationError | ModelParseError | ModelValidationError | StoreError
    >;
  };
}

export interface EffectWardedClient<S extends WardedSchema<any, any>> extends EffectTenantClient<S> {
  readonly tenant: (tenantId: string) => EffectTenantClient<S>;
  readonly raw: WardedServiceShape;
  readonly stores: {
    readonly create: (name: string, id?: string) => Effect.Effect<StoreRecord, StoreError>;
    readonly get: (storeId: string) => Effect.Effect<StoreRecord | undefined, StoreError>;
    readonly list: (
      options?: ListStoresOptions,
    ) => Effect.Effect<
      { readonly stores: readonly StoreRecord[]; readonly continuationToken?: string },
      WardedValidationError | StoreError
    >;
    readonly delete: (storeId: string) => Effect.Effect<boolean, StoreError>;
  };
}

/* -------------------------------------------------------------------------- */
/*  2. Untyped Effect `Warded` service shape                                  */
/* -------------------------------------------------------------------------- */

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
  readonly assert: (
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
  readonly forSchema: <S extends WardedSchema<any, any>>(
    schema: S,
    options?: { readonly tenant?: string },
  ) => EffectWardedClient<S>;
}

export class Warded extends Context.Service<Warded, WardedServiceShape>()("warded/Warded") {
  static readonly forSchema = <S extends WardedSchema<any, any>>(
    schema: S,
    options?: { readonly tenant?: string },
  ): Effect.Effect<EffectWardedClient<S>, never, Warded> =>
    Effect.map(Warded, (service) => service.forSchema(schema, options));
}

/* -------------------------------------------------------------------------- */
/*  3. Service & Typed Client implementations                                 */
/* -------------------------------------------------------------------------- */

const toServiceError = (
  e: unknown,
): WardedValidationError | ResolutionTooComplexError | StoreError => {
  const err = toEvalError(e);
  return err instanceof WardedValidationError || err instanceof ResolutionTooComplexError
    ? err
    : err instanceof StoreError
      ? err
      : new StoreError({ message: err.message, cause: err });
};

type ServiceEffect<A> = Effect.Effect<
  A,
  WardedValidationError | ResolutionTooComplexError | StoreError
>;

/** Effect driver for the shared core. */
const runOp = <A>(make: () => Op<A>): ServiceEffect<A> =>
  Effect.suspend(() => {
    const resume = (next: () => IteratorResult<unknown, A>): ServiceEffect<A> => {
      let step: IteratorResult<unknown, A>;
      try {
        step = next();
      } catch (e) {
        return Effect.fail(toServiceError(e));
      }
      if (step.done) return Effect.succeed(step.value);
      return Effect.matchEffect(step.value as Effect.Effect<unknown, unknown>, {
        onFailure: (error) => resume(() => op.throw(error)),
        onSuccess: (value) => resume(() => op.next(value)),
      });
    };
    let op: Op<A>;
    return resume(() => (op = make()).next());
  });

/** For operations that resolve no graph and so cannot exceed the depth limit. */
const noDepthError = <A>(
  eff: ServiceEffect<A>,
): Effect.Effect<A, WardedValidationError | StoreError> =>
  Effect.mapError(eff, (e) =>
    e instanceof ResolutionTooComplexError ? new StoreError({ message: e.message, cause: e }) : e,
  );

const trySync = <A>(fn: () => A): Effect.Effect<A, WardedValidationError | StoreError> =>
  noDepthError(Effect.try({ try: fn, catch: toServiceError }));

/** Effects are interrupted, not aborted, so a request signal is ignored here. */
const withoutSignal = <R extends { readonly signal?: AbortSignal }>(req: R): Omit<R, "signal"> => {
  if (req.signal === undefined) return req;
  const { signal: _signal, ...rest } = req;
  return rest;
};

const toCoreStore = (
  tuples: TupleStoreShape,
  models: ModelStoreShape,
  fastPath: WardedBackendFastPathShape | undefined,
): CoreStore => {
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
        Effect.forEach(
          buckets,
          (b) => tuples.readTuplesByObjectRelation(t, b.object, b.relation),
          { concurrency: "unbounded" },
        ),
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
              suspend(withSnapshot(t, (read) => runOp(() => use((reads) => suspend(read(reads)))))),
          },
        }
      : {}),
  };
};

function createEffectTypedClient<S extends WardedSchema<any, any>>(
  service: WardedServiceShape,
  schema: S,
  options?: { readonly tenant?: string },
): EffectWardedClient<S> {
  const defaultTenant = options?.tenant ?? "default";
  const expectedModelKey = JSON.stringify(schema.model);
  const syncedTenants = new Map<string, ModelRecord>();

  const ensureSynced = (
    tenantId: string,
  ): Effect.Effect<ModelRecord, ModelParseError | ModelValidationError | StoreError> =>
    Effect.suspend(() => {
      const cached = syncedTenants.get(tenantId);
      if (cached) return Effect.succeed(cached);
      return Effect.gen(function* () {
        const current = yield* service.readAuthorizationModel(tenantId);
        if (current && JSON.stringify(current.model) === expectedModelKey) {
          syncedTenants.set(tenantId, current);
          return current;
        }
        const written = yield* service.writeAuthorizationModel(tenantId, schema.model);
        syncedTenants.set(tenantId, written);
        return written;
      });
    });

  const makeTenant = (tenantId: string): EffectTenantClient<S> => {
    const sync = () =>
      Effect.suspend(() => {
        syncedTenants.delete(tenantId);
        return ensureSynced(tenantId);
      });

    const write: EffectTenantClient<S>["write"] = (req) =>
      Effect.gen(function* () {
        if (req.modelId === undefined) yield* ensureSynced(tenantId);
        return yield* service.write({
          tenantId,
          ...(req.writes !== undefined ? { writes: req.writes as readonly TupleInput[] } : {}),
          ...(req.deletes !== undefined ? { deletes: req.deletes as readonly TupleInput[] } : {}),
          ...(req.modelId !== undefined ? { modelId: req.modelId } : {}),
          ...(req.validate !== undefined ? { validate: req.validate } : {}),
          ...(req.onDuplicate !== undefined ? { onDuplicate: req.onDuplicate } : {}),
          ...(req.onMissing !== undefined ? { onMissing: req.onMissing } : {}),
        });
      });

    const check: EffectTenantClient<S>["check"] = (user, target, opts) =>
      Effect.gen(function* () {
        if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
        return yield* service.check({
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
        });
      });

    const assertFn: EffectTenantClient<S>["assert"] = (user, target, opts) =>
      Effect.gen(function* () {
        if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
        return yield* service.allowed({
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
        });
      });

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
        service.read({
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
        service.readChanges({
          tenantId,
          ...(opts?.type !== undefined ? { type: opts.type } : {}),
          ...(opts?.startTime !== undefined ? { startTime: opts.startTime } : {}),
          ...(opts?.pageSize !== undefined ? { pageSize: opts.pageSize } : {}),
          ...(opts?.continuationToken !== undefined
            ? { continuationToken: opts.continuationToken }
            : {}),
        }),
      can: (user, target, opts) => Effect.map(check(user, target, opts), (r) => r.allowed),
      check,
      assert: assertFn,
      batchCan: (user, targets, opts) =>
        Effect.gen(function* () {
          if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
          const entries = Object.entries(targets as Record<string, any>);
          const checks: BatchCheckItem[] = entries.map(([key, entry]) => {
            const isWrapped =
              entry && typeof entry === "object" && "target" in entry && entry.target !== undefined;
            const target: ObjectRelationTarget<string, string> = isWrapped ? entry.target : entry;
            const mergedContext =
              opts?.context !== undefined || (isWrapped && entry.context !== undefined)
                ? { ...(opts?.context ?? {}), ...(isWrapped ? entry.context : {}) }
                : undefined;
            const mergedTuples =
              opts?.contextualTuples !== undefined || (isWrapped && entry.contextualTuples !== undefined)
                ? [
                    ...((opts?.contextualTuples as readonly TupleInput[] | undefined) ?? []),
                    ...((isWrapped
                      ? (entry.contextualTuples as readonly TupleInput[] | undefined)
                      : undefined) ?? []),
                  ]
                : undefined;
            return {
              correlationId: key,
              user: user as string | UserRef,
              object: target.object,
              relation: target.relation,
              ...(mergedContext !== undefined ? { context: mergedContext } : {}),
              ...(mergedTuples !== undefined && mergedTuples.length > 0
                ? { contextualTuples: mergedTuples }
                : {}),
            };
          });
          const res = yield* service.batchCheck({
            tenantId,
            checks,
            ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
            ...(opts?.minConsistencyToken !== undefined
              ? { minConsistencyToken: opts.minConsistencyToken }
              : {}),
            ...(opts?.consistency !== undefined ? { consistency: opts.consistency } : {}),
            ...(opts?.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
          });
          const out = Object.create(null) as Record<string, boolean>;
          for (const [key] of entries) {
            const item = res.results[key];
            if (!item || "error" in item) {
              const err =
                item && "error" in item
                  ? item.error
                  : { code: 2000, message: `Missing result for '${key}'` };
              if (err.code === 2002) {
                return yield* Effect.fail(
                  new ResolutionTooComplexError({
                    code: 2002,
                    maxDepth: opts?.maxDepth ?? DEFAULT_MAX_DEPTH,
                    message: err.message,
                  }),
                );
              }
              const code =
                err.code === 2021 || err.code === 2022 || err.code === 2027 ? err.code : 2000;
              return yield* Effect.fail(
                new WardedValidationError({ code, message: err.message }),
              );
            }
            out[key] = item.allowed;
          }
          return out as any;
        }),

      batchCheck: (checks, opts) =>
        Effect.gen(function* () {
          if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
          return yield* service.batchCheck({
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
          });
        }),

      expand: (target, opts) =>
        Effect.gen(function* () {
          if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
          return yield* service.expand({
            tenantId,
            object: target.object,
            relation: target.relation,
            ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
            ...(opts?.consistency !== undefined ? { consistency: opts.consistency } : {}),
            ...(opts?.contextualTuples !== undefined
              ? { contextualTuples: opts.contextualTuples as readonly TupleInput[] }
              : {}),
          });
        }),

      listObjects: (user, target, opts) =>
        Effect.gen(function* () {
          if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
          const typeName = "typeName" in target ? target.typeName : target.type;
          const res = yield* service.listObjects({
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
          });
          return {
            ids: res.objects.map((o) => o.id),
            objects: res.objects as readonly ObjectRef<any>[],
            consistencyToken: res.consistencyToken,
          };
        }),

      streamObjects: (user, target, opts) =>
        Stream.unwrap(
          Effect.gen(function* () {
            if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
            const typeName = "typeName" in target ? target.typeName : target.type;
            return service.streamListObjects({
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
            }) as Stream.Stream<ObjectRef<any>, any>;
          }),
        ),

      listUsers: (target, filters, opts) =>
        Effect.gen(function* () {
          if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
          const res = yield* service.listUsers({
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
        }),

      assertions: {
        write: (assertions, opts) =>
          Effect.gen(function* () {
            if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
            return yield* service.writeAssertions({
              tenantId,
              assertions,
              ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
            });
          }),
        read: (opts) =>
          Effect.gen(function* () {
            if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
            return yield* service.readAssertions({
              tenantId,
              ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
            });
          }),
        run: (opts) =>
          Effect.gen(function* () {
            if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
            return yield* service.runAssertions({
              tenantId,
              ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
              ...(opts?.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
            });
          }),
      },
    };
  };

  const defaultClient = makeTenant(defaultTenant);
  const tenantCache = new Map<string, EffectTenantClient<S>>([[defaultTenant, defaultClient]]);

  return {
    ...defaultClient,
    tenant(tenantId: string) {
      let c = tenantCache.get(tenantId);
      if (!c) {
        c = makeTenant(tenantId);
        tenantCache.set(tenantId, c);
      }
      return c;
    },
    raw: service,
    stores: {
      create: (name, id) => service.createStore(name, id),
      get: (storeId) => service.getStore(storeId),
      list: (opts) => service.listStores(opts),
      delete: (storeId) =>
        service.deleteStore(storeId).pipe(
          Effect.tap(() =>
            Effect.sync(() => {
              syncedTenants.delete(storeId);
              tenantCache.delete(storeId);
            }),
          ),
        ),
    },
  };
}

export const makeWardedService = Effect.gen(function* () {
  const storeRegistry = yield* StoreRegistry;
  const tupleStore = yield* TupleStore;
  const modelStore = yield* ModelStore;
  const assertionsStore = yield* AssertionsStore;
  const fastPath = Option.getOrUndefined(yield* Effect.serviceOption(WardedBackendFastPath));

  const core = createCore(toCoreStore(tupleStore, modelStore, fastPath));
  const { cache, checkSync } = core;

  const requireModelRecord = (
    tenantId: string,
    modelId?: string,
  ): Effect.Effect<ModelRecord, WardedValidationError | StoreError> =>
    noDepthError(runOp(() => core.requireModelRecord(tenantId, modelId)));

  const writeAuthorizationModel: WardedServiceShape["writeAuthorizationModel"] = (
    tenantId,
    modelOrDsl,
  ) =>
    Effect.gen(function* () {
      const dsl = typeof modelOrDsl === "string" ? modelOrDsl : undefined;
      const parsed = typeof modelOrDsl === "string" ? yield* parseDslEffect(modelOrDsl) : modelOrDsl;
      const validated = yield* validateModelEffect(parsed);
      const record = yield* modelStore.writeModel(tenantId, validated, dsl);
      core.noteLatestModel(record);
      cache.invalidateTenant(tenantId);
      return record;
    });

  const check: WardedServiceShape["check"] = (req) =>
    checkSync
      ? Effect.try({ try: () => checkSync(withoutSignal(req)), catch: toServiceError })
      : runOp(() => core.check(withoutSignal(req)));

  const allowed: WardedServiceShape["allowed"] = (req) =>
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
    });

  const service: WardedServiceShape = {
    createStore: (name, id) => storeRegistry.createStore(name, id),
    getStore: (storeId) => storeRegistry.getStore(storeId),
    listStores: (options) => storeRegistry.listStores(options),
    deleteStore: (storeId) =>
      Effect.gen(function* () {
        if (fastPath?.deleteStoreAtomic) {
          const existed = yield* fastPath.deleteStoreAtomic(storeId);
          if (existed) {
            core.forgetTenant(storeId);
          }
          return existed;
        }
        const existing = yield* storeRegistry.getStore(storeId);
        if (!existing) return false;
        yield* tupleStore.purgeTenant(storeId);
        yield* modelStore.purgeTenant(storeId);
        yield* assertionsStore.purgeTenant(storeId);
        const deleted = yield* storeRegistry.deleteStore(storeId);
        core.forgetTenant(storeId);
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
      Effect.gen(function* () {
        const writes = yield* trySync(() => parseTupleInputs(req.writes, 2000, "tuple"));
        const deletes = yield* trySync(() => parseTupleInputs(req.deletes, 2000, "tuple"));

        if (req.validate !== false && writes.length > 0) {
          const modelRecord = modelStore.getModelSync
            ? modelStore.getModelSync(req.tenantId, req.modelId)
            : yield* requireModelRecord(req.tenantId, req.modelId);
          if (!modelRecord) return yield* Effect.fail(modelNotFoundError(req.tenantId, req.modelId));
          yield* trySync(() => validateWritesAgainstModel(modelRecord.model, writes));
        }

        const { version, changed } = yield* tupleStore.mutate(req.tenantId, {
          writes,
          deletes,
          ...(req.onDuplicate !== undefined ? { onDuplicate: req.onDuplicate } : {}),
          ...(req.onMissing !== undefined ? { onMissing: req.onMissing } : {}),
        });
        if (changed !== false) cache.invalidateTenant(req.tenantId);
        return { consistencyToken: version };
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
                message: `Invalid user filter ${describeRefInput(req.user)}`,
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
                message: `Invalid object filter ${describeRefInput(req.object)}`,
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
    allowed,
    assert: allowed,

    batchCheck: (req) => noDepthError(runOp(() => core.batchCheck(withoutSignal(req)))),
    expand: (req) => noDepthError(runOp(() => core.expand(withoutSignal(req)))),
    listObjects: (req) => runOp(() => core.listObjects(withoutSignal(req))),
    streamListObjects: (req) =>
      Stream.unwrap(
        Effect.map(
          runOp(() => core.streamObjects(withoutSignal(req))),
          (objects) =>
            Stream.suspend(() => {
              const it = objects[Symbol.iterator]();
              return Stream.unfold(undefined, () =>
                Effect.try({
                  try: () => {
                    const next = it.next();
                    return next.done ? undefined : ([next.value, undefined] as const);
                  },
                  catch: toServiceError,
                }),
              );
            }),
        ),
      ),
    listUsers: (req) => runOp(() => core.listUsers(withoutSignal(req))),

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

    forSchema: (schema, opts) => createEffectTypedClient(service, schema, opts),
  };

  return service;
});

export const WardedLive: Layer.Layer<
  Warded,
  never,
  StoreRegistry | TupleStore | ModelStore | AssertionsStore
> = Layer.effect(Warded, makeWardedService);

export const WardedMemoryLive: Layer.Layer<Warded> = WardedLive.pipe(
  Layer.provide(MemoryStoreLive),
);

export const WardedFromStore = (store: WardedStore): Layer.Layer<Warded> =>
  WardedLive.pipe(Layer.provide(StoreFromBackend(store)));
