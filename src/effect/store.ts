import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import { StoreError, TupleConflictError, WardedValidationError } from "../errors.ts";
import type { ReadonlyTupleIndex } from "../eval.ts";
import {
  makeMemoryAssertionsStore,
  makeMemoryModelStore,
  makeMemoryStoreRegistry,
  makeMemoryTupleStore,
  parseStrictOffsetToken,
  parseStrictPageSize,
  parseStrictStartTime,
  type BackendFastPath,
  type CheckBootstrapResult,
  type ListStoresOptions,
  type PaginationOptions,
  type ReadChangesOptions,
  type TenantSnapshot,
  type TupleFilter,
  type TupleMutationBatch,
  type TupleMutationResult,
  type TupleRead,
  type TupleReadResult,
  type WardedStore,
} from "../store.ts";
import type {
  AssertionInput,
  AuthModel,
  ModelRecord,
  ObjectRef,
  StoreRecord,
  Tuple,
  TupleChange,
} from "../types.ts";

export const parseStrictOffsetTokenEffect = (
  token?: string,
): Effect.Effect<number, WardedValidationError> =>
  Effect.try({
    try: () => parseStrictOffsetToken(token),
    catch: (e) =>
      e instanceof WardedValidationError
        ? e
        : new WardedValidationError({ code: 2000, message: String(e) }),
  });

export const parseStrictPageSizeEffect = (
  pageSize?: number,
): Effect.Effect<number, WardedValidationError> =>
  Effect.try({
    try: () => parseStrictPageSize(pageSize),
    catch: (e) =>
      e instanceof WardedValidationError
        ? e
        : new WardedValidationError({ code: 2000, message: String(e) }),
  });

export const parseStrictStartTimeEffect = (
  startTime?: string,
): Effect.Effect<Date | undefined, WardedValidationError> =>
  Effect.try({
    try: () => parseStrictStartTime(startTime),
    catch: (e) =>
      e instanceof WardedValidationError
        ? e
        : new WardedValidationError({ code: 2000, message: String(e) }),
  });

export interface StoreRegistryShape {
  readonly createStore: (name: string, id?: string) => Effect.Effect<StoreRecord, StoreError>;
  readonly getStore: (storeId: string) => Effect.Effect<StoreRecord | undefined, StoreError>;
  readonly listStores: (
    options?: ListStoresOptions,
  ) => Effect.Effect<
    { readonly stores: readonly StoreRecord[]; readonly continuationToken?: string },
    WardedValidationError | StoreError
  >;
  readonly deleteStore: (storeId: string) => Effect.Effect<boolean, StoreError>;
}

export class StoreRegistry extends Context.Service<StoreRegistry, StoreRegistryShape>()(
  "warded/StoreRegistry",
) {}

export interface WardedBackendFastPathShape {
  readonly readCheckBootstrap?: (
    tenantId: string,
    object: ObjectRef,
    relation: string,
    modelId?: string,
  ) => Effect.Effect<CheckBootstrapResult, StoreError>;
  readonly readVersionAndLatestModelId?: (
    tenantId: string,
    includeModelId: boolean,
  ) => Effect.Effect<{ readonly version: number; readonly modelId?: string }, StoreError>;
  /** See `BackendFastPath.readTupleSets`. */
  readonly readTupleSets?: (
    tenantId: string,
    reads: readonly TupleRead[],
    options?: { readonly includeModelId?: boolean },
  ) => Effect.Effect<TupleReadResult, StoreError>;
  /** See `BackendFastPath.withSnapshot`. */
  readonly withSnapshot?: <A, E>(
    tenantId: string,
    use: (
      read: (reads: readonly TupleRead[]) => Effect.Effect<TupleReadResult, StoreError>,
    ) => Effect.Effect<A, E>,
  ) => Effect.Effect<A, E | StoreError>;
  readonly deleteStoreAtomic?: (storeId: string) => Effect.Effect<boolean, StoreError>;
}

export class WardedBackendFastPath extends Context.Service<
  WardedBackendFastPath,
  WardedBackendFastPathShape
>()("warded/BackendFastPath") {}

export interface TupleStoreShape {
  readonly readTuples: (tenantId: string) => Effect.Effect<TenantSnapshot, StoreError>;
  readonly getSnapshotIndex?: (
    tenantId: string,
  ) => Effect.Effect<{ readonly index: ReadonlyTupleIndex; readonly version: number }, StoreError>;
  readonly getSnapshotIndexSync?: (
    tenantId: string,
  ) => { readonly index: ReadonlyTupleIndex; readonly version: number };
  readonly readTuplesByObjectRelation: (
    tenantId: string,
    object: ObjectRef,
    relation: string,
  ) => Effect.Effect<readonly Tuple[], StoreError>;
  readonly readTuplesFiltered: (
    tenantId: string,
    filter?: TupleFilter,
    pagination?: PaginationOptions,
  ) => Effect.Effect<
    { readonly tuples: readonly Tuple[]; readonly continuationToken?: string },
    WardedValidationError | StoreError
  >;
  readonly readChanges: (
    tenantId: string,
    options?: ReadChangesOptions,
  ) => Effect.Effect<
    { readonly changes: readonly TupleChange[]; readonly continuationToken?: string },
    WardedValidationError | StoreError
  >;
  readonly getVersion: (tenantId: string) => Effect.Effect<number, StoreError>;
  readonly mutate: (
    tenantId: string,
    batch: TupleMutationBatch,
  ) => Effect.Effect<TupleMutationResult, StoreError | TupleConflictError>;
  readonly purgeTenant: (tenantId: string) => Effect.Effect<void, StoreError>;
}

export class TupleStore extends Context.Service<TupleStore, TupleStoreShape>()(
  "warded/TupleStore",
) {}

export interface ModelStoreShape {
  readonly writeModel: (
    tenantId: string,
    model: AuthModel,
    dsl?: string,
  ) => Effect.Effect<ModelRecord, StoreError>;
  readonly getModel: (
    tenantId: string,
    modelId?: string,
  ) => Effect.Effect<ModelRecord | undefined, StoreError>;
  readonly getModelSync?: (tenantId: string, modelId?: string) => ModelRecord | undefined;
  readonly listModels: (
    tenantId: string,
    pagination?: PaginationOptions,
  ) => Effect.Effect<
    { readonly models: readonly ModelRecord[]; readonly continuationToken?: string },
    WardedValidationError | StoreError
  >;
  readonly purgeTenant: (tenantId: string) => Effect.Effect<void, StoreError>;
}

export class ModelStore extends Context.Service<ModelStore, ModelStoreShape>()(
  "warded/ModelStore",
) {}

export interface AssertionsStoreShape {
  readonly writeAssertions: (
    tenantId: string,
    modelId: string,
    assertions: readonly AssertionInput[],
  ) => Effect.Effect<void, StoreError>;
  readonly readAssertions: (
    tenantId: string,
    modelId: string,
  ) => Effect.Effect<readonly AssertionInput[], StoreError>;
  readonly purgeTenant: (tenantId: string) => Effect.Effect<void, StoreError>;
}

export class AssertionsStore extends Context.Service<AssertionsStore, AssertionsStoreShape>()(
  "warded/AssertionsStore",
) {}

const mapStoreError = (err: unknown): StoreError =>
  err instanceof StoreError
    ? err
    : new StoreError({ message: err instanceof Error ? err.message : String(err), cause: err });

const mapValidationOrStoreError = (err: unknown): WardedValidationError | StoreError =>
  err instanceof WardedValidationError ? err : mapStoreError(err);

const mapConflictOrStoreError = (err: unknown): TupleConflictError | StoreError =>
  err instanceof TupleConflictError ? err : mapStoreError(err);

/** The caller's own failure crosses the Promise store as an `Exit`, so its type survives. */
const liftSnapshot =
  (
    withSnapshot: NonNullable<BackendFastPath["withSnapshot"]>,
  ): NonNullable<WardedBackendFastPathShape["withSnapshot"]> =>
  (tenantId, use) =>
    Effect.flatMap(
      Effect.tryPromise({
        try: (signal) =>
          withSnapshot(tenantId, (read) =>
            Effect.runPromiseExit(
              use((reads) => Effect.tryPromise({ try: () => read(reads), catch: mapStoreError })),
              { signal },
            ),
          ),
        catch: mapStoreError,
      }),
      (exit) => exit,
    );

/**
 * Lift any Promise `WardedStore` (such as `Store.memory()` or `PgStore.make(...)`)
 * into native Effect v4 service shapes.
 */
export function liftWardedStore(store: WardedStore): {
  readonly storeRegistry: StoreRegistryShape;
  readonly tupleStore: TupleStoreShape;
  readonly modelStore: ModelStoreShape;
  readonly assertionsStore: AssertionsStoreShape;
  readonly fastPath?: WardedBackendFastPathShape;
} {
  const storeRegistry: StoreRegistryShape = {
    createStore: (name, id) =>
      Effect.tryPromise({ try: () => store.stores.createStore(name, id), catch: mapStoreError }),
    getStore: (storeId) =>
      Effect.tryPromise({ try: () => store.stores.getStore(storeId), catch: mapStoreError }),
    listStores: (options) =>
      Effect.tryPromise({
        try: () => store.stores.listStores(options),
        catch: mapValidationOrStoreError,
      }),
    deleteStore: (storeId) =>
      Effect.tryPromise({ try: () => store.stores.deleteStore(storeId), catch: mapStoreError }),
  };

  const tupleStore: TupleStoreShape = {
    readTuples: (tenantId) =>
      Effect.tryPromise({ try: () => store.tuples.readTuples(tenantId), catch: mapStoreError }),
    ...(store.tuples.getSnapshotIndex
      ? {
          getSnapshotIndex: (tenantId: string) =>
            Effect.tryPromise({
              try: () => store.tuples.getSnapshotIndex!(tenantId),
              catch: mapStoreError,
            }),
        }
      : {}),
    ...(store.tuples.getSnapshotIndexSync
      ? { getSnapshotIndexSync: store.tuples.getSnapshotIndexSync }
      : {}),
    readTuplesByObjectRelation: (tenantId, object, relation) =>
      Effect.tryPromise({
        try: () => store.tuples.readTuplesByObjectRelation(tenantId, object, relation),
        catch: mapStoreError,
      }),
    readTuplesFiltered: (tenantId, filter, pagination) =>
      Effect.tryPromise({
        try: () => store.tuples.readTuplesFiltered(tenantId, filter, pagination),
        catch: mapValidationOrStoreError,
      }),
    readChanges: (tenantId, options) =>
      Effect.tryPromise({
        try: () => store.tuples.readChanges(tenantId, options),
        catch: mapValidationOrStoreError,
      }),
    getVersion: (tenantId) =>
      Effect.tryPromise({ try: () => store.tuples.getVersion(tenantId), catch: mapStoreError }),
    mutate: (tenantId, batch) =>
      Effect.tryPromise({
        try: () => store.tuples.mutate(tenantId, batch),
        catch: mapConflictOrStoreError,
      }),
    purgeTenant: (tenantId) =>
      Effect.tryPromise({ try: () => store.tuples.purgeTenant(tenantId), catch: mapStoreError }),
  };

  const modelStore: ModelStoreShape = {
    writeModel: (tenantId, model, dsl) =>
      Effect.tryPromise({
        try: () => store.models.writeModel(tenantId, model, dsl),
        catch: mapStoreError,
      }),
    getModel: (tenantId, modelId) =>
      Effect.tryPromise({
        try: () => store.models.getModel(tenantId, modelId),
        catch: mapStoreError,
      }),
    ...(store.models.getModelSync ? { getModelSync: store.models.getModelSync } : {}),
    listModels: (tenantId, pagination) =>
      Effect.tryPromise({
        try: () => store.models.listModels(tenantId, pagination),
        catch: mapValidationOrStoreError,
      }),
    purgeTenant: (tenantId) =>
      Effect.tryPromise({ try: () => store.models.purgeTenant(tenantId), catch: mapStoreError }),
  };

  const assertionsStore: AssertionsStoreShape = {
    writeAssertions: (tenantId, modelId, assertions) =>
      Effect.tryPromise({
        try: () => store.assertions.writeAssertions(tenantId, modelId, assertions),
        catch: mapStoreError,
      }),
    readAssertions: (tenantId, modelId) =>
      Effect.tryPromise({
        try: () => store.assertions.readAssertions(tenantId, modelId),
        catch: mapStoreError,
      }),
    purgeTenant: (tenantId) =>
      Effect.tryPromise({
        try: () => store.assertions.purgeTenant(tenantId),
        catch: mapStoreError,
      }),
  };

  const fastPath: WardedBackendFastPathShape | undefined = store.fastPath
    ? {
        ...(store.fastPath.readCheckBootstrap
          ? {
              readCheckBootstrap: (tenantId, object, relation, modelId) =>
                Effect.tryPromise({
                  try: () => store.fastPath!.readCheckBootstrap!(tenantId, object, relation, modelId),
                  catch: mapStoreError,
                }),
            }
          : {}),
        ...(store.fastPath.readVersionAndLatestModelId
          ? {
              readVersionAndLatestModelId: (tenantId, includeModelId) =>
                Effect.tryPromise({
                  try: () => store.fastPath!.readVersionAndLatestModelId!(tenantId, includeModelId),
                  catch: mapStoreError,
                }),
            }
          : {}),
        ...(store.fastPath.readTupleSets
          ? {
              readTupleSets: (tenantId, reads, options) =>
                Effect.tryPromise({
                  try: () => store.fastPath!.readTupleSets!(tenantId, reads, options),
                  catch: mapStoreError,
                }),
            }
          : {}),
        ...(store.fastPath.withSnapshot
          ? { withSnapshot: liftSnapshot(store.fastPath.withSnapshot) }
          : {}),
        ...(store.fastPath.deleteStoreAtomic
          ? {
              deleteStoreAtomic: (storeId) =>
                Effect.tryPromise({
                  try: () => store.fastPath!.deleteStoreAtomic!(storeId),
                  catch: mapStoreError,
                }),
            }
          : {}),
      }
    : undefined;

  return {
    storeRegistry,
    tupleStore,
    modelStore,
    assertionsStore,
    ...(fastPath !== undefined ? { fastPath } : {}),
  };
}

export const makeMemoryStoreRegistryEffect = (): StoreRegistryShape =>
  liftWardedStore({
    stores: makeMemoryStoreRegistry(),
    tuples: makeMemoryTupleStore(),
    models: makeMemoryModelStore(),
    assertions: makeMemoryAssertionsStore(),
  }).storeRegistry;

export const makeMemoryTupleStoreEffect = (): TupleStoreShape =>
  liftWardedStore({
    stores: makeMemoryStoreRegistry(),
    tuples: makeMemoryTupleStore(),
    models: makeMemoryModelStore(),
    assertions: makeMemoryAssertionsStore(),
  }).tupleStore;

export const makeMemoryModelStoreEffect = (
  initial?: ReadonlyMap<string, AuthModel>,
): ModelStoreShape =>
  liftWardedStore({
    stores: makeMemoryStoreRegistry(),
    tuples: makeMemoryTupleStore(),
    models: makeMemoryModelStore(initial),
    assertions: makeMemoryAssertionsStore(),
  }).modelStore;

export const makeMemoryAssertionsStoreEffect = (): AssertionsStoreShape =>
  liftWardedStore({
    stores: makeMemoryStoreRegistry(),
    tuples: makeMemoryTupleStore(),
    models: makeMemoryModelStore(),
    assertions: makeMemoryAssertionsStore(),
  }).assertionsStore;

export const MemoryStoreRegistryLive: Layer.Layer<StoreRegistry> = Layer.sync(
  StoreRegistry,
  makeMemoryStoreRegistryEffect,
);

export const MemoryTupleStoreLive: Layer.Layer<TupleStore> = Layer.sync(
  TupleStore,
  makeMemoryTupleStoreEffect,
);

export const MemoryModelStoreLive: Layer.Layer<ModelStore> = Layer.sync(
  ModelStore,
  () => makeMemoryModelStoreEffect(),
);

export const MemoryAssertionsStoreLive: Layer.Layer<AssertionsStore> = Layer.sync(
  AssertionsStore,
  makeMemoryAssertionsStoreEffect,
);

export const MemoryStoreLive: Layer.Layer<
  StoreRegistry | TupleStore | ModelStore | AssertionsStore
> = Layer.mergeAll(
  MemoryStoreRegistryLive,
  MemoryTupleStoreLive,
  MemoryModelStoreLive,
  MemoryAssertionsStoreLive,
);

export const StoreFromBackend = (
  store: WardedStore,
): Layer.Layer<
  StoreRegistry | TupleStore | ModelStore | AssertionsStore | WardedBackendFastPath
> => {
  const lifted = liftWardedStore(store);
  return Layer.mergeAll(
    Layer.succeed(StoreRegistry, lifted.storeRegistry),
    Layer.succeed(TupleStore, lifted.tupleStore),
    Layer.succeed(ModelStore, lifted.modelStore),
    Layer.succeed(AssertionsStore, lifted.assertionsStore),
    Layer.succeed(WardedBackendFastPath, lifted.fastPath ?? {}),
  );
};
