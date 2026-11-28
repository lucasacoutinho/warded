import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import { StoreError, TupleConflictError } from "./errors.ts";
import { TupleIndex } from "./eval.ts";
import {
  formatObjectRef,
  formatUserRef,
  objectRefEq,
  userRefEq,
  type AssertionInput,
  type AuthModel,
  type ModelRecord,
  type ObjectRef,
  type StoreRecord,
  type Tuple,
  type TupleChange,
  type UserRef,
} from "./types.ts";

export interface TenantSnapshot {
  readonly tuples: readonly Tuple[];
  readonly version: number;
}

export interface TupleFilter {
  readonly user?: UserRef;
  readonly relation?: string;
  readonly object?: ObjectRef;
  readonly objectType?: string;
}

export interface PaginationOptions {
  readonly pageSize?: number;
  readonly continuationToken?: string;
}

export interface ReadChangesOptions extends PaginationOptions {
  readonly type?: string;
  readonly startTime?: string;
}

export interface ListStoresOptions extends PaginationOptions {
  readonly name?: string;
}

export interface TupleMutationBatch {
  readonly writes?: readonly Tuple[];
  readonly deletes?: readonly Tuple[];
  readonly onDuplicate?: "ignore" | "error";
  readonly onMissing?: "ignore" | "error";
}

export interface StoreRegistryShape {
  readonly createStore: (name: string, id?: string) => Effect.Effect<StoreRecord, StoreError>;
  readonly getStore: (storeId: string) => Effect.Effect<StoreRecord | undefined, StoreError>;
  readonly listStores: (
    options?: ListStoresOptions,
  ) => Effect.Effect<
    { readonly stores: readonly StoreRecord[]; readonly continuationToken?: string },
    StoreError
  >;
  readonly deleteStore: (storeId: string) => Effect.Effect<boolean, StoreError>;
}

export class StoreRegistry extends Context.Service<StoreRegistry, StoreRegistryShape>()(
  "warded/StoreRegistry",
) {}

export interface CheckBootstrapResult {
  readonly version: number;
  readonly modelId?: string;
  readonly tuples: readonly Tuple[];
}

export interface TupleStoreShape {
  readonly readTuples: (tenantId: string) => Effect.Effect<TenantSnapshot, StoreError>;
  /**
   * Optional O(1) live index accessor for in-memory stores.
   * When present, `Warded` avoids snapshot array copying and per-hop async overhead.
   */
  readonly getSnapshotIndex?: (
    tenantId: string,
  ) => Effect.Effect<{ readonly index: TupleIndex; readonly version: number }, StoreError>;
  /**
   * Optional synchronous O(1) live index accessor for zero-yield in-memory execution.
   */
  readonly getSnapshotIndexSync?: (
    tenantId: string,
  ) => { readonly index: TupleIndex; readonly version: number };
  /**
   * Optional single-roundtrip MVCC-atomic check bootstrap for SQL stores:
   * returns consistency version, latest model id (when `modelId` is omitted),
   * and the root `(object, relation)` tuple bucket in one query.
   */
  readonly readCheckBootstrap?: (
    tenantId: string,
    object: ObjectRef,
    relation: string,
    modelId?: string,
  ) => Effect.Effect<CheckBootstrapResult, StoreError>;
  /**
   * Optional lightweight single-roundtrip version + latest model id check for cached SQL hits.
   */
  readonly readVersionAndLatestModelId?: (
    tenantId: string,
    includeModelId: boolean,
  ) => Effect.Effect<{ readonly version: number; readonly modelId?: string }, StoreError>;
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
    StoreError
  >;
  readonly readChanges: (
    tenantId: string,
    options?: ReadChangesOptions,
  ) => Effect.Effect<
    { readonly changes: readonly TupleChange[]; readonly continuationToken?: string },
    StoreError
  >;
  readonly getVersion: (tenantId: string) => Effect.Effect<number, StoreError>;
  readonly mutate: (
    tenantId: string,
    batch: TupleMutationBatch,
  ) => Effect.Effect<{ readonly version: number }, StoreError | TupleConflictError>;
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
  /**
   * Optional synchronous model lookup for zero-yield in-memory execution.
   */
  readonly getModelSync?: (tenantId: string, modelId?: string) => ModelRecord | undefined;
  readonly listModels: (
    tenantId: string,
    pagination?: PaginationOptions,
  ) => Effect.Effect<
    { readonly models: readonly ModelRecord[]; readonly continuationToken?: string },
    StoreError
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

let monotonicSeq = 0;

/**
 * Generate a lexicographically sortable, unique ULID-style identifier for models and stores.
 */
export const generateModelId = (): string => {
  monotonicSeq = (monotonicSeq + 1) & 0xffffff;
  const ts = Date.now().toString(36).padStart(10, "0");
  const seq = monotonicSeq.toString(36).padStart(5, "0");
  const rand = Math.floor(Math.random() * 0x1000000)
    .toString(36)
    .padStart(5, "0");
  return `01${ts}${seq}${rand}`.toUpperCase();
};

export const generateStoreId = generateModelId;

const parseOffsetToken = (token?: string): number => {
  if (!token) return 0;
  const parsed = Number.parseInt(token, 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
};

export const makeMemoryStoreRegistry = (): StoreRegistryShape => {
  const stores = new Map<string, StoreRecord>();

  return {
    createStore: (name, explicitId) =>
      Effect.sync(() => {
        const now = new Date().toISOString();
        const id = explicitId ?? generateStoreId();
        const record: StoreRecord = { id, name, createdAt: now, updatedAt: now };
        stores.set(id, record);
        return record;
      }),

    getStore: (storeId) => Effect.sync(() => stores.get(storeId)),

    listStores: (options) =>
      Effect.sync(() => {
        const all = [...stores.values()]
          .filter((s) => (options?.name !== undefined ? s.name === options.name : true))
          .sort((a, b) => (a.id < b.id ? 1 : a.id > b.id ? -1 : 0));
        const pageSize = Math.max(1, options?.pageSize ?? 50);
        const offset = parseOffsetToken(options?.continuationToken);
        const slice = all.slice(offset, offset + pageSize);
        const nextOffset = offset + slice.length;
        return nextOffset < all.length
          ? { stores: slice, continuationToken: String(nextOffset) }
          : { stores: slice };
      }),

    deleteStore: (storeId) => Effect.sync(() => stores.delete(storeId)),
  };
};

/**
 * In-memory multi-tenant tuple store mirroring `Warded.Eval.VersionedStore`,
 * `mutateBatchTenant`, `purgeTenant`, and indexed `(object, relation)` reads (Lean O12, O14, O15).
 * Maintains an O(1) primary-key Map and incremental `TupleIndex` with zero full-store rebuilds.
 */
export const makeMemoryTupleStore = (): TupleStoreShape => {
  interface TenantBucket {
    version: number;
    nextSeq: number;
    byKey: Map<string, Tuple>;
    index: TupleIndex;
    changes: TupleChange[];
  }

  const byTenant = new Map<string, TenantBucket>();

  const getBucket = (tenantId: string): TenantBucket => {
    let bucket = byTenant.get(tenantId);
    if (!bucket) {
      bucket = {
        version: 0,
        nextSeq: 1,
        byKey: new Map(),
        index: new TupleIndex(),
        changes: [],
      };
      byTenant.set(tenantId, bucket);
    }
    return bucket;
  };

  const makeTupleKey = (t: Tuple): string =>
    `${t.object.typeName}:${t.object.id}\0${t.relation}\0${formatUserRef(t.user)}`;

  return {
    readTuples: (tenantId) =>
      Effect.sync(() => {
        const bucket = getBucket(tenantId);
        return { tuples: Array.from(bucket.byKey.values()), version: bucket.version };
      }),

    getSnapshotIndex: (tenantId) =>
      Effect.sync(() => {
        const bucket = getBucket(tenantId);
        return { index: bucket.index, version: bucket.version };
      }),

    getSnapshotIndexSync: (tenantId) => {
      const bucket = getBucket(tenantId);
      return { index: bucket.index, version: bucket.version };
    },

    readTuplesByObjectRelation: (tenantId, object, relation) =>
      Effect.sync(() => getBucket(tenantId).index.getTuples(object, relation)),

    readTuplesFiltered: (tenantId, filter, pagination) =>
      Effect.sync(() => {
        const bucket = getBucket(tenantId);
        const filtered: Tuple[] = [];
        for (const t of bucket.byKey.values()) {
          if (filter?.user && !userRefEq(t.user, filter.user)) continue;
          if (filter?.relation && t.relation !== filter.relation) continue;
          if (filter?.object && !objectRefEq(t.object, filter.object)) continue;
          if (filter?.objectType && t.object.typeName !== filter.objectType) continue;
          filtered.push(t);
        }
        const pageSize = Math.max(1, pagination?.pageSize ?? 50);
        const offset = parseOffsetToken(pagination?.continuationToken);
        const slice = filtered.slice(offset, offset + pageSize);
        const nextOffset = offset + slice.length;
        return nextOffset < filtered.length
          ? { tuples: slice, continuationToken: String(nextOffset) }
          : { tuples: slice };
      }),

    readChanges: (tenantId, options) =>
      Effect.sync(() => {
        const bucket = getBucket(tenantId);
        const startMs = options?.startTime ? Date.parse(options.startTime) : undefined;
        const afterSeq = parseOffsetToken(options?.continuationToken);
        const filtered = bucket.changes.filter((c) => {
          if (c.sequence <= afterSeq) return false;
          if (options?.type && c.tuple.object.typeName !== options.type) return false;
          if (startMs !== undefined && Number.isFinite(startMs) && Date.parse(c.timestamp) < startMs) {
            return false;
          }
          return true;
        });
        const pageSize = Math.max(1, options?.pageSize ?? 50);
        const slice = filtered.slice(0, pageSize);
        const last = slice[slice.length - 1];
        return slice.length < filtered.length && last
          ? { changes: slice, continuationToken: String(last.sequence) }
          : { changes: slice };
      }),

    getVersion: (tenantId) => Effect.sync(() => getBucket(tenantId).version),

    mutate: (tenantId, batch) =>
      Effect.suspend(() => {
        const bucket = getBucket(tenantId);
        const onDuplicate = batch.onDuplicate ?? "ignore";
        const onMissing = batch.onMissing ?? "ignore";
        const deletes = batch.deletes ?? [];
        const writes = batch.writes ?? [];

        // Fast path for single-tuple write or single-tuple delete (zero Set / temp array allocations)
        if (deletes.length === 0 && writes.length === 1) {
          const t = writes[0]!;
          const key = makeTupleKey(t);
          if (bucket.byKey.has(key)) {
            if (onDuplicate === "error") {
              return Effect.fail(
                new TupleConflictError({
                  kind: "duplicate",
                  message: `Cannot write duplicate tuple (${formatUserRef(t.user)}, ${t.relation}, ${formatObjectRef(t.object)})`,
                }),
              );
            }
          } else {
            bucket.byKey.set(key, t);
            bucket.index.add(t);
            bucket.changes.push({
              sequence: bucket.nextSeq++,
              operation: "TUPLE_OPERATION_WRITE",
              tuple: t,
              timestamp: new Date().toISOString(),
            });
          }
          bucket.version += 1;
          return Effect.succeed({ version: bucket.version });
        }

        if (writes.length === 0 && deletes.length === 1) {
          const t = deletes[0]!;
          const key = makeTupleKey(t);
          const existing = bucket.byKey.get(key);
          if (!existing) {
            if (onMissing === "error") {
              return Effect.fail(
                new TupleConflictError({
                  kind: "missing",
                  message: `Cannot delete missing tuple (${formatUserRef(t.user)}, ${t.relation}, ${formatObjectRef(t.object)})`,
                }),
              );
            }
          } else {
            bucket.byKey.delete(key);
            bucket.index.remove(existing);
            bucket.changes.push({
              sequence: bucket.nextSeq++,
              operation: "TUPLE_OPERATION_DELETE",
              tuple: existing,
              timestamp: new Date().toISOString(),
            });
          }
          bucket.version += 1;
          return Effect.succeed({ version: bucket.version });
        }

        // Validate conflicts in O(|batch|) before mutating the live bucket atomically.
        const toDelete: { key: string; existing: Tuple }[] = [];
        const deletedKeys = new Set<string>();
        for (let i = 0; i < deletes.length; i++) {
          const t = deletes[i]!;
          const key = makeTupleKey(t);
          const existing = !deletedKeys.has(key) ? bucket.byKey.get(key) : undefined;
          if (!existing) {
            if (onMissing === "error") {
              return Effect.fail(
                new TupleConflictError({
                  kind: "missing",
                  message: `Cannot delete missing tuple (${formatUserRef(t.user)}, ${t.relation}, ${formatObjectRef(t.object)})`,
                }),
              );
            }
            continue;
          }
          deletedKeys.add(key);
          toDelete.push({ key, existing });
        }

        const toWrite: { key: string; tuple: Tuple }[] = [];
        const writtenKeys = new Set<string>();
        for (let i = 0; i < writes.length; i++) {
          const t = writes[i]!;
          const key = makeTupleKey(t);
          const alreadyPresent =
            writtenKeys.has(key) || (bucket.byKey.has(key) && !deletedKeys.has(key));
          if (alreadyPresent) {
            if (onDuplicate === "error") {
              return Effect.fail(
                new TupleConflictError({
                  kind: "duplicate",
                  message: `Cannot write duplicate tuple (${formatUserRef(t.user)}, ${t.relation}, ${formatObjectRef(t.object)})`,
                }),
              );
            }
            continue;
          }
          writtenKeys.add(key);
          toWrite.push({ key, tuple: t });
        }

        const now = new Date().toISOString();
        let seq = bucket.nextSeq;

        for (let i = 0; i < toDelete.length; i++) {
          const { key, existing } = toDelete[i]!;
          bucket.byKey.delete(key);
          bucket.index.remove(existing);
          bucket.changes.push({
            sequence: seq++,
            operation: "TUPLE_OPERATION_DELETE",
            tuple: existing,
            timestamp: now,
          });
        }

        for (let i = 0; i < toWrite.length; i++) {
          const { key, tuple } = toWrite[i]!;
          bucket.byKey.set(key, tuple);
          bucket.index.add(tuple);
          bucket.changes.push({
            sequence: seq++,
            operation: "TUPLE_OPERATION_WRITE",
            tuple,
            timestamp: now,
          });
        }

        bucket.nextSeq = seq;
        bucket.version += 1;
        return Effect.succeed({ version: bucket.version });
      }),

    purgeTenant: (tenantId) =>
      Effect.sync(() => {
        const bucket = byTenant.get(tenantId);
        if (bucket) {
          bucket.byKey.clear();
          bucket.index.clear();
          bucket.changes = [];
          bucket.version += 1;
        }
      }),
  };
};

export const makeMemoryModelStore = (initial?: ReadonlyMap<string, AuthModel>): ModelStoreShape => {
  const byTenant = new Map<string, ModelRecord[]>();
  if (initial) {
    for (const [tenantId, model] of initial) {
      byTenant.set(tenantId, [
        {
          id: generateModelId(),
          tenantId,
          model,
          createdAt: new Date().toISOString(),
        },
      ]);
    }
  }

  return {
    writeModel: (tenantId, model, dsl) =>
      Effect.sync(() => {
        const record: ModelRecord = {
          id: generateModelId(),
          tenantId,
          model,
          ...(dsl !== undefined ? { dsl } : {}),
          createdAt: new Date().toISOString(),
        };
        const list = byTenant.get(tenantId) ?? [];
        list.unshift(record);
        byTenant.set(tenantId, list);
        return record;
      }),

    getModel: (tenantId, modelId) =>
      Effect.sync(() => {
        const list = byTenant.get(tenantId);
        if (!list || list.length === 0) return undefined;
        if (modelId === undefined) return list[0];
        return list.find((r) => r.id === modelId);
      }),

    getModelSync: (tenantId, modelId) => {
      const list = byTenant.get(tenantId);
      if (!list || list.length === 0) return undefined;
      if (modelId === undefined) return list[0];
      return list.find((r) => r.id === modelId);
    },

    listModels: (tenantId, pagination) =>
      Effect.sync(() => {
        const list = byTenant.get(tenantId) ?? [];
        const pageSize = Math.max(1, pagination?.pageSize ?? 50);
        const offset = parseOffsetToken(pagination?.continuationToken);
        const slice = list.slice(offset, offset + pageSize);
        const nextOffset = offset + slice.length;
        return nextOffset < list.length
          ? { models: slice, continuationToken: String(nextOffset) }
          : { models: slice };
      }),

    purgeTenant: (tenantId) =>
      Effect.sync(() => {
        byTenant.delete(tenantId);
      }),
  };
};

export const makeMemoryAssertionsStore = (): AssertionsStoreShape => {
  const byKey = new Map<string, readonly AssertionInput[]>();
  const key = (tenantId: string, modelId: string) => `${tenantId}\0${modelId}`;

  return {
    writeAssertions: (tenantId, modelId, assertions) =>
      Effect.sync(() => {
        byKey.set(key(tenantId, modelId), [...assertions]);
      }),
    readAssertions: (tenantId, modelId) =>
      Effect.sync(() => [...(byKey.get(key(tenantId, modelId)) ?? [])]),
    purgeTenant: (tenantId) =>
      Effect.sync(() => {
        const prefix = `${tenantId}\0`;
        for (const k of byKey.keys()) {
          if (k.startsWith(prefix)) byKey.delete(k);
        }
      }),
  };
};

export const MemoryStoreRegistryLive: Layer.Layer<StoreRegistry> = Layer.sync(
  StoreRegistry,
  makeMemoryStoreRegistry,
);

export const MemoryTupleStoreLive: Layer.Layer<TupleStore> = Layer.sync(
  TupleStore,
  makeMemoryTupleStore,
);

export const MemoryModelStoreLive: Layer.Layer<ModelStore> = Layer.sync(
  ModelStore,
  () => makeMemoryModelStore(),
);

export const MemoryAssertionsStoreLive: Layer.Layer<AssertionsStore> = Layer.sync(
  AssertionsStore,
  makeMemoryAssertionsStore,
);
