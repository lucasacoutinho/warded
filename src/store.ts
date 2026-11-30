import { conditionConflict, StoreError, TupleConflictError, WardedValidationError } from "./errors.ts";
import { asReadonlyTupleIndex, TupleIndex, type ReadonlyTupleIndex } from "./eval.ts";
import {
  conditionEq,
  formatObjectRef,
  formatUserRef,
  freezeTupleImmutable,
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
  /** See `TupleReadResult.uncommitted`. */
  readonly uncommitted?: boolean;
}

export interface TenantState {
  readonly version: number;
  /** Latest model id, when it was asked for and the tenant has a model. */
  readonly modelId?: string;
  /** See `TupleReadResult.uncommitted`. */
  readonly uncommitted?: boolean;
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
  /**
   * `ignore` (the default) accepts a tuple that is already stored with the same condition. One that
   * is stored with another condition is a `TupleConflictError` of kind `condition`: keeping the old
   * condition would report a tightened grant that is still open. Delete and write the tuple in one
   * batch to replace its condition.
   */
  readonly onDuplicate?: "ignore" | "error";
  readonly onMissing?: "ignore" | "error";
}

export interface TupleMutationResult {
  /** Tenant version after the batch. */
  readonly version: number;
  /**
   * `false` when the batch inserted and deleted no rows, so the version did not move and every
   * cached verdict is still valid. A store that does not report it is treated as changed.
   */
  readonly changed?: boolean;
}

export const DEFAULT_PAGE_SIZE = 50;
export const MAX_PAGE_SIZE = 1000;

const RFC3339_TIMESTAMP_RE =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|z|[+-]\d{2}:\d{2})$/;

export function parseStrictOffsetToken(token?: string): number {
  if (token === undefined || token === "") return 0;
  if (token.length > 32 || !/^\d+$/.test(token)) {
    throw new WardedValidationError({
      code: 2000,
      message: `Invalid continuation token '${token.slice(0, 64)}'`,
    });
  }
  const parsed = Number(token);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new WardedValidationError({
      code: 2000,
      message: `Invalid continuation token '${token.slice(0, 64)}'`,
    });
  }
  return parsed;
}

export function parseStrictPageSize(pageSize?: number): number {
  if (pageSize === undefined) return DEFAULT_PAGE_SIZE;
  if (
    typeof pageSize !== "number" ||
    !Number.isInteger(pageSize) ||
    pageSize < 1 ||
    pageSize > MAX_PAGE_SIZE
  ) {
    throw new WardedValidationError({
      code: 2000,
      message: `Invalid pageSize '${String(pageSize)}': expected integer between 1 and ${MAX_PAGE_SIZE}`,
    });
  }
  return pageSize;
}

export function parseStrictStartTime(startTime?: string): Date | undefined {
  if (startTime === undefined) return undefined;
  if (typeof startTime !== "string" || startTime.length > 64 || !RFC3339_TIMESTAMP_RE.test(startTime)) {
    throw new WardedValidationError({
      code: 2000,
      message: `Invalid startTime '${String(startTime).slice(0, 64)}': expected RFC 3339 timestamp with timezone`,
    });
  }
  const ms = Date.parse(startTime);
  if (!Number.isFinite(ms)) {
    throw new WardedValidationError({
      code: 2000,
      message: `Invalid startTime '${startTime}'`,
    });
  }
  return new Date(ms);
}

/** One bounded read. Each maps to an index range, never to a scan of the tenant. */
export type TupleRead =
  /** The tuple of one exact user, a point lookup. */
  | { readonly kind: "tuple"; readonly object: ObjectRef; readonly relation: string; readonly user: string }
  /** The tuples of `(object, relation)` whose user is a userset. */
  | { readonly kind: "usersets"; readonly object: ObjectRef; readonly relation: string }
  /** Every tuple of `(object, relation)`. */
  | { readonly kind: "bucket"; readonly object: ObjectRef; readonly relation: string }
  /** The tuples of one user on the given relations, a reverse read. */
  | {
      readonly kind: "user";
      readonly user: string;
      readonly on: readonly { readonly objectType: string; readonly relation: string }[];
    }
  /** At least one tuple that mentions `object`, if there is any. */
  | {
      readonly kind: "mentions";
      readonly object: ObjectRef;
      /** Relations to look for as `object#relation`. */
      readonly usersetRelations: readonly string[];
    };

export interface TupleReadResult {
  /** Tenant version the reads were made at. */
  readonly version: number;
  /** Latest model id, when it was asked for and the tenant has a model. */
  readonly modelId?: string;
  /** Tuples found by each read, in request order. */
  readonly tuples: readonly (readonly Tuple[])[];
  /**
   * The reads ran in a transaction that has written something, so they may include changes that are
   * rolled back later. Another commit can then reach the same version with other tuples, so verdicts
   * of such a version are neither taken from a cache nor added to one.
   */
  readonly uncommitted?: boolean;
}

export type TupleSetReader = (reads: readonly TupleRead[]) => Promise<TupleReadResult>;

export interface StoreRegistryBackend {
  readonly createStore: (name: string, id?: string) => Promise<StoreRecord>;
  readonly getStore: (storeId: string) => Promise<StoreRecord | undefined>;
  readonly listStores: (
    options?: ListStoresOptions,
  ) => Promise<{ readonly stores: readonly StoreRecord[]; readonly continuationToken?: string }>;
  readonly deleteStore: (storeId: string) => Promise<boolean>;
}

export interface TupleStoreBackend {
  readonly readTuples: (tenantId: string) => Promise<TenantSnapshot>;
  readonly getSnapshotIndex?: (
    tenantId: string,
  ) => Promise<{ readonly index: ReadonlyTupleIndex; readonly version: number }>;
  readonly getSnapshotIndexSync?: (
    tenantId: string,
  ) => { readonly index: ReadonlyTupleIndex; readonly version: number };
  readonly readTuplesFiltered: (
    tenantId: string,
    filter?: TupleFilter,
    pagination?: PaginationOptions,
  ) => Promise<{ readonly tuples: readonly Tuple[]; readonly continuationToken?: string }>;
  /**
   * The next page of the changelog. The token is always the position after that page, also at the
   * end, so a reader resumes from it later. Read until `changes` is empty.
   */
  readonly readChanges: (
    tenantId: string,
    options?: ReadChangesOptions,
  ) => Promise<{ readonly changes: readonly TupleChange[]; readonly continuationToken?: string }>;
  readonly getVersion: (tenantId: string) => Promise<number>;
  /** A store whose reads can join a caller's transaction provides it, so `uncommitted` is known. */
  readonly getState?: (tenantId: string) => Promise<TenantState>;
  readonly mutate: (
    tenantId: string,
    batch: TupleMutationBatch,
  ) => Promise<TupleMutationResult>;
  readonly purgeTenant: (tenantId: string) => Promise<void>;
}

export interface ModelStoreBackend {
  readonly writeModel: (tenantId: string, model: AuthModel, dsl?: string) => Promise<ModelRecord>;
  readonly getModel: (tenantId: string, modelId?: string) => Promise<ModelRecord | undefined>;
  readonly getModelSync?: (tenantId: string, modelId?: string) => ModelRecord | undefined;
  readonly listModels: (
    tenantId: string,
    pagination?: PaginationOptions,
  ) => Promise<{ readonly models: readonly ModelRecord[]; readonly continuationToken?: string }>;
  readonly purgeTenant: (tenantId: string) => Promise<void>;
}

export interface AssertionsStoreBackend {
  readonly writeAssertions: (
    tenantId: string,
    modelId: string,
    assertions: readonly AssertionInput[],
  ) => Promise<void>;
  readonly readAssertions: (
    tenantId: string,
    modelId: string,
  ) => Promise<readonly AssertionInput[]>;
  readonly purgeTenant: (tenantId: string) => Promise<void>;
}

export interface BackendFastPath {
  readonly readVersionAndLatestModelId?: (
    tenantId: string,
    includeModelId: boolean,
  ) => Promise<TenantState>;
  /**
   * Answer every read and the tenant version from one consistent view. Two calls that return the
   * same version must have seen the same tuples.
   *
   * A store that provides both this and `withSnapshot` is never asked for a whole tenant.
   */
  readonly readTupleSets?: (
    tenantId: string,
    reads: readonly TupleRead[],
    options?: { readonly includeModelId?: boolean },
  ) => Promise<TupleReadResult>;
  /**
   * Run `use` with a reader pinned to one snapshot. `use` makes no other call to the store, so a
   * pool with a single connection is enough.
   */
  readonly withSnapshot?: <A>(
    tenantId: string,
    use: (read: TupleSetReader) => Promise<A>,
  ) => Promise<A>;
  readonly deleteStoreAtomic?: (storeId: string) => Promise<boolean>;
}

/**
 * Unified storage backend for `Warded.make({ store })`.
 */
export interface WardedStore {
  readonly stores: StoreRegistryBackend;
  readonly tuples: TupleStoreBackend;
  readonly models: ModelStoreBackend;
  readonly assertions: AssertionsStoreBackend;
  readonly fastPath?: BackendFastPath;
  readonly dispose?: () => Promise<void> | void;
}

let monotonicSeq = 0;

export function generateModelId(): string {
  monotonicSeq = (monotonicSeq + 1) & 0xffffff;
  const ts = Date.now().toString(36).padStart(10, "0");
  const seq = monotonicSeq.toString(36).padStart(5, "0");
  const rand = Math.floor(Math.random() * 0x1000000)
    .toString(36)
    .padStart(5, "0");
  return `01${ts}${seq}${rand}`.toUpperCase();
}

export const generateStoreId = generateModelId;

export function makeMemoryStoreRegistry(): StoreRegistryBackend {
  const stores = new Map<string, StoreRecord>();

  return {
    async createStore(name, explicitId) {
      const now = new Date().toISOString();
      const id = explicitId ?? generateStoreId();
      const record: StoreRecord = { id, name, createdAt: now, updatedAt: now };
      stores.set(id, record);
      return record;
    },

    async getStore(storeId) {
      return stores.get(storeId);
    },

    async listStores(options) {
      const pageSize = parseStrictPageSize(options?.pageSize);
      const offset = parseStrictOffsetToken(options?.continuationToken);
      const all = [...stores.values()]
        .filter((s) => (options?.name !== undefined ? s.name === options.name : true))
        .sort((a, b) => (a.id < b.id ? 1 : a.id > b.id ? -1 : 0));
      const slice = all.slice(offset, offset + pageSize);
      const nextOffset = offset + slice.length;
      return nextOffset < all.length
        ? { stores: slice, continuationToken: String(nextOffset) }
        : { stores: slice };
    },

    async deleteStore(storeId) {
      return stores.delete(storeId);
    },
  };
}

export function makeMemoryTupleStore(): TupleStoreBackend {
  interface TenantBucket {
    version: number;
    nextSeq: number;
    byKey: Map<string, Tuple>;
    index: TupleIndex;
    readonlyIndex: ReadonlyTupleIndex;
    changes: TupleChange[];
  }

  const byTenant = new Map<string, TenantBucket>();

  const getBucket = (tenantId: string): TenantBucket => {
    let bucket = byTenant.get(tenantId);
    if (!bucket) {
      const index = new TupleIndex();
      bucket = {
        version: 0,
        nextSeq: 1,
        byKey: new Map(),
        index,
        readonlyIndex: asReadonlyTupleIndex(index),
        changes: [],
      };
      byTenant.set(tenantId, bucket);
    }
    return bucket;
  };

  const makeTupleKey = (t: Tuple): string =>
    `${t.object.typeName}\0${t.object.id}\0${t.relation}\0${formatUserRef(t.user)}`;

  return {
    async readTuples(tenantId) {
      const bucket = getBucket(tenantId);
      return { tuples: Array.from(bucket.byKey.values()), version: bucket.version };
    },

    async getSnapshotIndex(tenantId) {
      const bucket = getBucket(tenantId);
      return { index: bucket.readonlyIndex, version: bucket.version };
    },

    getSnapshotIndexSync(tenantId) {
      const bucket = getBucket(tenantId);
      return { index: bucket.readonlyIndex, version: bucket.version };
    },

    async readTuplesFiltered(tenantId, filter, pagination) {
      const pageSize = parseStrictPageSize(pagination?.pageSize);
      const offset = parseStrictOffsetToken(pagination?.continuationToken);
      const bucket = getBucket(tenantId);
      const filtered: Tuple[] = [];
      for (const t of bucket.byKey.values()) {
        if (filter?.user && !userRefEq(t.user, filter.user)) continue;
        if (filter?.relation && t.relation !== filter.relation) continue;
        if (filter?.object && !objectRefEq(t.object, filter.object)) continue;
        if (filter?.objectType && t.object.typeName !== filter.objectType) continue;
        filtered.push(t);
      }
      const slice = filtered.slice(offset, offset + pageSize);
      const nextOffset = offset + slice.length;
      return nextOffset < filtered.length
        ? { tuples: slice, continuationToken: String(nextOffset) }
        : { tuples: slice };
    },

    async readChanges(tenantId, options) {
      const pageSize = parseStrictPageSize(options?.pageSize);
      const afterSeq = parseStrictOffsetToken(options?.continuationToken);
      const startDate = parseStrictStartTime(options?.startTime);
      const startMs = startDate?.getTime();
      const bucket = getBucket(tenantId);
      const filtered = bucket.changes.filter((c) => {
        if (c.sequence <= afterSeq) return false;
        if (options?.type && c.tuple.object.typeName !== options.type) return false;
        if (startMs !== undefined && Date.parse(c.timestamp) < startMs) return false;
        return true;
      });
      const changes = filtered.slice(0, pageSize);
      const position = changes.at(-1)?.sequence ?? afterSeq;
      return { changes, ...(position > 0 ? { continuationToken: String(position) } : {}) };
    },

    async getVersion(tenantId) {
      return getBucket(tenantId).version;
    },

    async mutate(tenantId, batch) {
      const bucket = getBucket(tenantId);
      const onDuplicate = batch.onDuplicate ?? "ignore";
      const onMissing = batch.onMissing ?? "ignore";
      const deletes = batch.deletes ?? [];
      const writes = batch.writes ?? [];

      if (deletes.length === 0 && writes.length === 1) {
        const frozen = freezeTupleImmutable(writes[0]!);
        if (!frozen.ok) {
          throw new StoreError({ message: frozen.message });
        }
        const t = frozen.value;
        const key = makeTupleKey(t);
        const stored = bucket.byKey.get(key);
        if (stored !== undefined) {
          if (onDuplicate === "error") {
            throw new TupleConflictError({
              kind: "duplicate",
              message: `Cannot write duplicate tuple (${formatUserRef(t.user)}, ${t.relation}, ${formatObjectRef(t.object)})`,
            });
          }
          if (!conditionEq(stored.condition, t.condition)) throw conditionConflict(t);
          return { version: bucket.version, changed: false };
        }
        bucket.byKey.set(key, t);
        bucket.index.add(t);
        bucket.changes.push(
          Object.freeze({
            sequence: bucket.nextSeq++,
            operation: "TUPLE_OPERATION_WRITE" as const,
            tuple: t,
            timestamp: new Date().toISOString(),
          }),
        );
        bucket.version += 1;
        return { version: bucket.version, changed: true };
      }

      if (writes.length === 0 && deletes.length === 1) {
        const t = deletes[0]!;
        const key = makeTupleKey(t);
        const existing = bucket.byKey.get(key);
        if (!existing) {
          if (onMissing === "error") {
            throw new TupleConflictError({
              kind: "missing",
              message: `Cannot delete missing tuple (${formatUserRef(t.user)}, ${t.relation}, ${formatObjectRef(t.object)})`,
            });
          }
          return { version: bucket.version, changed: false };
        }
        bucket.byKey.delete(key);
        bucket.index.remove(existing);
        bucket.changes.push(
          Object.freeze({
            sequence: bucket.nextSeq++,
            operation: "TUPLE_OPERATION_DELETE" as const,
            tuple: existing,
            timestamp: new Date().toISOString(),
          }),
        );
        bucket.version += 1;
        return { version: bucket.version, changed: true };
      }

      const toDelete: { key: string; existing: Tuple }[] = [];
      const deletedKeys = new Set<string>();
      for (let i = 0; i < deletes.length; i++) {
        const t = deletes[i]!;
        const key = makeTupleKey(t);
        const existing = !deletedKeys.has(key) ? bucket.byKey.get(key) : undefined;
        if (!existing) {
          if (onMissing === "error") {
            throw new TupleConflictError({
              kind: "missing",
              message: `Cannot delete missing tuple (${formatUserRef(t.user)}, ${t.relation}, ${formatObjectRef(t.object)})`,
            });
          }
          continue;
        }
        deletedKeys.add(key);
        toDelete.push({ key, existing });
      }

      const toWrite: { key: string; tuple: Tuple }[] = [];
      const written = new Map<string, Tuple>();
      for (let i = 0; i < writes.length; i++) {
        const frozen = freezeTupleImmutable(writes[i]!);
        if (!frozen.ok) {
          throw new StoreError({ message: frozen.message });
        }
        const t = frozen.value;
        const key = makeTupleKey(t);
        const present = written.get(key) ?? (deletedKeys.has(key) ? undefined : bucket.byKey.get(key));
        if (present !== undefined) {
          if (onDuplicate === "error") {
            throw new TupleConflictError({
              kind: "duplicate",
              message: `Cannot write duplicate tuple (${formatUserRef(t.user)}, ${t.relation}, ${formatObjectRef(t.object)})`,
            });
          }
          if (!conditionEq(present.condition, t.condition)) throw conditionConflict(t);
          continue;
        }
        written.set(key, t);
        toWrite.push({ key, tuple: t });
      }

      if (toDelete.length === 0 && toWrite.length === 0) {
        return { version: bucket.version, changed: false };
      }

      const now = new Date().toISOString();
      let seq = bucket.nextSeq;

      for (let i = 0; i < toDelete.length; i++) {
        const { key, existing } = toDelete[i]!;
        bucket.byKey.delete(key);
        bucket.index.remove(existing);
        bucket.changes.push(
          Object.freeze({
            sequence: seq++,
            operation: "TUPLE_OPERATION_DELETE" as const,
            tuple: existing,
            timestamp: now,
          }),
        );
      }

      for (let i = 0; i < toWrite.length; i++) {
        const { key, tuple } = toWrite[i]!;
        bucket.byKey.set(key, tuple);
        bucket.index.add(tuple);
        bucket.changes.push(
          Object.freeze({
            sequence: seq++,
            operation: "TUPLE_OPERATION_WRITE" as const,
            tuple,
            timestamp: now,
          }),
        );
      }

      bucket.nextSeq = seq;
      bucket.version += 1;
      return { version: bucket.version, changed: true };
    },

    async purgeTenant(tenantId) {
      const bucket = byTenant.get(tenantId);
      if (bucket) {
        bucket.byKey.clear();
        bucket.index.clear();
        bucket.changes = [];
        bucket.version += 1;
      }
    },
  };
}

export function makeMemoryModelStore(initial?: ReadonlyMap<string, AuthModel>): ModelStoreBackend {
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
    async writeModel(tenantId, model, dsl) {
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
    },

    async getModel(tenantId, modelId) {
      const list = byTenant.get(tenantId);
      if (!list || list.length === 0) return undefined;
      if (modelId === undefined) return list[0];
      return list.find((r) => r.id === modelId);
    },

    getModelSync(tenantId, modelId) {
      const list = byTenant.get(tenantId);
      if (!list || list.length === 0) return undefined;
      if (modelId === undefined) return list[0];
      return list.find((r) => r.id === modelId);
    },

    async listModels(tenantId, pagination) {
      const pageSize = parseStrictPageSize(pagination?.pageSize);
      const offset = parseStrictOffsetToken(pagination?.continuationToken);
      const list = byTenant.get(tenantId) ?? [];
      const slice = list.slice(offset, offset + pageSize);
      const nextOffset = offset + slice.length;
      return nextOffset < list.length
        ? { models: slice, continuationToken: String(nextOffset) }
        : { models: slice };
    },

    async purgeTenant(tenantId) {
      byTenant.delete(tenantId);
    },
  };
}

export function makeMemoryAssertionsStore(): AssertionsStoreBackend {
  const byTenant = new Map<string, Map<string, readonly AssertionInput[]>>();

  return {
    async writeAssertions(tenantId, modelId, assertions) {
      let m = byTenant.get(tenantId);
      if (!m) {
        m = new Map();
        byTenant.set(tenantId, m);
      }
      m.set(modelId, [...assertions]);
    },
    async readAssertions(tenantId, modelId) {
      return [...(byTenant.get(tenantId)?.get(modelId) ?? [])];
    },
    async purgeTenant(tenantId) {
      byTenant.delete(tenantId);
    },
  };
}

/**
 * Create a self-contained in-memory `WardedStore` with O(1) indexed tuple lookups.
 */
export function memory(options?: {
  readonly initialModels?: ReadonlyMap<string, AuthModel>;
}): WardedStore {
  return {
    stores: makeMemoryStoreRegistry(),
    tuples: makeMemoryTupleStore(),
    models: makeMemoryModelStore(options?.initialModels),
    assertions: makeMemoryAssertionsStore(),
  };
}
