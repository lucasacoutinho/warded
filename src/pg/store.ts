import { and, asc, desc, eq, sql, type SQL } from "drizzle-orm";
import type { PgAsyncDatabase, PgAsyncTransaction } from "drizzle-orm/pg-core/async";
import { drizzle as drizzlePostgres, type PostgresDatabase } from "drizzle-orm/postgres";
import { migrate as drizzleMigrate } from "drizzle-orm/postgres/migrator";
import { drizzle as drizzlePglite, type PostgresPgliteConnection } from "drizzle-orm/postgres/pglite";
import { StoreError, TupleConflictError, WardedValidationError } from "../errors.ts";
import {
  generateModelId,
  generateStoreId,
  parseStrictOffsetToken,
  parseStrictPageSize,
  parseStrictStartTime,
  type AssertionsStoreBackend,
  type BackendFastPath,
  type ModelStoreBackend,
  type StoreRegistryBackend,
  type TupleMutationBatch,
  type TupleMutationResult,
  type TupleRead,
  type TupleReadResult,
  type TupleStoreBackend,
  type WardedStore,
} from "../store.ts";
import {
  formatObjectRef,
  formatUserRef,
} from "../types.ts";
import {
  wardedAssertions,
  wardedChangelog,
  wardedModels,
  wardedStores,
  wardedTenants,
  wardedTuples,
} from "./schema.ts";
import {
  bumpTenantVersionSql,
  changelogRows,
  compareSkippedRows,
  decodeBumpedVersion,
  decodeChanges,
  decodeExecutedRowsSync,
  decodeSafePgVersionSync,
  decodeTupleReads,
  DEFAULT_MIGRATIONS_FOLDER,
  insertAttemptsExhausted,
  MAX_INSERT_ATTEMPTS,
  modelRowToRecord,
  needsSavepoint,
  parseChangesToken,
  prepareWriteRowsSync,
  readChangesSql,
  rowsToTuplesSync,
  sameKeySql,
  skippedRows,
  storeRowToRecord,
  tenantVersionSql,
  tupleReadsSql,
  WARDED_RLS_SPECS,
  type PgStoreOptions,
  type PreparedWriteRow,
  type RawTupleRow,
} from "./shared.ts";

export type AnyPgAsyncDatabase = PgAsyncDatabase<any, any>;
export type AnyPgAsyncTransaction = PgAsyncTransaction<any, any>;
type PgQueryable = AnyPgAsyncDatabase | AnyPgAsyncTransaction;

export async function setTransactionTenantContext(
  tx: AnyPgAsyncTransaction,
  tenantId: string,
): Promise<void> {
  try {
    await tx.execute(sql`SELECT set_config('app.tenant_id', ${tenantId}, true)`);
  } catch (cause) {
    throw new StoreError({
      message: `Failed to set Postgres RLS tenant context '${tenantId}'`,
      cause,
    });
  }
}

export async function enableTenantRls(db: AnyPgAsyncDatabase): Promise<void> {
  try {
    await db.transaction(async (tx) => {
      for (const spec of WARDED_RLS_SPECS) {
        try {
          await tx.execute(sql.raw(spec.sql));
        } catch (cause) {
          throw new StoreError({
            message: `Failed to apply RLS (${spec.operation}) on table '${spec.table}'`,
            cause,
          });
        }
      }
    });
  } catch (err) {
    if (err instanceof StoreError) throw err;
    throw new StoreError({ message: "Failed to enable Warded RLS policies", cause: err });
  }
}

async function runTenantScoped<A>(
  db: AnyPgAsyncDatabase,
  tenantId: string,
  enforceRls: boolean,
  errorMsg: string,
  fn: (q: PgQueryable) => Promise<A>,
): Promise<A> {
  try {
    if (enforceRls) {
      return await db.transaction(async (tx) => {
        await setTransactionTenantContext(tx, tenantId);
        return fn(tx);
      });
    }
    return await fn(db);
  } catch (err) {
    if (
      err instanceof StoreError ||
      err instanceof TupleConflictError ||
      err instanceof WardedValidationError
    ) {
      throw err;
    }
    throw new StoreError({ message: errorMsg, cause: err });
  }
}

const readVersion = async (q: PgQueryable, tenantId: string): Promise<number> => {
  const rows = decodeExecutedRowsSync(
    await q.execute(sql`SELECT ${tenantVersionSql(tenantId)} AS version`),
    "readVersion",
  );
  if (rows instanceof StoreError) throw rows;
  const version = decodeSafePgVersionSync(rows[0]?.version, "readVersion");
  if (version instanceof StoreError) throw version;
  return version;
};

const tupleColumns = {
  objectType: wardedTuples.objectType,
  objectId: wardedTuples.objectId,
  relation: wardedTuples.relation,
  userRaw: wardedTuples.userRaw,
  conditionName: wardedTuples.conditionName,
  conditionContext: wardedTuples.conditionContext,
};

/** A conflict can be thrown after some rows of the batch changed. The caller must roll those back. */
const applyBatch = async (
  tx: AnyPgAsyncTransaction,
  tenantId: string,
  batch: TupleMutationBatch,
): Promise<TupleMutationResult> => {
  const onDuplicate = batch.onDuplicate ?? "ignore";
  const onMissing = batch.onMissing ?? "ignore";

  const writes = batch.writes ?? [];
  const preparedWrites =
    writes.length > 0 ? prepareWriteRowsSync(tenantId, writes, onDuplicate) : [];
  if (preparedWrites instanceof StoreError || preparedWrites instanceof TupleConflictError) {
    throw preparedWrites;
  }

  try {
    const deletedRows: RawTupleRow[] = [];

    for (const t of batch.deletes ?? []) {
      const deleted = await tx
        .delete(wardedTuples)
        .where(
          and(
            eq(wardedTuples.tenantId, tenantId),
            eq(wardedTuples.objectType, t.object.typeName),
            eq(wardedTuples.objectId, t.object.id),
            eq(wardedTuples.relation, t.relation),
            eq(wardedTuples.userRaw, formatUserRef(t.user)),
          ),
        )
        .returning(tupleColumns);

      if (deleted.length === 0) {
        if (onMissing === "error") {
          throw new TupleConflictError({
            kind: "missing",
            message: `Cannot delete missing tuple (${formatUserRef(t.user)}, ${t.relation}, ${formatObjectRef(t.object)})`,
          });
        }
        continue;
      }

      deletedRows.push(deleted[0]!);
    }

    const insertedRows: RawTupleRow[] = [];
    let pending: readonly PreparedWriteRow[] = preparedWrites;
    for (let attempt = 0; pending.length > 0; attempt++) {
      if (attempt === MAX_INSERT_ATTEMPTS) throw insertAttemptsExhausted(tenantId);
      const inserted = await tx
        .insert(wardedTuples)
        .values([...pending])
        .onConflictDoNothing()
        .returning(tupleColumns);
      insertedRows.push(...inserted);

      const skipped = skippedRows(pending, inserted);
      if (skipped.length === 0) break;
      if (onDuplicate === "error") {
        throw new TupleConflictError({
          kind: "duplicate",
          message: `Cannot write duplicate tuple(s) for tenant '${tenantId}'`,
        });
      }
      const stored = await tx
        .select(tupleColumns)
        .from(wardedTuples)
        .where(sameKeySql(tenantId, skipped));
      const gone = compareSkippedRows(skipped, stored);
      if (gone instanceof StoreError || gone instanceof TupleConflictError) throw gone;
      pending = gone;
    }

    if (deletedRows.length === 0 && insertedRows.length === 0) {
      return { version: await readVersion(tx, tenantId), changed: false };
    }

    // The stripe's row lock is held until commit. Taking it before the changelog inserts makes
    // sequence order equal commit order within the stripe, so a reader that resumes from a
    // position in it cannot skip a row that commits later with a smaller sequence.
    const bumped = decodeBumpedVersion(tenantId, await tx.execute(bumpTenantVersionSql(tenantId)));
    if (bumped instanceof StoreError) throw bumped;

    const logRows = [
      ...changelogRows(tenantId, bumped.stripe, "TUPLE_OPERATION_DELETE", deletedRows),
      ...changelogRows(tenantId, bumped.stripe, "TUPLE_OPERATION_WRITE", insertedRows),
    ];
    await tx.insert(wardedChangelog).values(logRows);
    return { version: bumped.version, changed: true };
  } catch (err) {
    if (err instanceof StoreError || err instanceof TupleConflictError) throw err;
    throw new StoreError({ message: "Failed to mutate Warded tuples in transaction", cause: err });
  }
};

/**
 * Execute a Warded tuple batch mutation inside an existing Drizzle async Postgres
 * transaction so domain writes, authorization tuples, changelog rows, and version bumps
 * commit or roll back atomically.
 *
 * All write tuples are validated, frozen, and checked for intra-batch duplicates BEFORE
 * issuing any SQL DELETE or INSERT statement. A batch of several tuples runs in a savepoint, so a
 * caller that catches a conflict and commits keeps none of it.
 */
export async function mutateTuplesInTx(
  tx: AnyPgAsyncTransaction,
  tenantId: string,
  batch: TupleMutationBatch,
): Promise<TupleMutationResult> {
  if (!needsSavepoint(batch)) return applyBatch(tx, tenantId, batch);
  try {
    return await tx.transaction((savepoint) => applyBatch(savepoint, tenantId, batch));
  } catch (err) {
    if (err instanceof StoreError || err instanceof TupleConflictError) throw err;
    throw new StoreError({ message: "Failed to mutate Warded tuples in transaction", cause: err });
  }
}

export function makePgStoreRegistry(db: AnyPgAsyncDatabase): StoreRegistryBackend {
  return {
    async createStore(name, explicitId) {
      const id = explicitId ?? generateStoreId();
      try {
        const rows = await db
          .insert(wardedStores)
          .values({ id, name })
          .returning({
            id: wardedStores.id,
            name: wardedStores.name,
            createdAt: wardedStores.createdAt,
            updatedAt: wardedStores.updatedAt,
          });
        const first = rows[0];
        if (!first) {
          throw new StoreError({
            message: `Insert into warded_stores returned no rows for '${name}'`,
          });
        }
        return storeRowToRecord(first);
      } catch (err) {
        if (err instanceof StoreError) throw err;
        throw new StoreError({ message: `Failed to create store '${name}'`, cause: err });
      }
    },

    async getStore(storeId) {
      try {
        const rows = await db
          .select({
            id: wardedStores.id,
            name: wardedStores.name,
            createdAt: wardedStores.createdAt,
            updatedAt: wardedStores.updatedAt,
          })
          .from(wardedStores)
          .where(eq(wardedStores.id, storeId))
          .limit(1);
        return rows[0] ? storeRowToRecord(rows[0]) : undefined;
      } catch (err) {
        throw new StoreError({ message: `Failed to read store '${storeId}'`, cause: err });
      }
    },

    async listStores(options) {
      const pageSize = parseStrictPageSize(options?.pageSize);
      const offset = parseStrictOffsetToken(options?.continuationToken);
      try {
        const base = db
          .select({
            id: wardedStores.id,
            name: wardedStores.name,
            createdAt: wardedStores.createdAt,
            updatedAt: wardedStores.updatedAt,
          })
          .from(wardedStores);
        const rows = await (options?.name !== undefined
          ? base.where(eq(wardedStores.name, options.name))
          : base
        )
          .orderBy(desc(wardedStores.id))
          .limit(pageSize + 1)
          .offset(offset);
        const hasMore = rows.length > pageSize;
        const pageRows = hasMore ? rows.slice(0, pageSize) : rows;
        const stores = pageRows.map(storeRowToRecord);
        return hasMore ? { stores, continuationToken: String(offset + pageSize) } : { stores };
      } catch (err) {
        if (err instanceof StoreError || err instanceof WardedValidationError) throw err;
        throw new StoreError({ message: "Failed to list stores", cause: err });
      }
    },

    async deleteStore(storeId) {
      try {
        const rows = await db
          .delete(wardedStores)
          .where(eq(wardedStores.id, storeId))
          .returning({ id: wardedStores.id });
        return rows.length > 0;
      } catch (err) {
        throw new StoreError({ message: `Failed to delete store '${storeId}'`, cause: err });
      }
    },
  };
}

export function makePgTupleStore(
  db: AnyPgAsyncDatabase,
  options?: PgStoreOptions,
): TupleStoreBackend {
  const enforceRls = options?.enforceRls ?? false;

  return {
    async readTuples(tenantId) {
      try {
        return await db.transaction(async (tx) => {
          await tx.execute(sql.raw("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"));
          if (enforceRls) await setTransactionTenantContext(tx, tenantId);
          const version = await readVersion(tx, tenantId);
          const tupleRows = await tx
            .select({
              objectType: wardedTuples.objectType,
              objectId: wardedTuples.objectId,
              relation: wardedTuples.relation,
              userRaw: wardedTuples.userRaw,
              conditionName: wardedTuples.conditionName,
              conditionContext: wardedTuples.conditionContext,
            })
            .from(wardedTuples)
            .where(eq(wardedTuples.tenantId, tenantId));

          const tuples = rowsToTuplesSync(tenantId, tupleRows);
          if (tuples instanceof StoreError) throw tuples;
          return { tuples, version };
        });
      } catch (err) {
        if (err instanceof StoreError) throw err;
        throw new StoreError({ message: `Failed to read tuples for tenant '${tenantId}'`, cause: err });
      }
    },

    readTuplesFiltered: (tenantId, filter, pagination) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to read filtered tuples for tenant '${tenantId}'`,
        async (q) => {
          const conditions: SQL[] = [eq(wardedTuples.tenantId, tenantId)];
          if (filter?.user) conditions.push(eq(wardedTuples.userRaw, formatUserRef(filter.user)));
          if (filter?.relation) conditions.push(eq(wardedTuples.relation, filter.relation));
          if (filter?.object) {
            conditions.push(eq(wardedTuples.objectType, filter.object.typeName));
            conditions.push(eq(wardedTuples.objectId, filter.object.id));
          }
          if (filter?.objectType) conditions.push(eq(wardedTuples.objectType, filter.objectType));

          const pageSize = parseStrictPageSize(pagination?.pageSize);
          const offset = parseStrictOffsetToken(pagination?.continuationToken);

          const rows = await q
            .select({
              objectType: wardedTuples.objectType,
              objectId: wardedTuples.objectId,
              relation: wardedTuples.relation,
              userRaw: wardedTuples.userRaw,
              conditionName: wardedTuples.conditionName,
              conditionContext: wardedTuples.conditionContext,
            })
            .from(wardedTuples)
            .where(and(...conditions))
            .orderBy(
              asc(wardedTuples.objectType),
              asc(wardedTuples.objectId),
              asc(wardedTuples.relation),
              asc(wardedTuples.userRaw),
            )
            .limit(pageSize + 1)
            .offset(offset);

          const hasMore = rows.length > pageSize;
          const pageRows = hasMore ? rows.slice(0, pageSize) : rows;
          const tuples = rowsToTuplesSync(tenantId, pageRows);
          if (tuples instanceof StoreError) throw tuples;
          return hasMore
            ? { tuples, continuationToken: String(offset + pageSize) }
            : { tuples };
        },
      ),

    readChanges: (tenantId, options) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to read changelog for tenant '${tenantId}'`,
        async (q) => {
          const cursor = parseChangesToken(options?.continuationToken);
          const query = readChangesSql(tenantId, cursor, parseStrictPageSize(options?.pageSize), {
            type: options?.type,
            startTime: parseStrictStartTime(options?.startTime),
          });
          const decoded = decodeChanges(tenantId, cursor, await q.execute(query));
          if (decoded instanceof StoreError) throw decoded;
          return decoded;
        },
      ),

    getVersion: (tenantId) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to read version for tenant '${tenantId}'`,
        (q) => readVersion(q, tenantId),
      ),

    async mutate(tenantId, batch) {
      try {
        return await db.transaction(async (tx) => {
          if (enforceRls) await setTransactionTenantContext(tx, tenantId);
          return applyBatch(tx, tenantId, batch);
        });
      } catch (err) {
        if (err instanceof StoreError || err instanceof TupleConflictError) throw err;
        throw new StoreError({ message: `Failed to mutate tuples for tenant '${tenantId}'`, cause: err });
      }
    },

    async purgeTenant(tenantId) {
      try {
        await db.transaction(async (tx) => {
          if (enforceRls) await setTransactionTenantContext(tx, tenantId);
          await tx.delete(wardedTuples).where(eq(wardedTuples.tenantId, tenantId));
          await tx.delete(wardedChangelog).where(eq(wardedChangelog.tenantId, tenantId));
          await tx.execute(bumpTenantVersionSql(tenantId));
        });
      } catch (err) {
        if (err instanceof StoreError) throw err;
        throw new StoreError({ message: `Failed to purge tuples for tenant '${tenantId}'`, cause: err });
      }
    },
  };
}

export function makePgModelStore(
  db: AnyPgAsyncDatabase,
  options?: PgStoreOptions,
): ModelStoreBackend {
  const enforceRls = options?.enforceRls ?? false;

  return {
    writeModel: (tenantId, model, dsl) => {
      const id = generateModelId();
      return runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to persist model for tenant '${tenantId}'`,
        async (q) => {
          const rows = await q
            .insert(wardedModels)
            .values({
              id,
              tenantId,
              modelJson: model,
              dsl: dsl ?? null,
            })
            .returning({
              id: wardedModels.id,
              tenantId: wardedModels.tenantId,
              modelJson: wardedModels.modelJson,
              dsl: wardedModels.dsl,
              createdAt: wardedModels.createdAt,
            });
          const first = rows[0];
          if (!first) {
            throw new StoreError({
              message: `Insert into warded_models returned no rows for tenant '${tenantId}'`,
            });
          }
          return modelRowToRecord(first);
        },
      );
    },

    getModel: (tenantId, modelId) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to read model for tenant '${tenantId}'`,
        async (q) => {
          const rows = modelId
            ? await q
                .select({
                  id: wardedModels.id,
                  tenantId: wardedModels.tenantId,
                  modelJson: wardedModels.modelJson,
                  dsl: wardedModels.dsl,
                  createdAt: wardedModels.createdAt,
                })
                .from(wardedModels)
                .where(and(eq(wardedModels.tenantId, tenantId), eq(wardedModels.id, modelId)))
                .limit(1)
            : await q
                .select({
                  id: wardedModels.id,
                  tenantId: wardedModels.tenantId,
                  modelJson: wardedModels.modelJson,
                  dsl: wardedModels.dsl,
                  createdAt: wardedModels.createdAt,
                })
                .from(wardedModels)
                .where(eq(wardedModels.tenantId, tenantId))
                .orderBy(desc(wardedModels.id))
                .limit(1);
          return rows[0] ? modelRowToRecord(rows[0]) : undefined;
        },
      ),

    listModels: (tenantId, pagination) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to list models for tenant '${tenantId}'`,
        async (q) => {
          const pageSize = parseStrictPageSize(pagination?.pageSize);
          const offset = parseStrictOffsetToken(pagination?.continuationToken);
          const rows = await q
            .select({
              id: wardedModels.id,
              tenantId: wardedModels.tenantId,
              modelJson: wardedModels.modelJson,
              dsl: wardedModels.dsl,
              createdAt: wardedModels.createdAt,
            })
            .from(wardedModels)
            .where(eq(wardedModels.tenantId, tenantId))
            .orderBy(desc(wardedModels.id))
            .limit(pageSize + 1)
            .offset(offset);
          const hasMore = rows.length > pageSize;
          const pageRows = hasMore ? rows.slice(0, pageSize) : rows;
          const models = pageRows.map(modelRowToRecord);
          return hasMore
            ? { models, continuationToken: String(offset + pageSize) }
            : { models };
        },
      ),

    purgeTenant: (tenantId) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to purge models for tenant '${tenantId}'`,
        async (q) => {
          await q.delete(wardedModels).where(eq(wardedModels.tenantId, tenantId));
        },
      ),
  };
}

export function makePgAssertionsStore(
  db: AnyPgAsyncDatabase,
  options?: PgStoreOptions,
): AssertionsStoreBackend {
  const enforceRls = options?.enforceRls ?? false;

  return {
    writeAssertions: (tenantId, modelId, assertions) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to persist assertions for tenant '${tenantId}', model '${modelId}'`,
        async (q) => {
          await q
            .insert(wardedAssertions)
            .values({
              tenantId,
              modelId,
              assertionsJson: [...assertions],
            })
            .onConflictDoUpdate({
              target: [wardedAssertions.tenantId, wardedAssertions.modelId],
              set: {
                assertionsJson: [...assertions],
                updatedAt: sql`now()`,
              },
            });
        },
      ),

    readAssertions: (tenantId, modelId) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to read assertions for tenant '${tenantId}', model '${modelId}'`,
        async (q) => {
          const rows = await q
            .select({ assertionsJson: wardedAssertions.assertionsJson })
            .from(wardedAssertions)
            .where(
              and(eq(wardedAssertions.tenantId, tenantId), eq(wardedAssertions.modelId, modelId)),
            )
            .limit(1);
          return rows[0]?.assertionsJson ?? [];
        },
      ),

    purgeTenant: (tenantId) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to purge assertions for tenant '${tenantId}'`,
        async (q) => {
          await q.delete(wardedAssertions).where(eq(wardedAssertions.tenantId, tenantId));
        },
      ),
  };
}

const readTupleSets = async (
  q: PgQueryable,
  tenantId: string,
  reads: readonly TupleRead[],
  includeModelId: boolean,
): Promise<TupleReadResult> => {
  let res: unknown;
  try {
    res = await q.execute(tupleReadsSql(tenantId, reads, includeModelId));
  } catch (cause) {
    throw new StoreError({ message: `Failed to read tuples for tenant '${tenantId}'`, cause });
  }
  const decoded = decodeTupleReads(tenantId, reads, res);
  if (decoded instanceof StoreError) throw decoded;
  return decoded;
};

export function makePgBackendFastPath(
  db: AnyPgAsyncDatabase,
  options?: PgStoreOptions,
): BackendFastPath {
  const enforceRls = options?.enforceRls ?? false;

  return {
    readTupleSets: (tenantId, reads, readOptions) =>
      runTenantScoped(db, tenantId, enforceRls, `Failed to read tuples for tenant '${tenantId}'`, (q) =>
        readTupleSets(q, tenantId, reads, readOptions?.includeModelId ?? false),
      ),

    async withSnapshot(tenantId, use) {
      // What `use` throws is the caller's own error and must not be reported as a store failure.
      let failure: { readonly error: unknown } | undefined;
      try {
        return await db.transaction(async (tx) => {
          await tx.execute(sql.raw("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"));
          if (enforceRls) await setTransactionTenantContext(tx, tenantId);
          try {
            return await use((reads) => readTupleSets(tx, tenantId, reads, false));
          } catch (error) {
            failure = { error };
            throw error;
          }
        });
      } catch (err) {
        if (failure) throw failure.error;
        if (err instanceof StoreError) throw err;
        throw new StoreError({
          message: `Failed to read a snapshot of tenant '${tenantId}'`,
          cause: err,
        });
      }
    },

    readVersionAndLatestModelId: (tenantId, includeModelId) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to read check metadata for tenant '${tenantId}'`,
        async (q) => {
          const modelExpr = includeModelId
            ? sql`(SELECT id FROM warded_models WHERE tenant_id = ${tenantId} ORDER BY id DESC LIMIT 1)`
            : sql`NULL::text`;
          const res = await q.execute(
            sql`SELECT
              ${tenantVersionSql(tenantId)} AS version,
              ${modelExpr} AS latest_model_id`,
          );
          const rows = decodeExecutedRowsSync(res, "readVersionAndLatestModelId");
          if (rows instanceof StoreError) throw rows;
          const row = rows[0];
          if (!row) {
            throw new StoreError({
              message: `readVersionAndLatestModelId returned no rows for tenant '${tenantId}'`,
            });
          }
          const version = decodeSafePgVersionSync(row.version, "readVersionAndLatestModelId");
          if (version instanceof StoreError) throw version;
          let latestModelId: string | undefined;
          if (row.latest_model_id !== null && row.latest_model_id !== undefined) {
            if (typeof row.latest_model_id !== "string") {
              throw new StoreError({
                message: `Malformed latest_model_id in readVersionAndLatestModelId for tenant '${tenantId}'`,
              });
            }
            latestModelId = row.latest_model_id;
          }
          return {
            version,
            ...(latestModelId !== undefined ? { modelId: latestModelId } : {}),
          };
        },
      ),

    async deleteStoreAtomic(storeId) {
      try {
        return await db.transaction(async (tx) => {
          const deleted = await tx
            .delete(wardedStores)
            .where(eq(wardedStores.id, storeId))
            .returning({ id: wardedStores.id });
          if (deleted.length === 0) return false;
          if (enforceRls) await setTransactionTenantContext(tx, storeId);
          await tx.delete(wardedTuples).where(eq(wardedTuples.tenantId, storeId));
          await tx.delete(wardedChangelog).where(eq(wardedChangelog.tenantId, storeId));
          await tx.delete(wardedModels).where(eq(wardedModels.tenantId, storeId));
          await tx.delete(wardedAssertions).where(eq(wardedAssertions.tenantId, storeId));
          await tx.delete(wardedTenants).where(eq(wardedTenants.tenantId, storeId));
          return true;
        });
      } catch (err) {
        if (err instanceof StoreError) throw err;
        throw new StoreError({ message: `Failed to delete store '${storeId}'`, cause: err });
      }
    },
  };
}

export async function migrateDatabase(
  db: PostgresDatabase<any>,
  migrationsFolder: string = DEFAULT_MIGRATIONS_FOLDER,
): Promise<void> {
  try {
    await drizzleMigrate(db, { migrationsFolder });
  } catch (cause) {
    throw new StoreError({ message: "Failed to run Warded Drizzle migrations", cause });
  }
}

export interface PgWardedStore extends WardedStore {
  readonly db: AnyPgAsyncDatabase;
  readonly migrate: (migrationsFolder?: string) => Promise<void>;
  readonly enableRls: () => Promise<void>;
  readonly inTx: (
    tx: AnyPgAsyncTransaction,
    tenantId: string,
    batch: TupleMutationBatch,
  ) => Promise<TupleMutationResult>;
}

export interface PgMakeBaseOptions extends PgStoreOptions {
  readonly migrate?: boolean;
  readonly migrationsFolder?: string;
  readonly enableRls?: boolean;
}

export type PgMakeOptions =
  | (PgMakeBaseOptions & { readonly db: AnyPgAsyncDatabase })
  | (PgMakeBaseOptions & {
      readonly url: string;
      readonly ssl?: boolean | "require" | "verify-ca" | "verify-full";
      readonly maxConnections?: number;
      readonly applicationName?: string;
    })
  | (PgMakeBaseOptions & { readonly pglite: PostgresPgliteConnection });

/**
 * Wrap an existing Drizzle async Postgres database into a `PgWardedStore` synchronously.
 */
export function fromDb(
  db: AnyPgAsyncDatabase,
  options?: PgStoreOptions & { readonly dispose?: () => Promise<void> | void },
): PgWardedStore {
  return {
    db,
    stores: makePgStoreRegistry(db),
    tuples: makePgTupleStore(db, options),
    models: makePgModelStore(db, options),
    assertions: makePgAssertionsStore(db, options),
    fastPath: makePgBackendFastPath(db, options),
    migrate: (folder) => migrateDatabase(db as PostgresDatabase<any>, folder),
    enableRls: () => enableTenantRls(db),
    inTx: mutateTuplesInTx,
    ...(options?.dispose ? { dispose: options.dispose } : {}),
  };
}

/**
 * Create a pure-Promise Postgres-backed `PgWardedStore` (zero `effect` dependency).
 * Pass the returned store into `Warded.make({ schema, store })`.
 */
export async function make(options: PgMakeOptions): Promise<PgWardedStore> {
  let db: AnyPgAsyncDatabase;
  let disposeFn: (() => Promise<void>) | undefined;

  if ("db" in options) {
    db = options.db;
  } else if ("pglite" in options) {
    const pgDb = drizzlePglite({ connection: options.pglite });
    db = pgDb;
    disposeFn = async () => {
      if (pgDb.$client && typeof pgDb.$client.end === "function") {
        await pgDb.$client.end();
      }
    };
  } else {
    const pgDb = drizzlePostgres({
      connection: {
        url: options.url,
        ...(options.ssl !== undefined ? { ssl: options.ssl } : {}),
        ...(options.maxConnections !== undefined ? { max: options.maxConnections } : {}),
        ...(options.applicationName !== undefined
          ? { applicationName: options.applicationName }
          : {}),
      },
    });
    db = pgDb;
    disposeFn = async () => {
      if (pgDb.$client && typeof pgDb.$client.end === "function") {
        await pgDb.$client.end();
      }
    };
  }

  const store = fromDb(db, {
    ...(options.enforceRls !== undefined ? { enforceRls: options.enforceRls } : {}),
    ...(disposeFn !== undefined ? { dispose: disposeFn } : {}),
  });

  try {
    if (options.migrate) {
      await store.migrate(options.migrationsFolder);
    }
    if (options.enableRls) {
      await store.enableRls();
    }
    return store;
  } catch (err) {
    if (disposeFn) await disposeFn().catch(() => {});
    throw err;
  }
}

export const inTx = mutateTuplesInTx;
export const migrate = migrateDatabase;
export const enableRls = enableTenantRls;
export const setTenantContext = setTransactionTenantContext;
export { DEFAULT_MIGRATIONS_FOLDER, WARDED_RLS_STATEMENTS } from "./shared.ts";
