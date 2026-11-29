import { and, asc, desc, eq, gte, gt, sql, type SQL } from "drizzle-orm";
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
  type TupleStoreBackend,
  type WardedStore,
} from "../store.ts";
import {
  formatObjectRef,
  formatUserRef,
  type TupleChange,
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
  decodeExecutedRowsSync,
  decodeSafePgVersionSync,
  decodeTuplesJsonAggregateSync,
  DEFAULT_MIGRATIONS_FOLDER,
  HISTORICAL_CHANGELOG_READ_OPTIONS,
  modelRowToRecord,
  prepareWriteRowsSync,
  rowsToTuplesSync,
  rowToTupleSync,
  storeRowToRecord,
  WARDED_RLS_SPECS,
  type PgStoreOptions,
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

/**
 * Execute a Warded tuple batch mutation inside an existing Drizzle async Postgres
 * transaction so domain writes, authorization tuples, changelog rows, and version bumps
 * commit or roll back atomically.
 *
 * All write tuples are validated, frozen, and checked for intra-batch duplicates BEFORE
 * issuing any SQL DELETE or INSERT statement.
 */
export async function mutateTuplesInTx(
  tx: AnyPgAsyncTransaction,
  tenantId: string,
  batch: TupleMutationBatch,
): Promise<{ readonly version: number }> {
  const onDuplicate = batch.onDuplicate ?? "ignore";
  const onMissing = batch.onMissing ?? "ignore";

  const writes = batch.writes ?? [];
  const preparedWrites =
    writes.length > 0 ? prepareWriteRowsSync(tenantId, writes, onDuplicate) : [];
  if (preparedWrites instanceof StoreError || preparedWrites instanceof TupleConflictError) {
    throw preparedWrites;
  }

  try {
    const deletedChangelogRows: {
      tenantId: string;
      operation: "TUPLE_OPERATION_DELETE";
      objectType: string;
      objectId: string;
      relation: string;
      userRaw: string;
      conditionName: string | null;
      conditionContext: Readonly<Record<string, unknown>> | null;
    }[] = [];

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
        .returning({
          objectType: wardedTuples.objectType,
          objectId: wardedTuples.objectId,
          relation: wardedTuples.relation,
          userRaw: wardedTuples.userRaw,
          conditionName: wardedTuples.conditionName,
          conditionContext: wardedTuples.conditionContext,
        });

      if (deleted.length === 0) {
        if (onMissing === "error") {
          throw new TupleConflictError({
            kind: "missing",
            message: `Cannot delete missing tuple (${formatUserRef(t.user)}, ${t.relation}, ${formatObjectRef(t.object)})`,
          });
        }
        continue;
      }

      const row = deleted[0]!;
      deletedChangelogRows.push({
        tenantId,
        operation: "TUPLE_OPERATION_DELETE",
        objectType: row.objectType,
        objectId: row.objectId,
        relation: row.relation,
        userRaw: row.userRaw,
        conditionName: row.conditionName,
        conditionContext: row.conditionContext,
      });
    }

    if (deletedChangelogRows.length > 0) {
      await tx.insert(wardedChangelog).values(deletedChangelogRows);
    }

    if (preparedWrites.length > 0) {
      const inserted = await tx
        .insert(wardedTuples)
        .values(preparedWrites)
        .onConflictDoNothing()
        .returning({
          objectType: wardedTuples.objectType,
          objectId: wardedTuples.objectId,
          relation: wardedTuples.relation,
          userRaw: wardedTuples.userRaw,
          conditionName: wardedTuples.conditionName,
          conditionContext: wardedTuples.conditionContext,
        });

      if (onDuplicate === "error" && inserted.length < preparedWrites.length) {
        throw new TupleConflictError({
          kind: "duplicate",
          message: `Cannot write duplicate tuple(s) for tenant '${tenantId}'`,
        });
      }

      if (inserted.length > 0) {
        await tx.insert(wardedChangelog).values(
          inserted.map((row) => ({
            tenantId,
            operation: "TUPLE_OPERATION_WRITE" as const,
            objectType: row.objectType,
            objectId: row.objectId,
            relation: row.relation,
            userRaw: row.userRaw,
            conditionName: row.conditionName,
            conditionContext: row.conditionContext,
          })),
        );
      }
    }

    const rows = await tx
      .insert(wardedTenants)
      .values({ tenantId, version: 1 })
      .onConflictDoUpdate({
        target: wardedTenants.tenantId,
        set: {
          version: sql`${wardedTenants.version} + 1`,
          updatedAt: sql`now()`,
        },
      })
      .returning({ version: wardedTenants.version });

    const nextVersion = rows[0]?.version;
    if (nextVersion === undefined) {
      throw new StoreError({
        message: `Failed to bump consistency version for tenant '${tenantId}'`,
      });
    }
    return { version: nextVersion };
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
          const tenantRows = await tx
            .select({ version: wardedTenants.version })
            .from(wardedTenants)
            .where(eq(wardedTenants.tenantId, tenantId));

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
          return {
            tuples,
            version: tenantRows[0]?.version ?? 0,
          };
        });
      } catch (err) {
        if (err instanceof StoreError) throw err;
        throw new StoreError({ message: `Failed to read tuples for tenant '${tenantId}'`, cause: err });
      }
    },

    readTuplesByObjectRelation: (tenantId, object, relation) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to read indexed tuples (${formatObjectRef(object)}#${relation}) for tenant '${tenantId}'`,
        async (q) => {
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
            .where(
              and(
                eq(wardedTuples.tenantId, tenantId),
                eq(wardedTuples.objectType, object.typeName),
                eq(wardedTuples.objectId, object.id),
                eq(wardedTuples.relation, relation),
              ),
            );
          const tuples = rowsToTuplesSync(tenantId, rows);
          if (tuples instanceof StoreError) throw tuples;
          return tuples;
        },
      ),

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
          const conditions: SQL[] = [eq(wardedChangelog.tenantId, tenantId)];
          if (options?.type) conditions.push(eq(wardedChangelog.objectType, options.type));
          const startDate = parseStrictStartTime(options?.startTime);
          if (startDate !== undefined) {
            conditions.push(gte(wardedChangelog.createdAt, startDate));
          }
          const afterSeq = parseStrictOffsetToken(options?.continuationToken);
          if (afterSeq > 0) conditions.push(gt(wardedChangelog.sequence, afterSeq));

          const pageSize = parseStrictPageSize(options?.pageSize);

          const rows = await q
            .select({
              sequence: wardedChangelog.sequence,
              operation: wardedChangelog.operation,
              objectType: wardedChangelog.objectType,
              objectId: wardedChangelog.objectId,
              relation: wardedChangelog.relation,
              userRaw: wardedChangelog.userRaw,
              conditionName: wardedChangelog.conditionName,
              conditionContext: wardedChangelog.conditionContext,
              createdAt: wardedChangelog.createdAt,
            })
            .from(wardedChangelog)
            .where(and(...conditions))
            .orderBy(asc(wardedChangelog.sequence))
            .limit(pageSize + 1);

          const hasMore = rows.length > pageSize;
          const pageRows = hasMore ? rows.slice(0, pageSize) : rows;
          const changes: TupleChange[] = [];
          for (const row of pageRows) {
            const tuple = rowToTupleSync(tenantId, row, HISTORICAL_CHANGELOG_READ_OPTIONS);
            if (tuple instanceof StoreError) throw tuple;
            changes.push({
              sequence: row.sequence,
              operation: row.operation,
              tuple,
              timestamp: row.createdAt.toISOString(),
            });
          }
          const last = changes[changes.length - 1];
          return hasMore && last
            ? { changes, continuationToken: String(last.sequence) }
            : { changes };
        },
      ),

    getVersion: (tenantId) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to read version for tenant '${tenantId}'`,
        async (q) => {
          const rows = await q
            .select({ version: wardedTenants.version })
            .from(wardedTenants)
            .where(eq(wardedTenants.tenantId, tenantId));
          return rows[0]?.version ?? 0;
        },
      ),

    async mutate(tenantId, batch) {
      try {
        return await db.transaction(async (tx) => {
          if (enforceRls) await setTransactionTenantContext(tx, tenantId);
          return mutateTuplesInTx(tx, tenantId, batch);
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
          await tx
            .insert(wardedTenants)
            .values({ tenantId, version: 1 })
            .onConflictDoUpdate({
              target: wardedTenants.tenantId,
              set: {
                version: sql`${wardedTenants.version} + 1`,
                updatedAt: sql`now()`,
              },
            });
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

export function makePgBackendFastPath(
  db: AnyPgAsyncDatabase,
  options?: PgStoreOptions,
): BackendFastPath {
  const enforceRls = options?.enforceRls ?? false;

  return {
    readCheckBootstrap: (tenantId, object, relation, modelId) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to bootstrap check (${formatObjectRef(object)}#${relation}) for tenant '${tenantId}'`,
        async (q) => {
          const modelExpr =
            modelId === undefined
              ? sql`(SELECT id FROM warded_models WHERE tenant_id = ${tenantId} ORDER BY id DESC LIMIT 1)`
              : sql`NULL::text`;
          const res = await q.execute(
            sql`SELECT
              COALESCE((SELECT version FROM warded_tenants WHERE tenant_id = ${tenantId} LIMIT 1), 0)::bigint AS version,
              ${modelExpr} AS latest_model_id,
              COALESCE(
                (SELECT json_agg(json_build_array(object_type, object_id, relation, user_raw, condition_name, condition_context))
                 FROM warded_tuples
                 WHERE tenant_id = ${tenantId}
                   AND object_type = ${object.typeName}
                   AND object_id = ${object.id}
                   AND relation = ${relation}),
                '[]'::json
              ) AS tuples_json`,
          );
          const rows = decodeExecutedRowsSync(res, "readCheckBootstrap");
          if (rows instanceof StoreError) throw rows;
          const row = rows[0];
          if (!row) {
            throw new StoreError({
              message: `readCheckBootstrap returned no rows for tenant '${tenantId}'`,
            });
          }
          const version = decodeSafePgVersionSync(row.version, "readCheckBootstrap");
          if (version instanceof StoreError) throw version;
          let latestModelId: string | undefined;
          if (row.latest_model_id !== null && row.latest_model_id !== undefined) {
            if (typeof row.latest_model_id !== "string") {
              throw new StoreError({
                message: `Malformed latest_model_id in readCheckBootstrap for tenant '${tenantId}'`,
              });
            }
            latestModelId = row.latest_model_id;
          }
          const tuples = decodeTuplesJsonAggregateSync(tenantId, row.tuples_json);
          if (tuples instanceof StoreError) throw tuples;
          return {
            version,
            ...(latestModelId !== undefined ? { modelId: latestModelId } : {}),
            tuples,
          };
        },
      ),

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
              COALESCE((SELECT version FROM warded_tenants WHERE tenant_id = ${tenantId} LIMIT 1), 0)::bigint AS version,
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
  ) => Promise<{ readonly version: number }>;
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
