import { fileURLToPath } from "node:url";
import { and, asc, desc, eq, gte, gt, sql, type SQL } from "drizzle-orm";
import * as PgDrizzle from "drizzle-orm/postgres/effect";
import type {
  EffectPostgresDatabase,
  EffectPostgresTransaction,
} from "drizzle-orm/postgres/effect";
import { migrate } from "drizzle-orm/postgres/effect/migrator";
import type { DrizzlePostgresClient } from "drizzle-orm/postgres/client/effect/core";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import {
  AssertionsStore,
  formatObjectRef,
  formatUserRef,
  generateModelId,
  generateStoreId,
  ModelStore,
  parseUserRef,
  StoreError,
  StoreRegistry,
  TupleConflictError,
  TupleStore,
  WardedLive,
  type AssertionsStoreShape,
  type ModelRecord,
  type ModelStoreShape,
  type StoreRecord,
  type StoreRegistryShape,
  type Tuple,
  type TupleChange,
  type TupleMutationBatch,
  type TupleStoreShape,
  type Warded,
} from "warded";
import { setTransactionTenantContext } from "./rls.ts";
import {
  wardedAssertions,
  wardedChangelog,
  wardedModels,
  wardedStores,
  wardedTenants,
  wardedTuples,
} from "./schema.ts";

export type PgClientService = DrizzlePostgresClient.DrizzlePostgresClient;

export interface PgStoreOptions {
  /**
   * When `true`, every tenant-scoped query runs inside a Postgres transaction
   * with `SELECT set_config('app.tenant_id', $tenantId, true)` so Postgres
   * Row-Level Security policies are enforced automatically under non-superuser roles.
   */
  readonly enforceRls?: boolean;
}

export const DEFAULT_MIGRATIONS_FOLDER = fileURLToPath(
  new URL("../drizzle", import.meta.url),
);

const toStoreError = (message: string) => (cause: unknown) =>
  new StoreError({ message, cause });

const parseOffsetToken = (token?: string): number => {
  if (!token) return 0;
  const parsed = Number.parseInt(token, 10);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
};

type PgQueryable = EffectPostgresDatabase<any> | EffectPostgresTransaction<any>;

const runTenantScoped = <A, E>(
  db: EffectPostgresDatabase<any>,
  tenantId: string,
  enforceRls: boolean,
  errorMsg: string,
  fn: (q: PgQueryable) => Effect.Effect<A, E>,
): Effect.Effect<A, StoreError | Extract<E, TupleConflictError>> => {
  const exec = enforceRls
    ? db.transaction((tx) =>
        Effect.gen(function* () {
          yield* setTransactionTenantContext(tx, tenantId);
          return yield* fn(tx);
        }),
      )
    : fn(db);

  return exec.pipe(
    Effect.mapError((err): StoreError | Extract<E, TupleConflictError> => {
      if (err instanceof StoreError) return err;
      if (err instanceof TupleConflictError) return err as Extract<E, TupleConflictError>;
      return new StoreError({ message: errorMsg, cause: err });
    }),
  );
};

interface RawTupleRow {
  readonly objectType: string;
  readonly objectId: string;
  readonly relation: string;
  readonly userRaw: string;
  readonly conditionName: string | null;
  readonly conditionContext: Readonly<Record<string, unknown>> | null;
}

const rowToTupleSync = (tenantId: string, row: RawTupleRow): Tuple | StoreError => {
  const user = parseUserRef(row.userRaw);
  if (!user) {
    return new StoreError({
      message: `Corrupt stored user reference '${row.userRaw}' for tenant '${tenantId}'`,
    });
  }
  const condition =
    row.conditionName !== null
      ? row.conditionContext !== null
        ? { name: row.conditionName, context: row.conditionContext }
        : { name: row.conditionName }
      : undefined;
  return {
    object: { typeName: row.objectType, id: row.objectId },
    relation: row.relation,
    user,
    ...(condition !== undefined ? { condition } : {}),
  };
};

const rowToTuple = (tenantId: string, row: RawTupleRow): Effect.Effect<Tuple, StoreError> => {
  const res = rowToTupleSync(tenantId, row);
  return res instanceof StoreError ? Effect.fail(res) : Effect.succeed(res);
};

const rowsToTuples = (
  tenantId: string,
  rows: readonly RawTupleRow[],
): Effect.Effect<Tuple[], StoreError> => {
  const out: Tuple[] = new Array(rows.length);
  for (let i = 0; i < rows.length; i++) {
    const res = rowToTupleSync(tenantId, rows[i]!);
    if (res instanceof StoreError) return Effect.fail(res);
    out[i] = res;
  }
  return Effect.succeed(out);
};

const extractExecutedRows = (res: unknown): readonly Record<string, unknown>[] => {
  if (Array.isArray(res)) return res as readonly Record<string, unknown>[];
  if (res && typeof res === "object" && "rows" in res && Array.isArray((res as { rows: unknown }).rows)) {
    return (res as { rows: readonly Record<string, unknown>[] }).rows;
  }
  return [];
};

/**
 * Execute a Warded tuple batch mutation inside an existing Drizzle v1 Effect
 * Postgres transaction so domain writes, authorization tuples, changelog rows,
 * and version bumps commit or roll back atomically.
 */
export const mutateTuplesInTx = (
  tx: EffectPostgresTransaction<any>,
  tenantId: string,
  batch: TupleMutationBatch,
): Effect.Effect<{ readonly version: number }, StoreError | TupleConflictError> =>
  Effect.gen(function* () {
    const onDuplicate = batch.onDuplicate ?? "ignore";
    const onMissing = batch.onMissing ?? "ignore";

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
      const deleted = yield* tx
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
          return yield* Effect.fail(
            new TupleConflictError({
              kind: "missing",
              message: `Cannot delete missing tuple (${formatUserRef(t.user)}, ${t.relation}, ${formatObjectRef(t.object)})`,
            }),
          );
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
      yield* tx.insert(wardedChangelog).values(deletedChangelogRows);
    }

    // Multi-row batched INSERT into `warded_tuples` + single batched INSERT into `warded_changelog`
    const writes = batch.writes ?? [];
    if (writes.length > 0) {
      const seenWriteKeys = new Set<string>();
      const dedupedRows: {
        tenantId: string;
        objectType: string;
        objectId: string;
        relation: string;
        userRaw: string;
        conditionName: string | null;
        conditionContext: Readonly<Record<string, unknown>> | null;
      }[] = [];

      for (const t of writes) {
        const userRaw = formatUserRef(t.user);
        const key = `${t.object.typeName}:${t.object.id}\0${t.relation}\0${userRaw}`;
        if (seenWriteKeys.has(key)) {
          if (onDuplicate === "error") {
            return yield* Effect.fail(
              new TupleConflictError({
                kind: "duplicate",
                message: `Cannot write duplicate tuple (${userRaw}, ${t.relation}, ${formatObjectRef(t.object)})`,
              }),
            );
          }
          continue;
        }
        seenWriteKeys.add(key);
        dedupedRows.push({
          tenantId,
          objectType: t.object.typeName,
          objectId: t.object.id,
          relation: t.relation,
          userRaw,
          conditionName: t.condition?.name ?? null,
          conditionContext: t.condition?.context ?? null,
        });
      }

      const inserted = yield* tx
        .insert(wardedTuples)
        .values(dedupedRows)
        .onConflictDoNothing()
        .returning({
          objectType: wardedTuples.objectType,
          objectId: wardedTuples.objectId,
          relation: wardedTuples.relation,
          userRaw: wardedTuples.userRaw,
          conditionName: wardedTuples.conditionName,
          conditionContext: wardedTuples.conditionContext,
        });

      if (onDuplicate === "error" && inserted.length < dedupedRows.length) {
        return yield* Effect.fail(
          new TupleConflictError({
            kind: "duplicate",
            message: `Cannot write duplicate tuple(s) for tenant '${tenantId}'`,
          }),
        );
      }

      if (inserted.length > 0) {
        yield* tx.insert(wardedChangelog).values(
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

    const rows = yield* tx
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
      return yield* Effect.fail(
        new StoreError({ message: `Failed to bump consistency version for tenant '${tenantId}'` }),
      );
    }
    return { version: nextVersion };
  }).pipe(
    Effect.mapError((err) =>
      err instanceof StoreError || err instanceof TupleConflictError
        ? err
        : new StoreError({ message: "Failed to mutate Warded tuples in transaction", cause: err }),
    ),
  );

const storeRowToRecord = (row: {
  readonly id: string;
  readonly name: string;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}): StoreRecord => ({
  id: row.id,
  name: row.name,
  createdAt: row.createdAt.toISOString(),
  updatedAt: row.updatedAt.toISOString(),
});

export const makePgStoreRegistry = (db: EffectPostgresDatabase<any>): StoreRegistryShape => ({
  createStore: (name, explicitId) => {
    const id = explicitId ?? generateStoreId();
    return db
      .insert(wardedStores)
      .values({ id, name })
      .returning({
        id: wardedStores.id,
        name: wardedStores.name,
        createdAt: wardedStores.createdAt,
        updatedAt: wardedStores.updatedAt,
      })
      .pipe(
        Effect.map((rows) => storeRowToRecord(rows[0]!)),
        Effect.mapError(toStoreError(`Failed to create store '${name}'`)),
      );
  },

  getStore: (storeId) =>
    db
      .select({
        id: wardedStores.id,
        name: wardedStores.name,
        createdAt: wardedStores.createdAt,
        updatedAt: wardedStores.updatedAt,
      })
      .from(wardedStores)
      .where(eq(wardedStores.id, storeId))
      .limit(1)
      .pipe(
        Effect.map((rows) => (rows[0] ? storeRowToRecord(rows[0]) : undefined)),
        Effect.mapError(toStoreError(`Failed to read store '${storeId}'`)),
      ),

  listStores: (options) => {
    const pageSize = Math.max(1, options?.pageSize ?? 50);
    const offset = parseOffsetToken(options?.continuationToken);
    const base = db
      .select({
        id: wardedStores.id,
        name: wardedStores.name,
        createdAt: wardedStores.createdAt,
        updatedAt: wardedStores.updatedAt,
      })
      .from(wardedStores);

    const query = (options?.name !== undefined ? base.where(eq(wardedStores.name, options.name)) : base)
      .orderBy(desc(wardedStores.id))
      .limit(pageSize + 1)
      .offset(offset);

    return query.pipe(
      Effect.map((rows) => {
        const hasMore = rows.length > pageSize;
        const pageRows = hasMore ? rows.slice(0, pageSize) : rows;
        const stores = pageRows.map(storeRowToRecord);
        return hasMore
          ? { stores, continuationToken: String(offset + pageSize) }
          : { stores };
      }),
      Effect.mapError(toStoreError("Failed to list stores")),
    );
  },

  deleteStore: (storeId) =>
    db
      .delete(wardedStores)
      .where(eq(wardedStores.id, storeId))
      .returning({ id: wardedStores.id })
      .pipe(
        Effect.map((rows) => rows.length > 0),
        Effect.mapError(toStoreError(`Failed to delete store '${storeId}'`)),
      ),
});

export const makePgTupleStore = (
  db: EffectPostgresDatabase<any>,
  options?: PgStoreOptions,
): TupleStoreShape => {
  const enforceRls = options?.enforceRls ?? false;

  return {
    readTuples: (tenantId) =>
      db
        .transaction((tx) =>
          Effect.gen(function* () {
            if (enforceRls) yield* setTransactionTenantContext(tx, tenantId);
            const tenantRows = yield* tx
              .select({ version: wardedTenants.version })
              .from(wardedTenants)
              .where(eq(wardedTenants.tenantId, tenantId));

            const tupleRows = yield* tx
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

            const tuples = yield* rowsToTuples(tenantId, tupleRows);
            return {
              tuples,
              version: tenantRows[0]?.version ?? 0,
            };
          }),
        )
        .pipe(
          Effect.mapError((err) =>
            err instanceof StoreError
              ? err
              : new StoreError({ message: `Failed to read tuples for tenant '${tenantId}'`, cause: err }),
          ),
        ),

    readCheckBootstrap: (tenantId, object, relation, modelId) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to bootstrap check (${formatObjectRef(object)}#${relation}) for tenant '${tenantId}'`,
        (q) => {
          const modelExpr =
            modelId === undefined
              ? sql`(SELECT id FROM warded_models WHERE tenant_id = ${tenantId} ORDER BY id DESC LIMIT 1)`
              : sql`NULL::text`;
          return q
            .execute(
              sql`SELECT
                COALESCE((SELECT version FROM warded_tenants WHERE tenant_id = ${tenantId} LIMIT 1), 0)::int AS version,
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
            )
            .pipe(
              Effect.flatMap((res) => {
                const row = extractExecutedRows(res)[0];
                const version = Number(row?.version ?? 0);
                const latestModelId =
                  typeof row?.latest_model_id === "string" ? row.latest_model_id : undefined;
                const rawJson = row?.tuples_json;
                const decoded: unknown =
                  typeof rawJson === "string" ? JSON.parse(rawJson) : rawJson;
                const tuples: Tuple[] = [];
                if (Array.isArray(decoded)) {
                  for (let i = 0; i < decoded.length; i++) {
                    const entry = decoded[i] as [
                      string,
                      string,
                      string,
                      string,
                      string | null,
                      Readonly<Record<string, unknown>> | null,
                    ];
                    const parsed = rowToTupleSync(tenantId, {
                      objectType: entry[0],
                      objectId: entry[1],
                      relation: entry[2],
                      userRaw: entry[3],
                      conditionName: entry[4],
                      conditionContext: entry[5],
                    });
                    if (parsed instanceof StoreError) return Effect.fail(parsed);
                    tuples.push(parsed);
                  }
                }
                return Effect.succeed({
                  version,
                  ...(latestModelId !== undefined ? { modelId: latestModelId } : {}),
                  tuples,
                });
              }),
            );
        },
      ),

    readVersionAndLatestModelId: (tenantId, includeModelId) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to read check metadata for tenant '${tenantId}'`,
        (q) => {
          const modelExpr = includeModelId
            ? sql`(SELECT id FROM warded_models WHERE tenant_id = ${tenantId} ORDER BY id DESC LIMIT 1)`
            : sql`NULL::text`;
          return q
            .execute(
              sql`SELECT
                COALESCE((SELECT version FROM warded_tenants WHERE tenant_id = ${tenantId} LIMIT 1), 0)::int AS version,
                ${modelExpr} AS latest_model_id`,
            )
            .pipe(
              Effect.map((res) => {
                const row = extractExecutedRows(res)[0];
                const version = Number(row?.version ?? 0);
                const latestModelId =
                  typeof row?.latest_model_id === "string" ? row.latest_model_id : undefined;
                return {
                  version,
                  ...(latestModelId !== undefined ? { modelId: latestModelId } : {}),
                };
              }),
            );
        },
      ),

    readTuplesByObjectRelation: (tenantId, object, relation) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to read indexed tuples (${formatObjectRef(object)}#${relation}) for tenant '${tenantId}'`,
        (q) =>
          q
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
            )
            .pipe(Effect.flatMap((rows) => rowsToTuples(tenantId, rows))),
      ),

    readTuplesFiltered: (tenantId, filter, pagination) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to read filtered tuples for tenant '${tenantId}'`,
        (q) =>
          Effect.gen(function* () {
            const conditions: SQL[] = [eq(wardedTuples.tenantId, tenantId)];
            if (filter?.user) conditions.push(eq(wardedTuples.userRaw, formatUserRef(filter.user)));
            if (filter?.relation) conditions.push(eq(wardedTuples.relation, filter.relation));
            if (filter?.object) {
              conditions.push(eq(wardedTuples.objectType, filter.object.typeName));
              conditions.push(eq(wardedTuples.objectId, filter.object.id));
            }
            if (filter?.objectType) conditions.push(eq(wardedTuples.objectType, filter.objectType));

            const pageSize = Math.max(1, pagination?.pageSize ?? 50);
            const offset = parseOffsetToken(pagination?.continuationToken);

            const rows = yield* q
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
            const tuples = yield* rowsToTuples(tenantId, pageRows);
            return hasMore
              ? { tuples, continuationToken: String(offset + pageSize) }
              : { tuples };
          }),
      ),

    readChanges: (tenantId, options) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to read changelog for tenant '${tenantId}'`,
        (q) =>
          Effect.gen(function* () {
            const conditions: SQL[] = [eq(wardedChangelog.tenantId, tenantId)];
            if (options?.type) conditions.push(eq(wardedChangelog.objectType, options.type));
            if (options?.startTime) {
              const dt = new Date(options.startTime);
              if (Number.isFinite(dt.getTime())) {
                conditions.push(gte(wardedChangelog.createdAt, dt));
              }
            }
            const afterSeq = parseOffsetToken(options?.continuationToken);
            if (afterSeq > 0) conditions.push(gt(wardedChangelog.sequence, afterSeq));

            const pageSize = Math.max(1, options?.pageSize ?? 50);

            const rows = yield* q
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
              const tuple = yield* rowToTuple(tenantId, row);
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
          }),
      ),

    getVersion: (tenantId) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to read version for tenant '${tenantId}'`,
        (q) =>
          q
            .select({ version: wardedTenants.version })
            .from(wardedTenants)
            .where(eq(wardedTenants.tenantId, tenantId))
            .pipe(Effect.map((rows) => rows[0]?.version ?? 0)),
      ),

    mutate: (tenantId, batch) =>
      db
        .transaction((tx) =>
          Effect.gen(function* () {
            if (enforceRls) yield* setTransactionTenantContext(tx, tenantId);
            return yield* mutateTuplesInTx(tx, tenantId, batch);
          }),
        )
        .pipe(
          Effect.mapError((err) =>
            err instanceof StoreError || err instanceof TupleConflictError
              ? err
              : new StoreError({ message: `Failed to mutate tuples for tenant '${tenantId}'`, cause: err }),
          ),
        ),

    purgeTenant: (tenantId) =>
      db
        .transaction((tx) =>
          Effect.gen(function* () {
            if (enforceRls) yield* setTransactionTenantContext(tx, tenantId);
            yield* tx.delete(wardedTuples).where(eq(wardedTuples.tenantId, tenantId));
            yield* tx.delete(wardedChangelog).where(eq(wardedChangelog.tenantId, tenantId));
            yield* tx
              .insert(wardedTenants)
              .values({ tenantId, version: 1 })
              .onConflictDoUpdate({
                target: wardedTenants.tenantId,
                set: {
                  version: sql`${wardedTenants.version} + 1`,
                  updatedAt: sql`now()`,
                },
              });
          }),
        )
        .pipe(
          Effect.asVoid,
          Effect.mapError(toStoreError(`Failed to purge tuples for tenant '${tenantId}'`)),
        ),
  };
};

const modelRowToRecord = (row: {
  readonly id: string;
  readonly tenantId: string;
  readonly modelJson: ModelRecord["model"];
  readonly dsl: string | null;
  readonly createdAt: Date;
}): ModelRecord => ({
  id: row.id,
  tenantId: row.tenantId,
  model: row.modelJson,
  ...(row.dsl !== null ? { dsl: row.dsl } : {}),
  createdAt: row.createdAt.toISOString(),
});

export const makePgModelStore = (
  db: EffectPostgresDatabase<any>,
  options?: PgStoreOptions,
): ModelStoreShape => {
  const enforceRls = options?.enforceRls ?? false;

  return {
    writeModel: (tenantId, model, dsl) => {
      const id = generateModelId();
      return runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to persist model for tenant '${tenantId}'`,
        (q) =>
          q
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
            })
            .pipe(Effect.map((rows) => modelRowToRecord(rows[0]!))),
      );
    },

    getModel: (tenantId, modelId) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to read model for tenant '${tenantId}'`,
        (q) => {
          const query = modelId
            ? q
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
            : q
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

          return query.pipe(
            Effect.map((rows) => (rows[0] ? modelRowToRecord(rows[0]) : undefined)),
          );
        },
      ),

    listModels: (tenantId, pagination) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to list models for tenant '${tenantId}'`,
        (q) => {
          const pageSize = Math.max(1, pagination?.pageSize ?? 50);
          const offset = parseOffsetToken(pagination?.continuationToken);

          return q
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
            .offset(offset)
            .pipe(
              Effect.map((rows) => {
                const hasMore = rows.length > pageSize;
                const pageRows = hasMore ? rows.slice(0, pageSize) : rows;
                const models = pageRows.map(modelRowToRecord);
                return hasMore
                  ? { models, continuationToken: String(offset + pageSize) }
                  : { models };
              }),
            );
        },
      ),

    purgeTenant: (tenantId) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to purge models for tenant '${tenantId}'`,
        (q) => q.delete(wardedModels).where(eq(wardedModels.tenantId, tenantId)).pipe(Effect.asVoid),
      ),
  };
};

export const makePgAssertionsStore = (
  db: EffectPostgresDatabase<any>,
  options?: PgStoreOptions,
): AssertionsStoreShape => {
  const enforceRls = options?.enforceRls ?? false;

  return {
    writeAssertions: (tenantId, modelId, assertions) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to persist assertions for tenant '${tenantId}', model '${modelId}'`,
        (q) =>
          q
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
            })
            .pipe(Effect.asVoid),
      ),

    readAssertions: (tenantId, modelId) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to read assertions for tenant '${tenantId}', model '${modelId}'`,
        (q) =>
          q
            .select({ assertionsJson: wardedAssertions.assertionsJson })
            .from(wardedAssertions)
            .where(
              and(eq(wardedAssertions.tenantId, tenantId), eq(wardedAssertions.modelId, modelId)),
            )
            .limit(1)
            .pipe(Effect.map((rows) => rows[0]?.assertionsJson ?? [])),
      ),

    purgeTenant: (tenantId) =>
      runTenantScoped(
        db,
        tenantId,
        enforceRls,
        `Failed to purge assertions for tenant '${tenantId}'`,
        (q) =>
          q
            .delete(wardedAssertions)
            .where(eq(wardedAssertions.tenantId, tenantId))
            .pipe(Effect.asVoid),
      ),
  };
};

/**
 * Run Warded's Drizzle v1.0.0 RC SQL migrations via `drizzle-orm/postgres/effect/migrator`.
 */
export const migrateWarded = (
  migrationsFolder: string = DEFAULT_MIGRATIONS_FOLDER,
): Effect.Effect<void, StoreError, PgClientService> =>
  Effect.gen(function* () {
    const db = yield* PgDrizzle.makeWithDefaults();
    yield* migrate(db, { migrationsFolder });
  }).pipe(Effect.mapError(toStoreError("Failed to run Warded Drizzle migrations")));

export const PgStoreRegistryLive: Layer.Layer<StoreRegistry, never, PgClientService> = Layer.effect(
  StoreRegistry,
  Effect.map(PgDrizzle.makeWithDefaults(), makePgStoreRegistry),
);

export const PgTupleStoreLive: Layer.Layer<TupleStore, never, PgClientService> = Layer.effect(
  TupleStore,
  Effect.map(PgDrizzle.makeWithDefaults(), (db) => makePgTupleStore(db)),
);

export const PgModelStoreLive: Layer.Layer<ModelStore, never, PgClientService> = Layer.effect(
  ModelStore,
  Effect.map(PgDrizzle.makeWithDefaults(), (db) => makePgModelStore(db)),
);

export const PgAssertionsStoreLive: Layer.Layer<AssertionsStore, never, PgClientService> =
  Layer.effect(
    AssertionsStore,
    Effect.map(PgDrizzle.makeWithDefaults(), (db) => makePgAssertionsStore(db)),
  );

export const WardedPgLive: Layer.Layer<Warded, never, PgClientService> = WardedLive.pipe(
  Layer.provide(
    Layer.mergeAll(PgStoreRegistryLive, PgTupleStoreLive, PgModelStoreLive, PgAssertionsStoreLive),
  ),
);

/**
 * RLS-enforcing Warded Postgres layer: binds `app.tenant_id` locally on every
 * tenant-scoped Postgres transaction so non-superuser roles operate seamlessly
 * with `enableTenantRls(db)`.
 */
export const WardedPgRlsLive: Layer.Layer<Warded, never, PgClientService> = WardedLive.pipe(
  Layer.provide(
    Layer.mergeAll(
      PgStoreRegistryLive,
      Layer.effect(
        TupleStore,
        Effect.map(PgDrizzle.makeWithDefaults(), (db) =>
          makePgTupleStore(db, { enforceRls: true }),
        ),
      ),
      Layer.effect(
        ModelStore,
        Effect.map(PgDrizzle.makeWithDefaults(), (db) =>
          makePgModelStore(db, { enforceRls: true }),
        ),
      ),
      Layer.effect(
        AssertionsStore,
        Effect.map(PgDrizzle.makeWithDefaults(), (db) =>
          makePgAssertionsStore(db, { enforceRls: true }),
        ),
      ),
    ),
  ),
);
