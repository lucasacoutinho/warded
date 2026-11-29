// Native Effect v4 Drizzle Postgres adapter for Warded (`@lucasacoutinho/warded/pg/effect`).

import { and, asc, desc, eq, gte, gt, sql, type SQL } from "drizzle-orm";
import type { DrizzlePostgresClient } from "drizzle-orm/postgres/client/effect/core";
import * as PgDrizzle from "drizzle-orm/postgres/effect";
import type {
  EffectPostgresDatabase,
  EffectPostgresTransaction,
} from "drizzle-orm/postgres/effect";
import { migrate } from "drizzle-orm/postgres/effect/migrator";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import {
  AssertionsStore,
  ModelStore,
  StoreRegistry,
  TupleStore,
  WardedBackendFastPath,
  WardedLive,
  parseStrictOffsetTokenEffect,
  parseStrictPageSizeEffect,
  parseStrictStartTimeEffect,
  type AssertionsStoreShape,
  type ModelStoreShape,
  type StoreRegistryShape,
  type TupleStoreShape,
  type Warded,
  type WardedBackendFastPathShape,
} from "../effect/index.ts";
import { StoreError, TupleConflictError, WardedValidationError } from "../errors.ts";
import { generateModelId, generateStoreId, type TupleMutationBatch } from "../store.ts";
import { formatObjectRef, formatUserRef, type TupleChange } from "../types.ts";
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
  WARDED_RLS_STATEMENTS,
  type PgStoreOptions,
} from "./shared.ts";

export type PgClientService = DrizzlePostgresClient.DrizzlePostgresClient;
export { DEFAULT_MIGRATIONS_FOLDER, WARDED_RLS_STATEMENTS, type PgStoreOptions };

const toStoreError = (message: string) => (cause: unknown) =>
  cause instanceof StoreError ? cause : new StoreError({ message, cause });

type PgQueryable = EffectPostgresDatabase<any> | EffectPostgresTransaction<any>;
type PreservedPgError<E> = Extract<E, TupleConflictError | WardedValidationError>;

export const setTransactionTenantContext = (
  tx: EffectPostgresTransaction<any>,
  tenantId: string,
): Effect.Effect<void, StoreError> =>
  tx
    .execute(sql`SELECT set_config('app.tenant_id', ${tenantId}, true)`)
    .pipe(
      Effect.asVoid,
      Effect.mapError(
        (cause) =>
          new StoreError({
            message: `Failed to set Postgres RLS tenant context '${tenantId}'`,
            cause,
          }),
      ),
    );

export const enableTenantRls = (
  db: EffectPostgresDatabase<any>,
): Effect.Effect<void, StoreError> =>
  db
    .transaction((tx) =>
      Effect.gen(function* () {
        for (const spec of WARDED_RLS_SPECS) {
          yield* tx.execute(sql.raw(spec.sql)).pipe(
            Effect.mapError(
              (cause) =>
                new StoreError({
                  message: `Failed to apply RLS (${spec.operation}) on table '${spec.table}'`,
                  cause,
                }),
            ),
          );
        }
      }),
    )
    .pipe(
      Effect.asVoid,
      Effect.mapError((err) =>
        err instanceof StoreError
          ? err
          : new StoreError({ message: "Failed to enable Warded RLS policies", cause: err }),
      ),
    );

const runTenantScoped = <A, E>(
  db: EffectPostgresDatabase<any>,
  tenantId: string,
  enforceRls: boolean,
  errorMsg: string,
  fn: (q: PgQueryable) => Effect.Effect<A, E>,
): Effect.Effect<A, StoreError | PreservedPgError<E>> => {
  const exec = enforceRls
    ? db.transaction((tx) =>
        Effect.gen(function* () {
          yield* setTransactionTenantContext(tx, tenantId);
          return yield* fn(tx);
        }),
      )
    : fn(db);

  return exec.pipe(
    Effect.mapError((err): StoreError | PreservedPgError<E> => {
      if (err instanceof StoreError) return err;
      if (err instanceof TupleConflictError || err instanceof WardedValidationError) {
        return err as PreservedPgError<E>;
      }
      return new StoreError({ message: errorMsg, cause: err });
    }),
  );
};

export const mutateTuplesInTx = (
  tx: EffectPostgresTransaction<any>,
  tenantId: string,
  batch: TupleMutationBatch,
): Effect.Effect<{ readonly version: number }, StoreError | TupleConflictError> =>
  Effect.gen(function* () {
    const onDuplicate = batch.onDuplicate ?? "ignore";
    const onMissing = batch.onMissing ?? "ignore";

    const writes = batch.writes ?? [];
    const preparedWrites =
      writes.length > 0 ? prepareWriteRowsSync(tenantId, writes, onDuplicate) : [];
    if (preparedWrites instanceof StoreError || preparedWrites instanceof TupleConflictError) {
      return yield* Effect.fail(preparedWrites);
    }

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

    if (preparedWrites.length > 0) {
      const inserted = yield* tx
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
        Effect.flatMap((rows) => {
          const first = rows[0];
          return first
            ? Effect.succeed(storeRowToRecord(first))
            : Effect.fail(
                new StoreError({ message: `Insert into warded_stores returned no rows for '${name}'` }),
              );
        }),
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

  listStores: (options) =>
    Effect.gen(function* () {
      const pageSize = yield* parseStrictPageSizeEffect(options?.pageSize);
      const offset = yield* parseStrictOffsetTokenEffect(options?.continuationToken);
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

      const rows = yield* query.pipe(Effect.mapError(toStoreError("Failed to list stores")));
      const hasMore = rows.length > pageSize;
      const pageRows = hasMore ? rows.slice(0, pageSize) : rows;
      const stores = pageRows.map(storeRowToRecord);
      return hasMore ? { stores, continuationToken: String(offset + pageSize) } : { stores };
    }),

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
            yield* tx.execute(sql.raw("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"));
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

            const tuples = rowsToTuplesSync(tenantId, tupleRows);
            if (tuples instanceof StoreError) return yield* Effect.fail(tuples);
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
            .pipe(
              Effect.flatMap((rows) => {
                const tuples = rowsToTuplesSync(tenantId, rows);
                return tuples instanceof StoreError ? Effect.fail(tuples) : Effect.succeed(tuples);
              }),
            ),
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

            const pageSize = yield* parseStrictPageSizeEffect(pagination?.pageSize);
            const offset = yield* parseStrictOffsetTokenEffect(pagination?.continuationToken);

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
            const tuples = rowsToTuplesSync(tenantId, pageRows);
            if (tuples instanceof StoreError) return yield* Effect.fail(tuples);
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
            const startDate = yield* parseStrictStartTimeEffect(options?.startTime);
            if (startDate !== undefined) {
              conditions.push(gte(wardedChangelog.createdAt, startDate));
            }
            const afterSeq = yield* parseStrictOffsetTokenEffect(options?.continuationToken);
            if (afterSeq > 0) conditions.push(gt(wardedChangelog.sequence, afterSeq));

            const pageSize = yield* parseStrictPageSizeEffect(options?.pageSize);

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
              const tuple = rowToTupleSync(tenantId, row, HISTORICAL_CHANGELOG_READ_OPTIONS);
              if (tuple instanceof StoreError) return yield* Effect.fail(tuple);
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
            .values({ id, tenantId, modelJson: model, dsl: dsl ?? null })
            .returning({
              id: wardedModels.id,
              tenantId: wardedModels.tenantId,
              modelJson: wardedModels.modelJson,
              dsl: wardedModels.dsl,
              createdAt: wardedModels.createdAt,
            })
            .pipe(
              Effect.flatMap((rows) => {
                const first = rows[0];
                return first
                  ? Effect.succeed(modelRowToRecord(first))
                  : Effect.fail(
                      new StoreError({
                        message: `Insert into warded_models returned no rows for tenant '${tenantId}'`,
                      }),
                    );
              }),
            ),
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
        (q) =>
          Effect.gen(function* () {
            const pageSize = yield* parseStrictPageSizeEffect(pagination?.pageSize);
            const offset = yield* parseStrictOffsetTokenEffect(pagination?.continuationToken);

            const rows = yield* q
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
          }),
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
            .values({ tenantId, modelId, assertionsJson: [...assertions] })
            .onConflictDoUpdate({
              target: [wardedAssertions.tenantId, wardedAssertions.modelId],
              set: { assertionsJson: [...assertions], updatedAt: sql`now()` },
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
          q.delete(wardedAssertions).where(eq(wardedAssertions.tenantId, tenantId)).pipe(Effect.asVoid),
      ),
  };
};

export const makePgBackendFastPath = (
  db: EffectPostgresDatabase<any>,
  options?: PgStoreOptions,
): WardedBackendFastPathShape => {
  const enforceRls = options?.enforceRls ?? false;

  return {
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
            )
            .pipe(
              Effect.flatMap((res) =>
                Effect.gen(function* () {
                  const rows = decodeExecutedRowsSync(res, "readCheckBootstrap");
                  if (rows instanceof StoreError) return yield* Effect.fail(rows);
                  const row = rows[0];
                  if (!row) {
                    return yield* Effect.fail(
                      new StoreError({
                        message: `readCheckBootstrap returned no rows for tenant '${tenantId}'`,
                      }),
                    );
                  }
                  const version = decodeSafePgVersionSync(row.version, "readCheckBootstrap");
                  if (version instanceof StoreError) return yield* Effect.fail(version);
                  const latestModelId =
                    row.latest_model_id === null || row.latest_model_id === undefined
                      ? undefined
                      : typeof row.latest_model_id === "string"
                        ? row.latest_model_id
                        : yield* Effect.fail(
                            new StoreError({
                              message: `Malformed latest_model_id in readCheckBootstrap for tenant '${tenantId}'`,
                            }),
                          );
                  const tuples = decodeTuplesJsonAggregateSync(tenantId, row.tuples_json);
                  if (tuples instanceof StoreError) return yield* Effect.fail(tuples);
                  return {
                    version,
                    ...(latestModelId !== undefined ? { modelId: latestModelId } : {}),
                    tuples,
                  };
                }),
              ),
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
                COALESCE((SELECT version FROM warded_tenants WHERE tenant_id = ${tenantId} LIMIT 1), 0)::bigint AS version,
                ${modelExpr} AS latest_model_id`,
            )
            .pipe(
              Effect.flatMap((res) =>
                Effect.gen(function* () {
                  const rows = decodeExecutedRowsSync(res, "readVersionAndLatestModelId");
                  if (rows instanceof StoreError) return yield* Effect.fail(rows);
                  const row = rows[0];
                  if (!row) {
                    return yield* Effect.fail(
                      new StoreError({
                        message: `readVersionAndLatestModelId returned no rows for tenant '${tenantId}'`,
                      }),
                    );
                  }
                  const version = decodeSafePgVersionSync(row.version, "readVersionAndLatestModelId");
                  if (version instanceof StoreError) return yield* Effect.fail(version);
                  const latestModelId =
                    row.latest_model_id === null || row.latest_model_id === undefined
                      ? undefined
                      : typeof row.latest_model_id === "string"
                        ? row.latest_model_id
                        : yield* Effect.fail(
                            new StoreError({
                              message: `Malformed latest_model_id in readVersionAndLatestModelId for tenant '${tenantId}'`,
                            }),
                          );
                  return {
                    version,
                    ...(latestModelId !== undefined ? { modelId: latestModelId } : {}),
                  };
                }),
              ),
            );
        },
      ),

    deleteStoreAtomic: (storeId) =>
      db
        .transaction((tx) =>
          Effect.gen(function* () {
            const deleted = yield* tx
              .delete(wardedStores)
              .where(eq(wardedStores.id, storeId))
              .returning({ id: wardedStores.id });
            if (deleted.length === 0) return false;
            if (enforceRls) yield* setTransactionTenantContext(tx, storeId);
            yield* tx.delete(wardedTuples).where(eq(wardedTuples.tenantId, storeId));
            yield* tx.delete(wardedChangelog).where(eq(wardedChangelog.tenantId, storeId));
            yield* tx.delete(wardedModels).where(eq(wardedModels.tenantId, storeId));
            yield* tx.delete(wardedAssertions).where(eq(wardedAssertions.tenantId, storeId));
            yield* tx.delete(wardedTenants).where(eq(wardedTenants.tenantId, storeId));
            return true;
          }),
        )
        .pipe(Effect.mapError(toStoreError(`Failed to delete store '${storeId}'`))),
  };
};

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

export const PgBackendFastPathLive: Layer.Layer<WardedBackendFastPath, never, PgClientService> =
  Layer.effect(
    WardedBackendFastPath,
    Effect.map(PgDrizzle.makeWithDefaults(), (db) => makePgBackendFastPath(db)),
  );

export const WardedPgLive: Layer.Layer<Warded, never, PgClientService> = WardedLive.pipe(
  Layer.provide(
    Layer.mergeAll(
      PgStoreRegistryLive,
      PgTupleStoreLive,
      PgModelStoreLive,
      PgAssertionsStoreLive,
      PgBackendFastPathLive,
    ),
  ),
);

export const WardedPgRlsLive: Layer.Layer<Warded, never, PgClientService> = WardedLive.pipe(
  Layer.provide(
    Layer.mergeAll(
      PgStoreRegistryLive,
      Layer.effect(
        TupleStore,
        Effect.map(PgDrizzle.makeWithDefaults(), (db) => makePgTupleStore(db, { enforceRls: true })),
      ),
      Layer.effect(
        ModelStore,
        Effect.map(PgDrizzle.makeWithDefaults(), (db) => makePgModelStore(db, { enforceRls: true })),
      ),
      Layer.effect(
        AssertionsStore,
        Effect.map(PgDrizzle.makeWithDefaults(), (db) =>
          makePgAssertionsStore(db, { enforceRls: true }),
        ),
      ),
      Layer.effect(
        WardedBackendFastPath,
        Effect.map(PgDrizzle.makeWithDefaults(), (db) =>
          makePgBackendFastPath(db, { enforceRls: true }),
        ),
      ),
    ),
  ),
);
