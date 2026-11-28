import { sql } from "drizzle-orm";
import type {
  EffectPostgresDatabase,
  EffectPostgresTransaction,
} from "drizzle-orm/postgres/effect";
import * as Effect from "effect/Effect";
import { StoreError } from "warded";

const RLS_TABLES = [
  "warded_tenants",
  "warded_models",
  "warded_tuples",
  "warded_changelog",
  "warded_assertions",
] as const;

interface RlsStatementSpec {
  readonly table: (typeof RLS_TABLES)[number];
  readonly operation: string;
  readonly sql: string;
}

const WARDED_RLS_SPECS: readonly RlsStatementSpec[] = RLS_TABLES.flatMap((table) => [
  {
    table,
    operation: "ENABLE ROW LEVEL SECURITY",
    sql: `ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`,
  },
  {
    table,
    operation: "FORCE ROW LEVEL SECURITY",
    sql: `ALTER TABLE ${table} FORCE ROW LEVEL SECURITY`,
  },
  {
    table,
    operation: "DROP POLICY",
    sql: `DROP POLICY IF EXISTS ${table}_isolation ON ${table}`,
  },
  {
    table,
    operation: "CREATE POLICY",
    sql: `CREATE POLICY ${table}_isolation ON ${table} USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true))`,
  },
]);

/**
 * Defense-in-depth Postgres Row-Level Security policies scoped to
 * `current_setting('app.tenant_id', true)` across all tenant-scoped Warded tables,
 * including `FORCE ROW LEVEL SECURITY` so table owners cannot silently bypass policies.
 * Note: `warded_stores` is the unscoped top-level store registry.
 */
export const WARDED_RLS_STATEMENTS: readonly string[] = WARDED_RLS_SPECS.map((s) => s.sql);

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

/**
 * Bind `app.tenant_id` locally for the current Postgres transaction (`set_config(..., true)`).
 */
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
