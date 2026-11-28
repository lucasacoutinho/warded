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

/**
 * Defense-in-depth Postgres Row-Level Security policies scoped to
 * `current_setting('app.tenant_id', true)` across all Warded tables.
 */
export const WARDED_RLS_STATEMENTS: readonly string[] = RLS_TABLES.flatMap((table) => [
  `ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`,
  `DROP POLICY IF EXISTS ${table}_isolation ON ${table}`,
  `CREATE POLICY ${table}_isolation ON ${table} USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true))`,
]);

export const enableTenantRls = (
  db: EffectPostgresDatabase<any>,
): Effect.Effect<void, StoreError> =>
  Effect.gen(function* () {
    for (const stmt of WARDED_RLS_STATEMENTS) {
      yield* db.execute(sql.raw(stmt));
    }
  }).pipe(
    Effect.mapError(
      (cause) => new StoreError({ message: "Failed to enable Warded RLS policies", cause }),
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
