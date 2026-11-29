// Pure-Promise Drizzle Postgres adapter for Warded (`@lucasacoutinho/warded/pg`). Zero `effect` imports.
// For native Effect v4 Drizzle Postgres layers, import from `@lucasacoutinho/warded/pg/effect`.

export * as PgStore from "./store.ts";

export {
  DEFAULT_MIGRATIONS_FOLDER,
  WARDED_RLS_STATEMENTS,
  enableTenantRls,
  fromDb,
  make,
  makePgAssertionsStore,
  makePgBackendFastPath,
  makePgModelStore,
  makePgStoreRegistry,
  makePgTupleStore,
  migrateDatabase,
  mutateTuplesInTx,
  setTransactionTenantContext,
  type AnyPgAsyncDatabase,
  type AnyPgAsyncTransaction,
  type PgMakeBaseOptions,
  type PgMakeOptions,
  type PgWardedStore,
} from "./store.ts";

export type { PgStoreOptions, RlsStatementSpec } from "./shared.ts";

export {
  wardedAssertions,
  wardedChangelog,
  wardedModels,
  wardedSchema,
  wardedStores,
  wardedTenants,
  wardedTuples,
} from "./schema.ts";
