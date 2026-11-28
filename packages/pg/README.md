# @warded/pg

Postgres storage adapter for Warded built on Drizzle ORM `1.0.0-rc.6` Effect Postgres, with generated SQL migrations, atomic domain-and-tuple transactions, and Postgres Row-Level Security (`ENABLE` + `FORCE ROW LEVEL SECURITY`).

## Install

```sh
pnpm add warded @warded/pg drizzle-orm effect pg
```

For embedded Postgres in tests or local development, install `@electric-sql/pglite` instead of `pg`.

## Plain TypeScript client

Provision migrations and RLS policies once as the schema owner, grant DML privileges on the tables and sequences to your non-owner `NOSUPERUSER NOBYPASSRLS` application role, and then connect at runtime with `enforceRls: true`:

```sql
-- Run once as the schema owner after migrations:
GRANT USAGE ON SCHEMA public TO warded_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON
	warded_stores, warded_tenants, warded_models, warded_tuples, warded_changelog, warded_assertions
	TO warded_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO warded_app;
```

```ts
import { createPgWarded } from "@warded/pg";
import { appModel, document, organization, user } from "./auth-model";

// One-time setup as schema owner:
const setup = await createPgWarded(appModel, {
	url: process.env.DATABASE_OWNER_URL!,
	migrate: true,
	enableRls: true,
});
await setup.dispose();

// Runtime connection (non-owner NOBYPASSRLS role):
const authz = await createPgWarded(appModel, {
	url: process.env.DATABASE_URL!,
	enforceRls: true,
});

await authz.syncModel("acme");
await authz.write({
	tenantId: "acme",
	writes: [
		organization("acme").owner.grant(user("alice")),
		document("q4").org.grant(organization("acme")),
	],
});

await authz.allowed({
	tenantId: "acme",
	user: user("alice"),
	target: document("q4").viewer,
});

// Close connections on shutdown.
await authz.dispose();
```

Pass `{ pglite: new PGlite() }` instead of `{ url }` for in-process PGlite.

## Effect v4 layers and transactional writes

- `migrateWarded()` runs the generated SQL migrations shipped in `drizzle/`.
- `enableTenantRls(db)` applies `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, and per-tenant policies across all five tenant-scoped tables (`warded_tenants`, `warded_models`, `warded_tuples`, `warded_changelog`, `warded_assertions`) in one transaction. The top-level `warded_stores` registry table is unscoped.
- `WardedPgLive` exposes `Warded` backed by Postgres (`PgStoreRegistryLive`, `PgTupleStoreLive`, `PgModelStoreLive`, `PgAssertionsStoreLive`, and `PgBackendFastPathLive` are exported separately if you need individual services).
- `WardedPgRlsLive` wraps every tenant-scoped query in a transaction binding `set_config('app.tenant_id', $tenantId, true)`.
- `mutateTuplesInTx(tx, tenantId, batch)` writes or deletes tuples and appends changelog rows inside your own Drizzle transaction so domain mutations and authorization tuples commit or roll back atomically. When RLS is enabled, call `yield* setTransactionTenantContext(tx, tenantId)` before calling `mutateTuplesInTx`.

Schema definitions are also exported from `@warded/pg/schema`.

Full documentation: [github.com/lucasacoutinho/warded](https://github.com/lucasacoutinho/warded).

## License

MIT
