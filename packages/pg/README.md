# @warded/pg

Postgres storage adapter for Warded built on Drizzle ORM `1.0.0-rc.6` Effect Postgres, with generated SQL migrations, atomic domain-and-tuple transactions, and optional Postgres Row-Level Security (RLS).

## Install

```sh
pnpm add warded @warded/pg drizzle-orm effect pg
```

For embedded Postgres in tests or local development, install `@electric-sql/pglite` instead of `pg`.

## Plain TypeScript client

```ts
import { createPgWarded } from "@warded/pg";
import { appModel, document, organization, user } from "./auth-model";

const authz = await createPgWarded(appModel, {
	url: process.env.DATABASE_URL!,
	migrate: true,
	enforceRls: true,
});

await authz.syncModel("acme");
await authz.write({
	tenantId: "acme",
	writes: [organization("acme").owner.grant(user("alice"))],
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
- `WardedPgLive` provides `Warded`, `TupleStore`, and `StoreRegistry` backed by `DrizzlePostgresClient`.
- `WardedPgRlsLive` wraps every query in a transaction with `set_config('app.tenant_id', $tenantId, true)` for non-superuser Postgres roles after running `enableTenantRls(db)`.
- `mutateTuplesInTx(tx, tenantId, batch)` writes or deletes tuples and appends changelog rows inside your own Drizzle transaction so domain mutations and authorization tuples commit or roll back atomically.

Schema definitions are also exported from `@warded/pg/schema`.

Full documentation: [github.com/lucasacoutinho/warded](https://github.com/lucasacoutinho/warded).

## License

MIT
