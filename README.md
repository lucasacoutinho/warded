# warded

Warded is a TypeScript OpenFGA 1.1 and Zanzibar authorization engine with CEL conditions, compile-time schema types, and a Lean 4 formal core.

The root `warded` package is Promise-first and has zero runtime dependencies. Postgres, HTTP, Better Auth, CLI, and native Effect v4 APIs live on dedicated subpaths with optional peer dependencies.

## Install

```bash
pnpm add warded
```

Install only the peer dependencies needed for the subpaths you import:

| Subpath | Purpose | Optional peer dependencies |
| --- | --- | --- |
| `warded` | Core engine, typed `Schema` and `Cel` builders, in-memory store, DSL/JSON tools | None |
| `warded/effect` | Native Effect v4 `Context.Service`, `Layer`, `Effect`, and `Stream` APIs | `effect` |
| `warded/pg`, `warded/pg/schema` | Drizzle Postgres and PGlite store, migrations, transactions, and RLS | `drizzle-orm`, and `pg` or `@electric-sql/pglite` |
| `warded/pg/effect` | Native Effect v4 Drizzle Postgres layers (`WardedPgLive`, `WardedPgRlsLive`) | `effect`, `drizzle-orm`, and `pg` or `@electric-sql/pglite` |
| `warded/http` | Web Fetch OpenFGA 1.1 server, typed Fetch client, OpenAPI 3.1, PSK and OIDC/JWKS auth | None |
| `warded/http/effect` | Native Effect v4 `HttpApi` server and `HttpApiClient` | `effect` |
| `warded/better-auth` | Better Auth plugin, org/team sync hooks, and server session guards | `better-auth` |
| `warded/better-auth/client` | Browser-safe typed Better Auth client plugin (`wardedClient`) | None |
| `warded/better-auth/effect` | Native Effect v4 Better Auth adapter and transactional sync helpers | `effect`, `better-auth` |
| `warded/cli` | CLI binary (`warded`) and standalone Node HTTP server | `yaml` (only for `warded model test`) |

## Quickstart

Define your types and CEL conditions with `Schema.define`. Warded validates the schema at compile time and returns callable `entities` and `conditions` handles.

```ts
import { Cel, Schema, Warded } from "warded";

const schema = Schema.define({
  conditions: {
    activeGrant: Schema.condition(
      {
        now: Cel.timestamp(),
        expires_at: Cel.timestamp(),
        ip: Cel.ipaddress(),
      },
      (p) => p.now.lt(p.expires_at).and(p.ip.inCidr("10.0.0.0/8")),
    ),
  },
  types: {
    user: {},
    organization: {
      owner: Schema.direct("user"),
      admin: Schema.direct("user").or("owner"),
      member: Schema.direct("user").or("admin"),
    },
    team: {
      org: Schema.direct("organization"),
      member: Schema.direct("user").or(Schema.from("org", "admin")),
    },
    document: {
      org: Schema.direct("organization"),
      blocked: Schema.direct("user"),
      viewer: Schema.direct(
        "user",
        "user:*",
        "team#member",
        Schema.when("user", "activeGrant"),
      )
        .or(Schema.from("org", "member"))
        .butNot("blocked"),
    },
  },
});

const { user, organization, team, document } = schema.entities;
const { activeGrant } = schema.conditions;

const authz = Warded.make({ schema });
const acme = authz.tenant("acme");

// First write auto-syncs the schema for the tenant (idempotent across restarts).
await acme.grant(
  organization("acme").owner.grant(user("alice")),
  document("q4").org.grant(organization("acme")),
  document("secret").viewer.grant(
    user("bob"),
    activeGrant({ expires_at: "2026-12-31T00:00:00Z" }),
  ),
);

const canAliceView = await acme.can(user("alice"), document("q4").viewer);
// true

const canBobView = await acme.can(user("bob"), document("secret").viewer, {
  context: {
    now: "2026-06-01T00:00:00Z",
    ip: "10.20.30.40",
  },
});
// true

// Exact-key typed batch checks over a single snapshot.
const perms = await acme.batchCan(user("alice"), {
  viewQ4: document("q4").viewer,
  viewSecret: document("secret").viewer,
});
// { readonly viewQ4: boolean; readonly viewSecret: boolean }

// Narrowed listObjects returns ids and typed ObjectRef<"document">[].
const docs = await acme.listObjects(user("alice"), document.viewer);
// docs.ids -> ["q4"]
// docs.objects -> [{ typeName: "document", id: "q4" }]

// Narrowed listUsers returns ids, wildcard boolean, and filter-narrowed refs.
const viewers = await acme.listUsers(document("q4").viewer, [user]);
// viewers.ids -> ["alice"]
// viewers.wildcard -> false

// Revoke access or assert with UnauthorizedError.
await acme.grant(document("q4").blocked.grant(user("alice")));
await acme.assert(user("alice"), document("q4").viewer); // throws UnauthorizedError
await acme.revoke(document("q4").blocked.revoke(user("alice")));
```

### What TypeScript checks at compile time

- Unknown type names, relation names, userset targets (`"team#membr"`), tuplesets, or condition names fail inside `Schema.define`.
- `entity("id").relation.grant(...)` accepts only the user types and conditions allowed on that relation and type-checks condition parameter values.
- `can`, `check`, `assert`, `listObjects`, and `listUsers` compute `ReachableConditions<S, T, R>` across computed relations, userset edges, and tuple-to-userset edges so `context` accepts only parameters reachable from that relation.
- `Schema.reduce` rejects removing a type or relation that another remaining relation still references.
- `batchCan` preserves your exact result object keys, `listObjects` narrows `ObjectRef<T>`, and `listUsers` narrows `UserRef` to the exact `filters` tuple.

## Evolve schemas and convert OpenFGA DSL or JSON

Extend or contract an existing schema without rewriting it from scratch, then diff the change before deploying.

```ts
import { Dsl, Schema } from "warded";

const extended = Schema.extend(schema, {
  types: {
    organization: {
      billing_admin: Schema.direct("user").or("owner"),
    },
    invoice: {
      org: Schema.direct("organization"),
      viewer: Schema.direct("user").or(Schema.from("org", "billing_admin")),
    },
  },
});

const diff = Schema.diff(schema, extended);
// diff.breaking === false, diff.addedTypes === ["invoice"]

const dslText = extended.toDsl();
const openFgaJson = extended.toJson();
const parsedBack = Dsl.parse(dslText);
```

For dynamic models loaded at runtime, call `Warded.make()` without a `schema` (or `Warded.createEngine()`) to get the untyped OpenFGA 1.1 engine.

## Postgres storage (`warded/pg`)

`warded/pg` uses Drizzle `1.0.0-rc.6` over `pg` or `@electric-sql/pglite` with bundled SQL migrations (`drizzle/`), transactional writes, MVCC-consistent snapshots, and optional Postgres Row-Level Security.

```ts
import { PGlite } from "@electric-sql/pglite";
import { Warded } from "warded";
import { PgStore } from "warded/pg";

const store = await PgStore.make({
  pglite: new PGlite(), // or `url: process.env.DATABASE_URL!` or `db: existingDrizzleDb`
  migrate: true,
});

const authz = Warded.make({ schema, store });

// Write tuples inside your own Drizzle transaction so domain rows and tuples commit atomically.
await store.db.transaction(async (tx) => {
  await store.inTx(tx, "acme", {
    writes: [
      {
        object: { typeName: "document", id: "q4" },
        relation: "viewer",
        user: { kind: "direct", ref: { typeName: "user", id: "alice" } },
      },
    ],
  });
});
```

Enable Postgres Row-Level Security with `await store.enableRls()`, pass `enforceRls: true` to `PgStore.make`, and run the application under a non-superuser role with `NOBYPASSRLS`. Import table definitions from `warded/pg/schema` when composing Warded tables with your own Drizzle schema.

## OpenFGA 1.1 HTTP server and client (`warded/http`)

`warded/http` exposes a pure Web Standards Fetch handler covering the OpenFGA 1.1 REST endpoints, `/openapi.json`, `/health`, NDJSON `streamed-list-objects`, constant-time pre-shared bearer keys, and Web Crypto (`crypto.subtle`) OIDC discovery and JWKS JWT verification.

```ts
import { Warded } from "warded";
import { Http } from "warded/http";

const engine = Warded.createEngine();
const app = Http.make(engine, {
  auth: {
    oidc: {
      issuer: "https://auth.example.com",
      audience: "warded-api",
    },
  },
});

// Mount `app.handler` in Bun, Deno, Cloudflare Workers, Next.js, or Node.
const client = Http.client({
  baseUrl: "https://authz.example.com",
  token: process.env.WARDED_TOKEN!,
});
```

Built-in HTTP credentials authorize all `/stores/*` routes. Enforce per-store authorization in `auth.verifyToken` or an upstream gateway.

## Better Auth integration (`warded/better-auth`)

`warded/better-auth` syncs Better Auth organizations, members, roles, and teams into Warded, adds typed server session guards, and ships a browser-safe client plugin at `warded/better-auth/client`.

```ts
import { betterAuth } from "better-auth";
import { organization } from "better-auth/plugins/organization";
import { Schema, Warded } from "warded";
import { BetterAuth, betterAuthSchema } from "warded/better-auth";

const appSchema = Schema.extend(betterAuthSchema, {
  types: {
    document: {
      organization: Schema.direct("organization"),
      viewer: Schema.direct("user", "team#member").or(Schema.from("organization", "member")),
    },
  },
});

const authz = BetterAuth.make(Warded.make({ schema: appSchema, store }));

export const auth = betterAuth({
  plugins: [
    organization({
      teams: { enabled: true },
      organizationHooks: authz.organizationHooks,
    }),
    authz.plugin,
  ],
});

// Server-side session check (reads activeOrganizationId automatically).
const { document } = appSchema.entities;
await authz.assert(session, document("q4").viewer);
```

On the browser, register `wardedClient(appSchema)` from `warded/better-auth/client`:

```ts
import { createAuthClient } from "better-auth/client";
import { wardedClient } from "warded/better-auth/client";

const authClient = createAuthClient({
  plugins: [wardedClient(appSchema)],
});

const { data } = await authClient.authz.can(document("q4").viewer);
const perms = await authClient.authz.batchCan({
  viewQ4: document("q4").viewer,
});
```

Built-in `beforeDeleteOrganization` and `beforeDeleteTeam` hooks abort before Better Auth deletes an organization or team if tuple cleanup cannot read existing relationships. Wire SCIM group events (`scimGroupCreated`, `scimGroupMemberAdded`, `scimGroupMemberRemoved`, `scimGroupDeleted`) from your application code with `syncBetterAuthEvent` or `syncBetterAuthEventInTx`.

## CLI (`warded/cli`)

Run model validation, DSL/JSON transforms, `.fga.yaml` test suites, or a standalone Node HTTP server:

```bash
npx warded model validate model.fga
npx warded model transform model.fga --to json
npx warded model test suite.fga.yaml
npx warded serve --port 8080 --api-key "$WARDED_API_KEY"
```

## Using Effect

Every runtime surface has a native Effect v4 subpath using `Context.Service`, `Layer`, `Effect`, and `Stream`, with typed errors carrying `_tag` discriminants for `Effect.catchTag`.

```ts
import * as Effect from "effect/Effect";
import { Warded, WardedMemoryLive } from "warded/effect";

const program = Effect.gen(function* () {
  const authz = yield* Warded.forSchema(schema);
  const acme = authz.tenant("acme");

  yield* acme.grant(
    organization("acme").owner.grant(user("alice")),
    document("q4").org.grant(organization("acme")),
  );

  return yield* acme.can(user("alice"), document("q4").viewer);
}).pipe(Effect.provide(WardedMemoryLive));

await Effect.runPromise(program);
```

Effect subpaths:

- `warded/effect`: `Warded` service, `Warded.forSchema`, `WardedLive`, `WardedMemoryLive`, `WardedFromStore`, `StoreFromBackend`, `TupleStore`, `ModelStore`, `StoreRegistry`, `AssertionsStore`.
- `warded/pg/effect`: `WardedPgLive`, `WardedPgRlsLive`, `migrateWarded`, `enableTenantRls`, `mutateTuplesInTx`, `setTransactionTenantContext`.
- `warded/http/effect`: `WardedHttpApi`, `WardedHttpApiLive`, `createWardedWebHandler`, `makeWardedHttpClient`, `generateWardedOpenApi`.
- `warded/better-auth/effect`: `createEffectWardedAdapter`, `createEffectWardedSync`, `syncBetterAuthEventInTx`.

## Formal verification and testing

Warded's evaluation semantics, cycle and depth handling through `but not`, `Check`/`ListObjects`/`ListUsers` equivalence, multi-tenant non-interference, type-restriction enforcement, indexed lookup equivalence, and consistency-token cache safety are proved in Lean 4 under `lean/Warded/` (35 theorems, zero `sorry`, standard Lean axioms only). See [docs/LDD-SPEC.md](docs/LDD-SPEC.md) for the full obligation ledger and trust boundaries.

Verify everything locally:

```bash
pnpm typecheck
pnpm build
pnpm test
pnpm lean:verify
pnpm bench
```

`pnpm test` runs 217 tests across 11 suites, including all 153 official OpenFGA 1.1 graph conformance suites, all 34 official OpenFGA ABAC/CEL suites, differential tests comparing the TypeScript evaluator against the compiled Lean 4 oracle binary, zero-Effect import isolation checks on `src/` and `dist/`, PGlite + RLS integration tests, Web Crypto OIDC/JWKS HTTP tests, Better Auth + browser client E2E tests, and CLI tests.

## Examples

- [examples/cloudflare-domain-better-auth](./examples/cloudflare-domain-better-auth): Collaborative Notes built with Alchemy, Effect v4, Better Auth organizations, Foldkit, and Warded ReBAC (owner, viewer, editor, explicit block exclusion, and dynamic custom workspace roles).

## License

MIT
