# warded

A TypeScript OpenFGA 1.1 and Zanzibar authorization engine with CEL conditions, compile-time schema types, and a Lean 4 formal core. Define your entity graph and conditions in TypeScript, store relationship tuples in memory or Postgres, and run `can`, `batchCan`, `listObjects`, `listUsers`, and `expand` against an evaluator whose core semantics are proved in Lean 4.

Use it to add relationship-based access control (workspaces, teams, sharing, custom roles, exclusions, and time or IP conditions) to a TypeScript app without running a separate authorization service, or expose the built-in OpenFGA 1.1 HTTP API when you do want one.

## Install

```sh
npm install @lucasacoutinho/warded
pnpm add @lucasacoutinho/warded
```

Requires Node >= 24. The root `@lucasacoutinho/warded` package is Promise-based and has zero runtime dependencies. Optional integrations live on subpaths with optional peer dependencies, and `@lucasacoutinho/warded/effect` offers the same engine over [Effect](https://effect.website) (see [Using Effect](#using-effect)).

## Quick start

```ts
import { Cel, Schema, Warded } from "@lucasacoutinho/warded";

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

const { user, organization, document } = schema.entities;
const { activeGrant } = schema.conditions;

const authz = Warded.make({ schema });
const acme = authz.tenant("acme");

await acme.grant(
  organization("acme").owner.grant(user("alice")),
  document("q4").org.grant(organization("acme")),
  document("secret").viewer.grant(
    user("bob"),
    activeGrant({ expires_at: "2026-12-31T00:00:00Z" }),
  ),
);

console.log(await acme.can(user("alice"), document("q4").viewer));
console.log(
  await acme.can(user("bob"), document("secret").viewer, {
    context: { now: "2026-06-01T00:00:00Z", ip: "10.20.30.40" },
  }),
);
console.log(
  JSON.stringify(
    await acme.batchCan(user("alice"), {
      viewQ4: document("q4").viewer,
      viewSecret: document("secret").viewer,
    }),
  ),
);
console.log((await acme.listObjects(user("alice"), document.viewer)).ids);
console.log((await acme.listUsers(document("q4").viewer, [user])).ids);
```

```
true
true
{"viewQ4":true,"viewSecret":false}
[ 'q4' ]
[ 'alice' ]
```

The first write or check for a tenant syncs the schema automatically and skips duplicate model rows across restarts. TypeScript rejects unknown type names, relations, userset targets (`"team#membr"`), tuplesets, condition names, wrong user types in `.grant(...)`, and context keys that are not reachable from the checked relation.

`assert(user, target)` throws `UnauthorizedError` when access is denied. `check`, `can`, `assert`, `batchCan`, `listObjects`, `streamObjects`, `listUsers`, and `expand` accept `{ signal }` (`AbortSignal`) and reject with `AbortedError` when aborted.

```ts
await acme.grant(document("q4").blocked.grant(user("alice")));
await acme.assert(user("alice"), document("q4").viewer); // throws UnauthorizedError
await acme.revoke(document("q4").blocked.revoke(user("alice")));
```

Granting a tuple that is already stored does nothing. If it is stored with another condition, the grant is rejected with a `TupleConflictError` of kind `condition`. To renew or tighten a condition, delete and write the tuple in one call:

```ts
await acme.write({
  deletes: [document("q4").viewer.revoke(user("bob"))],
  writes: [
    document("q4").viewer.grant(user("bob"), activeGrant({ expires_at: "2027-12-31T00:00:00Z" })),
  ],
});
```

## Schema evolution and OpenFGA DSL

`Schema.extend` adds types, relations, or conditions to an existing schema, `Schema.reduce` removes them (and fails at compile time if any remaining relation still references what you dropped), and `Schema.diff` reports whether a change is breaking.

```ts
import { Dsl, Schema } from "@lucasacoutinho/warded";

const next = Schema.extend(schema, {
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

const diff = Schema.diff(schema, next);
// { breaking: false, addedTypes: ["invoice"], ... }

const dsl = next.toDsl();
const json = next.toJson();
const parsed = Dsl.parse(dsl);
```

Call `Warded.make()` with no schema (or `Warded.createEngine()`) when models are authored or loaded dynamically at runtime as OpenFGA 1.1/1.2 DSL or JSON.

## Storage (`@lucasacoutinho/warded/pg`)

```sh
npm install drizzle-orm@1.0.0-rc.6
```

`@lucasacoutinho/warded/pg` stores models, tuples, changelogs, assertions, and tenant versions in Postgres via Drizzle `1.0.0-rc.6`. Pass the store to `Warded.make({ schema, store })`. Migrations are bundled under `drizzle/` and run with `migrate: true` or `store.migrate()`.

```ts
import { Warded } from "@lucasacoutinho/warded";
import { PgStore } from "@lucasacoutinho/warded/pg";

const store = await PgStore.make({
  url: process.env.DATABASE_URL!,
  migrate: true,
});

const authz = Warded.make({ schema, store });

// Commit domain rows and Warded tuples in the same Drizzle transaction.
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

A batch of several tuples runs in a savepoint of your transaction. If it fails with a `TupleConflictError` and you catch that and commit, none of the batch is kept.

With `{ url }`, call `await authz.dispose()` at shutdown to close the pool. If you already own a Drizzle database, use `PgStore.fromDb(db)` or `await PgStore.make({ db, migrate: true })` and close it yourself.

Call `await store.enableRls()`, pass `enforceRls: true`, and connect as a non-superuser role (`NOBYPASSRLS`) to enforce Postgres Row-Level Security across tenants. Import the Drizzle table definitions from `@lucasacoutinho/warded/pg/schema`.

Every query reads only the tuples it can reach: point lookups and usersets for a subject, whole buckets for tuplesets, and reverse lookups by user for `listObjects`. One statement fetches everything a resolution level needs and returns the tenant version with it. `check`, `batchCheck`, and `expand` start over when the version moves between two statements and finish in one `REPEATABLE READ` transaction if it keeps moving. `listObjects`, `streamListObjects`, and `listUsers` always use one such transaction, which holds a connection for its duration.

The migrations add a partial index on usersets (`warded_tuples_userset_idx`). The migration locks `warded_tuples` against writes while it builds the index. On a large existing table, build it beforehand and the migration skips it:

```sql
CREATE INDEX CONCURRENTLY warded_tuples_userset_idx
  ON warded_tuples (tenant_id, object_type, object_id, relation)
  WHERE user_raw LIKE '%#%';
```

Stop every 0.3.0 instance before you migrate a database to 0.4.0 or later: their reads and writes fail afterwards. Run `ANALYZE warded_tuples` after a bulk import: until Postgres has statistics for a new tenant it may scan that tenant for a bucket read.

A custom store gets the same bounded reads by implementing `fastPath.readTupleSets` and `fastPath.withSnapshot`. A store with neither those nor `getSnapshotIndex` reads the whole tenant for every query.

### Embedded Postgres (`@lucasacoutinho/warded/pg/pglite`)

Install `drizzle-orm` and `@electric-sql/pglite` for embedded Postgres. If you used `PgStore.make({ pglite })` in 0.6.0, change the factory import to the PGlite entry below. This keeps PGlite out of server bundles that import only `@lucasacoutinho/warded/pg`.

```ts
import { PGlite } from "@electric-sql/pglite";
import { PgStore } from "@lucasacoutinho/warded/pg/pglite";

const pglite = new PGlite();
try {
  const store = await PgStore.make({ pglite, migrate: true });
  try {
    // Use the store here.
  } finally {
    await store.dispose?.(); // Release the Drizzle pool.
  }
} finally {
  await pglite.close();
}
```

## HTTP server and client (`@lucasacoutinho/warded/http`)

`@lucasacoutinho/warded/http` exposes a Web Fetch handler for OpenFGA 1.1 REST endpoints, `/openapi.json`, `/health`, NDJSON `streamed-list-objects`, constant-time pre-shared bearer keys, and Web Crypto (`crypto.subtle`) OIDC discovery and JWKS JWT verification. It has no extra dependencies.

```ts
import { Warded } from "@lucasacoutinho/warded";
import { Http } from "@lucasacoutinho/warded/http";

const app = Http.make(Warded.createEngine(), {
  auth: {
    oidc: {
      issuer: "https://auth.example.com",
      audience: "warded-api",
    },
  },
});

const client = Http.client({
  baseUrl: "https://authz.example.com",
  token: process.env.WARDED_TOKEN!,
});
```

## Better Auth (`@lucasacoutinho/warded/better-auth`)

```sh
npm install better-auth
```

`@lucasacoutinho/warded/better-auth` compiles Better Auth's organization RBAC (`ac`, `roles`, and `dynamicAccessControl`) into a typed Warded schema, auto-syncs organization, member, dynamic role, and team lifecycle events, backs `/organization/has-permission` with Warded, adds fail-closed session endpoints (`/api/auth/warded/*`), and ships a browser-safe client plugin at `@lucasacoutinho/warded/better-auth/client` (which also exports `createBetterAuthSchema` and `betterAuthSchema` so shared schema modules pull no server code into frontend bundles).

```ts
import { betterAuth } from "better-auth";
import { createAccessControl } from "better-auth/plugins/access";
import { organization } from "better-auth/plugins/organization";
import { adminAc, defaultStatements, memberAc, ownerAc } from "better-auth/plugins/organization/access";
import { Schema, Warded } from "@lucasacoutinho/warded";
import { BetterAuth } from "@lucasacoutinho/warded/better-auth";
import { createBetterAuthSchema } from "@lucasacoutinho/warded/better-auth/client";

const ac = createAccessControl({
  ...defaultStatements,
  project: ["create", "read", "update", "delete"],
} as const);

const roles = {
  owner: ac.newRole({ ...ownerAc.statements, project: ["create", "read", "update", "delete"] }),
  admin: ac.newRole({ ...adminAc.statements, project: ["create", "read", "update"] }),
  editor: ac.newRole({ project: ["read", "update"] }),
  member: ac.newRole({ ...memberAc.statements, project: ["read"] }),
};

const baseSchema = createBetterAuthSchema({ ac, roles, dynamicRoles: true });

const appSchema = Schema.extend(baseSchema, {
  types: {
    project: {
      organization: Schema.direct("organization"),
      blocked: Schema.direct("user"),
      can_update: Schema.direct("user", "team#member", "organization_role#assignee")
        .or(Schema.from("organization", "project_update"))
        .butNot("blocked"),
    },
  },
});

const authz = BetterAuth.make(Warded.make({ schema: appSchema, store }));

export const auth = betterAuth({
  plugins: [
    organization({
      ac,
      roles,
      teams: { enabled: true },
      dynamicAccessControl: { enabled: true },
    }),
    authz.plugin,
  ],
});
```

`authz.plugin` inspects the registered `organization` plugin during `init()`, composes with any custom `organizationHooks` you define, and closes Better Auth hook gaps (`leaveOrganization`, team cleanup on member removal, default team membership on `createOrganization`, `teamId` on `addMember` and `acceptInvitation`, and `organizationRole` create/update/rename/delete). When RBAC statements are configured, Better Auth's `/organization/has-permission` evaluates through Warded by default (set `interceptHasPermission: false` to opt out, or `enforceOrganizationRoutes: true` to tighten built-in org admin routes with Warded exclusions and CEL conditions).

Check org-level or resource-scoped permissions on the server with `authz.hasPermission` / `authz.assertPermission`, or on the browser with `wardedClient(appSchema)` from `@lucasacoutinho/warded/better-auth/client`:

```ts
import { createAuthClient } from "better-auth/client";
import { wardedClient } from "@lucasacoutinho/warded/better-auth/client";

const authClient = createAuthClient({
  plugins: [wardedClient(appSchema)],
});

const canUpdateProject = await authClient.authz.hasPermission({
  permissions: { project: ["update"] },
  resource: appSchema.entities.project("p1"),
});
```

Built-in guards abort before Better Auth deletes an organization, team, or dynamic role if tuple cleanup cannot read existing relationships. Wire SCIM group events from application code with `syncBetterAuthEvent` or `syncBetterAuthEventInTx`.

The same `BetterAuth.make(client)` bridge also accepts verified `@better-auth/mcp` / OAuth 2.1 JWT claims via `authz.forMcpClaims(claims)`, `authz.forMcpAuthInfo(authInfo)`, or `authz.mcp(...)`, so cookie sessions and MCP clients evaluate against one schema and one store.

## MCP (`@lucasacoutinho/warded/mcp`)

`@lucasacoutinho/warded/mcp` has zero runtime dependencies and provides two capabilities:

1. **Runtime MCP authorization**: typed OpenFGA MCP schemas (`mcpSchema` and `betterAuthMcpSchema` with `tool#can_call`, `temporal_grant`, `has_scope`, and `mcp_token`), Better Auth + `@modelcontextprotocol/server` bridging (`toMcpAuthInfo`, `principalFromClaims`, `principalFromAuthInfo`), batched tool discovery (`filterTools`), and fail-closed tool and resource guards (`guardTool`, `guardResource`, `listAuthorizedResources`).
2. **Warded MCP modeling and inspection server (`createMcpServer` and `warded mcp`)**: an `openfga-mcp` style JSON-RPC 2.0 server for offline model validation, DSL/JSON conversion, schema diffing, and sandbox checks, plus online store inspection (read-only by default; pass `--allow-write` to permit tuple or model writes).

```ts
import { Schema, Warded } from "@lucasacoutinho/warded";
import { BetterAuth } from "@lucasacoutinho/warded/better-auth";
import { betterAuthMcpSchema, toMcpAuthInfo } from "@lucasacoutinho/warded/mcp";

const appSchema = Schema.extend(betterAuthMcpSchema, {
  types: {
    note: {
      organization: Schema.direct("organization"),
      mcp_blocked: Schema.direct("user", "user:*"),
      editor: Schema.direct("user").or(Schema.from("organization", "admin")),
      viewer: Schema.direct("user").or("editor").or(Schema.from("organization", "member")),
      mcp_viewer: Schema.computed("viewer")
        .and(Schema.from("organization", "mcp_read_policy"))
        .butNot("mcp_blocked"),
    },
  },
});

const authz = BetterAuth.make(Warded.make({ schema: appSchema, store }));

// Inside @better-auth/mcp `requireMcpAuth(auth, (request, claims) => ...)`:
const authInfo = toMcpAuthInfo(request, claims, { resource: "https://api.example.com/mcp" });
const mcpAuthz = authz.forMcpAuthInfo(authInfo, {
  onInsufficientScope: (err) => createInsufficientScopeError(err.missingScopes),
});

// ReBAC runs before OAuth scope checks so forbidden users never trigger scope step-up prompts.
const updateNote = mcpAuthz.guardTool(
  {
    tool: appSchema.entities.tool("update_note").can_call,
    resource: (args: { id: string }) => appSchema.entities.note(args.id).editor,
    requiredScopes: ["notes:write"],
  },
  async ({ id }) => ({ updated: id }),
);
```

## CLI (`@lucasacoutinho/warded/cli`)

Validate modular `.fga` files, convert between DSL and OpenFGA JSON, run `.fga.yaml` test suites (install optional peer `yaml` for `model test`), start a standalone Node HTTP server, or run the Warded MCP server over stdio. Installing the package also exposes the `warded` binary locally (`pnpm exec warded`).

```sh
npx @lucasacoutinho/warded model validate model.fga
npx @lucasacoutinho/warded model transform model.fga --to json
npx @lucasacoutinho/warded model test suite.fga.yaml
npx @lucasacoutinho/warded serve --port 8080 --api-key "$WARDED_API_KEY"
npx @lucasacoutinho/warded mcp --model model.fga
npx @lucasacoutinho/warded mcp --api-url http://127.0.0.1:8080 --store-id "$WARDED_STORE_ID"
```

## Using Effect

```sh
npm install @lucasacoutinho/warded effect
```

Every runtime surface has a native Effect v4 subpath using `Context.Service`, `Layer`, `Effect`, and `Stream`. All Warded errors carry a `_tag` discriminant for `Effect.catchTag`.

```ts
import * as Effect from "effect/Effect";
import { Warded, WardedMemoryLive } from "@lucasacoutinho/warded/effect";

const program = Effect.gen(function* () {
  const authz = yield* Warded.forSchema(schema);
  const acme = authz.tenant("acme");

  yield* acme.grant(
    organization("acme").owner.grant(user("alice")),
    document("q4").org.grant(organization("acme")),
  );

  return yield* acme.can(user("alice"), document("q4").viewer);
}).pipe(Effect.provide(WardedMemoryLive));

console.log(await Effect.runPromise(program));
// true
```

Effect subpaths:

- **`@lucasacoutinho/warded/effect`**: `Warded`, `Warded.forSchema`, `WardedLive`, `WardedMemoryLive`, `WardedFromStore`, `StoreFromBackend`, and store service tags (`TupleStore`, `ModelStore`, `StoreRegistry`, `AssertionsStore`).
- **`@lucasacoutinho/warded/pg/effect`**: `WardedPgLive`, `WardedPgRlsLive`, `migrateWarded`, `enableTenantRls`, `mutateTuplesInTx`, and `setTransactionTenantContext`. The stores accept any Drizzle Effect Postgres database, for example `drizzle-orm/effect-postgres`.
- **`@lucasacoutinho/warded/http/effect`**: `WardedHttpApi`, `WardedHttpApiLive`, `createWardedWebHandler`, `makeWardedHttpClient`, and `generateWardedOpenApi`.
- **`@lucasacoutinho/warded/better-auth/effect`**: `BetterAuthEffect.forSchema`, `BetterAuthEffect.fromClient`, `createEffectWardedAdapter`, `createEffectWardedSync`, and `syncBetterAuthEventInTx`.
- **`@lucasacoutinho/warded/mcp/effect`**: `WardedMcp.forSchema`, `WardedMcp.fromClient`, and Effect-native `filterTools`, `guardTool`, `guardResource`, and `listAuthorizedResources`.

## Limits and security model

Fixed caps keep graph resolution and CEL evaluation bounded:

| Limit | Default / Cap | Behavior when exceeded |
| --- | --- | --- |
| Graph resolution depth | 26 (25 hops + root) | Fails with `ResolutionTooComplexError` (code 2002) |
| Model rewrite nesting / terms | 64 deep / 1,024 terms | Rejected by `Dsl.parse`, `Dsl.fromJson`, `Dsl.validate`, and `Schema.define` |
| CEL evaluation budget | 10,000 work units / 64 AST depth | Condition evaluates to `conditionError` (fails closed, code 2000) |
| CEL regex (`matches`) | 512-char pattern, 4,096-char subject, 1,024 NFA states, 250,000 transitions | Evaluated by a linear-time Thompson NFA (immune to backtracking ReDoS); unsupported syntax fails closed |
| Persisted tuple `condition.context` | 16,384 UTF-8 bytes / depth 16 | Rejected at write time; stored tuples are transitively frozen |

- **Fail-closed exclusion (`but not`).** If the subtracted branch hits a cycle, depth limit, or condition error, access is never granted.
- **Type-restriction enforcement.** Stored tuples that violate a relation's `directRestrictions` (for example after a schema contraction) cannot grant access.
- **No stale cache reads after revocation.** Each write or delete that changes the tenant bumps a monotonic consistency token; cached check entries are returned only when their token matches the current store version. A duplicate write, a missing delete, or an empty batch leaves the token and the cache alone.
- **A write never passes for a different condition.** Writing a tuple that is stored with another condition fails with a `TupleConflictError` of kind `condition` (HTTP 409, code 2017), also with `onDuplicate: "ignore"`, and changes nothing. Conditions are equal when their names and contexts are. Key order does not count and a missing context equals `{}`, but values are compared as JSON, so two spellings of one timestamp differ.
- **Uncommitted changes stay out of the cache.** A check in a transaction that has written something reads its own changes, and its verdict is neither taken from the cache nor added to it. If the transaction rolls back, another commit can reach the same version with other tuples.
- **Time-limited grants stay cached until their deadline.** When a condition only orders one request timestamp against deadlines (`now < expires_at`, also with an added or subtracted duration), a cached verdict holds from the time it was evaluated until the first deadline it met, including deadlines under `but not`. A clock outside that window, including an earlier one, is a miss. Any other use of the timestamp (`==`, accessors, macros), or two such timestamps in one request, keeps the exact value in the cache key.
- **Writers in one tenant run in parallel.** A tenant's version is the sum of 32 counters, and a write that changes tuples locks only the counter of its connection until its transaction commits. Any such write still invalidates every cached verdict of that tenant. `minConsistencyToken` is exact on the primary; a lagging replica can satisfy it early. See [`docs/decisions/striped-tenant-versions.md`](https://github.com/lucasacoutinho/warded/blob/main/docs/decisions/striped-tenant-versions.md).
- **`readChanges` positions.** The continuation token is always the position after the page, also at the end, so read until `changes` is empty and resume from the token later. Treat it as opaque. Do not build one from `sequence`: concurrent writers can commit a smaller sequence after a larger one, and the token accounts for that.
- **Tuple context precedence.** When a persisted tuple condition context and a runtime request context define the same parameter name, the persisted tuple value wins.
- **Strict CEL sandbox.** Null-prototype maps with own-property lookups, finite IEEE-754 arithmetic, exact nanosecond `bigint` timestamps and durations, 0-arg UTC-only timestamp accessors, and private symbol-branded temporal and IP values.

## Not supported

- **No gRPC wire transport.** Warded exposes OpenFGA-compatible HTTP/JSON, Web Fetch, Effect `HttpApi`, and OpenAPI 3.1.0.
- **No MySQL or SQLite storage backend.** Warded supports Postgres through Drizzle (server or embedded PGlite) and in-memory stores.
- **No bundled Playground UI.** Use `@lucasacoutinho/warded/cli` or OpenFGA's external tooling with `schema.toDsl()` / `schema.toJson()`.
- **No per-store RBAC inside `@lucasacoutinho/warded/http`'s built-in auth middleware.** Pre-shared keys and OIDC tokens authorize all `/stores/*` routes; enforce per-store authorization in `auth.verifyToken` or an upstream gateway.
- **No backtracking regex features in CEL `matches()`.** Lookarounds, backreferences, inline flags, Unicode property classes, and POSIX bracket classes are rejected eagerly so `matches()` stays linear-time.

## Conformance and formal verification

Warded's evaluation semantics, 5-valued exclusion safety, `Check`/`ListObjects`/`ListUsers` equivalence, multi-tenant non-interference, type-restriction non-escalation, indexed lookup equivalence, store purge isolation, consistency-token cache safety, demand-loaded evaluation, cached time windows, striped tenant versions, and changelog positions are proved in Lean 4 under [`lean/Warded/`](https://github.com/lucasacoutinho/warded/tree/main/lean/Warded) (54 theorems, zero `sorry`, standard Lean axioms only; audited by [`lean/Warded/Verify.lean`](https://github.com/lucasacoutinho/warded/blob/main/lean/Warded/Verify.lean) and documented in [`docs/LDD-SPEC.md`](https://github.com/lucasacoutinho/warded/blob/main/docs/LDD-SPEC.md)).

Set `WARDED_TEST_PG_URL` to a disposable Postgres database to include the concurrent server tests in `test/pg-server.test.ts`. The TypeScript suite includes all 153 official OpenFGA 1.1 graph conformance suites, all 34 official ABAC/CEL conformance suites, differential tests comparing the TypeScript evaluator against the compiled Lean 4 `warded-oracle` binary, parity tests that run the same fixtures through both engines on memory, Postgres, and custom stores, PGlite + Postgres RLS tests, Web Crypto OIDC/JWKS HTTP tests, Better Auth E2E tests, MCP authorization and server tests, a static audit confirming zero `effect` imports outside `/effect` subpaths, and a bundle check that `/pg` never loads PGlite.

## Development

```sh
pnpm install
pnpm typecheck    # tsgo across src/ and test/
pnpm build        # dist/
pnpm test         # conformance, Lean oracle, PGlite + RLS, HTTP, Better Auth, MCP, CLI
pnpm lean:verify  # rebuild Lean proofs and audit axioms
pnpm bench        # microbenchmarks (memory + PGlite)
WARDED_BENCH_PG_URL=postgres://... node scripts/bench-pg-writes.mts  # concurrent writers on a real server
```

A full collaborative Notes example using Alchemy, Effect v4, Better Auth organizations, Foldkit, and Warded lives in [`examples/cloudflare-domain-better-auth`](https://github.com/lucasacoutinho/warded/tree/main/examples/cloudflare-domain-better-auth).

## License

MIT.
