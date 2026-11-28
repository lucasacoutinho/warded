# Warded

Warded is a TypeScript implementation of OpenFGA 1.1 (Zanzibar ReBAC and CEL ABAC) whose core graph-evaluation semantics are formally proved in Lean 4. It embeds directly inside your application with both a plain `async`/`await` client and a native Effect v4 SDK, stores tuples in Postgres, and exposes an OpenFGA-compatible HTTP API when you run it as a standalone service.

## Quickstart (plain TypeScript, no Effect required)

Define entities with `entity()` (like Drizzle tables) and typed CEL conditions with `cond()`. Call entity handles directly to build grants and check targets without string concatenation.

```ts
import { cond, createWarded, defineModel, entity, formatObjectRef, r, t } from "warded";

const activeGrant = cond("active_grant", {
	params: {
		now: t.timestamp(),
		expires_at: t.timestamp(),
	},
	expr: (p) => p.now.lt(p.expires_at),
});

export const user = entity("user");

export const organization = entity("organization", {
	owner: r.direct(user),
	admin: r.direct(user).or("owner"),
	member: r.direct(user).or("admin"),
});

export const document = entity("document", {
	org: r.direct(organization),
	blocked: r.direct(user),
	viewer: r
		.direct(user, user.wildcard, user.when(activeGrant))
		.or(organization.member.from("org"))
		.butNot("blocked"),
});

export const appModel = defineModel({ user, organization, document });

const authz = createWarded(appModel);
await authz.syncModel("acme");

const { consistencyToken } = await authz.write({
	tenantId: "acme",
	writes: [
		organization("acme").owner.grant(user("alice")),
		document("q4").org.grant(organization("acme")),
		document("q4").viewer.grant(user("bob"), activeGrant({ expires_at: "2026-12-31T00:00:00Z" })),
	],
});

// Alice inherits viewer access through organization:acme -> owner -> admin -> member.
const alice = await authz.check({
	tenantId: "acme",
	user: user("alice"),
	target: document("q4").viewer,
	minConsistencyToken: consistencyToken,
});
// { allowed: true, outcome: "allowed", consistencyToken: 1, cached: false }

// Bob's access depends on the typed CEL condition evaluated with request context.
const bob = await authz.check({
	tenantId: "acme",
	user: user("bob"),
	target: document("q4").viewer,
	context: { now: "2026-06-01T00:00:00Z" },
});
// { allowed: true, outcome: "allowed", consistencyToken: 1, cached: false }

// Throws UnauthorizedError directly if denied.
await authz.allowed({
	tenantId: "acme",
	user: user("alice"),
	target: document("q4").viewer,
});

const docs = await authz.listObjects({
	tenantId: "acme",
	user: user("alice"),
	target: document.viewer,
});
console.log(docs.objects.map(formatObjectRef));
// [ "document:q4" ]
```

To back the same client with Postgres instead of memory, replace `createWarded(appModel)` with `await createPgWarded(appModel, { url: process.env.DATABASE_URL!, migrate: true })` from `@warded/pg`.

### What TypeScript catches for you

- `entity()` handles eliminate `"document:" + id` and `"team:" + id + "#member"` string concatenation: `document(docId).viewer`, `team(teamId).member`, `user.wildcard`, and `activeGrant({ expires_at })` are checked at compile time.
- `.grant(...)` accepts only the entity types, wildcards, usersets, and condition parameter types permitted on that relation.
- `defineModel` catches unknown types, relations, usersets, and tuplesets at compile time and returns a plain `AuthModel` object that serializes to Postgres JSONB, OpenFGA 1.1 DSL (`formatDsl`), and OpenFGA 1.1 JSON (`toOpenFgaJson`). If you already maintain `.fga` files, `parseDsl` and `fromOpenFgaJson` load them directly.
- Self-recursive entities use a callback: `entity("folder", (self) => ({ parent: r.direct(self), viewer: r.direct(user).or(self.rel("viewer").from("parent")) }))`.

## Integrate with Better Auth

`@warded/better-auth` connects Better Auth's organization plugin to Warded. Organization creation, member additions and removals, role updates, team changes, and organization or team deletions trigger after-hooks that sync tuples in Postgres. For SCIM group sync or atomic domain-and-tuple writes inside one database transaction, call `syncBetterAuthEventInTx` inside your Drizzle transaction (pass `readTuplesInTx` for `teamDeleted` and `scimGroupDeleted` so member tuples and `#member` grants are revoked atomically; handle `organizationDeleted` with `syncBetterAuthEvent` or an in-transaction tenant purge).

### 1. Wire Warded into Better Auth

Extend `BETTER_AUTH_DEFAULT_MODEL` with your own entities using `betterAuthEntities` (`user`, `organization`, `group`, `team`), create a Postgres client, and export one `authz` instance:

```ts
import { betterAuth } from "better-auth";
import { organization as orgPlugin } from "better-auth/plugins";
import { entity, extendModel, r } from "warded";
import { createPgWarded } from "@warded/pg";
import {
	BETTER_AUTH_DEFAULT_MODEL,
	betterAuthEntities,
	createWardedBetterAuth,
} from "@warded/better-auth";

export const { user, organization, group, team } = betterAuthEntities;

export const document = entity("document", {
	organization: r.direct(organization),
	blocked: r.direct(user),
	viewer: r
		.direct(user, team.member)
		.or(organization.member.from("organization"))
		.butNot("blocked"),
});

export const appModel = extendModel(BETTER_AUTH_DEFAULT_MODEL, { document });

// Run migrations and `enableRls` once as the schema owner, then run your app
// with a non-owner role (NOBYPASSRLS) and `enforceRls: true`.
export const authz = createWardedBetterAuth(
	await createPgWarded(appModel, {
		url: process.env.DATABASE_URL!,
		enforceRls: true,
	}),
	{
		// Optional: enqueue failed after-hook revocations for durable replay.
		onSyncError: async (event, error) => {
			console.error("Warded sync failed", event.kind, error);
		},
	},
);

export const auth = betterAuth({
	// ...database and auth providers
	plugins: [
		orgPlugin({
			teams: { enabled: true },
			organizationHooks: authz.organizationHooks,
		}),
		authz.plugin,
	],
});
```

When a user creates an organization, `authz.organizationHooks` registers `appModel` for that tenant and writes the creator's `owner` tuple. Because Better Auth `organizationHooks` execute after Better Auth commits its own database write, configure `onSyncError` to record failed revocations for retry, or use `syncBetterAuthEventInTx` when your application controls the database transaction.

### 2. Check a Better Auth user's permissions on the server

Read the Better Auth session from the incoming request and pass an entity target directly to `authz.allowed`, `authz.can`, or `authz.listObjects`. All three read `session.user.id` and `session.session.activeOrganizationId` by default (server code may pass `{ tenantId }` to override after verifying the caller's target tenant, and should supply security-sensitive CEL `context` values from trusted server state):

```ts
// Example route handler (Next.js, TanStack Start, Hono, Express, or Node http)
export async function GET(request: Request, docId: string) {
	const session = await auth.api.getSession({ headers: request.headers });

	// Route guard: throws Better Auth APIError (401 if signed out, 403 if denied).
	await authz.allowed(session, document(docId).viewer);

	// Non-throwing boolean check:
	const { allowed } = await authz.can(session, document(docId).viewer);

	// List every document the signed-in user can view in their active organization:
	const { objects } = await authz.listObjects(session, document.viewer);

	return Response.json({ allowed, objects });
}
```

### 3. Attach domain resources to organizations, teams, or users

When your app creates or shares a resource, write the relationship tuple with `authz.write`:

```ts
const orgId = session.session.activeOrganizationId!;

await authz.write({
	tenantId: orgId,
	writes: [
		document(doc.id).organization.grant(organization(orgId)),
		document(doc.id).viewer.grant(team(teamId).member),
	],
});
```

### 4. Check permissions from the frontend

Keep your `entity()` definitions and `appModel` in a shared file (such as `src/auth-model.ts`). Both `warded` and `@warded/better-auth/client` have zero Node.js or database imports, so your frontend imports the same entity handles as your server.

Mount `wardedClient(appModel)` on Better Auth's `createAuthClient`:

```ts
// src/auth-client.ts (browser, React, Solid, Vue, Next.js, TanStack Start, or Expo)
import { createAuthClient } from "better-auth/client";
import { organizationClient } from "better-auth/client/plugins";
import { wardedClient } from "@warded/better-auth/client";
import { appModel, document } from "./auth-model";

export const authClient = createAuthClient({
	plugins: [
		organizationClient(),
		wardedClient(appModel),
	],
});

// Single permission check (scoped to the signed-in user and activeOrganizationId):
const { data } = await authClient.authz.can(document(docId).viewer);
// data.allowed === true

// Check multiple UI permissions in one HTTP request (POST /api/auth/warded/batch-check, max 100):
const { data: perms } = await authClient.authz.batchCan({
	canView: document(docId).viewer,
	isBlocked: document(docId).blocked,
});
// perms.results -> { canView: true, isBlocked: false }

// List every document the signed-in user can view:
const { data: listed } = await authClient.authz.listObjects(document.viewer);
// listed.ids -> [ "q4" ], listed.objects -> [ "document:q4" ]
```

`authz.plugin` mounts `POST /api/auth/warded/check`, `POST /api/auth/warded/batch-check`, and `POST /api/auth/warded/list-objects` with fail-closed defaults:

- Browser endpoints use `session.session.activeOrganizationId` exclusively. Explicit `tenantId` overrides return `403 Forbidden` unless the server provides an `authorizeTenant(session, tenantId)` callback that approves the tenant.
- Client-supplied `contextualTuples` and `context` keys are rejected with `403 Forbidden` by default. Populate trusted CEL context on the server with `resolveContext`, or explicitly allowlist non-privileged client keys via `allowClientContextKeys`.
- Frontend permission checks are for UI rendering; always enforce access on the server with `authz.allowed(session, ...)` before reading or mutating data.

## Extend and reduce models safely

Authorization schemas evolve over time. Warded checks model changes in both the TypeScript type system and live Postgres storage.

### Extending a model (`extendModel`)

Add new entities, add new relations onto existing entities, or register new conditions without rewriting the base schema:

```ts
import { entity, extendModel, r } from "warded";

const invoice = entity("invoice", {
	org: r.direct(organization),
	viewer: r.direct(user).or(r.rel("billing_admin", { from: "org" })),
});

const nextModel = extendModel(appModel, {
	organization: {
		billing_admin: r.direct(user).or("owner"),
	},
	invoice,
});
```

Strictly additive changes (check `diffModels(appModel, nextModel).breaking === false`) roll out without downtime: publish the new model version (`await authz.syncModel(tenantId)`), deploy code that reads and writes the new entities, then backfill any new tuples. Replacing an existing relation rewrite marks `diff.breaking === true` and requires coordinated rollout.

### Reducing a model (`reduceModel`)

Remove unused entities or relations with `reduceModel`. If a remaining relation still references something you omitted, both TypeScript and runtime validation reject the model until you omit the dependent relation or update it in `replace`:

```ts
import { reduceModel, r } from "warded";
import { BETTER_AUTH_DEFAULT_MODEL, betterAuthEntities } from "@warded/better-auth";

// Drop `group` and `team` if your app only needs users and organizations:
const orgOnlyModel = reduceModel(BETTER_AUTH_DEFAULT_MODEL, {
	omitTypes: ["group", "team"],
});

// Or drop SCIM `group` while keeping `team`, updating `team.member` in the same step:
const { user, organization } = betterAuthEntities;
const noScimModel = reduceModel(BETTER_AUTH_DEFAULT_MODEL, {
	omitTypes: ["group"],
	replace: {
		team: {
			member: r.direct(user).or(organization.admin.from("organization")),
		},
	},
});
```

### Diffing and production rollout (`diffModels`)

Models in `warded_models` are immutable versioned rows. Calling `syncModel(tenantId)` writes a new model version and invalidates cached verdicts for that tenant.

Check whether a model change is additive or breaking before deploying with `diffModels(previousModel, nextModel)`:

```ts
import { diffModels } from "warded";

const diff = diffModels(appModel, noScimModel);
// diff.breaking === true
// diff.removedTypes, diff.removedRelations, diff.removedRestrictions, diff.changedRewrites
```

What happens to leftover tuples in Postgres when you reduce a model:

1. Warded's evaluator fails closed (proved in Lean obligation `O11`, `invalid_direct_tuple_no_escalation`): any stored tuple whose type, relation, or restriction no longer exists in the active model is ignored and cannot grant access.
2. Any running code that still queries or writes the removed type or relation fails with `WardedValidationError`.
3. For zero-downtime contractions, follow expand-and-contract order: stop reading and writing the deprecated type or relation in app code, publish the reduced model via `syncModel`, and then delete orphaned tuples for `diff.removedTypes` and `diff.removedRelations` using `read` and `write({ deletes })`.

## Use with Effect v4

If your application uses Effect v4, resolve a schema-typed client directly from the `Warded` service tag with `Warded.forModel(appModel)`. You get typed errors (`UnauthorizedError`, `WardedValidationError`, `TupleConflictError`, `StoreError`), composable Layers (`WardedMemoryLive`, `WardedPgLive`, `WardedPgRlsLive`), and streaming via `Stream` (`effect/Stream`).

```ts
import * as Effect from "effect/Effect";
import { Warded, WardedMemoryLive } from "warded";

const program = Effect.gen(function* () {
	const authz = yield* Warded.forModel(appModel);
	yield* authz.syncModel("acme");

	yield* authz.write({
		tenantId: "acme",
		writes: [
			organization("acme").owner.grant(user("alice")),
			document("q4").org.grant(organization("acme")),
		],
	});

	return yield* authz.allowed({
		tenantId: "acme",
		user: user("alice"),
		target: document("q4").viewer,
	});
});

await Effect.runPromise(program.pipe(Effect.provide(WardedMemoryLive)));
```

## Store tuples in Postgres

`@warded/pg` builds on Drizzle `1.0.0-rc.6` Effect Postgres and ships generated SQL migrations in [`packages/pg/drizzle`](packages/pg/drizzle).

For plain async applications, provision migrations and RLS policies once as the schema owner, grant `SELECT, INSERT, UPDATE, DELETE` on the Warded tables (and `USAGE, SELECT` on schema sequences) to a non-owner `NOSUPERUSER NOBYPASSRLS` role, and then run application traffic with `enforceRls: true`:

```ts
import { createPgWarded } from "@warded/pg";

// One-time setup (schema owner): apply SQL migrations and ENABLE + FORCE RLS policies.
const setup = await createPgWarded(appModel, {
	url: process.env.DATABASE_OWNER_URL!,
	migrate: true,
	enableRls: true,
});
await setup.dispose();

// Runtime (non-owner NOBYPASSRLS role; pass `{ pglite: new PGlite() }` for embedded tests):
const authz = await createPgWarded(appModel, {
	url: process.env.DATABASE_URL!,
	enforceRls: true,
});

// Call `await authz.dispose()` on shutdown.
```

For Effect applications:

- `migrateWarded()` runs the generated SQL migrations.
- `enableTenantRls(db)` applies `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, and per-tenant isolation policies across all five tenant-scoped tables (`warded_tenants`, `warded_models`, `warded_tuples`, `warded_changelog`, `warded_assertions`) inside one transaction. The top-level `warded_stores` registry table is unscoped by design.
- `WardedPgLive` and `WardedPgRlsLive` provide the `Warded` service (individual storage layers `PgStoreRegistryLive`, `PgTupleStoreLive`, `PgModelStoreLive`, and `PgAssertionsStoreLive` are exported separately).
- `WardedPgRlsLive` wraps every tenant-scoped query in a transaction binding `set_config('app.tenant_id', $tenantId, true)`.
- When calling `mutateTuplesInTx(tx, tenantId, batch)` inside your own Drizzle transaction with RLS enabled, call `yield* setTransactionTenantContext(tx, tenantId)` first in that transaction.

## Expose the OpenFGA HTTP API

`@warded/http` mounts Warded's OpenFGA-compatible routes as a portable Web Fetch handler (`(request: Request) => Promise<Response>`). It serves `/health` and OpenAPI 3.1.0 at `/openapi.json` without auth, and protects `/stores/*` with pre-shared keys, OIDC JWKS bearer tokens via `effect/jose`, or a custom callback.

Built-in `preSharedKeys` and `oidc` credentials authorize access to all `/stores/*` routes. Custom `verifyToken(token, request)` runs only as a fallback when neither `preSharedKeys` nor `oidc` matches, so configure `verifyToken` as the sole verifier (or enforce scope in an upstream API gateway) when you need per-store tenancy or scopes. OIDC verification requires both `issuer` (HTTPS by default) and `audience`.

```ts
import { WardedMemoryLive } from "warded";
import { createWardedWebHandler } from "@warded/http";

const app = createWardedWebHandler(WardedMemoryLive, {
	auth: {
		preSharedKeys: [process.env.WARDED_API_KEY!],
		oidc: {
			issuer: "https://auth.example.com",
			audience: "warded-api",
		},
	},
});

// Pass `app.handler` to Bun.serve, Deno.serve, Node http, or Cloudflare Workers.
// Call `await app.dispose()` on shutdown.
```

To call a remote Warded server with typed Effect requests and responses, construct a client with `makeWardedHttpClient({ baseUrl })` and attach bearer credentials on the underlying `HttpClient` via `HttpClient.mapRequest(HttpClientRequest.bearerToken(token))`.

## Use the CLI

`@warded/cli` ships the `warded` binary for validating `.fga` files, converting between DSL and OpenFGA JSON, running `.fga.yaml` test suites in CI, and launching a local server:

```sh
warded model validate model.fga
warded model validate base.fga billing.fga          # Composes modular schema 1.2 files
warded model transform model.fga --to json
warded model test tests/auth.fga.yaml
warded serve --port 8080 --api-key dev-secret
warded serve --port 8080 --oidc-issuer https://auth.example.com --oidc-audience warded
```

## Packages

| Package | Directory | Purpose |
| --- | --- | --- |
| `warded` | [`packages/warded`](packages/warded) | Entity handles (`entity`), typed model and CEL builder (`defineModel`, `extendModel`, `reduceModel`, `diffModels`, `cond`, `r`, `t`), Promise client (`createWarded`), OpenFGA 1.1 and 1.2 DSL parser, indexed ReBAC evaluator, versioned cache, and Effect v4 SDK |
| `@warded/pg` | [`packages/pg`](packages/pg) | Promise Postgres client (`createPgWarded`), Drizzle v1.0.0 RC Effect Postgres layers, generated SQL migrations, atomic `mutateTuplesInTx`, and `WardedPgRlsLive` |
| `@warded/http` | [`packages/http`](packages/http) | OpenFGA-compatible Effect `HttpApi`, NDJSON `streamed-list-objects`, OpenAPI 3.1.0, typed client, and pre-shared key or OIDC JWKS auth |
| `@warded/better-auth` | [`packages/better-auth`](packages/better-auth) | `betterAuthEntities`, `createWardedBetterAuth` (`can`, `allowed`, `listObjects`, `write`, `organizationHooks`, `plugin`), browser-safe `wardedClient` (`@warded/better-auth/client`), SCIM sync helpers, and transactional Drizzle sync |
| `@warded/cli` | [`packages/cli`](packages/cli) | Model validation, DSL-to-JSON conversion, `.fga.yaml` test runner, and standalone HTTP server |

## Formal verification in Lean 4

Authorization bugs often hide in graph edge cases: a cycle inside a `but not` branch can flip a deny into an allow, a stale cache entry can keep a revoked user authorized, or a `ListObjects` optimization can drift from `Check`.

Warded models its core evaluator in [`lean/Warded/`](lean/Warded) as a total 5-valued Kleene algebra (`allowed`, `denied`, `cycle`, `depthExceeded`, `conditionError`) and proves 35 theorems covering obligations `O1` through `O17`:

- Soundness and completeness of `evalCheck` against the formal authorization relation on finite cycle-free derivations.
- Cycle, depth-limit, and condition-error safety under `but not` exclusions.
- Equivalence between `Check`, `ListObjects`, concrete `ListUsers`, `BatchCheck`, and indexed `(object, relation)` lookups over the modeled finite tuple sets.
- Multi-tenant isolation across writes, deletes, contextual tuples, and store purges.
- Monotonic consistency tokens that reject stale cache hits after any revocation.
- Type-restriction and condition-facet non-escalation on direct tuples.

Every theorem builds in Lean 4.35.0 with zero `sorry` and only Lean's standard axioms (`propext`, `Classical.choice`, `Quot.sound`). Run the proof check and axiom audit yourself:

```sh
pnpm lean:verify
```

Three boundaries sit outside the Lean proof and are verified by tests in `pnpm test`:

1. Lean-to-TypeScript refinement: [`packages/warded/test/differential.test.ts`](packages/warded/test/differential.test.ts) tests the TypeScript evaluator (`packages/warded/src/eval.ts`) against the compiled Lean binary (`warded-oracle`) on randomized cyclic, exclusion, wildcard, TTU, indexed, and conditional graphs, plus every valid assertion in OpenFGA's official `consolidated_1_1_tests.yaml` (153 suites) and `abac_tests.yaml` (34 suites).
2. CEL parsing and execution: Lean parameterizes conditions over an abstract `CondEval` oracle; concrete CEL evaluation (`packages/warded/src/cel.ts`, enforcing persisted tuple-context precedence over request context, AST depth, unified data-proportional work and regex budgets, 16 KiB frozen JSON tuple condition contexts across both memory and Postgres stores, string-keyed null-prototype maps, structural map/list equality, strict CEL string escapes and raw strings `r'...'`, checked finite IEEE-754 arithmetic rejecting overflow/`NaN`, 0-argument UTC-only timestamp accessors, private value brands, strict RFC 3339 timestamps, and a linear-time Thompson NFA Warded regex subset over UTF-16 code units where `.` excludes `\n`/`\r`, `\d`/`\w`/`\s`/`\b` are ASCII-only, and POSIX classes `[[:alpha:]]`/`[[=a=]]`/`[[.a.]]`, stacked/possessive quantifiers, backreferences, lookarounds, inline flags, and unknown alphanumeric escapes fail closed) is tested by the 34 ABAC suites and unit tests.
3. Adapters and transport: Postgres migrations, atomic store delete, transactional rollbacks, and `FORCE ROW LEVEL SECURITY` (`@warded/pg`), HTTP/OIDC auth (`@warded/http`), Better Auth session scoping (`@warded/better-auth`), and CLI commands (`@warded/cli`) are verified by runtime integration tests.

Read [`docs/LDD-SPEC.md`](docs/LDD-SPEC.md) for the complete theorem ledger and trust boundaries.

## Performance

Measured on Node 26 via `pnpm bench` ([`packages/pg/scripts/bench.mts`](packages/pg/scripts/bench.mts)). Postgres benchmarks run in-process on PGlite.

| Benchmark | Throughput | Latency |
| --- | ---: | ---: |
| `check` (5,000-user doc, miss) | 1,969,261 ops/s | 0.5 us |
| `check` (14-layer diamond DAG, miss) | 50,221 ops/s | 19.9 us |
| `listObjects` (2,000 docs, 3 hits) | 355,257 ops/s | 2.8 us |
| `listUsers` (5,000-user doc) | 2,535 ops/s | 394.4 us |
| `check` ABAC CEL (`timestamp` + `in_cidr` + `exists`) | 509,140 ops/s | 2.0 us |
| `MemoryStore` write + delete (at 1k tuples) | 33,368 ops/s | 30.0 us |
| `Warded.check` (in-memory, `HIGHER_CONSISTENCY`) | 318,782 ops/s | 3.1 us |
| `Warded.check` (in-memory, cached) | 695,867 ops/s | 1.4 us |
| Postgres batch write (100 tuples/tx, PGlite) | 151 ops/s | 6,634.5 us |
| Postgres `Warded.check` (`HIGHER_CONSISTENCY`, PGlite) | 1,373 ops/s | 728.2 us |
| Postgres `Warded.check` (cached, PGlite) | 2,266 ops/s | 441.4 us |

The evaluator uses bucketed incremental tuple indexes, Kleene-safe DAG memoization, reverse-BFS candidate pruning for `listObjects`, and 32-bit IPv4 CIDR bitmasks. The Postgres adapter batches writes into multi-row inserts and fetches version, active model ID, and root tuples in one SQL roundtrip.

## Development

Requires Node 24+, pnpm, and Lean 4.35.0 (via `elan`) if you want to rebuild the proofs.

```sh
pnpm install
pnpm lean:verify          # Compile Lean 4 proofs, build warded-oracle, and check axioms
pnpm typecheck            # Type-check all 5 packages and tests
pnpm build                # Build all workspace packages
pnpm test                 # Run all test suites in parallel
pnpm bench                # Run the core and Postgres benchmark suite
pnpm db:generate          # Generate Drizzle SQL migrations in packages/pg/drizzle
```

## License

MIT
