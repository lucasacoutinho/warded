# warded

Warded is a TypeScript implementation of OpenFGA 1.1 (Zanzibar ReBAC and CEL ABAC) whose core authorization semantics are formally proved in Lean 4. It ships both a plain `async`/`await` client and a native Effect v4 SDK.

## Install

```sh
pnpm add warded effect
```

## Quickstart (plain TypeScript)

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

await authz.write({
	tenantId: "acme",
	writes: [
		organization("acme").owner.grant(user("alice")),
		document("q4").org.grant(organization("acme")),
		document("q4").viewer.grant(user("bob"), activeGrant({ expires_at: "2026-12-31T00:00:00Z" })),
	],
});

const alice = await authz.check({
	tenantId: "acme",
	user: user("alice"),
	target: document("q4").viewer,
});
// { allowed: true, outcome: "allowed", consistencyToken: 1, cached: false }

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

## Model evolution

- `extendModel(base, additions)` adds entities, relations, or conditions without rewriting the base schema.
- `reduceModel(base, { omitTypes, omitRelations, omitConditions, replace })` removes entities or relations and rejects dangling references at both compile time and runtime.
- `diffModels(previous, next)` classifies additive vs. breaking transitions before publishing a new model version.
- `parseDsl`, `formatDsl`, `fromOpenFgaJson`, and `toOpenFgaJson` convert between `.fga` DSL, OpenFGA 1.1 JSON, and `AuthModel`.

## Effect v4 SDK

Resolve a model-typed client from the `Warded` service tag with `Warded.forModel(appModel)` and provide `WardedMemoryLive` (or `WardedPgLive` / `WardedPgRlsLive` from `@warded/pg`).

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

## Companion packages

- [`@warded/pg`](https://github.com/lucasacoutinho/warded/tree/main/packages/pg): Postgres storage, Drizzle migrations, transactional writes, and Row-Level Security.
- [`@warded/better-auth`](https://github.com/lucasacoutinho/warded/tree/main/packages/better-auth): Better Auth organization/team sync, server guards, and browser client.
- [`@warded/http`](https://github.com/lucasacoutinho/warded/tree/main/packages/http): OpenFGA-compatible HTTP API, OpenAPI 3.1, and OIDC JWKS auth.
- [`@warded/cli`](https://github.com/lucasacoutinho/warded/tree/main/packages/cli): Model validation, `.fga.yaml` test runner, and standalone server.

Full documentation and Lean 4 formal verification ledger: [github.com/lucasacoutinho/warded](https://github.com/lucasacoutinho/warded).

## License

MIT
