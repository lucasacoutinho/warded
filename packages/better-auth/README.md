# @warded/better-auth

Better Auth integration for Warded. Synchronizes organization, member, role, and team mutations into Warded tuples via after-hooks, provides application-wired SCIM and transactional Drizzle sync helpers, exposes typed server permission guards, and ships a browser-safe Better Auth client plugin.

## Install

```sh
pnpm add warded @warded/better-auth @warded/pg better-auth effect
```

## Server setup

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

export const authz = createWardedBetterAuth(
	await createPgWarded(appModel, { url: process.env.DATABASE_URL!, enforceRls: true }),
	{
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

Check permissions on the server from a Better Auth session (use server-derived `context` values and enforce `authz.allowed` before reading or mutating data):

```ts
const session = await auth.api.getSession({ headers: request.headers });

await authz.allowed(session, document(docId).viewer);
const { allowed } = await authz.can(session, document(docId).viewer);
const { objects } = await authz.listObjects(session, document.viewer);
```

## Frontend client

Import `wardedClient` from `@warded/better-auth/client` (zero Node.js or database imports) together with your shared `appModel` and entity handles:

```ts
import { createAuthClient } from "better-auth/client";
import { organizationClient } from "better-auth/client/plugins";
import { wardedClient } from "@warded/better-auth/client";
import { appModel, document } from "./auth-model";

export const authClient = createAuthClient({
	plugins: [organizationClient(), wardedClient(appModel)],
});

const { data } = await authClient.authz.can(document(docId).viewer);
const { data: perms } = await authClient.authz.batchCan({
	canView: document(docId).viewer,
	isBlocked: document(docId).blocked,
});
const { data: listed } = await authClient.authz.listObjects(document.viewer);
```

## Session endpoint security defaults

- `POST /warded/check`, `POST /warded/batch-check` (max 100 items), and `POST /warded/list-objects` scope queries strictly to `session.session.activeOrganizationId`. Explicit `tenantId` overrides return `403 Forbidden` unless you supply an `authorizeTenant(session, tenantId)` callback.
- Client-supplied `contextualTuples` and `context` keys are rejected with `403 Forbidden` by default. Supply server-trusted CEL context with `resolveContext` or opt in to specific non-privileged keys with `allowClientContextKeys`.
- Organization, team, and SCIM group deletion validate cleanup configuration before deleting domain records: `beforeDeleteOrganization` requires `readTuples` or `onDeleteOrganizationCleanup` (automatically wired by `createWardedBetterAuth` and `createEffectWardedAdapter`), and `beforeDeleteTeam` requires `readTuples` before Better Auth commits a team deletion. Because Better Auth `after*` hooks execute post-commit, configure `onSyncError` to enqueue durable replay/reconciliation if a runtime reader or writer error occurs after Better Auth commits.
- When domain deletion and authorization revocation must commit or roll back atomically in one database transaction (including SCIM group sync), call `syncBetterAuthEventInTx` inside your Drizzle transaction. Pass `options.readTuplesInTx` when applying `teamDeleted` or `scimGroupDeleted` so dependent member and `#member` tuples are enumerated and revoked atomically inside the same transaction (omitting `readTuplesInTx`, or passing `organizationDeleted`, fails closed with `WardedValidationError`).

Full documentation: [github.com/lucasacoutinho/warded](https://github.com/lucasacoutinho/warded).

## License

MIT
