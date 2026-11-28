# @warded/better-auth

Better Auth integration for Warded. Automatically syncs organization, member, role, team, and SCIM changes into Warded tuples, exposes typed server permission guards, and ships a browser-safe Better Auth client plugin.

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
	await createPgWarded(appModel, { url: process.env.DATABASE_URL!, migrate: true }),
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

Check permissions on the server from a Better Auth session:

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

Full documentation: [github.com/lucasacoutinho/warded](https://github.com/lucasacoutinho/warded).

## License

MIT
