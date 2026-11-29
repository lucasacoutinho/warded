# Collaborative Notes with Alchemy, Effect v4, Better Auth, and Warded

A collaborative Notes app built on Alchemy's `cloudflare-domain-better-auth` example, replacing hardcoded `user.userId !== id` checks with Warded ReBAC authorization, Better Auth organization and team sync, dynamic custom workspace roles, and typed browser permission checks in Foldkit.

## What this example shows

- **Shared typed ReBAC schema ([src/Authz.schema.ts](./src/Authz.schema.ts))**: extends `betterAuthSchema` from `@lucasacoutinho/warded/better-auth/client` with `notebook` (`owner`, `editor`, `viewer`, `blocked`, `organization`) and `role` (`assignee`) so both the Cloudflare Worker and Vite browser bundle share one compile-time schema.
- **Better Auth + Warded sync ([src/Auth.ts](./src/Auth.ts))**: wires `organization({ teams: { enabled: true }, organizationHooks: createOrganizationSyncHooks(adapter) })` and `wardedBetterAuthPlugin(adapter)` into `@alchemy.run/better-auth`.
- **Warded RPC middleware ([src/Authz.middleware.ts](./src/Authz.middleware.ts))**: keeps Alchemy `Domain.Aggregate` `decide` handlers pure while checking `editor`, `owner`, and organization `admin` permissions in Warded before commands run and committing linearizable tuple mutations when commands succeed.
- **Warded read validation ([src/Notes.view.ts](./src/Notes.view.ts))**: resolves `NotesAuthz` once in `Notes.toLayer` and checks `notebook(id).viewer` on every read and live watch update.
- **Typed Foldkit UI ([src/web/Notes.ts](./src/web/Notes.ts))**: calls `auth.authz.batchCan({ canEdit, canShare })` via `wardedClient(NotesAuthzSchema)` to enable or hide edit and share controls.

## Run locally

```sh
# Build the root warded package first
pnpm --dir ../.. build

pnpm install
cp .env.example .env
pnpm dev
```

`alchemy dev` prints the local Worker URL. Register `<app url>/api/auth/callback/github` and `<app url>/api/auth/callback/google` in your OAuth apps.

## Typecheck, build, and test

```sh
pnpm typecheck
pnpm build
pnpm test
```

The tests run Foldkit `Story` unit tests ([test/Notes.app.test.ts](./test/Notes.app.test.ts)) and full HTTP integration tests ([test/Authz.test.ts](./test/Authz.test.ts)) against a local OpenID Connect provider, Better Auth organizations, Warded's Effect v4 service, and `NotesApi` over HTTP.
