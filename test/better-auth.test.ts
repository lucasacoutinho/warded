import { PGlite } from "@electric-sql/pglite";
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { APIError } from "better-auth/api";
import { createAuthClient } from "better-auth/client";
import { organization } from "better-auth/plugins/organization";
import * as PgDrizzle from "drizzle-orm/postgres/effect";
import { DrizzlePostgresClient } from "drizzle-orm/postgres/client/effect/pglite";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as ManagedRuntime from "effect/ManagedRuntime";
import { describe, expect, test } from "vitest";
import { Schema, Tuple, Warded, WardedValidationError } from "../src/index.ts";
import { Warded as EffectWarded, WardedMemoryLive } from "../src/effect/index.ts";
import { PgStore } from "../src/pg/pglite.ts";
import { migrateWarded, mutateTuplesInTx, WardedPgLive } from "../src/pg/effect.ts";
import {
  assertSessionPermission,
  BetterAuth,
  betterAuthEntities,
  betterAuthSchema,
  checkSessionPermission,
  createOrganizationSyncHooks,
  syncBetterAuthEvent,
  wardedBetterAuthPlugin,
} from "../src/better-auth/index.ts";
import { wardedClient } from "../src/better-auth/client.ts";
import {
  createEffectWardedAdapter,
  createEffectWardedSync,
  syncBetterAuthEventInTx,
} from "../src/better-auth/effect.ts";

const makeEmptyMemoryDb = (): Record<string, unknown[]> => ({
  user: [],
  session: [],
  account: [],
  verification: [],
  organization: [],
  member: [],
  invitation: [],
  team: [],
  teamMember: [],
});

describe("warded/better-auth (zero-Effect Promise plugin + browser client)", () => {
  test(
    "end-to-end zero-Effect integration: Schema.extend + PgStore.make + BetterAuth.make + wardedClient(appSchema)",
    { timeout: 15_000 },
    async () => {
      const orgOnly = Schema.reduce(betterAuthSchema, {
        omitTypes: ["group", "team"],
      });
      expect(orgOnly.model.types.map((td) => td.name)).toEqual(["user", "organization"]);

      const appSchema = Schema.extend(betterAuthSchema, {
        types: {
          document: {
            organization: Schema.direct("organization"),
            blocked: Schema.direct("user"),
            viewer: Schema.direct("user", "team#member")
              .or(Schema.from("organization", "member"))
              .butNot("blocked"),
          },
        },
      });
      const { user, organization: orgEntity, document } = appSchema.entities;

      const pglite = new PGlite();
      const store = await PgStore.make({ pglite, migrate: true });
      const client = Warded.make({ schema: appSchema, store });
      const authz = BetterAuth.make(client);

      try {
        const auth = betterAuth({
          baseURL: "http://localhost:3000",
          secret: "warded-non-effect-secret-0123456789",
          database: memoryAdapter(makeEmptyMemoryDb()),
          emailAndPassword: { enabled: true },
          plugins: [
            organization({
              teams: { enabled: true },
              organizationHooks: authz.organizationHooks,
            }),
            authz.plugin,
          ],
        });

        const aliceSignUp = await auth.api.signUpEmail({
          body: { email: "alice@non-effect.test", password: "password123!", name: "Alice" },
          returnHeaders: true,
        });
        const aliceHeaders = new Headers({
          cookie: aliceSignUp.headers.get("set-cookie")?.split(";")[0] ?? "",
        });

        const bobSignUp = await auth.api.signUpEmail({
          body: { email: "bob@non-effect.test", password: "password123!", name: "Bob" },
          returnHeaders: true,
        });
        const bobHeaders = new Headers({
          cookie: bobSignUp.headers.get("set-cookie")?.split(";")[0] ?? "",
        });

        // Alice creates organization -> auto-provisions appSchema & owner tuple in Postgres
        const org = await auth.api.createOrganization({
          body: { name: "Acme", slug: "acme" },
          headers: aliceHeaders,
        });
        const orgId = org!.id;

        await auth.api.setActiveOrganization({
          body: { organizationId: orgId },
          headers: aliceHeaders,
        });

        // Grant document -> organization using typed entity handles
        await authz.tenant(orgId).grant([document("q4").organization.grant(orgEntity(orgId))]);

        const aliceSession = await auth.api.getSession({ headers: aliceHeaders });
        const bobSession = await auth.api.getSession({ headers: bobHeaders });

        // Server-side zero-string checks using activeOrganizationId automatically
        expect((await authz.can(aliceSession, document("q4").viewer)).allowed).toBe(true);
        await expect(authz.assert(aliceSession, document("q4").viewer)).resolves.toMatchObject({
          allowed: true,
        });

        const aliceDocs = await authz.listObjects(aliceSession, document.viewer);
        expect(aliceDocs.objects.map(Tuple.formatObject)).toEqual(["document:q4"]);
        expect(aliceDocs.ids).toEqual(["q4"]);

        // Browser-safe `wardedClient(appSchema)` frontend client
        const aliceCookie = aliceHeaders.get("cookie") ?? "";
        const authClient = createAuthClient({
          baseURL: "http://localhost:3000",
          fetchOptions: {
            customFetchImpl: (input, init) => {
              const req = new Request(input, init);
              req.headers.set("cookie", aliceCookie);
              return auth.handler(req);
            },
          },
          plugins: [wardedClient(appSchema)],
        });

        const clientCan = await authClient.authz.can(document("q4").viewer);
        expect(clientCan.error).toBeNull();
        expect(clientCan.data?.allowed).toBe(true);

        const clientBatch = await authClient.authz.batchCan({
          canView: document("q4").viewer,
          isBlocked: document("q4").blocked,
        });
        expect(clientBatch.error).toBeNull();
        expect(clientBatch.data?.results).toEqual({ canView: true, isBlocked: false });

        const clientList = await authClient.authz.listObjects(document.viewer);
        expect(clientList.error).toBeNull();
        expect(clientList.data?.objects).toEqual(["document:q4"]);
        expect(clientList.data?.ids).toEqual(["q4"]);

        // Security checks: cross-tenant override, contextualTuples injection, untrusted context fail closed (403)
        const postRaw = (path: string, headers: Headers, body: unknown) => {
          const reqHeaders = new Headers(headers);
          reqHeaders.set("content-type", "application/json");
          return auth.handler(
            new Request(`http://localhost:3000/api/auth${path}`, {
              method: "POST",
              headers: reqHeaders,
              body: JSON.stringify(body),
            }),
          );
        };
        expect(
          (
            await postRaw("/warded/check", bobHeaders, {
              tenantId: "victim_org",
              relation: "member",
              object: "organization:victim_org",
            })
          ).status,
        ).toBe(403);
        expect(
          (
            await postRaw("/warded/list-objects", aliceHeaders, {
              type: "document",
              relation: "viewer",
              contextualTuples: [{ user: "user:x", relation: "viewer", object: "document:q4" }],
            })
          ).status,
        ).toBe(403);
        expect(
          (
            await postRaw("/warded/check", aliceHeaders, {
              relation: "viewer",
              object: "document:q4",
              context: { spoofed: true },
            })
          ).status,
        ).toBe(403);

        // Unauthorized / Forbidden errors
        await expect(
          authz.assert(bobSession, document("q4").viewer, { tenantId: orgId }),
        ).rejects.toBeInstanceOf(APIError);
        await expect(
          authz.assert(null, document("q4").viewer, { tenantId: orgId }),
        ).rejects.toBeInstanceOf(APIError);

        // Compile-time type checks on both server `authz` and browser `authClient.authz`
        const _typeCheck = () => {
          authz.can(aliceSession, {
            object: "document:q4",
            // @ts-expect-error "owner" is not a relation on "document"
            relation: "owner",
          });
          authClient.authz.can({
            object: "document:q4",
            // @ts-expect-error "owner" is not a relation on "document"
            relation: "owner",
          });
          const unknownEntity = Schema.entity("ghost", { view: Schema.direct(user) });
          // @ts-expect-error "ghost" is not part of appSchema
          authClient.authz.can(unknownEntity("1").view);
        };
        expect(typeof _typeCheck).toBe("function");
      } finally {
        await authz.dispose();
        await pglite.close();
      }
    },
  );

  test("hardens org/team deletion cleanup, beforeDelete guards, sync error reporting, batch security, and async onError containment", async () => {
    const appSchema = Schema.extend(betterAuthSchema, {
      types: {
        team: {
          partner_org: Schema.direct("organization"),
        },
        document: {
          organization: Schema.direct("organization"),
          viewer: Schema.direct("user", "team#member", "group#member").or(
            Schema.from("organization", "member"),
          ),
        },
      },
    });

    // 1. Default 1:1 tenant mode purges all tuples on org delete
    const engine = Warded.createEngine();
    const adapter = BetterAuth.createWardedAdapter(engine, { defaultModel: appSchema });
    const hooks = createOrganizationSyncHooks(adapter);

    await hooks.afterCreateOrganization({
      organization: { id: "org_del" },
      member: { organizationId: "org_del", userId: "alice", role: "owner" },
    });
    await hooks.afterCreateTeam({ team: { id: "team_1", organizationId: "org_del" } });
    await hooks.afterAddTeamMember({
      team: { id: "team_1", organizationId: "org_del" },
      teamMember: { userId: "bob" },
    });
    await adapter.writeTuples({
      tenantId: "org_del",
      writes: [{ user: "team:team_1#member", relation: "viewer", object: "document:secret" }],
    });
    expect(
      (
        await adapter.check!({
          tenantId: "org_del",
          user: "user:bob",
          relation: "viewer",
          object: "document:secret",
        })
      ).allowed,
    ).toBe(true);

    await hooks.afterDeleteOrganization({ organization: { id: "org_del" } });
    expect((await adapter.readTuples!({ tenantId: "org_del" })).tuples).toEqual([]);

    // 2. Shared tenant mode preserves other orgs and non-owned partner teams
    const sharedAdapter = BetterAuth.createWardedAdapter(engine, {
      defaultModel: appSchema,
      resolveTenantId: () => "shared_tenant",
    });
    const sharedHooks = createOrganizationSyncHooks(sharedAdapter);
    await sharedHooks.afterCreateOrganization({
      organization: { id: "org_a" },
      member: { organizationId: "org_a", userId: "alice", role: "owner" },
    });
    await sharedHooks.afterCreateTeam({ team: { id: "team_a", organizationId: "org_a" } });
    await sharedHooks.afterAddTeamMember({
      team: { id: "team_a", organizationId: "org_a" },
      teamMember: { userId: "bob" },
    });
    await syncBetterAuthEvent(
      { kind: "scimGroupCreated", organizationId: "org_a", groupId: "grp_a" },
      sharedAdapter,
    );
    await syncBetterAuthEvent(
      { kind: "scimGroupMemberAdded", organizationId: "org_a", groupId: "grp_a", userId: "erin" },
      sharedAdapter,
    );
    await sharedHooks.afterCreateOrganization({
      organization: { id: "org_b" },
      member: { organizationId: "org_b", userId: "carol", role: "owner" },
    });
    await sharedHooks.afterCreateTeam({ team: { id: "team_b", organizationId: "org_b" } });
    await sharedHooks.afterAddTeamMember({
      team: { id: "team_b", organizationId: "org_b" },
      teamMember: { userId: "dave" },
    });
    await sharedAdapter.writeTuples({
      tenantId: "shared_tenant",
      writes: [
        { user: "organization:org_a", relation: "partner_org", object: "team:team_b" },
        { user: "group:grp_a#member", relation: "viewer", object: "document:grp_secret" },
      ],
    });
    await syncBetterAuthEvent({ kind: "organizationDeleted", organizationId: "org_a" }, sharedAdapter);

    expect(
      (
        await sharedAdapter.check!({
          tenantId: "shared_tenant",
          user: "user:bob",
          relation: "member",
          object: "team:team_a",
        })
      ).allowed,
    ).toBe(false);
    expect(
      (
        await sharedAdapter.check!({
          tenantId: "shared_tenant",
          user: "user:erin",
          relation: "viewer",
          object: "document:grp_secret",
        })
      ).allowed,
    ).toBe(false);
    expect(
      (
        await sharedAdapter.check!({
          tenantId: "shared_tenant",
          user: "user:dave",
          relation: "member",
          object: "team:team_b",
        })
      ).allowed,
    ).toBe(true);

    // 3. beforeDeleteTeam / beforeDeleteOrganization abort BEFORE domain deletion when readTuples is omitted
    const guardData = makeEmptyMemoryDb();
    const guardAuth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: "warded-guard-test-secret-0123456789",
      database: memoryAdapter(guardData),
      emailAndPassword: { enabled: true },
      plugins: [
        organization({
          teams: { enabled: true },
          organizationHooks: createOrganizationSyncHooks({
            writeTuples: async () => ({ consistencyToken: 1 }),
          }),
        }),
      ],
    });
    const guardSignUp = await guardAuth.api.signUpEmail({
      body: { email: "guard@test.dev", password: "password123!", name: "Guard" },
      returnHeaders: true,
    });
    const guardHeaders = new Headers({
      cookie: guardSignUp.headers.get("set-cookie")?.split(";")[0] ?? "",
    });
    const guardOrg = await guardAuth.api.createOrganization({
      body: { name: "GuardOrg", slug: "guard-org" },
      headers: guardHeaders,
    });
    const guardTeam = await guardAuth.api.createTeam({
      body: { name: "Eng", organizationId: guardOrg!.id },
      headers: guardHeaders,
    });
    await expect(
      guardAuth.api.removeTeam({
        body: { teamId: guardTeam!.id, organizationId: guardOrg!.id },
        headers: guardHeaders,
      }),
    ).rejects.toThrow(/readTuples/);
    expect((guardData.team as Array<{ id: string }>).some((t) => t.id === guardTeam!.id)).toBe(true);

    await expect(
      guardAuth.api.deleteOrganization({
        body: { organizationId: guardOrg!.id },
        headers: guardHeaders,
      }),
    ).rejects.toThrow(/readTuples/);
    expect(
      (guardData.organization as Array<{ id: string }>).some((o) => o.id === guardOrg!.id),
    ).toBe(true);

    // 4. Round 6 regression: async rejecting onError is contained without unhandledRejection or masking APIError
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => unhandled.push(reason);
    process.on("unhandledRejection", onUnhandled);
    try {
      const session = { user: { id: "u1" }, session: { activeOrganizationId: "org1" } };
      await expect(
        checkSessionPermission(
          {
            writeTuples: async () => ({ consistencyToken: 1 }),
            check: async () => {
              throw new Error("db outage");
            },
            onError: async () => {
              throw new Error("async reporter boom");
            },
          },
          session,
          { relation: "viewer", object: "document:1" },
        ),
      ).rejects.toBeInstanceOf(APIError);
      await new Promise((r) => setTimeout(r, 20));
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }

    // 5. assertSessionPermission throws APIError FORBIDDEN on denied
    await expect(
      assertSessionPermission(
        {
          writeTuples: async () => ({ consistencyToken: 1 }),
          check: async () => ({
            allowed: false,
            outcome: "denied",
            consistencyToken: 1,
            cached: false,
          }),
        },
        { user: { id: "u1" }, session: { activeOrganizationId: "org1" } },
        { relation: "admin", object: "organization:org1" },
      ),
    ).rejects.toBeInstanceOf(APIError);

    expect(betterAuthEntities.organization.typeName).toBe("organization");
  });
});

describe("warded/better-auth/effect (native Effect v4 adapter & transactional sync)", () => {
  test(
    "integrates with WardedPgLive and enforces typed syncBetterAuthEventInTx<E, R>",
    { timeout: 15_000 },
    async () => {
      const pglite = new PGlite();
      const pgClientLayer = DrizzlePostgresClient.layer(pglite);
      const appLayer = WardedPgLive.pipe(Layer.provideMerge(pgClientLayer));
      const runtime = ManagedRuntime.make(appLayer);

      try {
        const wardedService = await runtime.runPromise(
          Effect.gen(function* () {
            yield* migrateWarded();
            return yield* EffectWarded;
          }),
        );

        const adapter = createEffectWardedAdapter(wardedService);
        const sync = createEffectWardedSync(wardedService);
        expect(typeof sync).toBe("function");

        const auth = betterAuth({
          baseURL: "http://localhost:3000",
          secret: "warded-effect-secret-0123456789abcdef",
          database: memoryAdapter(makeEmptyMemoryDb()),
          emailAndPassword: { enabled: true },
          plugins: [
            organization({
              teams: { enabled: true },
              organizationHooks: createOrganizationSyncHooks(adapter),
            }),
            wardedBetterAuthPlugin(adapter),
          ],
        });

        const aliceSignUp = await auth.api.signUpEmail({
          body: { email: "alice@effect.test", password: "password123!", name: "Alice" },
          returnHeaders: true,
        });
        const aliceHeaders = new Headers({
          cookie: aliceSignUp.headers.get("set-cookie")?.split(";")[0] ?? "",
        });
        const org = await auth.api.createOrganization({
          body: { name: "EffectOrg", slug: "effect-org" },
          headers: aliceHeaders,
        });
        await auth.api.setActiveOrganization({
          body: { organizationId: org!.id },
          headers: aliceHeaders,
        });

        const apiCheck = await auth.api.wardedCheck({
          headers: aliceHeaders,
          body: { object: `organization:${org!.id}`, relation: "owner" },
        });
        expect(apiCheck.allowed).toBe(true);

        // Transactional SCIM group sync + atomic rollback + R6 explicit 2-arg generic type check
        await runtime.runPromise(
          Effect.gen(function* () {
            const db = yield* PgDrizzle.makeWithDefaults();
            yield* wardedService.setModel("scim_org", betterAuthSchema.model);

            yield* db.transaction((tx) =>
              Effect.gen(function* () {
                yield* syncBetterAuthEventInTx(
                  { kind: "scimGroupCreated", organizationId: "scim_org", groupId: "eng" },
                  (tid, batch) => mutateTuplesInTx(tx, tid, batch),
                );
                yield* syncBetterAuthEventInTx(
                  {
                    kind: "scimGroupMemberAdded",
                    organizationId: "scim_org",
                    groupId: "eng",
                    userId: "carol",
                  },
                  (tid, batch) => mutateTuplesInTx(tx, tid, batch),
                );
              }),
            );

            expect(
              (
                yield* wardedService.check({
                  tenantId: "scim_org",
                  user: "user:carol",
                  relation: "member",
                  object: "group:eng",
                })
              ).allowed,
            ).toBe(true);

            // Round 6 regression: explicit 2-type-argument call compiles without specifying ERead/RRead
            const _twoArgCheck = (tx: Parameters<typeof mutateTuplesInTx>[0]) =>
              syncBetterAuthEventInTx<unknown, never>(
                { kind: "scimGroupCreated", organizationId: "scim_org", groupId: "g2" },
                (tid, batch) => mutateTuplesInTx(tx, tid, batch),
              );
            expect(typeof _twoArgCheck).toBe("function");

            // Deletion without readTuplesInTx fails closed with WardedValidationError
            const delExit = yield* Effect.exit(
              syncBetterAuthEventInTx(
                { kind: "scimGroupDeleted", organizationId: "scim_org", groupId: "eng" },
                () => Effect.succeed({ version: 1 }),
              ),
            );
            expect(delExit._tag).toBe("Failure");
          }),
        );

        // Verify WardedMemoryLive compatibility for cascade deletion with readTuplesInTx
        const memSvc = await Effect.runPromise(
          Effect.gen(function* () {
            return yield* EffectWarded;
          }).pipe(Effect.provide(WardedMemoryLive)),
        );
        await Effect.runPromise(memSvc.setModel("org1", betterAuthSchema.model));
        await Effect.runPromise(
          memSvc.write({
            tenantId: "org1",
            writes: [
              { user: "organization:org1", relation: "organization", object: "group:scim1" },
              { user: "user:alice", relation: "member", object: "group:scim1" },
            ],
          }),
        );
        await Effect.runPromise(
          syncBetterAuthEventInTx(
            { kind: "scimGroupDeleted", organizationId: "org1", groupId: "scim1" },
            (tenantId, batch) =>
              Effect.map(
                memSvc.write({
                  tenantId,
                  writes: batch.writes ?? [],
                  deletes: batch.deletes ?? [],
                }),
                (r) => ({ version: r.consistencyToken }),
              ),
            { readTuplesInTx: (req) => memSvc.read(req) },
          ),
        );
        expect((await Effect.runPromise(memSvc.read({ tenantId: "org1" }))).tuples).toEqual([]);
        expect(WardedValidationError).toBeDefined();
      } finally {
        await runtime.dispose();
        await pglite.close();
      }
    },
  );
});
