import { PGlite } from "@electric-sql/pglite";
import { createPgWarded, migrateWarded, mutateTuplesInTx, WardedPgLive } from "@warded/pg";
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
import { entity, extendModel, formatObjectRef, r, reduceModel, Warded, WardedMemoryLive, WardedValidationError } from "warded";
import {
  assertSessionPermission,
  BETTER_AUTH_DEFAULT_MODEL,
  betterAuthEntities,
  checkSessionPermission,
  createEffectWardedAdapter,
  createEffectWardedSync,
  createOrganizationSyncHooks,
  createWardedBetterAuth,
  syncBetterAuthEvent,
  syncBetterAuthEventInTx,
  wardedBetterAuthPlugin,
  wardedClient,
} from "../src/index.ts";

describe("@warded/better-auth", () => {
  test("syncs organization member, role update, team creation, and revocation into Warded", async () => {
    const program = Effect.gen(function* () {
      const warded = yield* Warded;
      yield* warded.setModel("org_1", BETTER_AUTH_DEFAULT_MODEL);

      const options = {
        writeTuples: createEffectWardedSync(warded),
      };

      const plugin = wardedBetterAuthPlugin(options);
      expect(plugin.id).toBe("warded");

      const hooks = createOrganizationSyncHooks(options);

      // Add Alice as owner and create team_eng under org_1
      yield* Effect.promise(() =>
        hooks.afterAddMember({
          member: { organizationId: "org_1", userId: "alice", role: "owner" },
        }),
      );
      yield* Effect.promise(() =>
        hooks.afterCreateTeam({
          team: { id: "team_eng", organizationId: "org_1" },
        }),
      );
      yield* Effect.promise(() =>
        hooks.afterAddTeamMember({
          team: { id: "team_eng", organizationId: "org_1" },
          teamMember: { userId: "bob" },
        }),
      );

      // Owner inherits admin -> member on org_1 AND admin from organization on team_eng
      const aliceTeamMember = yield* warded.check({
        tenantId: "org_1",
        user: "user:alice",
        relation: "member",
        object: "team:team_eng",
      });
      expect(aliceTeamMember.allowed).toBe(true);

      const bobTeamMember = yield* warded.check({
        tenantId: "org_1",
        user: "user:bob",
        relation: "member",
        object: "team:team_eng",
      });
      expect(bobTeamMember.allowed).toBe(true);

      // Downgrade Alice from owner to member -> loses admin on org_1 and loses team_eng access
      yield* Effect.promise(() =>
        hooks.afterUpdateMemberRole({
          member: { organizationId: "org_1", userId: "alice", role: "member" },
          previousRole: "owner",
        }),
      );

      const aliceAdminAfter = yield* warded.check({
        tenantId: "org_1",
        user: "user:alice",
        relation: "admin",
        object: "organization:org_1",
      });
      expect(aliceAdminAfter.allowed).toBe(false);

      const aliceOrgMemberAfter = yield* warded.check({
        tenantId: "org_1",
        user: "user:alice",
        relation: "member",
        object: "organization:org_1",
      });
      expect(aliceOrgMemberAfter.allowed).toBe(true);

      const aliceTeamAfterDowngrade = yield* warded.check({
        tenantId: "org_1",
        user: "user:alice",
        relation: "member",
        object: "team:team_eng",
      });
      expect(aliceTeamAfterDowngrade.allowed).toBe(false);

      // Remove Alice from org_1 -> immediate full revocation
      yield* Effect.promise(() =>
        hooks.afterRemoveMember({
          member: { organizationId: "org_1", userId: "alice", role: "member" },
        }),
      );

      const aliceAfterRemoval = yield* warded.check({
        tenantId: "org_1",
        user: "user:alice",
        relation: "member",
        object: "organization:org_1",
      });
      expect(aliceAfterRemoval.allowed).toBe(false);
    }).pipe(Effect.provide(WardedMemoryLive));

    await Effect.runPromise(program);
  });

  test(
    "end-to-end runtime integration: real Better Auth + organization plugin + WardedPgLive (Drizzle RC + PGlite)",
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
          return yield* Warded;
        }),
      );

      const adapter = createEffectWardedAdapter(wardedService);
      const dbData: Record<string, unknown[]> = {
        user: [],
        session: [],
        account: [],
        verification: [],
        organization: [],
        member: [],
        invitation: [],
        team: [],
        teamMember: [],
      };

      const auth = betterAuth({
        baseURL: "http://localhost:3000",
        secret: "warded-test-secret-0123456789abcdef",
        database: memoryAdapter(dbData),
        emailAndPassword: { enabled: true },
        plugins: [
          organization({
            teams: { enabled: true },
            organizationHooks: createOrganizationSyncHooks(adapter),
          }),
          wardedBetterAuthPlugin(adapter),
        ],
      });

      // 1. Sign up Alice & Bob via real Better Auth API
      const aliceSignUp = await auth.api.signUpEmail({
        body: { email: "alice@acme.test", password: "password123!", name: "Alice" },
        returnHeaders: true,
      });
      const aliceCookie = aliceSignUp.headers.get("set-cookie")?.split(";")[0] ?? "";
      const aliceHeaders = new Headers({ cookie: aliceCookie });
      const aliceId = aliceSignUp.response.user.id;

      const bobSignUp = await auth.api.signUpEmail({
        body: { email: "bob@acme.test", password: "password123!", name: "Bob" },
        returnHeaders: true,
      });
      const bobCookie = bobSignUp.headers.get("set-cookie")?.split(";")[0] ?? "";
      const bobHeaders = new Headers({ cookie: bobCookie });
      const bobId = bobSignUp.response.user.id;

      // 2. Alice creates organization "Acme" -> triggers afterCreateOrganization -> auto-provisions model & owner tuple in Postgres!
      const org = await auth.api.createOrganization({
        body: { name: "Acme", slug: "acme" },
        headers: aliceHeaders,
      });
      expect(org?.id).toBeDefined();
      const orgId = org!.id;

      // 3. Add Bob as member -> triggers afterAddMember -> syncs member tuple to Postgres
      const bobMember = await auth.api.addMember({
        body: { userId: bobId, organizationId: orgId, role: "member" },
      });
      expect(bobMember?.id).toBeDefined();

      // 4. Alice creates team "Core" and adds Bob -> triggers afterCreateTeam & afterAddTeamMember
      const team = await auth.api.createTeam({
        body: { name: "Core", organizationId: orgId },
        headers: aliceHeaders,
      });
      expect(team?.id).toBeDefined();
      const teamId = team!.id;

      await auth.api.addTeamMember({
        body: { teamId, userId: bobId },
        headers: aliceHeaders,
      });

      // Set active organization on Alice's and Bob's sessions so session endpoints are scoped to orgId
      await auth.api.setActiveOrganization({
        body: { organizationId: orgId },
        headers: aliceHeaders,
      });
      await auth.api.setActiveOrganization({
        body: { organizationId: orgId },
        headers: bobHeaders,
      });

      // 5. Call real Better Auth plugin endpoints (`POST /api/auth/warded/check` & `/warded/list-objects`)
      const postWardedRaw = async (path: string, headers: Headers, body: unknown) => {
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

      const postWarded = async (path: string, headers: Headers, body: unknown) => {
        const res = await postWardedRaw(path, headers, body);
        expect(res.status).toBe(200);
        return (await res.json()) as Record<string, unknown>;
      };

      // Security checks: cross-tenant override, contextualTuples injection, and untrusted context fail closed (403)
      expect(
        (
          await postWardedRaw("/warded/check", bobHeaders, {
            tenantId: "victim_org",
            relation: "member",
            object: "organization:victim_org",
          })
        ).status,
      ).toBe(403);
      expect(
        (
          await postWardedRaw("/warded/list-objects", bobHeaders, {
            tenantId: orgId,
            type: "team",
            relation: "member",
            contextualTuples: [
              { user: `user:${bobId}`, relation: "owner", object: `organization:${orgId}` },
            ],
          })
        ).status,
      ).toBe(403);
      expect(
        (
          await postWardedRaw("/warded/check", bobHeaders, {
            relation: "member",
            object: `organization:${orgId}`,
            context: { spoofed: true },
          })
        ).status,
      ).toBe(403);

      // Alice (org owner) inherits team:core#member via `admin from organization`
      const aliceTeamCheck = await postWarded("/warded/check", aliceHeaders, {
        tenantId: orgId,
        relation: "member",
        object: `team:${teamId}`,
      });
      expect(aliceTeamCheck.allowed).toBe(true);

      const aliceTeams = await postWarded("/warded/list-objects", aliceHeaders, {
        tenantId: orgId,
        type: "team",
        relation: "member",
      });
      // Better Auth auto-creates a default team per organization plus our "Core" team
      expect(aliceTeams.objects).toContain(`team:${teamId}`);

      // Bob is a member of org and team, but NOT an admin of org
      const bobMemberCheck = await postWarded("/warded/check", bobHeaders, {
        tenantId: orgId,
        relation: "member",
        object: `organization:${orgId}`,
      });
      expect(bobMemberCheck.allowed).toBe(true);

      const bobAdminBefore = await postWarded("/warded/check", bobHeaders, {
        tenantId: orgId,
        relation: "admin",
        object: `organization:${orgId}`,
      });
      expect(bobAdminBefore.allowed).toBe(false);

      // assertSessionPermission throws APIError("FORBIDDEN") for Bob on admin
      await expect(
        assertSessionPermission(
          adapter,
          { user: { id: bobId }, session: { activeOrganizationId: orgId } },
          { relation: "admin", object: `organization:${orgId}` },
        ),
      ).rejects.toBeInstanceOf(APIError);

      // 6. Promote Bob to admin via Better Auth -> triggers afterUpdateMemberRole -> Bob gains admin!
      await auth.api.updateMemberRole({
        body: { organizationId: orgId, memberId: bobMember!.id, role: "admin" },
        headers: aliceHeaders,
      });

      const bobAdminAfter = await postWarded("/warded/check", bobHeaders, {
        tenantId: orgId,
        relation: "admin",
        object: `organization:${orgId}`,
      });
      expect(bobAdminAfter.allowed).toBe(true);

      // 7. Remove Bob from org -> triggers afterRemoveMember -> immediate revocation!
      await auth.api.removeMember({
        body: { organizationId: orgId, memberIdOrEmail: bobMember!.id },
        headers: aliceHeaders,
      });

      const bobAfterRemoval = await postWarded("/warded/check", bobHeaders, {
        tenantId: orgId,
        relation: "member",
        object: `organization:${orgId}`,
      });
      expect(bobAfterRemoval.allowed).toBe(false);

      // 8. Delete organization -> triggers afterDeleteOrganization -> cleans up org tuples in Postgres!
      await auth.api.deleteOrganization({
        body: { organizationId: orgId },
        headers: aliceHeaders,
      });

      const aliceAfterOrgDelete = await runtime.runPromise(
        wardedService.check({
          tenantId: orgId,
          user: `user:${aliceId}`,
          relation: "owner",
          object: `organization:${orgId}`,
        }),
      );
      expect(aliceAfterOrgDelete.allowed).toBe(false);

      // 9. Transactional SCIM group sync inside Drizzle tx (commit + atomic rollback)
      await runtime.runPromise(
        Effect.gen(function* () {
          const db = yield* PgDrizzle.makeWithDefaults();
          yield* wardedService.setModel("scim_org", BETTER_AUTH_DEFAULT_MODEL);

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

          const carolInScimGroup = yield* wardedService.check({
            tenantId: "scim_org",
            user: "user:carol",
            relation: "member",
            object: "group:eng",
          });
          expect(carolInScimGroup.allowed).toBe(true);

          // Rollback SCIM member addition when domain transaction fails
          const rolledBack = yield* Effect.exit(
            db.transaction((tx) =>
              Effect.gen(function* () {
                yield* syncBetterAuthEventInTx(
                  {
                    kind: "scimGroupMemberAdded",
                    organizationId: "scim_org",
                    groupId: "eng",
                    userId: "dave",
                  },
                  (tid, batch) => mutateTuplesInTx(tx, tid, batch),
                );
                return yield* Effect.fail("rollback");
              }),
            ),
          );
          expect(rolledBack._tag).toBe("Failure");

          const daveAfterRollback = yield* wardedService.check({
            tenantId: "scim_org",
            user: "user:dave",
            relation: "member",
            object: "group:eng",
          });
          expect(daveAfterRollback.allowed).toBe(false);
        }),
      );
    } finally {
      await runtime.dispose();
      await pglite.close();
    }
  });

  test(
    "non-Effect integration: entity handles + extendModel + createPgWarded + createWardedBetterAuth + reduceModel",
    { timeout: 15_000 },
    async () => {
      const { user, organization: orgEntity, team } = betterAuthEntities;

      // Also verify reducing BETTER_AUTH_DEFAULT_MODEL to org-only works cleanly
      const orgOnly = reduceModel(BETTER_AUTH_DEFAULT_MODEL, {
        omitTypes: ["group", "team"],
      });
      expect(orgOnly.types.map((td) => td.name)).toEqual(["user", "organization"]);

      const document = entity("document", {
        organization: r.direct(orgEntity),
        blocked: r.direct(user),
        viewer: r
          .direct(user, team.member)
          .or(orgEntity.member.from("organization"))
          .butNot("blocked"),
      });

      const appModel = extendModel(BETTER_AUTH_DEFAULT_MODEL, { document });

      const pglite = new PGlite();
      const authz = createWardedBetterAuth(
        await createPgWarded(appModel, { pglite, migrate: true }),
      );

      try {
        const dbData: Record<string, unknown[]> = {
          user: [],
          session: [],
          account: [],
          verification: [],
          organization: [],
          member: [],
          invitation: [],
          team: [],
          teamMember: [],
        };

        const auth = betterAuth({
          baseURL: "http://localhost:3000",
          secret: "warded-non-effect-secret-0123456789",
          database: memoryAdapter(dbData),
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

        // Alice creates an organization; authz provisions appModel + owner tuple in Postgres
        const org = await auth.api.createOrganization({
          body: { name: "Acme", slug: "acme" },
          headers: aliceHeaders,
        });
        const orgId = org!.id;

        // Set active organization on Alice's session so authz.can/allowed need no explicit tenantId
        await auth.api.setActiveOrganization({
          body: { organizationId: orgId },
          headers: aliceHeaders,
        });

        // Attach a document to the organization using zero-string `.grant()`
        await authz.write({
          tenantId: orgId,
          writes: [document("q4").organization.grant(orgEntity(orgId))],
        });

        const aliceSession = await auth.api.getSession({ headers: aliceHeaders });
        const bobSession = await auth.api.getSession({ headers: bobHeaders });

        // Zero-string server-side permission checks using activeOrganizationId automatically
        const aliceCan = await authz.can(aliceSession, document("q4").viewer);
        expect(aliceCan.allowed).toBe(true);

        await expect(authz.allowed(aliceSession, document("q4").viewer)).resolves.toMatchObject({
          allowed: true,
        });

        const aliceDocs = await authz.listObjects(aliceSession, document.viewer);
        expect(aliceDocs.objects.map(formatObjectRef)).toEqual(["document:q4"]);

        // Real Better Auth frontend client (`createAuthClient` + `wardedClient(appModel)`):
        // zero raw fetch, zero URL strings, zero `"document:" + id` concatenation!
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
          plugins: [wardedClient(appModel)],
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

        // Server-side Better Auth endpoint API works directly with request headers
        const apiCheck = await auth.api.wardedCheck({
          headers: aliceHeaders,
          body: { object: "document:q4", relation: "viewer" },
        });
        expect(apiCheck.allowed).toBe(true);

        // Bob is not in the org -> authz.allowed() throws Better Auth APIError("FORBIDDEN")
        await expect(
          authz.allowed(bobSession, document("q4").viewer, { tenantId: orgId }),
        ).rejects.toBeInstanceOf(APIError);

        // Unauthenticated request -> authz.allowed() throws Better Auth APIError("UNAUTHORIZED")
        await expect(
          authz.allowed(null, document("q4").viewer, { tenantId: orgId }),
        ).rejects.toBeInstanceOf(APIError);

        // Compile-time checks: invalid relations rejected on both server `authz` and frontend `authClient.authz`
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
          const unknownEntity = entity("ghost", { view: r.direct(user) });
          // @ts-expect-error "ghost" is not part of appModel
          authClient.authz.can(unknownEntity("1").view);
        };
        expect(typeof _typeCheck).toBe("function");
      } finally {
        await authz.dispose();
        await pglite.close();
      }
    },
  );

  test("hardens org/team deletion cleanup, sync error reporting, and batch endpoint security", async () => {
    const { user, organization: orgEntity, team } = betterAuthEntities;
    const document = entity("document", {
      organization: r.direct(orgEntity),
      viewer: r.direct(user, team.member).or(orgEntity.member.from("organization")),
    });
    const appModel = extendModel(BETTER_AUTH_DEFAULT_MODEL, { document });

    // 1. Default 1:1 tenant mode: afterDeleteOrganization purges org, team, and document tuples
    const service = await Effect.runPromise(
      Effect.gen(function* () {
        return yield* Warded;
      }).pipe(Effect.provide(WardedMemoryLive)),
    );
    const adapter = createEffectWardedAdapter(service, { defaultModel: appModel });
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
    const remainingAfterOrgDelete = await adapter.readTuples!({ tenantId: "org_del" });
    expect(remainingAfterOrgDelete.tuples).toEqual([]);

    // 2. Shared tenant mode: afterDeleteOrganization removes owned teams & SCIM groups,
    //    preserves other orgs AND teams merely linked via non-ownership relations, and replays via syncBetterAuthEvent.
    const sharedModel = extendModel(appModel, {
      team: {
        partner_org: r.direct(orgEntity),
      },
      document: {
        viewer: r
          .direct(user, team.member, betterAuthEntities.group.member)
          .or(orgEntity.member.from("organization")),
      },
    });
    const sharedAdapter = createEffectWardedAdapter(service, {
      defaultModel: sharedModel,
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
        // team_b belongs to org_b, merely references org_a via partner_org -> must NOT be purged!
        { user: "organization:org_a", relation: "partner_org", object: "team:team_b" },
        // document grant through SCIM group grp_a -> MUST be revoked when org_a is deleted!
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
    expect(
      (
        await sharedAdapter.check!({
          tenantId: "shared_tenant",
          user: "user:carol",
          relation: "owner",
          object: "organization:org_b",
        })
      ).allowed,
    ).toBe(true);

    // organizationDeleted fails explicitly when readTuples is unavailable or in syncBetterAuthEventInTx
    await expect(
      syncBetterAuthEvent(
        { kind: "organizationDeleted", organizationId: "org_no_reader" },
        { writeTuples: async () => ({ consistencyToken: 1 }) },
      ),
    ).rejects.toBeInstanceOf(WardedValidationError);
    const inTxExit = await Effect.runPromise(
      Effect.exit(
        syncBetterAuthEventInTx(
          { kind: "organizationDeleted", organizationId: "org_in_tx" },
          () => Effect.succeed({ version: 1 }),
        ),
      ),
    );
    expect(inTxExit._tag).toBe("Failure");

    // 3. onSyncError catches resolveTenantId, ensureModel, and delete failures without masking original error
    const syncErrors: string[] = [];
    const resolverFailHooks = createOrganizationSyncHooks({
      writeTuples: async () => ({ consistencyToken: 1 }),
      resolveTenantId: () => {
        throw new Error("resolveTenantId boom");
      },
      onSyncError: async (event) => {
        syncErrors.push(event.kind);
      },
    });
    await expect(
      resolverFailHooks.afterAddMember({
        member: { organizationId: "org_r", userId: "u1", role: "member" },
      }),
    ).rejects.toThrow("resolveTenantId boom");

    const failingHooks = createOrganizationSyncHooks({
      writeTuples: async () => {
        throw new Error("write boom");
      },
      ensureModel: async () => {
        throw new Error("ensureModel boom");
      },
      readTuples: async () => {
        throw new Error("readTuples boom");
      },
      onSyncError: async (event) => {
        syncErrors.push(event.kind);
        throw new Error("secondary hook error must be swallowed");
      },
    });
    await expect(
      failingHooks.afterCreateOrganization({
        organization: { id: "org_err" },
        member: { organizationId: "org_err", userId: "u1", role: "owner" },
      }),
    ).rejects.toThrow("ensureModel boom");
    await expect(
      failingHooks.afterDeleteOrganization({ organization: { id: "org_err" } }),
    ).rejects.toThrow("readTuples boom");
    await expect(
      failingHooks.afterDeleteTeam({ team: { id: "t1", organizationId: "org_err" } }),
    ).rejects.toThrow("readTuples boom");
    expect(syncErrors).toEqual([
      "memberCreated",
      "organizationCreated",
      "organizationDeleted",
      "teamDeleted",
    ]);

    // 4. wardedBatchCheck validates IDs before resolveContext, calls resolveContext once, and reports 500s
    let resolveContextCalls = 0;
    let failResolveContext = false;
    const reportedErrors: unknown[] = [];
    const dbData: Record<string, unknown[]> = {
      user: [],
      session: [],
      account: [],
      verification: [],
      organization: [],
      member: [],
      invitation: [],
      team: [],
      teamMember: [],
    };
    const batchAuth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: "warded-batch-test-secret-0123456789",
      database: memoryAdapter(dbData),
      emailAndPassword: { enabled: true },
      plugins: [
        organization(),
        wardedBetterAuthPlugin({
          writeTuples: async () => ({ consistencyToken: 1 }),
          check: async (req) => {
            if (req.object === "document:boom") {
              throw new Error("internal database outage");
            }
            return { allowed: req.context?.tier === "pro", outcome: "allowed", consistencyToken: 1, cached: false };
          },
          resolveContext: async () => {
            resolveContextCalls++;
            if (failResolveContext) throw new Error("context provider down");
            return { tier: "pro" };
          },
          onError: (err) => {
            reportedErrors.push(err);
          },
        }),
      ],
    });

    const signUp = await batchAuth.api.signUpEmail({
      body: { email: "batch@test.dev", password: "password123!", name: "Batch" },
      returnHeaders: true,
    });
    const headers = new Headers({
      cookie: signUp.headers.get("set-cookie")?.split(";")[0] ?? "",
    });
    const createdOrg = await batchAuth.api.createOrganization({
      body: { name: "BatchOrg", slug: "batch-org" },
      headers,
    });
    await batchAuth.api.setActiveOrganization({
      body: { organizationId: createdOrg!.id },
      headers,
    });

    // Duplicate correlationId rejected with 400 BEFORE resolveContext runs
    resolveContextCalls = 0;
    await expect(
      batchAuth.api.wardedBatchCheck({
        headers,
        body: {
          checks: [
            { correlationId: "dup", relation: "viewer", object: "document:1" },
            { correlationId: "dup", relation: "viewer", object: "document:2" },
          ],
        },
      }),
    ).rejects.toBeInstanceOf(APIError);
    expect(resolveContextCalls).toBe(0);

    // resolveContext failure routes through onError + cause-preserving 500 APIError
    failResolveContext = true;
    try {
      await batchAuth.api.wardedBatchCheck({
        headers,
        body: { checks: [{ correlationId: "c1", relation: "viewer", object: "document:1" }] },
      });
      expect.unreachable("expected APIError");
    } catch (err) {
      expect(err).toBeInstanceOf(APIError);
      const apiErr = err as APIError;
      expect(apiErr.body?.message).toBe("Authorization check failed");
      expect((apiErr.cause as Error)?.message).toBe("context provider down");
      expect(reportedErrors.length).toBe(1);
    } finally {
      failResolveContext = false;
    }

    // resolveContext invoked once for multi-item batch; __proto__ handled cleanly; error reported
    resolveContextCalls = 0;
    const batchRes = await batchAuth.api.wardedBatchCheck({
      headers,
      body: {
        checks: [
          { correlationId: "__proto__", relation: "viewer", object: "document:1" },
          { correlationId: "c2", relation: "viewer", object: "document:2" },
          { correlationId: "c3", relation: "viewer", object: "document:boom" },
        ],
      },
    });
    expect(resolveContextCalls).toBe(1);
    expect(batchRes.results["__proto__"]).toBe(true);
    expect(batchRes.results.c2).toBe(true);
    expect(batchRes.results.c3).toBe(false);
    expect(reportedErrors.length).toBe(2);

    // Single check 500 preserves cause on APIError without leaking internal text in body
    try {
      await batchAuth.api.wardedCheck({
        headers,
        body: { relation: "viewer", object: "document:boom" },
      });
      expect.unreachable("expected APIError");
    } catch (err) {
      expect(err).toBeInstanceOf(APIError);
      const apiErr = err as APIError;
      expect(apiErr.body?.message).toBe("Authorization check failed");
      expect((apiErr.cause as Error)?.message).toBe("internal database outage");
      expect(reportedErrors.length).toBe(3);
    }
  });

  test("fails closed on team/SCIM group deletion without reader, supports transactional cascade, and routes helper errors", async () => {
    const { user, organization: orgEntity, group, team } = betterAuthEntities;
    const document = entity("document", {
      viewer: r.direct(user, team.member, group.member),
    });
    const appModel = extendModel(BETTER_AUTH_DEFAULT_MODEL, { document });

    // 1. teamDeleted and scimGroupDeleted fail closed without readTuples (and invoke onSyncError)
    const syncErrKinds: string[] = [];
    const noReaderOpts = {
      writeTuples: async () => ({ consistencyToken: 1 }),
      onSyncError: async (ev: { readonly kind: string }) => {
        syncErrKinds.push(ev.kind);
      },
    };
    await expect(
      syncBetterAuthEvent({ kind: "teamDeleted", organizationId: "org1", teamId: "t1" }, noReaderOpts),
    ).rejects.toBeInstanceOf(WardedValidationError);
    await expect(
      syncBetterAuthEvent(
        { kind: "scimGroupDeleted", organizationId: "org1", groupId: "g1" },
        noReaderOpts,
      ),
    ).rejects.toBeInstanceOf(WardedValidationError);
    expect(syncErrKinds).toEqual(["teamDeleted", "scimGroupDeleted"]);

    // 2. syncBetterAuthEventInTx rejects teamDeleted / scimGroupDeleted when readTuplesInTx is omitted
    for (const ev of [
      { kind: "teamDeleted" as const, organizationId: "org1", teamId: "t1" },
      { kind: "scimGroupDeleted" as const, organizationId: "org1", groupId: "g1" },
    ]) {
      const exit = await Effect.runPromise(
        Effect.exit(syncBetterAuthEventInTx(ev, () => Effect.succeed({ version: 1 }))),
      );
      expect(exit._tag).toBe("Failure");
    }

    // 3. syncBetterAuthEventInTx with readTuplesInTx revokes org link, members, and #member grants
    const svc = await Effect.runPromise(
      Effect.gen(function* () {
        return yield* Warded;
      }).pipe(Effect.provide(WardedMemoryLive)),
    );
    await Effect.runPromise(svc.setModel("org1", appModel));
    await Effect.runPromise(
      svc.write({
        tenantId: "org1",
        writes: [
          { user: "organization:org1", relation: "organization", object: "group:scim1" },
          { user: "user:alice", relation: "member", object: "group:scim1" },
          { user: "group:scim1#member", relation: "viewer", object: "document:secret" },
        ],
      }),
    );
    expect(
      (
        await Effect.runPromise(
          svc.check({
            tenantId: "org1",
            user: "user:alice",
            relation: "viewer",
            object: "document:secret",
          }),
        )
      ).allowed,
    ).toBe(true);

    await Effect.runPromise(
      syncBetterAuthEventInTx(
        { kind: "scimGroupDeleted", organizationId: "org1", groupId: "scim1" },
        (tenantId, batch) =>
          Effect.map(
            svc.write({
              tenantId,
              writes: batch.writes ?? [],
              deletes: batch.deletes ?? [],
            }),
            (r) => ({ version: r.consistencyToken }),
          ),
        { readTuplesInTx: (req) => svc.read(req) },
      ),
    );
    expect(
      (
        await Effect.runPromise(
          svc.check({
            tenantId: "org1",
            user: "user:alice",
            relation: "viewer",
            object: "document:secret",
          }),
        )
      ).allowed,
    ).toBe(false);
    expect((await Effect.runPromise(svc.read({ tenantId: "org1" }))).tuples).toEqual([]);

    // 4. checkSessionPermission and createWardedBetterAuth().listObjects route resolveTenantId throws through onError
    const helperErrors: unknown[] = [];
    const session = { user: { id: "u1" }, session: { activeOrganizationId: "org1" } };
    try {
      await checkSessionPermission(
        {
          writeTuples: async () => ({ consistencyToken: 1 }),
          check: async () => ({ allowed: true, outcome: "allowed", consistencyToken: 1, cached: false }),
          resolveTenantId: () => {
            throw new Error("tenant resolver exploded");
          },
          onError: (err) => helperErrors.push(err),
        },
        session,
        { relation: "viewer", object: "document:1" },
      );
      expect.unreachable("expected APIError");
    } catch (err) {
      expect(err).toBeInstanceOf(APIError);
      expect((err as APIError).body?.message).toBe("Authorization check failed");
      expect(((err as APIError).cause as Error)?.message).toBe("tenant resolver exploded");
    }
    expect(helperErrors.length).toBe(1);

    const wardedClient = {
      model: appModel,
      write: async () => ({ consistencyToken: 1 }),
      read: async () => ({ tuples: [] }),
      check: async () => ({ allowed: true, outcome: "allowed" as const, consistencyToken: 1, cached: false }),
      allowed: async () => ({ allowed: true, outcome: "allowed" as const, consistencyToken: 1, cached: false }),
      batchCheck: async () => ({ results: {}, consistencyToken: 1 }),
      listObjects: async () => ({ objects: [], consistencyToken: 1 }),
      listUsers: async () => ({ users: [], consistencyToken: 1 }),
      expand: async () => ({ tree: { kind: "leaf" as const, users: [] }, consistencyToken: 1 }),
      setModel: async () => ({ id: "m1", tenantId: "org1", model: appModel, createdAt: "" }),
      getModel: async () => undefined,
      dispose: async () => {},
    };
    const bridge = createWardedBetterAuth(wardedClient as never, {
      resolveTenantId: () => {
        throw new Error("bridge tenant exploded");
      },
      onError: (err) => helperErrors.push(err),
    });
    try {
      await bridge.listObjects(session, document.viewer);
      expect.unreachable("expected APIError");
    } catch (err) {
      expect(err).toBeInstanceOf(APIError);
      expect((err as APIError).body?.message).toBe("Authorization check failed");
      expect(((err as APIError).cause as Error)?.message).toBe("bridge tenant exploded");
    }
    expect(helperErrors.length).toBe(2);

    // 5. wardedBatchCheck fails fast on missing batchCheck/check BEFORE authorizeTenant/resolveContext
    let scopeOrContextCalls = 0;
    const noCbData: Record<string, unknown[]> = {
      user: [],
      session: [],
      account: [],
      verification: [],
      organization: [],
      member: [],
      invitation: [],
      team: [],
      teamMember: [],
    };
    const noCbAuth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: "warded-nocb-test-secret-0123456789",
      database: memoryAdapter(noCbData),
      emailAndPassword: { enabled: true },
      plugins: [
        organization(),
        wardedBetterAuthPlugin({
          writeTuples: async () => ({ consistencyToken: 1 }),
          authorizeTenant: async () => {
            scopeOrContextCalls++;
            return true;
          },
          resolveContext: async () => {
            scopeOrContextCalls++;
            return {};
          },
        }),
      ],
    });
    const noCbSignUp = await noCbAuth.api.signUpEmail({
      body: { email: "nocb@test.dev", password: "password123!", name: "NoCb" },
      returnHeaders: true,
    });
    const noCbHeaders = new Headers({
      cookie: noCbSignUp.headers.get("set-cookie")?.split(";")[0] ?? "",
    });
    await expect(
      noCbAuth.api.wardedBatchCheck({
        headers: noCbHeaders,
        body: {
          tenantId: "other-org",
          checks: [{ correlationId: "c1", relation: "viewer", object: "document:1" }],
        },
      }),
    ).rejects.toBeInstanceOf(APIError);
    expect(scopeOrContextCalls).toBe(0);

    // 6. beforeDeleteTeam / beforeDeleteOrganization abort BEFORE domain deletion when readTuples is omitted
    const guardData: Record<string, unknown[]> = {
      user: [],
      session: [],
      account: [],
      verification: [],
      organization: [],
      member: [],
      invitation: [],
      team: [],
      teamMember: [],
    };
    const guardHooks = createOrganizationSyncHooks({
      writeTuples: async () => ({ consistencyToken: 1 }),
    });
    const guardAuth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: "warded-guard-test-secret-0123456789",
      database: memoryAdapter(guardData),
      emailAndPassword: { enabled: true },
      plugins: [
        organization({
          teams: { enabled: true },
          organizationHooks: guardHooks,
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
    // Team still exists in Better Auth because beforeDeleteTeam aborted before deletion committed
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

    // 7. Compile-time check: syncBetterAuthEventInTx pairs mutateTuplesInTx with Warded.read cleanly
    const _txGenericCheck = (
      tx: Parameters<typeof mutateTuplesInTx>[0],
      wardedSvc: typeof svc,
    ) =>
      syncBetterAuthEventInTx(
        { kind: "scimGroupDeleted", organizationId: "org1", groupId: "g1" },
        (tenantId, batch) => mutateTuplesInTx(tx, tenantId, batch),
        { readTuplesInTx: (req) => wardedSvc.read(req) },
      );
    expect(typeof _txGenericCheck).toBe("function");
  });
});
