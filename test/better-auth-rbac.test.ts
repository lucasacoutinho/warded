import { PGlite } from "@electric-sql/pglite";
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { APIError } from "better-auth/api";
import { createAuthClient } from "better-auth/client";
import { organizationClient } from "better-auth/client/plugins";
import { createAccessControl } from "better-auth/plugins/access";
import { organization } from "better-auth/plugins/organization";
import {
  adminAc,
  defaultStatements,
  memberAc,
  ownerAc,
} from "better-auth/plugins/organization/access";
import { DrizzlePostgresClient } from "drizzle-orm/postgres/client/effect/pglite";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as ManagedRuntime from "effect/ManagedRuntime";
import { describe, expect, test } from "vitest";
import { Cel, ModelValidationError, Schema, Tuple, UnauthorizedError, Warded } from "../src/index.ts";
import { Warded as EffectWarded, WardedMemoryLive } from "../src/effect/index.ts";
import { PgStore } from "../src/pg/pglite.ts";
import { migrateWarded, WardedPgLive } from "../src/pg/effect.ts";
import {
  BetterAuth,
  createBetterAuthSchema,
  formatOrganizationRoleId,
  permissionRelationName,
  principalFromClaims,
  syncBetterAuthEvent,
  syncBetterAuthEventInTx,
} from "../src/better-auth/index.ts";
import {
  createBetterAuthSchema as clientCreateBetterAuthSchema,
  wardedClient,
} from "../src/better-auth/client.ts";
import {
  BetterAuthEffect,
  syncBetterAuthEventInTx as syncBetterAuthEventInTxEffect,
} from "../src/better-auth/effect.ts";

const makeOrgMemoryDb = (): Record<string, unknown[]> => ({
  user: [],
  session: [],
  account: [],
  verification: [],
  organization: [],
  organizationRole: [],
  member: [],
  invitation: [],
  team: [],
  teamMember: [],
});

const signUpAndGetHeaders = async (
  auth: {
    readonly api: {
      readonly signUpEmail: (args: {
        readonly body: { readonly email: string; readonly password: string; readonly name: string };
        readonly returnHeaders: true;
      }) => Promise<{ readonly headers: Headers; readonly response: { readonly user: { readonly id: string } } }>;
    };
  },
  email: string,
  name: string,
) => {
  const res = await auth.api.signUpEmail({
    body: { email, password: "password123!", name },
    returnHeaders: true,
  });
  const cookie = res.headers.get("set-cookie")?.split(";")[0] ?? "";
  return {
    userId: res.response.user.id,
    cookie,
    headers: new Headers({ cookie }),
  };
};

describe("createBetterAuthSchema: compile Better Auth ac & roles into typed Warded schema", () => {
  test("compiles static roles, permissions, dynamic organization_role, and validates collisions", async () => {
    const ac = createAccessControl({
      ...defaultStatements,
      project: ["create", "read", "update", "delete"],
      billing: ["refund"],
    } as const);

    const roles = {
      owner: ac.newRole({
        ...ownerAc.statements,
        project: ["create", "read", "update", "delete"],
      }),
      admin: ac.newRole({
        ...adminAc.statements,
        project: ["create", "read", "update"],
      }),
      editor: ac.newRole({
        project: ["read", "update"],
      }),
      member: ac.newRole({
        ...memberAc.statements,
        project: ["read"],
      }),
    };

    const baseSchema = createBetterAuthSchema({ ac, roles, dynamicRoles: true });
    expect(clientCreateBetterAuthSchema).toBe(createBetterAuthSchema);
    expect(permissionRelationName("project", "update")).toBe("project_update");

    const appSchema = Schema.extend(baseSchema, {
      types: {
        project: {
          organization: Schema.direct("organization"),
          blocked: Schema.direct("user"),
          can_read: Schema.direct("user", "team#member", "organization_role#assignee")
            .or(Schema.from("organization", "project_read"))
            .butNot("blocked"),
          can_update: Schema.direct("user", "team#member", "organization_role#assignee")
            .or(Schema.from("organization", "project_update"))
            .butNot("blocked"),
          can_delete: Schema.direct("user", "organization_role#assignee")
            .or(Schema.from("organization", "project_delete"))
            .butNot("blocked"),
        },
      },
    });

    // Schema.reduce also preserves RBAC metadata
    const reduced = Schema.reduce(baseSchema, {
      omitTypes: ["group"],
      replace: {
        team: {
          organization: Schema.direct("organization"),
          member: Schema.direct("user"),
        },
        organization: {
          owner: Schema.direct("user", "team#member"),
          admin: Schema.direct("user", "team#member"),
          editor: Schema.direct("user", "team#member"),
          member: Schema.direct("user", "team#member"),
        },
        organization_role: {
          organization: Schema.direct("organization"),
          assignee: Schema.direct("user", "team#member"),
        },
      },
    });
    expect(reduced.model.types.map((t) => t.name)).not.toContain("group");

    // Verify graph is strictly cycle-free even when teams hold org roles + exclusions
    const client = Warded.make({ schema: appSchema });
    const { user, organization: orgEnt, team, organization_role: orgRole, project } =
      appSchema.entities;
    const tenant = client.tenant("org_1");
    await tenant.grant(
      orgEnt("org_1").owner.grant(user("alice")),
      orgEnt("org_1").editor.grant(team("eng").member),
      team("eng").organization.grant(orgEnt("org_1")),
      team("eng").member.grant(user("bob")),
      project("p1").organization.grant(orgEnt("org_1")),
      project("p1").blocked.grant(user("bob")),
    );

    const bobDenied = await tenant.check(user("bob"), project("p1").can_update);
    expect(bobDenied.allowed).toBe(false);
    expect(bobDenied.outcome).toBe("denied"); // Not "cycle"!

    const carolDenied = await tenant.check(user("carol"), orgEnt("org_1").project_update);
    expect(carolDenied.allowed).toBe(false);
    expect(carolDenied.outcome).toBe("denied");

    // Verify dynamicRoles: false omits organization_role
    const staticOnly = createBetterAuthSchema({ ac, roles, dynamicRoles: false, groups: false });
    expect(staticOnly.model.types.map((t) => t.name)).toEqual(["user", "organization", "team"]);

    // Verify collision detection: role colliding with permission name
    const badAc = createAccessControl({ project: ["admin"] } as const);
    expect(() =>
      createBetterAuthSchema({
        ac: badAc,
        roles: { project_admin: badAc.newRole({ project: ["admin"] }) },
      }),
    ).toThrow(ModelValidationError);

    // Verify collision detection: two distinct (resource, action) producing identical relation name
    const collidingAc = createAccessControl({
      a_b: ["c"],
      a: ["b_c"],
    } as const);
    expect(() =>
      createBetterAuthSchema({
        ac: collidingAc,
        roles: { owner: collidingAc.newRole({}) },
      }),
    ).toThrow(ModelValidationError);

    // Compile-time type checks
    const _typeChecks = () => {
      Schema.extend(baseSchema, {
        types: {
          bad: {
            organization: Schema.direct("organization"),
            // @ts-expect-error "project_nonexistent" is not a compiled permission relation on organization
            can_x: Schema.from("organization", "project_nonexistent"),
          },
        },
      });
      // organization_role entity is typed when dynamicRoles: true
      void orgRole("org_1/finance").assignee.grant(team("eng").member);
      // @ts-expect-error organization_role does not exist when dynamicRoles: false
      void staticOnly.entities.organization_role;
    };
    expect(typeof _typeChecks).toBe("function");
  });
});

describe("Better Auth organization RBAC + dynamicAccessControl + auto-sync + hasPermission E2E", () => {
  test(
    "full lifecycle: auto-wiring, user hook composition, dynamic roles CRUD + rename, team-inherited roles, CEL + exclusions, org & resource hasPermission, browser client, and MCP",
    { timeout: 20_000 },
    async () => {
      const ac = createAccessControl({
        ...defaultStatements,
        project: ["create", "read", "update", "delete"],
        invoice: ["read", "approve"],
      } as const);

      const roles = {
        owner: ac.newRole({
          ...ownerAc.statements,
          project: ["create", "read", "update", "delete"],
          invoice: ["read", "approve"],
        }),
        admin: ac.newRole({
          ...adminAc.statements,
          project: ["create", "read", "update"],
          invoice: ["read"],
        }),
        editor: ac.newRole({
          project: ["read", "update"],
        }),
        member: ac.newRole({
          ...memberAc.statements,
          project: ["read"],
        }),
      };

      const baseSchema = createBetterAuthSchema({ ac, roles, dynamicRoles: true });

      const appSchema = Schema.extend(baseSchema, {
        conditions: {
          activeElevation: Schema.condition(
            { now: Cel.timestamp(), expires_at: Cel.timestamp() },
            (p) => p.now.lt(p.expires_at),
          ),
        },
        types: {
          organization: {
            suspended: Schema.direct("user"),
            project_update: Schema.direct(
              "organization_role#assignee",
              Schema.when("user", "activeElevation"),
            )
              .or("owner")
              .or("admin")
              .or("editor")
              .butNot("suspended"),
            project_delete: Schema.direct("organization_role#assignee")
              .or("owner")
              .butNot("suspended"),
            organization_delete: Schema.direct("organization_role#assignee")
              .or("owner")
              .butNot("suspended"),
          },
          organization_role: {
            assignee: Schema.direct(
              "user",
              "team#member",
              "group#member",
              Schema.when("user", "activeElevation"),
            ),
          },
          project: {
            organization: Schema.direct("organization"),
            blocked: Schema.direct("user"),
            can_read: Schema.direct("user", "team#member", "organization_role#assignee")
              .or(Schema.from("organization", "project_read"))
              .butNot("blocked"),
            can_update: Schema.direct("user", "team#member", "organization_role#assignee")
              .or(Schema.from("organization", "project_update"))
              .butNot("blocked"),
            can_delete: Schema.direct("user", "organization_role#assignee")
              .or(Schema.from("organization", "project_delete"))
              .butNot("blocked"),
          },
          invoice: {
            organization: Schema.direct("organization"),
            // Plain action relation names (`read`, `approve`) instead of `can_*` to verify resolution fallback
            read: Schema.direct("user", "organization_role#assignee").or(
              Schema.from("organization", "invoice_read"),
            ),
            approve: Schema.direct("user", "organization_role#assignee").or(
              Schema.from("organization", "invoice_approve"),
            ),
          },
        },
      });

      const {
        user,
        organization: orgEnt,
        team: teamEnt,
        organization_role: orgRoleEnt,
        project,
        invoice,
      } = appSchema.entities;
      const { activeElevation } = appSchema.conditions;

      const pglite = new PGlite();
      const store = await PgStore.make({ pglite, migrate: true });
      const client = Warded.make({ schema: appSchema, store });

      let clockNow = "2026-06-01T00:00:00Z";
      const observedActiveTeamIds: Array<string | undefined> = [];

      const authz = BetterAuth.make(client, {
        enforceOrganizationRoutes: true,
        resolveContext: (_session, info) => {
          observedActiveTeamIds.push(info.activeTeamId);
          return { now: clockNow };
        },
      });

      let userAfterCreateOrgCalls = 0;
      let ownerAlreadySyncedInUserHook = false;

      try {
        const auth = betterAuth({
          baseURL: "http://localhost:3000",
          secret: "warded-rbac-e2e-secret-0123456789abcdef",
          database: memoryAdapter(makeOrgMemoryDb()),
          emailAndPassword: { enabled: true },
          plugins: [
            organization({
              ac,
              roles,
              teams: { enabled: true },
              dynamicAccessControl: { enabled: true },
              // User supplies ONLY their own hook; Warded auto-wires & composes without overwriting it!
              organizationHooks: {
                afterCreateOrganization: async ({ organization: createdOrg, member }) => {
                  userAfterCreateOrgCalls++;
                  const check = await authz.can(
                    {
                      user: { id: member.userId },
                      session: { activeOrganizationId: createdOrg.id },
                    },
                    orgEnt(createdOrg.id).owner,
                  );
                  ownerAlreadySyncedInUserHook = check.allowed;
                },
              },
            }),
            authz.plugin,
          ],
        });

        const alice = await signUpAndGetHeaders(auth, "alice@rbac.test", "Alice");
        const bob = await signUpAndGetHeaders(auth, "bob@rbac.test", "Bob");
        const carol = await signUpAndGetHeaders(auth, "carol@rbac.test", "Carol");
        const dave = await signUpAndGetHeaders(auth, "dave@rbac.test", "Dave");

        // 1. Create org -> auto-syncs owner + default team + creator's default team membership,
        //    and runs Warded BEFORE the user's afterCreateOrganization hook.
        const org = await auth.api.createOrganization({
          body: { name: "Acme", slug: "acme" },
          headers: alice.headers,
        });
        const orgId = org!.id;
        expect(userAfterCreateOrgCalls).toBe(1);
        expect(ownerAlreadySyncedInUserHook).toBe(true);

        await auth.api.setActiveOrganization({
          body: { organizationId: orgId },
          headers: alice.headers,
        });

        // Verify creator's default team membership was synced (closed Better Auth hook gap!)
        const orgTeams = await auth.api.listOrganizationTeams({
          query: { organizationId: orgId },
          headers: alice.headers,
        });
        expect(orgTeams.length).toBe(1);
        const defaultTeamId = orgTeams[0]!.id;
        const aliceSession = await auth.api.getSession({ headers: alice.headers });
        expect((await authz.can(aliceSession, teamEnt(defaultTeamId).member)).allowed).toBe(true);

        // Set activeTeamId and confirm resolveContext receives it
        await auth.api.setActiveTeam({
          body: { teamId: defaultTeamId },
          headers: alice.headers,
        });

        // Seed two domain projects and one invoice
        await authz.tenant(orgId).grant(
          project("p1").organization.grant(orgEnt(orgId)),
          project("p2").organization.grant(orgEnt(orgId)),
          invoice("inv1").organization.grant(orgEnt(orgId)),
        );

        // 2. Custom static role ("editor") works seamlessly via addMember + teamId (closed hook gap!)
        const engTeam = await auth.api.createTeam({
          body: { name: "Engineering", organizationId: orgId },
          headers: alice.headers,
        });
        await auth.api.addMember({
          body: {
            userId: bob.userId,
            role: "editor",
            organizationId: orgId,
            teamId: engTeam!.id,
          },
        });
        await auth.api.setActiveOrganization({
          body: { organizationId: orgId },
          headers: bob.headers,
        });
        const bobSession = await auth.api.getSession({ headers: bob.headers });
        expect((await authz.can(bobSession, teamEnt(engTeam!.id).member)).allowed).toBe(true);
        expect(
          (await authz.hasPermission(bobSession, { permissions: { project: ["read", "update"] } }))
            .allowed,
        ).toBe(true);
        expect(
          (await authz.hasPermission(bobSession, { permissions: { project: ["delete"] } })).allowed,
        ).toBe(false);

        // 3. Dynamic Access Control: create-role -> assign -> update-role -> rename -> delete-role
        const createdRole = await auth.api.createOrgRole({
          body: {
            organizationId: orgId,
            role: "finance_lead",
            permission: { invoice: ["read"] },
          },
          headers: alice.headers,
        });
        expect(createdRole.success).toBe(true);
        const financeRoleId = createdRole.roleData.id;

        // Add Carol as member + dynamic role finance_lead (mixed static + dynamic!)
        const carolMember = await auth.api.addMember({
          body: {
            userId: carol.userId,
            role: ["member", "finance_lead"] as any,
            organizationId: orgId,
          },
        });
        await auth.api.setActiveOrganization({
          body: { organizationId: orgId },
          headers: carol.headers,
        });
        const carolSession = await auth.api.getSession({ headers: carol.headers });

        // Carol gets invoice:read (dynamic role) and project:read (static member), NOT invoice:approve
        expect(
          (
            await auth.api.hasPermission({
              headers: carol.headers,
              body: { permissions: { invoice: ["read"], project: ["read"] } },
            })
          ).success,
        ).toBe(true);
        expect(
          (
            await auth.api.hasPermission({
              headers: carol.headers,
              body: { permissions: { invoice: ["approve"] } },
            })
          ).success,
        ).toBe(false);
        // Resource-scoped check on plain-named relation `invoice#read` / `invoice#approve`
        expect(
          (
            await authz.hasPermission(carolSession, {
              permissions: { invoice: ["read"] },
              resource: invoice("inv1"),
            })
          ).allowed,
        ).toBe(true);
        expect(
          (
            await authz.hasPermission(carolSession, {
              permissions: { invoice: ["approve"] },
              resourceId: "inv1",
            })
          ).allowed,
        ).toBe(false);

        // Empower dynamic role beyond Better Auth: bind finance_lead to SINGLE object project:p1#can_update
        const financeRoleKey = formatOrganizationRoleId(orgId, "finance_lead");
        await authz.tenant(orgId).grant(
          project("p1").can_update.grant(orgRoleEnt(financeRoleKey).assignee),
        );
        expect(
          (
            await authz.hasPermission(carolSession, {
              permissions: { project: ["update"] },
              resource: project("p1"),
            })
          ).allowed,
        ).toBe(true);
        expect(
          (
            await authz.hasPermission(carolSession, {
              permissions: { project: ["update"] },
              resource: project("p2"),
            })
          ).allowed,
        ).toBe(false);
        expect((await authz.listObjects(carolSession, project.can_update)).ids).toEqual(["p1"]);

        // Also assign dynamic role to a WHOLE TEAM (engTeam) -> Bob inherits finance_lead,
        // and grant a CEL-conditioned dynamic role assignment to Dave so we verify rename preserves conditions!
        await authz.tenant(orgId).grant(
          orgRoleEnt(financeRoleKey).assignee.grant(teamEnt(engTeam!.id).member),
          orgRoleEnt(financeRoleKey).assignee.grant(
            user(dave.userId),
            activeElevation({ expires_at: "2026-06-02T00:00:00Z" }),
          ),
        );
        // Better Auth's own /organization/has-permission now returns TRUE for Bob via team-inherited dynamic role!
        expect(
          (
            await auth.api.hasPermission({
              headers: bob.headers,
              body: { permissions: { invoice: ["read"] } },
            })
          ).success,
        ).toBe(true);

        // Update dynamic role permissions -> add invoice:approve
        await auth.api.updateOrgRole({
          body: {
            organizationId: orgId,
            roleName: "finance_lead",
            data: { permission: { invoice: ["read", "approve"] } },
          },
          headers: alice.headers,
        });
        expect(
          (
            await authz.hasPermission(carolSession, {
              permissions: { invoice: ["approve"] },
              resource: invoice("inv1"),
            })
          ).allowed,
        ).toBe(true);
        expect(
          (
            await auth.api.hasPermission({
              headers: bob.headers,
              body: { permissions: { invoice: ["approve"] } },
            })
          ).success,
        ).toBe(true);

        // Rename dynamic role via roleId + drop invoice:approve -> migrates Carol, team:eng, AND project:p1 binding!
        await auth.api.updateOrgRole({
          body: {
            organizationId: orgId,
            roleId: financeRoleId,
            data: {
              roleName: "treasury_lead",
              permission: { invoice: ["read"] },
            },
          },
          headers: alice.headers,
        });
        // Carol lost invoice:approve, kept invoice:read AND kept project:p1#can_update binding!
        expect(
          (
            await authz.hasPermission(carolSession, {
              permissions: { invoice: ["approve"] },
              resource: invoice("inv1"),
            })
          ).allowed,
        ).toBe(false);
        expect(
          (
            await authz.hasPermission(carolSession, {
              permissions: { invoice: ["read"] },
              resource: invoice("inv1"),
            })
          ).allowed,
        ).toBe(true);
        expect(
          (
            await authz.hasPermission(carolSession, {
              permissions: { project: ["update"] },
              resource: project("p1"),
            })
          ).allowed,
        ).toBe(true);
        // Old role key has zero lingering tuples, and Dave's CEL-conditioned assignee survived the rename!
        const oldRoleTuples = await authz.options.readTuples!({
          tenantId: orgId,
          object: `organization_role:${financeRoleKey}`,
        });
        expect(oldRoleTuples.tuples).toEqual([]);
        const daveCheckBeforeExpiry = await authz.hasPermission(
          { user: { id: dave.userId }, session: { activeOrganizationId: orgId } },
          { permissions: { invoice: ["read"] }, context: { now: "2026-06-01T12:00:00Z" } },
        );
        expect(daveCheckBeforeExpiry.allowed).toBe(true);
        const daveCheckAfterExpiry = await authz.hasPermission(
          { user: { id: dave.userId }, session: { activeOrganizationId: orgId } },
          { permissions: { invoice: ["read"] }, context: { now: "2026-06-03T00:00:00Z" } },
        );
        expect(daveCheckAfterExpiry.allowed).toBe(false);

        // 4. CEL condition + exclusion powering Better Auth's `/organization/has-permission`!
        await auth.api.addMember({
          body: { userId: dave.userId, role: "member", organizationId: orgId },
        });
        await auth.api.setActiveOrganization({
          body: { organizationId: orgId },
          headers: dave.headers,
        });
        // Grant Dave temporary project_update elevation expiring at 2026-06-02
        await authz.tenant(orgId).grant(
          orgEnt(orgId).project_update.grant(
            user(dave.userId),
            activeElevation({ expires_at: "2026-06-02T00:00:00Z" }),
          ),
        );
        expect(
          (
            await auth.api.hasPermission({
              headers: dave.headers,
              body: { permissions: { project: ["update"] } },
            })
          ).success,
        ).toBe(true);
        // Advance clock past expiry -> immediately denied!
        clockNow = "2026-06-03T00:00:00Z";
        expect(
          (
            await auth.api.hasPermission({
              headers: dave.headers,
              body: { permissions: { project: ["update"] } },
            })
          ).success,
        ).toBe(false);
        clockNow = "2026-06-01T00:00:00Z";

        // 5. Built-in org route tightening (`enforceOrganizationRoutes: true`):
        //    Suspend Alice (even though she is `owner` in Better Auth!) -> denies deleteOrganization AND /organization/has-permission
        await authz.tenant(orgId).grant(orgEnt(orgId).suspended.grant(user(alice.userId)));
        expect(
          (
            await auth.api.hasPermission({
              headers: alice.headers,
              body: { permissions: { organization: ["delete"] } },
            })
          ).success,
        ).toBe(false);
        expect(observedActiveTeamIds).toContain(defaultTeamId);
        await expect(
          auth.api.deleteOrganization({
            body: { organizationId: orgId },
            headers: alice.headers,
          }),
        ).rejects.toBeInstanceOf(APIError);
        // Unsuspend Alice
        await authz.tenant(orgId).revoke(orgEnt(orgId).suspended.revoke(user(alice.userId)));
        expect(
          (
            await auth.api.hasPermission({
              headers: alice.headers,
              body: { permissions: { organization: ["delete"] } },
            })
          ).success,
        ).toBe(true);

        // 6. Browser client (`organizationClient()` + `wardedClient(appSchema)`)
        const carolClient = createAuthClient({
          baseURL: "http://localhost:3000",
          fetchOptions: {
            customFetchImpl: (input, init) => {
              const req = new Request(input, init);
              req.headers.set("cookie", carol.cookie);
              return auth.handler(req);
            },
          },
          plugins: [organizationClient({ ac, roles }), wardedClient(appSchema)],
        });

        // Standard Better Auth client `organization.hasPermission` backed by Warded!
        const baClientPerm = await carolClient.organization.hasPermission({
          permissions: { invoice: ["read"] },
        });
        expect(baClientPerm.error).toBeNull();
        expect(baClientPerm.data?.success).toBe(true);

        // Warded client resource-scoped `authz.hasPermission` (entity ref + resourceId + OR connector)
        const wardedClientObj = await carolClient.authz.hasPermission({
          permissions: { project: ["read", "update"] },
          resource: project("p1"),
        });
        expect(wardedClientObj.error).toBeNull();
        expect(wardedClientObj.data?.allowed).toBe(true);
        expect(wardedClientObj.data?.results).toEqual({
          "project:read": true,
          "project:update": true,
        });

        const wardedClientDenied = await carolClient.authz.hasPermission({
          permissions: { project: ["update"] },
          resourceId: "p2",
        });
        expect(wardedClientDenied.error).toBeNull();
        expect(wardedClientDenied.data?.allowed).toBe(false);

        const wardedClientOr = await carolClient.authz.hasPermission({
          permissions: { project: { actions: ["read", "delete"], connector: "OR" } },
          resource: project("p2"),
        });
        expect(wardedClientOr.error).toBeNull();
        expect(wardedClientOr.data?.allowed).toBe(true);

        // Empty / unknown permissions fail closed as false (not 400 or true)
        expect(
          (
            await auth.api.hasPermission({
              headers: alice.headers,
              body: { permissions: {} },
            })
          ).success,
        ).toBe(false);
        expect(
          (
            await auth.api.hasPermission({
              headers: alice.headers,
              body: { permissions: { project: [] } },
            })
          ).success,
        ).toBe(false);
        expect(
          (
            await auth.api.hasPermission({
              headers: alice.headers,
              body: { permissions: { unknown_res: ["read"] } as any },
            })
          ).success,
        ).toBe(false);

        // 7. MCP principal works with `authz.hasPermission` / `authz.assertPermission`
        const carolMcp = principalFromClaims({
          sub: carol.userId,
          org_id: orgId,
          scope: "projects:write",
        });
        expect(
          (
            await authz.hasPermission(carolMcp, {
              permissions: { project: ["update"] },
              resource: project("p1"),
            })
          ).allowed,
        ).toBe(true);
        await expect(
          authz.assertPermission(carolMcp, {
            permissions: { project: ["delete"] },
            resource: project("p1"),
          }),
        ).rejects.toThrow(/project:delete/);

        // 8. Delete dynamic role by `roleId` after removing role from Carol -> cascades all tuples!
        await auth.api.updateMemberRole({
          body: { memberId: carolMember!.id, role: "member", organizationId: orgId },
          headers: alice.headers,
        });
        // Update Carol's migrated dynamic role assignment wasn't in member.role (was still named finance_lead),
        // so deleting treasury_lead succeeds in Better Auth and cascades Warded cleanup including team:eng + project:p1!
        const delRoleRes = await auth.api.deleteOrgRole({
          body: { organizationId: orgId, roleId: financeRoleId },
          headers: alice.headers,
        });
        expect(delRoleRes.success).toBe(true);
        expect(
          (
            await auth.api.hasPermission({
              headers: bob.headers,
              body: { permissions: { invoice: ["read"] } },
            })
          ).success,
        ).toBe(false);
        expect(
          (
            await authz.hasPermission(carolSession, {
              permissions: { project: ["update"] },
              resource: project("p1"),
            })
          ).allowed,
        ).toBe(false);

        // 9. Security boundaries on `/warded/has-permission` & `/organization/has-permission`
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
        // Deprecated singular `permission` key on /organization/has-permission over raw HTTP still works
        const legacyHttpPerm = await postRaw("/organization/has-permission", carol.headers, {
          permission: { project: ["read"] },
        });
        expect(legacyHttpPerm.status).toBe(200);
        expect(await legacyHttpPerm.json()).toEqual({ error: null, success: true });

        // Cross-org override on /warded/has-permission -> 403
        expect(
          (
            await postRaw("/warded/has-permission", carol.headers, {
              organizationId: "other_org",
              permissions: { project: ["read"] },
            })
          ).status,
        ).toBe(403);
        // Non-member on /organization/has-permission -> 401
        const outsider = await signUpAndGetHeaders(auth, "outsider@rbac.test", "Outsider");
        expect(
          (
            await postRaw("/organization/has-permission", outsider.headers, {
              organizationId: orgId,
              permissions: { project: ["read"] },
            })
          ).status,
        ).toBe(401);
        // Client contextualTuples injection -> 403
        expect(
          (
            await postRaw("/warded/has-permission", carol.headers, {
              permissions: { project: ["delete"] },
              contextualTuples: [
                { user: `user:${carol.userId}`, relation: "owner", object: `organization:${orgId}` },
              ],
            })
          ).status,
        ).toBe(403);
        // Invalid resource + resourceId together -> 400
        expect(
          (
            await postRaw("/warded/has-permission", carol.headers, {
              permissions: { project: ["read"] },
              resource: "project:p1",
              resourceId: "p1",
            })
          ).status,
        ).toBe(400);
        // Invalid resourceId with multiple resource keys -> 400
        expect(
          (
            await postRaw("/warded/has-permission", carol.headers, {
              permissions: { project: ["read"], invoice: ["read"] },
              resourceId: "p1",
            })
          ).status,
        ).toBe(400);
        // Mismatched resource type -> 400
        expect(
          (
            await postRaw("/warded/has-permission", carol.headers, {
              permissions: { invoice: ["read"] },
              resource: "project:p1",
            })
          ).status,
        ).toBe(400);

        // Compile-time type checks for `hasPermission`
        const _permTypeChecks = () => {
          authz.hasPermission(carolSession, {
            // @ts-expect-error "fly" is not a valid action on "project"
            permissions: { project: ["fly"] },
          });
          carolClient.authz.hasPermission({
            // @ts-expect-error "bogus" is not a resource in `ac.statements`
            permissions: { bogus: ["read"] },
          });
        };
        expect(typeof _permTypeChecks).toBe("function");
      } finally {
        await authz.dispose();
        await pglite.close();
      }
    },
  );

  test(
    "closes all Better Auth hook gaps: leaveOrganization, removeMember team cleanup (shared-tenant safe), acceptInvitation with teamId, and zero double-sync",
    { timeout: 15_000 },
    async () => {
      const ac = createAccessControl({
        ...defaultStatements,
        project: ["read", "update"],
      } as const);
      const roles = {
        owner: ac.newRole({ ...ownerAc.statements, project: ["read", "update"] }),
        admin: ac.newRole({ ...adminAc.statements, project: ["read", "update"] }),
        member: ac.newRole({ ...memberAc.statements, project: ["read"] }),
      };

      const baseSchema = createBetterAuthSchema({ ac, roles, dynamicRoles: true });
      const appSchema = Schema.extend(baseSchema, {
        types: {
          project: {
            organization: Schema.direct("organization"),
            can_read: Schema.direct("user", "team#member").or(
              Schema.from("organization", "project_read"),
            ),
          },
        },
      });
      const { team: teamEnt, organization: orgEnt, project } = appSchema.entities;

      const engine = Warded.createEngine();
      const client = engine.forSchema(appSchema);
      // Use shared-tenant mode to verify cross-org isolation on member removal & org deletion!
      const authz = BetterAuth.make(client, {
        resolveTenantId: () => "shared_tenant",
      });

      const auth = betterAuth({
        baseURL: "http://localhost:3000",
        secret: "warded-sync-gaps-secret-0123456789abcdef",
        database: memoryAdapter(makeOrgMemoryDb()),
        emailAndPassword: { enabled: true },
        plugins: [
          organization({
            ac,
            roles,
            teams: { enabled: true },
            dynamicAccessControl: { enabled: true },
            // Even when caller STILL passes organizationHooks manually, init() must NOT double-wrap!
            organizationHooks: authz.organizationHooks,
          }),
          authz.plugin,
        ],
      });

      const alice = await signUpAndGetHeaders(auth, "alice@gaps.test", "Alice");
      const bob = await signUpAndGetHeaders(auth, "bob@gaps.test", "Bob");
      const carol = await signUpAndGetHeaders(auth, "carol@gaps.test", "Carol");

      const orgA = await auth.api.createOrganization({
        body: { name: "OrgA", slug: "org-a" },
        headers: alice.headers,
      });
      const orgB = await auth.api.createOrganization({
        body: { name: "OrgB", slug: "org-b" },
        headers: alice.headers,
      });
      const teamA = await auth.api.createTeam({
        body: { name: "TeamA", organizationId: orgA!.id },
        headers: alice.headers,
      });
      const teamB = await auth.api.createTeam({
        body: { name: "TeamB", organizationId: orgB!.id },
        headers: alice.headers,
      });

      // 1. acceptInvitation with `teamId` syncs BOTH org role AND team#member!
      const inv = await auth.api.createInvitation({
        body: {
          email: "bob@gaps.test",
          role: "member",
          organizationId: orgA!.id,
          teamId: teamA!.id,
        },
        headers: alice.headers,
      });
      await auth.api.acceptInvitation({
        body: { invitationId: inv!.id },
        headers: bob.headers,
      });
      // Also put Bob in OrgB + TeamB
      await auth.api.addMember({
        body: {
          userId: bob.userId,
          role: "member",
          organizationId: orgB!.id,
          teamId: teamB!.id,
        },
      });

      const bobSession = {
        user: { id: bob.userId },
        session: { activeOrganizationId: orgA!.id },
      };
      expect((await authz.can(bobSession, orgEnt(orgA!.id).member)).allowed).toBe(true);
      expect((await authz.can(bobSession, teamEnt(teamA!.id).member)).allowed).toBe(true);
      expect((await authz.can(bobSession, teamEnt(teamB!.id).member)).allowed).toBe(true);

      // 2. removeMember in OrgA revokes OrgA role AND TeamA membership, while PRESERVING OrgB & TeamB!
      await auth.api.removeMember({
        body: { memberIdOrEmail: "bob@gaps.test", organizationId: orgA!.id },
        headers: alice.headers,
      });
      expect((await authz.can(bobSession, orgEnt(orgA!.id).member)).allowed).toBe(false);
      expect((await authz.can(bobSession, teamEnt(teamA!.id).member)).allowed).toBe(false);
      expect((await authz.can(bobSession, orgEnt(orgB!.id).member)).allowed).toBe(true);
      expect((await authz.can(bobSession, teamEnt(teamB!.id).member)).allowed).toBe(true);

      // Shared-tenant cross-org probing on /warded/has-permission fails closed (403)
      // even when resolveTenantId maps both orgs to the same tenant!
      const bobSharedHeaders = new Headers(bob.headers);
      bobSharedHeaders.set("content-type", "application/json");
      await auth.api.setActiveOrganization({
        body: { organizationId: orgB!.id },
        headers: bob.headers,
      });
      const probeRes = await auth.handler(
        new Request("http://localhost:3000/api/auth/warded/has-permission", {
          method: "POST",
          headers: bobSharedHeaders,
          body: JSON.stringify({
            organizationId: orgA!.id,
            permissions: { project: ["read"] },
          }),
        }),
      );
      expect(probeRes.status).toBe(403);

      // 3. leaveOrganization revokes org role (static + dynamic) AND team membership in Warded!
      await auth.api.createOrgRole({
        body: {
          organizationId: orgA!.id,
          role: "contractor",
          permission: { project: ["update"] },
        },
        headers: alice.headers,
      });
      await auth.api.addMember({
        body: {
          userId: carol.userId,
          role: ["member", "contractor"] as any,
          organizationId: orgA!.id,
          teamId: teamA!.id,
        },
      });
      await auth.api.setActiveOrganization({
        body: { organizationId: orgA!.id },
        headers: carol.headers,
      });
      const carolSession = await auth.api.getSession({ headers: carol.headers });
      expect((await authz.can(carolSession, orgEnt(orgA!.id).project_update)).allowed).toBe(true);
      expect((await authz.can(carolSession, teamEnt(teamA!.id).member)).allowed).toBe(true);

      // Carol leaves OrgA -> Better Auth doesn't fire afterRemoveMember, Warded's hooks.after catches it!
      await auth.api.leaveOrganization({
        body: { organizationId: orgA!.id },
        headers: carol.headers,
      });
      expect(
        (await authz.can(carolSession, orgEnt(orgA!.id).member, { tenantId: "shared_tenant" }))
          .allowed,
      ).toBe(false);
      expect(
        (
          await authz.can(carolSession, orgEnt(orgA!.id).project_update, {
            tenantId: "shared_tenant",
          })
        ).allowed,
      ).toBe(false);
      expect(
        (await authz.can(carolSession, teamEnt(teamA!.id).member, { tenantId: "shared_tenant" }))
          .allowed,
      ).toBe(false);

      // Failed leave (sole owner Alice) must NOT revoke Alice's owner tuple!
      await expect(
        auth.api.leaveOrganization({
          body: { organizationId: orgA!.id },
          headers: alice.headers,
        }),
      ).rejects.toBeInstanceOf(APIError);
      const aliceSession = {
        user: { id: alice.userId },
        session: { activeOrganizationId: orgA!.id },
      };
      expect((await authz.can(aliceSession, orgEnt(orgA!.id).owner)).allowed).toBe(true);

      // 4. Shared-tenant org deletion cleans up OrgA's dynamic roles while preserving OrgB's!
      await auth.api.createOrgRole({
        body: {
          organizationId: orgB!.id,
          role: "contractor",
          permission: { project: ["update"] },
        },
        headers: alice.headers,
      });
      await authz.tenant("shared_tenant").grant(
        project("pa").organization.grant(orgEnt(orgA!.id)),
        project("pb").organization.grant(orgEnt(orgB!.id)),
      );
      await auth.api.deleteOrganization({
        body: { organizationId: orgA!.id },
        headers: alice.headers,
      });

      const remainingOrgARoles = await authz.options.readTuples!({
        tenantId: "shared_tenant",
        object: `organization_role:${formatOrganizationRoleId(orgA!.id, "contractor")}`,
      });
      expect(remainingOrgARoles.tuples).toEqual([]);
      const remainingOrgBRoles = await authz.options.readTuples!({
        tenantId: "shared_tenant",
        object: `organization_role:${formatOrganizationRoleId(orgB!.id, "contractor")}`,
      });
      expect(remainingOrgBRoles.tuples.length).toBeGreaterThan(0);

      // 5. deleteOrgRole without readTuples fails closed BEFORE DB deletion
      const guardDb = makeOrgMemoryDb();
      const guardAuth = betterAuth({
        baseURL: "http://localhost:3000",
        secret: "warded-role-guard-secret-0123456789abcdef",
        database: memoryAdapter(guardDb),
        emailAndPassword: { enabled: true },
        plugins: [
          organization({
            ac,
            roles,
            dynamicAccessControl: { enabled: true },
          }),
          BetterAuth.plugin({
            writeTuples: async () => ({ consistencyToken: 1 }),
          }),
        ],
      });
      const guardUser = await signUpAndGetHeaders(guardAuth, "g@test.dev", "Guard");
      const guardOrg = await guardAuth.api.createOrganization({
        body: { name: "G", slug: "g" },
        headers: guardUser.headers,
      });
      const guardRole = await guardAuth.api.createOrgRole({
        body: { organizationId: guardOrg!.id, role: "temp", permission: { project: ["read"] } },
        headers: guardUser.headers,
      });
      await expect(
        guardAuth.api.deleteOrgRole({
          body: { organizationId: guardOrg!.id, roleId: guardRole.roleData.id },
          headers: guardUser.headers,
        }),
      ).rejects.toThrow(/readTuples/);
      expect(
        (guardDb.organizationRole as Array<{ id: string }>).some(
          (r) => r.id === guardRole.roleData.id,
        ),
      ).toBe(true);
    },
  );

  test("interceptHasPermission: false opts out of /organization/has-permission interception", async () => {
    const ac = createAccessControl({
      ...defaultStatements,
      project: ["read", "update"],
    } as const);
    const roles = {
      owner: ac.newRole({ ...ownerAc.statements, project: ["read", "update"] }),
      member: ac.newRole({ ...memberAc.statements, project: ["read"] }),
    };
    const baseSchema = createBetterAuthSchema({ ac, roles });
    const client = Warded.make({ schema: baseSchema });
    const authz = BetterAuth.make(client, { interceptHasPermission: false });

    const auth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: "warded-optout-secret-0123456789abcdef",
      database: memoryAdapter(makeOrgMemoryDb()),
      emailAndPassword: { enabled: true },
      plugins: [organization({ ac, roles, teams: { enabled: true } }), authz.plugin],
    });

    const alice = await signUpAndGetHeaders(auth, "alice@optout.test", "Alice");
    const bob = await signUpAndGetHeaders(auth, "bob@optout.test", "Bob");
    const org = await auth.api.createOrganization({
      body: { name: "OptOut", slug: "optout" },
      headers: alice.headers,
    });
    const team = await auth.api.createTeam({
      body: { name: "Eng", organizationId: org!.id },
      headers: alice.headers,
    });
    await auth.api.addMember({
      body: { userId: bob.userId, role: "member", organizationId: org!.id, teamId: team!.id },
    });
    await auth.api.setActiveOrganization({
      body: { organizationId: org!.id },
      headers: bob.headers,
    });
    // Grant team:eng the owner role in Warded ONLY
    await authz
      .tenant(org!.id)
      .grant(baseSchema.entities.organization(org!.id).owner.grant(baseSchema.entities.team(team!.id).member));

    // With interceptHasPermission: false, Better Auth's flat RBAC runs -> returns false
    expect(
      (
        await auth.api.hasPermission({
          headers: bob.headers,
          body: { permissions: { project: ["update"] } },
        })
      ).success,
    ).toBe(false);
    // While Warded's own `authz.hasPermission` still sees the team-inherited grant -> true!
    const bobSession = await auth.api.getSession({ headers: bob.headers });
    expect(
      (await authz.hasPermission(bobSession, { permissions: { project: ["update"] } })).allowed,
    ).toBe(true);
  });
});

describe("warded/better-auth/effect (Effect v4 parity for RBAC, dynamic roles, hasPermission, and tx sync)", () => {
  test(
    "BetterAuthEffect.forSchema integrates with WardedPgLive, Better Auth dynamic roles, and transactional role/member sync",
    { timeout: 15_000 },
    async () => {
      const ac = createAccessControl({
        ...defaultStatements,
        project: ["create", "read", "update", "delete"],
      } as const);
      const roles = {
        owner: ac.newRole({ ...ownerAc.statements, project: ["create", "read", "update", "delete"] }),
        admin: ac.newRole({ ...adminAc.statements, project: ["create", "read", "update"] }),
        member: ac.newRole({ ...memberAc.statements, project: ["read"] }),
      };

      const baseSchema = createBetterAuthSchema({ ac, roles, dynamicRoles: true });
      const appSchema = Schema.extend(baseSchema, {
        types: {
          project: {
            organization: Schema.direct("organization"),
            blocked: Schema.direct("user"),
            can_read: Schema.direct("user", "team#member", "organization_role#assignee")
              .or(Schema.from("organization", "project_read"))
              .butNot("blocked"),
            can_update: Schema.direct("user", "team#member", "organization_role#assignee")
              .or(Schema.from("organization", "project_update"))
              .butNot("blocked"),
          },
        },
      });
      const { organization: orgEnt, project } = appSchema.entities;

      const pglite = new PGlite();
      const pgClientLayer = DrizzlePostgresClient.layer(pglite);
      const appLayer = WardedPgLive.pipe(Layer.provideMerge(pgClientLayer));
      const runtime = ManagedRuntime.make(appLayer);

      try {
        const authz = await runtime.runPromise(
          Effect.gen(function* () {
            yield* migrateWarded();
            return yield* BetterAuthEffect.forSchema(appSchema);
          }),
        );

        const auth = betterAuth({
          baseURL: "http://localhost:3000",
          secret: "warded-effect-rbac-secret-0123456789abcdef",
          database: memoryAdapter(makeOrgMemoryDb()),
          emailAndPassword: { enabled: true },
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

        const alice = await signUpAndGetHeaders(auth, "alice@efrbac.test", "Alice");
        const bob = await signUpAndGetHeaders(auth, "bob@efrbac.test", "Bob");

        const org = await auth.api.createOrganization({
          body: { name: "EfOrg", slug: "ef-org" },
          headers: alice.headers,
        });
        const orgId = org!.id;

        await auth.api.createOrgRole({
          body: {
            organizationId: orgId,
            role: "release_mgr",
            permission: { project: ["read", "update"] },
          },
          headers: alice.headers,
        });
        await auth.api.addMember({
          body: { userId: bob.userId, role: ["member", "release_mgr"] as any, organizationId: orgId },
        });
        await auth.api.setActiveOrganization({
          body: { organizationId: orgId },
          headers: bob.headers,
        });

        const bobSession = await auth.api.getSession({ headers: bob.headers });

        await runtime.runPromise(
          Effect.gen(function* () {
            yield* authz.tenant(orgId).grant(project("p1").organization.grant(orgEnt(orgId)));

            const orgPerm = yield* authz.hasPermission(bobSession, {
              permissions: { project: ["read", "update"] },
            });
            expect(orgPerm.allowed).toBe(true);

            const resPerm = yield* authz.hasPermission(bobSession, {
              permissions: { project: ["update"] },
              resource: project("p1"),
            });
            expect(resPerm.allowed).toBe(true);

            const deniedExit = yield* Effect.exit(
              authz.assertPermission(bobSession, {
                permissions: { project: ["delete"] },
              }),
            );
            expect(deniedExit._tag).toBe("Failure");
            if (deniedExit._tag === "Failure") {
              expect(deniedExit.cause.reasons[0]?._tag).toBe("Fail");
              const err = (deniedExit.cause.reasons[0] as { error: unknown }).error;
              expect(err).toBeInstanceOf(UnauthorizedError);
            }

            const docs = yield* authz.listObjects(bobSession, project.can_update);
            expect(docs.ids).toEqual(["p1"]);
          }),
        );

        // Better Auth's own /organization/has-permission is ALSO backed by Effect Warded!
        expect(
          (
            await auth.api.hasPermission({
              headers: bob.headers,
              body: { permissions: { project: ["update"] } },
            })
          ).success,
        ).toBe(true);

        // Transactional sync in Effect (organizationRoleCreated -> organizationRoleUpdated rename -> organizationRoleDeleted)
        const memSvc = await Effect.runPromise(
          Effect.gen(function* () {
            return yield* EffectWarded;
          }).pipe(Effect.provide(WardedMemoryLive)),
        );
        await Effect.runPromise(memSvc.setModel("tx_org", appSchema.model));

        const mutateMem = (tenantId: string, batch: { readonly writes?: readonly any[]; readonly deletes?: readonly any[] }) =>
          Effect.map(
            memSvc.write({
              tenantId,
              writes: batch.writes ?? [],
              deletes: batch.deletes ?? [],
            }),
            (r) => ({ version: r.consistencyToken }),
          );

        const txOpts = {
          dynamicRoles: true,
          staticRoles: ["owner", "admin", "member"],
          readTuplesInTx: (req: Parameters<typeof memSvc.read>[0]) => memSvc.read(req),
        };

        await Effect.runPromise(
          Effect.gen(function* () {
            yield* syncBetterAuthEventInTxEffect(
              {
                kind: "organizationRoleCreated",
                organizationId: "tx_org",
                role: "auditor",
                permissions: { project: ["read"] },
              },
              mutateMem,
              txOpts,
            );
            yield* syncBetterAuthEventInTxEffect(
              {
                kind: "memberCreated",
                organizationId: "tx_org",
                userId: "u1",
                role: ["member", "auditor"],
                teamIds: ["t1"],
              },
              mutateMem,
              txOpts,
            );
            yield* syncBetterAuthEventInTxEffect(
              {
                kind: "organizationRoleUpdated",
                organizationId: "tx_org",
                previousRole: "auditor",
                role: "compliance",
                previousPermissions: { project: ["read"] },
                permissions: { project: ["read", "update"] },
              },
              mutateMem,
              txOpts,
            );

            expect(
              (
                yield* memSvc.check({
                  tenantId: "tx_org",
                  user: "user:u1",
                  relation: "project_update",
                  object: "organization:tx_org",
                })
              ).allowed,
            ).toBe(true);

            // memberRemoved with readTuplesInTx cleans up both org/dynamic roles AND team:t1#member
            yield* syncBetterAuthEventInTxEffect(
              {
                kind: "memberRemoved",
                organizationId: "tx_org",
                userId: "u1",
                role: ["member", "compliance"],
              },
              mutateMem,
              txOpts,
            );
            expect(
              (
                yield* memSvc.check({
                  tenantId: "tx_org",
                  user: "user:u1",
                  relation: "member",
                  object: "team:t1",
                })
              ).allowed,
            ).toBe(false);

            // organizationRoleDeleted cascades all role tuples
            yield* syncBetterAuthEventInTxEffect(
              {
                kind: "organizationRoleDeleted",
                organizationId: "tx_org",
                role: "compliance",
              },
              mutateMem,
              txOpts,
            );
            expect((yield* memSvc.read({ tenantId: "tx_org" })).tuples).toEqual([]);
          }),
        );

        // Also test Promise syncBetterAuthEventInTx with organizationRoleUpdated without previousPermissions (read fallback)
        const engine = Warded.createEngine();
        await engine.writeAuthorizationModel("p_org", appSchema.model);
        const mutatePromise = async (
          tenantId: string,
          batch: { readonly writes?: readonly any[]; readonly deletes?: readonly any[] },
        ) => {
          const r = await engine.write({
            tenantId,
            writes: batch.writes ?? [],
            deletes: batch.deletes ?? [],
          });
          return { version: r.consistencyToken };
        };
        await syncBetterAuthEventInTx(
          {
            kind: "organizationRoleCreated",
            organizationId: "p_org",
            role: "ops",
            permissions: { project: ["read", "update"] },
          },
          mutatePromise,
          { dynamicRoles: true, readTuplesInTx: (req) => engine.read(req) },
        );
        await syncBetterAuthEventInTx(
          {
            kind: "organizationRoleUpdated",
            organizationId: "p_org",
            role: "ops",
            permissions: { project: ["read"] },
          },
          mutatePromise,
          { dynamicRoles: true, readTuplesInTx: (req) => engine.read(req) },
        );
        await syncBetterAuthEvent(
          { kind: "memberCreated", organizationId: "p_org", userId: "u2", role: "ops" },
          {
            dynamicRoles: true,
            writeTuples: (req) => engine.write(req),
            readTuples: (req) => engine.read(req),
          },
        );
        expect(
          (
            await engine.check({
              tenantId: "p_org",
              user: "user:u2",
              relation: "project_update",
              object: "organization:p_org",
            })
          ).allowed,
        ).toBe(false);
        expect(
          (
            await engine.check({
              tenantId: "p_org",
              user: "user:u2",
              relation: "project_read",
              object: "organization:p_org",
            })
          ).allowed,
        ).toBe(true);
        expect(Tuple.formatObject({ typeName: "organization", id: orgId })).toBe(
          `organization:${orgId}`,
        );
      } finally {
        await runtime.dispose();
        await pglite.close();
      }
    },
  );
});
