import { PassThrough } from "node:stream";
import * as Effect from "effect/Effect";
import { describe, expect, test } from "vitest";
import { BetterAuth } from "../src/better-auth/index.ts";
import {
  betterAuthMcpSchema as clientBetterAuthMcpSchema,
  wardedClient,
} from "../src/better-auth/client.ts";
import { runCli, runWardedMcpStdioServer, startWardedNodeServer } from "../src/cli/index.ts";
import { Warded as EffectWarded, WardedMemoryLive } from "../src/effect/index.ts";
import { McpInsufficientScopeError, UnauthorizedError } from "../src/errors.ts";
import { createOidcJwksVerifier } from "../src/http/index.ts";
import { Schema, Warded } from "../src/index.ts";
import {
  WardedMcp,
} from "../src/mcp/effect.ts";
import {
  Mcp,
  betterAuthMcpSchema,
  buildMcpContext,
  createMcpServer,
  createMcpTokenCache,
  mcpConditions,
  mcpSchema,
  principalFromAuthInfo,
  principalFromClaims,
  toMcpAuthInfo,
  toScopeChallenge,
} from "../src/mcp/index.ts";

const appSchema = Schema.extend(betterAuthMcpSchema, {
  types: {
    note: {
      organization: Schema.direct("organization"),
      mcp_blocked: Schema.direct("user", "user:*"),
      editor: Schema.direct("user", "team#member").or(Schema.from("organization", "admin")),
      viewer: Schema.direct("user", "team#member")
        .or("editor")
        .or(Schema.from("organization", "member")),
      mcp_viewer: Schema.computed("viewer")
        .and(Schema.from("organization", "mcp_read_policy"))
        .butNot("mcp_blocked"),
      mcp_editor: Schema.computed("editor")
        .and(Schema.from("organization", "mcp_write_policy"))
        .butNot("mcp_blocked"),
    },
  },
});

const { user, organization, tool, note } = appSchema.entities;
const { has_scope, mcp_token, temporal_grant } = appSchema.conditions;

const toBase64Url = (bytes: Uint8Array): string =>
  Buffer.from(bytes).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function signEs256Jwt(
  payload: Record<string, unknown>,
  kid = "mcp-key-1",
): Promise<{ readonly token: string; readonly jwk: JsonWebKey & { readonly kid: string } }> {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const publicJwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
  const headerB64 = toBase64Url(
    new TextEncoder().encode(JSON.stringify({ alg: "ES256", typ: "JWT", kid })),
  );
  const payloadB64 = toBase64Url(new TextEncoder().encode(JSON.stringify(payload)));
  const sigBuf = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    pair.privateKey,
    new TextEncoder().encode(`${headerB64}.${payloadB64}`),
  );
  return {
    token: `${headerB64}.${payloadB64}.${toBase64Url(new Uint8Array(sigBuf))}`,
    jwk: { ...publicJwk, kid, alg: "ES256", use: "sig" },
  };
}

describe("Warded MCP schemas and standalone OpenFGA MCP patterns", () => {
  test("mcpSchema enforces public, role, temporal_grant, scope, and fail-closed blocked tools", async () => {
    const client = Warded.make({ schema: mcpSchema });
    const acme = client.tenant("acme");
    const e = mcpSchema.entities;
    const c = mcpSchema.conditions;

    await acme.grant(
      e.group("eng").member.grant(e.user("alice")),
      e.role("deployer").assignee.grant(e.group("eng").member),
      e.tool("ping").can_call.grant(e.user.wildcard),
      e.tool("deploy").can_call.grant(
        e.role("deployer").assignee,
        c.temporal_grant({
          grant_time: "2026-11-29T10:00:00Z",
          grant_duration: "1h",
        }),
      ),
      e.tool("secret_tool").can_call.grant(e.user.wildcard),
      e.tool("secret_tool").blocked.grant(e.user("alice")),
    );

    const mcp = Mcp.make(client, {
      defaultTenantId: "acme",
      now: () => new Date("2026-11-29T10:30:00Z"),
    });
    const activeSession = mcp.forClaims({
      sub: "alice",
      azp: "claude-desktop",
      scope: "mcp:tools",
    });

    expect(await activeSession.can(e.tool("ping").can_call)).toBe(true);
    expect(await activeSession.can(e.tool("deploy").can_call)).toBe(true);
    expect(await activeSession.can(e.tool("secret_tool").can_call)).toBe(false);

    // Expired temporal grant denies automatically
    const expiredMcp = Mcp.make(client, {
      defaultTenantId: "acme",
      now: () => new Date("2026-11-29T11:05:00Z"),
    });
    const expiredSession = expiredMcp.forClaims({ sub: "alice", azp: "claude-desktop" });
    expect(await expiredSession.can(e.tool("deploy").can_call)).toBe(false);
  });

  test("server-derived MCP context overrides colliding extraContext fields", () => {
    const principal = principalFromClaims({
      sub: "alice",
      azp: "claude-desktop",
      scope: "notes:read",
    });
    const ctx = buildMcpContext(principal, {
      now: () => new Date("2026-11-29T10:00:00Z"),
      extraContext: {
        granted_scopes: ["admin:all"],
        client_id: "spoofed-client",
        current_time: "2000-01-01T00:00:00Z",
        workspace_region: "us-east",
      },
    });
    expect(ctx.granted_scopes).toEqual(["notes:read"]);
    expect(ctx.client_id).toBe("claude-desktop");
    expect(ctx.current_time).toBe("2026-11-29T10:00:00.000Z");
    expect(ctx.workspace_region).toBe("us-east");
  });

  test("better-auth/client re-exports browser-safe betterAuthMcpSchema", () => {
    expect(clientBetterAuthMcpSchema.model).toEqual(betterAuthMcpSchema.model);
    expect(mcpConditions.hasScope.name).toBe("has_scope");
    const plugin = wardedClient(appSchema);
    expect(plugin.id).toBe("warded");
  });
});

describe("Unified Better Auth + MCP authorization bridge", () => {
  test("same BetterAuth bridge authorizes cookie sessions and @better-auth/mcp JWT principals", async () => {
    const client = Warded.make({ schema: appSchema });
    const authz = BetterAuth.make(client);

    // Sync org membership through Better Auth hooks (same path as production)
    await authz.organizationHooks.afterCreateOrganization({
      organization: { id: "org-1" },
      member: { organizationId: "org-1", userId: "alice", role: "owner" },
    });
    await authz.organizationHooks.afterAddMember({
      member: { organizationId: "org-1", userId: "bob", role: "member" },
    });

    const t = authz.tenant("org-1");
    await t.grant(
      organization("org-1").mcp_read_policy.grant(
        user.wildcard,
        mcp_token({ required_scope: "notes:read", allowed_clients: ["claude-desktop"] }),
      ),
      organization("org-1").mcp_write_policy.grant(
        user.wildcard,
        has_scope({ required_scope: "notes:write" }),
      ),
      tool("list_notes").can_call.grant(organization("org-1").member),
      tool("update_note").can_call.grant(organization("org-1").admin),
      tool("temp_export").can_call.grant(
        user("bob"),
        temporal_grant({ grant_time: "2026-11-29T09:00:00Z", grant_duration: "2h" }),
      ),
      note("roadmap").organization.grant(organization("org-1")),
      note("hr-salaries").organization.grant(organization("org-1")),
      note("hr-salaries").mcp_blocked.grant(user.wildcard),
    );

    // 1. Cookie session: Alice sees hr-salaries in the web/mobile/desktop UI
    const aliceCookieSession = {
      user: { id: "alice" },
      session: { activeOrganizationId: "org-1" },
    };
    expect((await authz.can(aliceCookieSession, note("hr-salaries").viewer)).allowed).toBe(true);

    // 2. MCP JWT principal through the exact same BetterAuth bridge
    const aliceMcpClaims = {
      sub: "alice",
      azp: "claude-desktop",
      scope: "openid notes:read",
      referenceId: "org-1",
      aud: "https://api.example.com/mcp",
    };
    const alicePrincipal = principalFromClaims(aliceMcpClaims);

    expect((await authz.can(alicePrincipal, note("roadmap").mcp_viewer)).allowed).toBe(true);
    expect((await authz.can(alicePrincipal, note("hr-salaries").mcp_viewer)).allowed).toBe(false);
    expect((await authz.listObjects(alicePrincipal, note.mcp_viewer)).ids).toEqual(["roadmap"]);
    expect(
      await authz.batchCan(alicePrincipal, {
        list: tool("list_notes").can_call,
        update: tool("update_note").can_call,
      }),
    ).toEqual({ list: true, update: true });

    // 3. Bridge into @modelcontextprotocol/server AuthInfo + filterTools + guardTool
    const req = new Request("https://api.example.com/mcp", {
      method: "POST",
      headers: { authorization: "Bearer test-jwt-token" },
    });
    const authInfo = toMcpAuthInfo(req, aliceMcpClaims, {
      resource: "https://api.example.com/mcp",
    });
    expect(authInfo.token).toBe("test-jwt-token");
    expect(authInfo.clientId).toBe("claude-desktop");
    expect(authInfo.scopes).toEqual(["openid", "notes:read"]);
    expect(authInfo.resource?.href).toBe("https://api.example.com/mcp");
    expect(principalFromAuthInfo(authInfo).userId).toBe("alice");

    const customScopeErrors: McpInsufficientScopeError[] = [];
    const aliceMcp = authz.forMcpAuthInfo(authInfo, {
      now: () => new Date("2026-11-29T10:00:00Z"),
      onInsufficientScope: (err) => {
        customScopeErrors.push(err);
        return err;
      },
    });

    // tools/list discovery: update_note stays visible by default for scope step-up
    const allTools = [
      { name: "list_notes", target: tool("list_notes").can_call, requiredScopes: ["notes:read"] },
      { name: "update_note", target: tool("update_note").can_call, requiredScopes: ["notes:write"] },
    ] as const;
    const discoveredForAlice = await aliceMcp.filterTools(allTools);
    expect(discoveredForAlice.map((item) => item.name)).toEqual(["list_notes", "update_note"]);

    // When hideWhenMissingScope is enabled, missing-scope tools are omitted
    const strictDiscovered = await aliceMcp.filterTools([
      { ...allTools[0], hideWhenMissingScope: true },
      { ...allTools[1], hideWhenMissingScope: true },
    ]);
    expect(strictDiscovered.map((item) => item.name)).toEqual(["list_notes"]);

    // Alice IS an editor in Warded, but her token only has `notes:read` -> McpInsufficientScopeError (step-up!)
    const updateHandler = aliceMcp.guardTool(
      {
        tool: tool("update_note").can_call,
        resource: (args: { readonly id: string }) => note(args.id).editor,
        requiredScopes: ["notes:write"],
      },
      async (args) => ({ updated: args.id }),
    );
    await expect(updateHandler({ id: "roadmap" })).rejects.toBeInstanceOf(McpInsufficientScopeError);
    expect(customScopeErrors).toHaveLength(1);
    expect(customScopeErrors[0]!.missingScopes).toEqual(["notes:write"]);
    expect(toScopeChallenge(customScopeErrors[0]!)).toEqual({
      scopes: ["notes:write"],
      errorDescription: "Insufficient OAuth scope: missing notes:write",
    });

    // Bob is ONLY a member (NOT an admin/editor) and also lacks `notes:write` -> UnauthorizedError (NO scope step-up!)
    const bobMcp = authz.forMcpClaims(
      {
        sub: "bob",
        azp: "claude-desktop",
        scope: "notes:read",
        referenceId: "org-1",
      },
      { now: () => new Date("2026-11-29T10:00:00Z") },
    );
    const bobDiscovered = await bobMcp.filterTools(allTools);
    expect(bobDiscovered.map((item) => item.name)).toEqual(["list_notes"]);

    const bobUpdate = bobMcp.guardTool(
      {
        tool: tool("update_note").can_call,
        resource: (args: { readonly id: string }) => note(args.id).editor,
        requiredScopes: ["notes:write"],
      },
      async (args) => ({ updated: args.id }),
    );
    await expect(bobUpdate({ id: "roadmap" })).rejects.toBeInstanceOf(UnauthorizedError);

    // resources/list & resources/read via guardResource
    const resources = await bobMcp.listAuthorizedResources(note.mcp_viewer, (id) => ({
      uri: `note://${id}`,
      name: id,
    }));
    expect(resources).toEqual([{ uri: "note://roadmap", name: "roadmap" }]);

    const readResource = bobMcp.guardResource(
      {
        target: (id: string) => note(id).mcp_viewer,
        requiredScopes: ["notes:read"],
      },
      async (id) => `contents:${id}`,
    );
    expect(await readResource("roadmap")).toBe("contents:roadmap");
    await expect(readResource("hr-salaries")).rejects.toBeInstanceOf(UnauthorizedError);
  });

  test("verifyRequest validates real ES256 OIDC/JWKS bearer tokens into McpSessionAuthz", async () => {
    const client = Warded.make({ schema: mcpSchema });
    await client.tenant("acme").grant(mcpSchema.entities.tool("search").can_call.grant(mcpSchema.entities.user("alice")));

    const { token, jwk } = await signEs256Jwt({
      iss: "https://auth.example.com",
      aud: "https://api.example.com/mcp",
      sub: "alice",
      azp: "cursor",
      scope: "mcp:search",
      org_id: "acme",
      exp: Math.floor(Date.now() / 1000) + 300,
    });

    const verifier = createOidcJwksVerifier({
      issuer: "https://auth.example.com",
      audience: "https://api.example.com/mcp",
      keySet: { keys: [jwk] },
    });

    const mcp = Mcp.make(client);
    const session = await mcp.verifyRequest(
      new Request("https://api.example.com/mcp", {
        method: "POST",
        headers: { authorization: `Bearer ${token}` },
      }),
      verifier,
    );
    expect(session.tenantId).toBe("acme");
    expect(session.principal.clientId).toBe("cursor");
    expect(await session.can(mcpSchema.entities.tool("search").can_call)).toBe(true);
    await verifier.dispose();
  });
});

describe("Effect v4 MCP authorizer (@lucasacoutinho/warded/mcp/effect)", () => {
  test("WardedMcp.forSchema runs filterTools, guardTool, guardResource with typed Effect errors", async () => {
    const result = await Effect.gen(function* () {
      const warded = yield* EffectWarded.forSchema(appSchema);
      const t = warded.tenant("acme");
      yield* t.grant(
        organization("acme").owner.grant(user("alice")),
        organization("acme").mcp_read_policy.grant(
          user.wildcard,
          has_scope({ required_scope: "notes:read" }),
        ),
        tool("read_note").can_call.grant(organization("acme").member),
        tool("delete_note").can_call.grant(organization("acme").owner),
        note("n1").organization.grant(organization("acme")),
        note("n2").organization.grant(organization("acme")),
        note("n2").mcp_blocked.grant(user.wildcard),
      );

      const mcp = yield* WardedMcp.forSchema(appSchema);
      const session = yield* mcp.forClaims({
        sub: "alice",
        azp: "claude-code",
        scope: "notes:read",
        referenceId: "acme",
      });

      const visibleTools = yield* session.filterTools([
        { name: "read_note", target: tool("read_note").can_call },
        { name: "delete_note", target: tool("delete_note").can_call, requiredScopes: ["notes:delete"] },
      ]);

      const readTool = session.guardTool(
        {
          tool: tool("read_note").can_call,
          resource: (args: { readonly id: string }) => note(args.id).mcp_viewer,
          requiredScopes: ["notes:read"],
        },
        (args) => Effect.succeed(`note:${args.id}`),
      );

      const deleteTool = session.guardTool(
        {
          tool: tool("delete_note").can_call,
          resource: (args: { readonly id: string }) => note(args.id).editor,
          requiredScopes: ["notes:delete"],
        },
        (args) => Effect.succeed(`deleted:${args.id}`),
      );

      const readOk = yield* readTool({ id: "n1" });
      const blockedTag = yield* readTool({ id: "n2" }).pipe(
        Effect.catchTag("UnauthorizedError", (err) => Effect.succeed(err._tag)),
      );
      const scopeTag = yield* deleteTool({ id: "n1" }).pipe(
        Effect.catchTag("McpInsufficientScopeError", (err) => Effect.succeed(`${err._tag}:${err.missingScopes.join(",")}`)),
      );
      const listed = yield* session.listAuthorizedResources(note.mcp_viewer, (id) => `note://${id}`);

      return {
        visibleToolNames: visibleTools.map((x) => x.name),
        readOk,
        blockedTag,
        scopeTag,
        listed,
      };
    }).pipe(Effect.provide(WardedMemoryLive), Effect.runPromise);

    expect(result).toEqual({
      visibleToolNames: ["read_note", "delete_note"],
      readOk: "note:n1",
      blockedTag: "UnauthorizedError",
      scopeTag: "McpInsufficientScopeError:notes:delete",
      listed: ["note://n1"],
    });
  });
});

describe("Warded MCP server (offline modeling, online engine/HTTP, and stdio CLI)", () => {
  const sampleDsl = [
    "model",
    "  schema 1.1",
    "",
    "type user",
    "",
    "type document",
    "  relations",
    "    define blocked: [user]",
    "    define viewer: [user] but not blocked",
  ].join("\n");

  test("offline MCP server handles initialize, tools, resources, prompts, validate, transform, diff, check, list, expand", async () => {
    const server = createMcpServer({ model: sampleDsl });

    const init = (await server.handleMessage({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "test", version: "1.0" } },
    })) as { readonly result: { readonly protocolVersion: string; readonly serverInfo: { readonly name: string } } };
    expect(init.result.protocolVersion).toBe("2025-11-25");
    expect(init.result.serverInfo.name).toBe("warded");

    // Notification returns undefined
    expect(
      await server.handleMessage({ jsonrpc: "2.0", method: "notifications/initialized" }),
    ).toBeUndefined();

    // tools/list only exposes offline tools (no write tools)
    const toolsRes = (await server.handleMessage({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/list",
    })) as { readonly result: { readonly tools: readonly { readonly name: string }[] } };
    const names = toolsRes.result.tools.map((t) => t.name);
    expect(names).toContain("warded_validate_model");
    expect(names).toContain("warded_check");
    expect(names).not.toContain("warded_write_tuples");

    // Validate model
    const valRes = (await server.handleMessage({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "warded_validate_model", arguments: { dsl: sampleDsl } },
    })) as { readonly result: { readonly structuredContent: { readonly valid: boolean } } };
    expect(valRes.result.structuredContent.valid).toBe(true);

    // Offline check + list_objects + list_users + expand
    const tuples = [
      { user: "user:alice", relation: "viewer", object: "document:q4" },
      { user: "user:bob", relation: "viewer", object: "document:q4" },
      { user: "user:bob", relation: "blocked", object: "document:q4" },
    ];
    const checkAlice = (await server.handleMessage({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "warded_check",
        arguments: { user: "user:alice", relation: "viewer", object: "document:q4", tuples },
      },
    })) as { readonly result: { readonly structuredContent: { readonly allowed: boolean } } };
    expect(checkAlice.result.structuredContent.allowed).toBe(true);

    const checkBob = (await server.handleMessage({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: {
        name: "warded_check",
        arguments: { user: "user:bob", relation: "viewer", object: "document:q4", tuples },
      },
    })) as { readonly result: { readonly structuredContent: { readonly allowed: boolean } } };
    expect(checkBob.result.structuredContent.allowed).toBe(false);

    const listObjs = (await server.handleMessage({
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: {
        name: "warded_list_objects",
        arguments: { user: "user:alice", type: "document", relation: "viewer", tuples },
      },
    })) as { readonly result: { readonly structuredContent: { readonly objects: readonly string[] } } };
    expect(listObjs.result.structuredContent.objects).toEqual(["document:q4"]);

    const listUsers = (await server.handleMessage({
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: {
        name: "warded_list_users",
        arguments: {
          object: "document:q4",
          relation: "viewer",
          userFilters: [{ type: "user" }],
          tuples,
        },
      },
    })) as { readonly result: { readonly structuredContent: { readonly users: readonly string[] } } };
    expect(listUsers.result.structuredContent.users).toEqual(["user:alice"]);

    // Transform + Expand + Diff models
    const transformRes = (await server.handleMessage({
      jsonrpc: "2.0",
      id: 71,
      method: "tools/call",
      params: { name: "warded_transform_model", arguments: { dsl: sampleDsl, to: "json" } },
    })) as { readonly result: { readonly structuredContent: { readonly format: string; readonly json: { readonly schema_version: string } } } };
    expect(transformRes.result.structuredContent.format).toBe("json");
    expect(transformRes.result.structuredContent.json.schema_version).toBe("1.1");

    const expandRes = (await server.handleMessage({
      jsonrpc: "2.0",
      id: 72,
      method: "tools/call",
      params: { name: "warded_expand", arguments: { object: "document:q4", relation: "viewer", tuples } },
    })) as { readonly result: { readonly structuredContent: { readonly mode: string; readonly tree: unknown } } };
    expect(expandRes.result.structuredContent.mode).toBe("offline");
    expect(expandRes.result.structuredContent.tree).toBeDefined();

    const nextDsl = `${sampleDsl}\n    define editor: [user]`;
    const diffRes = (await server.handleMessage({
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: { name: "warded_diff_models", arguments: { toDsl: nextDsl } },
    })) as { readonly result: { readonly structuredContent: { readonly breaking: boolean } } };
    expect(diffRes.result.structuredContent.breaking).toBe(false);

    // Resources & prompts
    const resList = (await server.handleMessage({
      jsonrpc: "2.0",
      id: 9,
      method: "resources/list",
    })) as { readonly result: { readonly resources: readonly { readonly uri: string }[] } };
    expect(resList.result.resources.map((r) => r.uri)).toEqual([
      "warded://guide/modeling",
      "warded://model/current",
    ]);

    const promptRes = (await server.handleMessage({
      jsonrpc: "2.0",
      id: 10,
      method: "prompts/get",
      params: { name: "design_authz_model", arguments: { domain: "notes app", mcpTools: "read_note" } },
    })) as { readonly result: { readonly messages: readonly { readonly content: { readonly text: string } }[] } };
    expect(promptRes.result.messages[0]!.content.text).toContain("notes app");
  });

  test("online HTTP MCP server enforces read-only by default and supports --allow-write when opted in", async () => {
    const engine = Warded.createEngine();
    const store = await engine.createStore("demo", "store-demo");
    await engine.writeAuthorizationModel(store.id, sampleDsl);
    await engine.write({
      tenantId: store.id,
      writes: [{ user: "user:alice", relation: "viewer", object: "document:doc1" }],
    });

    const httpServer = await startWardedNodeServer({
      port: 0,
      engine,
      webOptions: { auth: { preSharedKeys: ["secret-key"] } },
    });

    try {
      // Read-only by default
      const readOnlyMcp = createMcpServer({
        apiUrl: httpServer.url,
        apiKey: "secret-key",
        storeId: store.id,
      });
      const roTools = (await readOnlyMcp.handleMessage({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/list",
      })) as { readonly result: { readonly tools: readonly { readonly name: string }[] } };
      expect(roTools.result.tools.map((t) => t.name)).toContain("warded_read_tuples");
      expect(roTools.result.tools.map((t) => t.name)).not.toContain("warded_write_tuples");

      const deniedWrite = (await readOnlyMcp.handleMessage({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "warded_write_tuples",
          arguments: { writes: [{ user: "user:bob", relation: "viewer", object: "document:doc1" }] },
        },
      })) as { readonly result: { readonly isError?: boolean } };
      expect(deniedWrite.result.isError).toBe(true);

      const readRes = (await readOnlyMcp.handleMessage({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "warded_check", arguments: { user: "user:alice", relation: "viewer", object: "document:doc1" } },
      })) as { readonly result: { readonly structuredContent: { readonly allowed: boolean } } };
      expect(readRes.result.structuredContent.allowed).toBe(true);

      // Opt-in write mode
      const rwMcp = createMcpServer({
        apiUrl: httpServer.url,
        apiKey: "secret-key",
        storeId: store.id,
        allowWrite: true,
      });
      const writeRes = (await rwMcp.handleMessage({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "warded_write_tuples",
          arguments: { writes: [{ user: "user:bob", relation: "viewer", object: "document:doc1" }] },
        },
      })) as { readonly result: { readonly isError?: boolean } };
      expect(writeRes.result.isError).toBeUndefined();

      const bobCheck = (await rwMcp.handleMessage({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "warded_check", arguments: { user: "user:bob", relation: "viewer", object: "document:doc1" } },
      })) as { readonly result: { readonly structuredContent: { readonly allowed: boolean } } };
      expect(bobCheck.result.structuredContent.allowed).toBe(true);
    } finally {
      await httpServer.close();
    }
  });

  test("stdio runner and CLI flag validation work cleanly", async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const chunks: string[] = [];
    output.on("data", (chunk) => chunks.push(chunk.toString("utf8")));

    const done = runWardedMcpStdioServer({ input, output, model: sampleDsl });
    input.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }) + "\n");
    input.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
    input.write("{bad json\n");
    input.end();
    await done;

    const lines = chunks.join("").trim().split("\n").map((l) => JSON.parse(l) as Record<string, unknown>);
    expect(lines).toHaveLength(2);
    expect(lines[0]).toEqual({ jsonrpc: "2.0", id: 1, result: {} });
    expect((lines[1]!.error as { code: number }).code).toBe(-32700);

    // CLI rejects --allow-write without --api-url
    const errs: string[] = [];
    const code = await runCli(["mcp", "--allow-write"], {
      stdout: () => {},
      stderr: (s) => errs.push(s),
    });
    expect(code).toBe(1);
    expect(errs[0]).toContain("--allow-write requires --api-url");
  });

  test("context-aware CheckCache & ListObjectsCache hit across clock ticks and invalidate on revocation", async () => {
    const warded = Warded.make({ schema: appSchema });
    const { organization, note, tool, user } = appSchema.entities;
    const { has_scope } = appSchema.conditions;
    const orgId = "org-cache";

    await warded.tenant(orgId).grant(
      organization(orgId).owner.grant(user("alice")),
      organization(orgId).mcp_read_policy.grant(
        user.wildcard,
        has_scope({ required_scope: "notes:read" }),
      ),
      tool("read_note").can_call.grant(organization(orgId).member),
      note("n1").organization.grant(organization(orgId)),
      note("n2").organization.grant(organization(orgId)),
      note("n2").mcp_blocked.grant(user.wildcard),
    );

    let tick = 0;
    const mcpAuth = Mcp.make(warded, {
      now: () => new Date(Date.UTC(2026, 5, 1, 0, 0, tick++)),
    });
    const aliceRead = mcpAuth.forClaims({
      sub: "alice",
      azp: "claude-desktop",
      scope: "openid notes:read",
      referenceId: orgId,
    });
    const aliceNoScope = mcpAuth.forClaims({
      sub: "alice",
      azp: "claude-desktop",
      scope: "openid",
      referenceId: orgId,
    });

    // First check populates CheckCache; second check hits cache even as current_time advances
    const first = await aliceRead.check(note("n1").mcp_viewer);
    expect(first.allowed).toBe(true);
    expect(first.cached).toBe(false);

    const second = await aliceRead.check(note("n1").mcp_viewer);
    expect(second.allowed).toBe(true);
    expect(second.cached).toBe(true);

    // Different granted_scopes never collide with the cached verdict
    const noScopeCheck = await aliceNoScope.check(note("n1").mcp_viewer);
    expect(noScopeCheck.allowed).toBe(false);
    expect(noScopeCheck.cached).toBe(false);

    // listObjects caches per reachable context and immediately reflects revocation
    const listed1 = await aliceRead.listObjects(note.mcp_viewer);
    expect(listed1.ids).toEqual(["n1"]);
    const listed2 = await aliceRead.listObjects(note.mcp_viewer);
    expect(listed2.ids).toEqual(["n1"]);
    const listedNoScope = await aliceNoScope.listObjects(note.mcp_viewer);
    expect(listedNoScope.ids).toEqual([]);

    await warded.tenant(orgId).grant(note("n1").mcp_blocked.grant(user.wildcard));
    const afterBlockCheck = await aliceRead.check(note("n1").mcp_viewer);
    expect(afterBlockCheck.allowed).toBe(false);
    expect(afterBlockCheck.cached).toBe(false);
    const afterBlockList = await aliceRead.listObjects(note.mcp_viewer);
    expect(afterBlockList.ids).toEqual([]);
  });

  test("createMcpTokenCache caches verified Bearer tokens, bypasses DPoP/cnf, and respects exp/TTL/invalidation", async () => {
    let now = 1_700_000_000_000;
    const cache = createMcpTokenCache({
      ttlMs: 30_000,
      expSkewMs: 1_000,
      maxEntries: 2,
      nowMs: () => now,
    });

    let verifyCount = 0;
    const wrapped = cache.wrapProtectedHandler(
      (onVerified) => async (request) => {
        verifyCount++;
        const auth = request.headers.get("authorization") ?? "";
        if (auth === "Bearer tok-good") {
          return onVerified(request, {
            sub: "alice",
            azp: "client-1",
            scope: "notes:read",
            exp: Math.floor((now + 10_000) / 1000),
          });
        }
        if (auth === "Bearer tok-cnf") {
          return onVerified(request, {
            sub: "alice",
            cnf: { jkt: "thumbprint" },
            exp: Math.floor((now + 60_000) / 1000),
          });
        }
        if (auth.startsWith("DPoP ")) {
          return onVerified(request, {
            sub: "alice",
            exp: Math.floor((now + 60_000) / 1000),
          });
        }
        return new Response("unauthorized", { status: 401 });
      },
      async (_req, claims) => Response.json({ sub: claims.sub }),
    );

    const makeReq = (headers: Record<string, string>) =>
      new Request("https://example.test/mcp", { method: "POST", headers });

    // Unauthenticated requests are never cached
    expect((await wrapped(makeReq({}))).status).toBe(401);
    expect((await wrapped(makeReq({}))).status).toBe(401);
    expect(verifyCount).toBe(2);

    // Verified Bearer token caches and skips verifier on subsequent requests
    expect((await wrapped(makeReq({ authorization: "Bearer tok-good" }))).status).toBe(200);
    expect((await wrapped(makeReq({ authorization: "Bearer tok-good" }))).status).toBe(200);
    expect(verifyCount).toBe(3);

    // DPoP header or DPoP auth scheme ALWAYS bypasses cache
    expect(
      (await wrapped(makeReq({ authorization: "Bearer tok-good", dpop: "proof-jwt" }))).status,
    ).toBe(200);
    expect(
      (await wrapped(makeReq({ authorization: "DPoP tok-dpop", dpop: "proof-jwt" }))).status,
    ).toBe(200);
    expect(verifyCount).toBe(5);

    // Sender-constrained `cnf` token is NEVER cached
    expect((await wrapped(makeReq({ authorization: "Bearer tok-cnf" }))).status).toBe(200);
    expect((await wrapped(makeReq({ authorization: "Bearer tok-cnf" }))).status).toBe(200);
    expect(verifyCount).toBe(7);

    // Expiry honors exp - expSkewMs (10s - 1s = 9s)
    now += 8_999;
    expect((await wrapped(makeReq({ authorization: "Bearer tok-good" }))).status).toBe(200);
    expect(verifyCount).toBe(7);
    now += 1;
    expect((await wrapped(makeReq({ authorization: "Bearer tok-good" }))).status).toBe(200);
    expect(verifyCount).toBe(8);

    // Explicit invalidation forces re-verification
    expect(cache.invalidate("tok-good")).toBe(true);
    expect((await wrapped(makeReq({ authorization: "Bearer tok-good" }))).status).toBe(200);
    expect(verifyCount).toBe(9);
  });
});
