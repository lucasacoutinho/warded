import { BetterAuth, Memory } from "@alchemy.run/better-auth";
import * as Domain from "@alchemy.run/domain";
import * as NodeHttpServer from "@effect/platform-node/NodeHttpServer";
import { describe, expect, it } from "@effect/vitest";
import { RuntimeContext } from "alchemy";
import { genericOAuth } from "better-auth/plugins/generic-oauth";
import { organization } from "better-auth/plugins/organization";
import * as Effect from "effect/Effect";
import * as Cookies from "effect/http/Cookies";
import * as FetchHttpClient from "effect/http/FetchHttpClient";
import * as HttpClient from "effect/http/HttpClient";
import * as HttpClientRequest from "effect/http/HttpClientRequest";
import * as HttpServer from "effect/http/HttpServer";
import { HttpServerRequest } from "effect/http/HttpServerRequest";
import * as Layer from "effect/Layer";
import { OAuth2Server } from "oauth2-mock-server";
import {
  createOrganizationSyncHooks,
  wardedBetterAuthPlugin,
} from "@lucasacoutinho/warded/better-auth";
import { createEffectWardedAdapter } from "@lucasacoutinho/warded/better-auth/effect";
import { Warded } from "@lucasacoutinho/warded/effect";
import { Auth } from "../src/Auth.ts";
import { NotebookAuthzLive } from "../src/Authz.middleware.ts";
import { NotesAuthzSchema } from "../src/Authz.schema.ts";
import { NotesAuthzMemoryLive } from "../src/Authz.ts";
import { NotebookId } from "../src/Notebook.id.ts";
import { NotesModel } from "../src/Notes.model.ts";
import { NotesLive } from "../src/Notes.view.ts";
import { NotesApi } from "../src/NotesApi.api.ts";
import { RoleId } from "../src/Role.id.ts";
import { SessionLive } from "../src/Session.ts";
import { UserId } from "../src/User.id.ts";

let signingInAs = { sub: "u-sam", name: "Sam", email: "sam@example.com" };

const Provider = Effect.acquireRelease(
  Effect.promise(async () => {
    const server = new OAuth2Server();
    await server.issuer.keys.generate("RS256");
    server.service.on("beforeTokenSigning", (token) => Object.assign(token.payload, signingInAs));
    server.service.on("beforeUserinfo", (userinfo) => {
      userinfo.body = { ...signingInAs, email_verified: true };
    });
    await server.start(0, "127.0.0.1");
    return server;
  }),
  (server) => Effect.promise(() => server.stop()),
);

const AuthTest = Layer.effect(
  Auth,
  Effect.gen(function* () {
    const warded = yield* Warded;
    const adapter = createEffectWardedAdapter(warded, {
      defaultModel: NotesAuthzSchema,
    });
    const provider = yield* Provider;
    const { address } = yield* HttpServer.HttpServer;
    return yield* BetterAuth({
      basePath: "/api/auth",
      baseURL: `http://127.0.0.1:${(address as { port: number }).port}`,
      secret: "a-test-secret-a-test-secret-a-test-secret",
      socialProviders: {
        github: { clientId: "github-client", clientSecret: "github-secret" },
        google: { clientId: "google-client", clientSecret: "google-secret" },
      },
      plugins: [
        genericOAuth({
          config: [
            {
              providerId: "local",
              discoveryUrl: `${provider.issuer.url}/.well-known/openid-configuration`,
              clientId: "notes",
              clientSecret: "notes-secret",
              pkce: true,
            },
          ],
        }),
        organization({
          teams: { enabled: true },
          organizationHooks: createOrganizationSyncHooks(adapter),
        }),
        wardedBetterAuthPlugin(adapter),
      ],
    });
  }).pipe(Effect.provide(Memory()), Effect.provide(RuntimeContext.phantom)),
);

const Served = Layer.unwrap(
  Effect.gen(function* () {
    const auth = yield* Auth;
    const api = yield* NotesApi;
    return HttpServer.serve()(
      Effect.gen(function* () {
        const request = yield* HttpServerRequest;
        if (request.url.startsWith("/api/auth/")) return yield* auth.fetch;
        return yield* api.fetch;
      }).pipe(Effect.provide(RuntimeContext.phantom)),
    );
  }),
).pipe(
  Layer.provideMerge(
    Layer.mergeAll(SessionLive, NotebookAuthzLive).pipe(
      Layer.provideMerge(AuthTest),
      Layer.provideMerge(NotesModel.layer(NotesLive).pipe(Layer.provide(Domain.InMemory))),
      Layer.provideMerge(NotesAuthzMemoryLive),
    ),
  ),
  Layer.provideMerge(NodeHttpServer.layerTest),
);

const postJson = Effect.fn(function* (path: string, body: object, cookie?: string) {
  const client = yield* HttpClient.HttpClient;
  const base = HttpClientRequest.post(path).pipe(HttpClientRequest.bodyJsonUnsafe(body));
  const req = cookie ? HttpClientRequest.setHeader(base, "cookie", cookie) : base;
  const response = yield* client.execute(req);
  return { response, body: (yield* response.json) as Record<string, unknown> };
});

const signIn = Effect.fn(
  function* (userInfo: { sub: string; name: string; email: string }) {
    signingInAs = userInfo;
    const client = yield* HttpClient.HttpClient;

    const started = yield* postJson("/api/auth/sign-in/social", {
      provider: "local",
      callbackURL: "/",
    });

    const provider = yield* HttpClient.HttpClient.pipe(Effect.provide(FetchHttpClient.layer));
    const authorized = yield* provider.get(String(started.body.url));
    const callback = new URL(authorized.headers.location!);

    const done = yield* client.execute(
      HttpClientRequest.get(`${callback.pathname}${callback.search}`).pipe(
        HttpClientRequest.setHeader("cookie", Cookies.toCookieHeader(started.response.cookies)),
      ),
    );
    expect(done.status).toBe(302);
    return Cookies.toCookieHeader(Cookies.merge(started.response.cookies, done.cookies));
  },
  Effect.provideService(FetchHttpClient.RequestInit, { redirect: "manual" }),
);

const notesAs = (cookie: string) =>
  NotesApi.client.pipe(
    Effect.provide(
      Domain.protocolHttp("").pipe(
        Layer.provide(
          Layer.effect(
            HttpClient.HttpClient,
            Effect.map(
              HttpClient.HttpClient,
              HttpClient.mapRequest(HttpClientRequest.setHeader("cookie", cookie)),
            ),
          ),
        ),
      ),
    ),
  );

describe("collaborative notes with Alchemy + Better Auth + Warded", () => {
  it.live("GitHub and Google send the browser to the provider, back to this app", () =>
    Effect.gen(function* () {
      const github = yield* postJson("/api/auth/sign-in/social", { provider: "github" });
      const toGitHub = new URL(String(github.body.url));
      expect(toGitHub.origin + toGitHub.pathname).toBe("https://github.com/login/oauth/authorize");
      expect(toGitHub.searchParams.get("client_id")).toBe("github-client");
      expect(new URL(toGitHub.searchParams.get("redirect_uri")!).pathname).toBe(
        "/api/auth/callback/github",
      );

      const google = yield* postJson("/api/auth/sign-in/social", { provider: "google" });
      const toGoogle = new URL(String(google.body.url));
      expect(toGoogle.origin + toGoogle.pathname).toBe(
        "https://accounts.google.com/o/oauth2/v2/auth",
      );
      expect(toGoogle.searchParams.get("client_id")).toBe("google-client");
      expect(new URL(toGoogle.searchParams.get("redirect_uri")!).pathname).toBe(
        "/api/auth/callback/google",
      );
    }).pipe(Effect.provide(Served), Effect.scoped),
  );

  it.live("without a session, the Api refuses with Unauthorized", () =>
    Effect.gen(function* () {
      const notes = yield* notesAs("");
      const refused = yield* notes
        .WriteNote(NotebookId.make("nb-1"), { text: "hi" })
        .pipe(Effect.flip);
      expect(refused._tag).toBe("Unauthorized");
    }).pipe(Effect.provide(Served), Effect.scoped),
  );

  it.live("enforces owner, viewer, editor, and explicit block (exclusion) through Warded", () =>
    Effect.gen(function* () {
      const samCookie = yield* signIn({ sub: "u-sam", name: "Sam", email: "sam@example.com" });
      const alexCookie = yield* signIn({ sub: "u-alex", name: "Alex", email: "alex@example.com" });
      const auth = yield* Auth;
      const alexSession = yield* auth.getSession(new Headers({ cookie: alexCookie }));
      const alexId = alexSession!.user.id;

      const samApi = yield* notesAs(samCookie);
      const alexApi = yield* notesAs(alexCookie);
      const nbId = NotebookId.make("roadmap");

      // 1. Sam creates the notebook and writes a note
      yield* samApi.CreateNotebook(nbId, { title: "Q4 Roadmap" });
      yield* samApi.WriteNote(nbId, { text: "Launch Warded" });

      // 2. Alex is denied both read and write
      expect((yield* alexApi.Notes.get(nbId).pipe(Effect.flip))._tag).toBe("Forbidden");
      expect(
        (yield* alexApi.WriteNote(nbId, { text: "sneak" }).pipe(Effect.flip))._tag,
      ).toBe("Forbidden");

      // 3. Sam grants Alex `viewer`: Alex can read, still cannot write or share
      yield* samApi.ShareNotebook(nbId, {
        subjectKind: "user",
        subjectId: alexId,
        relation: "viewer",
        action: "grant",
      });
      const viewed = yield* alexApi.Notes.get(nbId);
      expect(viewed?.title).toBe("Q4 Roadmap");
      expect(viewed?.notes).toEqual([{ text: "Launch Warded", author: "Sam" }]);
      expect(
        (yield* alexApi.WriteNote(nbId, { text: "nope" }).pipe(Effect.flip))._tag,
      ).toBe("Forbidden");

      // 4. Sam grants Alex `editor`: Alex can now write to Sam's notebook
      yield* samApi.ShareNotebook(nbId, {
        subjectKind: "user",
        subjectId: alexId,
        relation: "editor",
        action: "grant",
      });
      yield* alexApi.WriteNote(nbId, { text: "Add benchmarks" });
      const updated = yield* samApi.Notes.get(nbId);
      expect(updated?.notes).toEqual([
        { text: "Launch Warded", author: "Sam" },
        { text: "Add benchmarks", author: "Alex" },
      ]);

      // 5. Sam blocks Alex (`but not blocked`): immediate revocation of both read and write
      yield* samApi.ShareNotebook(nbId, {
        subjectKind: "user",
        subjectId: alexId,
        relation: "blocked",
        action: "grant",
      });
      expect((yield* alexApi.Notes.get(nbId).pipe(Effect.flip))._tag).toBe("Forbidden");
      expect(
        (yield* alexApi.WriteNote(nbId, { text: "blocked" }).pipe(Effect.flip))._tag,
      ).toBe("Forbidden");
    }).pipe(Effect.provide(RuntimeContext.phantom), Effect.provide(Served), Effect.scoped),
  );

  it.live("syncs Better Auth organizations, dynamic custom roles, and browser /warded/batch-check", () =>
    Effect.gen(function* () {
      const samCookie = yield* signIn({ sub: "u-sam", name: "Sam", email: "sam@example.com" });
      const alexCookie = yield* signIn({ sub: "u-alex", name: "Alex", email: "alex@example.com" });
      const auth = yield* Auth;
      const warded = yield* Warded;
      const alexSession = yield* auth.getSession(new Headers({ cookie: alexCookie }));
      const alexId = UserId.make(alexSession!.user.id);

      // 1. Sam creates a Better Auth organization (auto-syncs owner tuple into Warded!)
      const createdOrg = yield* postJson(
        "/api/auth/organization/create",
        { name: "Acme", slug: "acme" },
        samCookie,
      );
      expect(createdOrg.response.status).toBe(200);
      const orgId = String(createdOrg.body.id);

      // Set active organization on Sam's session
      const setSamOrg = yield* postJson(
        "/api/auth/organization/set-active",
        { organizationId: orgId },
        samCookie,
      );
      expect(setSamOrg.response.status).toBe(200);

      // Add Alex as an org member in Warded + set Alex's active organization via invitation flow
      const invited = yield* postJson(
        "/api/auth/organization/invite-member",
        { email: "alex@example.com", role: "member", organizationId: orgId },
        samCookie,
      );
      expect(invited.response.status).toBe(200);
      const invitationId = String(invited.body.id);

      const accepted = yield* postJson(
        "/api/auth/organization/accept-invitation",
        { invitationId },
        alexCookie,
      );
      expect(accepted.response.status).toBe(200);

      const setAlexOrg = yield* postJson(
        "/api/auth/organization/set-active",
        { organizationId: orgId },
        alexCookie,
      );
      expect(setAlexOrg.response.status).toBe(200);

      // 2. Sam creates an org-scoped notebook -> Alex inherits `viewer` via `member from organization`!
      const samApi = yield* notesAs(samCookie);
      const alexApi = yield* notesAs(alexCookie);
      const nbId = NotebookId.make("acme-handbook");
      yield* samApi.CreateNotebook(nbId, { title: "Acme Handbook" });
      yield* samApi.WriteNote(nbId, { text: "Welcome to Acme" });

      const alexView = yield* alexApi.Notes.get(nbId);
      expect(alexView?.notes).toEqual([{ text: "Welcome to Acme", author: "Sam" }]);
      expect(
        (yield* alexApi.WriteNote(nbId, { text: "edit" }).pipe(Effect.flip))._tag,
      ).toBe("Forbidden");

      // 3. Browser `/api/auth/warded/batch-check` reflects Sam vs Alex permissions
      const samPerms = yield* postJson(
        "/api/auth/warded/batch-check",
        {
          checks: [
            { correlationId: "canEdit", object: `notebook:${nbId}`, relation: "editor" },
            { correlationId: "canShare", object: `notebook:${nbId}`, relation: "owner" },
          ],
        },
        samCookie,
      );
      expect(samPerms.response.status).toBe(200);
      expect(samPerms.body.results).toEqual({ canEdit: true, canShare: true });

      const alexPermsBefore = yield* postJson(
        "/api/auth/warded/batch-check",
        {
          checks: [
            { correlationId: "canEdit", object: `notebook:${nbId}`, relation: "editor" },
            { correlationId: "canShare", object: `notebook:${nbId}`, relation: "owner" },
          ],
        },
        alexCookie,
      );
      expect(alexPermsBefore.body.results).toEqual({ canEdit: false, canShare: false });

      // 4. Dynamic custom role: grant `role:copy_editors#assignee` editor on the notebook and assign Alex
      const roleId = RoleId.make("copy_editors");
      yield* samApi.ShareNotebook(nbId, {
        subjectKind: "role",
        subjectId: roleId,
        relation: "editor",
        action: "grant",
      });
      yield* samApi.AssignRoleMember(roleId, { userId: alexId, action: "grant" });

      // Alex can now edit through the custom role!
      yield* alexApi.WriteNote(nbId, { text: "Edited via copy_editors role" });
      const alexPermsAfter = yield* postJson(
        "/api/auth/warded/batch-check",
        {
          checks: [
            { correlationId: "canEdit", object: `notebook:${nbId}`, relation: "editor" },
            { correlationId: "canShare", object: `notebook:${nbId}`, relation: "owner" },
          ],
        },
        alexCookie,
      );
      expect(alexPermsAfter.body.results).toEqual({ canEdit: true, canShare: false });

      // 5. Removing Alex from the custom role immediately revokes edit access
      yield* samApi.AssignRoleMember(roleId, { userId: alexId, action: "revoke" });
      expect(
        (yield* alexApi.WriteNote(nbId, { text: "revoked" }).pipe(Effect.flip))._tag,
      ).toBe("Forbidden");

      // Sanity check Warded changelog recorded the role mutations under the org tenant
      const changes = yield* warded.readChanges({ tenantId: orgId, type: "role" });
      expect(changes.changes.map((c) => c.operation)).toEqual([
        "TUPLE_OPERATION_WRITE",
        "TUPLE_OPERATION_DELETE",
      ]);
    }).pipe(Effect.provide(RuntimeContext.phantom), Effect.provide(Served), Effect.scoped),
  );
});
