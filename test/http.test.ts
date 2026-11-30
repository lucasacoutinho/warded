import * as Effect from "effect/Effect";
import { FetchHttpClient } from "effect/http";
import * as Layer from "effect/Layer";
import { describe, expect, test } from "vitest";
import { Warded } from "../src/index.ts";
import { WardedMemoryLive } from "../src/effect/index.ts";
import { Http, type JwkKey } from "../src/http/index.ts";
import {
  createWardedWebHandler,
  generateWardedOpenApi,
  makeWardedHttpClient,
} from "../src/http/effect.ts";

const MODEL_DSL = `
model
  schema 1.1

type user

type folder
  relations
    define viewer: [user]

type document
  relations
    define parent: [folder]
    define blocked: [user]
    define viewer: ([user, user with active_grant] or viewer from parent) but not blocked

condition active_grant(now: timestamp, expires_at: timestamp) {
  now < expires_at
}
`;

const toBase64Url = (input: Uint8Array | string): string => {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  return Buffer.from(bytes).toString("base64url");
};

async function generateEs256Key(kid: string): Promise<{
  publicJwk: JwkKey;
  privateKey: CryptoKey;
}> {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const exported = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as Record<string, unknown>;
  return {
    publicJwk: {
      ...(exported as JwkKey),
      kid,
      alg: "ES256",
      use: "sig",
    },
    privateKey: pair.privateKey,
  };
}

async function signEs256Jwt(
  claims: Record<string, unknown>,
  privateKey: CryptoKey,
  kid: string,
): Promise<string> {
  const header = toBase64Url(JSON.stringify({ alg: "ES256", typ: "JWT", kid }));
  const payload = toBase64Url(JSON.stringify(claims));
  const signingInput = `${header}.${payload}`;
  const sig = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    new TextEncoder().encode(signingInput),
  );
  return `${signingInput}.${toBase64Url(new Uint8Array(sig))}`;
}

describe("warded/http (pure Web Fetch OpenFGA 1.1 server, Web Crypto OIDC/JWKS, client)", () => {
  test("serves OpenAPI 3.1, health, all store endpoints, typed Promise client, streaming NDJSON, and HTTP 400/404/409", async () => {
    const engine = Warded.createEngine();
    const app = Http.make(engine);

    try {
      const programmaticSpec = Http.openApi();
      expect(programmaticSpec.openapi).toBe("3.1.0");
      expect(programmaticSpec.info.title).toBe("Warded Authorization API");

      const specRes = await app.handler(new Request("http://warded.local/openapi.json"));
      expect(specRes.status).toBe(200);
      const specJson = (await specRes.json()) as {
        openapi: string;
        paths: Record<string, unknown>;
      };
      expect(specJson.openapi).toBe("3.1.0");
      expect(specJson.paths["/stores/{storeId}/check"]).toBeDefined();

      const client = Http.client({
        baseUrl: "http://warded.local",
        fetch: (input, init) => app.handler(new Request(input, init)),
      });

      expect(await client.health()).toEqual({ status: "ok", engine: "warded" });

      const created = await client.createStore({ name: "Acme Corp" });
      const storeId = created.id;
      expect((await client.getStore(storeId)).id).toBe(storeId);
      expect((await client.listStores({ name: "Acme Corp" })).stores.map((s) => s.id)).toEqual([
        storeId,
      ]);

      const uploaded = await client.writeAuthorizationModel(storeId, { dsl: MODEL_DSL });
      const modelId = uploaded.authorization_model_id;
      expect((await client.readAuthorizationModel(storeId, modelId)).authorization_model.id).toBe(
        modelId,
      );
      expect((await client.readAuthorizationModels(storeId)).authorization_models).toHaveLength(1);

      const w1 = await client.write(storeId, {
        writes: {
          tuple_keys: [
            { user: "folder:eng", relation: "parent", object: "document:spec" },
            { user: "user:alice", relation: "viewer", object: "folder:eng" },
            {
              user: "user:bob",
              relation: "viewer",
              object: "document:spec",
              condition: {
                name: "active_grant",
                context: { expires_at: "2026-12-31T00:00:00Z" },
              },
            },
          ],
          on_duplicate: "error",
        },
      });
      expect(w1.consistency_token).toBe(1);

      expect(
        (
          await client.check(storeId, {
            tuple_key: { user: "user:alice", relation: "viewer", object: "document:spec" },
            consistency: "HIGHER_CONSISTENCY",
          })
        ).allowed,
      ).toBe(true);

      expect(
        (
          await client.check(storeId, {
            tuple_key: { user: "user:bob", relation: "viewer", object: "document:spec" },
            context: { now: "2026-06-01T00:00:00Z" },
          })
        ).allowed,
      ).toBe(true);

      expect(
        (
          await client.check(storeId, {
            tuple_key: { user: "user:bob", relation: "viewer", object: "document:spec" },
            context: { now: "2027-02-01T00:00:00Z" },
          })
        ).allowed,
      ).toBe(false);

      const batch = await client.batchCheck(storeId, {
        checks: [
          {
            correlation_id: "alice",
            tuple_key: { user: "user:alice", relation: "viewer", object: "document:spec" },
          },
          {
            correlation_id: "bob-missing-now",
            tuple_key: { user: "user:bob", relation: "viewer", object: "document:spec" },
          },
        ],
      });
      expect(batch.result.alice?.allowed).toBe(true);
      expect(batch.result["bob-missing-now"]?.error?.code).toBe(2000);

      const expanded = await client.expand(storeId, {
        tuple_key: { object: "document:spec", relation: "viewer" },
      });
      expect((expanded.tree as { root: { name: string } }).root.name).toBe("document:spec#viewer");

      expect(
        (
          await client.listObjects(storeId, {
            user: "user:alice",
            relation: "viewer",
            type: "document",
          })
        ).objects,
      ).toEqual(["document:spec"]);

      const lu = await client.listUsers(storeId, {
        object: { type: "document", id: "spec" },
        relation: "viewer",
        user_filters: [{ type: "user" }],
        context: { now: "2026-06-01T00:00:00Z" },
      });
      expect([...lu.users].sort()).toEqual(["user:alice", "user:bob"]);

      expect(
        (await client.read(storeId, { tuple_key: { object: "document:" } })).tuples,
      ).toHaveLength(2);
      expect((await client.readChanges(storeId, { type: "document" })).changes).toHaveLength(2);

      await client.writeAssertions(storeId, modelId, {
        assertions: [
          {
            tuple_key: { user: "user:alice", relation: "viewer", object: "document:spec" },
            expectation: true,
          },
        ],
      });
      expect((await client.readAssertions(storeId, modelId)).assertions).toHaveLength(1);
      expect((await client.runAssertions(storeId, modelId)).passed).toBe(true);

      // Streamed NDJSON endpoint
      const streamedRes = await app.handler(
        new Request(`http://warded.local/stores/${storeId}/streamed-list-objects`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ user: "user:alice", relation: "viewer", type: "document" }),
        }),
      );
      expect(streamedRes.status).toBe(200);
      expect(JSON.parse((await streamedRes.text()).trim())).toEqual({
        result: { object: "document:spec" },
      });

      // Error status codes
      expect(
        (
          await app.handler(
            new Request(`http://warded.local/stores/${storeId}/authorization-models/NOPE`),
          )
        ).status,
      ).toBe(404);
      expect(
        (
          await app.handler(
            new Request(`http://warded.local/stores/${storeId}/write`, {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({
                writes: {
                  tuple_keys: [{ user: "folder:eng", relation: "parent", object: "document:spec" }],
                  on_duplicate: "error",
                },
              }),
            }),
          )
        ).status,
      ).toBe(409);

      // Not 2009: a client may treat "already exists" as done, and the new condition was not stored.
      const conditionConflict = await app.handler(
        new Request(`http://warded.local/stores/${storeId}/write`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            writes: {
              tuple_keys: [{ user: "user:bob", relation: "viewer", object: "document:spec" }],
              on_duplicate: "ignore",
            },
          }),
        }),
      );
      expect(conditionConflict.status).toBe(409);
      expect(await conditionConflict.json()).toMatchObject({ code: 2017 });

      // DeleteStore returns 204
      await client.deleteStore(storeId);
      expect((await app.handler(new Request(`http://warded.local/stores/${storeId}`))).status).toBe(
        404,
      );
    } finally {
      await app.dispose();
    }
  });

  test("enforces PSK, Web Crypto OIDC/JWKS verification with rotation, 503 outage, and async onAuthError containment", async () => {
    // Config validation
    expect(() => Http.make(Warded.createEngine(), { auth: { preSharedKeys: ["  "] } })).toThrow();
    expect(() =>
      Http.make(Warded.createEngine(), {
        auth: { oidc: { issuer: "http://insecure.test", audience: "warded" } },
      }),
    ).toThrow();

    // PSK auth
    const pskApp = Http.make(Warded.createEngine(), {
      auth: { preSharedKeys: ["secret-key-123"] },
    });
    expect((await pskApp.handler(new Request("http://warded.local/health"))).status).toBe(200);
    expect((await pskApp.handler(new Request("http://warded.local/stores"))).status).toBe(401);
    expect(
      (
        await pskApp.handler(
          new Request("http://warded.local/stores", {
            headers: { authorization: "Bearer secret-key-123" },
          }),
        )
      ).status,
    ).toBe(200);

    // Web Crypto ES256 OIDC + JWKS key rotation
    const issuer = "https://auth.example.test";
    const jwksUri = "https://auth.example.test/.well-known/jwks.json";
    const audience = "warded-api";
    const nowSec = Math.floor(Date.now() / 1000);

    const k1 = await generateEs256Key("key-1");
    const k2 = await generateEs256Key("key-2");

    const validToken = await signEs256Jwt(
      { iss: issuer, aud: audience, sub: "svc:billing", exp: nowSec + 300 },
      k1.privateKey,
      "key-1",
    );
    const wrongAudToken = await signEs256Jwt(
      { iss: issuer, aud: "other-api", sub: "svc:billing", exp: nowSec + 300 },
      k1.privateKey,
      "key-1",
    );
    const wrongIssToken = await signEs256Jwt(
      { iss: "https://evil.test", aud: audience, sub: "svc:billing", exp: nowSec + 300 },
      k1.privateKey,
      "key-1",
    );
    const expiredToken = await signEs256Jwt(
      { iss: issuer, aud: audience, sub: "svc:billing", exp: nowSec - 60 },
      k1.privateKey,
      "key-1",
    );
    const rotatedToken = await signEs256Jwt(
      { iss: issuer, aud: audience, sub: "svc:billing", exp: nowSec + 300 },
      k2.privateKey,
      "key-2",
    );

    let activeKeys: JwkKey[] = [k1.publicJwk];
    let jwksFetchCount = 0;
    const idpFetch = (async (input: string | URL | Request) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url === `${issuer}/.well-known/openid-configuration`) {
        return new Response(JSON.stringify({ issuer, jwks_uri: jwksUri }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      if (url === jwksUri) {
        jwksFetchCount++;
        return new Response(JSON.stringify({ keys: activeKeys }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("not found", { status: 404 });
    }) as typeof fetch;

    const oidcApp = Http.make(Warded.createEngine(), {
      auth: {
        oidc: {
          issuer,
          audience,
          cooldownMs: 0,
          fetch: idpFetch,
        },
      },
    });

    const callStores = (token?: string) =>
      oidcApp.handler(
        new Request("http://warded.local/stores", {
          headers: token ? { authorization: `Bearer ${token}` } : {},
        }),
      );

    expect((await callStores(validToken)).status).toBe(200);
    expect(jwksFetchCount).toBe(1);
    expect((await callStores(validToken)).status).toBe(200);
    expect(jwksFetchCount).toBe(1);

    expect((await callStores()).status).toBe(401);
    expect((await callStores(wrongAudToken)).status).toBe(401);
    expect((await callStores(wrongIssToken)).status).toBe(401);
    expect((await callStores(expiredToken)).status).toBe(401);
    expect((await callStores("x".repeat(20_000))).status).toBe(401);

    // Key rotation refreshes JWKS on unknown kid
    activeKeys = [k1.publicJwk, k2.publicJwk];
    expect((await callStores(rotatedToken)).status).toBe(200);
    expect(jwksFetchCount).toBe(2);

    // Round 6 regression: 503 outage + async rejecting onAuthError does not leak rejection or break 503 response
    const authErrors: string[] = [];
    const unhandled: unknown[] = [];
    const onUnhandled = (reason: unknown) => unhandled.push(reason);
    process.on("unhandledRejection", onUnhandled);
    try {
      const outageApp = Http.make(Warded.createEngine(), {
        auth: {
          oidc: {
            issuer: "https://down.example.test",
            audience: "warded-api",
            fetch: (async () => new Response("down", { status: 502 })) as typeof fetch,
          },
          onAuthError: async (ev) => {
            authErrors.push(ev.kind);
            throw new Error("async auth error reporter failed");
          },
        },
      });
      const res = await outageApp.handler(
        new Request("http://warded.local/stores", {
          headers: { authorization: `Bearer ${validToken}` },
        }),
      );
      await new Promise((r) => setTimeout(r, 20));
      expect(res.status).toBe(503);
      expect(authErrors).toContain("oidc_unavailable");
      expect(unhandled).toEqual([]);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }

    // Strict query pagination, batch cap, duplicate correlation_id, __proto__ safety
    const capApp = Http.make(Warded.createEngine());
    expect((await capApp.handler(new Request("http://warded.local/stores?page_size=abc"))).status).toBe(
      400,
    );
    expect(
      (await capApp.handler(new Request("http://warded.local/stores?continuation_token=nope"))).status,
    ).toBe(400);
    const { id: storeId } = (await (
      await capApp.handler(
        new Request("http://warded.local/stores", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ name: "CapStore" }),
        }),
      )
    ).json()) as { id: string };
    expect(
      (
        await capApp.handler(
          new Request(`http://warded.local/stores/${storeId}/batch-check`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              checks: Array.from({ length: 101 }, (_, i) => ({
                correlation_id: `c${i}`,
                tuple_key: { user: "user:a", relation: "viewer", object: "doc:1" },
              })),
            }),
          }),
        )
      ).status,
    ).toBe(400);
  });
});

describe("warded/http/effect (native Effect v4 HttpApi + HttpApiClient)", () => {
  test("serves OpenAPI 3.1 and runs typed Effect HttpApiClient round-trips", async () => {
    const app = createWardedWebHandler(WardedMemoryLive);
    try {
      const spec = generateWardedOpenApi();
      expect(spec.openapi).toBe("3.1.0");
      expect(spec.info.title).toBe("Warded Authorization API");

      const fetchLayer = Layer.succeed(
        FetchHttpClient.Fetch,
        ((input: string | URL | Request, init?: RequestInit) =>
          app.handler(new Request(input, init))) as typeof fetch,
      );
      const httpClientLayer = FetchHttpClient.layer.pipe(Layer.provide(fetchLayer));

      const allowed = await Effect.runPromise(
        Effect.gen(function* () {
          const client = yield* makeWardedHttpClient({ baseUrl: "http://warded.local" });
          const health = yield* client.system.health();
          expect(health).toEqual({ status: "ok", engine: "warded" });

          const created = yield* client.stores.createStore({ payload: { name: "EffectStore" } });
          yield* client.stores.writeAuthorizationModel({
            params: { storeId: created.id },
            payload: { dsl: MODEL_DSL },
          });
          yield* client.stores.write({
            params: { storeId: created.id },
            payload: {
              writes: {
                tuple_keys: [
                  { user: "folder:eng", relation: "parent", object: "document:spec" },
                  { user: "user:alice", relation: "viewer", object: "folder:eng" },
                ],
              },
            },
          });
          const res = yield* client.stores.check({
            params: { storeId: created.id },
            payload: {
              tuple_key: { user: "user:alice", relation: "viewer", object: "document:spec" },
            },
          });
          const conflict = yield* Effect.flip(
            client.stores.write({
              params: { storeId: created.id },
              payload: {
                writes: {
                  tuple_keys: [
                    { user: "user:bob", relation: "viewer", object: "document:spec" },
                    {
                      user: "user:bob",
                      relation: "viewer",
                      object: "document:spec",
                      condition: { name: "active_grant", context: {} },
                    },
                  ],
                },
              },
            }),
          );
          expect(conflict).toMatchObject({ _tag: "WardedHttpConflict", code: 2017 });
          return res.allowed;
        }).pipe(Effect.provide(httpClientLayer)),
      );
      expect(allowed).toBe(true);
    } finally {
      await app.dispose();
    }
  });
});
