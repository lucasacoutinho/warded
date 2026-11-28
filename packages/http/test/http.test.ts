import * as SecureRandom from "effect/crypto/SecureRandom";
import * as Signature from "effect/crypto/Signature";
import * as Effect from "effect/Effect";
import { FetchHttpClient } from "effect/http";
import { Jwk, Jwt } from "effect/jose";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import { describe, expect, test } from "vitest";
import { WardedMemoryLive } from "warded";
import {
  createWardedWebHandler,
  generateWardedOpenApi,
  makeWardedHttpClient,
} from "../src/index.ts";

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

describe("@warded/http (OpenFGA-compatible Effect HttpApi + OpenAPI 3.1 + Client)", () => {
  test("serves OpenAPI 3.1, health, all store endpoints, typed client calls, and HTTP 400/404/409 errors", async () => {
    const app = createWardedWebHandler(WardedMemoryLive);

    try {
      // 1. Programmatic & served OpenAPI 3.1.0 spec
      const programmaticSpec = generateWardedOpenApi();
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
      expect(specJson.paths["/stores/{storeId}/batch-check"]).toBeDefined();
      expect(specJson.paths["/stores/{storeId}/expand"]).toBeDefined();
      expect(specJson.paths["/stores/{storeId}/list-objects"]).toBeDefined();
      expect(specJson.paths["/stores/{storeId}/list-users"]).toBeDefined();
      expect(specJson.paths["/stores/{storeId}/changes"]).toBeDefined();

      // 2. Wire FetchHttpClient directly to the in-process web handler (zero network ports)
      const fetchLayer = Layer.succeed(
        FetchHttpClient.Fetch,
        ((input: string | URL | Request, init?: RequestInit) =>
          app.handler(new Request(input, init))) as typeof fetch,
      );
      const httpClientLayer = FetchHttpClient.layer.pipe(Layer.provide(fetchLayer));

      const program = Effect.gen(function* () {
        const client = yield* makeWardedHttpClient({ baseUrl: "http://warded.local" });

        // Health
        const health = yield* client.system.health();
        expect(health).toEqual({ status: "ok", engine: "warded" });

        // Store CRUD lifecycle (`POST /stores`, `GET /stores`, `GET /stores/:id`)
        const createdStore = yield* client.stores.createStore({
          payload: { name: "Acme Corp" },
        });
        const storeId = createdStore.id;
        expect(createdStore.name).toBe("Acme Corp");

        const fetchedStore = yield* client.stores.getStore({ params: { storeId } });
        expect(fetchedStore.id).toBe(storeId);

        const listedStores = yield* client.stores.listStores({ query: { name: "Acme Corp" } });
        expect(listedStores.stores.map((s) => s.id)).toEqual([storeId]);

        // Upload authorization model via DSL
        const uploaded = yield* client.stores.writeAuthorizationModel({
          params: { storeId },
          payload: { dsl: MODEL_DSL },
        });
        const modelId = uploaded.authorization_model_id;
        expect(modelId.length).toBeGreaterThan(10);

        // Read single model and list models
        const readModel = yield* client.stores.readAuthorizationModel({
          params: { storeId, modelId },
        });
        expect(readModel.authorization_model.id).toBe(modelId);

        const listedModels = yield* client.stores.readAuthorizationModels({
          params: { storeId },
          query: {},
        });
        expect(listedModels.authorization_models).toHaveLength(1);

        // Write tuples (direct + TTU + conditional)
        const w1 = yield* client.stores.write({
          params: { storeId },
          payload: {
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
          },
        });
        expect(w1.consistency_token).toBe(1);

        // Check (direct/TTU + conditional + HIGHER_CONSISTENCY)
        const cAlice = yield* client.stores.check({
          params: { storeId },
          payload: {
            tuple_key: { user: "user:alice", relation: "viewer", object: "document:spec" },
            consistency: "HIGHER_CONSISTENCY",
          },
        });
        expect(cAlice.allowed).toBe(true);
        expect(cAlice.cached).toBe(false);

        const cBobOk = yield* client.stores.check({
          params: { storeId },
          payload: {
            tuple_key: { user: "user:bob", relation: "viewer", object: "document:spec" },
            context: { now: "2026-06-01T00:00:00Z" },
          },
        });
        expect(cBobOk.allowed).toBe(true);

        const cBobExpired = yield* client.stores.check({
          params: { storeId },
          payload: {
            tuple_key: { user: "user:bob", relation: "viewer", object: "document:spec" },
            context: { now: "2027-02-01T00:00:00Z" },
          },
        });
        expect(cBobExpired.allowed).toBe(false);

        // BatchCheck
        const batch = yield* client.stores.batchCheck({
          params: { storeId },
          payload: {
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
          },
        });
        expect(batch.result.alice?.allowed).toBe(true);
        expect(batch.result["bob-missing-now"]?.error?.code).toBe(2000);

        // Expand returns OpenFGA UsersetTree JSON (`{ root: { name, difference: ... } }`)
        const expanded = yield* client.stores.expand({
          params: { storeId },
          payload: {
            tuple_key: { object: "document:spec", relation: "viewer" },
          },
        });
        expect((expanded.tree as { root: { name: string } }).root.name).toBe("document:spec#viewer");

        // ListObjects & ListUsers
        const lo = yield* client.stores.listObjects({
          params: { storeId },
          payload: { user: "user:alice", relation: "viewer", type: "document" },
        });
        expect(lo.objects).toEqual(["document:spec"]);

        const lu = yield* client.stores.listUsers({
          params: { storeId },
          payload: {
            object: { type: "document", id: "spec" },
            relation: "viewer",
            user_filters: [{ type: "user" }],
            context: { now: "2026-06-01T00:00:00Z" },
          },
        });
        expect([...lu.users].sort()).toEqual(["user:alice", "user:bob"]);

        // Read (with OpenFGA type prefix `document:`) & ReadChanges
        const readRes = yield* client.stores.read({
          params: { storeId },
          payload: { tuple_key: { object: "document:" } },
        });
        expect(readRes.tuples).toHaveLength(2);

        const changes = yield* client.stores.readChanges({
          params: { storeId },
          query: { type: "document" },
        });
        expect(changes.changes).toHaveLength(2);
        expect(changes.changes[0]!.operation).toBe("TUPLE_OPERATION_WRITE");

        // Assertions write + read + run
        yield* client.stores.writeAssertions({
          params: { storeId, modelId },
          payload: {
            assertions: [
              {
                tuple_key: { user: "user:alice", relation: "viewer", object: "document:spec" },
                expectation: true,
              },
              {
                tuple_key: { user: "user:bob", relation: "viewer", object: "document:spec" },
                context: { now: "2027-01-01T00:00:00Z" },
                expectation: false,
              },
            ],
          },
        });
        const readAsserts = yield* client.stores.readAssertions({
          params: { storeId, modelId },
        });
        expect(readAsserts.assertions).toHaveLength(2);

        const runAsserts = yield* client.stores.runAssertions({
          params: { storeId, modelId },
        });
        expect(runAsserts.passed).toBe(true);

        return storeId;
      }).pipe(Effect.provide(httpClientLayer));

      const storeId = await Effect.runPromise(program);

      // StreamedListObjects NDJSON endpoint
      const streamedRes = await app.handler(
        new Request(`http://warded.local/stores/${storeId}/streamed-list-objects`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ user: "user:alice", relation: "viewer", type: "document" }),
        }),
      );
      expect(streamedRes.status).toBe(200);
      const ndjsonLines = (await streamedRes.text()).trim().split("\n").map((l) => JSON.parse(l));
      expect(ndjsonLines).toEqual([{ result: { object: "document:spec" } }]);

      // Verify HTTP error status mapping directly via Web Fetch
      const notFoundRes = await app.handler(
        new Request(`http://warded.local/stores/${storeId}/authorization-models/DOES_NOT_EXIST`),
      );
      expect(notFoundRes.status).toBe(404);

      const badCheckRes = await app.handler(
        new Request(`http://warded.local/stores/${storeId}/check`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            tuple_key: { user: "user:alice", relation: "unknown_rel", object: "document:spec" },
          }),
        }),
      );
      expect(badCheckRes.status).toBe(400);

      const conflictRes = await app.handler(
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
      );
      expect(conflictRes.status).toBe(409);

      // DeleteStore returns 204 and purges the store
      const deleteRes = await app.handler(
        new Request(`http://warded.local/stores/${storeId}`, { method: "DELETE" }),
      );
      expect(deleteRes.status).toBe(204);
      const afterDeleteGet = await app.handler(
        new Request(`http://warded.local/stores/${storeId}`),
      );
      expect(afterDeleteGet.status).toBe(404);
    } finally {
      await app.dispose();
    }
  });

  test("enforces optional bearer pre-shared key authentication while keeping /health public", async () => {
    const app = createWardedWebHandler(WardedMemoryLive, {
      auth: { preSharedKeys: ["secret-key-123"] },
    });
    try {
      const healthRes = await app.handler(new Request("http://warded.local/health"));
      expect(healthRes.status).toBe(200);

      const unauthRes = await app.handler(new Request("http://warded.local/stores"));
      expect(unauthRes.status).toBe(401);

      const wrongKeyRes = await app.handler(
        new Request("http://warded.local/stores", {
          headers: { authorization: "Bearer wrong" },
        }),
      );
      expect(wrongKeyRes.status).toBe(401);

      const okRes = await app.handler(
        new Request("http://warded.local/stores", {
          headers: { authorization: "Bearer secret-key-123" },
        }),
      );
      expect(okRes.status).toBe(200);
    } finally {
      await app.dispose();
    }
  });

  test("enforces OIDC discovery + remote JWKS JWT verification including issuer, audience, exp, and key rotation", async () => {
    const cryptoLayer = Signature.layerWebCrypto.pipe(Layer.provide(SecureRandom.layerWebCrypto));
    const ClaimsSchema = Schema.Struct({
      iss: Schema.String,
      aud: Schema.String,
      sub: Schema.String,
      exp: Schema.Number,
    });

    const issuer = "https://auth.example.test";
    const jwksUri = "https://auth.example.test/.well-known/jwks.json";
    const audience = "warded-api";
    const nowSec = Math.floor(Date.now() / 1000);

    const { key1, key2, validToken, wrongAudToken, wrongIssToken, expiredToken, rotatedToken } =
      await Effect.runPromise(
        Effect.gen(function* () {
          const key1 = yield* Jwk.generateKeyPair({ algorithm: "ES256", kid: "key-1" });
          const key2 = yield* Jwk.generateKeyPair({ algorithm: "ES256", kid: "key-2" });
          const priv1 = yield* Jwk.importPrivate(key1.privateKey, "ES256");
          const priv2 = yield* Jwk.importPrivate(key2.privateKey, "ES256");

          const sign = (
            claims: { iss: string; aud: string; sub: string; exp: number },
            k: typeof priv1,
          ) => Jwt.sign(ClaimsSchema, claims, k).pipe(Effect.map(Redacted.value));

          return {
            key1,
            key2,
            validToken: yield* sign(
              { iss: issuer, aud: audience, sub: "svc:billing", exp: nowSec + 300 },
              priv1,
            ),
            wrongAudToken: yield* sign(
              { iss: issuer, aud: "other-api", sub: "svc:billing", exp: nowSec + 300 },
              priv1,
            ),
            wrongIssToken: yield* sign(
              { iss: "https://evil.test", aud: audience, sub: "svc:billing", exp: nowSec + 300 },
              priv1,
            ),
            expiredToken: yield* sign(
              { iss: issuer, aud: audience, sub: "svc:billing", exp: nowSec - 60 },
              priv1,
            ),
            rotatedToken: yield* sign(
              { iss: issuer, aud: audience, sub: "svc:billing", exp: nowSec + 300 },
              priv2,
            ),
          };
        }).pipe(Effect.provide(cryptoLayer)),
      );

    // Simulated IdP serving OIDC discovery + rotatable JWKS
    let activeKeys = [key1.publicKey];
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

    const app = createWardedWebHandler(WardedMemoryLive, {
      auth: {
        oidc: {
          issuer,
          audience,
          cooldown: "0 millis",
          fetch: idpFetch,
        },
      },
    });

    try {
      const callStores = (token?: string) =>
        app.handler(
          new Request("http://warded.local/stores", {
            headers: token ? { authorization: `Bearer ${token}` } : {},
          }),
        );

      // Valid JWT succeeds via OIDC discovery + JWKS fetch
      expect((await callStores(validToken)).status).toBe(200);
      expect(jwksFetchCount).toBe(1);

      // Cached JWKS verifies second request without refetching
      expect((await callStores(validToken)).status).toBe(200);
      expect(jwksFetchCount).toBe(1);

      // Wrong audience, wrong issuer, expired, missing, and oversized tokens are rejected (401)
      expect((await callStores()).status).toBe(401);
      expect((await callStores(wrongAudToken)).status).toBe(401);
      expect((await callStores(wrongIssToken)).status).toBe(401);
      expect((await callStores(expiredToken)).status).toBe(401);
      expect((await callStores("x".repeat(20_000))).status).toBe(401);

      // Key rotation: publish key-2 in JWKS -> unknown kid triggers JWKS refresh and succeeds
      activeKeys = [key1.publicKey, key2.publicKey];
      expect((await callStores(rotatedToken)).status).toBe(200);
      expect(jwksFetchCount).toBe(2);
    } finally {
      await app.dispose();
    }
  });

  test("hardens HTTP boundaries: OIDC 503 outage, config validation, batch cap, and strict query parsing", async () => {
    // Reject empty pre-shared keys and insecure non-HTTPS OIDC issuer
    expect(() =>
      createWardedWebHandler(WardedMemoryLive, { auth: { preSharedKeys: ["  "] } }),
    ).toThrow();
    expect(() =>
      createWardedWebHandler(WardedMemoryLive, {
        auth: { oidc: { issuer: "http://insecure.test", audience: "warded" } },
      }),
    ).toThrow();

    // OIDC discovery outage returns 503 Service Unavailable (not misleading 401)
    const authErrors: string[] = [];
    const outageApp = createWardedWebHandler(WardedMemoryLive, {
      disableLogger: true,
      auth: {
        oidc: {
          issuer: "https://down.example.test",
          audience: "warded-api",
          fetch: (async () => new Response("down", { status: 502 })) as typeof fetch,
        },
        onAuthError: (ev) => authErrors.push(ev.kind),
      },
    });
    try {
      const b64url = (obj: unknown) =>
        Buffer.from(JSON.stringify(obj)).toString("base64url");
      const sampleJwt = `${b64url({ alg: "ES256", typ: "JWT", kid: "k-1" })}.${b64url({
        iss: "https://down.example.test",
        aud: "warded-api",
        exp: Math.floor(Date.now() / 1000) + 300,
      })}.AAAA`;
      const res = await outageApp.handler(
        new Request("http://warded.local/stores", {
          headers: { authorization: `Bearer ${sampleJwt}` },
        }),
      );
      expect(res.status).toBe(503);
      expect(authErrors).toContain("oidc_unavailable");
    } finally {
      await outageApp.dispose();
    }

    // Strict query pagination and batch check size cap (max 100)
    const app = createWardedWebHandler(WardedMemoryLive, { disableLogger: true });
    try {
      const badPageRes = await app.handler(new Request("http://warded.local/stores?page_size=abc"));
      expect(badPageRes.status).toBe(400);

      const badTokenRes = await app.handler(
        new Request("http://warded.local/stores?continuation_token=notanumber"),
      );
      expect(badTokenRes.status).toBe(400);

      const storeRes = await app.handler(
        new Request("http://warded.local/stores", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ name: "CapStore" }),
        }),
      );
      const { id: storeId } = (await storeRes.json()) as { id: string };
      const tooManyChecks = Array.from({ length: 101 }, (_, i) => ({
        correlation_id: `c${i}`,
        tuple_key: { user: "user:a", relation: "viewer", object: "doc:1" },
      }));
      const capRes = await app.handler(
        new Request(`http://warded.local/stores/${storeId}/batch-check`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ checks: tooManyChecks }),
        }),
      );
      expect(capRes.status).toBe(400);

      // Invalid CEL syntax in authorization model returns 400 (not 500)
      const badCelRes = await app.handler(
        new Request(`http://warded.local/stores/${storeId}/authorization-models`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            dsl: `model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define viewer: [user with bad]\ncondition bad(x: string) {\n  x == "broken\n}\n`,
          }),
        }),
      );
      expect(badCelRes.status).toBe(400);

      // Valid model + duplicate correlation_id rejected with 400; __proto__ handled cleanly
      const goodModelRes = await app.handler(
        new Request(`http://warded.local/stores/${storeId}/authorization-models`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            dsl: "model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define viewer: [user]\n",
          }),
        }),
      );
      expect(goodModelRes.status).toBe(200);

      const dupBatchRes = await app.handler(
        new Request(`http://warded.local/stores/${storeId}/batch-check`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            checks: [
              { correlation_id: "same", tuple_key: { user: "user:a", relation: "viewer", object: "doc:1" } },
              { correlation_id: "same", tuple_key: { user: "user:b", relation: "viewer", object: "doc:1" } },
            ],
          }),
        }),
      );
      expect(dupBatchRes.status).toBe(400);

      const protoBatchRes = await app.handler(
        new Request(`http://warded.local/stores/${storeId}/batch-check`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            checks: [
              { correlation_id: "__proto__", tuple_key: { user: "user:a", relation: "viewer", object: "doc:1" } },
            ],
          }),
        }),
      );
      expect(protoBatchRes.status).toBe(200);
      const protoJson = (await protoBatchRes.json()) as { result: Record<string, { allowed: boolean }> };
      expect(Object.hasOwn(protoJson.result, "__proto__")).toBe(true);
      expect(protoJson.result["__proto__"]?.allowed).toBe(false);

      // Malformed $expression parameter type returns HTTP 400 (never HTTP 500)
      const exprModelRes = await app.handler(
        new Request(`http://warded.local/stores/${storeId}/authorization-models`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            dsl: "model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define viewer: [user with $expression]\n",
          }),
        }),
      );
      expect(exprModelRes.status).toBe(200);
      const badInlineRes = await app.handler(
        new Request(`http://warded.local/stores/${storeId}/check`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            tuple_key: { user: "user:a", relation: "viewer", object: "doc:1" },
            contextual_tuples: {
              tuple_keys: [
                {
                  user: "user:a",
                  relation: "viewer",
                  object: "doc:1",
                  condition: {
                    name: "$expression",
                    context: { expression: "x == 'ok'", parameters: { x: "list<string" } },
                  },
                },
              ],
            },
          }),
        }),
      );
      expect(badInlineRes.status).toBe(400);
    } finally {
      await app.dispose();
    }
  });
});
