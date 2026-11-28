import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import { describe, expect, test } from "vitest";
import { Warded } from "warded";
import { runCli, runFgaTestFile, startWardedNodeServer } from "../src/index.ts";

describe("@warded/cli", () => {
  test("validates, transforms (DSL <-> JSON), and runs .fga.yaml test suites", async () => {
    const dir = mkdtempSync(join(tmpdir(), "warded-cli-"));
    try {
      const modCore = join(dir, "core.fga");
      const modDocs = join(dir, "docs.fga");
      const jsonOut = join(dir, "model.json");
      const suitePath = join(dir, "suite.fga.yaml");

      writeFileSync(
        modCore,
        `model\n  schema 1.2\nmodule core\ntype user\ntype organization\n  relations\n    define admin: [user]\n`,
      );
      writeFileSync(
        modDocs,
        `module docs\nextend type organization\n  relations\n    define editor: [user] or admin\ntype document\n  relations\n    define org: [organization]\n    define viewer: [user, user with is_active] or editor from org\ncondition is_active(active: bool) {\n  active == true\n}\n`,
      );

      // 1. Validate modular .fga files via CLI
      const out1: string[] = [];
      const err1: string[] = [];
      const code1 = await runCli(["model", "validate", modCore, modDocs], {
        stdout: (s) => out1.push(s),
        stderr: (s) => err1.push(s),
      });
      expect(code1).toBe(0);
      expect(err1).toEqual([]);
      expect(out1[0]).toContain("valid authorization model");

      // 2. Transform modular DSL -> OpenFGA JSON -> DSL (and verify omitting --to defaults to JSON)
      const outJson: string[] = [];
      const codeJson = await runCli(["model", "transform", modCore, modDocs, "--to", "json"], {
        stdout: (s) => outJson.push(s),
        stderr: () => {},
      });
      expect(codeJson).toBe(0);
      writeFileSync(jsonOut, outJson.join("\n"));

      const outDefaultJson: string[] = [];
      const codeDefaultJson = await runCli(["model", "transform", modCore], {
        stdout: (s) => outDefaultJson.push(s),
        stderr: () => {},
      });
      expect(codeDefaultJson).toBe(0);
      expect(JSON.parse(outDefaultJson.join("\n"))).toHaveProperty("schema_version");

      const outDsl: string[] = [];
      const codeDsl = await runCli(["model", "transform", jsonOut, "--to", "dsl"], {
        stdout: (s) => outDsl.push(s),
        stderr: () => {},
      });
      expect(codeDsl).toBe(0);
      expect(outDsl.join("\n")).toContain("define viewer:");

      // 3. Execute .fga.yaml test suite with Check, ListObjects, ListUsers, and ABAC conditions
      writeFileSync(
        suitePath,
        `
name: cli_abac_test
model: |
  model
    schema 1.1
  type user
  type document
    relations
      define viewer: [user, user with not_expired]
  condition not_expired(now: timestamp, expires_at: timestamp) {
    now < expires_at
  }
tuples:
  - user: user:alice
    relation: viewer
    object: document:1
  - user: user:bob
    relation: viewer
    object: document:2
    condition:
      name: not_expired
      context:
        expires_at: "2026-12-31T00:00:00Z"
tests:
  - name: direct_and_conditional_access
    check:
      - user: user:alice
        object: document:1
        assertions:
          viewer: true
      - user: user:bob
        object: document:2
        context:
          now: "2026-06-01T00:00:00Z"
        assertions:
          viewer: true
      - user: user:bob
        object: document:2
        context:
          now: "2027-06-01T00:00:00Z"
        assertions:
          viewer: false
    list_objects:
      - user: user:bob
        type: document
        context:
          now: "2026-06-01T00:00:00Z"
        assertions:
          viewer:
            - document:2
    list_users:
      - object: document:1
        user_filter:
          - type: user
        assertions:
          viewer:
            - user:alice
`,
      );

      const summary = runFgaTestFile(suitePath);
      expect(summary.failed).toBe(0);
      expect(summary.passed).toBe(5);

      const testOut: string[] = [];
      const testCode = await runCli(["model", "test", suitePath], {
        stdout: (s) => testOut.push(s),
        stderr: () => {},
      });
      expect(testCode).toBe(0);
      expect(testOut[0]).toContain("5 passed, 0 failed");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("boots a real Node HTTP server with bearer auth and handles end-to-end OpenFGA requests", async () => {
    const server = await startWardedNodeServer({
      port: 0,
      webOptions: { auth: { preSharedKeys: ["cli-token"] } },
    });
    try {
      const authHeaders = {
        authorization: "Bearer cli-token",
        "content-type": "application/json",
      };

      const healthRes = await fetch(`${server.url}/health`);
      expect(healthRes.status).toBe(200);
      expect(await healthRes.json()).toEqual({ status: "ok", engine: "warded" });

      const unauthStoreRes = await fetch(`${server.url}/stores`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ name: "Blocked" }),
      });
      expect(unauthStoreRes.status).toBe(401);

      const storeRes = await fetch(`${server.url}/stores`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ name: "LiveStore" }),
      });
      expect(storeRes.status).toBe(201);
      const store = (await storeRes.json()) as { id: string };

      const modelRes = await fetch(`${server.url}/stores/${store.id}/authorization-models`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          dsl: "model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define viewer: [user]\n",
        }),
      });
      expect(modelRes.status).toBe(200);

      const writeRes = await fetch(`${server.url}/stores/${store.id}/write`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          writes: {
            tuple_keys: [{ user: "user:alice", relation: "viewer", object: "doc:1" }],
          },
        }),
      });
      expect(writeRes.status).toBe(200);

      const checkRes = await fetch(`${server.url}/stores/${store.id}/check`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          tuple_key: { user: "user:alice", relation: "viewer", object: "doc:1" },
        }),
      });
      expect(checkRes.status).toBe(200);
      const verdict = (await checkRes.json()) as { allowed: boolean };
      expect(verdict.allowed).toBe(true);

      // Streamed NDJSON endpoint pipes incrementally through Node HTTP server
      const streamRes = await fetch(`${server.url}/stores/${store.id}/streamed-list-objects`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ user: "user:alice", relation: "viewer", type: "doc" }),
      });
      expect(streamRes.status).toBe(200);
      const ndjson = (await streamRes.text()).trim();
      expect(JSON.parse(ndjson)).toEqual({ result: { object: "doc:1" } });

      // Oversized body (both Content-Length and chunked transfer) returns 413 Payload Too Large
      const smallServer = await startWardedNodeServer({
        port: 0,
        maxBodyBytes: 32,
        webOptions: { disableLogger: true },
      });
      try {
        const bigRes = await fetch(`${smallServer.url}/stores`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ name: "x".repeat(200) }),
        });
        expect(bigRes.status).toBe(413);

        const chunkedBody = new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode(`{"name":"${"a".repeat(20)}`));
            controller.enqueue(new TextEncoder().encode(`${"b".repeat(100)}"}`));
            controller.close();
          },
        });
        const chunkedRes = await fetch(`${smallServer.url}/stores`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: chunkedBody,
          duplex: "half",
        });
        expect(chunkedRes.status).toBe(413);
      } finally {
        await smallServer.close();
      }

      // IPv6 loopback listener formats bracketed URL and serves requests cleanly
      const ipv6Server = await startWardedNodeServer({
        host: "::1",
        port: 0,
        webOptions: { disableLogger: true },
      });
      try {
        expect(ipv6Server.url).toMatch(/^http:\/\/\[::1\]:\d+$/);
        const v6Health = await fetch(`${ipv6Server.url}/health`);
        expect(v6Health.status).toBe(200);
        expect(await v6Health.json()).toEqual({ status: "ok", engine: "warded" });
      } finally {
        await ipv6Server.close();
      }

      // Throwing (sync or async) onServerError observer does not bypass Warded's JSON 500 fallback
      let observerCalled = false;
      const errServer = await startWardedNodeServer({
        port: 0,
        wardedLayer: Layer.effect(Warded, Effect.fail(new Error("simulated runtime outage"))),
        webOptions: { disableLogger: true },
        onServerError: () => {
          observerCalled = true;
          throw new Error("observer exploded");
        },
      });
      try {
        const res = await fetch(`${errServer.url}/stores`);
        expect(observerCalled).toBe(true);
        expect(res.status).toBe(500);
        expect(res.headers.get("content-type")).toContain("application/json");
        expect(await res.json()).toEqual({ code: 5000, message: "Internal server error" });
      } finally {
        await errServer.close();
      }

      let asyncObserverCalled = false;
      const unhandledRejections: unknown[] = [];
      const onUnhandled = (reason: unknown) => {
        unhandledRejections.push(reason);
      };
      process.on("unhandledRejection", onUnhandled);
      const asyncErrServer = await startWardedNodeServer({
        port: 0,
        wardedLayer: Layer.effect(Warded, Effect.fail(new Error("simulated runtime outage"))),
        webOptions: { disableLogger: true },
        onServerError: async () => {
          asyncObserverCalled = true;
          throw new Error("async observer exploded");
        },
      });
      try {
        const res = await fetch(`${asyncErrServer.url}/stores`);
        await new Promise((r) => setTimeout(r, 20));
        expect(asyncObserverCalled).toBe(true);
        expect(unhandledRejections).toEqual([]);
        expect(res.status).toBe(500);
        expect(res.headers.get("content-type")).toContain("application/json");
        expect(await res.json()).toEqual({ code: 5000, message: "Internal server error" });
      } finally {
        process.off("unhandledRejection", onUnhandled);
        await asyncErrServer.close();
      }
    } finally {
      await server.close();
    }
  });

  test("rejects malformed serve flags instead of starting unauthenticated", async () => {
    const runErr = async (argv: readonly string[]) => {
      const stderr: string[] = [];
      const code = await runCli(argv, { stdout: () => {}, stderr: (s) => stderr.push(s) });
      return { code, stderr: stderr.join("\n") };
    };

    expect((await runErr(["serve", "--api-key", "--port", "8080"])).code).toBe(1);
    expect((await runErr(["serve", "--oidc-audience", "warded"])).code).toBe(1);
    expect((await runErr(["serve", "--oidc-issuer", "https://auth.example.test"])).code).toBe(1);
    expect((await runErr(["serve", "--port", "not-a-port"])).code).toBe(1);
    expect((await runErr(["model", "test", "/nonexistent/suite.fga.yaml"])).code).toBe(1);
  });
});
