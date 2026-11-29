import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, test } from "vitest";
import { runCli, runFgaTestFile, startWardedNodeServer } from "../src/cli/index.ts";

describe("warded/cli (zero-Effect CLI & Node HTTP server)", () => {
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

      const out1: string[] = [];
      const err1: string[] = [];
      const code1 = await runCli(["model", "validate", modCore, modDocs], {
        stdout: (s) => out1.push(s),
        stderr: (s) => err1.push(s),
      });
      expect(code1).toBe(0);
      expect(err1).toEqual([]);
      expect(out1[0]).toContain("valid authorization model");

      const outJson: string[] = [];
      const codeJson = await runCli(["model", "transform", modCore, modDocs, "--to", "json"], {
        stdout: (s) => outJson.push(s),
        stderr: () => {},
      });
      expect(codeJson).toBe(0);
      writeFileSync(jsonOut, outJson.join("\n"));

      const outDefaultJson: string[] = [];
      expect(
        await runCli(["model", "transform", modCore], {
          stdout: (s) => outDefaultJson.push(s),
          stderr: () => {},
        }),
      ).toBe(0);
      expect(JSON.parse(outDefaultJson.join("\n"))).toHaveProperty("schema_version");

      const outDsl: string[] = [];
      expect(
        await runCli(["model", "transform", jsonOut, "--to", "dsl"], {
          stdout: (s) => outDsl.push(s),
          stderr: () => {},
        }),
      ).toBe(0);
      expect(outDsl.join("\n")).toContain("define viewer:");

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

  test("boots Node HTTP server with bearer auth, NDJSON streaming, 413 payload caps, IPv6, and R6 onServerError stderr fallback", async () => {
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

      expect(
        (
          await fetch(`${server.url}/stores`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ name: "Blocked" }),
          })
        ).status,
      ).toBe(401);

      const storeRes = await fetch(`${server.url}/stores`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ name: "LiveStore" }),
      });
      expect(storeRes.status).toBe(201);
      const store = (await storeRes.json()) as { id: string };

      expect(
        (
          await fetch(`${server.url}/stores/${store.id}/authorization-models`, {
            method: "POST",
            headers: authHeaders,
            body: JSON.stringify({
              dsl: "model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define viewer: [user]\n",
            }),
          })
        ).status,
      ).toBe(200);

      expect(
        (
          await fetch(`${server.url}/stores/${store.id}/write`, {
            method: "POST",
            headers: authHeaders,
            body: JSON.stringify({
              writes: {
                tuple_keys: [{ user: "user:alice", relation: "viewer", object: "doc:1" }],
              },
            }),
          })
        ).status,
      ).toBe(200);

      const checkRes = await fetch(`${server.url}/stores/${store.id}/check`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          tuple_key: { user: "user:alice", relation: "viewer", object: "doc:1" },
        }),
      });
      expect(((await checkRes.json()) as { allowed: boolean }).allowed).toBe(true);

      const streamRes = await fetch(`${server.url}/stores/${store.id}/streamed-list-objects`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ user: "user:alice", relation: "viewer", type: "doc" }),
      });
      expect(streamRes.status).toBe(200);
      expect(JSON.parse((await streamRes.text()).trim())).toEqual({
        result: { object: "doc:1" },
      });

      // Oversized Content-Length and chunked transfer return 413
      const smallServer = await startWardedNodeServer({ port: 0, maxBodyBytes: 32 });
      try {
        expect(
          (
            await fetch(`${smallServer.url}/stores`, {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({ name: "x".repeat(200) }),
            })
          ).status,
        ).toBe(413);

        const chunkedBody = new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode(`{"name":"${"a".repeat(20)}`));
            controller.enqueue(new TextEncoder().encode(`${"b".repeat(100)}"}`));
            controller.close();
          },
        });
        expect(
          (
            await fetch(`${smallServer.url}/stores`, {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: chunkedBody,
              duplex: "half",
            } as RequestInit)
          ).status,
        ).toBe(413);
      } finally {
        await smallServer.close();
      }

      // IPv6 loopback listener formats bracketed URL
      const ipv6Server = await startWardedNodeServer({ host: "::1", port: 0 });
      try {
        expect(ipv6Server.url).toMatch(/^http:\/\/\[::1\]:\d+$/);
        expect((await fetch(`${ipv6Server.url}/health`)).status).toBe(200);
      } finally {
        await ipv6Server.close();
      }

      // Round 6 regression: sync and async throwing onServerError still returns JSON 500 AND writes fallback stderr with BOTH error messages
      const syncFallbackLines: string[] = [];
      const errServer = await startWardedNodeServer({
        port: 0,
        webApp: {
          handler: async () => {
            throw new Error("simulated runtime outage");
          },
          dispose: async () => {},
        },
        onServerError: () => {
          throw new Error("sync observer exploded");
        },
        fallbackStderr: (line) => syncFallbackLines.push(line),
      });
      try {
        const res = await fetch(`${errServer.url}/stores`);
        expect(res.status).toBe(500);
        expect(await res.json()).toEqual({ code: 5000, message: "Internal server error" });
        expect(syncFallbackLines.join("")).toContain("sync observer exploded");
        expect(syncFallbackLines.join("")).toContain("simulated runtime outage");
      } finally {
        await errServer.close();
      }

      const asyncFallbackLines: string[] = [];
      const unhandledRejections: unknown[] = [];
      const onUnhandled = (reason: unknown) => unhandledRejections.push(reason);
      process.on("unhandledRejection", onUnhandled);
      const asyncErrServer = await startWardedNodeServer({
        port: 0,
        webApp: {
          handler: async () => {
            throw new Error("simulated async outage");
          },
          dispose: async () => {},
        },
        onServerError: async () => {
          throw new Error("async observer exploded");
        },
        fallbackStderr: (line) => asyncFallbackLines.push(line),
      });
      try {
        const res = await fetch(`${asyncErrServer.url}/stores`);
        await new Promise((r) => setTimeout(r, 20));
        expect(res.status).toBe(500);
        expect(await res.json()).toEqual({ code: 5000, message: "Internal server error" });
        expect(unhandledRejections).toEqual([]);
        expect(asyncFallbackLines.join("")).toContain("async observer exploded");
        expect(asyncFallbackLines.join("")).toContain("simulated async outage");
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
