import * as Effect from "effect/Effect";
import * as Stream from "effect/Stream";
import { describe, expect, test } from "vitest";
import {
  composeModularDsl,
  evaluateConditionExpression,
  formatDsl,
  formatObjectRef,
  fromOpenFgaJson,
  ModelValidationError,
  parseDsl,
  toOpenFgaExpandTree,
  toOpenFgaJson,
  TupleConflictError,
  validateModel,
  Warded,
  WardedMemoryLive,
  WardedValidationError,
} from "../src/index.ts";

const ABAC_MODEL = `
model
  schema 1.1

type user

type folder
  relations
    define viewer: [user, user with non_expired_grant]

type document
  relations
    define parent: [folder]
    define blocked: [user]
    define viewer: ([user, user with non_expired_grant] or viewer from parent) but not blocked

condition non_expired_grant(current_time: timestamp, grant_time: timestamp, grant_duration: duration) {
  current_time < grant_time + grant_duration
}
`;

describe("Full OpenFGA 1.1 API surface", () => {
  test("DSL <-> AuthModel <-> OpenFGA JSON round-trips preserve types, rewrites, restrictions, and conditions", () => {
    const parsed = parseDsl(ABAC_MODEL);
    expect(validateModel(parsed)).toEqual([]);

    const dsl = formatDsl(parsed);
    const reparsed = parseDsl(dsl);
    expect(reparsed).toEqual(parsed);

    const json = toOpenFgaJson(parsed);
    expect(json.schema_version).toBe("1.1");
    expect(json.conditions?.non_expired_grant?.parameters?.current_time?.type_name).toBe(
      "TYPE_NAME_TIMESTAMP",
    );
    const fromJson = fromOpenFgaJson(json);
    expect(fromJson).toEqual(parsed);
  });

  test("validateModel rejects broken types, undefined relations, non-direct tuplesets, and undefined conditions", () => {
    const broken = parseDsl(`
model
  schema 1.1
type document
  relations
    define parent: [folder] or viewer
    define viewer: [user with missing_cond] or viewer from parent or ghost
`);
    const issues = validateModel(broken);
    expect(issues.length).toBeGreaterThanOrEqual(4);
    expect(issues.some((i) => i.includes("ghost"))).toBe(true);
    expect(issues.some((i) => i.includes("directly assignable"))).toBe(true);
    expect(issues.some((i) => i.includes("missing_cond"))).toBe(true);
    expect(issues.some((i) => i.includes("folder"))).toBe(true);
  });

  test("supports versioned models, strict write validation, conflict modes, pagination, changelog, batchCheck, expand, and assertions", async () => {
    const program = Effect.gen(function* () {
      const warded = yield* Warded;

      // Invalid model rejected with ModelValidationError
      const badModelErr = yield* Effect.flip(
        warded.writeAuthorizationModel(
          "acme",
          `model\n  schema 1.1\ntype doc\n  relations\n    define viewer: [missing_type]`,
        ),
      );
      expect(badModelErr).toBeInstanceOf(ModelValidationError);

      // Write two immutable model versions
      const m1 = yield* warded.writeAuthorizationModel("acme", ABAC_MODEL);
      const m2 = yield* warded.writeAuthorizationModel("acme", ABAC_MODEL);
      expect(m2.id).not.toBe(m1.id);

      const modelsPage = yield* warded.readAuthorizationModels("acme", { pageSize: 1 });
      expect(modelsPage.models).toHaveLength(1);
      expect(modelsPage.models[0]!.id).toBe(m2.id);
      expect(modelsPage.continuationToken).toBeDefined();

      const modelsPage2 = yield* warded.readAuthorizationModels("acme", {
        pageSize: 1,
        continuationToken: modelsPage.continuationToken!,
      });
      expect(modelsPage2.models).toHaveLength(1);
      expect(modelsPage2.models[0]!.id).toBe(m1.id);

      // Strict write validation rejects invalid tuple types/conditions
      const badWriteErr = yield* Effect.flip(
        warded.write({
          tenantId: "acme",
          writes: [{ user: "folder:f1", relation: "viewer", object: "document:1" }],
        }),
      );
      expect(badWriteErr).toBeInstanceOf(WardedValidationError);

      // Write valid direct + conditional + TTU tuples
      const w1 = yield* warded.write({
        tenantId: "acme",
        writes: [
          { user: "folder:root", relation: "parent", object: "document:1" },
          { user: "user:alice", relation: "viewer", object: "folder:root" },
          {
            user: "user:bob",
            relation: "viewer",
            object: "document:1",
            condition: {
              name: "non_expired_grant",
              context: {
                grant_time: "2026-01-01T00:00:00Z",
                grant_duration: "2h",
              },
            },
          },
          { user: "user:carol", relation: "viewer", object: "document:2" },
        ],
        onDuplicate: "error",
      });
      expect(w1.consistencyToken).toBe(1);

      // Duplicate write with onDuplicate="error" fails atomically with TupleConflictError
      const dupErr = yield* Effect.flip(
        warded.write({
          tenantId: "acme",
          writes: [
            { user: "user:dave", relation: "viewer", object: "document:2" },
            { user: "user:carol", relation: "viewer", object: "document:2" },
          ],
          onDuplicate: "error",
        }),
      );
      expect(dupErr).toBeInstanceOf(TupleConflictError);
      if (dupErr instanceof TupleConflictError) {
        expect(dupErr.kind).toBe("duplicate");
      }

      // Missing delete with onMissing="error" fails with TupleConflictError
      const missErr = yield* Effect.flip(
        warded.write({
          tenantId: "acme",
          deletes: [{ user: "user:nobody", relation: "viewer", object: "document:2" }],
          onMissing: "error",
        }),
      );
      expect(missErr).toBeInstanceOf(TupleConflictError);
      if (missErr instanceof TupleConflictError) {
        expect(missErr.kind).toBe("missing");
      }

      // Paginated Read + filter
      const r1 = yield* warded.read({
        tenantId: "acme",
        objectType: "document",
        pageSize: 2,
      });
      expect(r1.tuples).toHaveLength(2);
      expect(r1.continuationToken).toBeDefined();
      const r2 = yield* warded.read({
        tenantId: "acme",
        objectType: "document",
        pageSize: 2,
        continuationToken: r1.continuationToken!,
      });
      expect(r2.tuples).toHaveLength(1);
      expect(r2.continuationToken).toBeUndefined();

      // Conditional Check (no stale caching across differing runtime contexts!)
      const bobActive = yield* warded.check({
        tenantId: "acme",
        user: "user:bob",
        relation: "viewer",
        object: "document:1",
        context: { current_time: "2026-01-01T01:00:00Z" },
      });
      expect(bobActive.allowed).toBe(true);
      expect(bobActive.cached).toBe(false);

      const bobExpired = yield* warded.check({
        tenantId: "acme",
        user: "user:bob",
        relation: "viewer",
        object: "document:1",
        context: { current_time: "2026-01-01T03:00:00Z" },
      });
      expect(bobExpired.allowed).toBe(false);
      expect(bobExpired.cached).toBe(false);

      // BatchCheck shares snapshot and isolates per-item errors
      const batch = yield* warded.batchCheck({
        tenantId: "acme",
        checks: [
          {
            correlationId: "alice-ttu",
            user: "user:alice",
            relation: "viewer",
            object: "document:1",
          },
          {
            correlationId: "bob-missing-ctx",
            user: "user:bob",
            relation: "viewer",
            object: "document:1",
          },
          {
            correlationId: "bob-valid-ctx",
            user: "user:bob",
            relation: "viewer",
            object: "document:1",
            context: { current_time: "2026-01-01T00:30:00Z" },
          },
        ],
      });
      expect(batch.results["alice-ttu"]).toEqual({ allowed: true, outcome: "allowed" });
      expect(batch.results["bob-valid-ctx"]).toEqual({ allowed: true, outcome: "allowed" });
      expect("error" in batch.results["bob-missing-ctx"]!).toBe(true);

      // Expand returns structured rewrite tree with direct users and TTU targets
      const expanded = yield* warded.expand({
        tenantId: "acme",
        object: "document:1",
        relation: "viewer",
      });
      expect(expanded.tree.kind).toBe("difference");
      if (expanded.tree.kind === "difference" && expanded.tree.base.kind === "union") {
        expect(expanded.tree.base.lhs.kind).toBe("leaf");
        expect(expanded.tree.base.rhs.kind).toBe("ttu");
        if (expanded.tree.base.rhs.kind === "ttu") {
          expect(expanded.tree.base.rhs.targets.map(formatObjectRef)).toEqual(["folder:root"]);
        }
      }

      // Delete a tuple and verify ReadChanges audit log
      yield* warded.write({
        tenantId: "acme",
        deletes: [{ user: "user:carol", relation: "viewer", object: "document:2" }],
      });
      const changes = yield* warded.readChanges({ tenantId: "acme", type: "document" });
      expect(changes.changes.map((c) => c.operation)).toEqual([
        "TUPLE_OPERATION_WRITE",
        "TUPLE_OPERATION_WRITE",
        "TUPLE_OPERATION_WRITE",
        "TUPLE_OPERATION_DELETE",
      ]);

      // Write, read, and execute Assertions
      yield* warded.writeAssertions({
        tenantId: "acme",
        modelId: m2.id,
        assertions: [
          {
            user: "user:alice",
            relation: "viewer",
            object: "document:1",
            expectation: true,
          },
          {
            user: "user:bob",
            relation: "viewer",
            object: "document:1",
            context: { current_time: "2026-01-01T00:30:00Z" },
            expectation: true,
          },
          {
            user: "user:carol",
            relation: "viewer",
            object: "document:2",
            expectation: false,
          },
        ],
      });
      const readBack = yield* warded.readAssertions({ tenantId: "acme", modelId: m2.id });
      expect(readBack.assertions).toHaveLength(3);

      const assertionRun = yield* warded.runAssertions({ tenantId: "acme", modelId: m2.id });
      expect(assertionRun.passed).toBe(true);
      expect(assertionRun.results.every((r) => r.passed)).toBe(true);

      // Streamed ListObjects matches ListObjects
      const streamed = yield* Stream.runCollect(
        warded.streamListObjects({
          tenantId: "acme",
          user: "user:alice",
          type: "document",
          relation: "viewer",
        }),
      );
      expect([...streamed].map(formatObjectRef)).toEqual(["document:1"]);

      // OpenFGA Expand wire JSON conversion
      const expandJson = toOpenFgaExpandTree(
        { typeName: "document", id: "1" },
        "viewer",
        expanded.tree,
      );
      expect(expandJson.root.name).toBe("document:1#viewer");
      expect(expandJson.root.difference).toBeDefined();

      // Consistency preference HIGHER_CONSISTENCY bypasses cache
      const cachedHit1 = yield* warded.check({
        tenantId: "acme",
        user: "user:alice",
        relation: "viewer",
        object: "document:1",
      });
      expect(cachedHit1.allowed).toBe(true);
      const cachedHit2 = yield* warded.check({
        tenantId: "acme",
        user: "user:alice",
        relation: "viewer",
        object: "document:1",
        consistency: "MINIMIZE_LATENCY",
      });
      expect(cachedHit2.cached).toBe(true);
      const freshRead = yield* warded.check({
        tenantId: "acme",
        user: "user:alice",
        relation: "viewer",
        object: "document:1",
        consistency: "HIGHER_CONSISTENCY",
      });
      expect(freshRead.cached).toBe(false);
    }).pipe(Effect.provide(WardedMemoryLive));

    await Effect.runPromise(program);
  });

  test("supports StoreRegistry lifecycle with complete store purge isolation (Lean O15)", async () => {
    const program = Effect.gen(function* () {
      const warded = yield* Warded;

      const s1 = yield* warded.createStore("Alpha");
      const s2 = yield* warded.createStore("Beta");
      expect((yield* warded.getStore(s1.id))?.name).toBe("Alpha");

      const listed = yield* warded.listStores({ pageSize: 1 });
      expect(listed.stores).toHaveLength(1);
      expect(listed.continuationToken).toBeDefined();

      const filtered = yield* warded.listStores({ name: "Beta" });
      expect(filtered.stores.map((s) => s.id)).toEqual([s2.id]);

      yield* warded.setModel(s1.id, ABAC_MODEL);
      yield* warded.setModel(s2.id, ABAC_MODEL);
      yield* warded.write({
        tenantId: s1.id,
        writes: [{ user: "user:alice", relation: "viewer", object: "document:1" }],
      });
      yield* warded.write({
        tenantId: s2.id,
        writes: [{ user: "user:bob", relation: "viewer", object: "document:1" }],
      });

      // Deleting s1 purges s1 completely while leaving s2 untouched
      expect(yield* warded.deleteStore(s1.id)).toBe(true);
      expect(yield* warded.getStore(s1.id)).toBeUndefined();
      expect(yield* warded.getModel(s1.id)).toBeUndefined();

      const s2Check = yield* warded.check({
        tenantId: s2.id,
        user: "user:bob",
        relation: "viewer",
        object: "document:1",
      });
      expect(s2Check.allowed).toBe(true);
    }).pipe(Effect.provide(WardedMemoryLive));

    await Effect.runPromise(program);
  });

  test("supports OpenFGA 1.2 modular DSL composition and CEL has()/map()/timestamp/sandbox limits", () => {
    const coreModule = `
model
  schema 1.2
module core

type user
type organization
  relations
    define admin: [user]
`;
    const docsModule = `
module docs

extend type organization
  relations
    define doc_creator: [user] or admin

type document
  relations
    define org: [organization]
    define viewer: [user] or doc_creator from org
`;
    const composed = composeModularDsl([coreModule, docsModule]);
    expect(validateModel(composed)).toEqual([]);
    const orgType = composed.types.find((t) => t.name === "organization");
    expect(orgType?.relations.map((r) => r.name)).toEqual(["admin", "doc_creator"]);

    // CEL has(), map(), and timestamp accessor methods
    const hasRes = evaluateConditionExpression(
      {
        name: "has_check",
        parameters: { req: { typeName: "map" } },
        expression: 'has(req.env) && req.env == "prod" && !has(req.missing)',
      },
      { req: { env: "prod" } },
    );
    expect(hasRes).toEqual({ outcome: "satisfied" });

    const mapRes = evaluateConditionExpression(
      {
        name: "map_macro",
        parameters: { nums: { typeName: "list", genericTypes: [{ typeName: "int" }] } },
        expression: "nums.map(n, n * 2).exists(x, x == 10)",
      },
      { nums: [1, 5, 7] },
    );
    expect(mapRes).toEqual({ outcome: "satisfied" });

    const tsRes = evaluateConditionExpression(
      {
        name: "business_hours",
        parameters: { ts: { typeName: "timestamp" } },
        expression: "ts.getFullYear() == 2026 && ts.getHours() >= 9 && ts.getHours() < 17",
      },
      { ts: "2026-05-15T14:30:00Z" },
    );
    expect(tsRes).toEqual({ outcome: "satisfied" });

    // Adversarial deeply nested expression hits sandbox depth limit cleanly
    const deepExpr = "(".repeat(80) + "true" + ")".repeat(80);
    const deepRes = evaluateConditionExpression(
      { name: "deep", parameters: {}, expression: deepExpr },
      {},
    );
    expect(deepRes.outcome).toBe("error");
  });
});
