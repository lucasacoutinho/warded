import { describe, expect, test } from "vitest";
import {
  Dsl,
  Eval,
  ModelValidationError,
  Tuple,
  TupleConflictError,
  Warded,
  WardedValidationError,
} from "../src/index.ts";
import { evaluateConditionExpression } from "../src/cel.ts";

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

describe("Full OpenFGA 1.1 API surface (zero-Effect Promise engine)", () => {
  test("DSL <-> AuthModel <-> OpenFGA JSON round-trips preserve types, rewrites, restrictions, and conditions", () => {
    const parsed = Dsl.parse(ABAC_MODEL);
    expect(Dsl.validate(parsed)).toEqual([]);

    const dsl = Dsl.format(parsed);
    const reparsed = Dsl.parse(dsl);
    expect(reparsed).toEqual(parsed);

    const json = Dsl.toOpenFgaJson(parsed);
    expect(json.schema_version).toBe("1.1");
    expect(json.conditions?.non_expired_grant?.parameters?.current_time?.type_name).toBe(
      "TYPE_NAME_TIMESTAMP",
    );
    const fromJson = Dsl.fromOpenFgaJson(json);
    expect(fromJson).toEqual(parsed);
  });

  test("Dsl.validate rejects broken types, undefined relations, non-direct tuplesets, and undefined conditions", () => {
    const broken = Dsl.parse(`
model
  schema 1.1
type document
  relations
    define parent: [folder] or viewer
    define viewer: [user with missing_cond] or viewer from parent or ghost
`);
    const issues = Dsl.validate(broken);
    expect(issues.length).toBeGreaterThanOrEqual(4);
    expect(issues.some((i) => i.includes("ghost"))).toBe(true);
    expect(issues.some((i) => i.includes("directly assignable"))).toBe(true);
    expect(issues.some((i) => i.includes("missing_cond"))).toBe(true);
    expect(issues.some((i) => i.includes("folder"))).toBe(true);
  });

  test("supports versioned models, strict write validation, conflict modes, pagination, changelog, batchCheck, expand, assertions, and streaming", async () => {
    const warded = Warded.createEngine();

    await expect(
      warded.writeAuthorizationModel(
        "acme",
        `model\n  schema 1.1\ntype doc\n  relations\n    define viewer: [missing_type]`,
      ),
    ).rejects.toBeInstanceOf(ModelValidationError);

    const m1 = await warded.writeAuthorizationModel("acme", ABAC_MODEL);
    const m2 = await warded.writeAuthorizationModel("acme", ABAC_MODEL);
    expect(m2.id).not.toBe(m1.id);

    const modelsPage = await warded.readAuthorizationModels("acme", { pageSize: 1 });
    expect(modelsPage.models).toHaveLength(1);
    expect(modelsPage.models[0]!.id).toBe(m2.id);
    expect(modelsPage.continuationToken).toBeDefined();

    const modelsPage2 = await warded.readAuthorizationModels("acme", {
      pageSize: 1,
      continuationToken: modelsPage.continuationToken!,
    });
    expect(modelsPage2.models).toHaveLength(1);
    expect(modelsPage2.models[0]!.id).toBe(m1.id);

    await expect(
      warded.write({
        tenantId: "acme",
        writes: [{ user: "folder:f1", relation: "viewer", object: "document:1" }],
      }),
    ).rejects.toBeInstanceOf(WardedValidationError);

    const w1 = await warded.write({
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

    await expect(
      warded.write({
        tenantId: "acme",
        writes: [
          { user: "user:dave", relation: "viewer", object: "document:2" },
          { user: "user:carol", relation: "viewer", object: "document:2" },
        ],
        onDuplicate: "error",
      }),
    ).rejects.toMatchObject({ _tag: "TupleConflictError", kind: "duplicate" });

    await expect(
      warded.write({
        tenantId: "acme",
        deletes: [{ user: "user:nobody", relation: "viewer", object: "document:2" }],
        onMissing: "error",
      }),
    ).rejects.toBeInstanceOf(TupleConflictError);

    const r1 = await warded.read({
      tenantId: "acme",
      objectType: "document",
      pageSize: 2,
    });
    expect(r1.tuples).toHaveLength(2);
    expect(r1.continuationToken).toBeDefined();
    const r2 = await warded.read({
      tenantId: "acme",
      objectType: "document",
      pageSize: 2,
      continuationToken: r1.continuationToken!,
    });
    expect(r2.tuples).toHaveLength(1);
    expect(r2.continuationToken).toBeUndefined();

    const bobActive = await warded.check({
      tenantId: "acme",
      user: "user:bob",
      relation: "viewer",
      object: "document:1",
      context: { current_time: "2026-01-01T01:00:00Z" },
    });
    expect(bobActive.allowed).toBe(true);
    expect(bobActive.cached).toBe(false);

    const bobExpired = await warded.check({
      tenantId: "acme",
      user: "user:bob",
      relation: "viewer",
      object: "document:1",
      context: { current_time: "2026-01-01T03:00:00Z" },
    });
    expect(bobExpired.allowed).toBe(false);

    const batch = await warded.batchCheck({
      tenantId: "acme",
      checks: [
        { correlationId: "alice-ttu", user: "user:alice", relation: "viewer", object: "document:1" },
        { correlationId: "bob-missing-ctx", user: "user:bob", relation: "viewer", object: "document:1" },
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

    const expanded = await warded.expand({
      tenantId: "acme",
      object: "document:1",
      relation: "viewer",
    });
    expect(expanded.tree.kind).toBe("difference");
    const expandJson = Eval.toOpenFgaExpandTree(
      { typeName: "document", id: "1" },
      "viewer",
      expanded.tree,
    );
    expect(expandJson.root.name).toBe("document:1#viewer");

    await warded.write({
      tenantId: "acme",
      deletes: [{ user: "user:carol", relation: "viewer", object: "document:2" }],
    });
    const changes = await warded.readChanges({ tenantId: "acme", type: "document" });
    expect(changes.changes.map((c) => c.operation)).toEqual([
      "TUPLE_OPERATION_WRITE",
      "TUPLE_OPERATION_WRITE",
      "TUPLE_OPERATION_WRITE",
      "TUPLE_OPERATION_DELETE",
    ]);

    await warded.writeAssertions({
      tenantId: "acme",
      modelId: m2.id,
      assertions: [
        { user: "user:alice", relation: "viewer", object: "document:1", expectation: true },
        {
          user: "user:bob",
          relation: "viewer",
          object: "document:1",
          context: { current_time: "2026-01-01T00:30:00Z" },
          expectation: true,
        },
        { user: "user:carol", relation: "viewer", object: "document:2", expectation: false },
      ],
    });
    const readBack = await warded.readAssertions({ tenantId: "acme", modelId: m2.id });
    expect(readBack.assertions).toHaveLength(3);

    const assertionRun = await warded.runAssertions({ tenantId: "acme", modelId: m2.id });
    expect(assertionRun.passed).toBe(true);

    const streamed: string[] = [];
    for await (const obj of warded.streamListObjects({
      tenantId: "acme",
      user: "user:alice",
      type: "document",
      relation: "viewer",
    })) {
      streamed.push(Tuple.formatObject(obj));
    }
    expect(streamed).toEqual(["document:1"]);

    // Consistency preference HIGHER_CONSISTENCY bypasses cache
    await warded.check({
      tenantId: "acme",
      user: "user:alice",
      relation: "viewer",
      object: "document:1",
    });
    const cachedHit = await warded.check({
      tenantId: "acme",
      user: "user:alice",
      relation: "viewer",
      object: "document:1",
      consistency: "MINIMIZE_LATENCY",
    });
    expect(cachedHit.cached).toBe(true);

    const freshRead = await warded.check({
      tenantId: "acme",
      user: "user:alice",
      relation: "viewer",
      object: "document:1",
      consistency: "HIGHER_CONSISTENCY",
    });
    expect(freshRead.cached).toBe(false);
  });

  test("supports StoreRegistry lifecycle with complete store purge isolation (Lean O15)", async () => {
    const warded = Warded.createEngine();
    const s1 = await warded.createStore("Alpha");
    const s2 = await warded.createStore("Beta");
    expect((await warded.getStore(s1.id))?.name).toBe("Alpha");

    const listed = await warded.listStores({ pageSize: 1 });
    expect(listed.stores).toHaveLength(1);
    expect(listed.continuationToken).toBeDefined();

    const filtered = await warded.listStores({ name: "Beta" });
    expect(filtered.stores.map((s) => s.id)).toEqual([s2.id]);

    await warded.setModel(s1.id, ABAC_MODEL);
    await warded.setModel(s2.id, ABAC_MODEL);
    await warded.write({
      tenantId: s1.id,
      writes: [{ user: "user:alice", relation: "viewer", object: "document:1" }],
    });
    await warded.write({
      tenantId: s2.id,
      writes: [{ user: "user:bob", relation: "viewer", object: "document:1" }],
    });

    expect(await warded.deleteStore(s1.id)).toBe(true);
    expect(await warded.getStore(s1.id)).toBeUndefined();
    expect(await warded.getModel(s1.id)).toBeUndefined();

    const s2Check = await warded.check({
      tenantId: s2.id,
      user: "user:bob",
      relation: "viewer",
      object: "document:1",
    });
    expect(s2Check.allowed).toBe(true);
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
    const composed = Dsl.composeModular([coreModule, docsModule]);
    expect(Dsl.validate(composed)).toEqual([]);
    const orgType = composed.types.find((t) => t.name === "organization");
    expect(orgType?.relations.map((r) => r.name)).toEqual(["admin", "doc_creator"]);

    expect(
      evaluateConditionExpression(
        {
          name: "has_check",
          parameters: { req: { typeName: "map" } },
          expression: 'has(req.env) && req.env == "prod" && !has(req.missing)',
        },
        { req: { env: "prod" } },
      ),
    ).toEqual({ outcome: "satisfied" });

    expect(
      evaluateConditionExpression(
        {
          name: "map_macro",
          parameters: { nums: { typeName: "list", genericTypes: [{ typeName: "int" }] } },
          expression: "nums.map(n, n * 2).exists(x, x == 10)",
        },
        { nums: [1, 5, 7] },
      ),
    ).toEqual({ outcome: "satisfied" });

    expect(
      evaluateConditionExpression(
        {
          name: "business_hours",
          parameters: { ts: { typeName: "timestamp" } },
          expression: "ts.getFullYear() == 2026 && ts.getHours() >= 9 && ts.getHours() < 17",
        },
        { ts: "2026-05-15T14:30:00Z" },
      ),
    ).toEqual({ outcome: "satisfied" });

    const deepExpr = "(".repeat(80) + "true" + ")".repeat(80);
    expect(
      evaluateConditionExpression({ name: "deep", parameters: {}, expression: deepExpr }, {}).outcome,
    ).toBe("error");
  });
});
