import { describe, expect, test } from "vitest";
import {
  AbortedError,
  Cel,
  Dsl,
  Eval,
  ModelParseError,
  ModelValidationError,
  Schema,
  Store,
  StoreError,
  Tuple,
  UnauthorizedError,
  Warded,
  WardedValidationError,
  type ObjectRef,
  type UserRef,
} from "../src/index.ts";
import { evaluateConditionExpression } from "../src/cel.ts";
import { asReadonlyTupleIndex, TupleIndex } from "../src/eval.ts";
import { describeRefInput, MAX_TUPLE_CONDITION_CONTEXT_BYTES } from "../src/types.ts";

const SAAS_SCHEMA = Schema.define({
  conditions: {
    active_grant: Schema.condition(
      {
        now: Cel.timestamp(),
        expires_at: Cel.timestamp(),
        ip: Cel.ipaddress(),
        roles: Cel.list(Cel.string()),
      },
      (p) =>
        p.now
          .lt(p.expires_at)
          .and(p.ip.inCidr("10.0.0.0/8"))
          .and(p.roles.exists("role", (role) => role.eq("eng"))),
    ),
    same_region: Schema.condition(
      {
        region: Cel.string(),
        expected_region: Cel.string(),
      },
      (p) => p.region.eq(p.expected_region),
    ),
  },
  types: {
    user: {},
    organization: {
      owner: Schema.direct("user"),
      admin: Schema.direct("user").or("owner"),
      member: Schema.direct("user").or("admin"),
    },
    team: {
      org: Schema.direct("organization"),
      member: Schema.direct("user").or(Schema.from("org", "admin")),
    },
    document: {
      org: Schema.direct("organization"),
      team: Schema.direct("team"),
      blocked: Schema.direct("user"),
      viewer: Schema.direct(
        "user",
        "user:*",
        "team#member",
        Schema.when("user", "active_grant"),
      )
        .or(Schema.from("org", "member"))
        .butNot("blocked"),
    },
    invoice: {
      org: Schema.direct("organization"),
      viewer: Schema.direct(Schema.when("user", "same_region")).or(Schema.from("org", "owner")),
    },
  },
});

const { user, organization, team, document, invoice } = SAAS_SCHEMA.entities;
const { active_grant, same_region } = SAAS_SCHEMA.conditions;

describe("PsychoScript-inspired Schema DX, Warded.make, typed handles, and hardening", () => {
  test("produces pure JSON-serializable AuthModel identical to OpenFGA DSL & JSON", () => {
    const roundtripped = JSON.parse(JSON.stringify(SAAS_SCHEMA.model));
    expect(roundtripped).toEqual(SAAS_SCHEMA.model);

    const dsl = Dsl.format(SAAS_SCHEMA.model);
    expect(dsl).toContain("type document");
    expect(dsl).toContain("condition active_grant(");
    expect(dsl).toContain("in_cidr");

    const reparsedFromDsl = Dsl.parse(dsl);
    expect(reparsedFromDsl.types).toEqual(SAAS_SCHEMA.model.types);
    expect(Object.keys(reparsedFromDsl.conditions ?? {}).sort()).toEqual([
      "active_grant",
      "same_region",
    ]);

    const reparsedFromJson = Dsl.fromOpenFgaJson(Dsl.toOpenFgaJson(SAAS_SCHEMA.model));
    expect(reparsedFromJson.types).toEqual(SAAS_SCHEMA.model.types);
    expect(reparsedFromJson.conditions).toEqual(SAAS_SCHEMA.model.conditions);
  });

  test("runs end-to-end Promise-first Warded.make({ schema }) with auto-sync, tenant scoping, exact-key batchCan, narrowed lists, revoke, and AbortSignal", async () => {
    const authz = Warded.make({ schema: SAAS_SCHEMA });
    const acme = authz.tenant("acme");
    const globex = authz.tenant("globex");

    try {
      // Auto-syncs model on first write without an explicit syncModel() call
      const { consistencyToken } = await acme.grant([
        organization("acme").owner.grant(user("alice")),
        document("q4").org.grant(organization("acme")),
        team("core").org.grant(organization("acme")),
        team("core").member.grant(user("carol")),
        document("roadmap").viewer.grant(team("core").member),
        document("public").viewer.grant(user.wildcard),
        document("secret").viewer.grant(
          user("bob"),
          active_grant({ expires_at: "2026-12-31T00:00:00Z" }),
        ),
        invoice("inv1").viewer.grant(
          user("bob"),
          same_region({ expected_region: "eu" }),
        ),
      ]);
      expect(consistencyToken).toBe(1);

      // Re-syncing the same schema on the same tenant is idempotent (no duplicate model row)
      const beforeModels = await authz.engine.readAuthorizationModels("acme");
      await acme.sync();
      const afterModels = await authz.engine.readAuthorizationModels("acme");
      expect(afterModels.models).toHaveLength(beforeModels.models.length);

      // Inherited TTU + computed relation check via `can` and `check`
      expect(await acme.can(user("alice"), document("q4").viewer)).toBe(true);
      const checkAlice = await acme.check(user("alice"), document("q4").viewer, {
        minConsistencyToken: consistencyToken,
      });
      expect(checkAlice.allowed).toBe(true);

      // Relation-scoped CEL condition check
      expect(
        await acme.can(user("bob"), document("secret").viewer, {
          context: {
            now: "2026-06-01T00:00:00Z",
            ip: "10.20.30.40",
            roles: ["viewer", "eng"],
          },
        }),
      ).toBe(true);

      expect(
        await acme.can(user("bob"), document("secret").viewer, {
          context: {
            now: "2026-06-01T00:00:00Z",
            ip: "192.168.1.1",
            roles: ["eng"],
          },
        }),
      ).toBe(false);

      expect(
        await acme.can(user("bob"), invoice("inv1").viewer, {
          context: { region: "eu" },
        }),
      ).toBe(true);

      // Tenant isolation: globex cannot see acme's tuples
      expect(await globex.can(user("alice"), document("q4").viewer)).toBe(false);

      // Exact-key typed batchCan
      const perms = await acme.batchCan(user("alice"), {
        viewQ4: document("q4").viewer,
        viewRoadmap: document("roadmap").viewer,
        viewSecret: document("secret").viewer,
      });
      expect(perms).toEqual({
        viewQ4: true,
        viewRoadmap: true,
        viewSecret: false,
      });

      // Narrowed listObjects returns both `ids: string[]` and `objects: ObjectRef<"document">[]`
      const listed = await acme.listObjects(user("carol"), document.viewer);
      const typedObjs: readonly ObjectRef<"document">[] = listed.objects;
      expect(typedObjs.map((o) => o.typeName)).toEqual(["document", "document"]);
      expect([...listed.ids].sort()).toEqual(["public", "roadmap"]);

      // Streamed listObjects yields narrowed ObjectRef<"document">
      const streamed: string[] = [];
      for await (const obj of acme.streamObjects(user("carol"), document.viewer)) {
        const typeCheck: "document" = obj.typeName;
        expect(typeCheck).toBe("document");
        streamed.push(obj.id);
      }
      expect(streamed.sort()).toEqual(["public", "roadmap"]);

      // Narrowed listUsers returns `ids`, `wildcard`, and narrowed `users`
      const docUsers = await acme.listUsers(document("public").viewer, [user]);
      expect(docUsers.wildcard).toBe(true);
      expect(docUsers.users.some((u) => u.kind === "wildcard" && u.typeName === "user")).toBe(true);

      const roadmapUsers = await acme.listUsers(document("roadmap").viewer, [user]);
      expect(roadmapUsers.wildcard).toBe(false);
      expect([...roadmapUsers.ids].sort()).toEqual(["alice", "carol"]);

      // Revocation via `.revoke()` and `assert()` throws UnauthorizedError
      await acme.grant([document("q4").blocked.grant(user("alice"))]);
      await expect(acme.assert(user("alice"), document("q4").viewer)).rejects.toBeInstanceOf(
        UnauthorizedError,
      );

      await acme.revoke([document("q4").blocked.revoke(user("alice"))]);
      await expect(acme.assert(user("alice"), document("q4").viewer)).resolves.toMatchObject({
        allowed: true,
      });

      // AbortSignal support cancels operations cleanly with AbortedError
      const ac = new AbortController();
      ac.abort();
      await expect(
        acme.check(user("alice"), document("q4").viewer, { signal: ac.signal }),
      ).rejects.toBeInstanceOf(AbortedError);
    } finally {
      await authz.dispose();
    }
  });

  test("supports self-recursive entities, standalone Schema.entity, Schema.extend, Schema.reduce, Schema.diff, and eager CEL validation", async () => {
    expect(() =>
      Schema.condition("broken_var", {
        params: { now: Cel.timestamp() },
        expr: "now < undeclared_expiry",
      }),
    ).toThrow(ModelParseError);

    expect(() =>
      Schema.condition("broken_syntax", {
        params: { x: Cel.int() },
        expr: "x ==",
      }),
    ).toThrow(ModelParseError);

    const afterCutoff = Schema.condition("after_cutoff", {
      params: { now: Cel.timestamp() },
      expr: (p) =>
        Cel.and(p.now.gte(Cel.timestamp("2026-01-01T00:00:00Z")), p.now.getFullYear().eq(2026)),
    });
    expect(afterCutoff.def.expression).toContain('timestamp("2026-01-01T00:00:00Z")');

    const u = Schema.entity("user");
    const folder = Schema.entity("folder", (self) => ({
      parent: Schema.direct(self),
      viewer: Schema.direct(u).or(self.rel("viewer").from("parent")),
    }));
    const folderSchema = Schema.define({ types: { user: u, folder } });
    const fAuthz = Warded.make({ schema: folderSchema, tenant: "acme" });
    await fAuthz.grant([
      folder("root").viewer.grant(u("alice")),
      folder("child").parent.grant(folder("root")),
    ]);
    expect(await fAuthz.can(u("alice"), folder("child").viewer)).toBe(true);

    // Extend & reduce & diff
    const baseSchema = Schema.define({
      types: {
        user: {},
        organization: {
          owner: Schema.direct("user"),
          admin: Schema.direct("user").or("owner"),
          member: Schema.direct("user").or("admin"),
        },
      },
    });
    const billingCond = Schema.condition("same_region", {
      params: { region: Cel.string(), expected: Cel.string() },
      expr: (p) => p.region.eq(p.expected),
    });
    const extended = Schema.extend(baseSchema, {
      conditions: { same_region: billingCond },
      types: {
        organization: {
          billing_admin: Schema.direct("user").or("owner"),
        },
        invoice: {
          org: Schema.direct("organization"),
          viewer: Schema.direct(Schema.when("user", "same_region")).or(
            Schema.from("org", "billing_admin"),
          ),
        },
      },
    });
    const extDiff = Schema.diff(baseSchema, extended);
    expect(extDiff.breaking).toBe(false);
    expect(extDiff.addedTypes).toEqual(["invoice"]);
    expect(extDiff.addedRelations).toEqual([
      { typeName: "organization", relation: "billing_admin" },
    ]);
    expect(extDiff.addedConditions).toEqual(["same_region"]);

    const reduced = Schema.reduce(SAAS_SCHEMA, {
      omitTypes: ["team", "invoice"],
      omitRelations: {
        document: ["team", "blocked"],
      },
      replace: {
        document: {
          viewer: Schema.direct("user", "user:*").or(Schema.from("org", "member")),
        },
      },
    });
    const redDiff = Schema.diff(SAAS_SCHEMA, reduced);
    expect(redDiff.breaking).toBe(true);
    expect(redDiff.removedTypes).toEqual(["team", "invoice"]);
    expect(redDiff.removedRelations).toContainEqual({
      typeName: "document",
      relation: "blocked",
    });

    // Runtime rejection if reducing leaves a dangling reference
    expect(() =>
      Schema.reduce(SAAS_SCHEMA, {
        omitTypes: ["team"],
      } as any),
    ).toThrow(ModelValidationError);

    // Lean O11 live fail-closed check after schema contraction
    const store = Store.memory();
    const fullClient = Warded.make({ schema: SAAS_SCHEMA, store, tenant: "acme" });
    await fullClient.grant([
      team("core").member.grant(user("carol")),
      document("roadmap").viewer.grant(team("core").member),
      document("roadmap").viewer.grant(user("alice")),
    ]);
    expect(await fullClient.can(user("carol"), document("roadmap").viewer)).toBe(true);

    // Publish contracted schema to same store/tenant
    const reducedClient = Warded.make({ schema: reduced, store, tenant: "acme" });
    await reducedClient.sync();
    expect(await reducedClient.can(user("carol"), reduced.entities.document("roadmap").viewer)).toBe(
      false,
    );
    expect(await reducedClient.can(user("alice"), reduced.entities.document("roadmap").viewer)).toBe(
      true,
    );
  });

  test("compile-time type checks reject invalid grants, schemas, reductions, relation-scoped contexts, and queries", () => {
    const _typeAssertions = (
      authz: ReturnType<typeof Warded.make<typeof SAAS_SCHEMA>>,
    ) => {
      const acme = authz.tenant("acme");

      // 1. Entity `.grant(...)` rejects wrong user type and wrong condition
      // @ts-expect-error organization#owner only allows user, not document
      organization("acme").owner.grant(document("q4"));
      // @ts-expect-error organization#owner does not accept a condition
      organization("acme").owner.grant(user("alice"), active_grant());
      // @ts-expect-error expires_at must be a timestamp string, not number
      document("q4").viewer.grant(user("bob"), active_grant({ expires_at: 12345 }));

      // 2. Schema.define catches unknown targets, computed relations, usersets, tuplesets, conditions
      Schema.define({
        types: {
          user: {},
          doc: {
            // @ts-expect-error "usr" is not a defined type
            viewer: Schema.direct("usr"),
          },
        },
      });
      Schema.define({
        types: {
          user: {},
          doc: {
            owner: Schema.direct("user"),
            // @ts-expect-error "ownr" does not exist on doc
            viewer: Schema.direct("user").or("ownr"),
          },
        },
      });
      Schema.define({
        types: {
          user: {},
          team: { member: Schema.direct("user") },
          doc: {
            // @ts-expect-error "team#membr" is not a valid userset relation
            viewer: Schema.direct("team#membr"),
          },
        },
      });
      Schema.define({
        types: {
          user: {},
          org: { member: Schema.direct("user") },
          doc: {
            org: Schema.direct("org"),
            // @ts-expect-error "orgg" is not a relation on doc
            viewer: Schema.from("orgg", "member"),
          },
        },
      });

      // 3. `Schema.reduce` rejects dangling references at compile time
      Schema.reduce(
        SAAS_SCHEMA,
        // @ts-expect-error omitting "team" leaves dangling reference in document.team & document.viewer
        { omitTypes: ["team"] },
      );

      // 4. Typed CEL builder rejects wrong methods on parameter types
      Schema.condition("bad_cel", {
        params: { now: Cel.timestamp(), ip: Cel.ipaddress() },
        expr: (p) =>
          // @ts-expect-error timestamp does not have inCidr()
          p.now.inCidr("10.0.0.0/8"),
      });

      // 5. Relation-scoped CEL `context` rejects wrong param type AND params from unrelated conditions
      acme.can(user("bob"), document("secret").viewer, {
        // @ts-expect-error `now` expects string (RFC 3339 timestamp), not number
        context: { now: 12345 },
      });
      acme.can(user("bob"), document("secret").viewer, {
        // @ts-expect-error `region` belongs to `same_region` on invoice, not reachable from document#viewer
        context: { region: "eu" },
      });
      acme.can(user("bob"), invoice("inv1").viewer, {
        // @ts-expect-error `ip` belongs to `active_grant` on document, not reachable from invoice#viewer
        context: { ip: "10.0.0.1" },
      });

      // 6. Correlated object/relation/filter queries reject mismatches
      acme.can(user("alice"), {
        object: "document:q4",
        // @ts-expect-error "owner" does not exist on "document"
        relation: "owner",
      });
      acme.listObjects(user("alice"), {
        type: "document",
        // @ts-expect-error "owner" is not a relation on "document"
        relation: "owner",
      });
      acme.listUsers(document("q4").viewer, [
        // @ts-expect-error "ghost" is not a type in the schema
        "ghost",
      ]);
    };

    expect(typeof _typeAssertions).toBe("function");
  });

  test("Round 6 regressions: exact ns CEL timestamps, integer ns durations, length-capped parses, work budgets, balanced Schema chains, nested generic JSON, null guards", async () => {
    const evalExpr = (
      expression: string,
      ctx: Record<string, unknown> = {},
      params: Record<string, { typeName: string }> = {},
    ) => evaluateConditionExpression({ name: "c", parameters: params, expression }, ctx);

    // 1. Exact nanosecond timestamp arithmetic (sub-millisecond precision preserved!)
    expect(
      evalExpr(
        "(timestamp('2026-01-01T00:00:00.000000100Z') + duration('500us')) - timestamp('2026-01-01T00:00:00.000000100Z') == duration('500us')",
      ),
    ).toEqual({ outcome: "satisfied" });
    expect(
      evalExpr(
        "timestamp('2026-01-01T00:00:00.000000001Z') > timestamp('2026-01-01T00:00:00.000000000Z')",
      ),
    ).toEqual({ outcome: "satisfied" });
    expect(
      evalExpr("string(timestamp('2026-01-01T00:00:00.000000500Z')) == '2026-01-01T00:00:00.0000005Z'"),
    ).toEqual({ outcome: "satisfied" });

    // 2. Integer bigint duration accessors (no floating-point precision loss for large durations)
    expect(evalExpr("duration('1000000h').getHours() == 1000000")).toEqual({
      outcome: "satisfied",
    });
    expect(evalExpr("duration('-1h30m').getMinutes() == -90")).toEqual({
      outcome: "satisfied",
    });
    expect(evalExpr("duration('2s500ms').getMilliseconds() == 2500")).toEqual({
      outcome: "satisfied",
    });

    // 3. Oversized timestamp, IPv6, CIDR, and map-key inputs rejected before parse/cache
    expect(
      evalExpr("ts == ts", { ts: "2026-01-01T00:00:00Z" + " ".repeat(100) }, { ts: { typeName: "timestamp" } })
        .outcome,
    ).toBe("error");
    expect(
      evalExpr("ip == ip", { ip: "::1" + "0".repeat(100) }, { ip: { typeName: "ipaddress" } }).outcome,
    ).toBe("error");
    expect(
      evalExpr(
        "ip.in_cidr(cidr)",
        { ip: "10.0.0.1", cidr: "10.0.0.0/8" + " ".repeat(100) },
        { ip: { typeName: "ipaddress" }, cidr: { typeName: "string" } },
      ).outcome,
    ).toBe("error");
    expect(
      evalExpr(
        "size(m) > 0",
        { m: { ["k".repeat(20_000)]: 1 } },
        { m: { typeName: "map" } },
      ).outcome,
    ).toBe("error");

    // 4. Object.keys() work charging in celEqual and size() on large maps
    const bigMap: Record<string, number> = {};
    for (let i = 0; i < 1500; i++) bigMap[`k${i}`] = i;
    const tMap = performance.now();
    expect(
      evalExpr(
        "l.all(x, m == m && size(m) == 1500)",
        { l: Array.from({ length: 50 }, (_, i) => i), m: bigMap },
        { l: { typeName: "list" }, m: { typeName: "map" } },
      ).outcome,
    ).toBe("error");
    expect(performance.now() - tMap).toBeLessThan(200);

    // 5. Inline $expression does NOT copy/scan unrelated keys in requestContext
    const inlineModel = Dsl.parse(
      `model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define viewer: [user with $expression]\n`,
    );
    const hugeRequestContext: Record<string, unknown> = { ok: true };
    Object.defineProperty(hugeRequestContext, "unrelatedGetter", {
      enumerable: true,
      get() {
        throw new Error("unrelated requestContext key must not be read");
      },
    });
    expect(
      Eval.checkStrict(
        inlineModel,
        [
          {
            object: { typeName: "doc", id: "1" },
            relation: "viewer",
            user: { kind: "direct", ref: { typeName: "user", id: "alice" } },
            condition: {
              name: "$expression",
              context: {
                expression: "ok == true",
                parameters: { ok: "bool" },
              },
            },
          },
        ],
        { kind: "direct", ref: { typeName: "user", id: "alice" } },
        { typeName: "doc", id: "1" },
        "viewer",
        undefined,
        undefined,
        hugeRequestContext,
      ).allowed,
    ).toBe(true);

    // 6. Balanced 70-way `.or()` and `.and()` chains in Schema builder do not exceed depth 64
    let wideOr: any = Schema.direct("user");
    let wideAnd: any = Schema.direct("user");
    for (let i = 0; i < 70; i++) {
      wideOr = wideOr.or("base");
      wideAnd = wideAnd.and("base");
    }
    const wideSchema = Schema.define({
      types: {
        user: {},
        doc: {
          base: Schema.direct("user"),
          wideOr,
          wideAnd,
        },
      },
    });
    expect(Dsl.validate(wideSchema.model)).toEqual([]);

    // 7. Nested generic types (list<list<int>>, map<list<string>>) round-trip through OpenFGA JSON
    const nestedCondDsl = `
model
  schema 1.1
type user
type doc
  relations
    define viewer: [user with nested]
condition nested(matrix: list<list<int>>, buckets: map<list<string>>) {
  size(matrix) > 0 && size(buckets) >= 0
}
`;
    const parsedNested = Dsl.parse(nestedCondDsl);
    const jsonNested = Dsl.toOpenFgaJson(parsedNested);
    expect(jsonNested.conditions?.nested?.parameters?.matrix).toEqual({
      type_name: "TYPE_NAME_LIST",
      generic_types: [
        {
          type_name: "TYPE_NAME_LIST",
          generic_types: [{ type_name: "TYPE_NAME_INT" }],
        },
      ],
    });
    expect(Dsl.fromOpenFgaJson(jsonNested)).toEqual(parsedNested);

    // 8. Sparse arrays in fromOpenFgaJson union.child / intersection.child / generic_types rejected
    const sparseChildren: unknown[] = [];
    sparseChildren.length = 2;
    sparseChildren[1] = { this: {} };
    expect(() =>
      Dsl.fromOpenFgaJson({
        schema_version: "1.1",
        type_definitions: [
          { type: "doc", relations: { viewer: { union: { child: sparseChildren as any } } } },
        ],
      }),
    ).toThrow(ModelParseError);

    const sparseGenerics: unknown[] = [];
    sparseGenerics.length = 1;
    expect(() =>
      Dsl.fromOpenFgaJson({
        schema_version: "1.1",
        type_definitions: [{ type: "user" }],
        conditions: {
          bad: {
            name: "bad",
            expression: "true",
            parameters: {
              xs: { type_name: "TYPE_NAME_LIST", generic_types: sparseGenerics as any },
            },
          },
        },
      }),
    ).toThrow(ModelParseError);

    // 9. Null guards in parseUserFilter and batchCheck + safe describeRefInput
    expect(Tuple.parseUserFilter(null as any)).toBeUndefined();
    expect(Tuple.parseUserFilter(undefined as any)).toBeUndefined();

    const engine = Warded.createEngine();
    await engine.setModel("t1", SAAS_SCHEMA.model);
    await expect(
      engine.batchCheck({ tenantId: "t1", checks: [null as any] }),
    ).rejects.toBeInstanceOf(WardedValidationError);

    const nullProto = Object.create(null) as Record<string, unknown>;
    nullProto.a = 1;
    expect(describeRefInput(nullProto)).toBe('{"a":1}');
    const circular: Record<string, unknown> = {};
    circular.self = circular;
    expect(describeRefInput(circular)).toBe("[unserializable]");
    expect(describeRefInput(Symbol("s"))).toBe("Symbol(s)");
    expect(describeRefInput("x".repeat(500)).length).toBeLessThanOrEqual(128);
  });

  test("core hardening regressions: ternary chaining, Thompson NFA ReDoS immunity, strict escapes/maps/conversions, deep-frozen snapshots, prototype-safe DSL", async () => {
    // 1. Ternary chaining
    const regionalLimit = Schema.condition("regional_limit", {
      params: { is_eu: Cel.bool(), eu_limit: Cel.int(), us_limit: Cel.int(), amount: Cel.int() },
      expr: (p) => p.is_eu.then(p.eu_limit, p.us_limit).gte(p.amount),
    });
    expect(regionalLimit.def.expression).toBe("((is_eu ? eu_limit : us_limit) >= amount)");
    expect(
      evaluateConditionExpression(regionalLimit.def, {
        is_eu: true,
        eu_limit: 50,
        us_limit: 100,
        amount: 75,
      }),
    ).toEqual({ outcome: "unsatisfied" });
    expect(
      evaluateConditionExpression(regionalLimit.def, {
        is_eu: false,
        eu_limit: 50,
        us_limit: 100,
        amount: 75,
      }),
    ).toEqual({ outcome: "satisfied" });

    // 2. Reserved relation names & forged entity IDs
    expect(() => Schema.entity("bad", { name: Schema.direct("user") } as any)).toThrow(
      ModelValidationError,
    );
    expect(() => user("alice:forged")).toThrow(ModelParseError);

    // 3. CEL sandbox: prototype isolation, Symbol branding, Thompson NFA linear-time regex, RE2 escapes
    expect(
      evaluateConditionExpression(
        { name: "proto", parameters: { m: { typeName: "map" } }, expression: "has(m.toString)" },
        { m: {} },
      ),
    ).toEqual({ outcome: "unsatisfied" });
    expect(
      evaluateConditionExpression(
        {
          name: "forged_ts",
          parameters: { ts: { typeName: "timestamp" } },
          expression: "ts > timestamp('2020-01-01T00:00:00Z')",
        },
        { ts: { __cel: "timestamp", ms: 9999999999999 } },
      ).outcome,
    ).toBe("error");

    const t0 = performance.now();
    for (const pat of ["(a+)+$", "((a|aa))+$", "^(a|aa){25}$"]) {
      expect(
        evaluateConditionExpression(
          {
            name: "nfa_linear",
            parameters: { s: { typeName: "string" }, pat: { typeName: "string" } },
            expression: "s.matches(pat)",
          },
          { s: "a".repeat(30) + "!", pat },
        ),
      ).toEqual({ outcome: "unsatisfied" });
    }
    expect(performance.now() - t0).toBeLessThan(200);

    for (const badPat of ["(?=a)", "(a)\\1", "a{2000}", "\\p{L}", "\\Z", "[[:alpha:]]", "a**", "{2}a"]) {
      expect(
        evaluateConditionExpression(
          {
            name: "nfa_reject",
            parameters: { s: { typeName: "string" }, pat: { typeName: "string" } },
            expression: "s.matches(pat)",
          },
          { s: "aa", pat: badPat },
        ).outcome,
      ).toBe("error");
    }

    // Strict arity, finite arithmetic, strict string-keyed maps, decimal duration roundtrip
    const evalExpr = (
      expression: string,
      ctx: Record<string, unknown> = {},
      params: Record<string, { typeName: string }> = {},
    ) => evaluateConditionExpression({ name: "c", parameters: params, expression }, ctx);

    expect(
      evalExpr("ts.getHours('America/Los_Angeles') >= 9", { ts: "2026-01-01T01:00:00Z" }, { ts: { typeName: "timestamp" } })
        .outcome,
    ).toBe("error");
    expect(evalExpr("duration(string(duration('1ns'))) == duration('1ns')")).toEqual({
      outcome: "satisfied",
    });
    expect(evalExpr("['admin', 'ops'] in {'admin,ops': true}").outcome).toBe("error");
    expect(evalExpr("{'1': true}[1]").outcome).toBe("error");
    expect(evalExpr("uint(-0.5) == 0").outcome).toBe("error");

    // 4. Deep-frozen snapshots & ReadonlyTupleIndex WeakMap encapsulation
    const mem = Store.memory();
    const callerList = ["10.0.0.1"];
    await mem.tuples.mutate("t_iso", {
      writes: [
        {
          object: { typeName: "doc", id: "1" },
          relation: "viewer",
          user: { kind: "direct", ref: { typeName: "user", id: "alice" } },
          condition: { name: "grant", context: { allowed: callerList } },
        },
      ],
    });
    callerList.push("6.6.6.6");
    const snap = await mem.tuples.getSnapshotIndex!("t_iso");
    const storedTuple = snap.index.getTuples({ typeName: "doc", id: "1" }, "viewer")[0]!;
    expect((storedTuple.condition!.context as { allowed: string[] }).allowed).toEqual(["10.0.0.1"]);
    expect(Object.isFrozen(storedTuple.condition!.context)).toBe(true);
    expect("getBucket" in snap.index).toBe(false);
    expect(Object.getOwnPropertySymbols(snap.index)).toEqual([]);

    const rawIdx = new TupleIndex();
    rawIdx.add(storedTuple);
    const ro = asReadonlyTupleIndex(rawIdx);
    expect("getBucket" in ro).toBe(false);
    expect(Object.getOwnPropertySymbols(ro)).toEqual([]);

    // 5. Lower-bound validateConditionContext blocks DAG amplification & size caps
    let dagNode: unknown = [0, 0, 0, 0];
    for (let i = 0; i < 10; i++) dagNode = [dagNode, dagNode, dagNode, dagNode];
    expect(Tuple.validateConditionContext({ dag: dagNode }).ok).toBe(false);
    expect(
      Tuple.validateConditionContext({ huge: "x".repeat(MAX_TUPLE_CONDITION_CONTEXT_BYTES + 10) }).ok,
    ).toBe(false);

    // 6. Direct store rejects unsupported condition context values with StoreError
    await expect(
      mem.tuples.mutate("t_iso", {
        writes: [
          {
            object: { typeName: "doc", id: "bad" },
            relation: "viewer",
            user: { kind: "direct", ref: { typeName: "user", id: "eve" } },
            condition: { name: "grant", context: { bad: new Set([1]) } },
          },
        ],
      }),
    ).rejects.toBeInstanceOf(StoreError);

    // 7. Prototype-safe DSL conditions and unbalanced generic checks
    const protoDsl = Dsl.parse(
      `model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define viewer: [user with __proto__]\ncondition __proto__(__proto__: string) {\n  __proto__ == "ok"\n}\n`,
    );
    expect(Object.getPrototypeOf(protoDsl.conditions)).toBeNull();
    expect(Object.hasOwn(protoDsl.conditions!, "__proto__")).toBe(true);
    expect(() =>
      Dsl.parse(
        `model\n  schema 1.1\ntype user\ncondition bad(a: string, b: list<string) {\n  a == "ok"\n}\n`,
      ),
    ).toThrow(ModelParseError);

    // 8. Tuple-context precedence: persisted tuple values override overlapping request context
    const precModel = Dsl.parse(
      `model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define viewer: [user with grant]\ncondition grant(current: string, limit: string) {\n  current == limit\n}\n`,
    );
    const precEngine = Warded.createEngine();
    await precEngine.setModel("t1", precModel);
    await precEngine.write({
      tenantId: "t1",
      writes: [
        {
          user: "user:bob",
          relation: "viewer",
          object: "doc:1",
          condition: { name: "grant", context: { limit: "tuple-value" } },
        },
      ],
    });
    expect(
      (
        await precEngine.check({
          tenantId: "t1",
          user: "user:bob",
          relation: "viewer",
          object: "doc:1",
          context: { current: "x", limit: "x" },
        })
      ).allowed,
    ).toBe(false);
    expect(
      (
        await precEngine.check({
          tenantId: "t1",
          user: "user:bob",
          relation: "viewer",
          object: "doc:1",
          context: { current: "tuple-value", limit: "ignored" },
        })
      ).allowed,
    ).toBe(true);

    // 9. batchCheck duplicate / empty correlationId & __proto__ safety
    await expect(
      precEngine.batchCheck({
        tenantId: "t1",
        checks: [
          { correlationId: "dup", user: "user:bob", relation: "viewer", object: "doc:1" },
          { correlationId: "dup", user: "user:bob", relation: "viewer", object: "doc:1" },
        ],
      }),
    ).rejects.toBeInstanceOf(WardedValidationError);
    const protoBatch = await precEngine.batchCheck({
      tenantId: "t1",
      checks: [
        { correlationId: "__proto__", user: "user:alice", relation: "viewer", object: "doc:1" },
      ],
    });
    expect(Object.getPrototypeOf(protoBatch.results)).toBeNull();
    expect(protoBatch.results["__proto__"]).toEqual({ allowed: false, outcome: "denied" });
  });
});
