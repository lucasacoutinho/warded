import { describe, expect, it, test } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Stream from "effect/Stream";
import {
  asReadonlyTupleIndex,
  cel,
  checkStrict,
  collectReverseReachableObjects,
  composeModularDsl,
  cond,
  createWarded,
  defineModel,
  diffModels,
  entity,
  evaluateConditionExpression,
  expandWithIndex,
  extendModel,
  formatDsl,
  formatObjectRef,
  formatUserRef,
  fromOpenFgaJson,
  listUsersStrictWithIndex,
  makeMemoryTupleStore,
  MAX_TUPLE_CONDITION_CONTEXT_BYTES,
  ModelParseError,
  ModelValidationError,
  parseDsl,
  r,
  reduceModel,
  StoreError,
  t,
  toOpenFgaJson,
  TupleIndex,
  UnauthorizedError,
  validateConditionContext,
  validateModel,
  Warded,
  WardedMemoryLive,
  WardedValidationError,
} from "../src/index.ts";

const activeGrant = cond("active_grant", {
  params: {
    now: t.timestamp(),
    expires_at: t.timestamp(),
    ip: t.ipaddress(),
    roles: t.list(t.string()),
  },
  expr: (p) =>
    p.now
      .lt(p.expires_at)
      .and(p.ip.inCidr("10.0.0.0/8"))
      .and(p.roles.exists("role", (role) => role.eq("eng"))),
});

const user = entity("user");

const organization = entity("organization", {
  owner: r.direct(user),
  admin: r.direct(user).or("owner"),
  member: r.direct(user).or("admin"),
});

const team = entity("team", {
  org: r.direct(organization),
  member: r.direct(user).or(organization.admin.from("org")),
});

const document = entity("document", {
  org: r.direct(organization),
  team: r.direct(team),
  blocked: r.direct(user),
  viewer: r
    .direct(user, user.wildcard, team.member, user.when(activeGrant))
    .or(organization.member.from("org"))
    .butNot("blocked"),
});

const SAAS_MODEL = defineModel({ user, organization, team, document });

describe("Entity handles, typed model evolution, CEL builder, and Warded clients", () => {
  test("produces pure JSON-serializable AuthModel identical to OpenFGA DSL & JSON", () => {
    const roundtripped = JSON.parse(JSON.stringify(SAAS_MODEL));
    expect(roundtripped).toEqual(SAAS_MODEL);

    const dsl = formatDsl(SAAS_MODEL);
    expect(dsl).toContain("type document");
    expect(dsl).toContain("condition active_grant(");
    expect(dsl).toContain("in_cidr");

    const reparsedFromDsl = parseDsl(dsl);
    expect(reparsedFromDsl.types).toEqual(SAAS_MODEL.types);
    expect(Object.keys(reparsedFromDsl.conditions ?? {})).toEqual(["active_grant"]);

    const reparsedFromJson = fromOpenFgaJson(toOpenFgaJson(SAAS_MODEL));
    expect(reparsedFromJson.types).toEqual(SAAS_MODEL.types);
    expect(reparsedFromJson.conditions).toEqual(SAAS_MODEL.conditions);
  });

  test("supports self-recursive entities (nested folders) and eager CEL validation", async () => {
    expect(() =>
      cond("broken_var", {
        params: { now: t.timestamp() },
        expr: "now < undeclared_expiry",
      }),
    ).toThrow(ModelParseError);

    expect(() =>
      cond("broken_syntax", {
        params: { x: t.int() },
        expr: "x ==",
      }),
    ).toThrow(ModelParseError);

    const afterCutoff = cond("after_cutoff", {
      params: { now: t.timestamp() },
      expr: (p) =>
        cel.and(p.now.gte(cel.timestamp("2026-01-01T00:00:00Z")), p.now.getFullYear().eq(2026)),
    });
    expect(afterCutoff.def.expression).toContain('timestamp("2026-01-01T00:00:00Z")');

    const folder = entity("folder", (self) => ({
      parent: r.direct(self),
      viewer: r.direct(user).or(self.rel("viewer").from("parent")),
    }));
    const folderModel = defineModel({ user, folder });

    const authz = createWarded(folderModel);
    await authz.syncModel("acme");
    await authz.write({
      tenantId: "acme",
      writes: [
        folder("root").viewer.grant(user("alice")),
        folder("child").parent.grant(folder("root")),
      ],
    });

    const canViewChild = await authz.check({
      tenantId: "acme",
      user: user("alice"),
      target: folder("child").viewer,
    });
    expect(canViewChild.allowed).toBe(true);
  });

  it.effect("runs zero-string end-to-end operations via Warded.forModel()", () =>
    Effect.gen(function* () {
      const authz = yield* Warded.forModel(SAAS_MODEL);
      yield* authz.syncModel("acme");

      const { consistencyToken } = yield* authz.write({
        tenantId: "acme",
        writes: [
          organization("acme").owner.grant(user("alice")),
          document("q4").org.grant(organization("acme")),
          team("core").org.grant(organization("acme")),
          team("core").member.grant(user("carol")),
          document("roadmap").viewer.grant(team("core").member),
          document("secret").viewer.grant(
            user("bob"),
            activeGrant({ expires_at: "2026-12-31T00:00:00Z" }),
          ),
        ],
      });

      // Inherited TTU + computed relation check with entity target handle
      const aliceQ4 = yield* authz.check({
        tenantId: "acme",
        target: document("q4").viewer,
        user: user("alice"),
        minConsistencyToken: consistencyToken,
      });
      expect(aliceQ4.allowed).toBe(true);

      // Userset indirection check via `allowed()`
      const carolRoadmap = yield* authz.allowed({
        tenantId: "acme",
        target: document("roadmap").viewer,
        user: user("carol"),
      });
      expect(carolRoadmap.allowed).toBe(true);

      // Typed CEL condition check (satisfied vs unsatisfied)
      const bobAllowed = yield* authz.check({
        tenantId: "acme",
        target: document("secret").viewer,
        user: user("bob"),
        context: {
          now: "2026-06-01T00:00:00Z",
          ip: "10.20.30.40",
          roles: ["viewer", "eng"],
        },
      });
      expect(bobAllowed.allowed).toBe(true);

      const bobWrongIp = yield* authz.check({
        tenantId: "acme",
        target: document("secret").viewer,
        user: user("bob"),
        context: {
          now: "2026-06-01T00:00:00Z",
          ip: "192.168.1.1",
          roles: ["eng"],
        },
      });
      expect(bobWrongIp.allowed).toBe(false);

      // Exclusion (`butNot("blocked")`) denies alice and causes `allowed()` to fail with UnauthorizedError
      yield* authz.write({
        tenantId: "acme",
        writes: [document("q4").blocked.grant(user("alice"))],
      });
      const deniedErr = yield* Effect.flip(
        authz.allowed({
          tenantId: "acme",
          target: document("q4").viewer,
          user: user("alice"),
        }),
      );
      expect(deniedErr).toBeInstanceOf(UnauthorizedError);

      // batchCheck with entity targets
      const batch = yield* authz.batchCheck({
        tenantId: "acme",
        checks: [
          { correlationId: "c1", target: document("q4").viewer, user: user("alice") },
          { correlationId: "c2", target: document("roadmap").viewer, user: user("carol") },
        ],
      });
      expect(batch.results["c1"]).toMatchObject({ allowed: false });
      expect(batch.results["c2"]).toMatchObject({ allowed: true });

      // listObjects + streamListObjects with `target: document.viewer`
      const listed = yield* authz.listObjects({
        tenantId: "acme",
        user: user("carol"),
        target: document.viewer,
      });
      expect(listed.objects.map(formatObjectRef)).toEqual(["document:roadmap"]);

      const streamed = yield* Stream.runCollect(
        authz.streamListObjects({
          tenantId: "acme",
          user: user("carol"),
          target: document.viewer,
        }),
      );
      expect(streamed.map(formatObjectRef)).toEqual(["document:roadmap"]);

      // listUsers with entity filter handles (`filters: [user]`)
      const users = yield* authz.listUsers({
        tenantId: "acme",
        target: document("roadmap").viewer,
        filters: [user],
      });
      expect(users.users.map(formatUserRef).sort()).toEqual(["user:alice", "user:carol"]);

      // expand with entity target
      const expanded = yield* authz.expand({
        tenantId: "acme",
        target: document("roadmap").viewer,
      });
      expect(expanded.tree.kind).toBe("difference");
    }).pipe(Effect.provide(WardedMemoryLive)),
  );

  test("extendModel, reduceModel, and diffModels evolve schemas safely and enforce Lean O11 fail-closed", async () => {
    const base = defineModel({ user, organization });

    const billingCond = cond("same_region", {
      params: { region: t.string(), expected: t.string() },
      expr: (p) => p.region.eq(p.expected),
    });

    const invoice = entity("invoice", {
      org: r.direct(organization),
      viewer: r
        .direct(user.when(billingCond))
        .or(r.rel("billing_admin", { from: "org" })),
    });

    // 1. Extend base model with a new relation on `organization` + a new `invoice` entity
    const extended = extendModel(base, {
      organization: {
        billing_admin: r.direct(user).or("owner"),
      },
      invoice,
    });

    const extDiff = diffModels(base, extended);
    expect(extDiff.breaking).toBe(false);
    expect(extDiff.addedTypes).toEqual(["invoice"]);
    expect(extDiff.addedRelations).toEqual([{ typeName: "organization", relation: "billing_admin" }]);
    expect(extDiff.addedConditions).toEqual(["same_region"]);

    // 2. Reduce `SAAS_MODEL` by dropping `team` + `document.blocked` while rewriting `document.viewer`
    const reduced = reduceModel(SAAS_MODEL, {
      omitTypes: ["team"],
      omitRelations: {
        document: ["team", "blocked"],
      },
      replace: {
        document: {
          viewer: r.direct(user, user.wildcard).or(organization.member.from("org")),
        },
      },
    });

    const redDiff = diffModels(SAAS_MODEL, reduced);
    expect(redDiff.breaking).toBe(true);
    expect(redDiff.removedTypes).toEqual(["team"]);
    expect(redDiff.removedRelations).toContainEqual({ typeName: "document", relation: "blocked" });
    expect(redDiff.changedRewrites).toContainEqual({ typeName: "document", relation: "viewer" });

    // Runtime rejection if reducing leaves a dangling reference
    expect(() =>
      reduceModel(SAAS_MODEL, {
        omitTypes: ["team"],
      } as any),
    ).toThrow(ModelValidationError);

    // 3. Live fail-closed verification (Lean O11):
    // Grant via team#member under SAAS_MODEL, then publish `reduced` -> leftover team tuple stops granting access!
    const authz = createWarded(SAAS_MODEL);
    await authz.syncModel("acme");
    await authz.write({
      tenantId: "acme",
      writes: [
        team("core").member.grant(user("carol")),
        document("roadmap").viewer.grant(team("core").member),
        document("roadmap").viewer.grant(user("alice")),
      ],
    });
    expect(
      (await authz.check({ tenantId: "acme", user: user("carol"), target: document("roadmap").viewer }))
        .allowed,
    ).toBe(true);

    // Publish reduced model onto the same tenant (simulating schema contraction in production)
    await authz.raw.writeAuthorizationModel("acme", reduced).pipe(Effect.runPromise);

    // Leftover team#member tuple is ignored (fail-closed!), while direct user tuple still works
    expect(
      (await authz.check({ tenantId: "acme", user: user("carol"), target: document("roadmap").viewer }))
        .allowed,
    ).toBe(false);
    expect(
      (await authz.check({ tenantId: "acme", user: user("alice"), target: document("roadmap").viewer }))
        .allowed,
    ).toBe(true);
  });

  test("plain async createWarded(model) works with zero Effect code and unwraps UnauthorizedError", async () => {
    const authz = createWarded(SAAS_MODEL);
    try {
      await authz.syncModel("acme");
      const { consistencyToken } = await authz.write({
        tenantId: "acme",
        writes: [
          organization("acme").owner.grant(user("alice")),
          document("q4").org.grant(organization("acme")),
          document("public").viewer.grant(user.wildcard),
        ],
      });

      const res = await authz.check({
        tenantId: "acme",
        target: document("q4").viewer,
        user: user("alice"),
        minConsistencyToken: consistencyToken,
      });
      expect(res.allowed).toBe(true);

      const pubRes = await authz.allowed({
        tenantId: "acme",
        target: document("public").viewer,
        user: user("anyone"),
      });
      expect(pubRes.allowed).toBe(true);

      const streamed: string[] = [];
      for await (const obj of authz.streamListObjects({
        tenantId: "acme",
        user: user("alice"),
        target: document.viewer,
      })) {
        streamed.push(formatObjectRef(obj));
      }
      expect(streamed.sort()).toEqual(["document:public", "document:q4"]);

      // UnauthorizedError is thrown directly (not wrapped in FiberFailure)
      await expect(
        authz.allowed({
          tenantId: "acme",
          target: document("q4").viewer,
          user: user("intruder"),
        }),
      ).rejects.toBeInstanceOf(UnauthorizedError);
    } finally {
      await authz.dispose();
    }
  });

  test("compile-time type checks reject invalid grants, models, reductions, and queries", () => {
    const _typeAssertions = (
      authz: ReturnType<typeof createWarded<typeof SAAS_MODEL>>,
    ) => {
      // 1. Entity `.grant(...)` rejects wrong user type and wrong condition
      // @ts-expect-error organization#owner only allows user, not document
      organization("acme").owner.grant(document("q4"));
      // @ts-expect-error organization#owner does not accept a condition
      organization("acme").owner.grant(user("alice"), activeGrant());
      // @ts-expect-error expires_at must be a timestamp string, not number
      document("q4").viewer.grant(user("bob"), activeGrant({ expires_at: 12345 }));

      // 2. Model definition catches unknown direct target, unknown computed relation, unknown userset, unknown tupleset
      defineModel({
        user: {},
        doc: {
          // @ts-expect-error "usr" is not a defined type
          viewer: r.direct("usr"),
        },
      });

      defineModel({
        user: {},
        doc: {
          owner: r.direct("user"),
          // @ts-expect-error "ownr" does not exist on doc
          viewer: r.direct("user").or("ownr"),
        },
      });

      defineModel({
        user: {},
        team: { member: r.direct("user") },
        doc: {
          // @ts-expect-error "team#membr" is not a valid userset relation
          viewer: r.direct("team#membr"),
        },
      });

      defineModel({
        user: {},
        org: { member: r.direct("user") },
        doc: {
          org: r.direct("org"),
          // @ts-expect-error "orgg" is not a relation on doc
          viewer: r.rel("member", { from: "orgg" }),
        },
      });

      // 3. `reduceModel` rejects dangling references at compile time
      reduceModel(
        SAAS_MODEL,
        // @ts-expect-error omitting "team" leaves dangling reference in document.team & document.viewer
        { omitTypes: ["team"] },
      );

      // 4. Typed CEL builder rejects wrong methods on parameter types
      cond("bad_cel", {
        params: { now: t.timestamp(), ip: t.ipaddress() },
        expr: (p) =>
          // @ts-expect-error timestamp does not have inCidr()
          p.now.inCidr("10.0.0.0/8"),
      });

      // 5. Correlated check / allowed / listObjects / listUsers reject mismatches
      authz.check({
        tenantId: "acme",
        object: "document:q4",
        // @ts-expect-error "owner" does not exist on "document"
        relation: "owner",
        user: user("alice"),
      });

      authz.listObjects({
        tenantId: "acme",
        user: user("alice"),
        type: "document",
        // @ts-expect-error "owner" is not a relation on "document"
        relation: "owner",
      });

      authz.listUsers({
        tenantId: "acme",
        target: document("q4").viewer,
        // @ts-expect-error "ghost" is not a type in the model
        filters: ["ghost"],
      });
    };

    expect(typeof _typeAssertions).toBe("function");
  });

  test("hardening regressions: ternary chaining, CEL sandbox, DSL/JSON validation, consistency, and mutable arrays", async () => {
    // 1. makeBoolExpr.then preserves ternary code across chained methods
    const regionalLimit = cond("regional_limit", {
      params: { is_eu: t.bool(), eu_limit: t.int(), us_limit: t.int(), amount: t.int() },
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

    // 2. Reserved relation names and conflicting condition parameter signatures are rejected
    expect(() => entity("bad", { name: r.direct(user) } as any)).toThrow(ModelValidationError);
    expect(() => user("alice:forged")).toThrow(ModelParseError);
    const cInt = cond("dup_cond", { params: { x: t.int() }, expr: (p) => p.x.eq(p.x) });
    const cStr = cond("dup_cond", { params: { x: t.string() }, expr: (p) => p.x.eq(p.x) });
    const conflictEntity = entity("conflict", {
      viewer: r.direct(user.when(cInt), user.when(cStr)),
    });
    expect(() => defineModel({ user, conflict: conflictEntity })).toThrow(ModelValidationError);

    // 3. CEL sandbox: prototype isolation, private Symbol branding, ReDoS rejection, strict RFC 3339, negative uint, unary depth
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
    // Linear-time Thompson NFA handles pathological backtracking patterns fast without ReDoS
    // and rejects unsupported lookarounds, backreferences, and oversized state graphs.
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
    expect(
      evaluateConditionExpression(
        {
          name: "nfa_match",
          parameters: { s: { typeName: "string" }, pat: { typeName: "string" } },
          expression: "s.matches(pat)",
        },
        { s: "a".repeat(30), pat: "^(a|aa){25}$" },
      ),
    ).toEqual({ outcome: "satisfied" });
    expect(performance.now() - t0).toBeLessThan(200);
    for (const badPat of ["(?=a)", "(a)\\1", "a{2000}", "\\p{L}", "\\Z", "\\cA", "\\07", "\\xZZ"]) {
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
    // Verify RE2 anchors (\A, \z, \b, \B) and hex/unicode escapes (\xHH, \uHHHH) work accurately
    const evalMatch = (s: string, pat: string) =>
      evaluateConditionExpression(
        {
          name: "nfa_escapes",
          parameters: { s: { typeName: "string" }, pat: { typeName: "string" } },
          expression: "s.matches(pat)",
        },
        { s, pat },
      );
    expect(evalMatch("A", "^\\x41$")).toEqual({ outcome: "satisfied" });
    expect(evalMatch("x41", "^\\x41$")).toEqual({ outcome: "unsatisfied" });
    expect(evalMatch("A", "^\\u0041$")).toEqual({ outcome: "satisfied" });
    expect(evalMatch(" ", "^[\\x20-\\x7e]+$")).toEqual({ outcome: "satisfied" });
    expect(evalMatch("/public/", "\\A/public/\\z")).toEqual({ outcome: "satisfied" });
    expect(evalMatch("foo/A/public/", "\\A/public/")).toEqual({ outcome: "unsatisfied" });
    expect(evalMatch("a foo b", "\\bfoo\\b")).toEqual({ outcome: "satisfied" });
    expect(evalMatch("foobar", "\\bfoo\\b")).toEqual({ outcome: "unsatisfied" });
    expect(
      evaluateConditionExpression(
        { name: "tz", parameters: { ts: { typeName: "timestamp" } }, expression: "ts == ts" },
        { ts: "2026-01-01T00:00:00" },
      ).outcome,
    ).toBe("error");
    expect(
      evaluateConditionExpression(
        { name: "neg_uint", parameters: {}, expression: "uint(-1) >= 0" },
        {},
      ).outcome,
    ).toBe("error");
    expect(
      evaluateConditionExpression(
        { name: "deep_unary", parameters: { b: { typeName: "bool" } }, expression: "!".repeat(80) + "b" },
        { b: true },
      ).outcome,
    ).toBe("error");

    // 4. DSL mixed operator parenthesization & braces inside CEL string literals + OpenFGA JSON strictness
    expect(() =>
      parseDsl(
        "model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define a: [user]\n    define b: [user]\n    define c: a or b and a\n",
      ),
    ).toThrow(ModelParseError);
    const braced = parseDsl(
      `model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define viewer: [user with has_braces]\ncondition has_braces(s: string) {\n  s == "{ok}"\n}\n`,
    );
    expect(validateModel(braced)).toEqual([]);
    expect(() =>
      fromOpenFgaJson({
        schema_version: "1.1",
        type_definitions: [
          {
            type: "doc",
            relations: { viewer: { this: {}, computedUserset: { relation: "viewer" } } },
          },
        ],
      }),
    ).toThrow(ModelParseError);

    // 5. write() requires model when validate !== false; minConsistencyToken & strict pagination enforced
    const authz = createWarded(SAAS_MODEL);
    await expect(
      authz.write({ tenantId: "uninitialized", writes: [organization("acme").owner.grant(user("alice"))] }),
    ).rejects.toBeInstanceOf(WardedValidationError);
    await authz.syncModel("acme");
    await expect(
      authz.check({
        tenantId: "acme",
        user: user("alice"),
        target: organization("acme").owner,
        minConsistencyToken: 5,
      }),
    ).rejects.toBeInstanceOf(WardedValidationError);
    await expect(
      authz.read({ tenantId: "acme", continuationToken: "not-a-number" }),
    ).rejects.toBeInstanceOf(WardedValidationError);

    // 6. Non-frozen mutable tuple array interior mutation does not return stale index decisions
    const mkTuple = (uid: string, rel: string) => ({
      object: { typeName: "organization", id: "acme" },
      relation: rel,
      user: { kind: "direct" as const, ref: { typeName: "user", id: uid } },
    });
    const mutableTuples = [
      mkTuple("alice", "owner"),
      mkTuple("bob", "member"),
      mkTuple("carol", "member"),
    ];
    expect(
      checkStrict(
        SAAS_MODEL,
        mutableTuples,
        { kind: "direct", ref: { typeName: "user", id: "bob" } },
        { typeName: "organization", id: "acme" },
        "member",
      ).allowed,
    ).toBe(true);
    mutableTuples[1] = mkTuple("dave", "member");
    expect(
      checkStrict(
        SAAS_MODEL,
        mutableTuples,
        { kind: "direct", ref: { typeName: "user", id: "bob" } },
        { typeName: "organization", id: "acme" },
        "member",
      ).allowed,
    ).toBe(false);
    expect(
      checkStrict(
        SAAS_MODEL,
        mutableTuples,
        { kind: "direct", ref: { typeName: "user", id: "dave" } },
        { typeName: "organization", id: "acme" },
        "member",
      ).allowed,
    ).toBe(true);

    // 7. validateModel catches malformed CEL, unsupported static regex literals, and prototype condition names
    const badCelModel = parseDsl(
      `model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define viewer: [user with bad_cel]\ncondition bad_cel(s: string) {\n  s == "unterminated\n}\n`,
    );
    const badCelIssues = validateModel(badCelModel);
    expect(badCelIssues.length).toBeGreaterThan(0);
    expect(badCelIssues[0]).toContain("bad_cel");

    const badRegexModel = parseDsl(
      `model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define viewer: [user with bad_re]\ncondition bad_re(s: string) {\n  s.matches("(?=bad)")\n}\n`,
    );
    expect(validateModel(badRegexModel).length).toBeGreaterThan(0);

    const protoCondModel = fromOpenFgaJson({
      schema_version: "1.1",
      type_definitions: [
        { type: "user" },
        {
          type: "doc",
          relations: { viewer: { this: {} } },
          metadata: {
            relations: {
              viewer: { directly_related_user_types: [{ type: "user", condition: "toString" }] },
            },
          },
        },
      ],
      conditions: {
        real_cond: { name: "real_cond", expression: "x == 1", parameters: { x: { type_name: "TYPE_NAME_INT" } } },
      },
    });
    expect(validateModel(protoCondModel).some((msg) => msg.includes("toString"))).toBe(true);

    // 8. ReadonlyTupleIndex facade has zero own symbols, no public getBucket, and returns frozen copies
    const idx = new TupleIndex();
    for (const tuple of mutableTuples) idx.add(tuple);
    expect("getBucket" in idx).toBe(false);
    const ro = asReadonlyTupleIndex(idx);
    expect("getBucket" in ro).toBe(false);
    expect(Object.getOwnPropertySymbols(ro)).toEqual([]);
    const copied = ro.getTuples({ typeName: "organization", id: "acme" }, "member") as unknown[];
    expect(Object.isFrozen(copied[0])).toBe(true);
    copied.pop();
    expect(ro.getTuples({ typeName: "organization", id: "acme" }, "member").length).toBe(2);

    // 8b. Malformed or deeply nested $expression parameter types return conditionError (never uncaught)
    const inlineModel = parseDsl(
      `model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define viewer: [user with $expression]\n`,
    );
    const badExprTuple = {
      object: { typeName: "doc", id: "1" },
      relation: "viewer",
      user: { kind: "direct" as const, ref: { typeName: "user", id: "alice" } },
      condition: {
        name: "$expression",
        context: { expression: "x == 'ok'", parameters: { x: "list<string" } },
      },
    };
    expect(() =>
      checkStrict(
        inlineModel,
        [badExprTuple],
        { kind: "direct", ref: { typeName: "user", id: "alice" } },
        { typeName: "doc", id: "1" },
        "viewer",
        undefined,
        undefined,
        { x: "ok" },
      ),
    ).toThrow(WardedValidationError);
    const deepExprTuple = {
      ...badExprTuple,
      condition: {
        name: "$expression",
        context: {
          expression: "x == 'ok'",
          parameters: { x: "list<".repeat(70) + "string" + ">".repeat(70) },
        },
      },
    };
    expect(() =>
      checkStrict(
        inlineModel,
        [deepExprTuple],
        { kind: "direct", ref: { typeName: "user", id: "alice" } },
        { typeName: "doc", id: "1" },
        "viewer",
        undefined,
        undefined,
        { x: "ok" },
      ),
    ).toThrow(WardedValidationError);

    // 9. batchCheck rejects duplicate/empty correlationId and handles __proto__ safely
    await expect(
      authz.batchCheck({
        tenantId: "acme",
        checks: [
          { correlationId: "dup", user: user("alice"), target: organization("acme").owner },
          { correlationId: "dup", user: user("bob"), target: organization("acme").owner },
        ],
      }),
    ).rejects.toBeInstanceOf(WardedValidationError);
    await expect(
      authz.batchCheck({
        tenantId: "acme",
        checks: [{ correlationId: "", user: user("alice"), target: organization("acme").owner }],
      }),
    ).rejects.toBeInstanceOf(WardedValidationError);
    const protoBatch = await authz.batchCheck({
      tenantId: "acme",
      checks: [
        { correlationId: "__proto__", user: user("alice"), target: organization("acme").owner },
      ],
    });
    expect(Object.getPrototypeOf(protoBatch.results)).toBeNull();
    expect(protoBatch.results["__proto__"]).toEqual({ allowed: false, outcome: "denied" });
  });

  test("hardens CEL precedence, regex work budget, strict escapes/macros/conversions, deep-frozen snapshots, and prototype-safe DSL", async () => {
    // 1. OpenFGA tuple-context precedence: persisted tuple values override overlapping request context
    const precedenceModel = parseDsl(
      `model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define viewer: [user with grant, user with $expression]\ncondition grant(current: string, limit: string) {\n  current == limit\n}\n`,
    );
    const precClient = createWarded(precedenceModel);
    try {
      await precClient.syncModel("t1");
      await precClient.write({
        tenantId: "t1",
        writes: [
          {
            user: "user:bob",
            relation: "viewer",
            object: "doc:named",
            condition: { name: "grant", context: { limit: "tuple-value" } },
          },
          {
            user: "user:bob",
            relation: "viewer",
            object: "doc:inline",
            condition: {
              name: "$expression",
              context: {
                expression: "current == limit",
                parameters: { current: "string", limit: "string" },
                limit: "tuple-value",
              },
            },
          },
        ],
      });

      // Attacker supplies overlapping `limit` in Check, ListObjects, and ListUsers: tuple wins
      expect(
        (
          await precClient.check({
            tenantId: "t1",
            user: "user:bob",
            relation: "viewer",
            object: "doc:named",
            context: { current: "x", limit: "x" },
          })
        ).allowed,
      ).toBe(false);
      expect(
        (
          await precClient.check({
            tenantId: "t1",
            user: "user:bob",
            relation: "viewer",
            object: "doc:inline",
            context: { current: "x", limit: "x" },
          })
        ).allowed,
      ).toBe(false);
      expect(
        (
          await precClient.listObjects({
            tenantId: "t1",
            user: "user:bob",
            relation: "viewer",
            type: "doc",
            context: { current: "x", limit: "x" },
          })
        ).objects,
      ).toEqual([]);
      expect(
        (
          await precClient.listUsers({
            tenantId: "t1",
            object: "doc:named",
            relation: "viewer",
            filters: [{ typeName: "user" }],
            context: { current: "x", limit: "x" },
          })
        ).users,
      ).toEqual([]);

      // Matching the persisted tuple value succeeds even if request also passes another limit
      expect(
        (
          await precClient.check({
            tenantId: "t1",
            user: "user:bob",
            relation: "viewer",
            object: "doc:named",
            context: { current: "tuple-value", limit: "ignored" },
          })
        ).allowed,
      ).toBe(true);
      expect(
        (
          await precClient.listObjects({
            tenantId: "t1",
            user: "user:bob",
            relation: "viewer",
            type: "doc",
            context: { current: "tuple-value", limit: "ignored" },
          })
        ).objects.map(formatObjectRef),
      ).toEqual(["doc:named", "doc:inline"]);

      // 2. Per-evaluation regex work budget blocks nested-macro regex CPU bombs immediately
      await precClient.write({
        tenantId: "t1",
        writes: [
          {
            user: "user:mallory",
            relation: "viewer",
            object: "doc:bomb",
            condition: {
              name: "$expression",
              context: {
                expression: "l.exists(a, l.exists(b, s.matches('(a?){150}a{150}c$')))",
                parameters: { l: "list<string>", s: "string" },
                l: Array.from({ length: 12 }, (_, i) => String(i)),
                s: "a".repeat(4000),
              },
            },
          },
        ],
      });
      const tStart = performance.now();
      await expect(
        precClient.check({
          tenantId: "t1",
          user: "user:mallory",
          relation: "viewer",
          object: "doc:bomb",
        }),
      ).rejects.toBeInstanceOf(WardedValidationError);
      expect(performance.now() - tStart).toBeLessThan(200);

      // 3. Tuple condition context enforces size cap and supported value domain at write boundary
      await expect(
        precClient.write({
          tenantId: "t1",
          writes: [
            {
              user: "user:alice",
              relation: "viewer",
              object: "doc:huge",
              condition: {
                name: "grant",
                context: { limit: "x".repeat(MAX_TUPLE_CONDITION_CONTEXT_BYTES + 10) },
              },
            },
          ],
        }),
      ).rejects.toBeInstanceOf(WardedValidationError);

      const cyclic: Record<string, unknown> = { limit: "ok" };
      cyclic.self = cyclic;
      for (const badCtx of [
        { limit: Number.NaN },
        { limit: () => "fn" },
        { limit: new Map() },
        cyclic,
      ]) {
        await expect(
          precClient.write({
            tenantId: "t1",
            writes: [
              {
                user: "user:alice",
                relation: "viewer",
                object: "doc:badctx",
                condition: { name: "grant", context: badCtx },
              },
            ],
          }),
        ).rejects.toBeInstanceOf(WardedValidationError);
      }
    } finally {
      await precClient.dispose();
    }

    // 4. Strict CEL macro predicates, escapes, raw strings, conversions, structural map equality, and regex syntax
    const evalExpr = (expression: string, ctx: Record<string, unknown> = {}, params: Record<string, { typeName: string }> = {}) =>
      evaluateConditionExpression({ name: "c", parameters: params, expression }, ctx);

    for (const nonBoolMacro of [
      "[1, 2].exists(x, x)",
      "['a'].all(x, x)",
      "size([1, 0].filter(x, x)) == 1",
      "[1].exists_one(x, x)",
    ]) {
      expect(evalExpr(nonBoolMacro).outcome).toBe("error");
    }

    expect(evalExpr("'\\x41' == 'A'")).toEqual({ outcome: "satisfied" });
    expect(evalExpr("'\\u0041' == 'A'")).toEqual({ outcome: "satisfied" });
    expect(evalExpr("'\\101' == 'A'")).toEqual({ outcome: "satisfied" });
    expect(evalExpr("'123'.matches(r'^\\d+$')")).toEqual({ outcome: "satisfied" });
    expect(evalExpr("'123'.matches('^\\\\d+$')")).toEqual({ outcome: "satisfied" });
    expect(evalExpr("'1'.matches('^\\d$')").outcome).toBe("error");

    expect(evalExpr("{'a': 1, 'b': [2, 3]} == {'b': [2, 3], 'a': 1}")).toEqual({
      outcome: "satisfied",
    });
    expect(evalExpr("{'a': 1} == {'a': 2}")).toEqual({ outcome: "unsatisfied" });

    expect(evalExpr("int('42') == 42")).toEqual({ outcome: "satisfied" });
    expect(evalExpr("string(timestamp('2024-01-01T00:00:00Z')) == '2024-01-01T00:00:00.000Z'")).toEqual({
      outcome: "satisfied",
    });
    expect(evalExpr("string(ipaddress('10.0.0.1')) == '10.0.0.1'")).toEqual({ outcome: "satisfied" });
    for (const badConv of [
      "int('') == 0",
      "int([]) == 0",
      "uint('-1') == 0",
      "double('abc') == 0",
      "string({'a': 1}) == 'x'",
    ]) {
      expect(evalExpr(badConv).outcome).toBe("error");
    }

    for (const badRegex of ["[[:alpha:]]", "[^[:digit:]]", "a**", "a*+", "a{1,2}+", "a{2}{3}", "{2}a"]) {
      expect(
        evalExpr("s.matches(pat)", { s: "aa", pat: badRegex }, {
          s: { typeName: "string" },
          pat: { typeName: "string" },
        }).outcome,
      ).toBe("error");
    }
    expect(
      validateModel(
        parseDsl(
          `model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define viewer: [user with bad_posix]\ncondition bad_posix(s: string) {\n  s.matches("[[:alpha:]]")\n}\n`,
        ),
      ).length,
    ).toBeGreaterThan(0);

    // Inline $expression rejects trailing syntax after generic '>'
    const inlineModel = parseDsl(
      `model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define viewer: [user with $expression]\n`,
    );
    expect(() =>
      checkStrict(
        inlineModel,
        [
          {
            object: { typeName: "doc", id: "1" },
            relation: "viewer",
            user: { kind: "direct", ref: { typeName: "user", id: "alice" } },
            condition: {
              name: "$expression",
              context: { expression: "x == ['a']", parameters: { x: "list<string>garbage" } },
            },
          },
        ],
        { kind: "direct", ref: { typeName: "user", id: "alice" } },
        { typeName: "doc", id: "1" },
        "viewer",
        undefined,
        undefined,
        { x: ["a"] },
      ),
    ).toThrow(WardedValidationError);

    // 5. Deep-immutable snapshots & store ingestion: nested condition context cannot be mutated
    const memStore = makeMemoryTupleStore();
    const callerList = ["10.0.0.1"];
    const callerNested = { k: "v" };
    await Effect.runPromise(
      memStore.mutate("t_iso", {
        writes: [
          {
            object: { typeName: "doc", id: "1" },
            relation: "viewer",
            user: { kind: "direct", ref: { typeName: "user", id: "alice" } },
            condition: { name: "grant", context: { allowed: callerList, nested: callerNested } },
          },
        ],
      }),
    );
    callerList.push("6.6.6.6");
    callerNested.k = "tampered";
    const snap = await Effect.runPromise(memStore.getSnapshotIndex!("t_iso"));
    const byObj = snap.index.getTuples({ typeName: "doc", id: "1" }, "viewer");
    const byUser = snap.index.getByUserKey("user:alice");
    for (const tuple of [byObj[0]!, byUser[0]!]) {
      const ctx = tuple.condition!.context as { allowed: string[]; nested: { k: string } };
      expect(ctx.allowed).toEqual(["10.0.0.1"]);
      expect(ctx.nested).toEqual({ k: "v" });
      expect(Object.isFrozen(ctx)).toBe(true);
      expect(Object.isFrozen(ctx.allowed)).toBe(true);
      expect(Object.isFrozen(ctx.nested)).toBe(true);
      expect(() => ctx.allowed.push("9.9.9.9")).toThrow(TypeError);
      expect(() => {
        ctx.nested.k = "mutated";
      }).toThrow(TypeError);
    }

    // Direct TupleIndex wrapped with asReadonlyTupleIndex also isolates nested context
    const rawIdx = new TupleIndex();
    const rawArr = ["a"];
    rawIdx.add({
      object: { typeName: "doc", id: "2" },
      relation: "viewer",
      user: { kind: "direct", ref: { typeName: "user", id: "bob" } },
      condition: { name: "grant", context: { items: rawArr } },
    });
    const roView = asReadonlyTupleIndex(rawIdx);
    const viewedItems = (roView.getTuples({ typeName: "doc", id: "2" }, "viewer")[0]!.condition!.context as {
      items: string[];
    }).items;
    expect(Object.isFrozen(viewedItems)).toBe(true);
    expect(() => viewedItems.push("b")).toThrow(TypeError);
    expect(rawArr).toEqual(["a"]);

    // Internal evaluators accept ReadonlyTupleIndex cleanly (unwrapping via WeakMap)
    const simpleModel = parseDsl(
      `model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define viewer: [user]\n`,
    );
    await Effect.runPromise(
      memStore.mutate("t_eval", {
        writes: [
          {
            object: { typeName: "doc", id: "d1" },
            relation: "viewer",
            user: { kind: "direct", ref: { typeName: "user", id: "alice" } },
          },
        ],
      }),
    );
    const evalSnap = await Effect.runPromise(memStore.getSnapshotIndex!("t_eval"));
    expect(
      collectReverseReachableObjects(
        simpleModel,
        evalSnap.index,
        undefined,
        { kind: "direct", ref: { typeName: "user", id: "alice" } },
        "doc",
        "viewer",
      ).map(formatObjectRef),
    ).toEqual(["doc:d1"]);
    expect(expandWithIndex(simpleModel, evalSnap.index, undefined, { typeName: "doc", id: "d1" }, "viewer").kind).toBe(
      "leaf",
    );
    expect(
      listUsersStrictWithIndex(simpleModel, evalSnap.index, { typeName: "doc", id: "d1" }, "viewer", [
        { typeName: "user" },
      ]).map(formatUserRef),
    ).toEqual(["user:alice"]);

    // Direct MemoryTupleStore.mutate rejects unsupported condition context values
    const badStoreExit = await Effect.runPromise(
      Effect.exit(
        memStore.mutate("t_iso", {
          writes: [
            {
              object: { typeName: "doc", id: "bad" },
              relation: "viewer",
              user: { kind: "direct", ref: { typeName: "user", id: "eve" } },
              condition: { name: "grant", context: { bad: new Set([1]) } },
            },
          ],
        }),
      ),
    );
    expect(badStoreExit._tag).toBe("Failure");
    if (badStoreExit._tag === "Failure") {
      expect(String(badStoreExit.cause)).toContain("Unsupported value type");
    }
    expect(StoreError).toBeDefined();

    // 6. DSL prototype safety & nesting bounds
    const modToString = composeModularDsl([
      `model\n  schema 1.2\nmodule core\ntype user\ntype doc\n  relations\n    define viewer: [user with toString]\ncondition toString(x: string) {\n  x == "ok"\n}\n`,
    ]);
    expect(Object.getPrototypeOf(modToString.conditions)).toBeNull();
    expect(Object.hasOwn(modToString.conditions!, "toString")).toBe(true);
    expect(() =>
      composeModularDsl([
        `model\n  schema 1.2\nmodule a\ntype user\ncondition toString(x: string) {\n  x == "1"\n}\n`,
        `module b\ntype doc\ncondition toString(x: string) {\n  x == "2"\n}\n`,
      ]),
    ).toThrow(ModelParseError);

    const protoDsl = parseDsl(
      `model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define viewer: [user with __proto__]\ncondition __proto__(__proto__: string) {\n  __proto__ == "ok"\n}\n`,
    );
    expect(Object.getPrototypeOf(protoDsl.conditions)).toBeNull();
    expect(Object.hasOwn(protoDsl.conditions!, "__proto__")).toBe(true);
    expect(Object.getPrototypeOf(protoDsl.conditions!["__proto__"]!.parameters)).toBeNull();
    expect(Object.hasOwn(protoDsl.conditions!["__proto__"]!.parameters, "__proto__")).toBe(true);

    const jsonToStringRel = fromOpenFgaJson({
      schema_version: "1.1",
      type_definitions: [
        { type: "user" },
        {
          type: "doc",
          relations: { toString: { this: {} } },
          metadata: { relations: {} },
        },
      ],
    });
    expect(jsonToStringRel.types[1]!.relations[0]!.name).toBe("toString");

    expect(() =>
      parseDsl(
        `model\n  schema 1.1\ntype user\ncondition bad(x: list<string>garbage) {\n  size(x) > 0\n}\n`,
      ),
    ).toThrow(ModelParseError);
    expect(() =>
      parseDsl(
        `model\n  schema 1.1\ntype user\ncondition deep(x: ${"list<".repeat(70)}string${">".repeat(70)}) {\n  size(x) > 0\n}\n`,
      ),
    ).toThrow(ModelParseError);
    expect(() =>
      parseDsl(
        `model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define a: [user]\n    define b: ${"(".repeat(70)}a${")".repeat(70)}\n`,
      ),
    ).toThrow(ModelParseError);
    let deepJsonExpr: Record<string, unknown> = { this: {} };
    for (let i = 0; i < 70; i++) {
      deepJsonExpr = { union: { child: [deepJsonExpr] } };
    }
    expect(() =>
      fromOpenFgaJson({
        schema_version: "1.1",
        type_definitions: [{ type: "doc", relations: { viewer: deepJsonExpr } }],
      }),
    ).toThrow(ModelParseError);
  });

  test("enforces CEL method arity, finite arithmetic, work budgets, string-keyed maps, lower-bound context sizing, balanced DSL trees, and descriptive tuple errors", async () => {
    // 1. Strict method arity (0-arg UTC-only timestamp accessors and size()) rejected both eagerly and at runtime
    const tzModel = parseDsl(
      `model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define viewer: [user with office_hours]\ncondition office_hours(ts: timestamp) {\n  ts.getHours("America/Los_Angeles") >= 9 && ts.getHours("America/Los_Angeles") < 17\n}\n`,
    );
    expect(validateModel(tzModel).length).toBeGreaterThan(0);

    const evalExpr = (
      expression: string,
      ctx: Record<string, unknown> = {},
      params: Record<string, { typeName: string }> = {},
    ) => evaluateConditionExpression({ name: "c", parameters: params, expression }, ctx);

    for (const badArity of [
      "ts.getHours('America/Los_Angeles') >= 9",
      "ts.getFullYear('America/New_York') == 2026",
      "ts.getDayOfWeek('Asia/Tokyo') == 4",
      "ts.getHours(1, 2, 3) >= 9",
      "'abc'.size(1, 2) == 3",
    ]) {
      expect(
        evalExpr(badArity, { ts: "2026-01-01T01:00:00Z" }, { ts: { typeName: "timestamp" } }).outcome,
      ).toBe("error");
    }

    // 2. Finite IEEE-754 arithmetic, NaN rejection, uint(-0.5), and decimal duration round-trip
    for (const overflowExpr of [
      "a + b > 0",
      "a * b - c * d >= 10.0",
      "a * b - c * d <= -10.0",
      "(a * b) % 2.0 >= 5.0",
      "a / e > 0",
      "uint(-0.5) == 0",
    ]) {
      expect(
        evalExpr(
          overflowExpr,
          { a: 1e308, b: 1e308, c: 1e308, d: 1e308, e: 1e-10 },
          {
            a: { typeName: "double" },
            b: { typeName: "double" },
            c: { typeName: "double" },
            d: { typeName: "double" },
            e: { typeName: "double" },
          },
        ).outcome,
      ).toBe("error");
    }
    expect(evalExpr("duration(string(duration('1ns'))) == duration('1ns')")).toEqual({
      outcome: "satisfied",
    });
    expect(evalExpr("string(duration('1ns')) == '0.000000001s'")).toEqual({ outcome: "satisfied" });
    expect(evalExpr("string(duration('1h')) == '3600s'")).toEqual({ outcome: "satisfied" });
    expect(evalExpr("string(duration('-250ms')) == '-0.25s'")).toEqual({ outcome: "satisfied" });

    // 3. Data-proportional work budget blocks list-concatenation and wide `in` / `celEqual` CPU/memory bombs
    const exprModel = parseDsl(
      `model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define viewer: [user with $expression, user with has_all]\ncondition has_all(required: list<string>, granted: list<string>) {\n  required.all(r, r in granted)\n}\n`,
    );
    const budgetClient = createWarded(exprModel);
    try {
      await budgetClient.syncModel("t_budget");
      const chain16 = (term: string) => `(${Array.from({ length: 16 }, () => term).join("+")})`;
      const bombExpr = `size(${chain16(chain16(chain16("l")))}) > 0`;
      await budgetClient.write({
        tenantId: "t_budget",
        writes: [
          {
            user: "user:mallory",
            relation: "viewer",
            object: "doc:concat_bomb",
            condition: {
              name: "$expression",
              context: {
                expression: bombExpr,
                parameters: { l: "list<int>" },
                l: Array.from({ length: 3300 }, () => 0),
              },
            },
          },
          {
            user: "user:mallory",
            relation: "viewer",
            object: "doc:in_bomb",
            condition: { name: "has_all" },
          },
        ],
      });
      const tConcat = performance.now();
      await expect(
        budgetClient.check({
          tenantId: "t_budget",
          user: "user:mallory",
          relation: "viewer",
          object: "doc:concat_bomb",
        }),
      ).rejects.toBeInstanceOf(WardedValidationError);
      expect(performance.now() - tConcat).toBeLessThan(200);

      const tIn = performance.now();
      await expect(
        budgetClient.check({
          tenantId: "t_budget",
          user: "user:mallory",
          relation: "viewer",
          object: "doc:in_bomb",
          context: {
            required: Array.from({ length: 200 }, () => "hit"),
            granted: [...Array.from({ length: 200 }, (_, i) => `g_${i}`), "hit"],
          },
        }),
      ).rejects.toBeInstanceOf(WardedValidationError);
      expect(performance.now() - tIn).toBeLessThan(200);

      // Malformed object-form tuple refs return descriptive WardedValidationError (never [object Object] or TypeError)
      try {
        await Effect.runPromise(
          budgetClient.raw.write({
            tenantId: "t_budget",
            writes: [
              {
                user: { kind: "direct", ref: { typeName: "user", id: "" } },
                relation: "viewer",
                object: "doc:1",
              },
            ],
          }),
        );
        expect.unreachable("expected WardedValidationError");
      } catch (err) {
        expect(String(err)).not.toContain("[object Object]");
        expect(String(err)).toContain("invalid user reference");
      }
      const malformedRefExit = await Effect.runPromise(
        Effect.exit(
          budgetClient.raw.write({
            tenantId: "t_budget",
            writes: [
              {
                user: { type: "user", id: "" } as never,
                relation: "viewer",
                object: "doc:1",
              },
            ],
          }),
        ),
      );
      expect(malformedRefExit._tag).toBe("Failure");
      if (malformedRefExit._tag === "Failure") {
        expect(String(malformedRefExit.cause)).toContain("WardedValidationError");
        expect(String(malformedRefExit.cause)).not.toContain("TypeError");
      }
    } finally {
      await budgetClient.dispose();
    }

    // 4. Strict string-keyed maps (no JS String() coercion)
    for (const badMapExpr of [
      "['admin', 'ops'] in {'admin,ops': true}",
      "{'1': true}[1]",
      "null in {'null': true}",
      "true in {'true': 1}",
      "{1: true}['1']",
      "{{'a': 1}: true}['x']",
    ]) {
      expect(evalExpr(badMapExpr).outcome).toBe("error");
    }

    // 5. Lower-bound validateConditionContext: property-order independent & blocks DAG/array amplification
    const zeros2100 = Array.from({ length: 2100 }, () => 0);
    expect(validateConditionContext({ samples: zeros2100, tag: "a" }).ok).toBe(true);
    expect(validateConditionContext({ tag: "a", samples: zeros2100 }).ok).toBe(true);

    let dagNode: unknown = [0, 0, 0, 0];
    for (let i = 0; i < 10; i++) {
      dagNode = [dagNode, dagNode, dagNode, dagNode];
    }
    const tDag = performance.now();
    expect(validateConditionContext({ dag: dagNode }).ok).toBe(false);
    expect(validateConditionContext({ huge: Array.from({ length: 100_000 }, () => 0) }).ok).toBe(false);
    expect(performance.now() - tDag).toBeLessThan(100);

    // 6. Balanced flat union/intersection trees, operator term limits, unbalanced '<'/'>', iterative validateModel, and POSIX examples
    const flat100Dsl = parseDsl(
      `model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define a: [user]\n    define wide: ${Array.from({ length: 100 }, () => "a").join(" or ")}\n`,
    );
    expect(validateModel(flat100Dsl)).toEqual([]);

    const flat100Json = fromOpenFgaJson({
      schema_version: "1.1",
      type_definitions: [
        { type: "user" },
        {
          type: "doc",
          relations: {
            a: { this: {} },
            wide: { union: { child: Array.from({ length: 100 }, () => ({ computedUserset: { relation: "a" } })) } },
          },
          metadata: { relations: { a: { directly_related_user_types: [{ type: "user" }] } } },
        },
      ],
    });
    expect(validateModel(flat100Json)).toEqual([]);

    expect(() =>
      parseDsl(
        `model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define a: [user]\n    define huge: ${Array.from({ length: 1200 }, () => "a").join(" or ")}\n`,
      ),
    ).toThrow(ModelParseError);
    expect(() =>
      fromOpenFgaJson({
        schema_version: "1.1",
        type_definitions: [
          {
            type: "doc",
            relations: {
              a: { this: {} },
              huge: {
                union: { child: Array.from({ length: 1200 }, () => ({ computedUserset: { relation: "a" } })) },
              },
            },
          },
        ],
      }),
    ).toThrow(ModelParseError);

    // Programmatically built depth-80 rewrite tree fails validateModel cleanly without RangeError
    let deepRewrite: any = { kind: "computed", relation: "a" };
    for (let i = 0; i < 80; i++) {
      deepRewrite = { kind: "union", lhs: deepRewrite, rhs: { kind: "computed", relation: "a" } };
    }
    const deepIssues = validateModel({
      types: [
        { name: "user", relations: [] },
        {
          name: "doc",
          relations: [
            { name: "a", rewrite: { kind: "this" }, directRestrictions: [{ kind: "direct", typeName: "user" }] },
            { name: "deep", rewrite: deepRewrite, directRestrictions: [] },
          ],
        },
      ],
    });
    expect(deepIssues.some((msg) => msg.includes("maximum nesting depth"))).toBe(true);

    // Unbalanced '<' or '>' in condition parameter lists throw ModelParseError (never silently drop params)
    for (const badCondDsl of [
      `model\n  schema 1.1\ntype user\ncondition bad(a: string, b: list<string) {\n  a == "ok"\n}\n`,
      `model\n  schema 1.1\ntype user\ncondition bad(x: list<string) {\n  true\n}\n`,
      `model\n  schema 1.1\ntype user\ncondition bad(x: string>, y: int) {\n  true\n}\n`,
    ]) {
      expect(() => parseDsl(badCondDsl)).toThrow(ModelParseError);
    }

    // All documented rejected POSIX bracket expressions fail validateModel eagerly
    for (const posixPat of ["[[:alpha:]]", "[[=a=]]", "[[.a.]]"]) {
      const m = parseDsl(
        `model\n  schema 1.1\ntype user\ntype doc\n  relations\n    define viewer: [user with p]\ncondition p(s: string) {\n  s.matches("${posixPat}")\n}\n`,
      );
      expect(validateModel(m).length).toBeGreaterThan(0);
    }
  });
});
