import { expect, layer } from "@effect/vitest";
import * as Effect from "effect/Effect";
import * as Stream from "effect/Stream";
import { describe, test } from "vitest";
import { Store, Tuple } from "../src/index.ts";
import {
  Cel,
  Schema,
  UnauthorizedError,
  Warded,
  WardedFromStore,
  WardedMemoryLive,
} from "../src/effect/index.ts";

const SAAS_SCHEMA = Schema.define({
  conditions: {
    active_grant: Schema.condition(
      {
        now: Cel.timestamp(),
        expires_at: Cel.timestamp(),
      },
      (p) => p.now.lt(p.expires_at),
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
  },
});

const { user, organization, team, document } = SAAS_SCHEMA.entities;
const { active_grant } = SAAS_SCHEMA.conditions;

layer(WardedMemoryLive)("warded/effect native Effect v4 SDK", (it) => {
  it.effect(
    "enforces tenant isolation, monotonic consistency tokens, cache invalidation on revoke, and typed UnauthorizedError",
    () =>
      Effect.gen(function* () {
        const warded = yield* Warded;

        yield* warded.setModel("acme", SAAS_SCHEMA.model);
        yield* warded.setModel("globex", SAAS_SCHEMA.model);

        const t1 = yield* warded.write({
          tenantId: "acme",
          writes: [
            { user: "user:alice", relation: "owner", object: "organization:acme" },
            { user: "organization:acme", relation: "org", object: "document:q4" },
          ],
        });
        expect(t1.consistencyToken).toBe(1);

        const c1 = yield* warded.check({
          tenantId: "acme",
          user: "user:alice",
          relation: "viewer",
          object: "document:q4",
          minConsistencyToken: t1.consistencyToken,
        });
        expect(c1.allowed).toBe(true);
        expect(c1.cached).toBe(false);

        const c2 = yield* warded.check({
          tenantId: "acme",
          user: "user:alice",
          relation: "viewer",
          object: "document:q4",
          minConsistencyToken: t1.consistencyToken,
        });
        expect(c2.allowed).toBe(true);
        expect(c2.cached).toBe(true);

        const globexCheck = yield* warded.check({
          tenantId: "globex",
          user: "user:alice",
          relation: "viewer",
          object: "document:q4",
        });
        expect(globexCheck.allowed).toBe(false);

        const objs = yield* warded.listObjects({
          tenantId: "acme",
          user: "user:alice",
          type: "document",
          relation: "viewer",
        });
        expect(objs.objects.map(Tuple.formatObject)).toEqual(["document:q4"]);

        const users = yield* warded.listUsers({
          tenantId: "acme",
          object: "document:q4",
          relation: "viewer",
          filters: ["user"],
        });
        expect(users.users.map(Tuple.formatUser)).toEqual(["user:alice"]);

        const t2 = yield* warded.write({
          tenantId: "acme",
          writes: [{ user: "user:alice", relation: "blocked", object: "document:q4" }],
        });
        expect(t2.consistencyToken).toBeGreaterThan(t1.consistencyToken);

        const afterBlock = yield* warded.check({
          tenantId: "acme",
          user: "user:alice",
          relation: "viewer",
          object: "document:q4",
          minConsistencyToken: t2.consistencyToken,
        });
        expect(afterBlock.allowed).toBe(false);
        expect(afterBlock.cached).toBe(false);

        // UnauthorizedError supports both instanceof and Effect.catchTag
        const caught = yield* warded
          .allowed({
            tenantId: "acme",
            user: "user:alice",
            relation: "viewer",
            object: "document:q4",
          })
          .pipe(
            Effect.catchTag("UnauthorizedError", (err) => Effect.succeed(err)),
          );
        expect(caught).toBeInstanceOf(UnauthorizedError);
      }),
  );

  it.effect("runs typed zero-string operations via Warded.forSchema(schema)", () =>
    Effect.gen(function* () {
      const authz = yield* Warded.forSchema(SAAS_SCHEMA);
      const acme = authz.tenant("acme_typed");

      yield* acme.grant([
        organization("acme").owner.grant(user("alice")),
        document("q4").org.grant(organization("acme")),
        team("core").org.grant(organization("acme")),
        team("core").member.grant(user("carol")),
        document("roadmap").viewer.grant(team("core").member),
        document("secret").viewer.grant(
          user("bob"),
          active_grant({ expires_at: "2026-12-31T00:00:00Z" }),
        ),
      ]);

      expect(yield* acme.can(user("alice"), document("q4").viewer)).toBe(true);
      expect(
        yield* acme.can(user("bob"), document("secret").viewer, {
          context: { now: "2026-06-01T00:00:00Z" },
        }),
      ).toBe(true);

      const batch = yield* acme.batchCan(user("carol"), {
        q4: document("q4").viewer,
        roadmap: document("roadmap").viewer,
      });
      expect(batch).toEqual({ q4: false, roadmap: true });

      const streamed = yield* Stream.runCollect(acme.streamObjects(user("carol"), document.viewer));
      expect([...streamed].map(Tuple.formatObject)).toEqual(["document:roadmap"]);

      const users = yield* acme.listUsers(document("roadmap").viewer, [user]);
      expect([...users.ids].sort()).toEqual(["alice", "carol"]);
    }),
  );
});

describe("warded/effect StoreFromBackend / WardedFromStore bridge", () => {
  test("lifts a plain Promise WardedStore into a native Effect Layer", async () => {
    const store = Store.memory();
    const res = await Effect.runPromise(
      Effect.gen(function* () {
        const authz = yield* Warded.forSchema(SAAS_SCHEMA);
        const acme = authz.tenant("acme");
        yield* acme.grant([organization("acme").owner.grant(user("alice"))]);
        return yield* acme.can(user("alice"), organization("acme").member);
      }).pipe(Effect.provide(WardedFromStore(store))),
    );
    expect(res).toBe(true);
  });
});
