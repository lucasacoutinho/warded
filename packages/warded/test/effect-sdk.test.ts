import { expect, layer } from "@effect/vitest";
import * as Effect from "effect/Effect";
import {
  formatObjectRef,
  formatUserRef,
  UnauthorizedError,
  Warded,
  WardedMemoryLive,
} from "../src/index.ts";

const SAAS_MODEL = `
model
  schema 1.1

type user

type organization
  relations
    define owner: [user]
    define admin: [user] or owner
    define member: [user] or admin

type team
  relations
    define org: [organization]
    define member: [user] or admin from org

type document
  relations
    define org: [organization]
    define team: [team]
    define blocked: [user]
    define viewer: ([user, user:*, team#member] or member from org) but not blocked
`;

layer(WardedMemoryLive)("Warded Effect v4 SDK", (it) => {
  it.effect(
    "enforces tenant isolation, monotonic consistency tokens, cache invalidation on revoke, and allowed",
    () =>
      Effect.gen(function* () {
        const warded = yield* Warded;

      yield* warded.setModel("acme", SAAS_MODEL);
      yield* warded.setModel("globex", SAAS_MODEL);

      const t1 = yield* warded.write({
        tenantId: "acme",
        writes: [
          { user: "user:alice", relation: "owner", object: "organization:acme" },
          { user: "organization:acme", relation: "org", object: "document:q4" },
        ],
      });
      expect(t1.consistencyToken).toBe(1);

      // First check misses cache; second check at same token hits cache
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

      // Tenant isolation: globex cannot see acme's tuples
      const globexCheck = yield* warded.check({
        tenantId: "globex",
        user: "user:alice",
        relation: "viewer",
        object: "document:q4",
      });
      expect(globexCheck.allowed).toBe(false);

      // ListObjects and ListUsers match Check
      const objs = yield* warded.listObjects({
        tenantId: "acme",
        user: "user:alice",
        type: "document",
        relation: "viewer",
      });
      expect(objs.objects.map(formatObjectRef)).toEqual(["document:q4"]);

      const users = yield* warded.listUsers({
        tenantId: "acme",
        object: "document:q4",
        relation: "viewer",
        filters: ["user"],
      });
      expect(users.users.map(formatUserRef)).toEqual(["user:alice"]);

      // Revocation via exclusion (`blocked`) bumps consistency token and immediately invalidates cache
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

      // allowed fails with UnauthorizedError
      const exit = yield* Effect.exit(
        warded.allowed({
          tenantId: "acme",
          user: "user:alice",
          relation: "viewer",
          object: "document:q4",
        }),
      );
      expect(exit._tag).toBe("Failure");
      if (exit._tag === "Failure") {
        const err = yield* Effect.flip(
          warded.allowed({
            tenantId: "acme",
            user: "user:alice",
            relation: "viewer",
            object: "document:q4",
          }),
        );
        expect(err).toBeInstanceOf(UnauthorizedError);
      }
    }),
  );
});
