import { PGlite } from "@electric-sql/pglite";
import { sql } from "drizzle-orm";
import * as PgDrizzle from "drizzle-orm/postgres/effect";
import { DrizzlePostgresClient } from "drizzle-orm/postgres/client/effect/pglite";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import { describe, expect, test } from "vitest";
import {
  Cel,
  Schema,
  StoreError,
  Tuple,
  TupleConflictError,
  Warded as WardedRuntime,
  type TupleRecord,
} from "../src/index.ts";
import { Warded as EffectWarded } from "../src/effect/index.ts";
import {
  enableTenantRls as enableTenantRlsPromise,
  mutateTuplesInTx as mutateTuplesInTxPromise,
  setTransactionTenantContext as setTransactionTenantContextPromise,
} from "../src/pg/index.ts";
import { PgStore } from "../src/pg/pglite.ts";
import {
  enableTenantRls,
  migrateWarded,
  mutateTuplesInTx,
  setTransactionTenantContext,
  WardedPgLive,
  WardedPgRlsLive,
} from "../src/pg/effect.ts";

const DOC_MODEL = `
model
  schema 1.1

type user

type organization
  relations
    define owner: [user]
    define admin: [user] or owner
    define member: [user] or admin

type document
  relations
    define org: [organization]
    define blocked: [user]
    define viewer: ([user, user with active_grant, user:*] or member from org) but not blocked

condition active_grant(now: timestamp, expires_at: timestamp) {
  now < expires_at
}
`;

const DOC_SCHEMA = Schema.define({
  conditions: {
    active_grant: Schema.condition(
      { now: Cel.timestamp(), expires_at: Cel.timestamp() },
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
    document: {
      org: Schema.direct("organization"),
      blocked: Schema.direct("user"),
      viewer: Schema.direct("user", "user:*", Schema.when("user", "active_grant"))
        .or(Schema.from("org", "member"))
        .butNot("blocked"),
    },
  },
});

const parseTupleForTest = (user: string, relation: string, object: string): TupleRecord => {
  const tuple = Tuple.normalizeTuple({ user, relation, object });
  if (!tuple) throw new Error(`Invalid tuple (${user}, ${relation}, ${object})`);
  return tuple;
};

describe("warded/pg (pure-Promise Drizzle Postgres adapter)", () => {
  test("disposing the PGlite store closes its pool and leaves the caller's database open", async () => {
    const pglite = new PGlite();
    try {
      const store = await PgStore.make({ pglite, migrate: true });
      await store.dispose?.();
      await expect(store.db.execute(sql`SELECT 1`)).rejects.toThrow();
      const result = await pglite.query("SELECT count(*)::int AS n FROM warded_tenants");
      expect(result.rows).toEqual([{ n: 0 }]);
    } finally {
      await pglite.close();
    }
  });

  test("runs migrations, typed Warded.make, atomic rollback, pre-SQL validation atomicity, historical changelog compat, and RLS", async () => {
    const pglite = new PGlite();
    const store = await PgStore.make({ pglite, migrate: true });
    const authz = WardedRuntime.make({ schema: DOC_SCHEMA, store });
    const { user, organization, document } = DOC_SCHEMA.entities;
    const { active_grant } = DOC_SCHEMA.conditions;

    try {
      const tenantA = authz.tenant("tenant_a");
      const tenantB = authz.tenant("tenant_b");

      const w1 = await tenantA.grant([
        organization("acme").owner.grant(user("alice")),
        document("roadmap").org.grant(organization("acme")),
        document("roadmap").viewer.grant(
          user("temp"),
          active_grant({ expires_at: "2026-12-31T00:00:00Z" }),
        ),
      ]);
      expect(w1.consistencyToken).toBe(1);

      expect(await tenantA.can(user("alice"), document("roadmap").viewer)).toBe(true);
      expect(
        await tenantA.can(user("temp"), document("roadmap").viewer, {
          context: { now: "2026-06-01T00:00:00Z" },
        }),
      ).toBe(true);
      expect(
        await tenantA.can(user("temp"), document("roadmap").viewer, {
          context: { now: "2027-01-01T00:00:00Z" },
        }),
      ).toBe(false);
      expect(await tenantB.can(user("alice"), document("roadmap").viewer)).toBe(false);

      // Duplicate write with onDuplicate="error" rolls back atomically
      await expect(
        authz.engine.write({
          tenantId: "tenant_a",
          writes: [
            { user: "user:ghost", relation: "viewer", object: "document:roadmap" },
            { user: "user:alice", relation: "owner", object: "organization:acme" },
          ],
          onDuplicate: "error",
        }),
      ).rejects.toBeInstanceOf(TupleConflictError);
      expect(await tenantA.can(user("ghost"), document("roadmap").viewer)).toBe(false);

      // Round 6 regression: invalid write in mixed deletes+writes batch fails BEFORE executing deletes
      await expect(
        store.db.transaction(async (tx) => {
          await mutateTuplesInTxPromise(tx, "tenant_a", {
            deletes: [parseTupleForTest("user:alice", "owner", "organization:acme")],
            writes: [
              {
                ...parseTupleForTest("user:eve", "viewer", "document:roadmap"),
                condition: { name: "active_grant", context: { big: "x".repeat(17_000) } },
              },
            ],
          });
        }),
      ).rejects.toBeInstanceOf(StoreError);
      // Even without outer rollback, alice's owner tuple must still exist (pre-SQL validation prevented delete!)
      expect(await tenantA.can(user("alice"), document("roadmap").viewer)).toBe(true);

      // Round 6 regression: historical changelog row exceeding 16 KiB remains readable via readChanges
      const oversizedContext = JSON.stringify({ note: "h".repeat(20_000) });
      await store.db.execute(
        sql`INSERT INTO warded_changelog (tenant_id, operation, object_type, object_id, relation, user_raw, condition_name, condition_context)
            VALUES ('tenant_a', 'TUPLE_OPERATION_WRITE', 'document', 'legacy', 'viewer', 'user:legacy', 'active_grant', ${oversizedContext}::jsonb)`,
      );
      const changes = await authz.engine.readChanges({ tenantId: "tenant_a", type: "document" });
      expect(
        changes.changes.some(
          (c) =>
            c.tuple.object.id === "legacy" &&
            (c.tuple.condition?.context as { note?: string })?.note?.length === 20_000,
        ),
      ).toBe(true);

      // Transaction rollback reverts tuple writes & version bumps cleanly
      await expect(
        store.db.transaction(async (tx) => {
          await store.inTx(tx, "tenant_a", {
            writes: [parseTupleForTest("user:bob", "viewer", "document:roadmap")],
          });
          throw new Error("simulated domain failure");
        }),
      ).rejects.toThrow("simulated domain failure");
      expect(await tenantA.can(user("bob"), document("roadmap").viewer)).toBe(false);

      // RLS enforcement under a non-superuser role
      await enableTenantRlsPromise(store.db);
      await store.db.execute(sql.raw(`CREATE ROLE warded_promise_rls NOSUPERUSER NOBYPASSRLS`));
      await store.db.execute(
        sql.raw(
          `GRANT SELECT, INSERT, UPDATE, DELETE ON warded_stores, warded_tenants, warded_models, warded_tuples, warded_changelog, warded_assertions TO warded_promise_rls`,
        ),
      );
      await store.db.execute(
        sql.raw(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO warded_promise_rls`),
      );

      const visibleA = await store.db.transaction(async (tx) => {
        await tx.execute(sql.raw(`SET LOCAL ROLE warded_promise_rls`));
        await setTransactionTenantContextPromise(tx, "tenant_a");
        const rows = await tx.execute(sql.raw(`SELECT tenant_id FROM warded_tuples`));
        return rows.rows;
      });
      expect(visibleA.length).toBeGreaterThan(0);

      const visibleUnscoped = await store.db.transaction(async (tx) => {
        await tx.execute(sql.raw(`SET LOCAL ROLE warded_promise_rls`));
        const rows = await tx.execute(sql.raw(`SELECT tenant_id FROM warded_tuples`));
        return rows.rows;
      });
      expect(visibleUnscoped).toEqual([]);
    } finally {
      await authz.dispose();
      await pglite.close();
    }
  });
});

describe("changelog order (#4)", () => {
  /** Records the version of the row's own stripe, which is bumped and locked first. */
  const NOTE_STRIPE_VERSION = `
    CREATE TABLE seen_versions (sequence bigint, version bigint);
    CREATE FUNCTION note_version() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
      INSERT INTO seen_versions
        VALUES (NEW.sequence, (
          SELECT stripe_version FROM warded_tenants WHERE tenant_id = NEW.tenant_id AND stripe = NEW.stripe
        ));
      RETURN NEW;
    END $$;
    CREATE TRIGGER note_version BEFORE INSERT ON warded_changelog
      FOR EACH ROW EXECUTE FUNCTION note_version();
  `;
  const first = parseTupleForTest("user:a", "viewer", "document:d");
  const second = parseTupleForTest("user:b", "viewer", "document:d");
  const seen = async (pglite: PGlite) =>
    (await pglite.query<{ version: number }>("SELECT version FROM seen_versions ORDER BY sequence")).rows.map(
      (r) => Number(r.version),
    );

  test("the Promise store takes sequence numbers under the stripe's lock", async () => {
    const pglite = new PGlite();
    const store = await PgStore.make({ pglite, migrate: true });
    try {
      await pglite.exec(NOTE_STRIPE_VERSION);
      await store.tuples.mutate("t", { writes: [first] });
      await store.tuples.mutate("t", { writes: [second], deletes: [first] });
      expect(await seen(pglite)).toEqual([1, 2, 2]);
      const { changes } = await store.tuples.readChanges("t");
      expect(changes.map((c) => c.operation)).toEqual([
        "TUPLE_OPERATION_WRITE",
        "TUPLE_OPERATION_DELETE",
        "TUPLE_OPERATION_WRITE",
      ]);
    } finally {
      await store.dispose?.();
      await pglite.close();
    }
  });

  test("the Effect store takes sequence numbers under the stripe's lock", async () => {
    const pglite = new PGlite();
    const program = Effect.gen(function* () {
      yield* migrateWarded();
      yield* Effect.promise(() => pglite.exec(NOTE_STRIPE_VERSION));
      const db = yield* PgDrizzle.makeWithDefaults();
      yield* db.transaction((tx) => mutateTuplesInTx(tx, "t", { writes: [first] }));
      yield* db.transaction((tx) =>
        mutateTuplesInTx(tx, "t", { writes: [second], deletes: [first] }),
      );
    });
    await Effect.runPromise(
      program.pipe(Effect.provide(DrizzlePostgresClient.layer(pglite)), Effect.scoped),
    );
    expect(await seen(pglite)).toEqual([1, 2, 2]);
    await pglite.close();
  });
});

describe("bounded reads under row-level security", () => {
  test("every read path sets the tenant before it reads", async () => {
    const pglite = new PGlite();
    const store = await PgStore.make({ pglite, migrate: true, enforceRls: true, enableRls: true });
    const engine = WardedRuntime.engine({ store });
    try {
      for (const tenantId of ["tenant_a", "tenant_b"]) {
        await engine.writeAuthorizationModel(tenantId, DOC_MODEL);
      }
      await engine.write({
        tenantId: "tenant_a",
        writes: [
          { user: "user:alice", relation: "owner", object: "organization:acme" },
          { user: "organization:acme", relation: "org", object: "document:roadmap" },
        ],
      });
      // PGlite connects as a superuser, which bypasses policies, so drop to a plain role.
      await pglite.exec(`
        CREATE ROLE plain NOSUPERUSER NOBYPASSRLS;
        GRANT SELECT ON ALL TABLES IN SCHEMA public TO plain;
        SET ROLE plain;
      `);
      const q = { user: "user:alice", relation: "viewer" };
      for (const [tenantId, allowed] of [["tenant_a", true], ["tenant_b", false]] as const) {
        const object = "document:roadmap";
        const consistency = "HIGHER_CONSISTENCY" as const;
        expect((await engine.check({ tenantId, ...q, object, consistency })).allowed).toBe(allowed);
        const batch = await engine.batchCheck({ tenantId, checks: [{ correlationId: "a", ...q, object }] });
        expect(batch.results.a).toMatchObject({ allowed });
        const list = await engine.listObjects({ tenantId, ...q, type: "document" });
        expect(list.objects.map(Tuple.formatObject)).toEqual(allowed ? [object] : []);
        const users = await engine.listUsers({ tenantId, object, relation: "viewer", filters: ["user"] });
        expect(users.users.map(Tuple.formatUser)).toEqual(allowed ? ["user:alice"] : []);
      }
    } finally {
      await pglite.exec("RESET ROLE");
      await engine.dispose();
      await pglite.close();
    }
  });
});

describe("warded/pg/effect (Drizzle v1.0.0 RC + Effect v4 + PGlite)", () => {
  test("runs Drizzle migrations, persists conditional tuples, versioned models, changelog, assertions, pagination, and atomic rollback", async () => {
    const pglite = new PGlite();
    const pgClientLayer = DrizzlePostgresClient.layer(pglite);
    const appLayer = WardedPgLive.pipe(Layer.provideMerge(pgClientLayer));

    const program = Effect.gen(function* () {
      yield* migrateWarded();

      const warded = yield* EffectWarded;
      const modelA1 = yield* warded.writeAuthorizationModel("tenant_a", DOC_MODEL);
      const modelA2 = yield* warded.writeAuthorizationModel("tenant_a", DOC_MODEL);
      yield* warded.writeAuthorizationModel("tenant_b", DOC_MODEL);
      expect(modelA2.id).not.toBe(modelA1.id);

      const listedModels = yield* warded.readAuthorizationModels("tenant_a", { pageSize: 1 });
      expect(listedModels.models[0]!.id).toBe(modelA2.id);
      expect(listedModels.continuationToken).toBeDefined();

      const w1 = yield* warded.write({
        tenantId: "tenant_a",
        writes: [
          { user: "user:alice", relation: "owner", object: "organization:acme" },
          { user: "organization:acme", relation: "org", object: "document:roadmap" },
          {
            user: "user:temp",
            relation: "viewer",
            object: "document:roadmap",
            condition: {
              name: "active_grant",
              context: { expires_at: "2026-12-31T00:00:00Z" },
            },
          },
        ],
        onDuplicate: "error",
      });
      expect(w1.consistencyToken).toBe(1);

      const dupErr = yield* Effect.flip(
        warded.write({
          tenantId: "tenant_a",
          writes: [
            { user: "user:ghost", relation: "viewer", object: "document:roadmap" },
            { user: "user:alice", relation: "owner", object: "organization:acme" },
          ],
          onDuplicate: "error",
        }),
      );
      expect(dupErr).toBeInstanceOf(TupleConflictError);
      expect(
        (
          yield* warded.check({
            tenantId: "tenant_a",
            user: "user:ghost",
            relation: "viewer",
            object: "document:roadmap",
          })
        ).allowed,
      ).toBe(false);

      const checkA = yield* warded.check({
        tenantId: "tenant_a",
        user: "user:alice",
        relation: "viewer",
        object: "document:roadmap",
        minConsistencyToken: w1.consistencyToken,
      });
      expect(checkA.allowed).toBe(true);
      expect(checkA.cached).toBe(false);

      const checkACached = yield* warded.check({
        tenantId: "tenant_a",
        user: "user:alice",
        relation: "viewer",
        object: "document:roadmap",
        minConsistencyToken: w1.consistencyToken,
      });
      expect(checkACached.allowed).toBe(true);
      expect(checkACached.cached).toBe(true);

      expect(
        (
          yield* warded.check({
            tenantId: "tenant_a",
            user: "user:temp",
            relation: "viewer",
            object: "document:roadmap",
            context: { now: "2026-06-01T00:00:00Z" },
          })
        ).allowed,
      ).toBe(true);

      expect(
        (
          yield* warded.check({
            tenantId: "tenant_a",
            user: "user:temp",
            relation: "viewer",
            object: "document:roadmap",
            context: { now: "2027-01-01T00:00:00Z" },
          })
        ).allowed,
      ).toBe(false);

      expect(
        (
          yield* warded.check({
            tenantId: "tenant_b",
            user: "user:alice",
            relation: "viewer",
            object: "document:roadmap",
          })
        ).allowed,
      ).toBe(false);

      const readPage1 = yield* warded.read({
        tenantId: "tenant_a",
        objectType: "document",
        pageSize: 1,
      });
      expect(readPage1.tuples).toHaveLength(1);
      expect(readPage1.continuationToken).toBeDefined();
      const readPage2 = yield* warded.read({
        tenantId: "tenant_a",
        objectType: "document",
        pageSize: 1,
        continuationToken: readPage1.continuationToken!,
      });
      expect(readPage2.tuples).toHaveLength(1);

      const batch = yield* warded.batchCheck({
        tenantId: "tenant_a",
        checks: [
          { correlationId: "c1", user: "user:alice", relation: "viewer", object: "document:roadmap" },
          {
            correlationId: "c2",
            user: "user:temp",
            relation: "viewer",
            object: "document:roadmap",
            context: { now: "2026-06-01T00:00:00Z" },
          },
        ],
      });
      expect(batch.results.c1).toEqual({ allowed: true, outcome: "allowed" });
      expect(batch.results.c2).toEqual({ allowed: true, outcome: "allowed" });

      expect(
        (
          yield* warded.expand({
            tenantId: "tenant_a",
            object: "document:roadmap",
            relation: "viewer",
          })
        ).tree.kind,
      ).toBe("difference");

      expect(
        (
          yield* warded.listObjects({
            tenantId: "tenant_a",
            user: "user:alice",
            type: "document",
            relation: "viewer",
          })
        ).objects.map(Tuple.formatObject),
      ).toEqual(["document:roadmap"]);

      expect(
        (
          yield* warded.listUsers({
            tenantId: "tenant_a",
            object: "document:roadmap",
            relation: "viewer",
            filters: ["user"],
            context: { now: "2026-06-01T00:00:00Z" },
          })
        ).users
          .map(Tuple.formatUser)
          .sort(),
      ).toEqual(["user:alice", "user:temp"]);

      const w2 = yield* warded.write({
        tenantId: "tenant_a",
        deletes: [{ user: "user:alice", relation: "owner", object: "organization:acme" }],
      });
      expect(w2.consistencyToken).toBe(2);

      const changesPage1 = yield* warded.readChanges({ tenantId: "tenant_a", pageSize: 2 });
      expect(changesPage1.changes).toHaveLength(2);
      const changesPage2 = yield* warded.readChanges({
        tenantId: "tenant_a",
        pageSize: 10,
        continuationToken: changesPage1.continuationToken!,
      });
      expect([...changesPage1.changes, ...changesPage2.changes].map((c) => c.operation)).toEqual([
        "TUPLE_OPERATION_WRITE",
        "TUPLE_OPERATION_WRITE",
        "TUPLE_OPERATION_WRITE",
        "TUPLE_OPERATION_DELETE",
      ]);

      yield* warded.writeAssertions({
        tenantId: "tenant_a",
        modelId: modelA2.id,
        assertions: [
          {
            user: "user:alice",
            relation: "viewer",
            object: "document:roadmap",
            expectation: false,
          },
          {
            user: "user:temp",
            relation: "viewer",
            object: "document:roadmap",
            context: { now: "2026-06-01T00:00:00Z" },
            expectation: true,
          },
        ],
      });
      expect((yield* warded.runAssertions({ tenantId: "tenant_a", modelId: modelA2.id })).passed).toBe(
        true,
      );

      const db = yield* PgDrizzle.makeWithDefaults();
      const rollbackExit = yield* Effect.exit(
        db.transaction((tx) =>
          Effect.gen(function* () {
            yield* mutateTuplesInTx(tx, "tenant_a", {
              writes: [parseTupleForTest("user:bob", "viewer", "document:roadmap")],
            });
            return yield* Effect.fail("simulated domain failure");
          }),
        ),
      );
      expect(rollbackExit._tag).toBe("Failure");

      const checkBob = yield* warded.check({
        tenantId: "tenant_a",
        user: "user:bob",
        relation: "viewer",
        object: "document:roadmap",
      });
      expect(checkBob.allowed).toBe(false);
      expect(checkBob.consistencyToken).toBe(2);

      // Direct mutateTuplesInTx enforces 16 KiB / JSON-domain invariants before executing deletes
      const pgCtxTooBig = yield* Effect.exit(
        db.transaction((tx) =>
          mutateTuplesInTx(tx, "tenant_a", {
            deletes: [parseTupleForTest("organization:acme", "org", "document:roadmap")],
            writes: [
              {
                ...parseTupleForTest("user:eve", "viewer", "document:roadmap"),
                condition: { name: "active_grant", context: { big: "x".repeat(17_000) } },
              },
            ],
          }),
        ),
      );
      expect(pgCtxTooBig._tag).toBe("Failure");

      const readBack = yield* warded.read({
        tenantId: "tenant_a",
        user: "user:temp",
        relation: "viewer",
        object: "document:roadmap",
      });
      expect(readBack.tuples.length).toBe(1);
      expect(Object.isFrozen(readBack.tuples[0])).toBe(true);
      expect(Object.isFrozen(readBack.tuples[0]!.condition?.context)).toBe(true);
    }).pipe(Effect.provide(appLayer));

    await Effect.runPromise(program);
    await pglite.close();
  });

  test("runs WardedPgRlsLive end-to-end as a non-superuser role with StoreRegistry and store purge", async () => {
    const pglite = new PGlite();
    const pgClientLayer = DrizzlePostgresClient.layer(pglite);

    await Effect.runPromise(
      Effect.gen(function* () {
        yield* migrateWarded();
        const db = yield* PgDrizzle.makeWithDefaults();
        yield* enableTenantRls(db);
        yield* db.execute(sql.raw(`CREATE ROLE warded_rls_worker NOSUPERUSER NOBYPASSRLS`));
        yield* db.execute(
          sql.raw(
            `GRANT SELECT, INSERT, UPDATE, DELETE ON warded_stores, warded_tenants, warded_models, warded_tuples, warded_changelog, warded_assertions TO warded_rls_worker`,
          ),
        );
        yield* db.execute(
          sql.raw(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO warded_rls_worker`),
        );
        yield* db.execute(sql.raw(`SET ROLE warded_rls_worker`));
      }).pipe(Effect.provide(pgClientLayer)),
    );

    const rlsAppLayer = WardedPgRlsLive.pipe(Layer.provideMerge(pgClientLayer));

    await Effect.runPromise(
      Effect.gen(function* () {
        const warded = yield* EffectWarded;

        const storeA = yield* warded.createStore("Acme");
        const storeB = yield* warded.createStore("Globex");
        expect((yield* warded.getStore(storeA.id))?.name).toBe("Acme");
        expect((yield* warded.listStores()).stores).toHaveLength(2);

        yield* warded.writeAuthorizationModel(storeA.id, DOC_MODEL);
        yield* warded.writeAuthorizationModel(storeB.id, DOC_MODEL);

        yield* warded.write({
          tenantId: storeA.id,
          writes: [{ user: "user:alice", relation: "viewer", object: "document:a1" }],
        });
        yield* warded.write({
          tenantId: storeB.id,
          writes: [{ user: "user:bob", relation: "viewer", object: "document:b1" }],
        });

        expect(
          (
            yield* warded.check({
              tenantId: storeA.id,
              user: "user:alice",
              relation: "viewer",
              object: "document:a1",
            })
          ).allowed,
        ).toBe(true);

        expect(
          (
            yield* warded.check({
              tenantId: storeB.id,
              user: "user:alice",
              relation: "viewer",
              object: "document:a1",
            })
          ).allowed,
        ).toBe(false);

        expect(yield* warded.deleteStore("nonexistent-store-id")).toBe(false);
        expect(yield* warded.deleteStore(storeA.id)).toBe(true);
        expect(yield* warded.getStore(storeA.id)).toBeUndefined();
        expect(yield* warded.getModel(storeA.id)).toBeUndefined();

        expect(
          (
            yield* warded.check({
              tenantId: storeB.id,
              user: "user:bob",
              relation: "viewer",
              object: "document:b1",
            })
          ).allowed,
        ).toBe(true);
      }).pipe(Effect.provide(rlsAppLayer)),
    );

    await pglite.close();
  });
});
