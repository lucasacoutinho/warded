import { PGlite } from "@electric-sql/pglite";
import { sql } from "drizzle-orm";
import * as PgDrizzle from "drizzle-orm/postgres/effect";
import { DrizzlePostgresClient } from "drizzle-orm/postgres/client/effect/pglite";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import { describe, expect, test } from "vitest";
import { TupleConflictError } from "warded";
import { formatObjectRef, formatUserRef, parseTupleInputForTest, Warded } from "./helpers.ts";
import {
  enableTenantRls,
  migrateWarded,
  mutateTuplesInTx,
  setTransactionTenantContext,
  WardedPgLive,
  WardedPgRlsLive,
} from "../src/index.ts";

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

describe("@warded/pg (Drizzle v1.0.0 RC + Effect v4 + PGlite)", () => {
  test("runs Drizzle migrations, persists conditional tuples, versioned models, changelog, assertions, pagination, and atomic rollback", async () => {
    const pglite = new PGlite();
    const pgClientLayer = DrizzlePostgresClient.layer(pglite);
    const appLayer = WardedPgLive.pipe(Layer.provideMerge(pgClientLayer));

    const program = Effect.gen(function* () {
      // 1. Run generated Drizzle v1.0.0-rc.6 SQL migrations
      yield* migrateWarded();

      const warded = yield* Warded;
      const modelA1 = yield* warded.writeAuthorizationModel("tenant_a", DOC_MODEL);
      const modelA2 = yield* warded.writeAuthorizationModel("tenant_a", DOC_MODEL);
      yield* warded.writeAuthorizationModel("tenant_b", DOC_MODEL);
      expect(modelA2.id).not.toBe(modelA1.id);

      const listedModels = yield* warded.readAuthorizationModels("tenant_a", { pageSize: 1 });
      expect(listedModels.models[0]!.id).toBe(modelA2.id);
      expect(listedModels.continuationToken).toBeDefined();

      // 2. Write direct + conditional tuples in tenant_a and verify monotonic consistency token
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

      // Duplicate write with onDuplicate="error" rolls back atomically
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
      const ghostCheck = yield* warded.check({
        tenantId: "tenant_a",
        user: "user:ghost",
        relation: "viewer",
        object: "document:roadmap",
      });
      expect(ghostCheck.allowed).toBe(false);

      // Indexed Check hits cache on repeat call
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

      // Conditional tuple persisted in Postgres evaluates against runtime context
      const tempActive = yield* warded.check({
        tenantId: "tenant_a",
        user: "user:temp",
        relation: "viewer",
        object: "document:roadmap",
        context: { now: "2026-06-01T00:00:00Z" },
      });
      expect(tempActive.allowed).toBe(true);

      const tempExpired = yield* warded.check({
        tenantId: "tenant_a",
        user: "user:temp",
        relation: "viewer",
        object: "document:roadmap",
        context: { now: "2027-01-01T00:00:00Z" },
      });
      expect(tempExpired.allowed).toBe(false);

      // 3. Tenant isolation: tenant_b cannot see tenant_a
      const checkB = yield* warded.check({
        tenantId: "tenant_b",
        user: "user:alice",
        relation: "viewer",
        object: "document:roadmap",
      });
      expect(checkB.allowed).toBe(false);

      // 4. Filtered paginated Read, BatchCheck, Expand, ListObjects, ListUsers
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

      const expanded = yield* warded.expand({
        tenantId: "tenant_a",
        object: "document:roadmap",
        relation: "viewer",
      });
      expect(expanded.tree.kind).toBe("difference");

      const objs = yield* warded.listObjects({
        tenantId: "tenant_a",
        user: "user:alice",
        type: "document",
        relation: "viewer",
      });
      expect(objs.objects.map(formatObjectRef)).toEqual(["document:roadmap"]);

      const users = yield* warded.listUsers({
        tenantId: "tenant_a",
        object: "document:roadmap",
        relation: "viewer",
        filters: ["user"],
        context: { now: "2026-06-01T00:00:00Z" },
      });
      expect(users.users.map(formatUserRef).sort()).toEqual(["user:alice", "user:temp"]);

      // 5. Revocation bumps version, writes changelog entry, and immediately invalidates cache
      const w2 = yield* warded.write({
        tenantId: "tenant_a",
        deletes: [{ user: "user:alice", relation: "owner", object: "organization:acme" }],
      });
      expect(w2.consistencyToken).toBe(2);

      const changesPage1 = yield* warded.readChanges({ tenantId: "tenant_a", pageSize: 2 });
      expect(changesPage1.changes).toHaveLength(2);
      expect(changesPage1.continuationToken).toBeDefined();
      const changesPage2 = yield* warded.readChanges({
        tenantId: "tenant_a",
        pageSize: 10,
        continuationToken: changesPage1.continuationToken!,
      });
      const allOps = [...changesPage1.changes, ...changesPage2.changes].map((c) => c.operation);
      expect(allOps).toEqual([
        "TUPLE_OPERATION_WRITE",
        "TUPLE_OPERATION_WRITE",
        "TUPLE_OPERATION_WRITE",
        "TUPLE_OPERATION_DELETE",
      ]);

      // 6. Stored Assertions round-trip and execution in Postgres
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
      const assertionRun = yield* warded.runAssertions({ tenantId: "tenant_a", modelId: modelA2.id });
      expect(assertionRun.passed).toBe(true);

      // 7. Atomic transaction rollback: failing tx rolls back tuple write, changelog, and version bump
      const db = yield* PgDrizzle.makeWithDefaults();
      const rollbackExit = yield* Effect.exit(
        db.transaction((tx) =>
          Effect.gen(function* () {
            yield* mutateTuplesInTx(tx, "tenant_a", {
              writes: [parseTupleInputForTest("user:bob", "viewer", "document:roadmap")],
            });
            return yield* Effect.fail("simulated domain failure");
          }),
        ),
      );
      expect(rollbackExit._tag).toBe("Failure");

      const checkBobAfterRollback = yield* warded.check({
        tenantId: "tenant_a",
        user: "user:bob",
        relation: "viewer",
        object: "document:roadmap",
      });
      expect(checkBobAfterRollback.allowed).toBe(false);
      expect(checkBobAfterRollback.consistencyToken).toBe(2);

      // 8. Direct mutateTuplesInTx enforces the 16 KiB / JSON-domain tuple condition context invariant,
      // and Postgres reads return transitively frozen condition contexts.
      const pgCtxTooBig = yield* Effect.exit(
        db.transaction((tx) =>
          mutateTuplesInTx(tx, "tenant_a", {
            writes: [
              {
                ...parseTupleInputForTest("user:eve", "viewer", "document:roadmap"),
                condition: { name: "active_grant", context: { big: "x".repeat(17_000) } },
              },
            ],
          }),
        ),
      );
      expect(pgCtxTooBig._tag).toBe("Failure");

      const pgCtxUnsupported = yield* Effect.exit(
        db.transaction((tx) =>
          mutateTuplesInTx(tx, "tenant_a", {
            writes: [
              {
                ...parseTupleInputForTest("user:eve", "viewer", "document:roadmap"),
                condition: { name: "active_grant", context: { bad: new Map() } },
              },
            ],
          }),
        ),
      );
      expect(pgCtxUnsupported._tag).toBe("Failure");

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

  test("enforces real Postgres Row-Level Security under a non-superuser role", async () => {
    const pglite = new PGlite();
    const pgClientLayer = DrizzlePostgresClient.layer(pglite);
    const appLayer = WardedPgLive.pipe(Layer.provideMerge(pgClientLayer));

    const program = Effect.gen(function* () {
      yield* migrateWarded();
      const db = yield* PgDrizzle.makeWithDefaults();
      const warded = yield* Warded;

      yield* warded.setModel("tenant_a", DOC_MODEL);
      yield* warded.setModel("tenant_b", DOC_MODEL);
      yield* warded.write({
        tenantId: "tenant_a",
        writes: [{ user: "user:alice", relation: "viewer", object: "document:secret_a" }],
      });
      yield* warded.write({
        tenantId: "tenant_b",
        writes: [{ user: "user:bob", relation: "viewer", object: "document:secret_b" }],
      });

      // Enable RLS on all 5 Warded tables and create a non-superuser application role
      yield* enableTenantRls(db);
      yield* db.execute(sql.raw(`CREATE ROLE warded_app_user NOSUPERUSER NOBYPASSRLS`));
      yield* db.execute(
        sql.raw(
          `GRANT SELECT, INSERT, UPDATE, DELETE ON warded_tenants, warded_models, warded_tuples, warded_changelog, warded_assertions TO warded_app_user`,
        ),
      );
      yield* db.execute(
        sql.raw(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO warded_app_user`),
      );

      // Under non-superuser role scoped to tenant_a, raw SQL can ONLY see tenant_a rows
      const visibleUnderTenantA = yield* db.transaction((tx) =>
        Effect.gen(function* () {
          yield* tx.execute(sql.raw(`SET LOCAL ROLE warded_app_user`));
          yield* setTransactionTenantContext(tx, "tenant_a");
          const rows = yield* tx.execute(
            sql.raw(`SELECT tenant_id, object_id FROM warded_tuples ORDER BY object_id`),
          );
          return rows.rows as { tenant_id: string; object_id: string }[];
        }),
      );
      expect(visibleUnderTenantA).toEqual([{ tenant_id: "tenant_a", object_id: "secret_a" }]);

      // Under non-superuser role with NO app.tenant_id set, raw SQL sees ZERO rows
      const visibleUnscoped = yield* db.transaction((tx) =>
        Effect.gen(function* () {
          yield* tx.execute(sql.raw(`SET LOCAL ROLE warded_app_user`));
          const rows = yield* tx.execute(sql.raw(`SELECT tenant_id FROM warded_tuples`));
          return rows.rows;
        }),
      );
      expect(visibleUnscoped).toEqual([]);

      // Attempting a cross-tenant INSERT under tenant_a context is blocked by Postgres RLS WITH CHECK
      const crossTenantInsertExit = yield* Effect.exit(
        db.transaction((tx) =>
          Effect.gen(function* () {
            yield* tx.execute(sql.raw(`SET LOCAL ROLE warded_app_user`));
            yield* setTransactionTenantContext(tx, "tenant_a");
            yield* tx.execute(
              sql.raw(
                `INSERT INTO warded_tuples (tenant_id, object_type, object_id, relation, user_raw) VALUES ('tenant_b', 'document', 'forged', 'viewer', 'user:eve')`,
              ),
            );
          }),
        ),
      );
      expect(crossTenantInsertExit._tag).toBe("Failure");
    }).pipe(Effect.provide(appLayer));

    await Effect.runPromise(program);
    await pglite.close();
  });

  test("runs WardedPgRlsLive end-to-end as a non-superuser role with StoreRegistry and store purge", async () => {
    const pglite = new PGlite();
    const pgClientLayer = DrizzlePostgresClient.layer(pglite);

    // Migrate and enable RLS as superuser, then grant privileges and SET ROLE to non-superuser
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
        const warded = yield* Warded;

        const storeA = yield* warded.createStore("Acme");
        const storeB = yield* warded.createStore("Globex");
        expect((yield* warded.getStore(storeA.id))?.name).toBe("Acme");

        const allStores = yield* warded.listStores();
        expect(allStores.stores).toHaveLength(2);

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

        // Delete storeA under RLS: purges storeA completely while keeping storeB intact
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
