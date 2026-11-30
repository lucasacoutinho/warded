import { sql } from "drizzle-orm";
import { PgClient } from "@effect/sql-pg";
import { makeWithDefaults as makeEffectPostgres } from "drizzle-orm/effect-postgres";
import { DrizzlePostgresClient } from "drizzle-orm/postgres/client/effect/node";
import * as PgDrizzle from "drizzle-orm/postgres/effect";
import * as Effect from "effect/Effect";
import * as Redacted from "effect/Redacted";
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import {
  AssertionsStore,
  makeWardedService,
  ModelStore,
  StoreRegistry,
  TupleStore,
  WardedBackendFastPath,
} from "../src/effect/index.ts";
import {
  makePgAssertionsStore,
  makePgBackendFastPath,
  makePgModelStore,
  makePgStoreRegistry,
  makePgTupleStore,
  mutateTuplesInTx,
} from "../src/pg/effect.ts";
import { PgStore, type PgWardedStore } from "../src/pg/index.ts";
import { MAX_INSERT_ATTEMPTS, TENANT_STRIPES } from "../src/pg/shared.ts";
import type { Tuple, TupleCondition } from "../src/types.ts";
import { effectEngine, promiseEngine, type TestEngine } from "./support/engines.ts";

/**
 * Cases that need more than one connection, which PGlite does not have.
 *
 *   WARDED_TEST_PG_URL=postgres://... pnpm vitest run test/pg-server.test.ts
 *
 * The database is migrated and keeps the rows of the test tenants, so use a disposable one.
 */
const url = process.env.WARDED_TEST_PG_URL;

const follows = (user: string, object: string): Tuple => ({
  object: { typeName: "profile", id: object },
  relation: "follower",
  user: { kind: "direct", ref: { typeName: "user", id: user } },
});

/** A whole-tenant read sets this level itself, which an open transaction accepts only if it has it. */
const REPEATABLE_READ = { isolationLevel: "repeatable read" } as const;

describe.skipIf(url === undefined)("concurrent connections on a Postgres server", () => {
  type Tx = Parameters<PgWardedStore["inTx"]>[0];
  let store: PgWardedStore;
  /** Drizzle rejects a pool that is used inside its own transaction callback. */
  let other: PgWardedStore;
  const tenant = (name: string) => `${name}-${randomUUID()}`;
  const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

  beforeAll(async () => {
    store = await PgStore.make({ url: url!, migrate: true, maxConnections: 30 });
    other = await PgStore.make({ url: url!, maxConnections: 2 });
  }, 60_000);

  afterAll(async () => {
    await store?.dispose?.();
    await other?.dispose?.();
  });

  test("the version counts the commits that changed something, and covers each token", async () => {
    const tenantId = tenant("version");
    let behind = 0;
    await Promise.all(
      Array.from({ length: 16 }, async (_, w) => {
        let last = 0;
        for (let i = 0; i < 20; i++) {
          const { version } = await store.tuples.mutate(tenantId, { writes: [follows(`u${w}`, `p${i}`)] });
          expect(version).toBeGreaterThan(last);
          last = version;
          if ((await store.tuples.getVersion(tenantId)) < version) behind++;
          await store.tuples.mutate(tenantId, { writes: [follows(`u${w}`, `p${i}`)] });
        }
      }),
    );
    expect(behind).toBe(0);
    expect(await store.tuples.getVersion(tenantId)).toBe(16 * 20);
    const stripes = await store.db.execute(
      sql`SELECT count(*)::int AS n FROM warded_tenants WHERE tenant_id = ${tenantId}`,
    );
    expect((stripes as unknown as { rows: { n: number }[] }).rows[0]!.n).toBeGreaterThan(4);
  });

  test("a reader that tails the changelog misses nothing", async () => {
    const tenantId = tenant("changes");
    const seen: number[] = [];
    let token: string | undefined;
    let stop = false;
    let overtaken = 0;
    const drain = async () => {
      for (;;) {
        const page = await store.tuples.readChanges(tenantId, {
          pageSize: 1000,
          ...(token !== undefined ? { continuationToken: token } : {}),
        });
        token = page.continuationToken;
        if (page.changes.length === 0) return;
        for (const c of page.changes) {
          if (c.sequence < (seen.at(-1) ?? 0)) overtaken++;
          seen.push(c.sequence);
        }
      }
    };
    // Stay at the tail, where transactions are still open behind the newest row.
    const reader = (async () => {
      while (!stop) await drain();
    })();
    const until = Date.now() + 2000;
    let commits = 0;
    await Promise.all(
      Array.from({ length: 16 }, async (_, w) => {
        for (let i = 0; Date.now() < until; i++) {
          await store.db.transaction(async (tx) => {
            await store.inTx(tx, tenantId, { writes: [follows(`u${w}`, `p${i}`)] });
            if (i % 3 === 0) await sleep(10);
          });
          commits++;
        }
      }),
    );
    stop = true;
    await reader;
    await drain();
    expect(seen).toHaveLength(commits);
    expect(new Set(seen).size).toBe(commits);
    // The race happened: rows arrived after a row with a larger sequence had been read.
    expect(overtaken).toBeGreaterThan(0);
  });

  test("changes of one tuple arrive in order however the writers interleave", async () => {
    const tenantId = tenant("order");
    const ops: string[] = [];
    let token: string | undefined;
    let stop = false;
    const drain = async () => {
      for (;;) {
        const page = await store.tuples.readChanges(tenantId, {
          pageSize: 3,
          ...(token !== undefined ? { continuationToken: token } : {}),
        });
        token = page.continuationToken;
        if (page.changes.length === 0) return;
        for (const c of page.changes) ops.push(c.operation);
      }
    };
    const reader = (async () => {
      while (!stop) await drain();
    })();
    const t = follows("u", "p");
    await Promise.all(
      Array.from({ length: 12 }, async (_, w) => {
        for (let i = 0; i < 30; i++) {
          await store.tuples.mutate(tenantId, w % 2 ? { writes: [t] } : { deletes: [t] });
        }
      }),
    );
    stop = true;
    await reader;
    await drain();
    expect(ops.length).toBeGreaterThan(10);
    ops.forEach((op, i) => {
      expect(op).toBe(i % 2 === 0 ? "TUPLE_OPERATION_WRITE" : "TUPLE_OPERATION_DELETE");
    });
  });

  test("a slow transaction does not hold up writers on other stripes", async () => {
    const tenantId = tenant("slow");
    const pidOf = async (tx: Parameters<Parameters<typeof store.db.transaction>[0]>[0]) => {
      const res = (await tx.execute(sql`SELECT pg_backend_pid() AS pid`)) as unknown as {
        rows: { pid: number }[];
      };
      return res.rows[0]!.pid;
    };
    let slowPid = 0;
    let release = () => {};
    const held = new Promise<void>((r) => (release = r));
    const started = Promise.withResolvers<void>();
    const slow = store.db.transaction(async (tx) => {
      slowPid = await pidOf(tx);
      await store.inTx(tx, tenantId, { writes: [follows("slow", "p")] });
      started.resolve();
      await held;
    });
    await started.promise;
    const before = await store.tuples.getVersion(tenantId);
    let others = 0;
    await Promise.all(
      Array.from({ length: 6 }, (_, w) =>
        store.db.transaction(async (tx) => {
          if ((await pidOf(tx)) % TENANT_STRIPES === slowPid % TENANT_STRIPES) return;
          await store.inTx(tx, tenantId, { writes: [follows(`u${w}`, "p")] });
          others++;
        }),
      ),
    );
    expect(others).toBeGreaterThan(0);
    expect(before).toBe(0);
    expect(await store.tuples.getVersion(tenantId)).toBe(others);
    release();
    await slow;
    expect(await store.tuples.getVersion(tenantId)).toBe(others + 1);
  });

  test("no query mixes two states while a writer keeps swapping them", async () => {
    const tenantId = tenant("swap");
    const writer = promiseEngine(store);
    const engines: TestEngine[] = [promiseEngine(store), await effectEngine(store)];
    await writer.writeAuthorizationModel(
      tenantId,
      `
model
  schema 1.1
type user
type folder
  relations
    define viewer: [user]
type document
  relations
    define parent: [folder]
    define viewer: viewer from parent
`,
    );
    const link = { user: "folder:f1", relation: "parent", object: "document:d1" };
    const member = { user: "user:ann", relation: "viewer", object: "folder:f1" };
    await writer.write({ tenantId, writes: [link] });
    let stop = false;
    const swapping = (async () => {
      while (!stop) {
        await writer.write({ tenantId, deletes: [link], writes: [member] });
        await writer.write({ tenantId, deletes: [member], writes: [link] });
      }
    })();
    // Unrelated writers move the other stripes meanwhile.
    const noise = Array.from({ length: 4 }, async (_, w) => {
      for (let i = 0; !stop; i++) {
        await writer.write({
          tenantId,
          writes: [{ user: `user:n${w}`, relation: "viewer", object: `folder:n${i}` }],
        });
      }
    });

    const q = { tenantId, user: "user:ann", relation: "viewer" };
    const until = Date.now() + 4000;
    let ops = 0;
    let granted = 0;
    const note = (bad: boolean) => {
      ops++;
      if (bad) granted++;
    };
    await Promise.all(
      Array.from({ length: 8 }, async (_, w) => {
        const engine = engines[w % 2]!;
        const extra = w < 4 ? { consistency: "HIGHER_CONSISTENCY" as const } : {};
        while (Date.now() < until) {
          const object = "document:d1";
          note((await engine.check({ ...q, object, ...extra })).allowed);
          const batch = await engine.batchCheck({
            tenantId,
            checks: [{ correlationId: "a", user: q.user, relation: q.relation, object }],
            ...extra,
          });
          const item = batch.results.a!;
          note("allowed" in item && item.allowed);
          note((await engine.listObjects({ ...q, type: "document", ...extra })).objects.length > 0);
          const users = await engine.listUsers({ tenantId, object, relation: "viewer", filters: ["user"] });
          note(users.users.length > 0);
        }
      }),
    );
    stop = true;
    await Promise.all([swapping, ...noise]);
    expect(granted).toBe(0);
    expect(ops).toBeGreaterThan(200);
  });

  const followsP = (condition?: TupleCondition): Tuple => ({
    ...follows("a", "p"),
    ...(condition !== undefined ? { condition } : {}),
  });
  const lease = (expires_at: string): TupleCondition => ({ name: "lease", context: { expires_at } });
  const conflict = { _tag: "TupleConflictError", kind: "condition" };

  test("of two racing writes with different conditions one is told", { timeout: 60_000 }, async () => {
    for (let i = 0; i < 40; i++) {
      const tenant = `race-${randomUUID()}`;
      const results = await Promise.allSettled(
        [undefined, lease("2026-01-01T00:00:00Z"), lease("2027-01-01T00:00:00Z")].map((c) =>
          store.tuples.mutate(tenant, { writes: [followsP(c)] }),
        ),
      );
      expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
      for (const r of results) {
        if (r.status === "rejected") expect(r.reason).toMatchObject(conflict);
      }
      expect(await store.tuples.getVersion(tenant)).toBe(1);
    }
  });

  test("a write that waits for an uncommitted one sees its condition", { timeout: 60_000 }, async () => {
    const tenant = `wait-${randomUUID()}`;
    let second: Promise<unknown> | undefined;
    await store.db.transaction(async (tx) => {
      await store.inTx(tx, tenant, { writes: [followsP(lease("2027-01-01T00:00:00Z"))] });
      second = other.tuples.mutate(tenant, { writes: [followsP()] }).catch((err: unknown) => err);
      await new Promise((r) => setTimeout(r, 150));
    });
    expect(await second).toMatchObject(conflict);
  });

  /** Run `between` after the insert skipped a stored tuple and before the store reads it back. */
  const beforeReadBack = (tx: Tx, between: (n: number) => Promise<unknown>): Tx => {
    let n = 0;
    return new Proxy(tx, {
      get: (target, key) => {
        if (key === "select") {
          return (columns: never) => ({
            from: (table: never) => ({
              where: async (where: never) => {
                await between(n++);
                return target.select(columns).from(table).where(where);
              },
            }),
          });
        }
        const value = Reflect.get(target, key) as unknown;
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
  };

  test("a delete after the insert skipped the tuple does not lose the write", { timeout: 60_000 }, async () => {
    const tenant = `gone-${randomUUID()}`;
    await store.tuples.mutate(tenant, { writes: [followsP(lease("2026-01-01T00:00:00Z"))] });
    const result = await store.db.transaction((tx) =>
      store.inTx(
        beforeReadBack(tx, () => other.tuples.mutate(tenant, { deletes: [followsP()] })),
        tenant,
        { writes: [followsP()] },
      ),
    );
    expect(result.changed).toBe(true);
    expect((await store.tuples.readTuples(tenant)).tuples).toEqual([followsP()]);
  });

  test("a delete after the insert skipped the tuple does not lose the write, native Effect store", {
    timeout: 60_000,
  }, async () => {
    const tenant = `gone-${randomUUID()}`;
    await store.tuples.mutate(tenant, { writes: [followsP(lease("2026-01-01T00:00:00Z"))] });
    const program = Effect.gen(function* () {
      const db = yield* PgDrizzle.makeWithDefaults();
      return yield* db.transaction((tx) => {
        const hooked = new Proxy(tx, {
          get: (target, key) => {
            if (key === "select") {
              return (columns: never) => ({
                from: (table: never) => ({
                  where: (where: never) =>
                    Effect.promise(() => other.tuples.mutate(tenant, { deletes: [followsP()] })).pipe(
                      Effect.andThen(target.select(columns).from(table).where(where)),
                    ),
                }),
              });
            }
            const value = Reflect.get(target, key) as unknown;
            return typeof value === "function" ? value.bind(target) : value;
          },
        });
        return mutateTuplesInTx(hooked, tenant, { writes: [followsP()] });
      });
    });
    const result = await Effect.runPromise(
      program.pipe(Effect.provide(DrizzlePostgresClient.layer({ url: Redacted.make(url!) }))),
    );
    expect(result.changed).toBe(true);
    expect((await store.tuples.readTuples(tenant)).tuples).toEqual([followsP()]);
  });

  test("a replacement after the insert skipped the tuple is compared", { timeout: 60_000 }, async () => {
    const tenant = `swapped-${randomUUID()}`;
    await store.tuples.mutate(tenant, { writes: [followsP()] });
    await expect(
      store.db.transaction((tx) =>
        store.inTx(
          beforeReadBack(tx, () =>
            other.tuples.mutate(tenant, { deletes: [followsP()], writes: [followsP(lease("2026-01-01T00:00:00Z"))] }),
          ),
          tenant,
          { writes: [followsP()] },
        ),
      ),
    ).rejects.toMatchObject(conflict);
  });

  test("a tuple that keeps moving ends in an error", { timeout: 60_000 }, async () => {
    const tenant = `moving-${randomUUID()}`;
    await store.tuples.mutate(tenant, { writes: [followsP(lease("2026-01-01T00:00:00Z"))] });
    let reads = 0;
    await expect(
      store.db.transaction((tx) =>
        store.inTx(
          new Proxy(tx, {
            get: (target, key) => {
              if (key === "select") return () => ({ from: () => ({ where: async () => (reads++, []) }) });
              const value = Reflect.get(target, key) as unknown;
              return typeof value === "function" ? value.bind(target) : value;
            },
          }),
          tenant,
          { writes: [followsP()] },
        ),
      ),
    ).rejects.toMatchObject({ _tag: "StoreError" });
    expect(reads).toBe(MAX_INSERT_ATTEMPTS);
  });

  test.each([
    ["with bounded reads", true],
    ["with whole-tenant reads", false],
  ])("the Effect stores run over another Drizzle driver and its transactions, %s", { timeout: 60_000 }, async (_, bounded) => {
    const tenantId = tenant("effect-postgres");
    const model = `
model
  schema 1.1
type user
type profile
  relations
    define follower: [user]
`;
    const program = Effect.gen(function* () {
      const db = yield* makeEffectPostgres();
      const warded = yield* makeWardedService.pipe(
        Effect.provideService(StoreRegistry, makePgStoreRegistry(db)),
        Effect.provideService(TupleStore, makePgTupleStore(db)),
        Effect.provideService(ModelStore, makePgModelStore(db)),
        Effect.provideService(AssertionsStore, makePgAssertionsStore(db)),
        bounded
          ? Effect.provideService(WardedBackendFastPath, makePgBackendFastPath(db))
          : (service) => service,
      );
      const check = (user: string) =>
        warded.check({ tenantId, user: `user:${user}`, relation: "follower", object: "profile:p" });
      const batch = (user: string) =>
        warded
          .batchCheck({
            tenantId,
            checks: [{ correlationId: "x", user: `user:${user}`, relation: "follower", object: "profile:p" }],
          })
          .pipe(Effect.map((r) => r.results.x));
      const context = yield* Effect.context<never>();
      yield* warded.writeAuthorizationModel(tenantId, model);
      yield* db.transaction((tx) => mutateTuplesInTx(tx, tenantId, { writes: [follows("a", "p")] }));
      expect(yield* check("a")).toMatchObject({ allowed: true, cached: false });

      const inside = yield* db
        .transaction((tx) =>
          Effect.gen(function* () {
            yield* mutateTuplesInTx(tx, tenantId, { writes: [follows("b", "p")] });
            return yield* Effect.fail(yield* check("b"));
          }),
          REPEATABLE_READ,
        )
        .pipe(Effect.flip);
      expect(inside).toMatchObject({ allowed: true, cached: false });
      yield* Effect.promise(() => other.tuples.mutate(tenantId, { writes: [follows("c", "p")] }));
      expect(yield* check("b")).toMatchObject({ allowed: false, cached: false });

      // Under REPEATABLE READ the own change and a foreign commit can stand at the same version.
      const revoked = yield* db.transaction(
        (tx) =>
          Effect.gen(function* () {
            yield* mutateTuplesInTx(tx, tenantId, { deletes: [follows("a", "p")] });
            yield* Effect.promise(() => other.tuples.mutate(tenantId, { writes: [follows("d", "p")] }));
            // The same service, outside the transaction, caches that the grant still stands.
            const outside = yield* Effect.promise(() => Effect.runPromiseWith(context)(check("a")));
            expect(outside).toMatchObject({ allowed: true });
            return [yield* check("a"), (yield* batch("a"))] as const;
          }),
        REPEATABLE_READ,
      );
      expect(revoked).toMatchObject([{ allowed: false, cached: false }, { allowed: false }]);
    });
    await Effect.runPromise(
      program.pipe(Effect.provide(PgClient.layer({ url: Redacted.make(url!) })), Effect.scoped),
    );
  });
});
