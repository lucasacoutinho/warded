import { PGlite } from "@electric-sql/pglite";
import { DrizzlePostgresClient } from "drizzle-orm/postgres/client/effect/pglite";
import * as PgDrizzle from "drizzle-orm/postgres/effect";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import { expect, test } from "vitest";
import { Warded as EffectWarded } from "../src/effect/index.ts";
import { migrateWarded, mutateTuplesInTx, WardedPgLive } from "../src/pg/effect.ts";
import { PgStore } from "../src/pg/index.ts";
import { Warded, type WardedStore } from "../src/index.ts";
import type { Tuple } from "../src/types.ts";
import { makePg } from "./support/engines.ts";

const MODEL = `
model
  schema 1.1
type staff
type console
  relations
    define admin: [staff]
`;

const admin = (id: string): Tuple => ({
  object: { typeName: "console", id: "c" },
  relation: "admin",
  user: { kind: "direct", ref: { typeName: "staff", id } },
});

// Drizzle's Effect clients take the connection from the fiber, so a service that was built over the
// pool reads inside the transaction around it.
test("a rolled back transaction leaves no verdict behind", { timeout: 60_000 }, async () => {
  const pglite = new PGlite();
  const program = Effect.gen(function* () {
    yield* migrateWarded();
    const db = yield* PgDrizzle.makeWithDefaults();
    const warded = yield* EffectWarded;
    const tenantId = "t";
    const ask = (id: string) => ({ user: `staff:${id}`, relation: "admin", object: "console:c" });
    const check = (id: string) => warded.check({ tenantId, ...ask(id) });
    const batch = (id: string) =>
      warded
        .batchCheck({ tenantId, checks: [{ correlationId: "a", ...ask(id) }] })
        .pipe(Effect.map((r) => r.results.a));
    const commit = (tuple: Tuple) =>
      db.transaction((tx) => mutateTuplesInTx(tx, tenantId, { writes: [tuple] }));

    yield* warded.writeAuthorizationModel(tenantId, MODEL);
    yield* warded.write({ tenantId, writes: [admin("seed")] });
    // Fill the cache, so batchCheck looks parts up as well.
    expect((yield* check("seed")).allowed).toBe(true);

    const inside = yield* db
      .transaction((tx) =>
        Effect.gen(function* () {
          yield* mutateTuplesInTx(tx, tenantId, { writes: [admin("a"), admin("b")] });
          const first = yield* check("a");
          const second = yield* check("a");
          const batched = yield* batch("b");
          return yield* Effect.fail({ first, second, batched });
        }),
      )
      .pipe(Effect.flip);
    expect(inside).toMatchObject({
      first: { allowed: true, cached: false },
      second: { allowed: true, cached: false },
      batched: { allowed: true },
    });

    // This commit reaches the version that the rolled back transaction had seen.
    yield* commit(admin("other"));
    expect(yield* check("a")).toMatchObject({ allowed: false, cached: false });
    expect(yield* batch("b")).toMatchObject({ allowed: false });
    expect(yield* check("a")).toMatchObject({ allowed: false, cached: true });
  });
  await Effect.runPromise(
    program.pipe(Effect.provide(WardedPgLive.pipe(Layer.provideMerge(DrizzlePostgresClient.layer(pglite))))),
  );
  await pglite.close();
});

test("a transaction that changed nothing still uses the cache", { timeout: 60_000 }, async () => {
  const pglite = new PGlite();
  const program = Effect.gen(function* () {
    yield* migrateWarded();
    const db = yield* PgDrizzle.makeWithDefaults();
    const warded = yield* EffectWarded;
    const req = { tenantId: "t", user: "staff:seed", relation: "admin", object: "console:c" };
    yield* warded.writeAuthorizationModel("t", MODEL);
    yield* warded.write({ tenantId: "t", writes: [admin("seed")] });
    yield* warded.check(req);
    expect(yield* db.transaction(() => warded.check(req))).toMatchObject({ allowed: true, cached: true });
  });
  await Effect.runPromise(
    program.pipe(Effect.provide(WardedPgLive.pipe(Layer.provideMerge(DrizzlePostgresClient.layer(pglite))))),
  );
  await pglite.close();
});

test("an engine over a transaction does not cache its uncommitted changes", { timeout: 60_000 }, async () => {
  const { pglite, store } = await makePg();
  const req = { tenantId: "t", user: "staff:a", relation: "admin", object: "console:c" };
  await Warded.engine({ store }).writeAuthorizationModel("t", MODEL);
  await store.tuples.mutate("t", { writes: [admin("seed")] });
  await store.db.transaction(async (tx) => {
    const engine = Warded.engine({ store: PgStore.fromDb(tx) });
    await engine.check(req);
    expect(await engine.check(req)).toMatchObject({ allowed: false, cached: true });
    await store.inTx(tx, "t", { writes: [admin("a")] });
    expect(await engine.check(req)).toMatchObject({ allowed: true, cached: false });
    expect(await engine.check(req)).toMatchObject({ allowed: true, cached: false });
  });
  await store.dispose?.();
  await pglite.close();
});

test("a store that reports uncommitted reads is never answered from a cache", { timeout: 60_000 }, async () => {
  const { pglite, store } = await makePg();
  let uncommitted = true;
  const fast = store.fastPath!;
  const marked: WardedStore = {
    ...store,
    fastPath: {
      ...fast,
      readVersionAndLatestModelId: async (t, m) => ({
        ...(await fast.readVersionAndLatestModelId!(t, m)),
        uncommitted,
      }),
      readTupleSets: async (t, reads, o) => ({ ...(await fast.readTupleSets!(t, reads, o)), uncommitted }),
      withSnapshot: (t, use) =>
        fast.withSnapshot!(t, (read) => use(async (reads) => ({ ...(await read(reads)), uncommitted }))),
    },
  };
  const engine = Warded.engine({ store: marked });
  const req = { tenantId: "t", user: "staff:a", relation: "admin" };
  const check = async () => (await engine.check({ ...req, object: "console:c" })).cached;
  const list = async () =>
    (await engine.listObjects({ ...req, type: "console" })).objects.map((o) => o.id);
  await engine.writeAuthorizationModel("t", MODEL);
  await store.tuples.mutate("t", { writes: [admin("a")] });

  // The first check has nothing cached to look up, so only its tuple read reports the state.
  expect([await check(), await list(), await check()]).toEqual([false, ["c"], false]);

  // Rows that go without a version move show which answers came from the cache.
  uncommitted = false;
  await pglite.exec("DELETE FROM warded_tuples WHERE user_raw = 'staff:a'");
  expect(await list()).toEqual([]);
  await store.tuples.mutate("t", { writes: [admin("a")] });

  expect([await check(), await list()]).toEqual([false, ["c"]]);
  await pglite.exec("DELETE FROM warded_tuples WHERE user_raw = 'staff:a'");
  expect([await check(), await list()]).toEqual([true, ["c"]]);
  uncommitted = true;
  expect([await check(), await list()]).toEqual([false, []]);
  await store.dispose?.();
  await pglite.close();
});
