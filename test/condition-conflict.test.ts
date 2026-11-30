import { PGlite } from "@electric-sql/pglite";
import { DrizzlePostgresClient } from "drizzle-orm/postgres/client/effect/pglite";
import * as PgDrizzle from "drizzle-orm/postgres/effect";
import * as Effect from "effect/Effect";
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { syncBetterAuthEvent, syncBetterAuthEventInTx } from "../src/better-auth/index.ts";
import { syncBetterAuthEventInTxEffect } from "../src/better-auth/effect.ts";
import { TupleConflictError } from "../src/errors.ts";
import { WardedHttpConflict } from "../src/http/effect.ts";
import { WardedHttpClientError } from "../src/http/index.ts";
import { Store } from "../src/index.ts";
import { makePgTupleStore, migrateWarded, mutateTuplesInTx } from "../src/pg/effect.ts";
import type { TupleMutationBatch, TupleMutationResult } from "../src/store.ts";
import { conditionEq, normalizeTuple, type Tuple, type TupleCondition, type TupleInput } from "../src/types.ts";
import {
  effectEngine,
  effectPgEngine,
  makePg,
  memoryStore,
  promiseEngine,
  type TestEngine,
} from "./support/engines.ts";

const MODEL = `
model
  schema 1.1
type user
type profile
  relations
    define follower: [user, user with lease, user with other_lease]
    define banned: [user, user with lease]
    define viewer: follower but not banned
condition lease(now: timestamp, expires_at: timestamp) {
  now < expires_at
}
condition other_lease(now: timestamp, expires_at: timestamp) {
  now < expires_at
}
`;

const PAST = "2026-01-01T00:00:00Z";
const NOW = "2026-06-01T00:00:00Z";
const FUTURE = "2027-01-01T00:00:00Z";

const grant = (user: string, condition?: TupleCondition, relation = "follower"): TupleInput => ({
  user: `user:${user}`,
  relation,
  object: "profile:p",
  ...(condition !== undefined ? { condition } : {}),
});
const lease = (expires_at: string): TupleCondition => ({ name: "lease", context: { expires_at } });
const conflict = { _tag: "TupleConflictError", kind: "condition" };

describe("a write cannot pass for a different condition of a stored tuple", () => {
  const engines: [name: string, engine: TestEngine][] = [];
  let pglite: PGlite;

  beforeAll(async () => {
    const pg = await makePg();
    pglite = pg.pglite;
    engines.push(
      ["Promise engine, memory", promiseEngine(memoryStore())],
      ["Effect service, memory", await effectEngine(memoryStore())],
      ["Promise engine, Postgres", promiseEngine(pg.store)],
      ["Effect service, lifted Postgres", await effectEngine(pg.store)],
      ["Effect service, native Postgres", (await effectPgEngine()).engine],
    );
  }, 60_000);

  afterAll(async () => {
    for (const [, engine] of engines) await engine.dispose();
    await pglite.close();
  });

  const forEachEngine = async (
    body: (h: {
      readonly name: string;
      readonly write: (...writes: TupleInput[]) => Promise<{ readonly consistencyToken: number }>;
      readonly replace: (from: TupleInput, to: TupleInput) => Promise<unknown>;
      readonly allowed: (user: string, relation?: string) => Promise<boolean>;
      readonly token: () => Promise<number>;
    }) => Promise<void>,
  ): Promise<void> => {
    for (const [name, engine] of engines) {
      const tenantId = `condition-${randomUUID()}`;
      await engine.writeAuthorizationModel(tenantId, MODEL);
      await body({
        name,
        write: (...writes) => engine.write({ tenantId, writes }),
        replace: (from, to) => engine.write({ tenantId, deletes: [from], writes: [to] }),
        allowed: async (user, relation = "follower") =>
          (
            await engine.check({
              tenantId,
              user: `user:${user}`,
              relation,
              object: "profile:p",
              context: { now: NOW },
            })
          ).allowed,
        token: async () => (await engine.write({ tenantId })).consistencyToken,
      });
    }
  };

  test("tightening and renewing are rejected and leave the tuple alone", { timeout: 60_000 }, () =>
    forEachEngine(async ({ name, write, allowed, token }) => {
      await write(grant("open"), grant("expired", lease(PAST)), grant("live", lease(FUTURE)));
      const before = await token();

      await expect(write(grant("open", lease(PAST))), name).rejects.toMatchObject(conflict);
      await expect(write(grant("expired", lease(FUTURE))), name).rejects.toMatchObject(conflict);
      await expect(write(grant("live", lease(PAST))), name).rejects.toMatchObject(conflict);
      await expect(write(grant("live")), name).rejects.toMatchObject(conflict);
      await expect(
        write(grant("live", { name: "other_lease", context: { expires_at: FUTURE } })),
        name,
      ).rejects.toMatchObject(conflict);

      expect([await allowed("open"), await allowed("expired"), await allowed("live")], name).toEqual([
        true,
        false,
        true,
      ]);
      expect(await token(), name).toBe(before);
    }),
  );

  test("a timed ban cannot pass for a permanent one", { timeout: 60_000 }, () =>
    forEachEngine(async ({ name, write, allowed }) => {
      await write(grant("a"), grant("a", lease(PAST), "banned"));
      await expect(write(grant("a", undefined, "banned")), name).rejects.toMatchObject(conflict);
      expect(await allowed("a", "viewer"), name).toBe(true);
    }),
  );

  test("writing the same condition again changes nothing", { timeout: 60_000 }, () =>
    forEachEngine(async ({ name, write, token }) => {
      const nested = { name: "lease", context: { expires_at: FUTURE, b: { y: [1, { p: 1, q: -0 }], x: null }, a: 1.5 } };
      const shuffled = { name: "lease", context: { a: 1.5, b: { x: null, y: [1, { q: 0, p: 1 }] }, expires_at: FUTURE } };
      await write(grant("a", nested), grant("b", lease(FUTURE)), grant("c"), grant("d", { name: "lease" }));
      const before = await token();

      await write(grant("a", shuffled));
      await write(grant("b", lease(FUTURE)), grant("c"), grant("a", shuffled));
      await write(grant("c"), grant("c"));
      await write(grant("d", { name: "lease", context: {} }));
      expect(await token(), name).toBe(before);

      for (const context of [
        { ...shuffled.context, a: 2 },
        { ...shuffled.context, b: { x: null, y: [{ q: 0, p: 1 }, 1] } },
        { ...shuffled.context, b: { x: null } },
        { ...shuffled.context, b: { x: null, y: [1] } },
        { ...shuffled.context, b: { x: null, y: [1, { q: 0, p: 1 }, 2] } },
        { ...shuffled.context, extra: null },
        { ...shuffled.context, a: "1.5" },
      ]) {
        await expect(write(grant("a", { name: "lease", context })), name).rejects.toMatchObject(conflict);
      }
    }),
  );

  test("a batch with one conflict writes and deletes nothing", { timeout: 60_000 }, () =>
    forEachEngine(async ({ name, write, replace, allowed, token }) => {
      await write(grant("a"), grant("old"));
      const before = await token();
      await expect(write(grant("new"), grant("a", lease(PAST))), name).rejects.toMatchObject(conflict);
      await expect(replace(grant("old"), grant("a", lease(PAST))), name).rejects.toMatchObject(conflict);
      expect([await allowed("new"), await allowed("old"), await allowed("a")], name).toEqual([
        false,
        true,
        true,
      ]);
      expect(await token(), name).toBe(before);
    }),
  );

  test("one batch cannot hold two conditions for a tuple", { timeout: 60_000 }, () =>
    forEachEngine(async ({ name, write, replace, allowed }) => {
      await expect(write(grant("a"), grant("a", lease(PAST))), name).rejects.toMatchObject(conflict);
      expect(await allowed("a"), name).toBe(false);
      await write(grant("b"));
      await replace(grant("b"), grant("b", lease(PAST)));
      expect(await allowed("b"), name).toBe(false);
    }),
  );

  test("a delete and a write in one call replace the condition", { timeout: 60_000 }, () =>
    forEachEngine(async ({ name, write, replace, allowed, token }) => {
      await write(grant("a"));
      const before = await token();
      await replace(grant("a"), grant("a", lease(PAST)));
      expect(await allowed("a"), name).toBe(false);
      await replace(grant("a"), grant("a", lease(FUTURE)));
      expect(await allowed("a"), name).toBe(true);
      expect(await token(), name).toBe(before + 2);
    }),
  );
});

describe("a conflict in the caller's transaction", () => {
  const tuple = (user: string, condition?: TupleCondition): Tuple => ({
    object: { typeName: "profile", id: "p" },
    relation: "follower",
    user: { kind: "direct", ref: { typeName: "user", id: user } },
    ...(condition !== undefined ? { condition } : {}),
  });
  const BATCHES: [name: string, batch: TupleMutationBatch][] = [
    ["a new tuple and a conflict", { writes: [tuple("new"), tuple("a", lease(PAST))] }],
    ["a delete and a conflict", { deletes: [tuple("old")], writes: [tuple("a", lease(PAST))] }],
    ["a new tuple and a duplicate", { writes: [tuple("new"), tuple("a")], onDuplicate: "error" }],
    ["a delete and a missing tuple", { deletes: [tuple("old"), tuple("gone")], onMissing: "error" }],
    ["one conflict", { writes: [tuple("a", lease(PAST))] }],
  ];

  interface Subject {
    readonly mutate: (tenant: string, batch: TupleMutationBatch) => Promise<TupleMutationResult>;
    /** Catch the conflict, write `after` in the same transaction, and commit. */
    readonly catchAndCommit: (tenant: string, batch: TupleMutationBatch, after: Tuple) => Promise<unknown>;
    readonly users: (tenant: string) => Promise<string[]>;
    readonly version: (tenant: string) => Promise<number>;
  }

  const scenario = async (s: Subject): Promise<void> => {
    for (const [name, batch] of BATCHES) {
      const tenant = `tx-${randomUUID()}`;
      await s.mutate(tenant, { writes: [tuple("a"), tuple("old")] });
      const before = await s.version(tenant);
      const caught = await s.catchAndCommit(tenant, batch, tuple("after"));
      expect(caught, name).toBeInstanceOf(TupleConflictError);
      // Rows that stay behind without a new version would leave cached verdicts in place.
      expect(await s.users(tenant), name).toEqual(["a", "after", "old"]);
      expect(await s.version(tenant), name).toBe(before + 1);
    }
  };

  const userIds = (tuples: readonly Tuple[]): string[] =>
    tuples.map((t) => (t.user.kind === "direct" ? t.user.ref.id : "?")).sort();

  test("keeps nothing of the batch, Promise store", { timeout: 60_000 }, async () => {
    const { pglite, store } = await makePg();
    await scenario({
      mutate: (tenant, batch) => store.tuples.mutate(tenant, batch),
      catchAndCommit: (tenant, batch, after) =>
        store.db.transaction(async (tx) => {
          const caught = await store.inTx(tx, tenant, batch).then(
            () => undefined,
            (err: unknown) => err,
          );
          await store.inTx(tx, tenant, { writes: [after] });
          return caught;
        }),
      users: async (tenant) => userIds((await store.tuples.readTuples(tenant)).tuples),
      version: (tenant) => store.tuples.getVersion(tenant),
    });
    await store.dispose?.();
    await pglite.close();
  });

  test("keeps nothing of the batch, native Effect store", { timeout: 60_000 }, async () => {
    const pglite = new PGlite();
    const program = Effect.gen(function* () {
      yield* migrateWarded();
      const db = yield* PgDrizzle.makeWithDefaults();
      const tuples = makePgTupleStore(db);
      const context = yield* Effect.context<never>();
      const run = Effect.runPromiseWith(context);
      yield* Effect.promise(() =>
        scenario({
          mutate: (tenant, batch) => run(tuples.mutate(tenant, batch)),
          catchAndCommit: (tenant, batch, after) =>
            run(
              db.transaction((tx) =>
                Effect.gen(function* () {
                  const caught = yield* Effect.flip(mutateTuplesInTx(tx, tenant, batch));
                  yield* mutateTuplesInTx(tx, tenant, { writes: [after] });
                  return caught;
                }),
              ),
            ),
          users: async (tenant) => userIds((await run(tuples.readTuples(tenant))).tuples),
          version: (tenant) => run(tuples.getVersion(tenant)),
        }),
      );
    });
    await Effect.runPromise(program.pipe(Effect.provide(DrizzlePostgresClient.layer(pglite))));
    await pglite.close();
  });
});

test("a context key that every object inherits is not equal to another key", () => {
  const inherited = JSON.parse('{"__proto__":{}}') as Record<string, unknown>;
  expect(conditionEq({ name: "c", context: inherited }, { name: "c", context: { x: 1 } })).toBe(false);
});

describe("a Better Auth role change whose new role is stored with a condition", () => {
  const EVENT = {
    kind: "memberRoleUpdated",
    organizationId: "acme",
    userId: "a",
    previousRole: "admin",
    nextRole: "member",
  } as const;
  const role = (relation: string, condition?: TupleCondition): Tuple => ({
    object: { typeName: "organization", id: "acme" },
    relation,
    user: { kind: "direct", ref: { typeName: "user", id: "a" } },
    ...(condition !== undefined ? { condition } : {}),
  });
  const STORED = [role("admin"), role("member", lease(PAST))];
  /** The old role is revoked, and the condition on the new one is neither dropped nor kept silently. */
  const AFTER = [role("member", lease(PAST))];

  test("is revoked and reported by the hook", async () => {
    const store = memoryStore();
    await store.tuples.mutate("acme", { writes: STORED });
    await expect(
      syncBetterAuthEvent(EVENT, {
        writeTuples: async ({ tenantId, writes, deletes }) => ({
          consistencyToken: (
            await store.tuples.mutate(tenantId, {
              writes: (writes ?? []).map((t) => normalizeTuple(t)!),
              deletes: (deletes ?? []).map((t) => normalizeTuple(t)!),
            })
          ).version,
        }),
      }),
    ).rejects.toMatchObject(conflict);
    expect((await store.tuples.readTuples("acme")).tuples).toEqual(AFTER);
  });

  test("is revoked when either HTTP client reports the conflict", async () => {
    const errors = [
      new WardedHttpClientError(409, 2017, "conflict"),
      new WardedHttpConflict({ code: 2017, message: "conflict" }),
    ];
    for (const error of errors) {
      const calls: unknown[] = [];
      const writeTuples = async (req: { readonly writes?: unknown }) => {
        calls.push(req);
        if (req.writes !== undefined) throw error;
        return { consistencyToken: 1 };
      };
      await expect(syncBetterAuthEvent(EVENT, { writeTuples })).rejects.toBe(error);
      expect(calls.slice(1)).toEqual([
        { tenantId: "acme", deletes: [{ user: "user:a", relation: "admin", object: "organization:acme" }] },
      ]);
    }
  });

  test("stays atomic when the write fails for another reason", async () => {
    const errors = [
      new Error("offline"),
      new TupleConflictError({ kind: "duplicate", message: "duplicate" }),
      new WardedHttpClientError(409, 2009, "duplicate"),
      new WardedHttpClientError(500, 2017, "internal"),
      new WardedHttpConflict({ code: 2009, message: "duplicate" }),
    ];
    for (const error of errors) {
      let calls = 0;
      const fail = async () => {
        calls++;
        throw error;
      };
      await expect(syncBetterAuthEvent(EVENT, { writeTuples: fail })).rejects.toBe(error);
      await expect(syncBetterAuthEventInTx(EVENT, fail)).rejects.toBe(error);
      const caught = await Effect.runPromise(
        Effect.flip(
          syncBetterAuthEventInTxEffect(EVENT, () => Effect.suspend(() => (calls++, Effect.fail(error)))),
        ),
      );
      expect(caught).toBe(error);
      expect(calls).toBe(3);
    }
  });

  test("reports a revocation that fails as well", async () => {
    const conflictError = new TupleConflictError({ kind: "condition", message: "conflict" });
    const revocationError = new Error("revocation failed");
    const write = async (batch: { readonly writes?: unknown }) => {
      throw batch.writes === undefined ? revocationError : conflictError;
    };
    await expect(syncBetterAuthEvent(EVENT, { writeTuples: write })).rejects.toBe(revocationError);
    await expect(syncBetterAuthEventInTx(EVENT, (_t, batch) => write(batch))).rejects.toBe(revocationError);
    const caught = await Effect.runPromise(
      Effect.flip(
        syncBetterAuthEventInTxEffect(EVENT, (_t, batch) =>
          Effect.fail<Error>(batch.writes === undefined ? revocationError : conflictError),
        ),
      ),
    );
    expect(caught).toBe(revocationError);
  });

  test("is revoked and reported in the caller's transaction", { timeout: 60_000 }, async () => {
    const { pglite, store } = await makePg();
    await store.tuples.mutate("acme", { writes: STORED });
    const caught = await store.db.transaction((tx) =>
      syncBetterAuthEventInTx(EVENT, (tenantId, batch) => store.inTx(tx, tenantId, batch)).catch(
        (err: unknown) => err,
      ),
    );
    expect(caught).toMatchObject(conflict);
    expect((await store.tuples.readTuples("acme")).tuples).toEqual(AFTER);
    expect(await store.tuples.getVersion("acme")).toBe(2);
    await store.dispose?.();
    await pglite.close();
  });

  test("is revoked and reported in the caller's Effect transaction", { timeout: 60_000 }, async () => {
    const pglite = new PGlite();
    const program = Effect.gen(function* () {
      yield* migrateWarded();
      const db = yield* PgDrizzle.makeWithDefaults();
      const tuples = makePgTupleStore(db);
      yield* tuples.mutate("acme", { writes: STORED });
      const caught = yield* db.transaction((tx) =>
        Effect.flip(
          syncBetterAuthEventInTxEffect(EVENT, (tenantId, batch) => mutateTuplesInTx(tx, tenantId, batch)),
        ),
      );
      return { caught, after: (yield* tuples.readTuples("acme")).tuples };
    });
    const { caught, after } = await Effect.runPromise(
      program.pipe(Effect.provide(DrizzlePostgresClient.layer(pglite))),
    );
    expect(caught).toMatchObject(conflict);
    expect(after).toEqual(AFTER);
    await pglite.close();
  });
});

test("the memory store reports the tuple it rejects", async () => {
  const store = Store.memory();
  const t: Tuple = {
    object: { typeName: "profile", id: "p" },
    relation: "follower",
    user: { kind: "direct", ref: { typeName: "user", id: "a" } },
  };
  await store.tuples.mutate("t", { writes: [t] });
  await expect(store.tuples.mutate("t", { writes: [{ ...t, condition: lease(PAST) }] })).rejects.toThrow(
    "Cannot write tuple (user:a, follower, profile:p): it already has a different condition",
  );
});
