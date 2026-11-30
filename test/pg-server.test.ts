import { sql } from "drizzle-orm";
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { PgStore, type PgWardedStore } from "../src/pg/index.ts";
import { TENANT_STRIPES } from "../src/pg/shared.ts";
import type { Tuple } from "../src/types.ts";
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

describe.skipIf(url === undefined)("concurrent connections on a Postgres server", () => {
  let store: PgWardedStore;
  const tenant = (name: string) => `${name}-${randomUUID()}`;
  const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

  beforeAll(async () => {
    store = await PgStore.make({ url: url!, migrate: true, maxConnections: 30 });
  }, 60_000);

  afterAll(async () => {
    await store?.dispose?.();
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
});
