import { PGlite } from "@electric-sql/pglite";
import * as Effect from "effect/Effect";
import { cpSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, test } from "vitest";
import { WardedValidationError } from "../src/errors.ts";
import { Store } from "../src/index.ts";
import { PgStore } from "../src/pg/pglite.ts";
import { formatChangesToken, parseChangesToken, TENANT_STRIPES } from "../src/pg/shared.ts";
import type { ReadChangesOptions } from "../src/store.ts";
import type { Tuple, TupleChange } from "../src/types.ts";
import { effectPgEngine, makePg, promiseEngine } from "./support/engines.ts";

const follows = (user: string, object = "p", type = "profile"): Tuple => ({
  object: { typeName: type, id: object },
  relation: "follower",
  user: { kind: "direct", ref: { typeName: "user", id: user } },
});

interface Page {
  readonly changes: readonly TupleChange[];
  readonly continuationToken?: string;
}

interface Subject {
  readonly name: string;
  readonly exec: (sql: string) => Promise<unknown>;
  readonly mutate: (tenant: string, writes: readonly Tuple[]) => Promise<{ readonly version: number }>;
  readonly version: (tenant: string) => Promise<number>;
  readonly changes: (tenant: string, options?: ReadChangesOptions) => Promise<Page>;
  readonly purge: (tenant: string) => Promise<void>;
  readonly dispose: () => Promise<void>;
}

const subjects = async (): Promise<Subject[]> => {
  const { pglite, store } = await makePg();
  const native = await effectPgEngine();
  return [
    {
      name: "Promise store",
      exec: (sql) => pglite.exec(sql),
      mutate: (t, writes) => store.tuples.mutate(t, { writes }),
      version: (t) => store.tuples.getVersion(t),
      changes: (t, o) => store.tuples.readChanges(t, o),
      purge: (t) => store.tuples.purgeTenant(t),
      dispose: async () => {
        await store.dispose?.();
        await pglite.close();
      },
    },
    {
      name: "Effect store",
      exec: (sql) => native.pglite.exec(sql),
      mutate: (t, writes) => Effect.runPromise(native.tuples.mutate(t, { writes })),
      version: (t) => Effect.runPromise(native.tuples.getVersion(t)),
      changes: (t, o) => Effect.runPromise(native.tuples.readChanges(t, o)),
      purge: (t) => Effect.runPromise(native.tuples.purgeTenant(t)),
      dispose: () => native.engine.dispose(),
    },
  ];
};

const forEachStore = async (body: (s: Subject) => Promise<void>): Promise<void> => {
  for (const s of await subjects()) {
    try {
      await body(s);
    } finally {
      await s.dispose();
    }
  }
};

describe("striped tenant versions (#4)", () => {
  test("the version is the sum of the stripes and a write adds one to it", () =>
    forEachStore(async (s) => {
      expect((await s.mutate("t", [follows("a")])).version, s.name).toBe(1);
      // Commits made by other connections, in stripes this one does not use.
      await s.exec(`INSERT INTO warded_tenants (tenant_id, stripe, stripe_version) VALUES ('t', 0, 5), ('t', 31, 7), ('u', 3, 99)`);
      expect(await s.version("t"), s.name).toBe(13);
      expect((await s.mutate("t", [follows("b")])).version, s.name).toBe(14);
      expect((await s.mutate("t", [follows("b")])).version, s.name).toBe(14);
      await s.purge("t");
      expect(await s.version("t"), s.name).toBe(15);
      expect(await s.version("u"), s.name).toBe(99);
      expect(await s.version("none"), s.name).toBe(0);
    }),
  );

  test("a commit in another stripe invalidates cached verdicts", async () => {
    const { pglite, store } = await makePg();
    const engine = promiseEngine(store);
    await engine.writeAuthorizationModel(
      "t",
      "model\n  schema 1.1\ntype user\ntype profile\n  relations\n    define follower: [user]\n",
    );
    await engine.write({ tenantId: "t", writes: [follows("a")] });
    const check = () => engine.check({ tenantId: "t", user: "user:a", relation: "follower", object: "profile:p" });
    await check();
    expect((await check()).cached).toBe(true);
    await pglite.exec(`
      BEGIN;
      DELETE FROM warded_tuples WHERE tenant_id = 't';
      INSERT INTO warded_tenants (tenant_id, stripe, stripe_version) VALUES ('t', 0, 1);
      COMMIT;
    `);
    expect(await check()).toMatchObject({ allowed: false, cached: false });
    await store.dispose?.();
    await pglite.close();
  });
});

describe("changelog positions (#4)", () => {
  const insert = (stripe: number, sequence: number, object: string, type = "profile") =>
    `INSERT INTO warded_changelog (sequence, tenant_id, stripe, operation, object_type, object_id, relation, user_raw)
     VALUES (${sequence}, 't', ${stripe}, 'TUPLE_OPERATION_WRITE', '${type}', '${object}', 'follower', 'user:u');`;
  const ids = (page: Page) => page.changes.map((c) => c.tuple.object.id);

  test("a row that commits late with a smaller sequence is still delivered", () =>
    forEachStore(async (s) => {
      await s.exec(insert(1, 10, "a") + insert(2, 12, "c"));
      const first = await s.changes("t");
      expect(ids(first), s.name).toEqual(["a", "c"]);

      // Stripe 1 was still open: sequence 11 commits after 12 was read.
      await s.exec(insert(1, 11, "b") + insert(3, 9, "z") + insert(2, 13, "d"));
      const second = await s.changes("t", { continuationToken: first.continuationToken! });
      expect(ids(second), s.name).toEqual(["z", "b", "d"]);

      const end = await s.changes("t", { continuationToken: second.continuationToken! });
      expect(end, s.name).toEqual({ changes: [], continuationToken: second.continuationToken });
    }),
  );

  test("pages of every size cover each row once, with and without a type", () =>
    forEachStore(async (s) => {
      let sql = "";
      for (let i = 1; i <= 60; i++) sql += insert((i * 7) % 5, i, `o${i}`, i % 3 ? "profile" : "doc");
      await s.exec(sql);
      for (const pageSize of [1, 2, 7, 59, 60, 61]) {
        for (const type of [undefined, "doc"]) {
          const got: string[] = [];
          let token: string | undefined;
          for (;;) {
            const page = await s.changes("t", {
              pageSize,
              ...(type !== undefined ? { type } : {}),
              ...(token !== undefined ? { continuationToken: token } : {}),
            });
            token = page.continuationToken;
            if (page.changes.length === 0) break;
            got.push(...ids(page));
          }
          const want = Array.from({ length: 60 }, (_, i) => i + 1)
            .filter((i) => type === undefined || i % 3 === 0)
            .map((i) => `o${i}`);
          expect(got, `${s.name} ${pageSize} ${type}`).toEqual(want);
        }
      }
    }),
  );

  test("a tenant without changes has no position, and startTime filters", () =>
    forEachStore(async (s) => {
      expect(await s.changes("none"), s.name).toEqual({ changes: [] });
      await s.mutate("t", [follows("a")]);
      expect(ids(await s.changes("t", { startTime: "2020-01-01T00:00:00Z" })), s.name).toEqual(["p"]);
      expect(ids(await s.changes("t", { startTime: "2999-01-01T00:00:00Z" })), s.name).toEqual([]);
      const [change] = (await s.changes("t")).changes;
      expect(Math.abs(Date.parse(change!.timestamp) - Date.now()), s.name).toBeLessThan(60_000);
    }),
  );

  test("the memory store returns a position at the end as well", async () => {
    const { tuples } = Store.memory();
    expect(await tuples.readChanges("t")).toEqual({ changes: [] });
    await tuples.mutate("t", { writes: [follows("a"), follows("b")] });
    const page = await tuples.readChanges("t");
    expect(page.changes).toHaveLength(2);
    expect(await tuples.readChanges("t", { continuationToken: page.continuationToken! })).toEqual({
      changes: [],
      continuationToken: page.continuationToken,
    });
    await tuples.mutate("t", { writes: [follows("c")] });
    const next = await tuples.readChanges("t", { continuationToken: page.continuationToken! });
    expect(next.changes.map((c) => c.tuple.user)).toEqual([follows("c").user]);
  });

  test("tokens round-trip, accept a plain sequence, and reject anything else", () => {
    const at = (entries: Record<number, number>, base = 0) =>
      Array.from({ length: TENANT_STRIPES }, (_, i) => entries[i] ?? base);
    expect(parseChangesToken()).toEqual(at({}));
    expect(parseChangesToken("")).toEqual(at({}));
    expect(parseChangesToken("42")).toEqual(at({}, 42));
    expect(formatChangesToken(at({}, 42))).toBe("42");
    expect(formatChangesToken(at({ 3: 9, 31: 12 }, 5))).toBe("5.3-9.31-12");
    for (const cursor of [at({ 0: 1 }), at({ 3: 9, 31: 12 }, 5), at({ 7: Number.MAX_SAFE_INTEGER }, 1)]) {
      expect(parseChangesToken(formatChangesToken(cursor))).toEqual(cursor);
    }
    const full = Array.from({ length: TENANT_STRIPES }, (_, i) => Number.MAX_SAFE_INTEGER - i);
    expect(parseChangesToken(formatChangesToken(full))).toEqual(full);
    for (const bad of ["x", "-1", "1.5", "1.32-4", "1.3-", "1..2-3", "1 ", "9007199254740993", "1.2-9007199254740993", "1".repeat(400)]) {
      expect(() => parseChangesToken(bad), bad).toThrow(WardedValidationError);
    }
  });
});

describe("migration from 0.3.0", () => {
  test("versions do not go back and old changelog tokens resume", async () => {
    const all = resolve(import.meta.dirname, "../drizzle");
    const old = mkdtempSync(join(tmpdir(), "warded-migrations-"));
    for (const dir of readdirSync(all).sort().slice(0, 2)) cpSync(join(all, dir), join(old, dir), { recursive: true });
    const pglite = new PGlite();
    const store = await PgStore.make({ pglite, migrate: true, migrationsFolder: old });
    try {
      await pglite.exec(`
        INSERT INTO warded_tenants (tenant_id, version) VALUES ('t', 41), ('u', 7);
        INSERT INTO warded_tuples (tenant_id, object_type, object_id, relation, user_raw)
          VALUES ('t', 'profile', 'p', 'follower', 'user:a');
        INSERT INTO warded_changelog (tenant_id, operation, object_type, object_id, relation, user_raw)
          VALUES ('t', 'TUPLE_OPERATION_WRITE', 'profile', 'old1', 'follower', 'user:a'),
                 ('t', 'TUPLE_OPERATION_WRITE', 'profile', 'old2', 'follower', 'user:a');
        -- Built ahead of the migration, as the README suggests for large tables.
        CREATE INDEX warded_tuples_userset_idx ON warded_tuples (tenant_id, object_type, object_id, relation)
          WHERE user_raw LIKE '%#%';
      `);
      await store.migrate();
      expect(await store.tuples.getVersion("t")).toBe(41);
      expect(await store.tuples.getVersion("u")).toBe(7);
      const { version } = await store.tuples.mutate("t", { writes: [follows("b", "new1")] });
      expect(version).toBe(42);
      // A 0.3.0 instance that is still running fails instead of trusting one stripe as the version.
      await expect(
        pglite.query("SELECT version FROM warded_tenants WHERE tenant_id = 't' LIMIT 1"),
      ).rejects.toThrow(/version/);
      await expect(
        pglite.query(`
          INSERT INTO warded_tenants (tenant_id, version) VALUES ('t', 1)
          ON CONFLICT (tenant_id) DO UPDATE SET version = warded_tenants.version + 1
        `),
      ).rejects.toThrow();
      const names = (page: Page) => page.changes.map((c) => c.tuple.object.id);
      expect(names(await store.tuples.readChanges("t"))).toEqual(["old1", "old2", "new1"]);
      // A 0.3.0 reader stored the last sequence it saw.
      expect(names(await store.tuples.readChanges("t", { continuationToken: "1" }))).toEqual(["old2", "new1"]);
      expect(names(await store.tuples.readChanges("t", { continuationToken: "2" }))).toEqual(["new1"]);
    } finally {
      await store.dispose?.();
      await pglite.close();
      rmSync(old, { recursive: true });
    }
  });
});
