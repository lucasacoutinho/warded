import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { formatObjectRef, formatUserRef } from "../src/types.ts";
import { countedEngines, measure, type CountedPg } from "./support/engines.ts";

const FOLLOW_MODEL = `
model
  schema 1.1
type user
type group
  relations
    define member: [user]
type profile
  relations
    define blocked: [user]
    define follower: [user, group#member]
    define viewer: follower but not blocked
`;

const FOLDER_MODEL = `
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
`;

/** `owner` is a direct relation and a tupleset at the same time. */
const OWNER_MODEL = `
model
  schema 1.1
type user
type group
  relations
    define member: [user]
type document
  relations
    define owner: [user, group]
    define banned: member from owner
    define viewer: owner but not banned
`;

const BIG = 100_000;

describe("Postgres reads stay on the reachable part of the graph", () => {
  let engines: CountedPg[];

  beforeAll(async () => {
    engines = await countedEngines();
  }, 60_000);

  afterAll(async () => {
    for (const pg of engines) await pg.dispose();
  });

  let nextTenant = 0;
  const forEachEngine = async (
    model: string,
    body: (pg: CountedPg, tenantId: string) => Promise<void>,
  ): Promise<void> => {
    for (const pg of engines) {
      const tenantId = `reads-${nextTenant++}`;
      await pg.engine.writeAuthorizationModel(tenantId, model);
      await body(pg, tenantId);
    }
  };

  // PGlite has one connection and the hook is per engine, so these run one after another.
  test("all cases", { timeout: 240_000 }, async () => {
    await issue1();
    await midCheckWrites();
    await filteredDirectReads();
    await batches();
    await staleModelHint();
  });

  /** #1: `fullReads: 0` for every call, and unrelated tuples do not change the rows read. */
  const issue1 = () =>
    forEachEngine(FOLLOW_MODEL, async (pg, tenantId) => {
      const { engine } = pg;
      const addUnrelated = (batch: string) =>
        pg.exec(`
          INSERT INTO warded_tuples (tenant_id, object_type, object_id, relation, user_raw)
          SELECT '${tenantId}', 'profile', '${batch}hot', 'follower', 'user:${batch}u' || g
          FROM generate_series(1, ${BIG / 2}) g;
          INSERT INTO warded_tuples (tenant_id, object_type, object_id, relation, user_raw)
          SELECT '${tenantId}', 'profile', '${batch}p' || (g / 5), 'follower', 'user:${batch}u' || g
          FROM generate_series(1, ${BIG / 2}) g;
        `);
      await engine.write({
        tenantId,
        writes: [
          ...["u10", "u11", "u12", "u13", "u14"].map((u) => ({
            user: `user:${u}`,
            relation: "follower",
            object: "profile:p2",
          })),
          { user: "user:u10", relation: "follower", object: "profile:p3" },
          { user: "user:u10", relation: "blocked", object: "profile:p3" },
        ],
      });

      const target = { user: "user:u10", relation: "viewer", object: "profile:p2" };
      const list = { tenantId, user: "user:u10", relation: "viewer", type: "profile" };
      const runAll = async () => ({
        check: await measure(pg, async () => {
          const res = await engine.check({ tenantId, ...target, consistency: "HIGHER_CONSISTENCY" });
          expect(res.allowed).toBe(true);
        }),
        batchCheck: await measure(pg, async () => {
          const res = await engine.batchCheck({
            tenantId,
            checks: [{ correlationId: "a", ...target }],
            consistency: "HIGHER_CONSISTENCY",
          });
          expect(res.results.a).toMatchObject({ allowed: true });
        }),
        listObjects: await measure(pg, async () => {
          const res = await engine.listObjects({ ...list, consistency: "HIGHER_CONSISTENCY" });
          expect(res.objects.map(formatObjectRef)).toEqual(["profile:p2"]);
        }),
        streamListObjects: await measure(pg, async () => {
          const got: string[] = [];
          for await (const o of engine.streamListObjects(list)) got.push(formatObjectRef(o));
          expect(got).toEqual(["profile:p2"]);
        }),
        listUsers: await measure(pg, async () => {
          const res = await engine.listUsers({
            tenantId,
            object: "profile:p2",
            relation: "viewer",
            filters: ["user"],
          });
          expect(res.users.map(formatUserRef).sort()).toEqual(
            ["u10", "u11", "u12", "u13", "u14"].map((u) => `user:${u}`),
          );
        }),
        expand: await measure(pg, async () => {
          const res = await engine.expand({ tenantId, object: "profile:p2", relation: "follower" });
          expect(res.tree).toMatchObject({ kind: "leaf" });
        }),
      });

      const small = await runAll();
      await addUnrelated("x");
      const large = await runAll();
      expect(large, pg.name).toEqual(small);
      for (const [call, c] of Object.entries(large)) {
        expect(c.fullReads, `${pg.name}: ${call}`).toBe(0);
        expect(c.rows, `${pg.name}: ${call}`).toBeLessThanOrEqual(8);
      }
      // One statement per resolution level: direct tuples, then nothing further to resolve.
      expect(large.check.statements, pg.name).toBe(1);
      expect(large.batchCheck.statements, pg.name).toBe(1);
      expect(large.expand.statements, pg.name).toBe(1);

      // A list-cache hit needs the version and no tuples.
      await engine.listObjects(list);
      const hit = await measure(pg, async () => {
        const res = await engine.listObjects(list);
        expect(res.objects.map(formatObjectRef)).toEqual(["profile:p2"]);
      });
      expect(hit, pg.name).toMatchObject({ fullReads: 0, rows: 0, statements: 1, snapshots: 0 });

      // #3: the object has 50,000 followers and the user is not one of them.
      const hot = { tenantId, relation: "follower", object: "profile:xhot" };
      const denied = await measure(pg, async () => {
        expect((await engine.check({ ...hot, user: "user:nobody" })).allowed).toBe(false);
      });
      expect(denied, pg.name).toMatchObject({ fullReads: 0, rows: 0 });
      const granted = await measure(pg, async () => {
        expect((await engine.check({ ...hot, user: "user:xu7" })).allowed).toBe(true);
      });
      expect(granted, pg.name).toMatchObject({ fullReads: 0, rows: 1 });

      // #3: access through a userset on that object reads the usersets and the point lookups.
      await engine.write({
        tenantId,
        writes: [
          { user: "group:eng#member", relation: "follower", object: "profile:xhot" },
          { user: "user:ann", relation: "member", object: "group:eng" },
        ],
      });
      const viaGroup = await measure(pg, async () => {
        expect((await engine.check({ ...hot, user: "user:ann" })).allowed).toBe(true);
      });
      expect(viaGroup, pg.name).toMatchObject({ fullReads: 0, rows: 2 });
      const asUserset = await measure(pg, async () => {
        expect((await engine.check({ ...hot, user: "group:eng#member" })).allowed).toBe(true);
      });
      expect(asUserset, pg.name).toMatchObject({ fullReads: 0, rows: 1 });
    });

  /** #2: concurrent writes never load the tenant and never mix two states. */
  const midCheckWrites = async () => {
    await forEachEngine(FOLDER_MODEL, async (pg, tenantId) => {
      const { engine } = pg;
      await engine.write({
        tenantId,
        writes: [
          { user: "folder:f1", relation: "parent", object: "document:d1" },
          { user: "user:ann", relation: "viewer", object: "folder:f1" },
        ],
      });
      const check = (user: string) =>
        engine.check({
          tenantId,
          user,
          relation: "viewer",
          object: "document:d1",
          consistency: "HIGHER_CONSISTENCY",
        });
      const unrelated = (n: number) =>
        engine.write({
          tenantId,
          writes: [{ user: `user:w${n}`, relation: "viewer", object: "folder:other" }],
        });

      // One unrelated write between the two reads: the check starts over once.
      let writes = 0;
      pg.afterRead = async () => {
        pg.afterRead = undefined;
        await unrelated(writes++);
      };
      const once = await measure(pg, async () => {
        expect((await check("user:ann")).allowed).toBe(true);
      });
      expect(once, pg.name).toMatchObject({ fullReads: 0, snapshots: 0 });
      expect(writes).toBe(1);

      // A writer that commits after every statement: the check ends in one snapshot.
      pg.afterRead = async () => {
        await unrelated(writes++);
      };
      const looped = await measure(pg, async () => {
        expect((await check("user:ann")).allowed).toBe(true);
        expect((await check("user:bob")).allowed).toBe(false);
      });
      pg.afterRead = undefined;
      expect(writes).toBeGreaterThan(4);
      expect(looped, pg.name).toMatchObject({ fullReads: 0, snapshots: 2 });

      // Swap both tuples in one write between the reads. Neither state grants access, but the old
      // parent together with the new viewer would.
      await engine.write({
        tenantId,
        deletes: [{ user: "user:ann", relation: "viewer", object: "folder:f1" }],
      });
      let swapped = false;
      pg.afterRead = async () => {
        pg.afterRead = undefined;
        swapped = true;
        await engine.write({
          tenantId,
          deletes: [{ user: "folder:f1", relation: "parent", object: "document:d1" }],
          writes: [{ user: "user:ann", relation: "viewer", object: "folder:f1" }],
        });
      };
      const mixed = await measure(pg, async () => {
        expect((await check("user:ann")).allowed, pg.name).toBe(false);
      });
      expect(swapped).toBe(true);
      expect(mixed.fullReads, pg.name).toBe(0);
    });
  };

  /** #3: a filtered direct read must never stand in for a tupleset read. */
  const filteredDirectReads = async () => {
    await forEachEngine(OWNER_MODEL, async (pg, tenantId) => {
      await pg.engine.write({
        tenantId,
        writes: [
          { user: "user:ann", relation: "owner", object: "document:d1" },
          { user: "user:bob", relation: "owner", object: "document:d1" },
          { user: "group:g1", relation: "owner", object: "document:d1" },
          { user: "user:ann", relation: "member", object: "group:g1" },
        ],
      });
      const viewer = (user: string) =>
        pg.engine.check({ tenantId, user, relation: "viewer", object: "document:d1" });
      expect((await viewer("user:ann")).allowed, pg.name).toBe(false);
      expect((await viewer("user:bob")).allowed, pg.name).toBe(true);
      expect((await viewer("group:g1")).allowed, pg.name).toBe(true);
      const listed = await pg.engine.listObjects({
        tenantId,
        user: "user:ann",
        relation: "viewer",
        type: "document",
      });
      expect(listed.objects, pg.name).toEqual([]);
    });
  };

  /** A batch shares what it read, but not one user's filtered tuples with another user. */
  const batches = async () => {
    await forEachEngine(FOLDER_MODEL, async (pg, tenantId) => {
      const { engine } = pg;
      const docs = Array.from({ length: 40 }, (_, i) => `document:d${i}`);
      await engine.write({
        tenantId,
        writes: [
          ...docs.map((object) => ({ user: "folder:f1", relation: "parent", object })),
          { user: "user:ann", relation: "viewer", object: "folder:f1" },
        ],
      });
      const checks = docs.flatMap((object) =>
        ["user:ann", "user:bob"].map((user) => ({
          correlationId: `${user} ${object}`,
          user,
          relation: "viewer",
          object,
        })),
      );
      const cold = await measure(pg, async () => {
        const { results } = await engine.batchCheck({ tenantId, checks });
        for (const c of checks) {
          expect(results[c.correlationId], pg.name).toEqual({
            allowed: c.user === "user:ann",
            outcome: c.user === "user:ann" ? "allowed" : "denied",
          });
        }
      });
      // Level one reads 40 parents, level two one folder for each of the two users.
      expect(cold, pg.name).toMatchObject({ fullReads: 0, statements: 2, rows: 41 });

      const warm = await measure(pg, () => engine.batchCheck({ tenantId, checks }));
      expect(warm, pg.name).toMatchObject({ statements: 1, rows: 0 });

      // A write between the version read and the first tuple read discards the cached items.
      const half = checks.slice(0, 40);
      await engine.write({
        tenantId,
        writes: [{ user: "user:zed", relation: "viewer", object: "folder:other" }],
      });
      await engine.batchCheck({ tenantId, checks: half });
      pg.afterMeta = async () => {
        pg.afterMeta = undefined;
        // Another process commits, so this engine's cache is not invalidated.
        await pg.exec(`
          BEGIN;
          DELETE FROM warded_tuples WHERE tenant_id = '${tenantId}' AND user_raw = 'user:ann';
          UPDATE warded_tenants SET stripe_version = stripe_version + 1 WHERE tenant_id = '${tenantId}';
          COMMIT;
        `);
      };
      const raced = await engine.batchCheck({ tenantId, checks });
      const outcomes = checks
        .filter((c) => c.user === "user:ann")
        .map((c) => raced.results[c.correlationId])
        .map((r) => r && "allowed" in r && r.allowed);
      expect(new Set(outcomes).size, `${pg.name}: one state for the whole batch`).toBe(1);
    });
  };

  /** A model written by another process is picked up even when nothing is read. */
  const staleModelHint = async () => {
    const [a, b] = engines as [CountedPg, CountedPg, CountedPg];
    const tenantId = `reads-${nextTenant++}`;
    await a.engine.writeAuthorizationModel(tenantId, FOLDER_MODEL);
    await a.engine.write({
      tenantId,
      writes: [{ user: "user:ann", relation: "viewer", object: "folder:f1" }],
    });
    const viewer = { tenantId, user: "user:ann", relation: "viewer", object: "folder:f1" } as const;
    expect((await a.engine.check({ ...viewer, consistency: "HIGHER_CONSISTENCY" })).allowed).toBe(true);
    await b.engine.writeAuthorizationModel(tenantId, FOLLOW_MODEL);
    await expect(
      a.engine.check({ ...viewer, consistency: "HIGHER_CONSISTENCY" }),
    ).rejects.toMatchObject({ code: 2000 });
    await b.engine.write({
      tenantId,
      writes: [{ user: "user:ann", relation: "follower", object: "profile:p1" }],
    });
    await a.engine.writeAuthorizationModel(tenantId, FOLDER_MODEL);
    await b.engine.writeAuthorizationModel(tenantId, FOLLOW_MODEL);
    const res = await a.engine.check({
      tenantId,
      user: "user:ann",
      relation: "viewer",
      object: "profile:p1",
      consistency: "HIGHER_CONSISTENCY",
    });
    expect(res.allowed).toBe(true);
  };
});
