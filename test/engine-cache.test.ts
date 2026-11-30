import { PGlite } from "@electric-sql/pglite";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { createConditionEvaluator, ClockTracker, parseClockNs } from "../src/cel.ts";
import { parseDsl } from "../src/dsl.ts";
import { formatObjectRef, type ConditionDef, type Tuple, type TupleInput } from "../src/types.ts";
import {
  effectEngine,
  effectPgEngine,
  makePg,
  memoryStore,
  promiseEngine,
  type TestEngine,
} from "./support/engines.ts";
import { SeededRng } from "./support/random-cases.ts";

const LEASE_MODEL = `
model
  schema 1.1
type user
type group
  relations
    define member: [user, user with lease]
type profile
  relations
    define follower: [user, user with lease, group#member]
    define open: [user]
    define banned: [user, user with lease, user with embargo]
    define viewer: follower but not banned
    define strict: [user with exactly]
    define tagged: [user with tagged_lease]
condition lease(now: timestamp, expires_at: timestamp) {
  now < expires_at
}
condition embargo(now: timestamp, starts_at: timestamp) {
  now >= starts_at
}
condition exactly(now: timestamp, at: timestamp) {
  now == at
}
condition tagged_lease(now: timestamp, expires_at: timestamp, tag: string) {
  now < expires_at && tag == "x"
}
`;

const lease = (user: string, object: string, expires_at: string, relation = "follower"): TupleInput => ({
  user,
  relation,
  object,
  condition: { name: "lease", context: { expires_at } },
});

describe("both engines cache the same way on every store", () => {
  const engines: [name: string, engine: TestEngine][] = [];
  let pglite: PGlite;

  beforeAll(async () => {
    const pg = await makePg();
    pglite = pg.pglite;
    const native = await effectPgEngine();
    engines.push(
      ["Promise engine, memory", promiseEngine(memoryStore())],
      ["Effect service, memory", await effectEngine(memoryStore())],
      ["Promise engine, Postgres", promiseEngine(pg.store)],
      ["Effect service, lifted Postgres", await effectEngine(pg.store)],
      ["Effect service, native Postgres", native.engine],
    );
  }, 60_000);

  afterAll(async () => {
    for (const [, engine] of engines) await engine.dispose();
    await pglite.close();
  });

  let nextTenant = 0;
  const forEachEngine = async (
    body: (engine: TestEngine, tenantId: string, name: string) => Promise<void>,
  ): Promise<void> => {
    for (const [name, engine] of engines) {
      const tenantId = `cache-${nextTenant++}`;
      await engine.writeAuthorizationModel(tenantId, LEASE_MODEL);
      await body(engine, tenantId, name);
    }
  };

  test("writes that change nothing keep the version and the cache (#4)", { timeout: 60_000 }, () =>
    forEachEngine(async (engine, tenantId, name) => {
      const a = { user: "user:a", relation: "open", object: "profile:a" };
      const b = { user: "user:b", relation: "open", object: "profile:b" };
      const empty = await engine.write({ tenantId });
      expect(empty.consistencyToken, name).toBe(0);
      const first = await engine.write({ tenantId, writes: [a, b] });
      expect(first.consistencyToken, name).toBe(1);

      const check = () => engine.check({ tenantId, ...a });
      const list = () => engine.listObjects({ tenantId, user: "user:a", relation: "open", type: "profile" });
      expect((await check()).cached, name).toBe(false);
      await list();
      expect((await check()).cached, name).toBe(true);

      for (const req of [
        { writes: [b] },
        { writes: [a, b] },
        { deletes: [{ user: "user:zz", relation: "open", object: "profile:a" }] },
        { deletes: [{ ...a, object: "profile:zz" }], writes: [b] },
        { writes: [], deletes: [] },
        {},
      ]) {
        const res = await engine.write({ tenantId, ...req });
        expect(res.consistencyToken, name).toBe(1);
        expect((await check()).cached, name).toBe(true);
      }

      const changed = await engine.write({ tenantId, deletes: [b] });
      expect(changed.consistencyToken, name).toBe(2);
      const after = await check();
      expect(after, name).toMatchObject({ cached: false, consistencyToken: 2, allowed: true });

      // Deleting and writing the same tuple changes rows, so it moves the version.
      const rewritten = await engine.write({ tenantId, deletes: [a], writes: [a] });
      expect(rewritten.consistencyToken, name).toBe(3);
      expect((await check()).allowed, name).toBe(true);
    }),
  );

  test("checks with a context, batches and lists share one cache (#5)", { timeout: 60_000 }, () =>
    forEachEngine(async (engine, tenantId, name) => {
      await engine.write({
        tenantId,
        writes: [
          { user: "user:a", relation: "open", object: "profile:a" },
          lease("user:a", "profile:a", "2027-01-01T00:00:00Z"),
          {
            user: "user:a",
            relation: "strict",
            object: "profile:a",
            condition: { name: "exactly", context: { at: "2026-01-01T00:00:00Z" } },
          },
        ],
      });
      const now = "2026-01-01T00:00:00Z";
      const check = (relation: string, context: Record<string, unknown>) =>
        engine.check({ tenantId, user: "user:a", object: "profile:a", relation, context });

      // A relation without conditions ignores the context altogether.
      expect((await check("open", { now })).cached, name).toBe(false);
      expect((await check("open", { now: "2026-05-05T00:00:00Z", other: [1] })).cached, name).toBe(true);

      expect((await check("follower", { now })).cached, name).toBe(false);
      expect((await check("follower", { now })).cached, name).toBe(true);

      // `==` is not an ordering, so the exact time stays in the key.
      expect(await check("strict", { now }), name).toMatchObject({ cached: false, allowed: true });
      expect(await check("strict", { now }), name).toMatchObject({ cached: true, allowed: true });
      const later = await check("strict", { now: "2026-01-01T00:00:01Z" });
      expect(later, name).toMatchObject({ cached: false, allowed: false });

      // A batch reads and fills the cache that checks use.
      const item = (user: string) => ({
        correlationId: user,
        user,
        relation: "viewer",
        object: "profile:a",
        context: { now },
      });
      const batch = await engine.batchCheck({ tenantId, checks: [item("user:a"), item("user:b")] });
      expect(batch.results["user:a"], name).toEqual({ allowed: true, outcome: "allowed" });
      expect(batch.results["user:b"], name).toEqual({ allowed: false, outcome: "denied" });
      for (const user of ["user:a", "user:b"]) {
        const res = await engine.check({ tenantId, user, relation: "viewer", object: "profile:a", context: { now } });
        expect(res.cached, name).toBe(true);
      }

      const list = () =>
        engine.listObjects({ tenantId, user: "user:a", relation: "viewer", type: "profile", context: { now } });
      const cold = await list();
      const warm = await list();
      expect(warm, name).toEqual(cold);
      expect(warm.objects, name).not.toBe(cold.objects);
      (warm.objects as unknown[]).length = 0;
      expect((await list()).objects.map(formatObjectRef), name).toEqual(["profile:a"]);

      // HIGHER_CONSISTENCY and contextual tuples bypass it.
      const fresh = await engine.check({
        tenantId,
        user: "user:a",
        relation: "viewer",
        object: "profile:a",
        context: { now },
        consistency: "HIGHER_CONSISTENCY",
      });
      expect(fresh.cached, name).toBe(false);
    }),
  );

  test("a verdict on a lease is reused until the lease ends (#6)", { timeout: 60_000 }, () =>
    forEachEngine(async (engine, tenantId, name) => {
      await engine.write({
        tenantId,
        writes: [
          lease("user:a", "profile:p", "2026-01-02T00:00:00Z"),
          // Banned by a lease of their own until noon: access starts at noon.
          lease("user:b", "profile:p", "2026-01-02T00:00:00Z"),
          lease("user:b", "profile:p", "2026-01-01T12:00:00Z", "banned"),
          // Banned from noon on.
          { user: "user:c", relation: "follower", object: "profile:p" },
          {
            user: "user:c",
            relation: "banned",
            object: "profile:p",
            condition: { name: "embargo", context: { starts_at: "2026-01-01T12:00:00Z" } },
          },
        ],
      });
      const at = (user: string, now: unknown) =>
        engine.check({ tenantId, user, relation: "viewer", object: "profile:p", context: { now } });
      const hit = { cached: true };
      const miss = { cached: false };

      expect(await at("user:a", "2026-01-01T00:00:00Z"), name).toMatchObject({ ...miss, allowed: true });
      expect(await at("user:a", "2026-01-01T00:00:01Z"), name).toMatchObject({ ...hit, allowed: true });
      expect(await at("user:a", new Date("2026-01-01T09:00:00Z")), name).toMatchObject({ ...hit, allowed: true });
      expect(await at("user:a", "2026-01-01T23:59:59.999999999Z"), name).toMatchObject({ ...hit, allowed: true });
      // An earlier clock misses, and its verdict then covers the wider window.
      expect(await at("user:a", "2025-12-31T00:00:00Z"), name).toMatchObject({ ...miss, allowed: true });
      expect(await at("user:a", "2026-01-01T05:00:00Z"), name).toMatchObject({ ...hit, allowed: true });
      // At the deadline the grant is gone, and stays gone.
      expect(await at("user:a", "2026-01-02T00:00:00Z"), name).toMatchObject({ ...miss, allowed: false });
      expect(await at("user:a", "2030-01-01T00:00:00Z"), name).toMatchObject({ ...hit, allowed: false });
      expect(await at("user:a", "2026-01-01T23:59:59Z"), name).toMatchObject({ ...miss, allowed: true });

      // Under `but not`, the end of the ban is a deadline as well.
      expect(await at("user:b", "2026-01-01T00:00:00Z"), name).toMatchObject({ ...miss, allowed: false });
      expect(await at("user:b", "2026-01-01T11:59:59Z"), name).toMatchObject({ ...hit, allowed: false });
      expect(await at("user:b", "2026-01-01T12:00:00Z"), name).toMatchObject({ ...miss, allowed: true });
      expect(await at("user:c", "2026-01-01T00:00:00Z"), name).toMatchObject({ ...miss, allowed: true });
      expect(await at("user:c", "2026-01-01T11:59:59Z"), name).toMatchObject({ ...hit, allowed: true });
      expect(await at("user:c", "2026-01-01T12:00:00Z"), name).toMatchObject({ ...miss, allowed: false });

      // Every other context value is still part of the key.
      await engine.write({
        tenantId,
        writes: [
          {
            user: "user:a",
            relation: "tagged",
            object: "profile:p",
            condition: { name: "tagged_lease", context: { expires_at: "2026-01-02T00:00:00Z" } },
          },
        ],
      });
      const tagged = (tag: string, now: string) =>
        engine.check({ tenantId, user: "user:a", relation: "tagged", object: "profile:p", context: { now, tag } });
      expect(await tagged("x", "2026-01-01T00:00:00Z"), name).toMatchObject({ ...miss, allowed: true });
      expect(await tagged("y", "2026-01-01T00:00:01Z"), name).toMatchObject({ ...miss, allowed: false });
      expect(await tagged("x", "2026-01-01T00:00:02Z"), name).toMatchObject({ ...hit, allowed: true });

      // Lists carry the window too.
      const list = async (now: string) =>
        (await engine.listObjects({ tenantId, user: "user:a", relation: "viewer", type: "profile", context: { now } }))
          .objects.map(formatObjectRef);
      expect(await list("2026-01-01T00:00:00Z"), name).toEqual(["profile:p"]);
      expect(await list("2026-01-01T00:00:01Z"), name).toEqual(["profile:p"]);
      expect(await list("2026-01-02T00:00:00Z"), name).toEqual([]);

      // A missing or malformed time still fails instead of hitting the window.
      await expect(at("user:a", "not a time"), name).rejects.toMatchObject({ code: 2000 });
      await expect(
        engine.check({ tenantId, user: "user:a", relation: "viewer", object: "profile:p", context: {} }),
      ).rejects.toMatchObject({ code: 2000 });
    }),
  );

  test("a branch shared inside a batch keeps its deadline (#6)", { timeout: 60_000 }, () =>
    forEachEngine(async (engine, tenantId, name) => {
      await engine.write({
        tenantId,
        writes: [
          { user: "group:g#member", relation: "follower", object: "profile:one" },
          { user: "group:g#member", relation: "follower", object: "profile:two" },
          lease("user:a", "group:g", "2026-01-01T12:00:00Z", "member"),
        ],
      });
      const context = { now: "2026-01-01T00:00:00Z" };
      const item = (id: string) => ({
        correlationId: id,
        user: "user:a",
        relation: "viewer",
        object: `profile:${id}`,
        context,
      });
      await engine.batchCheck({ tenantId, checks: [item("one"), item("two")] });
      for (const id of ["one", "two"]) {
        const res = await engine.check({
          tenantId,
          user: "user:a",
          relation: "viewer",
          object: `profile:${id}`,
          context: { now: "2026-01-01T12:00:00Z" },
        });
        expect(res, `${name} ${id}`).toMatchObject({ cached: false, allowed: false });
      }
    }),
  );

  test("cached and uncached verdicts agree over random deadlines and clocks (#6)", { timeout: 120_000 }, async () => {
    const rng = new SeededRng(0x71c7);
    const T0 = Date.parse("2026-01-01T00:00:00Z");
    const instant = () => new Date(T0 + rng.int(40) * 1000).toISOString();
    const relations = ["follower", "banned", "viewer"];
    let hits = 0;
    for (const [name, engine] of engines.slice(0, 3)) {
      for (let round = 0; round < 25; round++) {
        const tenantId = `cache-${nextTenant++}`;
        await engine.writeAuthorizationModel(tenantId, LEASE_MODEL);
        const writes: TupleInput[] = [];
        for (const user of ["user:a", "user:b"]) {
          if (rng.next() < 0.7) writes.push(lease(user, "profile:p", instant()));
          else if (rng.next() < 0.5) writes.push({ user, relation: "follower", object: "profile:p" });
          if (rng.next() < 0.5) writes.push(lease(user, "profile:p", instant(), "banned"));
          else if (rng.next() < 0.6) {
            writes.push({
              user,
              relation: "banned",
              object: "profile:p",
              condition: { name: "embargo", context: { starts_at: instant() } },
            });
          }
          if (rng.next() < 0.6) writes.push(lease(user, "group:g", instant(), "member"));
        }
        writes.push({ user: "group:g#member", relation: "follower", object: "profile:p" });
        await engine.write({ tenantId, writes });

        for (let i = 0; i < 30; i++) {
          const req = {
            tenantId,
            user: rng.pick(["user:a", "user:b"]),
            relation: rng.pick(relations),
            object: "profile:p",
            context: { now: instant() },
          };
          const cached = await engine.check(req);
          const fresh = await engine.check({ ...req, consistency: "HIGHER_CONSISTENCY" });
          expect(cached.outcome, `${name} ${JSON.stringify(req)}`).toBe(fresh.outcome);
          if (cached.cached) hits++;
          if (i % 5 === 0) {
            const listReq = { tenantId, user: req.user, relation: req.relation, type: "profile", context: req.context };
            const a = await engine.listObjects(listReq);
            const b = await engine.listObjects({ ...listReq, consistency: "HIGHER_CONSISTENCY" });
            expect(a.objects, `${name} ${JSON.stringify(listReq)}`).toEqual(b.objects);
          }
        }
      }
    }
    expect(hits).toBeGreaterThan(400);
  });
});

describe("clock windows of single conditions (#6)", () => {
  const T0 = Date.parse("2026-01-01T00:00:00Z");
  const time = (s: number) => new Date(T0 + s * 1000).toISOString();

  /** Windows claimed by the tracker hold at every instant inside them. */
  test("every instant in the window evaluates the same", () => {
    const rng = new SeededRng(0xc10c);
    const operands = ["deadline", 'timestamp("2026-01-01T00:00:20Z")', 'deadline + duration("5s")'];
    const clocks = ["now", 'now + duration("3s")', 'duration("3s") + now', 'now - duration("4s")'];
    const atom = (): string => {
      if (rng.next() < 0.15) return "flag";
      if (rng.next() < 0.2) return `now - deadline ${rng.pick(["<", "<=", ">", ">="])} duration("6s")`;
      const op = rng.pick(["<", "<=", ">", ">="]);
      const [c, d] = [rng.pick(clocks), rng.pick(operands)];
      return rng.next() < 0.5 ? `${c} ${op} ${d}` : `${d} ${op} ${c}`;
    };
    const expr = (depth: number): string => {
      if (depth === 0) return atom();
      const pick = rng.int(4);
      if (pick === 0) return `!(${expr(depth - 1)})`;
      if (pick === 1) return `(${expr(depth - 1)} && ${expr(depth - 1)})`;
      if (pick === 2) return `(${expr(depth - 1)} || ${expr(depth - 1)})`;
      return `(${expr(depth - 1)} ? ${expr(depth - 1)} : ${expr(depth - 1)})`;
    };
    let bounded = 0;
    for (let i = 0; i < 400; i++) {
      const condition: ConditionDef = {
        name: "c",
        parameters: {
          now: { typeName: "timestamp" },
          deadline: { typeName: "timestamp" },
          flag: { typeName: "bool" },
        },
        expression: expr(rng.int(4)),
      };
      const model = { types: [], conditions: { c: condition } };
      const tuple: Tuple = {
        object: { typeName: "doc", id: "1" },
        relation: "viewer",
        user: { kind: "wildcard", typeName: "user" },
        condition: { name: "c", context: { deadline: time(rng.int(30)), flag: rng.next() < 0.5 } },
      };
      const run = (now: string, clock?: ClockTracker) =>
        createConditionEvaluator(model, { now }, clock).evalCond(tuple);

      const start = rng.int(40);
      const tracker = new ClockTracker();
      const outcome = run(time(start), tracker);
      expect(tracker.failed).toBe(false);
      const until = tracker.until("now");
      const startNs = parseClockNs(time(start))!;
      if (until !== undefined) expect(until > startNs).toBe(true);
      let changed = false;
      for (let s = start; s <= 60; s++) {
        const inside = until === undefined || parseClockNs(time(s))! < until;
        if (inside) expect(run(time(s)), `${condition.expression} from ${start} at ${s}`).toBe(outcome);
        else changed = true;
      }
      if (changed) bounded++;
    }
    expect(bounded).toBeGreaterThan(100);
  });

  test("a parameter is windowed only when every use is an ordering against something else", async () => {
    const windowed = async (expression: string): Promise<boolean> => {
      const engine = promiseEngine(memoryStore());
      const model = parseDsl(`
model
  schema 1.1
type user
type doc
  relations
    define viewer: [user with c]
condition c(now: timestamp, until: timestamp, log: list<timestamp>) {
  ${expression}
}
`);
      await engine.writeAuthorizationModel("t", model);
      await engine.write({
        tenantId: "t",
        writes: [
          {
            user: "user:a",
            relation: "viewer",
            object: "doc:1",
            condition: { name: "c", context: { until: time(1000), log: [time(1)] } },
          },
        ],
      });
      const at = (s: number) =>
        engine.check({ tenantId: "t", user: "user:a", relation: "viewer", object: "doc:1", context: { now: time(s) } });
      await at(0);
      return (await at(1)).cached;
    };
    expect(await windowed("now < until")).toBe(true);
    expect(await windowed("until > now && !(now >= until)")).toBe(true);
    expect(await windowed('now - duration("1s") <= until')).toBe(true);
    expect(await windowed('now - until < duration("1s")')).toBe(true);
    expect(await windowed("now == until")).toBe(false);
    expect(await windowed("now < until && now != until")).toBe(false);
    expect(await windowed("now.getHours() < 5 && now < until")).toBe(false);
    expect(await windowed("now < now")).toBe(false);
    expect(await windowed('until - now > duration("1s")')).toBe(false);
    expect(await windowed("log.exists(t, t < now)")).toBe(false);
    expect(await windowed("now in log || now < until")).toBe(false);
    expect(await windowed("[now][0] < until")).toBe(false);
  });

  test("a time persisted on the tuple is not a clock", async () => {
    const engine = promiseEngine(memoryStore());
    await engine.writeAuthorizationModel("t", LEASE_MODEL);
    await engine.write({
      tenantId: "t",
      writes: [
        {
          user: "user:a",
          relation: "follower",
          object: "profile:p",
          condition: { name: "lease", context: { now: time(0), expires_at: time(10) } },
        },
      ],
    });
    const at = (s: number) =>
      engine.check({ tenantId: "t", user: "user:a", relation: "follower", object: "profile:p", context: { now: time(s) } });
    expect(await at(0)).toMatchObject({ allowed: true, cached: false });
    expect(await at(1000)).toMatchObject({ allowed: true, cached: true });
  });

  test("a verdict that absorbed a failed condition is not cached under a window", async () => {
    const engine = promiseEngine(memoryStore());
    await engine.writeAuthorizationModel(
      "t",
      `
model
  schema 1.1
type user
type doc
  relations
    define trial: [user with lease]
    define owner: [user]
    define viewer: trial or owner
condition lease(now: timestamp, expires_at: timestamp) {
  now < expires_at
}
`,
    );
    await engine.write({
      tenantId: "t",
      writes: [
        { user: "user:a", relation: "trial", object: "doc:1", condition: { name: "lease" } },
        { user: "user:a", relation: "owner", object: "doc:1" },
      ],
    });
    const check = () =>
      engine.check({ tenantId: "t", user: "user:a", relation: "viewer", object: "doc:1", context: { now: time(0) } });
    expect(await check()).toMatchObject({ allowed: true, cached: false });
    expect(await check()).toMatchObject({ allowed: true, cached: false });
  });
});
