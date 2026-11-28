import { performance } from "node:perf_hooks";
import { PGlite } from "@electric-sql/pglite";
import { DrizzlePostgresClient } from "drizzle-orm/postgres/client/effect/pglite";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import {
  checkStrict,
  listObjectsStrict,
  listUsersStrict,
  parseDsl,
  parseObjectRef,
  parseUserRef,
  Warded,
  WardedMemoryLive,
  type Tuple,
} from "warded";
import { migrateWarded, WardedPgLive } from "../lib/index.js";

function bench(name: string, minIterations: number, fn: () => void): void {
  const warmup = Math.min(200, Math.max(20, minIterations));
  for (let i = 0; i < warmup; i++) fn();
  let iterations = 0;
  const t0 = performance.now();
  let dt = 0;
  do {
    for (let i = 0; i < minIterations; i++) fn();
    iterations += minIterations;
    dt = performance.now() - t0;
  } while (dt < 200);
  const opsSec = Math.round((iterations / dt) * 1000);
  const usPerOp = ((dt * 1000) / iterations).toFixed(1);
  console.log(`${name.padEnd(48)} ${String(opsSec).padStart(9)} ops/s  (${usPerOp.padStart(8)} us/op)`);
}

async function benchAsync(name: string, iterations: number, fn: () => Promise<void>): Promise<void> {
  for (let i = 0; i < Math.min(20, iterations); i++) await fn();
  const t0 = performance.now();
  for (let i = 0; i < iterations; i++) await fn();
  const dt = performance.now() - t0;
  const opsSec = Math.round((iterations / dt) * 1000);
  const usPerOp = ((dt * 1000) / iterations).toFixed(1);
  console.log(`${name.padEnd(48)} ${String(opsSec).padStart(9)} ops/s  (${usPerOp.padStart(8)} us/op)`);
}

const directModel = parseDsl(`
model
  schema 1.1
type user
type group
  relations
    define member: [user]
type document
  relations
    define viewer: [user, user:*, group#member]
`);

const bigDocTuples: Tuple[] = [];
for (let i = 0; i < 5000; i++) {
  bigDocTuples.push({
    object: { typeName: "document", id: "big" },
    relation: "viewer",
    user: { kind: "direct", ref: { typeName: "user", id: `u${i}` } },
  });
}

const dagModel = parseDsl(`
model
  schema 1.1
type user
type node
  relations
    define p1: [node]
    define p2: [node]
    define member: [user] or member from p1 or member from p2
`);
const dagTuples: Tuple[] = [
  { object: { typeName: "node", id: "n0" }, relation: "member", user: { kind: "direct", ref: { typeName: "user", id: "alice" } } },
];
for (let i = 1; i <= 14; i++) {
  dagTuples.push({
    object: { typeName: "node", id: `n${i}` },
    relation: "p1",
    user: { kind: "direct", ref: { typeName: "node", id: `n${i - 1}` } },
  });
  dagTuples.push({
    object: { typeName: "node", id: `n${i}` },
    relation: "p2",
    user: { kind: "direct", ref: { typeName: "node", id: `n${i - 1}` } },
  });
}

const loModel = parseDsl(`
model
  schema 1.1
type user
type folder
  relations
    define viewer: [user]
type document
  relations
    define parent: [folder]
    define viewer: [user] or viewer from parent
`);
const loTuples: Tuple[] = [];
for (let i = 0; i < 2000; i++) {
  loTuples.push({
    object: { typeName: "document", id: `d${i}` },
    relation: "parent",
    user: { kind: "direct", ref: { typeName: "folder", id: `f${i % 100}` } },
  });
  loTuples.push({
    object: { typeName: "folder", id: `f${i % 100}` },
    relation: "viewer",
    user: { kind: "direct", ref: { typeName: "user", id: `other_${i % 50}` } },
  });
}
loTuples.push(
  { object: { typeName: "document", id: "d42" }, relation: "viewer", user: { kind: "direct", ref: { typeName: "user", id: "alice" } } },
  { object: { typeName: "document", id: "d777" }, relation: "viewer", user: { kind: "direct", ref: { typeName: "user", id: "alice" } } },
  { object: { typeName: "document", id: "d1999" }, relation: "viewer", user: { kind: "direct", ref: { typeName: "user", id: "alice" } } },
);

const celModel = parseDsl(`
model
  schema 1.1
type user
type document
  relations
    define viewer: [user with policy]
condition policy(now: timestamp, expires_at: timestamp, ip: ipaddress, roles: list<string>) {
  now < expires_at && ip.in_cidr("10.0.0.0/8") && roles.exists(r, r == "eng")
}
`);
const celTuples: Tuple[] = [
  {
    object: { typeName: "document", id: "1" },
    relation: "viewer",
    user: { kind: "direct", ref: { typeName: "user", id: "alice" } },
    condition: { name: "policy", context: { expires_at: "2026-12-31T00:00:00Z" } },
  },
];

console.log("=== Warded Benchmarks ===");

bench("check (5000-user doc, miss)", 100, () => {
  checkStrict(directModel, bigDocTuples, parseUserRef("user:nobody")!, parseObjectRef("document:big")!, "viewer");
});

bench("check (14-layer diamond DAG, miss)", 5, () => {
  checkStrict(dagModel, dagTuples, parseUserRef("user:bob")!, parseObjectRef("node:n14")!, "member");
});

bench("listObjects (2000 docs, 3 hits)", 10, () => {
  listObjectsStrict(loModel, loTuples, parseUserRef("user:alice")!, "document", "viewer");
});

bench("listUsers (5000-user doc)", 5, () => {
  listUsersStrict(directModel, bigDocTuples, parseObjectRef("document:big")!, "viewer", [{ typeName: "user" }]);
});

bench("check ABAC CEL (timestamp+cidr+exists)", 3000, () => {
  checkStrict(celModel, celTuples, parseUserRef("user:alice")!, parseObjectRef("document:1")!, "viewer", [], undefined, {
    now: "2026-06-01T00:00:00Z",
    ip: "10.20.30.40",
    roles: ["viewer", "eng", "ops"],
  });
});

await Effect.runPromise(
  Effect.gen(function* () {
    const warded = yield* Warded;
    yield* warded.setModel("acme", loModel);
    yield* warded.write({
      tenantId: "acme",
      writes: Array.from({ length: 1000 }, (_, i) => ({
        user: `user:u${i}`,
        relation: "viewer",
        object: `document:d${i}`,
      })),
    });

    yield* Effect.promise(() =>
      benchAsync("MemoryStore write+delete (at 1k tuples)", 200, async () => {
        const id = `tmp_${Math.random()}`;
        await Effect.runPromise(
          warded.write({
            tenantId: "acme",
            writes: [{ user: "user:x", relation: "viewer", object: `document:${id}` }],
          }),
        );
        await Effect.runPromise(
          warded.write({
            tenantId: "acme",
            deletes: [{ user: "user:x", relation: "viewer", object: `document:${id}` }],
          }),
        );
      }),
    );

    yield* Effect.promise(() =>
      benchAsync("Warded.check (uncached, HIGHER_CONSISTENCY)", 1000, async () => {
        await Effect.runPromise(
          warded.check({
            tenantId: "acme",
            user: "user:u500",
            relation: "viewer",
            object: "document:d500",
            consistency: "HIGHER_CONSISTENCY",
          }),
        );
      }),
    );

    yield* Effect.promise(() =>
      benchAsync("Warded.check (cached)", 2000, async () => {
        await Effect.runPromise(
          warded.check({
            tenantId: "acme",
            user: "user:u500",
            relation: "viewer",
            object: "document:d500",
          }),
        );
      }),
    );
  }).pipe(Effect.provide(WardedMemoryLive)),
);

const pglite = new PGlite();
const pgLayer = WardedPgLive.pipe(Layer.provideMerge(DrizzlePostgresClient.layer(pglite)));
await Effect.runPromise(
  Effect.gen(function* () {
    yield* migrateWarded();
    const warded = yield* Warded;
    yield* warded.setModel("pg_bench", loModel);

    let batchNum = 0;
    yield* Effect.promise(() =>
      benchAsync("PG batch write (100 tuples/tx)", 10, async () => {
        const b = batchNum++;
        await Effect.runPromise(
          warded.write({
            tenantId: "pg_bench",
            writes: Array.from({ length: 100 }, (_, i) => ({
              user: `user:u${i}`,
              relation: "viewer",
              object: `document:b${b}_${i}`,
            })),
          }),
        );
      }),
    );

    yield* Effect.promise(() =>
      benchAsync("PG Warded.check (uncached, HIGHER_CONSISTENCY)", 200, async () => {
        await Effect.runPromise(
          warded.check({
            tenantId: "pg_bench",
            user: "user:u50",
            relation: "viewer",
            object: "document:b0_50",
            consistency: "HIGHER_CONSISTENCY",
          }),
        );
      }),
    );

    yield* Effect.promise(() =>
      benchAsync("PG Warded.check (cached)", 200, async () => {
        await Effect.runPromise(
          warded.check({
            tenantId: "pg_bench",
            user: "user:u50",
            relation: "viewer",
            object: "document:b0_50",
          }),
        );
      }),
    );
  }).pipe(Effect.provide(pgLayer)),
);
await pglite.close();
