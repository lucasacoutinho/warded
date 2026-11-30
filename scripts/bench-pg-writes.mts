/**
 * Write throughput of concurrent writers in one tenant, on a real Postgres server.
 *
 *   WARDED_BENCH_PG_URL=postgres://... node scripts/bench-pg-writes.mts [dist]
 *
 * `dist` defaults to ../dist, so the same script can measure another build. The database must be
 * empty or disposable: the script runs the migrations and deletes its own tenants.
 */
import { performance } from "node:perf_hooks";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";

const url = process.env.WARDED_BENCH_PG_URL;
if (!url) throw new Error("Set WARDED_BENCH_PG_URL to a disposable Postgres database");
const dist = resolve(process.argv[2] ?? resolve(import.meta.dirname, "../dist"));
const { PgStore } = await import(pathToFileURL(resolve(dist, "pg/index.js")).href);
const { Tuple } = await import(pathToFileURL(resolve(dist, "index.js")).href);

const store = await PgStore.make({ url, migrate: true, maxConnections: 40 });
const DURATION_MS = Number(process.env.WARDED_BENCH_MS ?? 4000);
/** Time a caller's own statements hold the transaction open after the tuple write. */
const HOLD_MS = 2;

const tuple = (user: string, object: string) =>
  Tuple.normalizeTuple({ user, relation: "follower", object });

type Write = (tenant: string, worker: number, n: number) => Promise<unknown>;

const fresh: Write = (tenant, w, n) =>
  store.tuples.mutate(tenant, { writes: [tuple(`user:u${w}`, `profile:p${w}_${n}`)] });
const duplicate: Write = (tenant, w) =>
  store.tuples.mutate(tenant, { writes: [tuple(`user:u${w}`, `profile:p${w}_0`)] });
const inCallerTx: Write = (tenant, w, n) =>
  store.db.transaction(async (tx: never) => {
    await store.inTx(tx, tenant, { writes: [tuple(`user:u${w}`, `profile:p${w}_${n}`)] });
    await new Promise((r) => setTimeout(r, HOLD_MS));
  });

const bench = async (name: string, writers: number, tenants: number, write: Write): Promise<void> => {
  const run = `${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
  const tenantOf = (w: number) => `bench_${run}_${w % tenants}`;
  await Promise.all(Array.from({ length: writers }, (_, w) => write(tenantOf(w), w, 0)));
  const until = performance.now() + DURATION_MS;
  const counts = await Promise.all(
    Array.from({ length: writers }, async (_, w) => {
      let n = 1;
      for (; performance.now() < until; n++) await write(tenantOf(w), w, n);
      return n - 1;
    }),
  );
  const total = counts.reduce((a, b) => a + b, 0);
  console.log(
    `${name.padEnd(34)} ${String(writers).padStart(3)} writers ${String(tenants).padStart(3)} tenants ${String(
      Math.round((total / DURATION_MS) * 1000),
    ).padStart(7)} writes/s`,
  );
  for (let t = 0; t < tenants; t++) await store.tuples.purgeTenant(`bench_${run}_${t}`);
};

for (const writers of [1, 8, 32]) await bench("new tuple", writers, 1, fresh);
await bench("new tuple", 32, 32, fresh);
for (const writers of [1, 8, 32]) await bench("duplicate tuple", writers, 1, duplicate);
for (const writers of [1, 8, 32]) await bench(`new tuple in a ${HOLD_MS} ms caller tx`, writers, 1, inCallerTx);
await bench(`new tuple in a ${HOLD_MS} ms caller tx`, 32, 32, inCallerTx);
await store.dispose?.();
