import { PGlite } from "@electric-sql/pglite";
import { DrizzlePostgresClient } from "drizzle-orm/postgres/client/effect/pglite";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as ManagedRuntime from "effect/ManagedRuntime";
import * as Stream from "effect/Stream";
import * as PgDrizzle from "drizzle-orm/postgres/effect";
import {
  ModelStore,
  TupleStore,
  Warded as EffectWarded,
  WardedBackendFastPath,
  WardedFromStore,
  WardedLive,
} from "../../src/effect/index.ts";
import { Store, Warded, type WardedStore } from "../../src/index.ts";
import type { AuthModel, Tuple } from "../../src/types.ts";
import {
  makePgBackendFastPath,
  makePgTupleStore,
  migrateWarded,
  PgAssertionsStoreLive,
  PgModelStoreLive,
  PgStoreRegistryLive,
  PgTupleStoreLive,
  WardedPgLive,
} from "../../src/pg/effect.ts";
import { PgStore } from "../../src/pg/pglite.ts";
import type { WardedEngine } from "../../src/runtime.ts";
import type { TupleReadResult } from "../../src/store.ts";

/** The read and write surface both engines share, as Promises. */
export type TestEngine = Pick<
  WardedEngine,
  | "writeAuthorizationModel"
  | "write"
  | "check"
  | "batchCheck"
  | "expand"
  | "listObjects"
  | "streamListObjects"
  | "listUsers"
> & { readonly dispose: () => Promise<void> };

export const promiseEngine = (store: WardedStore): TestEngine => {
  const engine = Warded.engine({ store });
  return { ...engine, dispose: async () => {} };
};

type EffectService = Effect.Success<typeof EffectWarded>;

const fromService = (svc: EffectService, dispose: () => Promise<void>): TestEngine => {
  const run = <A, E>(eff: Effect.Effect<A, E>): Promise<A> => Effect.runPromise(eff);
  return {
    writeAuthorizationModel: (tenantId, model) => run(svc.writeAuthorizationModel(tenantId, model)),
    write: (req) => run(svc.write(req)),
    check: (req) => run(svc.check(req)),
    batchCheck: (req) => run(svc.batchCheck(req)),
    expand: (req) => run(svc.expand(req)),
    listObjects: (req) => run(svc.listObjects(req)),
    streamListObjects: (req) => ({
      async *[Symbol.asyncIterator]() {
        yield* await run(Stream.runCollect(svc.streamListObjects(req)));
      },
    }),
    listUsers: (req) => run(svc.listUsers(req)),
    dispose,
  };
};

export const effectEngine = async (store: WardedStore): Promise<TestEngine> => {
  const runtime = ManagedRuntime.make(WardedFromStore(store));
  const svc = await runtime.runPromise(Effect.map(EffectWarded, (s) => s));
  return fromService(svc, () => runtime.dispose());
};

/** The native Effect adapter. PGlite allows one driver connection, so it needs its own instance. */
export const effectPgEngine = async () => {
  const pglite = new PGlite();
  const client = DrizzlePostgresClient.layer(pglite);
  const runtime = ManagedRuntime.make(
    Layer.mergeAll(WardedPgLive, PgTupleStoreLive, PgModelStoreLive).pipe(Layer.provideMerge(client)),
  );
  await runtime.runPromise(migrateWarded());
  const svc = await runtime.runPromise(Effect.map(EffectWarded, (s) => s));
  const tuples = await runtime.runPromise(Effect.map(TupleStore, (s) => s));
  const models = await runtime.runPromise(Effect.map(ModelStore, (s) => s));
  return {
    engine: fromService(svc, async () => {
      await runtime.dispose();
      await pglite.close();
    }),
    pglite,
    tuples,
    seed: async (tenantId: string, model: AuthModel, writes: readonly Tuple[]): Promise<void> => {
      await Effect.runPromise(models.writeModel(tenantId, model));
      if (writes.length > 0) await Effect.runPromise(tuples.mutate(tenantId, { writes }));
    },
  };
};

export const memoryStore = (): WardedStore => Store.memory();

export const makePg = async () => {
  const pglite = new PGlite();
  const store = await PgStore.make({ pglite, migrate: true });
  return { pglite, store };
};

/* -------------------------------------------------------------------------- */
/*  Read counting                                                             */
/* -------------------------------------------------------------------------- */

export interface ReadCounters {
  /** Whole-tenant reads and the rows they returned. */
  fullReads: number;
  fullRows: number;
  /** Statements that read tuples or the version, and the tuple rows they returned. */
  statements: number;
  rows: number;
  snapshots: number;
}

export interface CountedPg {
  readonly name: string;
  readonly engine: TestEngine;
  readonly counters: ReadCounters;
  /** Runs after each tuple read that is not inside a snapshot. */
  afterRead: (() => Promise<void>) | undefined;
  /** Runs after each read of the version and the latest model id. */
  afterMeta: (() => Promise<void>) | undefined;
  readonly exec: (sql: string) => Promise<unknown>;
  readonly dispose: () => Promise<void>;
}

const zeroCounters = (): ReadCounters => ({
  fullReads: 0,
  fullRows: 0,
  statements: 0,
  rows: 0,
  snapshots: 0,
});

const countRows = (c: ReadCounters, res: TupleReadResult): TupleReadResult => {
  c.statements += 1;
  for (const set of res.tuples) c.rows += set.length;
  return res;
};

type Hooks = Pick<CountedPg, "afterRead" | "afterMeta">;

const countedStore = (base: WardedStore, c: ReadCounters, hooks: Hooks): WardedStore => ({
  ...base,
  tuples: {
    ...base.tuples,
    readTuples: async (tenant) => {
      const snapshot = await base.tuples.readTuples(tenant);
      c.fullReads += 1;
      c.fullRows += snapshot.tuples.length;
      return snapshot;
    },
  },
  fastPath: {
    ...base.fastPath,
    readVersionAndLatestModelId: async (...args) => {
      c.statements += 1;
      const meta = await base.fastPath!.readVersionAndLatestModelId!(...args);
      await hooks.afterMeta?.();
      return meta;
    },
    readTupleSets: async (...args) => {
      const res = countRows(c, await base.fastPath!.readTupleSets!(...args));
      await hooks.afterRead?.();
      return res;
    },
    withSnapshot: (tenant, use) => {
      c.snapshots += 1;
      return base.fastPath!.withSnapshot!(tenant, (read) =>
        use(async (reads) => countRows(c, await read(reads))),
      );
    },
  },
});

/** The Promise engine and the Effect service on PGlite, with per-engine counters. */
export const countedEngines = async (): Promise<CountedPg[]> => {
  const shared = await makePg();
  const out: CountedPg[] = [];
  for (const [name, make] of [
    ["Promise engine", async (s: WardedStore) => promiseEngine(s)],
    ["Effect service on a lifted store", effectEngine],
  ] as const) {
    const counters = zeroCounters();
    const self: Hooks = { afterRead: undefined, afterMeta: undefined };
    const engine = await make(countedStore(shared.store, counters, self));
    out.push(
      Object.assign(self, {
        name,
        engine,
        counters,
        exec: (sql: string) => shared.pglite.exec(sql),
        dispose: async () => {
          await engine.dispose();
          if (!shared.pglite.closed) await shared.pglite.close();
        },
      }),
    );
  }

  const pglite = new PGlite();
  const client = DrizzlePostgresClient.layer(pglite);
  const counters = zeroCounters();
  const self: Hooks = { afterRead: undefined, afterMeta: undefined };
  const counted = Layer.mergeAll(
    PgStoreRegistryLive,
    PgModelStoreLive,
    PgAssertionsStoreLive,
    Layer.effect(
      TupleStore,
      Effect.map(PgDrizzle.makeWithDefaults(), (db) => {
        const base = makePgTupleStore(db);
        return {
          ...base,
          readTuples: (tenant) =>
            Effect.tap(base.readTuples(tenant), (s) =>
              Effect.sync(() => {
                counters.fullReads += 1;
                counters.fullRows += s.tuples.length;
              }),
            ),
        };
      }),
    ),
    Layer.effect(
      WardedBackendFastPath,
      Effect.map(PgDrizzle.makeWithDefaults(), (db) => {
        const base = makePgBackendFastPath(db);
        return {
          ...base,
          readVersionAndLatestModelId: (tenant, includeModelId) => {
            counters.statements += 1;
            return Effect.tap(base.readVersionAndLatestModelId!(tenant, includeModelId), () =>
              Effect.promise(async () => self.afterMeta?.()),
            );
          },
          readTupleSets: (tenant, reads, options) =>
            base.readTupleSets!(tenant, reads, options).pipe(
              Effect.map((res) => countRows(counters, res)),
              Effect.tap(() => Effect.promise(async () => self.afterRead?.())),
            ),
          withSnapshot: (tenant, use) => {
            counters.snapshots += 1;
            return base.withSnapshot!(tenant, (read) =>
              use((reads) => Effect.map(read(reads), (res) => countRows(counters, res))),
            );
          },
        };
      }),
    ),
  );
  const runtime = ManagedRuntime.make(
    WardedLive.pipe(Layer.provide(counted), Layer.provideMerge(client)),
  );
  await runtime.runPromise(migrateWarded());
  const svc = await runtime.runPromise(Effect.map(EffectWarded, (s) => s));
  out.push(
    Object.assign(self, {
      name: "Effect service on the native store",
      engine: fromService(svc, async () => {}),
      counters,
      exec: (sql: string) => pglite.exec(sql),
      dispose: async () => {
        await runtime.dispose();
        await pglite.close();
      },
    }),
  );
  return out;
};

/** Run `fn` and return what it read. */
export const measure = async (pg: CountedPg, fn: () => Promise<unknown>): Promise<ReadCounters> => {
  Object.assign(pg.counters, zeroCounters());
  await fn();
  return { ...pg.counters };
};
