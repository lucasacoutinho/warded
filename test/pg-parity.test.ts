import type { PGlite } from "@electric-sql/pglite";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import YAML from "yaml";
import { parseDsl } from "../src/dsl.ts";
import type { WardedStore } from "../src/index.ts";
import {
  formatObjectRef,
  formatUserRef,
  type AuthModel,
  type Tuple,
  type TupleInput,
} from "../src/types.ts";
import { effectEngine, effectPgEngine, makePg, memoryStore, promiseEngine, type TestEngine } from "./support/engines.ts";
import { generateRandomCase, SeededRng } from "./support/random-cases.ts";

/**
 * The official fixtures and the random graphs run through the engines rather than the pure
 * evaluator, so the Postgres read paths are compared with the in-memory store.
 */

interface RawTuple {
  readonly user: string;
  readonly relation: string;
  readonly object: string;
  readonly condition?: { readonly name: string; readonly context?: Readonly<Record<string, unknown>> };
}

interface FixtureFile {
  readonly tests: readonly {
    readonly name: string;
    readonly stages: readonly {
      readonly model: string;
      readonly tuples?: readonly RawTuple[];
      readonly checkAssertions?: readonly {
        readonly tuple: RawTuple;
        readonly contextualTuples?: readonly RawTuple[];
        readonly context?: Readonly<Record<string, unknown>>;
      }[];
      readonly listObjectsAssertions?: readonly {
        readonly request: { readonly user: string; readonly type: string; readonly relation: string };
        readonly contextualTuples?: readonly RawTuple[];
        readonly context?: Readonly<Record<string, unknown>>;
      }[];
      readonly listUsersAssertions?: readonly {
        readonly request: {
          readonly object: string;
          readonly relation: string;
          readonly filters: readonly string[];
        };
        readonly contextualTuples?: readonly RawTuple[];
        readonly context?: Readonly<Record<string, unknown>>;
      }[];
    }[];
  }[];
}

const loadFixture = (name: string): FixtureFile =>
  YAML.parse(readFileSync(resolve(import.meta.dirname, `../fixtures/openfga/${name}`), "utf8")) as FixtureFile;

const settle = async (run: () => Promise<unknown>): Promise<unknown> => {
  try {
    return await run();
  } catch (err) {
    const e = err as { readonly _tag?: string; readonly code?: number; readonly name?: string };
    return { error: e.code ?? e._tag ?? e.name ?? String(err) };
  }
};

interface Query {
  readonly label: string;
  readonly run: (engine: TestEngine) => Promise<unknown>;
}

const drainStream = async (engine: TestEngine, req: Parameters<TestEngine["streamListObjects"]>[0]) => {
  const out: string[] = [];
  for await (const o of engine.streamListObjects(req)) out.push(formatObjectRef(o));
  return out.sort();
};

type Q = {
  readonly tenantId: string;
  readonly user: string;
  readonly relation: string;
  readonly object: string;
  readonly context?: Readonly<Record<string, unknown>>;
  readonly contextualTuples?: readonly TupleInput[];
};

const opt = <K extends string, V>(key: K, value: V | undefined) =>
  (value === undefined ? {} : { [key]: value }) as { readonly [P in K]?: V };

const checkQueries = (q: Q, maxDepth?: number): Query[] => {
  const extra = { ...opt("context", q.context), ...opt("contextualTuples", q.contextualTuples) };
  const label = `(${q.user}, ${q.relation}, ${q.object}) ${JSON.stringify(extra)}`;
  return [
    {
      label: `check ${label}`,
      run: async (e) =>
        (await e.check({ tenantId: q.tenantId, user: q.user, relation: q.relation, object: q.object, ...extra, ...opt("maxDepth", maxDepth) })).outcome,
    },
    {
      label: `batchCheck ${label}`,
      run: async (e) =>
        (
          await e.batchCheck({
            tenantId: q.tenantId,
            checks: [
              { correlationId: "a", user: q.user, relation: q.relation, object: q.object, ...extra },
              { correlationId: "b", user: "user:a", relation: q.relation, object: q.object, ...extra },
            ],
            ...opt("maxDepth", maxDepth),
          })
        ).results,
    },
    {
      label: `expand ${label}`,
      run: async (e) =>
        sortTree(
          (await e.expand({ tenantId: q.tenantId, object: q.object, relation: q.relation, ...opt("contextualTuples", q.contextualTuples) })).tree,
        ),
    },
  ];
};

const sortTree = (value: unknown): unknown => {
  if (Array.isArray(value)) return value.map(sortTree).map((v) => JSON.stringify(v)).sort();
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, sortTree(v)]));
  }
  return value;
};

const listObjectQueries = (
  req: Parameters<TestEngine["listObjects"]>[0],
): Query[] => [
  {
    label: `listObjects ${JSON.stringify(req)}`,
    run: async (e) => (await e.listObjects(req)).objects.map(formatObjectRef).sort(),
  },
  { label: `streamListObjects ${JSON.stringify(req)}`, run: (e) => drainStream(e, req) },
];

const listUsersQuery = (req: Parameters<TestEngine["listUsers"]>[0]): Query => ({
  label: `listUsers ${JSON.stringify(req)}`,
  run: async (e) => (await e.listUsers(req)).users.map(formatUserRef).sort(),
});

describe("Postgres engines agree with the memory engine", () => {
  let pglite: PGlite;
  let pgStore: WardedStore;
  let memory: WardedStore;
  let reference: TestEngine;
  let native: Awaited<ReturnType<typeof effectPgEngine>>;
  const subjects: [name: string, engine: TestEngine][] = [];

  beforeAll(async () => {
    const pg = await makePg();
    pglite = pg.pglite;
    pgStore = pg.store;
    memory = memoryStore();
    reference = promiseEngine(memory);
    native = await effectPgEngine();
    subjects.push(
      ["Effect service on memory", await effectEngine(memory)],
      ["Promise engine on Postgres", promiseEngine(pgStore)],
      ["Effect service on a lifted Postgres store", await effectEngine(pgStore)],
      ["Effect service on the native Postgres store", native.engine],
      ["Promise engine on a custom store without fast paths", promiseEngine(withoutFastPath(pgStore))],
      ["Effect service on a custom store with a check bootstrap", await effectEngine(withBootstrap(pgStore))],
    );
  }, 60_000);

  afterAll(async () => {
    for (const [, engine] of subjects) await engine.dispose();
    await pglite.close();
  });

  /** Write straight to the stores so invalid and stale tuples are covered as well. */
  const seed = async (tenantId: string, model: AuthModel, tuples: readonly Tuple[]): Promise<void> => {
    for (const store of [memory, pgStore]) {
      await store.models.writeModel(tenantId, model);
      if (tuples.length > 0) await store.tuples.mutate(tenantId, { writes: tuples });
    }
    await native.seed(tenantId, model, tuples);
  };

  const compare = async (suite: string, queries: readonly Query[]): Promise<void> => {
    for (const q of queries) {
      const expected = await settle(() => q.run(reference));
      for (const [name, engine] of subjects) {
        const got = await settle(() => q.run(engine));
        expect(got, `${suite}: ${name}: ${q.label}`).toEqual(expected);
      }
    }
  };

  for (const file of ["consolidated_1_1_tests.yaml", "abac_tests.yaml"]) {
    test(`official fixtures: ${file}`, { timeout: 600_000 }, async () => {
      const fixture = loadFixture(file);
      let n = 0;
      for (const suite of fixture.tests) {
        const tenantId = `${file}-${n++}`;
        for (const stage of suite.stages) {
          const model = parseDsl(stage.model);
          const tuples = (stage.tuples ?? []) as unknown as readonly RawTuple[];
          await seed(tenantId, model, tuples.map(normalize));
          const queries: Query[] = [];
          for (const a of stage.checkAssertions ?? []) {
            queries.push(
              ...checkQueries({
                tenantId,
                user: a.tuple.user,
                relation: a.tuple.relation,
                object: a.tuple.object,
                ...opt("context", a.context),
                ...opt("contextualTuples", a.contextualTuples),
              }),
            );
          }
          for (const a of stage.listObjectsAssertions ?? []) {
            queries.push(
              ...listObjectQueries({
                tenantId,
                ...a.request,
                ...opt("context", a.context),
                ...opt("contextualTuples", a.contextualTuples),
              }),
            );
          }
          for (const a of stage.listUsersAssertions ?? []) {
            queries.push(
              listUsersQuery({
                tenantId,
                ...a.request,
                ...opt("context", a.context),
                ...opt("contextualTuples", a.contextualTuples),
              }),
            );
          }
          await compare(suite.name, queries);
        }
      }
      expect(n).toBeGreaterThan(30);
    });
  }

  test("random cyclic, exclusion, wildcard, TTU and conditional graphs", { timeout: 600_000 }, async () => {
    const rng = new SeededRng(0x5eed1234);
    for (let i = 0; i < 60; i++) {
      const withConditions = i >= 30;
      const { model: shape, tuples: raw, condOutcomes, queries } = generateRandomCase(rng, withConditions);
      const flag = (name: string) => ({
        name,
        parameters: { ok: { typeName: "bool" } },
        expression: "ok",
      });
      const model: AuthModel = { ...shape, conditions: { c1: flag("c1"), c2: flag("c2") } };
      const tuples = raw.map((t, idx): Tuple => {
        if (!t.condition) return t;
        const outcome = condOutcomes[idx]!;
        return {
          ...t,
          condition:
            outcome === "error"
              ? { name: t.condition.name }
              : { name: t.condition.name, context: { ok: outcome === "satisfied" } },
        };
      });
      const tenantId = `random-${i}`;
      await seed(tenantId, model, tuples);

      const ctx = tuples.length > 2 ? tuples.slice(0, 2).map((t) => ({ ...t, object: t.object })) : [];
      const all: Query[] = [];
      for (const q of queries) {
        const base = {
          tenantId,
          user: formatUserRef(q.user),
          relation: q.relation,
          object: formatObjectRef(q.object),
        };
        all.push(...checkQueries(base, 10), ...checkQueries({ ...base, contextualTuples: ctx }, 10));
        for (const type of ["doc", "group"]) {
          for (const relation of ["viewer", "member"]) {
            all.push(...listObjectQueries({ tenantId, user: base.user, type, relation, maxDepth: 10 }));
          }
        }
      }
      for (const user of ["user:*", "group:1", "doc:1#viewer", "doc:9#viewer"]) {
        all.push(...listObjectQueries({ tenantId, user, type: "doc", relation: "viewer", maxDepth: 10 }));
      }
      for (const object of ["doc:1", "doc:2", "group:1"]) {
        for (const filters of [["user"], ["group"], ["group#member"], ["doc#viewer"], ["doc#blocked", "user"]]) {
          all.push(listUsersQuery({ tenantId, object, relation: "viewer", filters, maxDepth: 10 }));
        }
      }
      await compare(`random case ${i}`, all);
    }
  });
});

/** Custom stores that predate the bounded reads keep working through whole buckets. */
const withoutFastPath = ({ fastPath: _fastPath, ...store }: WardedStore): WardedStore => store;

const withBootstrap = (store: WardedStore): WardedStore => ({
  ...store,
  fastPath: {
    readCheckBootstrap: async (tenantId, object, relation, modelId) => {
      const version = await store.tuples.getVersion(tenantId);
      const tuples = await store.tuples.readTuplesByObjectRelation(tenantId, object, relation);
      const model = modelId === undefined ? await store.models.getModel(tenantId) : undefined;
      return { version, tuples, ...opt("modelId", model?.id) };
    },
  },
});

const normalize = (t: RawTuple): Tuple => {
  const [typeName, id] = t.object.split(":") as [string, string];
  const hash = t.user.indexOf("#");
  const [userType, userId] = (hash === -1 ? t.user : t.user.slice(0, hash)).split(":") as [string, string];
  return {
    object: { typeName, id },
    relation: t.relation,
    user:
      hash !== -1
        ? { kind: "userset", object: { typeName: userType, id: userId }, relation: t.user.slice(hash + 1) }
        : userId === "*"
          ? { kind: "wildcard", typeName: userType }
          : { kind: "direct", ref: { typeName: userType, id: userId } },
    ...opt("condition", t.condition),
  };
};
