import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, test } from "vitest";
import YAML from "yaml";
import { createConditionEvaluator } from "../src/cel.ts";
import { parseDsl } from "../src/dsl.ts";
import {
  DEFAULT_MAX_DEPTH,
  evalCheck,
  evalCheckIndexed,
  listObjects,
  listUsersConcrete,
} from "../src/eval.ts";
import {
  formatObjectRef,
  parseObjectRef,
  parseUserRef,
  type CondOutcome,
  type ObjectRef,
  type Tuple,
  type TupleCondition,
  type UserRef,
} from "../src/types.ts";
import { generateRandomCase, SeededRng } from "./support/random-cases.ts";

const oracleBin = resolve(import.meta.dirname, "../lean/.lake/build/bin/warded-oracle");
const consolidatedPath = resolve(
  import.meta.dirname,
  "../fixtures/openfga/consolidated_1_1_tests.yaml",
);
const abacPath = resolve(import.meta.dirname, "../fixtures/openfga/abac_tests.yaml");

function runOracleBatch(requests: readonly unknown[]): Record<string, unknown>[] {
  if (!existsSync(oracleBin)) {
    throw new Error(
      `Verified Lean oracle binary not found at ${oracleBin}. Run 'pnpm lean:build' first.`,
    );
  }
  const input = requests.map((r) => JSON.stringify(r)).join("\n") + "\n";
  const res = spawnSync(oracleBin, [], {
    input,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
  if (res.status !== 0) {
    throw new Error(`warded-oracle exited with ${res.status}: ${res.stderr}`);
  }
  return res.stdout
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

function toOracleTuples(tuples: readonly Tuple[]): unknown[] {
  return tuples.map((t, idx) => ({
    object: t.object,
    relation: t.relation,
    user: t.user,
    ...(t.condition ? { conditionName: t.condition.name } : {}),
    conditionCtxId: idx,
  }));
}

describe("Differential verification: TypeScript evaluator vs compiled Lean 4 oracle", () => {
  test("matches Lean 4 oracle on randomized cyclic, exclusion, wildcard, TTU, indexed, and conditional graphs", () => {
    const rng = new SeededRng(0x5eed2026);
    const oracleRequests: unknown[] = [];
    const tsExpected: { outcome?: string; allowed?: boolean; objects?: string[]; users?: string[] }[] = [];

    for (let i = 0; i < 100; i++) {
      const withConditions = i >= 50;
      const { model, tuples, condOutcomes, queries } = generateRandomCase(rng, withConditions);
      const maxDepth = 10;
      const oracleTuples = toOracleTuples(tuples);
      const tupleIdx = new Map<Tuple, number>(tuples.map((t, idx) => [t, idx]));
      const tsCondEval = (t: Tuple): CondOutcome => {
        const idx = tupleIdx.get(t);
        return idx !== undefined ? condOutcomes[idx]! : "error";
      };

      for (const q of queries) {
        const tsOutcome = evalCheck(model, tuples, maxDepth, [], q.user, q.object, q.relation, tsCondEval);
        const tsIndexedOutcome = evalCheckIndexed(
          model,
          tuples,
          maxDepth,
          [],
          q.user,
          q.object,
          q.relation,
          tsCondEval,
        );
        expect(tsIndexedOutcome).toBe(tsOutcome);

        oracleRequests.push({
          op: "check",
          model,
          tuples: oracleTuples,
          condOutcomes,
          maxDepth,
          user: q.user,
          object: q.object,
          relation: q.relation,
        });
        tsExpected.push({ outcome: tsOutcome, allowed: tsOutcome === "allowed" });

        oracleRequests.push({
          op: "checkIndexed",
          model,
          tuples: oracleTuples,
          condOutcomes,
          maxDepth,
          user: q.user,
          object: q.object,
          relation: q.relation,
        });
        tsExpected.push({ outcome: tsIndexedOutcome, allowed: tsIndexedOutcome === "allowed" });
      }

      const loUser: UserRef = { kind: "direct", ref: { typeName: "user", id: "a" } };
      const tsObjects = listObjects(
        model,
        tuples,
        maxDepth,
        loUser,
        "doc",
        "viewer",
        tsCondEval,
      ).map(formatObjectRef);
      oracleRequests.push({
        op: "listObjects",
        model,
        tuples: oracleTuples,
        condOutcomes,
        maxDepth,
        user: loUser,
        type: "doc",
        relation: "viewer",
      });
      tsExpected.push({ objects: tsObjects });

      const tsUsers = listUsersConcrete(
        model,
        tuples,
        maxDepth,
        { typeName: "doc", id: "1" },
        "viewer",
        "user",
        tsCondEval,
      ).map(formatObjectRef);
      oracleRequests.push({
        op: "listUsers",
        model,
        tuples: oracleTuples,
        condOutcomes,
        maxDepth,
        object: { typeName: "doc", id: "1" },
        relation: "viewer",
        type: "user",
      });
      tsExpected.push({ users: tsUsers });
    }

    const oracleResponses = runOracleBatch(oracleRequests);
    expect(oracleResponses).toHaveLength(tsExpected.length);

    for (let i = 0; i < tsExpected.length; i++) {
      const exp = tsExpected[i]!;
      const got = oracleResponses[i]!;
      expect(got.error).toBeUndefined();
      if (exp.outcome !== undefined) {
        expect(got.outcome).toBe(exp.outcome);
        expect(got.allowed).toBe(exp.allowed);
      } else if (exp.objects !== undefined) {
        const gotObjs = (got.objects as ObjectRef[]).map(formatObjectRef).sort();
        expect(gotObjs).toEqual([...exp.objects].sort());
      } else if (exp.users !== undefined) {
        const gotUsers = (got.users as ObjectRef[]).map(formatObjectRef).sort();
        expect(gotUsers).toEqual([...exp.users].sort());
      }
    }
  });

  test("verified Lean 4 oracle matches TypeScript on all valid consolidated_1_1_tests.yaml and abac_tests.yaml checkAssertions", () => {
    interface RawTuple {
      readonly user: string;
      readonly relation: string;
      readonly object: string;
      readonly condition?: TupleCondition;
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
            readonly expectation?: boolean;
            readonly errorCode?: number;
          }[];
        }[];
      }[];
    }

    const requests: unknown[] = [];
    const expectations: { suite: string; tsOutcome: string }[] = [];

    for (const filePath of [consolidatedPath, abacPath]) {
      const parsed = YAML.parse(readFileSync(filePath, "utf8")) as FixtureFile;
      for (const suite of parsed.tests) {
        const acc: Tuple[] = [];
        for (const stage of suite.stages) {
          const model = parseDsl(stage.model);
          for (const t of stage.tuples ?? []) {
            acc.push({
              object: parseObjectRef(t.object)!,
              relation: t.relation,
              user: parseUserRef(t.user)!,
              ...(t.condition !== undefined ? { condition: t.condition } : {}),
            });
          }
          for (const a of stage.checkAssertions ?? []) {
            const user = parseUserRef(a.tuple.user);
            const object = parseObjectRef(a.tuple.object);
            if (!user || !object) continue;
            if (a.errorCode !== undefined && a.errorCode !== 0 && a.errorCode !== 2002 && a.errorCode !== 2000) {
              continue;
            }
            const contextual: Tuple[] = [];
            let badCtx = false;
            for (const ct of a.contextualTuples ?? []) {
              const co = parseObjectRef(ct.object);
              const cu = parseUserRef(ct.user);
              if (!co || !cu) {
                badCtx = true;
                break;
              }
              contextual.push({
                object: co,
                relation: ct.relation,
                user: cu,
                ...(ct.condition !== undefined ? { condition: ct.condition } : {}),
              });
            }
            if (badCtx) continue;

            const allTuples = [...acc, ...contextual];
            const { evalCond } = createConditionEvaluator(model, a.context);
            const condOutcomes = allTuples.map((t) => (t.condition ? evalCond(t) : "satisfied"));
            const tsOutcome = evalCheckIndexed(
              model,
              allTuples,
              DEFAULT_MAX_DEPTH,
              [],
              user,
              object,
              a.tuple.relation,
              evalCond,
            );

            requests.push({
              op: "checkIndexed",
              model,
              tuples: toOracleTuples(allTuples),
              condOutcomes,
              maxDepth: DEFAULT_MAX_DEPTH,
              user,
              object,
              relation: a.tuple.relation,
            });
            expectations.push({ suite: suite.name, tsOutcome });
          }
        }
      }
    }

    const responses = runOracleBatch(requests);
    expect(responses.length).toBeGreaterThan(300);
    for (let i = 0; i < responses.length; i++) {
      const exp = expectations[i]!;
      const got = responses[i]!;
      expect(got.error, `suite ${exp.suite}`).toBeUndefined();
      expect(got.outcome, `suite ${exp.suite}`).toBe(exp.tsOutcome);
    }
  });
});
