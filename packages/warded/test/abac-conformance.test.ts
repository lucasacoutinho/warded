import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, test } from "vitest";
import YAML from "yaml";
import { parseDsl } from "../src/dsl.ts";
import { ResolutionTooComplexError, WardedValidationError } from "../src/errors.ts";
import { checkStrict, listObjectsStrict, listUsersStrict } from "../src/eval.ts";
import {
  formatObjectRef,
  formatUserRef,
  parseObjectRef,
  parseUserFilter,
  parseUserRef,
  type Tuple,
  type TupleCondition,
} from "../src/types.ts";

interface RawTuple {
  readonly user: string;
  readonly relation: string;
  readonly object: string;
  readonly condition?: TupleCondition;
}

interface CheckAssertion {
  readonly tuple: RawTuple;
  readonly contextualTuples?: readonly RawTuple[];
  readonly context?: Readonly<Record<string, unknown>>;
  readonly expectation?: boolean;
  readonly errorCode?: number;
}

interface ListObjectsAssertion {
  readonly request: {
    readonly user: string;
    readonly type: string;
    readonly relation: string;
  };
  readonly contextualTuples?: readonly RawTuple[];
  readonly context?: Readonly<Record<string, unknown>>;
  readonly expectation?: readonly string[] | null;
  readonly errorCode?: number;
}

interface ListUsersAssertion {
  readonly request: {
    readonly object: string;
    readonly relation: string;
    readonly filters: readonly string[];
  };
  readonly contextualTuples?: readonly RawTuple[];
  readonly context?: Readonly<Record<string, unknown>>;
  readonly expectation?: readonly string[] | null;
  readonly errorCode?: number;
}

interface Stage {
  readonly model: string;
  readonly tuples?: readonly RawTuple[];
  readonly checkAssertions?: readonly CheckAssertion[];
  readonly listObjectsAssertions?: readonly ListObjectsAssertion[];
  readonly listUsersAssertions?: readonly ListUsersAssertion[];
}

interface OpenFgaTestSuite {
  readonly name: string;
  readonly stages: readonly Stage[];
}

const fixturePath = resolve(import.meta.dirname, "../../../fixtures/openfga/abac_tests.yaml");
const parsed = YAML.parse(readFileSync(fixturePath, "utf8")) as {
  readonly tests: readonly OpenFgaTestSuite[];
};

const toTuples = (raw?: readonly RawTuple[]): Tuple[] => {
  if (!raw) return [];
  const out: Tuple[] = [];
  for (const t of raw) {
    const object = parseObjectRef(t.object);
    const user = parseUserRef(t.user);
    if (!object || !user) {
      throw new Error(`Failed to parse tuple ${JSON.stringify(t)}`);
    }
    out.push(
      t.condition !== undefined
        ? { object, relation: t.relation, user, condition: t.condition }
        : { object, relation: t.relation, user },
    );
  }
  return out;
};

describe("OpenFGA 1.1 official ABAC / CEL conformance suite (abac_tests.yaml)", () => {
  for (const suite of parsed.tests) {
    test(suite.name, () => {
      const accumulatedTuples: Tuple[] = [];

      for (const stage of suite.stages) {
        const model = parseDsl(stage.model);
        accumulatedTuples.push(...toTuples(stage.tuples));

        for (const assertion of stage.checkAssertions ?? []) {
          const user = parseUserRef(assertion.tuple.user);
          const object = parseObjectRef(assertion.tuple.object);
          const contextual = toTuples(assertion.contextualTuples);

          if (assertion.errorCode !== undefined && assertion.errorCode !== 0) {
            let caughtCode: number | undefined;
            try {
              if (!user || !object) {
                throw new WardedValidationError({ code: 2000, message: "Invalid tuple format" });
              }
              checkStrict(
                model,
                accumulatedTuples,
                user,
                object,
                assertion.tuple.relation,
                contextual,
                undefined,
                assertion.context,
              );
            } catch (err) {
              if (err instanceof WardedValidationError || err instanceof ResolutionTooComplexError) {
                caughtCode = err.code;
              } else {
                throw err;
              }
            }
            expect(caughtCode).toBe(assertion.errorCode);
          } else {
            expect(user).toBeDefined();
            expect(object).toBeDefined();
            const res = checkStrict(
              model,
              accumulatedTuples,
              user!,
              object!,
              assertion.tuple.relation,
              contextual,
              undefined,
              assertion.context,
            );
            expect(res.allowed).toBe(assertion.expectation);
          }
        }

        for (const assertion of stage.listObjectsAssertions ?? []) {
          const user = parseUserRef(assertion.request.user);
          const contextual = toTuples(assertion.contextualTuples);

          if (assertion.errorCode !== undefined && assertion.errorCode !== 0) {
            let caughtCode: number | undefined;
            try {
              if (!user) {
                throw new WardedValidationError({ code: 2000, message: "Invalid user format" });
              }
              listObjectsStrict(
                model,
                accumulatedTuples,
                user,
                assertion.request.type,
                assertion.request.relation,
                contextual,
                undefined,
                assertion.context,
              );
            } catch (err) {
              if (err instanceof WardedValidationError || err instanceof ResolutionTooComplexError) {
                caughtCode = err.code;
              } else {
                throw err;
              }
            }
            expect(caughtCode).toBe(assertion.errorCode);
          } else {
            expect(user).toBeDefined();
            const got = listObjectsStrict(
              model,
              accumulatedTuples,
              user!,
              assertion.request.type,
              assertion.request.relation,
              contextual,
              undefined,
              assertion.context,
            )
              .map(formatObjectRef)
              .sort();
            const expected = [...(assertion.expectation ?? [])].sort();
            expect(got).toEqual(expected);
          }
        }

        for (const assertion of stage.listUsersAssertions ?? []) {
          const object = parseObjectRef(assertion.request.object);
          const filters = assertion.request.filters.map((f) => {
            const parsedFilter = parseUserFilter(f);
            if (!parsedFilter) throw new Error(`Invalid filter '${f}'`);
            return parsedFilter;
          });
          const contextual = toTuples(assertion.contextualTuples);

          if (assertion.errorCode !== undefined && assertion.errorCode !== 0) {
            let caughtCode: number | undefined;
            try {
              if (!object) {
                throw new WardedValidationError({ code: 2000, message: "Invalid object format" });
              }
              listUsersStrict(
                model,
                accumulatedTuples,
                object,
                assertion.request.relation,
                filters,
                contextual,
                undefined,
                assertion.context,
              );
            } catch (err) {
              if (err instanceof WardedValidationError || err instanceof ResolutionTooComplexError) {
                caughtCode = err.code;
              } else {
                throw err;
              }
            }
            expect(caughtCode).toBe(assertion.errorCode);
          } else {
            expect(object).toBeDefined();
            const got = listUsersStrict(
              model,
              accumulatedTuples,
              object!,
              assertion.request.relation,
              filters,
              contextual,
              undefined,
              assertion.context,
            )
              .map(formatUserRef)
              .sort();
            const expected = [...(assertion.expectation ?? [])].sort();
            expect(got).toEqual(expected);
          }
        }
      }
    });
  }
});
