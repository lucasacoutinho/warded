import type {
  AuthModel,
  CondOutcome,
  DirectRestriction,
  ObjectRef,
  Tuple,
  UserRef,
  UsersetExpr,
} from "../../src/types.ts";

export class SeededRng {
  private state: number;
  constructor(seed: number) {
    this.state = seed >>> 0;
  }
  next(): number {
    this.state = (1664525 * this.state + 1013904223) >>> 0;
    return this.state / 0x100000000;
  }
  int(max: number): number {
    return Math.floor(this.next() * max);
  }
  pick<T>(items: readonly T[]): T {
    return items[this.int(items.length)]!;
  }
}

function generateRandomExpr(
  rng: SeededRng,
  relNames: readonly string[],
  depth: number,
): UsersetExpr {
  if (depth <= 0) {
    const choice = rng.int(3);
    if (choice === 0) return { kind: "this" };
    if (choice === 1) return { kind: "computed", relation: rng.pick(relNames) };
    return {
      kind: "ttu",
      tupleset: rng.pick(relNames),
      computedUserset: rng.pick(relNames),
    };
  }
  const choice = rng.int(6);
  if (choice === 0) return { kind: "this" };
  if (choice === 1) return { kind: "computed", relation: rng.pick(relNames) };
  if (choice === 2) {
    return { kind: "ttu", tupleset: rng.pick(relNames), computedUserset: rng.pick(relNames) };
  }
  const lhs = generateRandomExpr(rng, relNames, depth - 1);
  const rhs = generateRandomExpr(rng, relNames, depth - 1);
  if (choice === 3) return { kind: "union", lhs, rhs };
  if (choice === 4) return { kind: "intersection", lhs, rhs };
  return { kind: "exclusion", base: lhs, subtract: rhs };
}

export function generateRandomCase(
  rng: SeededRng,
  withConditions: boolean,
): {
  model: AuthModel;
  tuples: Tuple[];
  condOutcomes: CondOutcome[];
  queries: { user: UserRef; object: ObjectRef; relation: string }[];
} {
  const relNames = ["parent", "member", "viewer", "blocked"];
  const objTypes = ["group", "doc"];
  const condNames: readonly (string | undefined)[] = withConditions
    ? [undefined, "c1", "c2"]
    : [undefined];

  const baseRestrictions: DirectRestriction[] = [
    { kind: "direct", typeName: "user" },
    { kind: "wildcard", typeName: "user" },
    { kind: "direct", typeName: "group" },
    { kind: "direct", typeName: "doc" },
    { kind: "userset", typeName: "group", relation: "member" },
    { kind: "userset", typeName: "doc", relation: "viewer" },
    { kind: "userset", typeName: "doc", relation: "blocked" },
  ];

  const allRestrictions: DirectRestriction[] = baseRestrictions.flatMap((r) =>
    condNames.map((cn) => (cn ? { ...r, conditionName: cn } : r)),
  );

  const model: AuthModel = {
    types: [
      { name: "user", relations: [] },
      ...objTypes.map((typeName) => ({
        name: typeName,
        relations: relNames.map((name) => {
          const directRestrictions = allRestrictions.filter(() => rng.next() < (withConditions ? 0.25 : 0.45));
          return {
            name,
            rewrite: generateRandomExpr(rng, relNames, 2),
            directRestrictions,
          };
        }),
      })),
    ],
  };

  const objects: ObjectRef[] = [
    { typeName: "group", id: "1" },
    { typeName: "group", id: "2" },
    { typeName: "doc", id: "1" },
    { typeName: "doc", id: "2" },
  ];
  const users: UserRef[] = [
    { kind: "direct", ref: { typeName: "user", id: "a" } },
    { kind: "direct", ref: { typeName: "user", id: "b" } },
    { kind: "wildcard", typeName: "user" },
    { kind: "direct", ref: { typeName: "group", id: "1" } },
    { kind: "direct", ref: { typeName: "doc", id: "2" } },
    { kind: "userset", object: { typeName: "group", id: "1" }, relation: "member" },
    { kind: "userset", object: { typeName: "doc", id: "1" }, relation: "viewer" },
    { kind: "userset", object: { typeName: "doc", id: "2" }, relation: "blocked" },
  ];

  const outcomesPool: readonly CondOutcome[] = ["satisfied", "unsatisfied", "error"];
  const tuples: Tuple[] = [];
  const condOutcomes: CondOutcome[] = [];
  const tupleCount = 4 + rng.int(10);
  for (let i = 0; i < tupleCount; i++) {
    const condName = rng.pick(condNames);
    tuples.push({
      object: rng.pick(objects),
      relation: rng.pick(relNames),
      user: rng.pick(users),
      ...(condName ? { condition: { name: condName } } : {}),
    });
    condOutcomes.push(condName ? rng.pick(outcomesPool) : "satisfied");
  }

  const queries = [
    {
      user: { kind: "direct" as const, ref: { typeName: "user", id: "a" } },
      object: { typeName: "doc", id: "1" },
      relation: "viewer",
    },
    {
      user: { kind: "direct" as const, ref: { typeName: "user", id: "b" } },
      object: { typeName: "doc", id: "2" },
      relation: "viewer",
    },
    {
      user: { kind: "userset" as const, object: { typeName: "group", id: "1" }, relation: "member" },
      object: { typeName: "doc", id: "1" },
      relation: "viewer",
    },
  ];

  return { model, tuples, condOutcomes, queries };
}
