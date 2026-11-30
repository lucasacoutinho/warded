/**
 * Core domain types mirroring `lean/Warded/Types.lean` (Lean 4 formal specification).
 * Pure TypeScript with zero runtime dependencies.
 */

export interface ObjectRef<T extends string = string> {
  readonly typeName: T;
  readonly id: string;
}

export interface DirectUserRef<T extends string = string> {
  readonly kind: "direct";
  readonly ref: ObjectRef<T>;
}

export interface WildcardUserRef<T extends string = string> {
  readonly kind: "wildcard";
  readonly typeName: T;
}

export interface UsersetUserRef<T extends string = string, R extends string = string> {
  readonly kind: "userset";
  readonly object: ObjectRef<T>;
  readonly relation: R;
}

export type UserRef<T extends string = string, R extends string = string> =
  | DirectUserRef<T>
  | WildcardUserRef<T>
  | UsersetUserRef<T, R>;

export interface TupleCondition {
  readonly name: string;
  readonly context?: Readonly<Record<string, unknown>>;
}

export interface Tuple {
  readonly object: ObjectRef;
  readonly relation: string;
  readonly user: UserRef;
  readonly condition?: TupleCondition;
}

export interface TupleInput {
  readonly object: string | ObjectRef;
  readonly relation: string;
  readonly user: string | UserRef;
  readonly condition?: TupleCondition;
}

export type DirectRestriction =
  | { readonly kind: "direct"; readonly typeName: string; readonly conditionName?: string }
  | { readonly kind: "wildcard"; readonly typeName: string; readonly conditionName?: string }
  | {
      readonly kind: "userset";
      readonly typeName: string;
      readonly relation: string;
      readonly conditionName?: string;
    };

export type UsersetExpr =
  | { readonly kind: "this" }
  | { readonly kind: "computed"; readonly relation: string }
  | { readonly kind: "ttu"; readonly tupleset: string; readonly computedUserset: string }
  | { readonly kind: "union"; readonly lhs: UsersetExpr; readonly rhs: UsersetExpr }
  | { readonly kind: "intersection"; readonly lhs: UsersetExpr; readonly rhs: UsersetExpr }
  | { readonly kind: "exclusion"; readonly base: UsersetExpr; readonly subtract: UsersetExpr };

export interface RelationDef {
  readonly name: string;
  readonly rewrite: UsersetExpr;
  readonly directRestrictions: readonly DirectRestriction[];
}

export interface TypeDef {
  readonly name: string;
  readonly relations: readonly RelationDef[];
}

export interface ConditionParamType {
  readonly typeName: string;
  readonly genericTypes?: readonly ConditionParamType[];
}

export interface ConditionDef {
  readonly name: string;
  readonly parameters: Readonly<Record<string, ConditionParamType>>;
  readonly expression: string;
}

export interface AuthModel {
  readonly types: readonly TypeDef[];
  readonly conditions?: Readonly<Record<string, ConditionDef>>;
}

/**
 * 5-valued Kleene authorization outcome mirroring `Warded.Types.CheckOutcome`.
 */
export type CheckOutcome = "allowed" | "denied" | "cycle" | "depthExceeded" | "conditionError";

/**
 * 3-valued condition evaluation outcome mirroring `Warded.Types.CondOutcome`.
 */
export type CondOutcome = "satisfied" | "unsatisfied" | "error";

export type CondEval = (tuple: Tuple) => CondOutcome;

export interface CheckNode {
  readonly user: UserRef;
  readonly object: ObjectRef;
  readonly relation: string;
}

/**
 * Userset expansion tree mirroring `Warded.Eval.ExpandTree` (Lean obligation O13).
 */
export type ExpandTree =
  | { readonly kind: "leaf"; readonly users: readonly UserRef[] }
  | { readonly kind: "computed"; readonly relation: string }
  | {
      readonly kind: "ttu";
      readonly tupleset: string;
      readonly computedUserset: string;
      readonly targets: readonly ObjectRef[];
    }
  | { readonly kind: "union"; readonly lhs: ExpandTree; readonly rhs: ExpandTree }
  | { readonly kind: "intersection"; readonly lhs: ExpandTree; readonly rhs: ExpandTree }
  | { readonly kind: "difference"; readonly base: ExpandTree; readonly subtract: ExpandTree };

export interface UserFilter<T extends string = string, R extends string = string> {
  readonly typeName: T;
  readonly relation?: R;
}

export type ConsistencyPreference = "UNSPECIFIED" | "MINIMIZE_LATENCY" | "HIGHER_CONSISTENCY";

export type TupleChangeOperation = "TUPLE_OPERATION_WRITE" | "TUPLE_OPERATION_DELETE";

export interface TupleChange {
  readonly sequence: number;
  readonly operation: TupleChangeOperation;
  readonly tuple: Tuple;
  readonly timestamp: string;
}

export interface StoreRecord {
  readonly id: string;
  readonly name: string;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface ModelRecord {
  readonly id: string;
  readonly tenantId: string;
  readonly model: AuthModel;
  readonly dsl?: string;
  readonly createdAt: string;
}

export interface AssertionInput {
  readonly user: string;
  readonly relation: string;
  readonly object: string;
  readonly expectation: boolean;
  readonly contextualTuples?: readonly TupleInput[];
  readonly context?: Readonly<Record<string, unknown>>;
}

export interface AssertionResult {
  readonly assertion: AssertionInput;
  readonly passed: boolean;
  readonly actual?: boolean;
  readonly error?: string;
}

export const objectRefEq = (a: ObjectRef, b: ObjectRef): boolean =>
  a.typeName === b.typeName && a.id === b.id;

export const userRefEq = (a: UserRef, b: UserRef): boolean => {
  if (a.kind !== b.kind) return false;
  switch (a.kind) {
    case "direct":
      return objectRefEq(a.ref, (b as DirectUserRef).ref);
    case "wildcard":
      return a.typeName === (b as WildcardUserRef).typeName;
    case "userset": {
      const bu = b as UsersetUserRef;
      return objectRefEq(a.object, bu.object) && a.relation === bu.relation;
    }
  }
};

export const tupleKeyEq = (a: Tuple, b: Tuple): boolean =>
  objectRefEq(a.object, b.object) && a.relation === b.relation && userRefEq(a.user, b.user);

const jsonEq = (a: unknown, b: unknown): boolean => {
  if (a === b) return true;
  if (typeof a !== "object" || typeof b !== "object" || a === null || b === null) return false;
  if (Array.isArray(a) || Array.isArray(b)) {
    return (
      Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((v, i) => jsonEq(v, b[i]))
    );
  }
  const left = a as Readonly<Record<string, unknown>>;
  const right = b as Readonly<Record<string, unknown>>;
  const keys = Object.keys(left);
  return (
    keys.length === Object.keys(right).length &&
    keys.every((k) => Object.hasOwn(right, k) && jsonEq(left[k], right[k]))
  );
};

/** Key order does not count, because `jsonb` does not keep it. A missing context equals `{}`. */
export const conditionEq = (
  a: TupleCondition | undefined,
  b: TupleCondition | undefined,
): boolean =>
  a === undefined || b === undefined
    ? a === b
    : a.name === b.name && jsonEq(a.context ?? {}, b.context ?? {});

export const tupleEq = (a: Tuple, b: Tuple): boolean =>
  tupleKeyEq(a, b) && (a.condition?.name ?? undefined) === (b.condition?.name ?? undefined);

export const formatObjectRef = <T extends string>(ref: ObjectRef<T>): `${T}:${string}` =>
  `${ref.typeName}:${ref.id}`;

export const formatUserRef = (ref: UserRef): string => {
  switch (ref.kind) {
    case "direct":
      return formatObjectRef(ref.ref);
    case "wildcard":
      return `${ref.typeName}:*`;
    case "userset":
      return `${formatObjectRef(ref.object)}#${ref.relation}`;
  }
};

export const isValidRefSegment = (value: unknown): value is string =>
  typeof value === "string" &&
  value.length > 0 &&
  !value.includes(":") &&
  !value.includes("#") &&
  !value.includes("\0");

export const isValidObjectId = (value: unknown): value is string =>
  isValidRefSegment(value) && value !== "*";

export const parseObjectRef = (raw: string): ObjectRef | undefined => {
  const idx = raw.indexOf(":");
  if (idx <= 0 || idx === raw.length - 1) return undefined;
  const typeName = raw.slice(0, idx);
  const id = raw.slice(idx + 1);
  if (!isValidRefSegment(typeName) || !isValidObjectId(id)) return undefined;
  return { typeName, id };
};

export const parseUserRef = (raw: string): UserRef | undefined => {
  const hashIdx = raw.indexOf("#");
  if (hashIdx !== -1) {
    const objPart = raw.slice(0, hashIdx);
    const relation = raw.slice(hashIdx + 1);
    if (!isValidRefSegment(relation)) return undefined;
    const obj = parseObjectRef(objPart);
    if (!obj) return undefined;
    return { kind: "userset", object: obj, relation };
  }
  const colonIdx = raw.indexOf(":");
  if (colonIdx <= 0 || colonIdx === raw.length - 1) return undefined;
  const typeName = raw.slice(0, colonIdx);
  const id = raw.slice(colonIdx + 1);
  if (!isValidRefSegment(typeName)) return undefined;
  if (id === "*") {
    return { kind: "wildcard", typeName };
  }
  if (!isValidObjectId(id)) return undefined;
  return { kind: "direct", ref: { typeName, id } };
};

export const parseUserFilter = (raw: unknown): UserFilter | undefined => {
  if (typeof raw === "string") {
    const hashIdx = raw.indexOf("#");
    if (hashIdx === -1) {
      return isValidRefSegment(raw) ? { typeName: raw } : undefined;
    }
    const typeName = raw.slice(0, hashIdx);
    const relation = raw.slice(hashIdx + 1);
    if (!isValidRefSegment(typeName) || !isValidRefSegment(relation)) return undefined;
    return { typeName, relation };
  }
  if (typeof raw !== "object" || raw === null) return undefined;
  const rec = raw as { readonly typeName?: unknown; readonly relation?: unknown };
  if (!isValidRefSegment(rec.typeName)) return undefined;
  if (rec.relation !== undefined && !isValidRefSegment(rec.relation)) return undefined;
  return rec.relation !== undefined
    ? { typeName: rec.typeName, relation: rec.relation }
    : { typeName: rec.typeName };
};

export const normalizeObjectRef = (input: unknown): ObjectRef | undefined => {
  if (typeof input === "string") return parseObjectRef(input);
  if (typeof input !== "object" || input === null) return undefined;
  const rec = input as { readonly typeName?: unknown; readonly id?: unknown };
  if (!isValidRefSegment(rec.typeName) || !isValidObjectId(rec.id)) return undefined;
  return { typeName: rec.typeName, id: rec.id };
};

export const normalizeUserRef = (input: unknown): UserRef | undefined => {
  if (typeof input === "string") return parseUserRef(input);
  if (typeof input !== "object" || input === null) return undefined;
  const rec = input as {
    readonly kind?: unknown;
    readonly ref?: { readonly typeName?: unknown; readonly id?: unknown } | null;
    readonly typeName?: unknown;
    readonly object?: { readonly typeName?: unknown; readonly id?: unknown } | null;
    readonly relation?: unknown;
  };
  if (rec.kind === "direct") {
    if (
      typeof rec.ref !== "object" ||
      rec.ref === null ||
      !isValidRefSegment(rec.ref.typeName) ||
      !isValidObjectId(rec.ref.id)
    ) {
      return undefined;
    }
    return { kind: "direct", ref: { typeName: rec.ref.typeName, id: rec.ref.id } };
  }
  if (rec.kind === "wildcard") {
    if (!isValidRefSegment(rec.typeName)) return undefined;
    return { kind: "wildcard", typeName: rec.typeName };
  }
  if (rec.kind === "userset") {
    if (
      typeof rec.object !== "object" ||
      rec.object === null ||
      !isValidRefSegment(rec.object.typeName) ||
      !isValidObjectId(rec.object.id) ||
      !isValidRefSegment(rec.relation)
    ) {
      return undefined;
    }
    return {
      kind: "userset",
      object: { typeName: rec.object.typeName, id: rec.object.id },
      relation: rec.relation,
    };
  }
  return undefined;
};

const MAX_DESCRIBED_REF_LENGTH = 128;

const truncateDesc = (s: string): string =>
  s.length <= MAX_DESCRIBED_REF_LENGTH ? s : `${s.slice(0, MAX_DESCRIBED_REF_LENGTH - 3)}...`;

export const describeRefInput = (input: unknown): string => {
  if (typeof input === "string") return truncateDesc(input);
  if (input === null) return "null";
  if (input === undefined) return "undefined";
  try {
    const serialized = JSON.stringify(input);
    if (serialized !== undefined) return truncateDesc(serialized);
  } catch {
    return "[unserializable]";
  }
  if (typeof input === "symbol") return truncateDesc(input.toString());
  if (typeof input === "function") return "[function]";
  return truncateDesc(String(input));
};

export const MAX_TUPLE_CONDITION_CONTEXT_BYTES = 16_384;
export const MAX_CONDITION_CONTEXT_DEPTH = 16;

const utf8Encoder = new TextEncoder();

const isPlainObjectRecord = (value: unknown): value is Record<string, unknown> => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
};

export type ConditionCloneResult<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly message: string };

const CONTEXT_SIZE_ERROR: ConditionCloneResult<never> = {
  ok: false,
  message: `Tuple condition context exceeds maximum size (${MAX_TUPLE_CONDITION_CONTEXT_BYTES} bytes)`,
};

const addMinContextBytes = (budget: { minBytes: number }, delta: number, maxBytes: number): boolean => {
  budget.minBytes += delta;
  return budget.minBytes <= maxBytes;
};

const cloneConditionValueImmutable = (
  value: unknown,
  depth: number,
  ancestors: Set<object>,
  budget: { minBytes: number },
  maxBytes: number,
  maxDepth: number,
): ConditionCloneResult<unknown> => {
  if (value === null) {
    return addMinContextBytes(budget, 4, maxBytes) ? { ok: true, value } : CONTEXT_SIZE_ERROR;
  }
  if (typeof value === "boolean") {
    return addMinContextBytes(budget, value ? 4 : 5, maxBytes) ? { ok: true, value } : CONTEXT_SIZE_ERROR;
  }
  if (typeof value === "string") {
    return addMinContextBytes(budget, value.length + 2, maxBytes)
      ? { ok: true, value }
      : CONTEXT_SIZE_ERROR;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      return { ok: false, message: "Tuple condition context numbers must be finite" };
    }
    return addMinContextBytes(budget, 1, maxBytes) ? { ok: true, value } : CONTEXT_SIZE_ERROR;
  }
  if (value instanceof Date) {
    if (!Number.isFinite(value.getTime())) {
      return { ok: false, message: "Tuple condition context contains an invalid Date" };
    }
    const iso = value.toISOString();
    return addMinContextBytes(budget, iso.length + 2, maxBytes)
      ? { ok: true, value: iso }
      : CONTEXT_SIZE_ERROR;
  }
  if (Array.isArray(value)) {
    if (depth >= maxDepth) {
      return {
        ok: false,
        message: `Tuple condition context exceeds maximum nesting depth (${maxDepth})`,
      };
    }
    if (ancestors.has(value)) {
      return { ok: false, message: "Tuple condition context cannot contain circular references" };
    }
    const commaBytes = value.length > 1 ? value.length - 1 : 0;
    if (budget.minBytes + 2 + commaBytes + value.length > maxBytes) {
      return CONTEXT_SIZE_ERROR;
    }
    if (!addMinContextBytes(budget, 2 + commaBytes, maxBytes)) {
      return CONTEXT_SIZE_ERROR;
    }
    ancestors.add(value);
    const copy: unknown[] = new Array(value.length);
    for (let i = 0; i < value.length; i++) {
      const el = value[i];
      if (el === undefined) {
        ancestors.delete(value);
        return { ok: false, message: "Tuple condition context arrays cannot contain undefined" };
      }
      const cloned = cloneConditionValueImmutable(el, depth + 1, ancestors, budget, maxBytes, maxDepth);
      if (!cloned.ok) {
        ancestors.delete(value);
        return cloned;
      }
      copy[i] = cloned.value;
    }
    ancestors.delete(value);
    return { ok: true, value: Object.freeze(copy) };
  }
  if (isPlainObjectRecord(value)) {
    if (depth >= maxDepth) {
      return {
        ok: false,
        message: `Tuple condition context exceeds maximum nesting depth (${maxDepth})`,
      };
    }
    if (ancestors.has(value)) {
      return { ok: false, message: "Tuple condition context cannot contain circular references" };
    }
    if (!addMinContextBytes(budget, 2, maxBytes)) {
      return CONTEXT_SIZE_ERROR;
    }
    ancestors.add(value);
    const copy = Object.create(null) as Record<string, unknown>;
    const entries = Object.entries(value);
    let emitted = 0;
    for (let i = 0; i < entries.length; i++) {
      const [k, v] = entries[i]!;
      if (v === undefined) continue;
      const keyOverhead = (emitted > 0 ? 1 : 0) + k.length + 3;
      if (!addMinContextBytes(budget, keyOverhead, maxBytes)) {
        ancestors.delete(value);
        return CONTEXT_SIZE_ERROR;
      }
      const cloned = cloneConditionValueImmutable(v, depth + 1, ancestors, budget, maxBytes, maxDepth);
      if (!cloned.ok) {
        ancestors.delete(value);
        return cloned;
      }
      copy[k] = cloned.value;
      emitted++;
    }
    ancestors.delete(value);
    return { ok: true, value: Object.freeze(copy) };
  }
  return {
    ok: false,
    message: "Unsupported value type in tuple condition context (expected JSON value or Date)",
  };
};

/**
 * Validate, deep-clone into null-prototype frozen records/arrays, and enforce size/depth bounds
 * on a tuple `condition.context` map.
 */
export const validateConditionContext = (
  raw: unknown,
  options?: { readonly maxBytes?: number; readonly maxDepth?: number },
): ConditionCloneResult<Readonly<Record<string, unknown>>> => {
  const maxBytes = options?.maxBytes ?? MAX_TUPLE_CONDITION_CONTEXT_BYTES;
  const maxDepth = options?.maxDepth ?? MAX_CONDITION_CONTEXT_DEPTH;
  if (!isPlainObjectRecord(raw)) {
    return { ok: false, message: "Tuple condition context must be a plain object" };
  }
  const cloned = cloneConditionValueImmutable(raw, 0, new Set(), { minBytes: 0 }, maxBytes, maxDepth);
  if (!cloned.ok) return cloned;
  const serialized = JSON.stringify(cloned.value);
  const byteLength = utf8Encoder.encode(serialized).byteLength;
  if (byteLength > maxBytes) {
    return {
      ok: false,
      message: `Tuple condition context size (${byteLength} bytes) exceeds maximum (${maxBytes} bytes)`,
    };
  }
  return { ok: true, value: cloned.value as Readonly<Record<string, unknown>> };
};

/**
 * Deep-clone and transitively freeze a `Tuple` (including nested `condition.context`) so neither
 * callers nor snapshot consumers can mutate stored tuples in place.
 */
export const freezeTupleImmutable = (
  t: Tuple,
  options?: { readonly maxContextBytes?: number; readonly maxContextDepth?: number },
): ConditionCloneResult<Tuple> => {
  const object: ObjectRef = Object.freeze({ typeName: t.object.typeName, id: t.object.id });
  const user: UserRef =
    t.user.kind === "direct"
      ? Object.freeze({
          kind: "direct",
          ref: Object.freeze({ typeName: t.user.ref.typeName, id: t.user.ref.id }),
        })
      : t.user.kind === "wildcard"
        ? Object.freeze({ kind: "wildcard", typeName: t.user.typeName })
        : Object.freeze({
            kind: "userset",
            object: Object.freeze({ typeName: t.user.object.typeName, id: t.user.object.id }),
            relation: t.user.relation,
          });
  if (t.condition === undefined) {
    return { ok: true, value: Object.freeze({ object, relation: t.relation, user }) };
  }
  if (typeof t.condition.name !== "string" || t.condition.name.length === 0) {
    return { ok: false, message: "Tuple condition name must be a non-empty string" };
  }
  if (t.condition.context !== undefined) {
    const validatedCtx = validateConditionContext(t.condition.context, {
      ...(options?.maxContextBytes !== undefined ? { maxBytes: options.maxContextBytes } : {}),
      ...(options?.maxContextDepth !== undefined ? { maxDepth: options.maxContextDepth } : {}),
    });
    if (!validatedCtx.ok) return validatedCtx;
    const condition = Object.freeze({ name: t.condition.name, context: validatedCtx.value });
    return { ok: true, value: Object.freeze({ object, relation: t.relation, user, condition }) };
  }
  const condition = Object.freeze({ name: t.condition.name });
  return { ok: true, value: Object.freeze({ object, relation: t.relation, user, condition }) };
};

export const normalizeTupleWithReason = (input: unknown): ConditionCloneResult<Tuple> => {
  if (typeof input !== "object" || input === null) {
    return { ok: false, message: "tuple input must be an object" };
  }
  const rec = input as {
    readonly user?: unknown;
    readonly relation?: unknown;
    readonly object?: unknown;
    readonly condition?: unknown;
  };
  const user = normalizeUserRef(rec.user);
  if (!user) {
    return { ok: false, message: `invalid user reference '${describeRefInput(rec.user)}'` };
  }
  if (!isValidRefSegment(rec.relation)) {
    return { ok: false, message: `invalid relation '${describeRefInput(rec.relation)}'` };
  }
  const object = normalizeObjectRef(rec.object);
  if (!object) {
    return { ok: false, message: `invalid object reference '${describeRefInput(rec.object)}'` };
  }
  if (rec.condition !== undefined) {
    if (
      typeof rec.condition !== "object" ||
      rec.condition === null ||
      typeof (rec.condition as { name?: unknown }).name !== "string" ||
      (rec.condition as { name: string }).name.length === 0
    ) {
      return { ok: false, message: "tuple condition name must be a non-empty string" };
    }
    return freezeTupleImmutable({
      object,
      relation: rec.relation,
      user,
      condition: rec.condition as TupleCondition,
    });
  }
  return {
    ok: true,
    value: Object.freeze({
      object: Object.freeze(object),
      relation: rec.relation,
      user:
        user.kind === "direct"
          ? Object.freeze({ kind: "direct", ref: Object.freeze(user.ref) })
          : user.kind === "wildcard"
            ? Object.freeze({ kind: "wildcard", typeName: user.typeName })
            : Object.freeze({
                kind: "userset",
                object: Object.freeze(user.object),
                relation: user.relation,
              }),
    }),
  };
};

export const normalizeTuple = (input: TupleInput): Tuple | undefined => {
  const res = normalizeTupleWithReason(input);
  return res.ok ? res.value : undefined;
};

export const formatObject = formatObjectRef;
export const formatUser = formatUserRef;
export const parseObject = parseObjectRef;
export const parseUser = parseUserRef;
