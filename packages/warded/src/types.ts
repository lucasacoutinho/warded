export interface ObjectRef {
  readonly typeName: string;
  readonly id: string;
}

export type UserRef =
  | { readonly kind: "direct"; readonly ref: ObjectRef }
  | { readonly kind: "wildcard"; readonly typeName: string }
  | { readonly kind: "userset"; readonly object: ObjectRef; readonly relation: string };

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

export interface TenantTuple {
  readonly tenantId: string;
  readonly tuple: Tuple;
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

export interface ModelRecord {
  readonly id: string;
  readonly tenantId: string;
  readonly model: AuthModel;
  readonly dsl?: string;
  readonly createdAt: string;
}

export interface StoreRecord {
  readonly id: string;
  readonly name: string;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export type ConsistencyPreference = "UNSPECIFIED" | "MINIMIZE_LATENCY" | "HIGHER_CONSISTENCY";

export interface CheckNode {
  readonly object: ObjectRef;
  readonly relation: string;
}

/** Result of evaluating a tuple condition against runtime context. */
export type CondOutcome = "satisfied" | "unsatisfied" | "error";

export type CondEval = (tuple: Tuple) => CondOutcome;

/**
 * 5-valued Kleene cycle-, depth-, and condition-error-aware check outcome.
 * Mirrors `Warded.CheckOutcome` in `lean/Warded/Types.lean`.
 */
export type CheckOutcome = "allowed" | "denied" | "cycle" | "depthExceeded" | "conditionError";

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

export interface UserFilter {
  readonly typeName: string;
  readonly relation?: string;
}

export interface TupleInput {
  readonly user: string | UserRef;
  readonly relation: string;
  readonly object: string | ObjectRef;
  readonly condition?: TupleCondition;
}

export type TupleChangeOperation = "TUPLE_OPERATION_WRITE" | "TUPLE_OPERATION_DELETE";

export interface TupleChange {
  readonly sequence: number;
  readonly operation: TupleChangeOperation;
  readonly tuple: Tuple;
  readonly timestamp: string;
}

export interface AssertionInput {
  readonly user: string | UserRef;
  readonly relation: string;
  readonly object: string | ObjectRef;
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
      return objectRefEq(a.ref, (b as Extract<UserRef, { kind: "direct" }>).ref);
    case "wildcard":
      return a.typeName === (b as Extract<UserRef, { kind: "wildcard" }>).typeName;
    case "userset": {
      const other = b as Extract<UserRef, { kind: "userset" }>;
      return objectRefEq(a.object, other.object) && a.relation === other.relation;
    }
  }
};

/**
 * Tuple key equality matches OpenFGA's primary key `(object, relation, user)`:
 * only one tuple per `(object, relation, user)` may exist in a store regardless of condition.
 */
export const tupleKeyEq = (a: Tuple, b: Tuple): boolean =>
  objectRefEq(a.object, b.object) && a.relation === b.relation && userRefEq(a.user, b.user);

export const tupleEq = (a: Tuple, b: Tuple): boolean =>
  tupleKeyEq(a, b) && (a.condition?.name ?? undefined) === (b.condition?.name ?? undefined);

export const formatObjectRef = (ref: ObjectRef): string => `${ref.typeName}:${ref.id}`;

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

export const parseUserFilter = (raw: string | UserFilter): UserFilter | undefined => {
  if (typeof raw !== "string") {
    if (!isValidRefSegment(raw.typeName)) return undefined;
    if (raw.relation !== undefined && !isValidRefSegment(raw.relation)) return undefined;
    return raw.relation !== undefined
      ? { typeName: raw.typeName, relation: raw.relation }
      : { typeName: raw.typeName };
  }
  const hashIdx = raw.indexOf("#");
  if (hashIdx === -1) {
    return isValidRefSegment(raw) ? { typeName: raw } : undefined;
  }
  const typeName = raw.slice(0, hashIdx);
  const relation = raw.slice(hashIdx + 1);
  if (!isValidRefSegment(typeName) || !isValidRefSegment(relation)) return undefined;
  return { typeName, relation };
};

export const normalizeObjectRef = (input: string | ObjectRef): ObjectRef | undefined => {
  if (typeof input === "string") return parseObjectRef(input);
  if (typeof input !== "object" || input === null) return undefined;
  if (!isValidRefSegment(input.typeName) || !isValidObjectId(input.id)) return undefined;
  return { typeName: input.typeName, id: input.id };
};

export const normalizeUserRef = (input: string | UserRef): UserRef | undefined => {
  if (typeof input === "string") return parseUserRef(input);
  if (typeof input !== "object" || input === null) return undefined;
  if (input.kind === "direct") {
    if (
      typeof input.ref !== "object" ||
      input.ref === null ||
      !isValidRefSegment(input.ref.typeName) ||
      !isValidObjectId(input.ref.id)
    ) {
      return undefined;
    }
    return { kind: "direct", ref: { typeName: input.ref.typeName, id: input.ref.id } };
  }
  if (input.kind === "wildcard") {
    if (!isValidRefSegment(input.typeName)) return undefined;
    return { kind: "wildcard", typeName: input.typeName };
  }
  if (input.kind === "userset") {
    if (
      typeof input.object !== "object" ||
      input.object === null ||
      !isValidRefSegment(input.object.typeName) ||
      !isValidObjectId(input.object.id) ||
      !isValidRefSegment(input.relation)
    ) {
      return undefined;
    }
    return {
      kind: "userset",
      object: { typeName: input.object.typeName, id: input.object.id },
      relation: input.relation,
    };
  }
  return undefined;
};

export const describeRefInput = (input: unknown): string => {
  if (typeof input === "string") return input;
  try {
    const serialized = JSON.stringify(input);
    return serialized !== undefined ? serialized : String(input);
  } catch {
    return "[unserializable]";
  }
};

export const MAX_TUPLE_CONDITION_CONTEXT_BYTES = 16_384;
export const MAX_CONDITION_CONTEXT_DEPTH = 16;

const utf8Encoder = new TextEncoder();

const isPlainObjectRecord = (value: unknown): value is Record<string, unknown> => {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
};

type ConditionCloneResult<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly message: string };

const CONTEXT_SIZE_ERROR: ConditionCloneResult<never> = {
  ok: false,
  message: `Tuple condition context exceeds maximum size (${MAX_TUPLE_CONDITION_CONTEXT_BYTES} bytes)`,
};

const addMinContextBytes = (budget: { minBytes: number }, delta: number): boolean => {
  budget.minBytes += delta;
  return budget.minBytes <= MAX_TUPLE_CONDITION_CONTEXT_BYTES;
};

const cloneConditionValueImmutable = (
  value: unknown,
  depth: number,
  ancestors: Set<object>,
  budget: { minBytes: number },
): ConditionCloneResult<unknown> => {
  if (value === null) {
    return addMinContextBytes(budget, 4) ? { ok: true, value } : CONTEXT_SIZE_ERROR;
  }
  if (typeof value === "boolean") {
    return addMinContextBytes(budget, value ? 4 : 5) ? { ok: true, value } : CONTEXT_SIZE_ERROR;
  }
  if (typeof value === "string") {
    return addMinContextBytes(budget, value.length + 2) ? { ok: true, value } : CONTEXT_SIZE_ERROR;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      return { ok: false, message: "Tuple condition context numbers must be finite" };
    }
    return addMinContextBytes(budget, 1) ? { ok: true, value } : CONTEXT_SIZE_ERROR;
  }
  if (value instanceof Date) {
    if (!Number.isFinite(value.getTime())) {
      return { ok: false, message: "Tuple condition context contains an invalid Date" };
    }
    const iso = value.toISOString();
    return addMinContextBytes(budget, iso.length + 2) ? { ok: true, value: iso } : CONTEXT_SIZE_ERROR;
  }
  if (Array.isArray(value)) {
    if (depth >= MAX_CONDITION_CONTEXT_DEPTH) {
      return {
        ok: false,
        message: `Tuple condition context exceeds maximum nesting depth (${MAX_CONDITION_CONTEXT_DEPTH})`,
      };
    }
    if (ancestors.has(value)) {
      return { ok: false, message: "Tuple condition context cannot contain circular references" };
    }
    // Strict lower bound for '[' + ']' + commas between elements (checked before allocation).
    // Each element itself adds at least 1 byte during recursion; fail early if even 1 byte/element exceeds cap.
    const commaBytes = value.length > 1 ? value.length - 1 : 0;
    if (budget.minBytes + 2 + commaBytes + value.length > MAX_TUPLE_CONDITION_CONTEXT_BYTES) {
      return CONTEXT_SIZE_ERROR;
    }
    if (!addMinContextBytes(budget, 2 + commaBytes)) {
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
      const cloned = cloneConditionValueImmutable(el, depth + 1, ancestors, budget);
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
    if (depth >= MAX_CONDITION_CONTEXT_DEPTH) {
      return {
        ok: false,
        message: `Tuple condition context exceeds maximum nesting depth (${MAX_CONDITION_CONTEXT_DEPTH})`,
      };
    }
    if (ancestors.has(value)) {
      return { ok: false, message: "Tuple condition context cannot contain circular references" };
    }
    if (!addMinContextBytes(budget, 2)) {
      return CONTEXT_SIZE_ERROR;
    }
    ancestors.add(value);
    const copy = Object.create(null) as Record<string, unknown>;
    const entries = Object.entries(value);
    let emitted = 0;
    for (let i = 0; i < entries.length; i++) {
      const [k, v] = entries[i]!;
      if (v === undefined) continue;
      // Strict lower bound for optional ',' + '"' + key + '":'
      const keyOverhead = (emitted > 0 ? 1 : 0) + k.length + 3;
      if (!addMinContextBytes(budget, keyOverhead)) {
        ancestors.delete(value);
        return CONTEXT_SIZE_ERROR;
      }
      const cloned = cloneConditionValueImmutable(v, depth + 1, ancestors, budget);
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
    message: `Unsupported value type in tuple condition context (expected JSON value or Date)`,
  };
};

/**
 * Validate, deep-clone into null-prototype frozen records/arrays, and enforce size/depth bounds
 * on a tuple `condition.context` map.
 */
export const validateConditionContext = (
  raw: unknown,
): ConditionCloneResult<Readonly<Record<string, unknown>>> => {
  if (!isPlainObjectRecord(raw)) {
    return { ok: false, message: "Tuple condition context must be a plain object" };
  }
  const cloned = cloneConditionValueImmutable(raw, 0, new Set(), { minBytes: 0 });
  if (!cloned.ok) return cloned;
  const serialized = JSON.stringify(cloned.value);
  const byteLength = utf8Encoder.encode(serialized).byteLength;
  if (byteLength > MAX_TUPLE_CONDITION_CONTEXT_BYTES) {
    return {
      ok: false,
      message: `Tuple condition context size (${byteLength} bytes) exceeds maximum (${MAX_TUPLE_CONDITION_CONTEXT_BYTES} bytes)`,
    };
  }
  return { ok: true, value: cloned.value as Readonly<Record<string, unknown>> };
};

/**
 * Deep-clone and transitively freeze a `Tuple` (including nested `condition.context`) so neither
 * callers nor snapshot consumers can mutate stored tuples in place.
 */
export const freezeTupleImmutable = (t: Tuple): ConditionCloneResult<Tuple> => {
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
    const validatedCtx = validateConditionContext(t.condition.context);
    if (!validatedCtx.ok) return validatedCtx;
    const condition = Object.freeze({ name: t.condition.name, context: validatedCtx.value });
    return { ok: true, value: Object.freeze({ object, relation: t.relation, user, condition }) };
  }
  const condition = Object.freeze({ name: t.condition.name });
  return { ok: true, value: Object.freeze({ object, relation: t.relation, user, condition }) };
};

export const normalizeTupleWithReason = (input: TupleInput): ConditionCloneResult<Tuple> => {
  if (typeof input !== "object" || input === null) {
    return { ok: false, message: "Tuple input must be an object" };
  }
  const user = normalizeUserRef(input.user);
  if (!user) {
    return { ok: false, message: `invalid user reference '${describeRefInput(input.user)}'` };
  }
  if (!isValidRefSegment(input.relation)) {
    return { ok: false, message: `invalid relation '${describeRefInput(input.relation)}'` };
  }
  const object = normalizeObjectRef(input.object);
  if (!object) {
    return { ok: false, message: `invalid object reference '${describeRefInput(input.object)}'` };
  }
  if (input.condition !== undefined) {
    if (
      typeof input.condition !== "object" ||
      input.condition === null ||
      typeof input.condition.name !== "string" ||
      input.condition.name.length === 0
    ) {
      return { ok: false, message: "tuple condition name must be a non-empty string" };
    }
    return freezeTupleImmutable({
      object,
      relation: input.relation,
      user,
      condition: input.condition,
    });
  }
  return {
    ok: true,
    value: Object.freeze({
      object: Object.freeze(object),
      relation: input.relation,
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
