import type * as Effect from "effect/Effect";
import type * as Stream from "effect/Stream";
import { validateCelExpression } from "./cel.ts";
import { validateModel } from "./dsl.ts";
import {
  ModelParseError,
  ModelValidationError,
  type ResolutionTooComplexError,
  type StoreError,
  type TupleConflictError,
  type UnauthorizedError,
  type WardedValidationError,
} from "./errors.ts";
import type {
  BatchCheckResponse,
  CheckResponse,
  WardedServiceShape,
} from "./service.ts";
import {
  isValidObjectId,
  isValidRefSegment,
  normalizeUserRef,
  type AuthModel,
  type ConditionDef,
  type ConditionParamType,
  type ConsistencyPreference,
  type DirectRestriction,
  type ExpandTree,
  type ModelRecord,
  type ObjectRef,
  type RelationDef,
  type Tuple,
  type TupleCondition,
  type TupleInput,
  type TypeDef,
  type UserFilter,
  type UserRef,
  type UsersetExpr,
} from "./types.ts";

/* -------------------------------------------------------------------------- */
/*  1. Typed CEL condition parameter types (`t`)                              */
/* -------------------------------------------------------------------------- */

export interface ParamTypeSpec<TsType = unknown, Kind extends string = string> {
  readonly paramType: ConditionParamType;
  readonly _ts?: TsType;
  readonly _kind?: Kind;
}

export type InferParamTsType<P> = P extends ParamTypeSpec<infer Ts, any> ? Ts : unknown;

export type InferParamRecord<P extends Readonly<Record<string, ParamTypeSpec<any, any>>>> = {
  readonly [K in keyof P]: InferParamTsType<P[K]>;
};

export const t = {
  string: (): ParamTypeSpec<string, "string"> => ({ paramType: { typeName: "string" } }),
  int: (): ParamTypeSpec<number, "int"> => ({ paramType: { typeName: "int" } }),
  uint: (): ParamTypeSpec<number, "uint"> => ({ paramType: { typeName: "uint" } }),
  double: (): ParamTypeSpec<number, "double"> => ({ paramType: { typeName: "double" } }),
  bool: (): ParamTypeSpec<boolean, "bool"> => ({ paramType: { typeName: "bool" } }),
  timestamp: (): ParamTypeSpec<string, "timestamp"> => ({ paramType: { typeName: "timestamp" } }),
  duration: (): ParamTypeSpec<string, "duration"> => ({ paramType: { typeName: "duration" } }),
  ipaddress: (): ParamTypeSpec<string, "ipaddress"> => ({ paramType: { typeName: "ipaddress" } }),
  any: (): ParamTypeSpec<unknown, "any"> => ({ paramType: { typeName: "any" } }),
  list: <E extends ParamTypeSpec<any, any>>(
    element: E,
  ): ParamTypeSpec<readonly InferParamTsType<E>[], "list"> => ({
    paramType: { typeName: "list", genericTypes: [element.paramType] },
  }),
  map: <V extends ParamTypeSpec<any, any>>(
    value: V,
  ): ParamTypeSpec<Readonly<Record<string, InferParamTsType<V>>>, "map"> => ({
    paramType: { typeName: "map", genericTypes: [value.paramType] },
  }),
} as const;

/* -------------------------------------------------------------------------- */
/*  2. Typed CEL expression builder (`cel` + callable `cond`)                 */
/* -------------------------------------------------------------------------- */

const escapeCelString = (raw: string): string =>
  `"${raw.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n").replace(/\r/g, "\\r").replace(/\t/g, "\\t")}"`;

const celLit = (v: unknown): string => {
  if (v && typeof v === "object" && "toCel" in v && typeof (v as { toCel: unknown }).toCel === "function") {
    return (v as { toCel: () => string }).toCel();
  }
  if (typeof v === "string") return escapeCelString(v);
  if (typeof v === "boolean" || typeof v === "number") return String(v);
  if (v === null) return "null";
  if (Array.isArray(v)) return `[${v.map(celLit).join(", ")}]`;
  throw new ModelParseError({ message: `Unsupported CEL literal value: ${String(v)}` });
};

export interface CelExprBase<Kind extends string> {
  readonly _celKind: Kind;
  toCel(): string;
}

export interface CelBoolExpr extends CelExprBase<"bool"> {
  and(rhs: CelBoolExpr | boolean): CelBoolExpr;
  or(rhs: CelBoolExpr | boolean): CelBoolExpr;
  not(): CelBoolExpr;
  eq(rhs: CelBoolExpr | boolean): CelBoolExpr;
  neq(rhs: CelBoolExpr | boolean): CelBoolExpr;
  then<R extends CelExprBase<any>>(whenTrue: R, whenFalse: R): R;
}

export interface CelNumberExpr extends CelExprBase<"number"> {
  eq(rhs: CelNumberExpr | number): CelBoolExpr;
  neq(rhs: CelNumberExpr | number): CelBoolExpr;
  lt(rhs: CelNumberExpr | number): CelBoolExpr;
  lte(rhs: CelNumberExpr | number): CelBoolExpr;
  gt(rhs: CelNumberExpr | number): CelBoolExpr;
  gte(rhs: CelNumberExpr | number): CelBoolExpr;
  add(rhs: CelNumberExpr | number): CelNumberExpr;
  sub(rhs: CelNumberExpr | number): CelNumberExpr;
  mul(rhs: CelNumberExpr | number): CelNumberExpr;
  div(rhs: CelNumberExpr | number): CelNumberExpr;
  mod(rhs: CelNumberExpr | number): CelNumberExpr;
}

export interface CelStringExpr extends CelExprBase<"string"> {
  eq(rhs: CelStringExpr | string): CelBoolExpr;
  neq(rhs: CelStringExpr | string): CelBoolExpr;
  lt(rhs: CelStringExpr | string): CelBoolExpr;
  lte(rhs: CelStringExpr | string): CelBoolExpr;
  gt(rhs: CelStringExpr | string): CelBoolExpr;
  gte(rhs: CelStringExpr | string): CelBoolExpr;
  contains(substr: CelStringExpr | string): CelBoolExpr;
  startsWith(prefix: CelStringExpr | string): CelBoolExpr;
  endsWith(suffix: CelStringExpr | string): CelBoolExpr;
  matches(pattern: CelStringExpr | string): CelBoolExpr;
  size(): CelNumberExpr;
}

export interface CelDurationExpr extends CelExprBase<"duration"> {
  eq(rhs: CelDurationExpr | string): CelBoolExpr;
  neq(rhs: CelDurationExpr | string): CelBoolExpr;
  lt(rhs: CelDurationExpr | string): CelBoolExpr;
  lte(rhs: CelDurationExpr | string): CelBoolExpr;
  gt(rhs: CelDurationExpr | string): CelBoolExpr;
  gte(rhs: CelDurationExpr | string): CelBoolExpr;
  add(rhs: CelDurationExpr | string): CelDurationExpr;
  sub(rhs: CelDurationExpr | string): CelDurationExpr;
  getHours(): CelNumberExpr;
  getMinutes(): CelNumberExpr;
  getSeconds(): CelNumberExpr;
  getMilliseconds(): CelNumberExpr;
}

export interface CelTimestampExpr extends CelExprBase<"timestamp"> {
  eq(rhs: CelTimestampExpr | string): CelBoolExpr;
  neq(rhs: CelTimestampExpr | string): CelBoolExpr;
  lt(rhs: CelTimestampExpr | string): CelBoolExpr;
  lte(rhs: CelTimestampExpr | string): CelBoolExpr;
  gt(rhs: CelTimestampExpr | string): CelBoolExpr;
  gte(rhs: CelTimestampExpr | string): CelBoolExpr;
  add(duration: CelDurationExpr | string): CelTimestampExpr;
  sub(duration: CelDurationExpr | string): CelTimestampExpr;
  getFullYear(): CelNumberExpr;
  getMonth(): CelNumberExpr;
  getDate(): CelNumberExpr;
  getDayOfWeek(): CelNumberExpr;
  getHours(): CelNumberExpr;
  getMinutes(): CelNumberExpr;
  getSeconds(): CelNumberExpr;
  getMilliseconds(): CelNumberExpr;
}

export interface CelIpExpr extends CelExprBase<"ipaddress"> {
  eq(rhs: CelIpExpr | string): CelBoolExpr;
  neq(rhs: CelIpExpr | string): CelBoolExpr;
  inCidr(cidr: CelStringExpr | string): CelBoolExpr;
}

export interface CelListExpr<TElem extends CelExprBase<any>> extends CelExprBase<"list"> {
  size(): CelNumberExpr;
  includes(item: TElem | string | number | boolean): CelBoolExpr;
  exists(varName: string, predicate: (item: TElem) => CelBoolExpr): CelBoolExpr;
  all(varName: string, predicate: (item: TElem) => CelBoolExpr): CelBoolExpr;
  existsOne(varName: string, predicate: (item: TElem) => CelBoolExpr): CelBoolExpr;
  filter(varName: string, predicate: (item: TElem) => CelBoolExpr): CelListExpr<TElem>;
  at(index: CelNumberExpr | number): TElem;
}

export interface CelMapExpr<TVal extends CelExprBase<any>> extends CelExprBase<"map"> {
  size(): CelNumberExpr;
  has(key: CelStringExpr | string): CelBoolExpr;
  get(key: CelStringExpr | string): TVal;
}

export interface CelAnyExpr extends CelExprBase<"any"> {
  eq(rhs: unknown): CelBoolExpr;
  neq(rhs: unknown): CelBoolExpr;
}

const CEL_PARAM_TYPE = Symbol("warded.cel.paramType");

const rebindCelExpr = <R extends CelExprBase<any>>(template: R, nextCode: string): R => {
  switch (template._celKind) {
    case "bool":
      return makeBoolExpr(nextCode) as unknown as R;
    case "number":
      return makeNumberExpr(nextCode) as unknown as R;
    case "string":
      return makeStringExpr(nextCode) as unknown as R;
    case "duration":
      return makeDurationExpr(nextCode) as unknown as R;
    case "timestamp":
      return makeTimestampExpr(nextCode) as unknown as R;
    case "ipaddress":
      return makeIpExpr(nextCode) as unknown as R;
    case "list":
    case "map": {
      const paramType = (template as unknown as Record<symbol, ConditionParamType | undefined>)[
        CEL_PARAM_TYPE
      ] ?? { typeName: template._celKind };
      return makeExprForParamType(nextCode, paramType) as unknown as R;
    }
    default:
      return makeAnyExpr(nextCode) as unknown as R;
  }
};

const makeBoolExpr = (code: string): CelBoolExpr => ({
  _celKind: "bool",
  toCel: () => code,
  and: (rhs) => makeBoolExpr(`(${code} && ${celLit(rhs)})`),
  or: (rhs) => makeBoolExpr(`(${code} || ${celLit(rhs)})`),
  not: () => makeBoolExpr(`(!${code})`),
  eq: (rhs) => makeBoolExpr(`(${code} == ${celLit(rhs)})`),
  neq: (rhs) => makeBoolExpr(`(${code} != ${celLit(rhs)})`),
  then: <R extends CelExprBase<any>>(whenTrue: R, whenFalse: R): R =>
    rebindCelExpr(whenTrue, `(${code} ? ${whenTrue.toCel()} : ${whenFalse.toCel()})`),
});

const makeNumberExpr = (code: string): CelNumberExpr => ({
  _celKind: "number",
  toCel: () => code,
  eq: (rhs) => makeBoolExpr(`(${code} == ${celLit(rhs)})`),
  neq: (rhs) => makeBoolExpr(`(${code} != ${celLit(rhs)})`),
  lt: (rhs) => makeBoolExpr(`(${code} < ${celLit(rhs)})`),
  lte: (rhs) => makeBoolExpr(`(${code} <= ${celLit(rhs)})`),
  gt: (rhs) => makeBoolExpr(`(${code} > ${celLit(rhs)})`),
  gte: (rhs) => makeBoolExpr(`(${code} >= ${celLit(rhs)})`),
  add: (rhs) => makeNumberExpr(`(${code} + ${celLit(rhs)})`),
  sub: (rhs) => makeNumberExpr(`(${code} - ${celLit(rhs)})`),
  mul: (rhs) => makeNumberExpr(`(${code} * ${celLit(rhs)})`),
  div: (rhs) => makeNumberExpr(`(${code} / ${celLit(rhs)})`),
  mod: (rhs) => makeNumberExpr(`(${code} % ${celLit(rhs)})`),
});

const makeStringExpr = (code: string): CelStringExpr => ({
  _celKind: "string",
  toCel: () => code,
  eq: (rhs) => makeBoolExpr(`(${code} == ${celLit(rhs)})`),
  neq: (rhs) => makeBoolExpr(`(${code} != ${celLit(rhs)})`),
  lt: (rhs) => makeBoolExpr(`(${code} < ${celLit(rhs)})`),
  lte: (rhs) => makeBoolExpr(`(${code} <= ${celLit(rhs)})`),
  gt: (rhs) => makeBoolExpr(`(${code} > ${celLit(rhs)})`),
  gte: (rhs) => makeBoolExpr(`(${code} >= ${celLit(rhs)})`),
  contains: (substr) => makeBoolExpr(`${code}.contains(${celLit(substr)})`),
  startsWith: (prefix) => makeBoolExpr(`${code}.startsWith(${celLit(prefix)})`),
  endsWith: (suffix) => makeBoolExpr(`${code}.endsWith(${celLit(suffix)})`),
  matches: (pattern) => makeBoolExpr(`${code}.matches(${celLit(pattern)})`),
  size: () => makeNumberExpr(`${code}.size()`),
});

const durArg = (rhs: CelDurationExpr | string): string =>
  typeof rhs === "string" ? `duration(${escapeCelString(rhs)})` : rhs.toCel();

const tsArg = (rhs: CelTimestampExpr | string): string =>
  typeof rhs === "string" ? `timestamp(${escapeCelString(rhs)})` : rhs.toCel();

const ipArg = (rhs: CelIpExpr | string): string =>
  typeof rhs === "string" ? `ipaddress(${escapeCelString(rhs)})` : rhs.toCel();

const makeDurationExpr = (code: string): CelDurationExpr => ({
  _celKind: "duration",
  toCel: () => code,
  eq: (rhs) => makeBoolExpr(`(${code} == ${durArg(rhs)})`),
  neq: (rhs) => makeBoolExpr(`(${code} != ${durArg(rhs)})`),
  lt: (rhs) => makeBoolExpr(`(${code} < ${durArg(rhs)})`),
  lte: (rhs) => makeBoolExpr(`(${code} <= ${durArg(rhs)})`),
  gt: (rhs) => makeBoolExpr(`(${code} > ${durArg(rhs)})`),
  gte: (rhs) => makeBoolExpr(`(${code} >= ${durArg(rhs)})`),
  add: (rhs) => makeDurationExpr(`(${code} + ${durArg(rhs)})`),
  sub: (rhs) => makeDurationExpr(`(${code} - ${durArg(rhs)})`),
  getHours: () => makeNumberExpr(`${code}.getHours()`),
  getMinutes: () => makeNumberExpr(`${code}.getMinutes()`),
  getSeconds: () => makeNumberExpr(`${code}.getSeconds()`),
  getMilliseconds: () => makeNumberExpr(`${code}.getMilliseconds()`),
});

const makeTimestampExpr = (code: string): CelTimestampExpr => ({
  _celKind: "timestamp",
  toCel: () => code,
  eq: (rhs) => makeBoolExpr(`(${code} == ${tsArg(rhs)})`),
  neq: (rhs) => makeBoolExpr(`(${code} != ${tsArg(rhs)})`),
  lt: (rhs) => makeBoolExpr(`(${code} < ${tsArg(rhs)})`),
  lte: (rhs) => makeBoolExpr(`(${code} <= ${tsArg(rhs)})`),
  gt: (rhs) => makeBoolExpr(`(${code} > ${tsArg(rhs)})`),
  gte: (rhs) => makeBoolExpr(`(${code} >= ${tsArg(rhs)})`),
  add: (dur) => makeTimestampExpr(`(${code} + ${durArg(dur)})`),
  sub: (dur) => makeTimestampExpr(`(${code} - ${durArg(dur)})`),
  getFullYear: () => makeNumberExpr(`${code}.getFullYear()`),
  getMonth: () => makeNumberExpr(`${code}.getMonth()`),
  getDate: () => makeNumberExpr(`${code}.getDate()`),
  getDayOfWeek: () => makeNumberExpr(`${code}.getDayOfWeek()`),
  getHours: () => makeNumberExpr(`${code}.getHours()`),
  getMinutes: () => makeNumberExpr(`${code}.getMinutes()`),
  getSeconds: () => makeNumberExpr(`${code}.getSeconds()`),
  getMilliseconds: () => makeNumberExpr(`${code}.getMilliseconds()`),
});

const makeIpExpr = (code: string): CelIpExpr => ({
  _celKind: "ipaddress",
  toCel: () => code,
  eq: (rhs) => makeBoolExpr(`(${code} == ${ipArg(rhs)})`),
  neq: (rhs) => makeBoolExpr(`(${code} != ${ipArg(rhs)})`),
  inCidr: (cidr) => makeBoolExpr(`${code}.in_cidr(${celLit(cidr)})`),
});

const makeAnyExpr = (code: string): CelAnyExpr => ({
  _celKind: "any",
  toCel: () => code,
  eq: (rhs) => makeBoolExpr(`(${code} == ${celLit(rhs)})`),
  neq: (rhs) => makeBoolExpr(`(${code} != ${celLit(rhs)})`),
});

const makeExprForParamType = (code: string, paramType: ConditionParamType): CelExprBase<any> => {
  switch (paramType.typeName) {
    case "bool":
      return makeBoolExpr(code);
    case "int":
    case "uint":
    case "double":
      return makeNumberExpr(code);
    case "string":
      return makeStringExpr(code);
    case "timestamp":
      return makeTimestampExpr(code);
    case "duration":
      return makeDurationExpr(code);
    case "ipaddress":
      return makeIpExpr(code);
    case "list": {
      const elemType = paramType.genericTypes?.[0] ?? { typeName: "any" };
      const expr: CelListExpr<any> = {
        _celKind: "list",
        toCel: () => code,
        size: () => makeNumberExpr(`${code}.size()`),
        includes: (item) => makeBoolExpr(`(${celLit(item)} in ${code})`),
        exists: (varName, pred) =>
          makeBoolExpr(`${code}.exists(${varName}, ${pred(makeExprForParamType(varName, elemType)).toCel()})`),
        all: (varName, pred) =>
          makeBoolExpr(`${code}.all(${varName}, ${pred(makeExprForParamType(varName, elemType)).toCel()})`),
        existsOne: (varName, pred) =>
          makeBoolExpr(
            `${code}.exists_one(${varName}, ${pred(makeExprForParamType(varName, elemType)).toCel()})`,
          ),
        filter: (varName, pred) =>
          makeExprForParamType(
            `${code}.filter(${varName}, ${pred(makeExprForParamType(varName, elemType)).toCel()})`,
            paramType,
          ) as CelListExpr<any>,
        at: (index) => makeExprForParamType(`${code}[${celLit(index)}]`, elemType),
      };
      (expr as unknown as Record<symbol, ConditionParamType>)[CEL_PARAM_TYPE] = paramType;
      return expr;
    }
    case "map": {
      const valType = paramType.genericTypes?.[0] ?? { typeName: "any" };
      const expr: CelMapExpr<any> = {
        _celKind: "map",
        toCel: () => code,
        size: () => makeNumberExpr(`${code}.size()`),
        has: (key) => makeBoolExpr(`(${celLit(key)} in ${code})`),
        get: (key) => makeExprForParamType(`${code}[${celLit(key)}]`, valType),
      };
      (expr as unknown as Record<symbol, ConditionParamType>)[CEL_PARAM_TYPE] = paramType;
      return expr;
    }
    default:
      return makeAnyExpr(code);
  }
};

type CelExprForParam<P> = P extends ParamTypeSpec<infer Ts, infer Kind>
  ? Kind extends "bool"
    ? CelBoolExpr
    : Kind extends "int" | "uint" | "double"
      ? CelNumberExpr
      : Kind extends "string"
        ? CelStringExpr
        : Kind extends "timestamp"
          ? CelTimestampExpr
          : Kind extends "duration"
            ? CelDurationExpr
            : Kind extends "ipaddress"
              ? CelIpExpr
              : Kind extends "list"
                ? Ts extends readonly (infer El)[]
                  ? CelListExpr<CelExprForTs<El>>
                  : CelListExpr<CelAnyExpr>
                : Kind extends "map"
                  ? Ts extends Readonly<Record<string, infer V>>
                    ? CelMapExpr<CelExprForTs<V>>
                    : CelMapExpr<CelAnyExpr>
                  : CelAnyExpr
  : CelAnyExpr;

type CelExprForTs<Ts> = [Ts] extends [boolean]
  ? CelBoolExpr
  : [Ts] extends [number]
    ? CelNumberExpr
    : [Ts] extends [string]
      ? CelStringExpr
      : [Ts] extends [readonly (infer El)[]]
        ? CelListExpr<CelExprForTs<El>>
        : [Ts] extends [Readonly<Record<string, infer V>>]
          ? CelMapExpr<CelExprForTs<V>>
          : CelAnyExpr;

export type CelParamProxy<P extends Readonly<Record<string, ParamTypeSpec<any, any>>>> = {
  readonly [K in keyof P]: CelExprForParam<P[K]>;
};

export const cel = {
  timestamp: (iso: string): CelTimestampExpr => makeTimestampExpr(`timestamp(${escapeCelString(iso)})`),
  duration: (dur: string): CelDurationExpr => makeDurationExpr(`duration(${escapeCelString(dur)})`),
  ip: (addr: string): CelIpExpr => makeIpExpr(`ipaddress(${escapeCelString(addr)})`),
  not: (expr: CelBoolExpr): CelBoolExpr => expr.not(),
  and: (first: CelBoolExpr, ...rest: readonly CelBoolExpr[]): CelBoolExpr =>
    rest.reduce((acc, next) => acc.and(next), first),
  or: (first: CelBoolExpr, ...rest: readonly CelBoolExpr[]): CelBoolExpr =>
    rest.reduce((acc, next) => acc.or(next), first),
  raw: (expression: string): CelBoolExpr => makeBoolExpr(expression),
} as const;

export interface ConditionBinding<
  TName extends string = string,
  TParams extends Readonly<Record<string, unknown>> = Readonly<Record<string, unknown>>,
> {
  readonly name: TName;
  readonly context?: Partial<TParams>;
}

export interface ConditionBuilder<
  TName extends string = string,
  TParams extends Readonly<Record<string, ParamTypeSpec<any, any>>> = Readonly<
    Record<string, ParamTypeSpec<any, any>>
  >,
> {
  (context?: Partial<InferParamRecord<TParams>>): ConditionBinding<TName, InferParamRecord<TParams>>;
  readonly kind: "warded_condition";
  readonly name: TName;
  readonly def: ConditionDef;
  readonly _params?: InferParamRecord<TParams>;
}

/**
 * Define a typed, callable OpenFGA 1.1 CEL condition.
 * Call the returned handle (`activeGrant({ expires_at: "..." })`) to attach typed context to a grant.
 */
export function cond<
  const TName extends string,
  const TParams extends Readonly<Record<string, ParamTypeSpec<any, any>>>,
>(
  name: TName,
  config: {
    readonly params: TParams;
    readonly expr: string | ((params: CelParamProxy<TParams>) => CelBoolExpr);
  },
): ConditionBuilder<TName, TParams> {
  if (!name || !/^[a-zA-Z_][a-zA-Z0-9_-]*$/.test(name)) {
    throw new ModelValidationError({
      issues: [`Invalid condition name '${name}'`],
      message: `Invalid condition name '${name}'`,
    });
  }

  const parameters: Record<string, ConditionParamType> = {};
  const proxy: Record<string, CelExprBase<any>> = {};
  for (const [paramName, spec] of Object.entries(config.params)) {
    parameters[paramName] = spec.paramType;
    proxy[paramName] = makeExprForParamType(paramName, spec.paramType);
  }

  const expression =
    typeof config.expr === "function"
      ? config.expr(proxy as CelParamProxy<TParams>).toCel()
      : config.expr.trim();

  try {
    validateCelExpression(expression, parameters);
  } catch (err) {
    throw new ModelParseError({
      message: `Invalid CEL expression in condition '${name}': ${err instanceof Error ? err.message : String(err)}`,
    });
  }

  const def: ConditionDef = { name, parameters, expression };
  const bind = ((
    context?: Partial<InferParamRecord<TParams>>,
  ): ConditionBinding<TName, InferParamRecord<TParams>> =>
    context !== undefined ? { name, context } : { name }) as ConditionBuilder<TName, TParams>;

  Object.defineProperties(bind, {
    kind: { value: "warded_condition", enumerable: true },
    name: { value: name, enumerable: true },
    def: { value: def, enumerable: true },
  });

  return bind;
}

/* -------------------------------------------------------------------------- */
/*  3. First-class Entity handles (`entity()`) and relation builder (`r`)     */
/* -------------------------------------------------------------------------- */

export interface ConditionalDirectTarget<
  TTarget extends string = string,
  TCond extends ConditionBuilder<any, any> = ConditionBuilder<any, any>,
> {
  readonly kind: "warded_conditional_target";
  readonly target: TTarget;
  readonly condition: TCond;
}

export interface EntityWildcardHandle<TName extends string = string> {
  readonly kind: "wildcard";
  readonly typeName: TName;
  readonly when: <const TCond extends ConditionBuilder<any, any>>(
    condition: TCond,
  ) => ConditionalDirectTarget<`${TName}:*`, TCond>;
}

export interface EntityRelationHandle<
  TName extends string = string,
  TRel extends string = string,
> {
  readonly kind: "warded_relation_handle";
  readonly typeName: TName;
  readonly relation: TRel;
  /** Attach a CEL condition when using this userset as a direct restriction (`team.member.when(c)`). */
  readonly when: <const TCond extends ConditionBuilder<any, any>>(
    condition: TCond,
  ) => ConditionalDirectTarget<`${TName}#${TRel}`, TCond>;
  /** Inherit this relation through a tupleset relation (`organization.member.from("org")`). */
  readonly from: <const TTupleset extends string>(
    tupleset: TTupleset,
  ) => RelationBuilder<never, never, TtuRefSpec<TTupleset, TRel>, never, never>;
}

export interface ObjectRelationTarget<
  TName extends string = string,
  TRel extends string = string,
> {
  readonly kind: "userset";
  readonly object: { readonly typeName: TName; readonly id: string };
  readonly relation: TRel;
}

type DirectRestrictionToUserInput<TSpec> = TSpec extends DirectRestrictionSpec<infer Target, infer Cond>
  ? [Cond] extends [undefined]
    ? TypedUserForTarget<Target>
    : never
  : never;

type CondRestrictionToGrantArgs<TSpec> = TSpec extends DirectRestrictionSpec<infer Target, infer Cond>
  ? Cond extends ConditionBuilder<infer CName, infer CParams>
    ? readonly [
        user: TypedUserForTarget<Target>,
        condition: ConditionBinding<CName, InferParamRecord<CParams>>,
      ]
    : never
  : never;

type UnconditionalGrantArgs<TSpec> = [DirectRestrictionToUserInput<TSpec>] extends [never]
  ? never
  : readonly [user: DirectRestrictionToUserInput<TSpec>];

type GrantArgsForRestrictions<TRestrictions> =
  | UnconditionalGrantArgs<TRestrictions>
  | CondRestrictionToGrantArgs<TRestrictions>;

export type TypedGrantTuple<
  TName extends string,
  TRel extends string,
  TRestrictions,
> = RestrictionToTuple<TName, TRel, TRestrictions>;

export interface ObjectRelationInstance<
  TName extends string = string,
  TRel extends string = string,
  TRestrictions extends DirectRestrictionSpec<any, any> = any,
> extends ObjectRelationTarget<TName, TRel> {
  /**
   * Build a compile-time checked tuple granting this relation to an allowed user, wildcard, or userset.
   * Example: `document(docId).viewer.grant(team(teamId).member)`
   */
  readonly grant: (
    ...args: GrantArgsForRestrictions<TRestrictions>
  ) => TypedGrantTuple<TName, TRel, TRestrictions>;
}

export type EntityInstance<
  TName extends string,
  TRels extends Record<string, RelationBuilder<any, any, any, any, any>>,
> = {
  readonly kind: "direct";
  readonly typeName: TName;
  readonly id: string;
  readonly ref: { readonly typeName: TName; readonly id: string };
} & {
  readonly [R in keyof TRels & string]: TRels[R] extends RelationBuilder<
    any,
    any,
    any,
    infer TRestrictions,
    any
  >
    ? ObjectRelationInstance<TName, R, TRestrictions>
    : never;
};

export interface EntitySelfHandle<TName extends string = string> {
  readonly kind: "warded_entity";
  readonly typeName: TName;
  readonly wildcard: EntityWildcardHandle<TName>;
  readonly when: <const TCond extends ConditionBuilder<any, any>>(
    condition: TCond,
  ) => ConditionalDirectTarget<TName, TCond>;
  readonly rel: <const TRel extends string>(relation: TRel) => EntityRelationHandle<TName, TRel>;
}

export type EntityHandle<
  TName extends string = string,
  TRels extends Record<string, RelationBuilder<any, any, any, any, any>> = Record<
    string,
    RelationBuilder<any, any, any, any, any>
  >,
> = {
  /** Construct a typed entity instance ref (`document(docId)`). */
  (id: string): EntityInstance<TName, TRels>;
  readonly kind: "warded_entity";
  readonly typeName: TName;
  readonly relations: TRels;
  /** Wildcard handle (`user.wildcard` -> `user:*`). */
  readonly wildcard: EntityWildcardHandle<TName>;
  /** Attach a CEL condition when using this entity as a direct restriction (`user.when(activeGrant)`). */
  readonly when: <const TCond extends ConditionBuilder<any, any>>(
    condition: TCond,
  ) => ConditionalDirectTarget<TName, TCond>;
} & {
  readonly [R in keyof TRels & string]: EntityRelationHandle<TName, R>;
};

export interface AnyEntityHandle {
  readonly kind: "warded_entity";
  readonly typeName: string;
  readonly relations: Record<string, RelationBuilder<any, any, any, any, any>>;
}

export type DirectTargetInput =
  | string
  | ConditionalDirectTarget<any, any>
  | AnyEntityHandle
  | EntitySelfHandle<any>
  | EntityWildcardHandle<any>
  | EntityRelationHandle<any, any>;

export interface DirectRestrictionSpec<
  TTarget extends string = string,
  TCond extends ConditionBuilder<any, any> | undefined = ConditionBuilder<any, any> | undefined,
> {
  readonly target: TTarget;
  readonly cond: TCond;
}

type ExtractTargetString<Item> = Item extends ConditionalDirectTarget<infer S, any>
  ? S
  : Item extends EntityWildcardHandle<infer T>
    ? `${T}:*`
    : Item extends EntityRelationHandle<infer T, infer R>
      ? `${T}#${R}`
      : Item extends { readonly kind: "warded_entity"; readonly typeName: infer T extends string }
        ? T
        : Item extends string
          ? Item
          : never;

type ExtractRestrictionSpec<Item> = Item extends ConditionalDirectTarget<infer S, infer C>
  ? DirectRestrictionSpec<S, C>
  : DirectRestrictionSpec<ExtractTargetString<Item>, undefined>;

type ExtractConditionFromTarget<Item> = Item extends ConditionalDirectTarget<any, infer C> ? C : never;

export interface TtuRefSpec<
  TTupleset extends string = string,
  TComputed extends string = string,
> {
  readonly tupleset: TTupleset;
  readonly computed: TComputed;
}

export type RelationOperand<
  TDirectTargets extends string = string,
  TComputed extends string = string,
  TTtu extends TtuRefSpec<any, any> = TtuRefSpec<any, any>,
  TRestrictions extends DirectRestrictionSpec<any, any> = DirectRestrictionSpec<any, any>,
  TConds extends ConditionBuilder<any, any> = ConditionBuilder<any, any>,
> =
  | string
  | RelationBuilder<TDirectTargets, TComputed, TTtu, TRestrictions, TConds>;

type OperandDirect<Op> = Op extends RelationBuilder<infer D, any, any, any, any> ? D : never;
type OperandComputed<Op> = Op extends string
  ? Op
  : Op extends RelationBuilder<any, infer C, any, any, any>
    ? C
    : never;
type OperandTtu<Op> = Op extends RelationBuilder<any, any, infer T, any, any> ? T : never;
type OperandRestrictions<Op> = Op extends RelationBuilder<any, any, any, infer R, any> ? R : never;
type OperandConds<Op> = Op extends RelationBuilder<any, any, any, any, infer C> ? C : never;

export interface RelationBuilder<
  TDirectTargets extends string = never,
  TComputed extends string = never,
  TTtu extends TtuRefSpec<any, any> = never,
  TRestrictions extends DirectRestrictionSpec<any, any> = never,
  TConds extends ConditionBuilder<any, any> = never,
> {
  readonly kind: "warded_relation_builder";
  readonly rewrite: UsersetExpr;
  readonly directRestrictions: readonly DirectRestriction[];
  readonly conditions: readonly ConditionBuilder<any, any>[];
  readonly _phantom?: {
    readonly directTargets: TDirectTargets;
    readonly computed: TComputed;
    readonly ttu: TTtu;
    readonly restrictions: TRestrictions;
    readonly conds: TConds;
  };
  or<const Rhs extends RelationOperand<any, any, any, any, any>>(
    rhs: Rhs,
  ): RelationBuilder<
    TDirectTargets | OperandDirect<Rhs>,
    TComputed | OperandComputed<Rhs>,
    TTtu | OperandTtu<Rhs>,
    TRestrictions | OperandRestrictions<Rhs>,
    TConds | OperandConds<Rhs>
  >;
  and<const Rhs extends RelationOperand<any, any, any, any, any>>(
    rhs: Rhs,
  ): RelationBuilder<
    TDirectTargets | OperandDirect<Rhs>,
    TComputed | OperandComputed<Rhs>,
    TTtu | OperandTtu<Rhs>,
    TRestrictions | OperandRestrictions<Rhs>,
    TConds | OperandConds<Rhs>
  >;
  butNot<const Sub extends RelationOperand<any, any, any, any, any>>(
    subtract: Sub,
  ): RelationBuilder<
    TDirectTargets | OperandDirect<Sub>,
    TComputed | OperandComputed<Sub>,
    TTtu | OperandTtu<Sub>,
    TRestrictions | OperandRestrictions<Sub>,
    TConds | OperandConds<Sub>
  >;
}

const parseDirectTargetString = (raw: string, conditionName?: string): DirectRestriction => {
  const trimmed = raw.trim();
  if (trimmed.endsWith(":*")) {
    const typeName = trimmed.slice(0, -2);
    if (!typeName || typeName.includes(":") || typeName.includes("#")) {
      throw new ModelParseError({ message: `Invalid wildcard target '${raw}'` });
    }
    return conditionName !== undefined
      ? { kind: "wildcard", typeName, conditionName }
      : { kind: "wildcard", typeName };
  }
  const hashIdx = trimmed.indexOf("#");
  if (hashIdx !== -1) {
    const typeName = trimmed.slice(0, hashIdx);
    const relation = trimmed.slice(hashIdx + 1);
    if (!typeName || !relation || relation.includes("#") || typeName.includes(":")) {
      throw new ModelParseError({ message: `Invalid userset target '${raw}'` });
    }
    return conditionName !== undefined
      ? { kind: "userset", typeName, relation, conditionName }
      : { kind: "userset", typeName, relation };
  }
  if (!trimmed || trimmed.includes(":")) {
    throw new ModelParseError({ message: `Invalid direct type target '${raw}'` });
  }
  return conditionName !== undefined
    ? { kind: "direct", typeName: trimmed, conditionName }
    : { kind: "direct", typeName: trimmed };
};

const restrictionDedupKey = (dr: DirectRestriction): string => {
  const condPart = dr.conditionName ?? "";
  if (dr.kind === "direct") return `d:${dr.typeName}\0${condPart}`;
  if (dr.kind === "wildcard") return `w:${dr.typeName}\0${condPart}`;
  return `u:${dr.typeName}#${dr.relation}\0${condPart}`;
};

const mergeRestrictions = (
  a: readonly DirectRestriction[],
  b: readonly DirectRestriction[],
): readonly DirectRestriction[] => {
  if (a.length === 0) return b;
  if (b.length === 0) return a;
  const seen = new Set(a.map(restrictionDedupKey));
  const out = [...a];
  for (const item of b) {
    const key = restrictionDedupKey(item);
    if (!seen.has(key)) {
      seen.add(key);
      out.push(item);
    }
  }
  return out;
};

const mergeConditionBuilders = (
  a: readonly ConditionBuilder<any, any>[],
  b: readonly ConditionBuilder<any, any>[],
): readonly ConditionBuilder<any, any>[] => {
  if (a.length === 0) return b;
  if (b.length === 0) return a;
  const out = [...a];
  for (const item of b) {
    if (!out.includes(item)) out.push(item);
  }
  return out;
};

const normalizeOperand = (
  op: RelationOperand<any, any, any, any, any>,
): RelationBuilder<any, any, any, any, any> =>
  typeof op === "string"
    ? makeRelationBuilder({ kind: "computed", relation: op }, [], [])
    : op;

function makeRelationBuilder<
  TDirectTargets extends string = never,
  TComputed extends string = never,
  TTtu extends TtuRefSpec<any, any> = never,
  TRestrictions extends DirectRestrictionSpec<any, any> = never,
  TConds extends ConditionBuilder<any, any> = never,
>(
  rewrite: UsersetExpr,
  directRestrictions: readonly DirectRestriction[],
  conditions: readonly ConditionBuilder<any, any>[],
): RelationBuilder<TDirectTargets, TComputed, TTtu, TRestrictions, TConds> {
  return {
    kind: "warded_relation_builder",
    rewrite,
    directRestrictions,
    conditions,
    or: (rhs) => {
      const right = normalizeOperand(rhs);
      return makeRelationBuilder(
        { kind: "union", lhs: rewrite, rhs: right.rewrite },
        mergeRestrictions(directRestrictions, right.directRestrictions),
        mergeConditionBuilders(conditions, right.conditions),
      );
    },
    and: (rhs) => {
      const right = normalizeOperand(rhs);
      return makeRelationBuilder(
        { kind: "intersection", lhs: rewrite, rhs: right.rewrite },
        mergeRestrictions(directRestrictions, right.directRestrictions),
        mergeConditionBuilders(conditions, right.conditions),
      );
    },
    butNot: (sub) => {
      const right = normalizeOperand(sub);
      return makeRelationBuilder(
        { kind: "exclusion", base: rewrite, subtract: right.rewrite },
        mergeRestrictions(directRestrictions, right.directRestrictions),
        mergeConditionBuilders(conditions, right.conditions),
      );
    },
  };
}

const makeRelationHandle = <TName extends string, TRel extends string>(
  typeName: TName,
  relation: TRel,
): EntityRelationHandle<TName, TRel> => ({
  kind: "warded_relation_handle",
  typeName,
  relation,
  when: (condition) => ({
    kind: "warded_conditional_target",
    target: `${typeName}#${relation}`,
    condition,
  }),
  from: (tupleset) =>
    makeRelationBuilder({ kind: "ttu", tupleset, computedUserset: relation }, [], []),
});

const makeWildcardHandle = <TName extends string>(
  typeName: TName,
): EntityWildcardHandle<TName> => ({
  kind: "wildcard",
  typeName,
  when: (condition) => ({
    kind: "warded_conditional_target",
    target: `${typeName}:*`,
    condition,
  }),
});

export type ReservedEntityRelationName =
  | "length"
  | "name"
  | "prototype"
  | "arguments"
  | "caller"
  | "call"
  | "apply"
  | "bind"
  | "toString"
  | "valueOf"
  | "kind"
  | "typeName"
  | "id"
  | "ref"
  | "relations"
  | "wildcard"
  | "when"
  | "rel"
  | "__proto__"
  | "constructor";

const RESERVED_ENTITY_RELATION_NAMES = new Set<string>([
  "length",
  "name",
  "prototype",
  "arguments",
  "caller",
  "call",
  "apply",
  "bind",
  "toString",
  "valueOf",
  "kind",
  "typeName",
  "id",
  "ref",
  "relations",
  "wildcard",
  "when",
  "rel",
  "__proto__",
  "constructor",
]);

type RejectReservedRelationKeys<TRels> = {
  [K in keyof TRels]: K extends ReservedEntityRelationName ? never : TRels[K];
};

/**
 * Define a first-class, callable Warded entity (similar to a Drizzle table definition).
 *
 * - Pass `user` or `team.member` directly to `r.direct(...)`, `organization.member.from("org")`,
 *   and `listObjects` / `listUsers` with zero raw strings.
 * - Call `document(docId)` to get a typed ref with `.viewer.grant(...)` and `document(docId).viewer`
 *   targets for `check`, `allowed`, `write`, `expand`, `listUsers`, and Better Auth guards.
 */
export function entity<const TName extends string>(name: TName): EntityHandle<TName, {}>;
export function entity<
  const TName extends string,
  const TRels extends Record<string, RelationBuilder<any, any, any, any, any>> &
    RejectReservedRelationKeys<TRels>,
>(
  name: TName,
  relations: TRels | ((self: EntitySelfHandle<TName>) => TRels),
): EntityHandle<TName, TRels>;
export function entity(
  name: string,
  relationsOrFn?:
    | Record<string, RelationBuilder<any, any, any, any, any>>
    | ((self: EntitySelfHandle<any>) => Record<string, RelationBuilder<any, any, any, any, any>>),
): EntityHandle<any, any> {
  if (!isValidRefSegment(name) || /[\s*]/.test(name)) {
    throw new ModelValidationError({
      issues: [`Invalid entity name '${name}'`],
      message: `Invalid entity name '${name}'`,
    });
  }

  const wildcard = makeWildcardHandle(name);
  const when = <const TCond extends ConditionBuilder<any, any>>(
    condition: TCond,
  ): ConditionalDirectTarget<string, TCond> => ({
    kind: "warded_conditional_target",
    target: name,
    condition,
  });

  const selfHandle: EntitySelfHandle<string> = {
    kind: "warded_entity",
    typeName: name,
    wildcard,
    when,
    rel: (relation) => makeRelationHandle(name, relation),
  };

  const rels: Record<string, RelationBuilder<any, any, any, any, any>> =
    typeof relationsOrFn === "function" ? relationsOrFn(selfHandle) : (relationsOrFn ?? {});
  const relNames = Object.keys(rels);

  for (const relName of relNames) {
    if (!isValidRefSegment(relName) || /[\s*]/.test(relName)) {
      throw new ModelValidationError({
        issues: [`Invalid relation name '${relName}' on entity '${name}'`],
        message: `Invalid relation name '${relName}' on entity '${name}'`,
      });
    }
    if (RESERVED_ENTITY_RELATION_NAMES.has(relName)) {
      throw new ModelValidationError({
        issues: [
          `Relation name '${relName}' on entity '${name}' collides with a reserved entity property`,
        ],
        message: `Relation name '${relName}' on entity '${name}' collides with a reserved entity property`,
      });
    }
  }

  const fn = (id: string): EntityInstance<any, any> => {
    if (!isValidObjectId(id)) {
      throw new ModelParseError({
        message: `Invalid entity id '${String(id)}' for '${name}'`,
      });
    }
    const objRef: ObjectRef = { typeName: name, id };
    const inst: Record<string, unknown> = {
      kind: "direct",
      typeName: name,
      id,
      ref: objRef,
    };
    for (let i = 0; i < relNames.length; i++) {
      const relName = relNames[i]!;
      inst[relName] = {
        kind: "userset",
        object: objRef,
        relation: relName,
        grant: (userInput: string | UserRef, condition?: TupleCondition): Tuple => {
          const normalized = normalizeUserRef(userInput);
          if (!normalized) {
            throw new ModelParseError({
              message: `Invalid user reference '${String(userInput)}' in ${name}("${id}").${relName}.grant(...)`,
            });
          }
          return condition !== undefined
            ? { object: objRef, relation: relName, user: normalized, condition }
            : { object: objRef, relation: relName, user: normalized };
        },
      };
    }
    return inst as EntityInstance<any, any>;
  };

  Object.defineProperties(fn, {
    kind: { value: "warded_entity", enumerable: true },
    typeName: { value: name, enumerable: true },
    relations: { value: rels, enumerable: true },
    wildcard: { value: wildcard, enumerable: true },
    when: { value: when, enumerable: true },
  });

  for (const relName of relNames) {
    Object.defineProperty(fn, relName, {
      value: makeRelationHandle(name, relName),
      enumerable: true,
    });
  }

  return fn as unknown as EntityHandle<any, any>;
}

function relHelper<const TRel extends string>(
  relation: TRel,
): RelationBuilder<never, TRel, never, never, never>;
function relHelper<const TComputed extends string, const TFrom extends string>(
  computedUserset: TComputed,
  options: { readonly from: TFrom },
): RelationBuilder<never, never, TtuRefSpec<TFrom, TComputed>, never, never>;
function relHelper(
  relation: string,
  options?: { readonly from: string },
): RelationBuilder<any, any, any, any, any> {
  if (options !== undefined) {
    return makeRelationBuilder(
      { kind: "ttu", tupleset: options.from, computedUserset: relation },
      [],
      [],
    );
  }
  return makeRelationBuilder({ kind: "computed", relation }, [], []);
}

const resolveTargetString = (item: DirectTargetInput): { target: string; cond?: ConditionBuilder<any, any> } => {
  if (typeof item === "string") return { target: item };
  if (item.kind === "warded_conditional_target") {
    return { target: item.target, cond: item.condition };
  }
  if (item.kind === "wildcard") return { target: `${item.typeName}:*` };
  if (item.kind === "warded_relation_handle") return { target: `${item.typeName}#${item.relation}` };
  return { target: item.typeName };
};

export const r = {
  /** Attach a typed CEL condition to a direct, wildcard, or userset target. */
  when: <const TTarget extends DirectTargetInput, const TCond extends ConditionBuilder<any, any>>(
    target: TTarget,
    condition: TCond,
  ): ConditionalDirectTarget<ExtractTargetString<TTarget>, TCond> => {
    const resolved = resolveTargetString(target);
    return {
      kind: "warded_conditional_target",
      target: resolved.target as ExtractTargetString<TTarget>,
      condition,
    };
  },

  /** Direct assignment `[type, type:*, group#member, type with condition]`. Accepts entity handles or strings. */
  direct: <const TItems extends readonly [DirectTargetInput, ...DirectTargetInput[]]>(
    ...items: TItems
  ): RelationBuilder<
    ExtractTargetString<TItems[number]>,
    never,
    never,
    ExtractRestrictionSpec<TItems[number]>,
    ExtractConditionFromTarget<TItems[number]>
  > => {
    const restrictions: DirectRestriction[] = [];
    const conditions: ConditionBuilder<any, any>[] = [];
    for (const item of items) {
      const resolved = resolveTargetString(item);
      if (resolved.cond) {
        restrictions.push(parseDirectTargetString(resolved.target, resolved.cond.name));
        if (!conditions.includes(resolved.cond)) conditions.push(resolved.cond);
      } else {
        restrictions.push(parseDirectTargetString(resolved.target));
      }
    }
    return makeRelationBuilder({ kind: "this" }, restrictions, conditions);
  },

  /**
   * Reference another relation on the same type (`r.rel("owner")`) or inherit a relation
   * from a tupleset (`r.rel("member", { from: "org" })` or `organization.member.from("org")`).
   */
  rel: relHelper,

  /** Multi-way union (`a or b or ...`). */
  or: <
    const TItems extends readonly [
      RelationOperand<any, any, any, any, any>,
      RelationOperand<any, any, any, any, any>,
      ...RelationOperand<any, any, any, any, any>[],
    ],
  >(
    ...items: TItems
  ): RelationBuilder<
    OperandDirect<TItems[number]>,
    OperandComputed<TItems[number]>,
    OperandTtu<TItems[number]>,
    OperandRestrictions<TItems[number]>,
    OperandConds<TItems[number]>
  > => {
    let acc = normalizeOperand(items[0]);
    for (let i = 1; i < items.length; i++) {
      acc = acc.or(items[i]!);
    }
    return acc as any;
  },

  /** Multi-way intersection (`a and b and ...`). */
  and: <
    const TItems extends readonly [
      RelationOperand<any, any, any, any, any>,
      RelationOperand<any, any, any, any, any>,
      ...RelationOperand<any, any, any, any, any>[],
    ],
  >(
    ...items: TItems
  ): RelationBuilder<
    OperandDirect<TItems[number]>,
    OperandComputed<TItems[number]>,
    OperandTtu<TItems[number]>,
    OperandRestrictions<TItems[number]>,
    OperandConds<TItems[number]>
  > => {
    let acc = normalizeOperand(items[0]);
    for (let i = 1; i < items.length; i++) {
      acc = acc.and(items[i]!);
    }
    return acc as any;
  },

  /** Exclusion (`base but not subtract`). */
  butNot: <
    const TBase extends RelationOperand<any, any, any, any, any>,
    const TSub extends RelationOperand<any, any, any, any, any>,
  >(
    base: TBase,
    subtract: TSub,
  ): RelationBuilder<
    OperandDirect<TBase | TSub>,
    OperandComputed<TBase | TSub>,
    OperandTtu<TBase | TSub>,
    OperandRestrictions<TBase | TSub>,
    OperandConds<TBase | TSub>
  > => normalizeOperand(base).butNot(subtract) as any,
} as const;

/* -------------------------------------------------------------------------- */
/*  4. `defineModel`, `extendModel`, `reduceModel`, and `diffModels`          */
/* -------------------------------------------------------------------------- */

export type RelationMap = Record<string, RelationBuilder<any, any, any, any, any>>;

export type ModelDefinition = Record<string, RelationMap>;

export type ModelInputEntry = RelationMap | AnyEntityHandle;

export type ModelInput = Record<string, ModelInputEntry>;

type NormalizeModelEntry<E> = E extends {
  readonly kind: "warded_entity";
  readonly relations: infer TRels extends RelationMap;
}
  ? TRels
  : E extends RelationMap
    ? E
    : never;

export type NormalizeModelInput<TInput extends ModelInput> = {
  readonly [K in keyof TInput & string]: NormalizeModelEntry<TInput[K]>;
};

type TypeNamesOfDef<TDef extends ModelDefinition> = keyof TDef & string;
type RelNamesOfDef<TDef extends ModelDefinition, TType extends keyof TDef> = keyof TDef[TType] &
  string;

type AllRelNamesOfDef<TDef extends ModelDefinition> = {
  [T in TypeNamesOfDef<TDef>]: RelNamesOfDef<TDef, T>;
}[TypeNamesOfDef<TDef>];

type AllUsersetStringsOfDef<TDef extends ModelDefinition> = {
  [T in TypeNamesOfDef<TDef>]: `${T}#${RelNamesOfDef<TDef, T>}`;
}[TypeNamesOfDef<TDef>];

type ValidDirectTargetOfDef<TDef extends ModelDefinition> =
  | TypeNamesOfDef<TDef>
  | `${TypeNamesOfDef<TDef>}:*`
  | AllUsersetStringsOfDef<TDef>;

type ValidateRelationInDef<
  TDef extends ModelDefinition,
  TCurType extends TypeNamesOfDef<TDef>,
  TRel,
> = TRel extends RelationBuilder<infer TDirect, infer TComp, infer TTtu, any, any>
  ? [Exclude<TDirect, ValidDirectTargetOfDef<TDef>>] extends [never]
    ? [Exclude<TComp, RelNamesOfDef<TDef, TCurType>>] extends [never]
      ? [
          Exclude<
            TTtu extends TtuRefSpec<infer TS, any> ? TS : never,
            RelNamesOfDef<TDef, TCurType>
          >,
        ] extends [never]
        ? [
            Exclude<
              TTtu extends TtuRefSpec<any, infer CR> ? CR : never,
              AllRelNamesOfDef<TDef>
            >,
          ] extends [never]
          ? TRel
          : {
              readonly __wardedError: "Unknown computed relation in TTU";
              readonly invalidComputedRelation: Exclude<
                TTtu extends TtuRefSpec<any, infer CR> ? CR : never,
                AllRelNamesOfDef<TDef>
              >;
            }
        : {
            readonly __wardedError: "Unknown tupleset relation in TTU";
            readonly invalidTupleset: Exclude<
              TTtu extends TtuRefSpec<infer TS, any> ? TS : never,
              RelNamesOfDef<TDef, TCurType>
            >;
          }
      : {
          readonly __wardedError: "Unknown relation on this type";
          readonly invalidRelation: Exclude<TComp, RelNamesOfDef<TDef, TCurType>>;
        }
    : {
        readonly __wardedError: "Unknown direct restriction target";
        readonly invalidTarget: Exclude<TDirect, ValidDirectTargetOfDef<TDef>>;
      }
  : never;

type ValidateEntryInDef<
  TDef extends ModelDefinition,
  TCurType extends TypeNamesOfDef<TDef>,
  TEntry,
> = TEntry extends {
  readonly kind: "warded_entity";
  readonly typeName: infer EName extends string;
  readonly relations: infer TRels extends RelationMap;
}
  ? EName extends TCurType
    ? {
        readonly [R in keyof TRels]: ValidateRelationInDef<TDef, TCurType, TRels[R]>;
      } extends TRels
      ? TEntry
      : {
          readonly __wardedError: "Invalid relation inside entity";
          readonly details: {
            readonly [R in keyof TRels]: ValidateRelationInDef<TDef, TCurType, TRels[R]>;
          };
        }
    : {
        readonly __wardedError: "Entity key does not match entity typeName";
        readonly key: TCurType;
        readonly entityTypeName: EName;
      }
  : TEntry extends RelationMap
    ? {
        readonly [R in keyof TEntry]: ValidateRelationInDef<TDef, TCurType, TEntry[R]>;
      }
    : never;

type ValidateModelInput<TInput extends ModelInput> = {
  readonly [T in keyof TInput & string]: ValidateEntryInDef<
    NormalizeModelInput<TInput>,
    T,
    TInput[T]
  >;
};

declare const ModelSchemaBrand: unique symbol;

/**
 * Plain `AuthModel` carrying phantom compile-time schema metadata for `createWarded` and `Warded.forModel`.
 * Serializable directly to JSON, Postgres JSONB, OpenFGA DSL (`formatDsl`), and OpenFGA JSON (`toOpenFgaJson`).
 */
export interface TypedAuthModel<
  TDef extends ModelDefinition = ModelDefinition,
  TExtraConds extends readonly ConditionBuilder<any, any>[] = readonly [],
> extends AuthModel {
  readonly [ModelSchemaBrand]?: {
    readonly def: TDef;
    readonly extraConds: TExtraConds;
  };
}

export interface DefineModelOptions<
  TExtraConds extends readonly ConditionBuilder<any, any>[] = readonly [],
> {
  /** Extra standalone conditions to register in addition to those referenced via `.when(...)`. */
  readonly conditions?: TExtraConds;
}

const isEntityHandle = (v: unknown): v is AnyEntityHandle =>
  typeof v === "function" && (v as { kind?: unknown }).kind === "warded_entity";

const normalizeModelInputRuntime = (input: ModelInput): ModelDefinition => {
  const out: ModelDefinition = {};
  for (const [key, entry] of Object.entries(input)) {
    if (isEntityHandle(entry)) {
      if (entry.typeName !== key) {
        throw new ModelValidationError({
          issues: [`Entity key '${key}' does not match entity('${entry.typeName}')`],
          message: `Entity key '${key}' does not match entity('${entry.typeName}')`,
        });
      }
      out[key] = entry.relations;
    } else {
      out[key] = entry;
    }
  }
  return out;
};

const serializeParamType = (pt: ConditionParamType): string =>
  pt.genericTypes && pt.genericTypes.length > 0
    ? `${pt.typeName}<${pt.genericTypes.map(serializeParamType).join(",")}>`
    : pt.typeName;

const serializeConditionParams = (params: Readonly<Record<string, ConditionParamType>>): string =>
  Object.entries(params)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${k}:${serializeParamType(v)}`)
    .join(";");

const buildAuthModelFromDef = (
  definition: ModelDefinition,
  extraConditions: readonly ConditionBuilder<any, any>[] = [],
): AuthModel => {
  const types: TypeDef[] = [];
  const condMap: Record<string, ConditionDef> = {};

  const registerCond = (cb: ConditionBuilder<any, any>): void => {
    const existing = condMap[cb.name];
    if (
      existing &&
      (existing.expression !== cb.def.expression ||
        serializeConditionParams(existing.parameters) !== serializeConditionParams(cb.def.parameters))
    ) {
      throw new ModelValidationError({
        issues: [`Conflicting definitions for condition '${cb.name}'`],
        message: `Conflicting definitions for condition '${cb.name}'`,
      });
    }
    condMap[cb.name] = cb.def;
  };

  for (const cb of extraConditions) {
    registerCond(cb);
  }

  for (const [typeName, relMap] of Object.entries(definition)) {
    const relations: RelationDef[] = [];
    for (const [relName, builder] of Object.entries(relMap)) {
      for (const cb of builder.conditions) {
        registerCond(cb);
      }
      relations.push({
        name: relName,
        rewrite: builder.rewrite,
        directRestrictions: builder.directRestrictions,
      });
    }
    types.push({ name: typeName, relations });
  }

  const hasConds = Object.keys(condMap).length > 0;
  const model: AuthModel = hasConds ? { types, conditions: condMap } : { types };

  const issues = validateModel(model);
  if (issues.length > 0) {
    throw new ModelValidationError({
      issues,
      message: `Invalid authorization model: ${issues.join("; ")}`,
    });
  }

  return model;
};

const modelDefRegistry = new WeakMap<
  AuthModel,
  { readonly def: ModelDefinition; readonly extraConds: readonly ConditionBuilder<any, any>[] }
>();

/**
 * Define a compile-time and runtime validated OpenFGA 1.1 authorization model.
 * Accepts either entity handles (`defineModel({ user, organization, document })`) or plain relation maps.
 */
export function defineModel<
  const TInput extends ModelInput,
  const TExtraConds extends readonly ConditionBuilder<any, any>[] = readonly [],
>(
  definition: TInput & ValidateModelInput<NoInfer<TInput>>,
  options?: DefineModelOptions<TExtraConds>,
): TypedAuthModel<NormalizeModelInput<TInput>, TExtraConds> {
  const normalized = normalizeModelInputRuntime(definition);
  const extraConds = options?.conditions ?? ([] as unknown as TExtraConds);
  const model = buildAuthModelFromDef(normalized, extraConds);
  modelDefRegistry.set(model, { def: normalized, extraConds });
  return model as TypedAuthModel<NormalizeModelInput<TInput>, TExtraConds>;
}

type MergeRelationMaps<TBase extends RelationMap, TExt extends RelationMap> = {
  readonly [R in keyof TBase | keyof TExt]: R extends keyof TExt
    ? TExt[R]
    : R extends keyof TBase
      ? TBase[R]
      : never;
};

type MergeModelDefs<TBase extends ModelDefinition, TExt extends ModelDefinition> = {
  readonly [K in keyof TBase | keyof TExt]: K extends keyof TBase
    ? K extends keyof TExt
      ? MergeRelationMaps<TBase[K], TExt[K]>
      : TBase[K]
    : K extends keyof TExt
      ? TExt[K]
      : never;
};

type ValidateModelExtension<TBase extends ModelDefinition, TExtInput extends ModelInput> = {
  readonly [T in keyof TExtInput & string]: ValidateEntryInDef<
    MergeModelDefs<TBase, NormalizeModelInput<TExtInput>>,
    T,
    TExtInput[T]
  >;
};

/**
 * Extend an existing `TypedAuthModel` with new entities, new relations on existing entities,
 * updated rewrites, and conditions while keeping compile-time checking across the merged model.
 */
export function extendModel<
  TBaseDef extends ModelDefinition,
  TBaseConds extends readonly ConditionBuilder<any, any>[],
  const TExtInput extends ModelInput,
  const TExtConds extends readonly ConditionBuilder<any, any>[] = readonly [],
>(
  base: TypedAuthModel<TBaseDef, TBaseConds>,
  extension: TExtInput & ValidateModelExtension<TBaseDef, NoInfer<TExtInput>>,
  options?: DefineModelOptions<TExtConds>,
): TypedAuthModel<
  MergeModelDefs<TBaseDef, NormalizeModelInput<TExtInput>>,
  readonly [...TBaseConds, ...TExtConds]
> {
  const stored = modelDefRegistry.get(base);
  if (!stored) {
    throw new ModelValidationError({
      issues: ["Base model passed to extendModel() was not created with defineModel(), extendModel(), or reduceModel()"],
      message: "Base model passed to extendModel() was not created with defineModel(), extendModel(), or reduceModel()",
    });
  }

  const extDef = normalizeModelInputRuntime(extension);
  const mergedDef: ModelDefinition = {};
  for (const [typeName, relMap] of Object.entries(stored.def)) {
    mergedDef[typeName] = { ...relMap };
  }
  for (const [typeName, relMap] of Object.entries(extDef)) {
    mergedDef[typeName] = { ...(mergedDef[typeName] ?? {}), ...relMap };
  }

  const mergedExtraConds = [...stored.extraConds, ...(options?.conditions ?? [])];
  const model = buildAuthModelFromDef(mergedDef, mergedExtraConds);
  modelDefRegistry.set(model, { def: mergedDef, extraConds: mergedExtraConds });
  return model as TypedAuthModel<
    MergeModelDefs<TBaseDef, NormalizeModelInput<TExtInput>>,
    readonly [...TBaseConds, ...TExtConds]
  >;
}

type OmitRelationsMap<TDef extends ModelDefinition> = {
  readonly [T in TypeNamesOfDef<TDef>]?: readonly RelNamesOfDef<TDef, T>[];
};

type ReducedRelationMap<
  TRels extends RelationMap,
  TOmitRels extends string,
  TReplace,
> = [TReplace] extends [RelationMap]
  ? {
      readonly [R in Exclude<keyof TRels, TOmitRels> | keyof TReplace]: R extends keyof TReplace
        ? TReplace[R]
        : R extends keyof TRels
          ? TRels[R]
          : never;
    }
  : {
      readonly [R in Exclude<keyof TRels, TOmitRels>]: TRels[R];
    };

type ReducedModelDef<
  TBase extends ModelDefinition,
  TOmitTypes extends string,
  TOmitRels extends OmitRelationsMap<TBase>,
  TReplace extends ModelInput,
> = {
  readonly [T in Exclude<TypeNamesOfDef<TBase>, TOmitTypes>]: ReducedRelationMap<
    TBase[T],
    TOmitRels[T] extends readonly (infer OR extends string)[] ? OR : never,
    T extends keyof TReplace ? NormalizeModelEntry<TReplace[T]> : undefined
  >;
};

type ValidateReducedDef<TDef extends ModelDefinition> = {
  readonly [T in TypeNamesOfDef<TDef>]: {
    readonly [R in keyof TDef[T]]: ValidateRelationInDef<TDef, T, TDef[T][R]>;
  };
};

type CheckReducedValidity<TDef extends ModelDefinition> =
  ValidateReducedDef<TDef> extends TDef
    ? unknown
    : {
        readonly __wardedError: "Reduced model leaves dangling references; omit dependent types/relations or update them in `replace`";
        readonly details: ValidateReducedDef<TDef>;
      };

export interface ReduceModelSpec<
  TBase extends ModelDefinition,
  TOmitTypes extends TypeNamesOfDef<TBase> = never,
  TOmitRels extends OmitRelationsMap<TBase> = {},
  TReplace extends Partial<Record<Exclude<TypeNamesOfDef<TBase>, TOmitTypes>, ModelInputEntry>> = {},
> {
  /** Whole entity types to remove from the model. */
  readonly omitTypes?: readonly TOmitTypes[];
  /** Specific relations to remove per remaining entity type. */
  readonly omitRelations?: TOmitRels;
  /** Optional updated relations for remaining types that previously referenced omitted types/relations. */
  readonly replace?: TReplace;
  /** Optional standalone condition names to remove. */
  readonly omitConditions?: readonly string[];
}

/**
 * Reduce a `TypedAuthModel` by removing whole types, removing specific relations, and optionally
 * updating remaining relations in `replace`. Fails at compile time and runtime if any remaining
 * relation still references an omitted type or relation.
 */
export function reduceModel<
  TBaseDef extends ModelDefinition,
  TBaseConds extends readonly ConditionBuilder<any, any>[],
  const TOmitTypes extends TypeNamesOfDef<TBaseDef> = never,
  const TOmitRels extends OmitRelationsMap<TBaseDef> = {},
  const TReplace extends Partial<Record<Exclude<TypeNamesOfDef<TBaseDef>, TOmitTypes>, ModelInputEntry>> = {},
>(
  base: TypedAuthModel<TBaseDef, TBaseConds>,
  spec: ReduceModelSpec<TBaseDef, TOmitTypes, TOmitRels, TReplace> &
    CheckReducedValidity<
      ReducedModelDef<
        TBaseDef,
        NoInfer<TOmitTypes>,
        NoInfer<TOmitRels>,
        NoInfer<TReplace> extends ModelInput ? NoInfer<TReplace> : {}
      >
    >,
): TypedAuthModel<
  ReducedModelDef<
    TBaseDef,
    TOmitTypes,
    TOmitRels,
    TReplace extends ModelInput ? TReplace : {}
  >,
  TBaseConds
> {
  const stored = modelDefRegistry.get(base);
  if (!stored) {
    throw new ModelValidationError({
      issues: ["Base model passed to reduceModel() was not created with defineModel(), extendModel(), or reduceModel()"],
      message: "Base model passed to reduceModel() was not created with defineModel(), extendModel(), or reduceModel()",
    });
  }

  const omitTypeSet = new Set<string>(spec.omitTypes ?? []);
  const omitRelMap = spec.omitRelations ?? ({} as OmitRelationsMap<TBaseDef>);
  const replaceDef = spec.replace ? normalizeModelInputRuntime(spec.replace as ModelInput) : {};
  const omitCondSet = new Set<string>(spec.omitConditions ?? []);

  const reducedDef: ModelDefinition = {};
  for (const [typeName, relMap] of Object.entries(stored.def)) {
    if (omitTypeSet.has(typeName)) continue;
    const omitRels = new Set<string>(
      (omitRelMap as Record<string, readonly string[] | undefined>)[typeName] ?? [],
    );
    const nextRels: RelationMap = {};
    for (const [relName, builder] of Object.entries(relMap)) {
      if (omitRels.has(relName)) continue;
      nextRels[relName] = builder;
    }
    const overrides = replaceDef[typeName];
    if (overrides) {
      for (const [relName, builder] of Object.entries(overrides)) {
        nextRels[relName] = builder;
      }
    }
    reducedDef[typeName] = nextRels;
  }

  const remainingExtraConds = stored.extraConds.filter((c) => !omitCondSet.has(c.name));
  const model = buildAuthModelFromDef(reducedDef, remainingExtraConds);
  modelDefRegistry.set(model, { def: reducedDef, extraConds: remainingExtraConds });
  return model as any;
}

export interface ModelDiff {
  /** `true` if the transition removes types/relations/restrictions/conditions or changes existing rewrites/conditions. */
  readonly breaking: boolean;
  readonly addedTypes: readonly string[];
  readonly removedTypes: readonly string[];
  readonly addedRelations: readonly { readonly typeName: string; readonly relation: string }[];
  readonly removedRelations: readonly { readonly typeName: string; readonly relation: string }[];
  readonly addedRestrictions: readonly {
    readonly typeName: string;
    readonly relation: string;
    readonly restriction: DirectRestriction;
  }[];
  readonly removedRestrictions: readonly {
    readonly typeName: string;
    readonly relation: string;
    readonly restriction: DirectRestriction;
  }[];
  readonly changedRewrites: readonly { readonly typeName: string; readonly relation: string }[];
  readonly addedConditions: readonly string[];
  readonly removedConditions: readonly string[];
  readonly changedConditions: readonly string[];
}

/**
 * Diff two `AuthModel` versions to inspect additive vs breaking schema changes before deploying.
 */
export function diffModels(from: AuthModel, to: AuthModel): ModelDiff {
  const fromTypes = new Map(from.types.map((td) => [td.name, td]));
  const toTypes = new Map(to.types.map((td) => [td.name, td]));

  const addedTypes: string[] = [];
  const removedTypes: string[] = [];
  const addedRelations: { typeName: string; relation: string }[] = [];
  const removedRelations: { typeName: string; relation: string }[] = [];
  const addedRestrictions: { typeName: string; relation: string; restriction: DirectRestriction }[] = [];
  const removedRestrictions: { typeName: string; relation: string; restriction: DirectRestriction }[] = [];
  const changedRewrites: { typeName: string; relation: string }[] = [];

  for (const name of toTypes.keys()) {
    if (!fromTypes.has(name)) addedTypes.push(name);
  }
  for (const name of fromTypes.keys()) {
    if (!toTypes.has(name)) removedTypes.push(name);
  }

  for (const [typeName, fromTd] of fromTypes) {
    const toTd = toTypes.get(typeName);
    if (!toTd) continue;
    const fromRels = new Map(fromTd.relations.map((rd) => [rd.name, rd]));
    const toRels = new Map(toTd.relations.map((rd) => [rd.name, rd]));

    for (const relName of toRels.keys()) {
      if (!fromRels.has(relName)) addedRelations.push({ typeName, relation: relName });
    }
    for (const relName of fromRels.keys()) {
      if (!toRels.has(relName)) removedRelations.push({ typeName, relation: relName });
    }

    for (const [relName, fromRd] of fromRels) {
      const toRd = toRels.get(relName);
      if (!toRd) continue;

      if (JSON.stringify(fromRd.rewrite) !== JSON.stringify(toRd.rewrite)) {
        changedRewrites.push({ typeName, relation: relName });
      }

      const fromKeys = new Map(fromRd.directRestrictions.map((dr) => [restrictionDedupKey(dr), dr]));
      const toKeys = new Map(toRd.directRestrictions.map((dr) => [restrictionDedupKey(dr), dr]));

      for (const [k, dr] of toKeys) {
        if (!fromKeys.has(k)) addedRestrictions.push({ typeName, relation: relName, restriction: dr });
      }
      for (const [k, dr] of fromKeys) {
        if (!toKeys.has(k)) removedRestrictions.push({ typeName, relation: relName, restriction: dr });
      }
    }
  }

  const fromConds = from.conditions ?? {};
  const toConds = to.conditions ?? {};
  const addedConditions: string[] = [];
  const removedConditions: string[] = [];
  const changedConditions: string[] = [];

  for (const name of Object.keys(toConds)) {
    if (!(name in fromConds)) addedConditions.push(name);
  }
  for (const name of Object.keys(fromConds)) {
    if (!(name in toConds)) {
      removedConditions.push(name);
    } else if (JSON.stringify(fromConds[name]) !== JSON.stringify(toConds[name])) {
      changedConditions.push(name);
    }
  }

  const breaking =
    removedTypes.length > 0 ||
    removedRelations.length > 0 ||
    removedRestrictions.length > 0 ||
    changedRewrites.length > 0 ||
    removedConditions.length > 0 ||
    changedConditions.length > 0;

  return {
    breaking,
    addedTypes,
    removedTypes,
    addedRelations,
    removedRelations,
    addedRestrictions,
    removedRestrictions,
    changedRewrites,
    addedConditions,
    removedConditions,
    changedConditions,
  };
}

/* -------------------------------------------------------------------------- */
/*  5. Type-level extractors for `TypedAuthModel`                             */
/* -------------------------------------------------------------------------- */

export type SchemaDefOf<M> = M extends TypedAuthModel<infer TDef, any> ? TDef : never;
type ExtraCondsOf<M> = M extends TypedAuthModel<any, infer TC> ? TC[number] : never;

export type ModelTypeName<M extends TypedAuthModel<any, any>> = TypeNamesOfDef<SchemaDefOf<M>>;

export type ModelRelationName<
  M extends TypedAuthModel<any, any>,
  T extends ModelTypeName<M>,
> = RelNamesOfDef<SchemaDefOf<M>, T>;

export type ModelTypesWithRelations<M extends TypedAuthModel<any, any>> = {
  [T in ModelTypeName<M>]: keyof SchemaDefOf<M>[T] extends never ? never : T;
}[ModelTypeName<M>];

export type TypedObjectInput<T extends string> =
  | `${T}:${string}`
  | { readonly typeName: T; readonly id: string };

type TypedUserForTarget<Target extends string> = Target extends `${infer UT}:*`
  ? `${UT}:*` | { readonly kind: "wildcard"; readonly typeName: UT }
  : Target extends `${infer UT}#${infer UR}`
    ?
        | `${UT}:${string}#${UR}`
        | {
            readonly kind: "userset";
            readonly object: { readonly typeName: UT; readonly id: string };
            readonly relation: UR;
          }
    :
        | `${Target}:${string}`
        | { readonly kind: "direct"; readonly ref: { readonly typeName: Target; readonly id: string } };

export type ModelUserInput<M extends TypedAuthModel<any, any>> =
  | `${ModelTypeName<M>}:${string}`
  | `${ModelTypeName<M>}:*`
  | {
      [T in ModelTypesWithRelations<M>]: `${T}:${string}#${ModelRelationName<M, T>}`;
    }[ModelTypesWithRelations<M>]
  | {
      readonly kind: "direct";
      readonly ref: { readonly typeName: ModelTypeName<M>; readonly id: string };
    }
  | { readonly kind: "wildcard"; readonly typeName: ModelTypeName<M> }
  | {
      [T in ModelTypesWithRelations<M>]: {
        readonly kind: "userset";
        readonly object: { readonly typeName: T; readonly id: string };
        readonly relation: ModelRelationName<M, T>;
      };
    }[ModelTypesWithRelations<M>];

export type ModelUserFilterInput<M extends TypedAuthModel<any, any>> =
  | ModelTypeName<M>
  | {
      [T in ModelTypesWithRelations<M>]: `${T}#${ModelRelationName<M, T>}`;
    }[ModelTypesWithRelations<M>]
  | { readonly typeName: ModelTypeName<M> }
  | {
      [T in ModelTypesWithRelations<M>]: {
        readonly typeName: T;
        readonly relation: ModelRelationName<M, T>;
      };
    }[ModelTypesWithRelations<M>];

export type ModelObjectRelationTarget<M extends TypedAuthModel<any, any>> = {
  [T in ModelTypesWithRelations<M>]: ObjectRelationTarget<T, ModelRelationName<M, T>>;
}[ModelTypesWithRelations<M>];

export type ModelTypeRelationTarget<M extends TypedAuthModel<any, any>> = {
  [T in ModelTypesWithRelations<M>]: EntityRelationHandle<T, ModelRelationName<M, T>>;
}[ModelTypesWithRelations<M>];

type RestrictionToTuple<
  TType extends string,
  TRel extends string,
  TSpec,
> = TSpec extends DirectRestrictionSpec<infer Target, infer Cond>
  ? [Cond] extends [undefined]
    ? {
        readonly object: TypedObjectInput<TType>;
        readonly relation: TRel;
        readonly user: TypedUserForTarget<Target>;
        readonly condition?: never;
      }
    : Cond extends ConditionBuilder<infer CName, infer CParams>
      ? {
          readonly object: TypedObjectInput<TType>;
          readonly relation: TRel;
          readonly user: TypedUserForTarget<Target>;
          readonly condition: {
            readonly name: CName;
            readonly context?: Partial<InferParamRecord<CParams>>;
          };
        }
      : never
  : never;

export type ModelWriteTuple<M extends TypedAuthModel<any, any>> = {
  [T in ModelTypesWithRelations<M>]: {
    [R in ModelRelationName<M, T>]: SchemaDefOf<M>[T][R] extends RelationBuilder<
      any,
      any,
      any,
      infer TRestrictions,
      any
    >
      ? RestrictionToTuple<T, R, TRestrictions>
      : never;
  }[ModelRelationName<M, T>];
}[ModelTypesWithRelations<M>];

type AllConditionsOfModel<M extends TypedAuthModel<any, any>> =
  | ExtraCondsOf<M>
  | {
      [T in ModelTypesWithRelations<M>]: {
        [R in ModelRelationName<M, T>]: SchemaDefOf<M>[T][R] extends RelationBuilder<
          any,
          any,
          any,
          any,
          infer TConds
        >
          ? TConds
          : never;
      }[ModelRelationName<M, T>];
    }[ModelTypesWithRelations<M>];

type UnionToIntersection<U> = (U extends unknown ? (x: U) => void : never) extends (
  x: infer I,
) => void
  ? I
  : never;

type ConditionParamRecordUnion<C> = C extends ConditionBuilder<any, infer P>
  ? Partial<InferParamRecord<P>>
  : never;

export type ModelContextInput<M extends TypedAuthModel<any, any>> = [
  AllConditionsOfModel<M>,
] extends [never]
  ? Readonly<Record<string, unknown>>
  : UnionToIntersection<ConditionParamRecordUnion<AllConditionsOfModel<M>>> &
      Readonly<Record<string, unknown>>;

export type TypedCheckInput<
  M extends TypedAuthModel<any, any>,
  T extends ModelTypesWithRelations<M>,
> =
  | {
      readonly tenantId: string;
      readonly target: ObjectRelationTarget<T, ModelRelationName<M, T>>;
      readonly user: ModelUserInput<M>;
      readonly context?: ModelContextInput<M>;
      readonly contextualTuples?: readonly ModelWriteTuple<M>[];
      readonly modelId?: string;
      readonly minConsistencyToken?: number;
      readonly consistency?: ConsistencyPreference;
      readonly maxDepth?: number;
    }
  | {
      readonly tenantId: string;
      readonly object: TypedObjectInput<T>;
      readonly relation: ModelRelationName<M, T>;
      readonly user: ModelUserInput<M>;
      readonly context?: ModelContextInput<M>;
      readonly contextualTuples?: readonly ModelWriteTuple<M>[];
      readonly modelId?: string;
      readonly minConsistencyToken?: number;
      readonly consistency?: ConsistencyPreference;
      readonly maxDepth?: number;
    };

export type TypedBatchCheckItem<M extends TypedAuthModel<any, any>> = {
  [T in ModelTypesWithRelations<M>]:
    | {
        readonly correlationId: string;
        readonly target: ObjectRelationTarget<T, ModelRelationName<M, T>>;
        readonly user: ModelUserInput<M>;
        readonly context?: ModelContextInput<M>;
        readonly contextualTuples?: readonly ModelWriteTuple<M>[];
      }
    | {
        readonly correlationId: string;
        readonly object: TypedObjectInput<T>;
        readonly relation: ModelRelationName<M, T>;
        readonly user: ModelUserInput<M>;
        readonly context?: ModelContextInput<M>;
        readonly contextualTuples?: readonly ModelWriteTuple<M>[];
      };
}[ModelTypesWithRelations<M>];

export type TypedExpandInput<
  M extends TypedAuthModel<any, any>,
  T extends ModelTypesWithRelations<M>,
> =
  | {
      readonly tenantId: string;
      readonly target: ObjectRelationTarget<T, ModelRelationName<M, T>>;
      readonly modelId?: string;
      readonly consistency?: ConsistencyPreference;
      readonly contextualTuples?: readonly ModelWriteTuple<M>[];
    }
  | {
      readonly tenantId: string;
      readonly object: TypedObjectInput<T>;
      readonly relation: ModelRelationName<M, T>;
      readonly modelId?: string;
      readonly consistency?: ConsistencyPreference;
      readonly contextualTuples?: readonly ModelWriteTuple<M>[];
    };

export type TypedListObjectsInput<
  M extends TypedAuthModel<any, any>,
  T extends ModelTypesWithRelations<M>,
> =
  | {
      readonly tenantId: string;
      readonly user: ModelUserInput<M>;
      readonly target: EntityRelationHandle<T, ModelRelationName<M, T>>;
      readonly context?: ModelContextInput<M>;
      readonly contextualTuples?: readonly ModelWriteTuple<M>[];
      readonly modelId?: string;
      readonly consistency?: ConsistencyPreference;
      readonly maxDepth?: number;
    }
  | {
      readonly tenantId: string;
      readonly user: ModelUserInput<M>;
      readonly type: T;
      readonly relation: ModelRelationName<M, T>;
      readonly context?: ModelContextInput<M>;
      readonly contextualTuples?: readonly ModelWriteTuple<M>[];
      readonly modelId?: string;
      readonly consistency?: ConsistencyPreference;
      readonly maxDepth?: number;
    };

export type TypedListUsersInput<
  M extends TypedAuthModel<any, any>,
  T extends ModelTypesWithRelations<M>,
> =
  | {
      readonly tenantId: string;
      readonly target: ObjectRelationTarget<T, ModelRelationName<M, T>>;
      readonly filters: readonly ModelUserFilterInput<M>[];
      readonly context?: ModelContextInput<M>;
      readonly contextualTuples?: readonly ModelWriteTuple<M>[];
      readonly modelId?: string;
      readonly consistency?: ConsistencyPreference;
      readonly maxDepth?: number;
    }
  | {
      readonly tenantId: string;
      readonly object: TypedObjectInput<T>;
      readonly relation: ModelRelationName<M, T>;
      readonly filters: readonly ModelUserFilterInput<M>[];
      readonly context?: ModelContextInput<M>;
      readonly contextualTuples?: readonly ModelWriteTuple<M>[];
      readonly modelId?: string;
      readonly consistency?: ConsistencyPreference;
      readonly maxDepth?: number;
    };

/* -------------------------------------------------------------------------- */
/*  6. Type-safe Warded Effect client (`createTypedWarded`)                   */
/* -------------------------------------------------------------------------- */

export interface TypedWardedService<M extends TypedAuthModel<any, any>> {
  /** The underlying `TypedAuthModel` bound to this client. */
  readonly model: M;
  /** Underlying untyped `WardedServiceShape` escape hatch. */
  readonly raw: WardedServiceShape;

  /** Build a typed object string (`"document:q4"`). */
  readonly ref: <T extends ModelTypeName<M>>(typeName: T, id: string) => `${T}:${string}`;
  /** Build a typed wildcard string (`"user:*"`). */
  readonly wildcard: <T extends ModelTypeName<M>>(typeName: T) => `${T}:*`;
  /** Build a typed userset string (`"team:core#member"`). */
  readonly userset: <T extends ModelTypesWithRelations<M>, R extends ModelRelationName<M, T>>(
    typeName: T,
    id: string,
    relation: R,
  ) => `${T}:${string}#${R}`;

  /** Persist `this.model` as the active authorization model for `tenantId`. */
  readonly syncModel: (
    tenantId: string,
  ) => Effect.Effect<ModelRecord, ModelParseError | ModelValidationError | StoreError>;

  /** Atomically write and delete type-checked tuples matching the model's direct restrictions. */
  readonly write: (req: {
    readonly tenantId: string;
    readonly writes?: readonly ModelWriteTuple<M>[];
    readonly deletes?: readonly ModelWriteTuple<M>[];
    readonly modelId?: string;
    readonly validate?: boolean;
    readonly onDuplicate?: "ignore" | "error";
    readonly onMissing?: "ignore" | "error";
  }) => Effect.Effect<
    { readonly consistencyToken: number },
    WardedValidationError | TupleConflictError | StoreError
  >;

  /** Read stored tuples with typed object type and user filters. */
  readonly read: (req: {
    readonly tenantId: string;
    readonly user?: ModelUserInput<M>;
    readonly relation?: string;
    readonly object?: TypedObjectInput<ModelTypeName<M>>;
    readonly objectType?: ModelTypeName<M>;
    readonly consistency?: ConsistencyPreference;
    readonly pageSize?: number;
    readonly continuationToken?: string;
  }) => Effect.Effect<
    { readonly tuples: readonly Tuple[]; readonly continuationToken?: string },
    WardedValidationError | StoreError
  >;

  /** Evaluate an authorization check (`target: document(id).viewer` or `{ object, relation }`). */
  readonly check: <T extends ModelTypesWithRelations<M>>(
    req: TypedCheckInput<M, T>,
  ) => Effect.Effect<CheckResponse, WardedValidationError | ResolutionTooComplexError | StoreError>;

  /** Require that a check is allowed, failing with `UnauthorizedError` otherwise. */
  readonly allowed: <T extends ModelTypesWithRelations<M>>(
    req: TypedCheckInput<M, T>,
  ) => Effect.Effect<
    CheckResponse,
    UnauthorizedError | WardedValidationError | ResolutionTooComplexError | StoreError
  >;

  /** Evaluate a batch of type-checked authorization checks against one snapshot. */
  readonly batchCheck: (req: {
    readonly tenantId: string;
    readonly checks: readonly TypedBatchCheckItem<M>[];
    readonly modelId?: string;
    readonly minConsistencyToken?: number;
    readonly consistency?: ConsistencyPreference;
    readonly maxDepth?: number;
  }) => Effect.Effect<BatchCheckResponse, WardedValidationError | StoreError>;

  /** Expand the userset tree for a valid `(object, relation)`. */
  readonly expand: <T extends ModelTypesWithRelations<M>>(
    req: TypedExpandInput<M, T>,
  ) => Effect.Effect<
    { readonly tree: ExpandTree; readonly consistencyToken: number },
    WardedValidationError | StoreError
  >;

  /** List all objects of `type` for which `user` holds `relation`. */
  readonly listObjects: <T extends ModelTypesWithRelations<M>>(
    req: TypedListObjectsInput<M, T>,
  ) => Effect.Effect<
    { readonly objects: readonly ObjectRef[]; readonly consistencyToken: number },
    WardedValidationError | ResolutionTooComplexError | StoreError
  >;

  /** Stream all objects of `type` for which `user` holds `relation`. */
  readonly streamListObjects: <T extends ModelTypesWithRelations<M>>(
    req: TypedListObjectsInput<M, T>,
  ) => Stream.Stream<ObjectRef, WardedValidationError | ResolutionTooComplexError | StoreError>;

  /** List all users matching `filters` who hold `relation` on `object`. */
  readonly listUsers: <T extends ModelTypesWithRelations<M>>(
    req: TypedListUsersInput<M, T>,
  ) => Effect.Effect<
    { readonly users: readonly UserRef[]; readonly consistencyToken: number },
    WardedValidationError | ResolutionTooComplexError | StoreError
  >;
}

const toUntypedTuples = (
  items?: readonly unknown[],
): readonly TupleInput[] | undefined =>
  items as readonly TupleInput[] | undefined;

const extractObjRel = (
  req: { readonly target?: ObjectRelationTarget<string, string>; readonly object?: string | ObjectRef; readonly relation?: string },
): { readonly object: string | ObjectRef; readonly relation: string } =>
  req.target !== undefined
    ? { object: req.target.object, relation: req.target.relation }
    : { object: req.object!, relation: req.relation! };

const extractTypeRel = (
  req: { readonly target?: EntityRelationHandle<string, string>; readonly type?: string; readonly relation?: string },
): { readonly type: string; readonly relation: string } =>
  req.target !== undefined
    ? { type: req.target.typeName, relation: req.target.relation }
    : { type: req.type!, relation: req.relation! };

const normalizeFilter = (f: unknown): string | UserFilter => {
  if (typeof f === "string") return f;
  if (isEntityHandle(f)) return { typeName: f.typeName };
  const obj = f as { typeName: string; relation?: string };
  return obj.relation !== undefined
    ? { typeName: obj.typeName, relation: obj.relation }
    : { typeName: obj.typeName };
};

/**
 * Wrap any `WardedServiceShape` with full compile-time schema checking for `model`.
 */
export function createTypedWarded<M extends TypedAuthModel<any, any>>(
  service: WardedServiceShape,
  model: M,
): TypedWardedService<M> {
  return {
    model,
    raw: service,
    ref: (typeName, id) => `${typeName}:${id}`,
    wildcard: (typeName) => `${typeName}:*`,
    userset: (typeName, id, relation) => `${typeName}:${id}#${relation}`,
    syncModel: (tenantId) => service.writeAuthorizationModel(tenantId, model),
    write: (req) =>
      service.write({
        tenantId: req.tenantId,
        ...(req.writes !== undefined ? { writes: toUntypedTuples(req.writes)! } : {}),
        ...(req.deletes !== undefined ? { deletes: toUntypedTuples(req.deletes)! } : {}),
        ...(req.modelId !== undefined ? { modelId: req.modelId } : {}),
        ...(req.validate !== undefined ? { validate: req.validate } : {}),
        ...(req.onDuplicate !== undefined ? { onDuplicate: req.onDuplicate } : {}),
        ...(req.onMissing !== undefined ? { onMissing: req.onMissing } : {}),
      }),
    read: (req) =>
      service.read({
        tenantId: req.tenantId,
        ...(req.user !== undefined ? { user: req.user as string | UserRef } : {}),
        ...(req.relation !== undefined ? { relation: req.relation } : {}),
        ...(req.object !== undefined ? { object: req.object as string | ObjectRef } : {}),
        ...(req.objectType !== undefined ? { objectType: req.objectType } : {}),
        ...(req.consistency !== undefined ? { consistency: req.consistency } : {}),
        ...(req.pageSize !== undefined ? { pageSize: req.pageSize } : {}),
        ...(req.continuationToken !== undefined
          ? { continuationToken: req.continuationToken }
          : {}),
      }),
    check: (req) => {
      const { object, relation } = extractObjRel(req);
      return service.check({
        tenantId: req.tenantId,
        object,
        relation,
        user: req.user as string | UserRef,
        ...(req.context !== undefined ? { context: req.context } : {}),
        ...(req.contextualTuples !== undefined
          ? { contextualTuples: toUntypedTuples(req.contextualTuples)! }
          : {}),
        ...(req.modelId !== undefined ? { modelId: req.modelId } : {}),
        ...(req.minConsistencyToken !== undefined
          ? { minConsistencyToken: req.minConsistencyToken }
          : {}),
        ...(req.consistency !== undefined ? { consistency: req.consistency } : {}),
        ...(req.maxDepth !== undefined ? { maxDepth: req.maxDepth } : {}),
      });
    },
    allowed: (req) => {
      const { object, relation } = extractObjRel(req);
      return service.allowed({
        tenantId: req.tenantId,
        object,
        relation,
        user: req.user as string | UserRef,
        ...(req.context !== undefined ? { context: req.context } : {}),
        ...(req.contextualTuples !== undefined
          ? { contextualTuples: toUntypedTuples(req.contextualTuples)! }
          : {}),
        ...(req.modelId !== undefined ? { modelId: req.modelId } : {}),
        ...(req.minConsistencyToken !== undefined
          ? { minConsistencyToken: req.minConsistencyToken }
          : {}),
        ...(req.consistency !== undefined ? { consistency: req.consistency } : {}),
        ...(req.maxDepth !== undefined ? { maxDepth: req.maxDepth } : {}),
      });
    },
    batchCheck: (req) =>
      service.batchCheck({
        tenantId: req.tenantId,
        checks: req.checks.map((item) => {
          const { object, relation } = extractObjRel(item);
          return {
            correlationId: item.correlationId,
            object,
            relation,
            user: item.user as string | UserRef,
            ...(item.context !== undefined ? { context: item.context } : {}),
            ...(item.contextualTuples !== undefined
              ? { contextualTuples: toUntypedTuples(item.contextualTuples)! }
              : {}),
          };
        }),
        ...(req.modelId !== undefined ? { modelId: req.modelId } : {}),
        ...(req.minConsistencyToken !== undefined
          ? { minConsistencyToken: req.minConsistencyToken }
          : {}),
        ...(req.consistency !== undefined ? { consistency: req.consistency } : {}),
        ...(req.maxDepth !== undefined ? { maxDepth: req.maxDepth } : {}),
      }),
    expand: (req) => {
      const { object, relation } = extractObjRel(req);
      return service.expand({
        tenantId: req.tenantId,
        object,
        relation,
        ...(req.modelId !== undefined ? { modelId: req.modelId } : {}),
        ...(req.consistency !== undefined ? { consistency: req.consistency } : {}),
        ...(req.contextualTuples !== undefined
          ? { contextualTuples: toUntypedTuples(req.contextualTuples)! }
          : {}),
      });
    },
    listObjects: (req) => {
      const { type, relation } = extractTypeRel(req);
      return service.listObjects({
        tenantId: req.tenantId,
        user: req.user as string | UserRef,
        type,
        relation,
        ...(req.context !== undefined ? { context: req.context } : {}),
        ...(req.contextualTuples !== undefined
          ? { contextualTuples: toUntypedTuples(req.contextualTuples)! }
          : {}),
        ...(req.modelId !== undefined ? { modelId: req.modelId } : {}),
        ...(req.consistency !== undefined ? { consistency: req.consistency } : {}),
        ...(req.maxDepth !== undefined ? { maxDepth: req.maxDepth } : {}),
      });
    },
    streamListObjects: (req) => {
      const { type, relation } = extractTypeRel(req);
      return service.streamListObjects({
        tenantId: req.tenantId,
        user: req.user as string | UserRef,
        type,
        relation,
        ...(req.context !== undefined ? { context: req.context } : {}),
        ...(req.contextualTuples !== undefined
          ? { contextualTuples: toUntypedTuples(req.contextualTuples)! }
          : {}),
        ...(req.modelId !== undefined ? { modelId: req.modelId } : {}),
        ...(req.consistency !== undefined ? { consistency: req.consistency } : {}),
        ...(req.maxDepth !== undefined ? { maxDepth: req.maxDepth } : {}),
      });
    },
    listUsers: (req) => {
      const { object, relation } = extractObjRel(req);
      return service.listUsers({
        tenantId: req.tenantId,
        object,
        relation,
        filters: req.filters.map(normalizeFilter),
        ...(req.context !== undefined ? { context: req.context } : {}),
        ...(req.contextualTuples !== undefined
          ? { contextualTuples: toUntypedTuples(req.contextualTuples)! }
          : {}),
        ...(req.modelId !== undefined ? { modelId: req.modelId } : {}),
        ...(req.consistency !== undefined ? { consistency: req.consistency } : {}),
        ...(req.maxDepth !== undefined ? { maxDepth: req.maxDepth } : {}),
      });
    },
  };
}
