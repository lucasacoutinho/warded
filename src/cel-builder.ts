import {
  evaluateConditionExpression,
  parseDuration,
  parseIpAddress,
  parseTimestamp,
  validateCelExpression,
} from "./cel.ts";
import { ModelParseError } from "./errors.ts";
import type { ConditionParamType } from "./types.ts";

/* -------------------------------------------------------------------------- */
/*  Typed CEL parameter specs                                                 */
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

/* -------------------------------------------------------------------------- */
/*  Typed CEL expression AST builders                                         */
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

export function makeExprForParamType(code: string, paramType: ConditionParamType): CelExprBase<any> {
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
}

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

/* -------------------------------------------------------------------------- */
/*  `Cel` namespace exports (parameter types, literals, combinators, eval)    */
/* -------------------------------------------------------------------------- */

export const string = (): ParamTypeSpec<string, "string"> => ({
  paramType: { typeName: "string" },
});
export const int = (): ParamTypeSpec<number, "int"> => ({
  paramType: { typeName: "int" },
});
export const uint = (): ParamTypeSpec<number, "uint"> => ({
  paramType: { typeName: "uint" },
});
export const double = (): ParamTypeSpec<number, "double"> => ({
  paramType: { typeName: "double" },
});
export const bool = (): ParamTypeSpec<boolean, "bool"> => ({
  paramType: { typeName: "bool" },
});
export const any = (): ParamTypeSpec<unknown, "any"> => ({
  paramType: { typeName: "any" },
});

export function timestamp(): ParamTypeSpec<string, "timestamp">;
export function timestamp(iso: string): CelTimestampExpr;
export function timestamp(iso?: string): ParamTypeSpec<string, "timestamp"> | CelTimestampExpr {
  return iso === undefined
    ? { paramType: { typeName: "timestamp" } }
    : makeTimestampExpr(`timestamp(${escapeCelString(iso)})`);
}

export function duration(): ParamTypeSpec<string, "duration">;
export function duration(dur: string): CelDurationExpr;
export function duration(dur?: string): ParamTypeSpec<string, "duration"> | CelDurationExpr {
  return dur === undefined
    ? { paramType: { typeName: "duration" } }
    : makeDurationExpr(`duration(${escapeCelString(dur)})`);
}

export function ipaddress(): ParamTypeSpec<string, "ipaddress">;
export function ipaddress(addr: string): CelIpExpr;
export function ipaddress(addr?: string): ParamTypeSpec<string, "ipaddress"> | CelIpExpr {
  return addr === undefined
    ? { paramType: { typeName: "ipaddress" } }
    : makeIpExpr(`ipaddress(${escapeCelString(addr)})`);
}

export const ip = (addr: string): CelIpExpr => makeIpExpr(`ipaddress(${escapeCelString(addr)})`);

export const list = <E extends ParamTypeSpec<any, any>>(
  element: E,
): ParamTypeSpec<readonly InferParamTsType<E>[], "list"> => ({
  paramType: { typeName: "list", genericTypes: [element.paramType] },
});

export const map = <V extends ParamTypeSpec<any, any>>(
  value: V,
): ParamTypeSpec<Readonly<Record<string, InferParamTsType<V>>>, "map"> => ({
  paramType: { typeName: "map", genericTypes: [value.paramType] },
});

export const not = (expr: CelBoolExpr): CelBoolExpr => expr.not();
export const and = (first: CelBoolExpr, ...rest: readonly CelBoolExpr[]): CelBoolExpr =>
  rest.reduce((acc, next) => acc.and(next), first);
export const or = (first: CelBoolExpr, ...rest: readonly CelBoolExpr[]): CelBoolExpr =>
  rest.reduce((acc, next) => acc.or(next), first);
export const raw = (expression: string): CelBoolExpr => makeBoolExpr(expression);

export const validate = validateCelExpression;
export const evaluate = evaluateConditionExpression;
export { parseDuration, parseIpAddress, parseTimestamp };
