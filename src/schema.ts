import { validateCelExpression } from "./cel.ts";
import {
  makeExprForParamType,
  type CelBoolExpr,
  type CelParamProxy,
  type InferParamRecord,
  type ParamTypeSpec,
} from "./cel-builder.ts";
import {
  buildBalancedBinaryExpr,
  exceedsUsersetExprDepth,
  formatDsl,
  MAX_DSL_NESTING_DEPTH,
  MAX_DSL_OPERATOR_TERMS,
  toOpenFgaJson,
  validateModel,
  type OpenFgaAuthorizationModelJson,
} from "./dsl.ts";
import { ModelParseError, ModelValidationError } from "./errors.ts";
import {
  isValidObjectId,
  isValidRefSegment,
  normalizeUserRef,
  type AuthModel,
  type ConditionDef,
  type ConditionParamType,
  type DirectRestriction,
  type DirectUserRef,
  type ObjectRef,
  type RelationDef,
  type Tuple,
  type TupleCondition,
  type TypeDef,
  type UserRef,
  type UsersetExpr,
  type UsersetUserRef,
  type WildcardUserRef,
} from "./types.ts";

/* -------------------------------------------------------------------------- */
/*  1. Typed CEL condition definitions (`Schema.condition`)                   */
/* -------------------------------------------------------------------------- */

export interface ConditionBinding<
  TName extends string = string,
  TParams extends Readonly<Record<string, unknown>> = Readonly<Record<string, unknown>>,
> {
  readonly name: TName;
  readonly context?: Partial<TParams>;
}

export interface ConditionTemplate<
  TParams extends Readonly<Record<string, ParamTypeSpec<any, any>>> = Readonly<
    Record<string, ParamTypeSpec<any, any>>
  >,
> {
  readonly kind: "warded_condition_template";
  readonly params: TParams;
  readonly expression: string;
  readonly parameters: Readonly<Record<string, ConditionParamType>>;
  readonly _params?: InferParamRecord<TParams>;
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

export interface ConditionHandle<
  TName extends string = string,
  TParamRecord extends Readonly<Record<string, unknown>> = Readonly<Record<string, unknown>>,
> {
  (context?: Partial<TParamRecord>): ConditionBinding<TName, TParamRecord>;
  readonly kind: "warded_condition";
  readonly name: TName;
  readonly def: ConditionDef;
  readonly _params?: TParamRecord;
}

const buildConditionParameters = <
  const TParams extends Readonly<Record<string, ParamTypeSpec<any, any>>>,
>(
  params: TParams,
  expr: string | ((params: CelParamProxy<TParams>) => CelBoolExpr),
  label: string,
): { readonly parameters: Readonly<Record<string, ConditionParamType>>; readonly expression: string } => {
  const parameters = Object.create(null) as Record<string, ConditionParamType>;
  const proxy = Object.create(null) as Record<string, unknown>;
  for (const [paramName, spec] of Object.entries(params)) {
    parameters[paramName] = spec.paramType;
    proxy[paramName] = makeExprForParamType(paramName, spec.paramType);
  }
  const expression =
    typeof expr === "function"
      ? expr(proxy as CelParamProxy<TParams>).toCel()
      : expr.trim();
  try {
    validateCelExpression(expression, parameters);
  } catch (err) {
    throw new ModelParseError({
      message: `Invalid CEL expression in condition '${label}': ${err instanceof Error ? err.message : String(err)}`,
    });
  }
  return { parameters, expression };
};

const makeCallableCondition = <
  TName extends string,
  TParamRecord extends Readonly<Record<string, unknown>>,
>(
  name: TName,
  def: ConditionDef,
): ConditionHandle<TName, TParamRecord> => {
  const bind = ((
    context?: Partial<TParamRecord>,
  ): ConditionBinding<TName, TParamRecord> =>
    context !== undefined ? { name, context } : { name }) as ConditionHandle<TName, TParamRecord>;

  Object.defineProperties(bind, {
    kind: { value: "warded_condition", enumerable: true },
    name: { value: name, enumerable: true },
    def: { value: def, enumerable: true },
  });
  return bind;
};

/**
 * Define a typed OpenFGA 1.1 CEL condition.
 *
 * - Unnamed form (for `Schema.define({ conditions: { activeGrant: Schema.condition(...) } })`):
 *   `Schema.condition({ expires_at: Cel.timestamp(), now: Cel.timestamp() }, (p) => p.now.lt(p.expires_at))`
 * - Named standalone form (for standalone `Schema.entity(...)` or `user.when(activeGrant)`):
 *   `Schema.condition("activeGrant", { params: { ... }, expr: (p) => ... })`
 */
export function condition<
  const TParams extends Readonly<Record<string, ParamTypeSpec<any, any>>>,
>(
  params: TParams,
  expr: string | ((params: CelParamProxy<TParams>) => CelBoolExpr),
): ConditionTemplate<TParams>;
export function condition<
  const TName extends string,
  const TParams extends Readonly<Record<string, ParamTypeSpec<any, any>>>,
>(
  name: TName,
  config: {
    readonly params: TParams;
    readonly expr: string | ((params: CelParamProxy<TParams>) => CelBoolExpr);
  },
): ConditionBuilder<TName, TParams>;
export function condition(
  first: string | Readonly<Record<string, ParamTypeSpec<any, any>>>,
  second:
    | string
    | ((params: any) => CelBoolExpr)
    | { readonly params: Readonly<Record<string, ParamTypeSpec<any, any>>>; readonly expr: string | ((params: any) => CelBoolExpr) },
): ConditionTemplate<any> | ConditionBuilder<any, any> {
  if (typeof first === "string") {
    const name = first;
    if (!name || !/^[a-zA-Z_][a-zA-Z0-9_-]*$/.test(name)) {
      throw new ModelValidationError({
        issues: [`Invalid condition name '${name}'`],
        message: `Invalid condition name '${name}'`,
      });
    }
    const cfg = second as {
      readonly params: Readonly<Record<string, ParamTypeSpec<any, any>>>;
      readonly expr: string | ((params: any) => CelBoolExpr);
    };
    const { parameters, expression } = buildConditionParameters(cfg.params, cfg.expr, name);
    const def: ConditionDef = { name, parameters, expression };
    return makeCallableCondition(name, def) as unknown as ConditionBuilder<any, any>;
  }

  const params = first;
  const expr = second as string | ((params: any) => CelBoolExpr);
  const { parameters, expression } = buildConditionParameters(params, expr, "<anonymous>");
  return {
    kind: "warded_condition_template",
    params,
    parameters,
    expression,
  };
}

export type ConditionEntryInput =
  | ConditionTemplate<any>
  | ConditionBuilder<any, any>;

export type ConditionsInputMap = Readonly<Record<string, ConditionEntryInput>>;

export type ConditionParamMap = Readonly<Record<string, Readonly<Record<string, unknown>>>>;

type ExpandParamRecord<P extends Readonly<Record<string, ParamTypeSpec<any, any>>>> = {
  readonly [K in keyof P]: P[K] extends ParamTypeSpec<infer Ts, any> ? Ts : unknown;
};

type ExtractConditionInputParams<E> = E extends ConditionTemplate<infer P>
  ? ExpandParamRecord<P>
  : E extends ConditionBuilder<any, infer P>
    ? ExpandParamRecord<P>
    : Record<string, unknown>;

type NormalizeConditionsInput<TConds extends ConditionsInputMap> = {
  readonly [K in keyof TConds & string]: ExtractConditionInputParams<TConds[K]>;
};

/* -------------------------------------------------------------------------- */
/*  2. First-class Entity handles and relation builders                       */
/* -------------------------------------------------------------------------- */

export type ConditionRefInput = string | ConditionBuilder<any, any>;

export interface ConditionalDirectTarget<
  TTarget extends string = string,
  TCond extends ConditionRefInput = ConditionRefInput,
> {
  readonly kind: "warded_conditional_target";
  readonly target: TTarget;
  readonly condition: TCond;
}

export interface EntityWildcardHandle<TName extends string = string> {
  readonly kind: "wildcard";
  readonly typeName: TName;
  readonly when: <const TCond extends ConditionRefInput>(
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
  readonly when: <const TCond extends ConditionRefInput>(
    condition: TCond,
  ) => ConditionalDirectTarget<`${TName}#${TRel}`, TCond>;
  readonly from: <const TTupleset extends string>(
    tupleset: TTupleset,
  ) => RelationBuilder<never, never, TtuRefSpec<TTupleset, TRel>, never, never, never>;
}

export interface ObjectRelationTarget<
  TName extends string = string,
  TRel extends string = string,
> {
  readonly kind?: "userset";
  readonly object: TypedObjectInput<TName>;
  readonly relation: TRel;
}

export type TypedObjectInput<T extends string> =
  | `${T}:${string}`
  | ObjectRef<T>;

export type TypedUserForTarget<Target extends string> = Target extends `${infer UT}:*`
  ? `${UT}:*` | WildcardUserRef<UT>
  : Target extends `${infer UT}#${infer UR}`
    ? `${UT}:${string}#${UR}` | UsersetUserRef<UT, UR>
    : `${Target}:${string}` | DirectUserRef<Target>;

export interface DirectRestrictionSpec<
  TTarget extends string = string,
  TCond extends ConditionRefInput | undefined = ConditionRefInput | undefined,
> {
  readonly target: TTarget;
  readonly cond: TCond;
}

type CondNameOf<TCond> = TCond extends ConditionBuilder<infer CName, any>
  ? CName
  : TCond extends string
    ? TCond
    : never;

type CondParamsOf<TCond, TCondMap extends ConditionParamMap> =
  TCond extends ConditionBuilder<any, infer CParams>
    ? InferParamRecord<CParams>
    : TCond extends keyof TCondMap & string
      ? TCondMap[TCond]
      : Readonly<Record<string, unknown>>;

type RestrictionToTuple<
  TType extends string,
  TRel extends string,
  TSpec,
  TCondMap extends ConditionParamMap = {},
> = TSpec extends DirectRestrictionSpec<infer Target, infer Cond>
  ? [Cond] extends [undefined]
    ? {
        readonly object: TypedObjectInput<TType>;
        readonly relation: TRel;
        readonly user: TypedUserForTarget<Target>;
        readonly condition?: never;
      }
    : {
        readonly object: TypedObjectInput<TType>;
        readonly relation: TRel;
        readonly user: TypedUserForTarget<Target>;
        readonly condition: {
          readonly name: CondNameOf<Cond>;
          readonly context?: Partial<CondParamsOf<Cond, TCondMap>>;
        };
      }
  : never;

type RestrictionToRevokeTuple<
  TType extends string,
  TRel extends string,
  TSpec,
> = TSpec extends DirectRestrictionSpec<infer Target, any>
  ? {
      readonly object: TypedObjectInput<TType>;
      readonly relation: TRel;
      readonly user: TypedUserForTarget<Target>;
    }
  : never;

type UnconditionalUserForRestriction<TSpec> = TSpec extends DirectRestrictionSpec<infer Target, infer Cond>
  ? [Cond] extends [undefined]
    ? TypedUserForTarget<Target>
    : never
  : never;

type CondGrantArgsForRestriction<
  TSpec,
  TCondMap extends ConditionParamMap,
> = TSpec extends DirectRestrictionSpec<infer Target, infer Cond>
  ? [Cond] extends [undefined]
    ? never
    : readonly [
        user: TypedUserForTarget<Target>,
        condition: ConditionBinding<CondNameOf<Cond>, CondParamsOf<Cond, TCondMap>>,
      ]
  : never;

type UnconditionalGrantArgs<TSpec> = [UnconditionalUserForRestriction<TSpec>] extends [never]
  ? never
  : readonly [user: UnconditionalUserForRestriction<TSpec>];

type GrantArgsForRestrictions<
  TRestrictions,
  TCondMap extends ConditionParamMap,
> =
  | UnconditionalGrantArgs<TRestrictions>
  | CondGrantArgsForRestriction<TRestrictions, TCondMap>;

type RevokeUserForRestrictions<TRestrictions> = TRestrictions extends DirectRestrictionSpec<
  infer Target,
  any
>
  ? TypedUserForTarget<Target>
  : never;

export type TypedGrantTuple<
  TName extends string,
  TRel extends string,
  TRestrictions,
  TCondMap extends ConditionParamMap = {},
> = RestrictionToTuple<TName, TRel, TRestrictions, TCondMap>;

export type TypedRevokeTuple<
  TName extends string,
  TRel extends string,
  TRestrictions,
> = RestrictionToRevokeTuple<TName, TRel, TRestrictions>;

export interface ObjectRelationInstance<
  TName extends string = string,
  TRel extends string = string,
  TRestrictions extends DirectRestrictionSpec<any, any> = any,
  TCondMap extends ConditionParamMap = {},
> extends ObjectRelationTarget<TName, TRel> {
  readonly kind: "userset";
  readonly object: ObjectRef<TName>;
  readonly grant: (
    ...args: GrantArgsForRestrictions<TRestrictions, TCondMap>
  ) => TypedGrantTuple<TName, TRel, TRestrictions, TCondMap>;
  readonly revoke: (
    user: RevokeUserForRestrictions<TRestrictions>,
  ) => TypedRevokeTuple<TName, TRel, TRestrictions>;
}

export type EntityInstance<
  TName extends string,
  TRels extends Record<string, RelationBuilder<any, any, any, any, any, any>>,
  TCondMap extends ConditionParamMap = {},
> = {
  readonly kind: "direct";
  readonly typeName: TName;
  readonly id: string;
  readonly ref: ObjectRef<TName>;
} & {
  readonly [R in keyof TRels & string]: TRels[R] extends RelationBuilder<
    any,
    any,
    any,
    infer TRestrictions,
    any,
    any
  >
    ? ObjectRelationInstance<TName, R, TRestrictions, TCondMap>
    : never;
};

export interface EntitySelfHandle<TName extends string = string> {
  readonly kind: "warded_entity";
  readonly typeName: TName;
  readonly wildcard: EntityWildcardHandle<TName>;
  readonly when: <const TCond extends ConditionRefInput>(
    condition: TCond,
  ) => ConditionalDirectTarget<TName, TCond>;
  readonly rel: <const TRel extends string>(relation: TRel) => EntityRelationHandle<TName, TRel>;
}

export type EntityHandle<
  TName extends string = string,
  TRels extends Record<string, RelationBuilder<any, any, any, any, any, any>> = Record<
    string,
    RelationBuilder<any, any, any, any, any, any>
  >,
  TCondMap extends ConditionParamMap = {},
> = {
  (id: string): EntityInstance<TName, TRels, TCondMap>;
  readonly kind: "warded_entity";
  readonly typeName: TName;
  readonly relations: TRels;
  readonly wildcard: EntityWildcardHandle<TName>;
  readonly when: <const TCond extends ConditionRefInput>(
    condition: TCond,
  ) => ConditionalDirectTarget<TName, TCond>;
} & {
  readonly [R in keyof TRels & string]: EntityRelationHandle<TName, R>;
};

export interface AnyEntityHandle {
  readonly kind: "warded_entity";
  readonly typeName: string;
  readonly relations: Record<string, RelationBuilder<any, any, any, any, any, any>>;
}

export type DirectTargetInput =
  | string
  | ConditionalDirectTarget<any, any>
  | AnyEntityHandle
  | EntitySelfHandle<any>
  | EntityWildcardHandle<any>
  | EntityRelationHandle<any, any>;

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

type ExtractConditionBuilder<Item> = Item extends ConditionalDirectTarget<any, infer C>
  ? C extends ConditionBuilder<any, any>
    ? C
    : never
  : never;

type ExtractConditionName<Item> = Item extends ConditionalDirectTarget<any, infer C>
  ? CondNameOf<C>
  : never;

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
  TCondNames extends string = string,
  TCondBuilders extends ConditionBuilder<any, any> = ConditionBuilder<any, any>,
> =
  | string
  | RelationBuilder<TDirectTargets, TComputed, TTtu, TRestrictions, TCondNames, TCondBuilders>;

type OperandDirect<Op> = Op extends RelationBuilder<infer D, any, any, any, any, any> ? D : never;
type OperandComputed<Op> = Op extends string
  ? Op
  : Op extends RelationBuilder<any, infer C, any, any, any, any>
    ? C
    : never;
type OperandTtu<Op> = Op extends RelationBuilder<any, any, infer T, any, any, any> ? T : never;
type OperandRestrictions<Op> = Op extends RelationBuilder<any, any, any, infer R, any, any> ? R : never;
type OperandCondNames<Op> = Op extends RelationBuilder<any, any, any, any, infer CN, any> ? CN : never;
type OperandCondBuilders<Op> = Op extends RelationBuilder<any, any, any, any, any, infer CB> ? CB : never;

export interface RelationBuilder<
  TDirectTargets extends string = never,
  TComputed extends string = never,
  TTtu extends TtuRefSpec<any, any> = never,
  TRestrictions extends DirectRestrictionSpec<any, any> = never,
  TCondNames extends string = never,
  TCondBuilders extends ConditionBuilder<any, any> = never,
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
    readonly condNames: TCondNames;
    readonly condBuilders: TCondBuilders;
  };
  or<const Rhs extends RelationOperand<any, any, any, any, any, any>>(
    rhs: Rhs,
  ): RelationBuilder<
    TDirectTargets | OperandDirect<Rhs>,
    TComputed | OperandComputed<Rhs>,
    TTtu | OperandTtu<Rhs>,
    TRestrictions | OperandRestrictions<Rhs>,
    TCondNames | OperandCondNames<Rhs>,
    TCondBuilders | OperandCondBuilders<Rhs>
  >;
  and<const Rhs extends RelationOperand<any, any, any, any, any, any>>(
    rhs: Rhs,
  ): RelationBuilder<
    TDirectTargets | OperandDirect<Rhs>,
    TComputed | OperandComputed<Rhs>,
    TTtu | OperandTtu<Rhs>,
    TRestrictions | OperandRestrictions<Rhs>,
    TCondNames | OperandCondNames<Rhs>,
    TCondBuilders | OperandCondBuilders<Rhs>
  >;
  butNot<const Sub extends RelationOperand<any, any, any, any, any, any>>(
    subtract: Sub,
  ): RelationBuilder<
    TDirectTargets | OperandDirect<Sub>,
    TComputed | OperandComputed<Sub>,
    TTtu | OperandTtu<Sub>,
    TRestrictions | OperandRestrictions<Sub>,
    TCondNames | OperandCondNames<Sub>,
    TCondBuilders | OperandCondBuilders<Sub>
  >;
}

const RELATION_CHAIN = Symbol("warded.relation.chain");

interface RelationChainMeta {
  readonly kind: "union" | "intersection";
  readonly terms: readonly UsersetExpr[];
}

const getChainMeta = (b: RelationBuilder<any, any, any, any, any, any>): RelationChainMeta | undefined =>
  (b as unknown as Record<symbol, RelationChainMeta | undefined>)[RELATION_CHAIN];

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
  op: RelationOperand<any, any, any, any, any, any>,
): RelationBuilder<any, any, any, any, any, any> =>
  typeof op === "string"
    ? makeRelationBuilder({ kind: "computed", relation: op }, [], [])
    : op;

function combineAssociativeBuilders(
  kind: "union" | "intersection",
  builders: readonly RelationBuilder<any, any, any, any, any, any>[],
): RelationBuilder<any, any, any, any, any, any> {
  const terms: UsersetExpr[] = [];
  let restrictions: readonly DirectRestriction[] = [];
  let conditions: readonly ConditionBuilder<any, any>[] = [];

  for (let i = 0; i < builders.length; i++) {
    const b = builders[i]!;
    const meta = getChainMeta(b);
    if (meta && meta.kind === kind) {
      for (let j = 0; j < meta.terms.length; j++) {
        terms.push(meta.terms[j]!);
      }
    } else {
      terms.push(b.rewrite);
    }
    if (terms.length > MAX_DSL_OPERATOR_TERMS) {
      throw new ModelParseError({
        message: `Relation expression exceeds maximum operator terms (${MAX_DSL_OPERATOR_TERMS})`,
      });
    }
    restrictions = mergeRestrictions(restrictions, b.directRestrictions);
    conditions = mergeConditionBuilders(conditions, b.conditions);
  }

  const rewrite = buildBalancedBinaryExpr(kind, terms);
  if (exceedsUsersetExprDepth(rewrite, MAX_DSL_NESTING_DEPTH)) {
    throw new ModelParseError({
      message: `Relation expression exceeds maximum nesting depth (${MAX_DSL_NESTING_DEPTH})`,
    });
  }
  return makeRelationBuilder(rewrite, restrictions, conditions, { kind, terms });
}

function makeRelationBuilder<
  TDirectTargets extends string = never,
  TComputed extends string = never,
  TTtu extends TtuRefSpec<any, any> = never,
  TRestrictions extends DirectRestrictionSpec<any, any> = never,
  TCondNames extends string = never,
  TCondBuilders extends ConditionBuilder<any, any> = never,
>(
  rewrite: UsersetExpr,
  directRestrictions: readonly DirectRestriction[],
  conditions: readonly ConditionBuilder<any, any>[],
  chainMeta?: RelationChainMeta,
): RelationBuilder<TDirectTargets, TComputed, TTtu, TRestrictions, TCondNames, TCondBuilders> {
  const self: RelationBuilder<
    TDirectTargets,
    TComputed,
    TTtu,
    TRestrictions,
    TCondNames,
    TCondBuilders
  > = {
    kind: "warded_relation_builder",
    rewrite,
    directRestrictions,
    conditions,
    or: (rhs) => combineAssociativeBuilders("union", [self, normalizeOperand(rhs)]) as any,
    and: (rhs) => combineAssociativeBuilders("intersection", [self, normalizeOperand(rhs)]) as any,
    butNot: (sub) => {
      const right = normalizeOperand(sub);
      const nextRewrite: UsersetExpr = { kind: "exclusion", base: rewrite, subtract: right.rewrite };
      if (exceedsUsersetExprDepth(nextRewrite, MAX_DSL_NESTING_DEPTH)) {
        throw new ModelParseError({
          message: `Relation expression exceeds maximum nesting depth (${MAX_DSL_NESTING_DEPTH})`,
        });
      }
      return makeRelationBuilder(
        nextRewrite,
        mergeRestrictions(directRestrictions, right.directRestrictions),
        mergeConditionBuilders(conditions, right.conditions),
      );
    },
  };
  if (chainMeta) {
    (self as unknown as Record<symbol, RelationChainMeta>)[RELATION_CHAIN] = chainMeta;
  }
  return self;
}

const makeRelationHandle = <TName extends string, TRel extends string>(
  typeName: TName,
  relation: TRel,
): EntityRelationHandle<TName, TRel> => ({
  kind: "warded_relation_handle",
  typeName,
  relation,
  when: (condRef) => ({
    kind: "warded_conditional_target",
    target: `${typeName}#${relation}`,
    condition: condRef,
  }),
  from: (tupleset) =>
    makeRelationBuilder({ kind: "ttu", tupleset, computedUserset: relation }, [], []),
});

const makeWildcardHandle = <TName extends string>(
  typeName: TName,
): EntityWildcardHandle<TName> => ({
  kind: "wildcard",
  typeName,
  when: (condRef) => ({
    kind: "warded_conditional_target",
    target: `${typeName}:*`,
    condition: condRef,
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

function createEntityHandle(
  name: string,
  rels: Record<string, RelationBuilder<any, any, any, any, any, any>>,
): EntityHandle<any, any, any> {
  if (!isValidRefSegment(name) || /[\s*]/.test(name)) {
    throw new ModelValidationError({
      issues: [`Invalid entity name '${name}'`],
      message: `Invalid entity name '${name}'`,
    });
  }

  const wildcard = makeWildcardHandle(name);
  const whenFn = <const TCond extends ConditionRefInput>(
    condRef: TCond,
  ): ConditionalDirectTarget<string, TCond> => ({
    kind: "warded_conditional_target",
    target: name,
    condition: condRef,
  });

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

  const fn = (id: string): EntityInstance<any, any, any> => {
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
        grant: (userInput: string | UserRef, cond?: TupleCondition): Tuple => {
          const normalized = normalizeUserRef(userInput);
          if (!normalized) {
            throw new ModelParseError({
              message: `Invalid user reference '${String(userInput)}' in ${name}("${id}").${relName}.grant(...)`,
            });
          }
          return cond !== undefined
            ? { object: objRef, relation: relName, user: normalized, condition: cond }
            : { object: objRef, relation: relName, user: normalized };
        },
        revoke: (userInput: string | UserRef): Tuple => {
          const normalized = normalizeUserRef(userInput);
          if (!normalized) {
            throw new ModelParseError({
              message: `Invalid user reference '${String(userInput)}' in ${name}("${id}").${relName}.revoke(...)`,
            });
          }
          return { object: objRef, relation: relName, user: normalized };
        },
      };
    }
    return inst as EntityInstance<any, any, any>;
  };

  Object.defineProperties(fn, {
    kind: { value: "warded_entity", enumerable: true },
    typeName: { value: name, enumerable: true },
    relations: { value: rels, enumerable: true },
    wildcard: { value: wildcard, enumerable: true },
    when: { value: whenFn, enumerable: true },
  });

  for (const relName of relNames) {
    Object.defineProperty(fn, relName, {
      value: makeRelationHandle(name, relName),
      enumerable: true,
    });
  }

  return fn as unknown as EntityHandle<any, any, any>;
}

/**
 * Define a standalone, callable Warded entity handle.
 */
export function entity<const TName extends string>(name: TName): EntityHandle<TName, {}>;
export function entity<
  const TName extends string,
  const TRels extends Record<string, RelationBuilder<any, any, any, any, any, any>> &
    RejectReservedRelationKeys<TRels>,
>(
  name: TName,
  relations: TRels | ((self: EntitySelfHandle<TName>) => TRels),
): EntityHandle<TName, TRels>;
export function entity(
  name: string,
  relationsOrFn?:
    | Record<string, RelationBuilder<any, any, any, any, any, any>>
    | ((self: EntitySelfHandle<any>) => Record<string, RelationBuilder<any, any, any, any, any, any>>),
): EntityHandle<any, any> {
  const wildcard = makeWildcardHandle(name);
  const selfHandle: EntitySelfHandle<string> = {
    kind: "warded_entity",
    typeName: name,
    wildcard,
    when: (condRef) => ({
      kind: "warded_conditional_target",
      target: name,
      condition: condRef,
    }),
    rel: (relation) => makeRelationHandle(name, relation),
  };
  const rels =
    typeof relationsOrFn === "function" ? relationsOrFn(selfHandle) : (relationsOrFn ?? {});
  return createEntityHandle(name, rels);
}

const resolveTargetString = (
  item: DirectTargetInput,
): { target: string; condName?: string; condBuilder?: ConditionBuilder<any, any> } => {
  if (typeof item === "string") return { target: item };
  if (item.kind === "warded_conditional_target") {
    if (typeof item.condition === "string") {
      return { target: item.target, condName: item.condition };
    }
    return { target: item.target, condName: item.condition.name, condBuilder: item.condition };
  }
  if (item.kind === "wildcard") return { target: `${item.typeName}:*` };
  if (item.kind === "warded_relation_handle") return { target: `${item.typeName}#${item.relation}` };
  return { target: item.typeName };
};

/** Attach a CEL condition (by name or `ConditionBuilder`) to a direct, wildcard, or userset target. */
export function when<
  const TTarget extends DirectTargetInput,
  const TCond extends ConditionRefInput,
>(
  target: TTarget,
  condRef: TCond,
): ConditionalDirectTarget<ExtractTargetString<TTarget>, TCond> {
  const resolved = resolveTargetString(target);
  return {
    kind: "warded_conditional_target",
    target: resolved.target as ExtractTargetString<TTarget>,
    condition: condRef,
  };
}

/** Direct assignment `[type, type:*, group#member, Schema.when("type", "cond")]`. */
export function direct<const TItems extends readonly [DirectTargetInput, ...DirectTargetInput[]]>(
  ...items: TItems
): RelationBuilder<
  ExtractTargetString<TItems[number]>,
  never,
  never,
  ExtractRestrictionSpec<TItems[number]>,
  ExtractConditionName<TItems[number]>,
  ExtractConditionBuilder<TItems[number]>
> {
  const restrictions: DirectRestriction[] = [];
  const conditions: ConditionBuilder<any, any>[] = [];
  for (const item of items) {
    const resolved = resolveTargetString(item);
    if (resolved.condName !== undefined) {
      restrictions.push(parseDirectTargetString(resolved.target, resolved.condName));
      if (resolved.condBuilder && !conditions.includes(resolved.condBuilder)) {
        conditions.push(resolved.condBuilder);
      }
    } else {
      restrictions.push(parseDirectTargetString(resolved.target));
    }
  }
  return makeRelationBuilder({ kind: "this" }, restrictions, conditions);
}

/** Reference another relation on the same type (`Schema.computed("owner")`). */
export function computed<const TRel extends string>(
  relation: TRel,
): RelationBuilder<never, TRel, never, never, never, never> {
  return makeRelationBuilder({ kind: "computed", relation }, [], []);
}

/** Inherit `targetRelation` through a tupleset relation on this type (`Schema.from("parent", "viewer")`). */
export function from<const TTupleset extends string, const TTargetRel extends string>(
  tupleset: TTupleset,
  targetRelation: TTargetRel,
): RelationBuilder<never, never, TtuRefSpec<TTupleset, TTargetRel>, never, never, never> {
  return makeRelationBuilder({ kind: "ttu", tupleset, computedUserset: targetRelation }, [], []);
}

/** Reference a relation on the same type or inherit from a tupleset (`Schema.rel("viewer", { from: "parent" })`). */
export function rel<const TRel extends string>(
  relation: TRel,
): RelationBuilder<never, TRel, never, never, never, never>;
export function rel<const TComputed extends string, const TFrom extends string>(
  computedUserset: TComputed,
  options: { readonly from: TFrom },
): RelationBuilder<never, never, TtuRefSpec<TFrom, TComputed>, never, never, never>;
export function rel(
  relation: string,
  options?: { readonly from: string },
): RelationBuilder<any, any, any, any, any, any> {
  return options !== undefined ? from(options.from, relation) : computed(relation);
}

/** Multi-way balanced union (`a or b or ...`). */
export function or<
  const TItems extends readonly [
    RelationOperand<any, any, any, any, any, any>,
    RelationOperand<any, any, any, any, any, any>,
    ...RelationOperand<any, any, any, any, any, any>[],
  ],
>(
  ...items: TItems
): RelationBuilder<
  OperandDirect<TItems[number]>,
  OperandComputed<TItems[number]>,
  OperandTtu<TItems[number]>,
  OperandRestrictions<TItems[number]>,
  OperandCondNames<TItems[number]>,
  OperandCondBuilders<TItems[number]>
> {
  return combineAssociativeBuilders(
    "union",
    items.map((item) => normalizeOperand(item)),
  ) as any;
}

/** Multi-way balanced intersection (`a and b and ...`). */
export function and<
  const TItems extends readonly [
    RelationOperand<any, any, any, any, any, any>,
    RelationOperand<any, any, any, any, any, any>,
    ...RelationOperand<any, any, any, any, any, any>[],
  ],
>(
  ...items: TItems
): RelationBuilder<
  OperandDirect<TItems[number]>,
  OperandComputed<TItems[number]>,
  OperandTtu<TItems[number]>,
  OperandRestrictions<TItems[number]>,
  OperandCondNames<TItems[number]>,
  OperandCondBuilders<TItems[number]>
> {
  return combineAssociativeBuilders(
    "intersection",
    items.map((item) => normalizeOperand(item)),
  ) as any;
}

/** Exclusion (`base but not subtract`). */
export function butNot<
  const TBase extends RelationOperand<any, any, any, any, any, any>,
  const TSub extends RelationOperand<any, any, any, any, any, any>,
>(
  base: TBase,
  subtract: TSub,
): RelationBuilder<
  OperandDirect<TBase | TSub>,
  OperandComputed<TBase | TSub>,
  OperandTtu<TBase | TSub>,
  OperandRestrictions<TBase | TSub>,
  OperandCondNames<TBase | TSub>,
  OperandCondBuilders<TBase | TSub>
> {
  return normalizeOperand(base).butNot(subtract) as any;
}

/* -------------------------------------------------------------------------- */
/*  3. `Schema.define`, `Schema.extend`, `Schema.reduce`, `Schema.diff`       */
/* -------------------------------------------------------------------------- */

export type RelationMap = Record<string, RelationBuilder<any, any, any, any, any, any>>;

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

type InlineCondBuildersOfDef<TDef extends ModelDefinition> = {
  [T in TypeNamesOfDef<TDef>]: {
    [R in RelNamesOfDef<TDef, T>]: TDef[T][R] extends RelationBuilder<
      any,
      any,
      any,
      any,
      any,
      infer CB
    >
      ? CB
      : never;
  }[RelNamesOfDef<TDef, T>];
}[TypeNamesOfDef<TDef>];

type InlineCondMapOfDef<TDef extends ModelDefinition> = [
  InlineCondBuildersOfDef<TDef>,
] extends [never]
  ? {}
  : {
      readonly [C in InlineCondBuildersOfDef<TDef> as C extends ConditionBuilder<infer N, any>
        ? N
        : never]: C extends ConditionBuilder<any, infer P> ? InferParamRecord<P> : Record<string, unknown>;
    };

type MergeCondMaps<A extends Record<string, any>, B extends Record<string, any>> = {
  readonly [K in (keyof A | keyof B) & string]: K extends keyof B
    ? B[K] extends Readonly<Record<string, unknown>>
      ? B[K]
      : Readonly<Record<string, unknown>>
    : K extends keyof A
      ? A[K] extends Readonly<Record<string, unknown>>
        ? A[K]
        : Readonly<Record<string, unknown>>
      : never;
};

type ValidateRelationInDef<
  TDef extends ModelDefinition,
  TCurType extends TypeNamesOfDef<TDef>,
  TRel,
  TValidCondNames extends string,
> = TRel extends RelationBuilder<infer TDirect, infer TComp, infer TTtu, any, infer TCondNames, any>
  ? [Exclude<TDirect, ValidDirectTargetOfDef<TDef>>] extends [never]
    ? [Exclude<TCondNames, TValidCondNames | "$expression">] extends [never]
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
          readonly __wardedError: "Unknown condition name";
          readonly invalidCondition: Exclude<TCondNames, TValidCondNames | "$expression">;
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
  TValidCondNames extends string,
> = TEntry extends {
  readonly kind: "warded_entity";
  readonly typeName: infer EName extends string;
  readonly relations: infer TRels extends RelationMap;
}
  ? EName extends TCurType
    ? {
        readonly [R in keyof TRels]: ValidateRelationInDef<TDef, TCurType, TRels[R], TValidCondNames>;
      } extends TRels
      ? TEntry
      : {
          readonly __wardedError: "Invalid relation inside entity";
          readonly details: {
            readonly [R in keyof TRels]: ValidateRelationInDef<
              TDef,
              TCurType,
              TRels[R],
              TValidCondNames
            >;
          };
        }
    : {
        readonly __wardedError: "Entity key does not match entity typeName";
        readonly key: TCurType;
        readonly entityTypeName: EName;
      }
  : TEntry extends RelationMap
    ? {
        readonly [R in keyof TEntry]: R extends ReservedEntityRelationName
          ? {
              readonly __wardedError: "Relation name collides with reserved entity property";
              readonly reservedName: R;
            }
          : ValidateRelationInDef<TDef, TCurType, TEntry[R], TValidCondNames>;
      }
    : never;

type ValidateModelInput<
  TInput extends ModelInput,
  TValidCondNames extends string,
> = {
  readonly [T in keyof TInput & string]: ValidateEntryInDef<
    NormalizeModelInput<TInput>,
    T,
    TInput[T],
    TValidCondNames
  >;
};

export type SchemaEntities<
  TDef extends ModelDefinition,
  TCondMap extends ConditionParamMap,
> = {
  readonly [T in TypeNamesOfDef<TDef>]: EntityHandle<T, TDef[T], TCondMap>;
};

export type SchemaConditions<TCondMap extends ConditionParamMap> = {
  readonly [C in keyof TCondMap & string]: ConditionHandle<C, TCondMap[C]>;
};

declare const SchemaBrand: unique symbol;

/**
 * Compile-time and runtime validated Warded authorization schema.
 * Exposes the plain serializable `model`, callable `entities`, callable `conditions`,
 * and OpenFGA 1.1 `toDsl()` / `toJson()` exporters.
 */
export interface WardedSchema<
  TDef extends ModelDefinition = ModelDefinition,
  TCondMap extends ConditionParamMap = {},
  TMeta = unknown,
> {
  readonly kind: "warded_schema";
  readonly model: AuthModel;
  readonly entities: SchemaEntities<TDef, TCondMap>;
  readonly conditions: SchemaConditions<TCondMap>;
  readonly toDsl: () => string;
  readonly toJson: () => OpenFgaAuthorizationModelJson;
  readonly [SchemaBrand]?: {
    readonly def: TDef;
    readonly condMap: TCondMap;
    readonly meta: TMeta;
  };
}

const isEntityHandle = (v: unknown): v is AnyEntityHandle =>
  typeof v === "function" && (v as { kind?: unknown }).kind === "warded_entity";

export const isWardedSchema = (v: unknown): v is WardedSchema<any, any> =>
  typeof v === "object" && v !== null && (v as { kind?: unknown }).kind === "warded_schema";

const normalizeModelInputRuntime = (input: ModelInput): ModelDefinition => {
  const out = Object.create(null) as ModelDefinition;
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

interface StoredSchemaMeta {
  readonly def: ModelDefinition;
  readonly condDefs: Readonly<Record<string, ConditionDef>>;
  readonly meta?: unknown;
}

const schemaMetaRegistry = new WeakMap<WardedSchema<any, any>, StoredSchemaMeta>();

export function attachSchemaMeta<S extends WardedSchema<any, any>, TMeta>(
  schema: S,
  meta: TMeta,
): WardedSchema<SchemaDefOf<S>, SchemaCondMapOf<S>, TMeta> {
  const existing = schemaMetaRegistry.get(schema);
  if (existing) {
    schemaMetaRegistry.set(schema, { ...existing, meta });
  }
  return schema as unknown as WardedSchema<SchemaDefOf<S>, SchemaCondMapOf<S>, TMeta>;
}

export function getSchemaMeta(schema: WardedSchema<any, any>): unknown {
  return schemaMetaRegistry.get(schema)?.meta;
}

function buildWardedSchema(
  definition: ModelDefinition,
  declaredConditions: Readonly<Record<string, ConditionDef>>,
  meta?: unknown,
): WardedSchema<any, any> {
  const types: TypeDef[] = [];
  const condMap = Object.create(null) as Record<string, ConditionDef>;

  const registerCondDef = (def: ConditionDef): void => {
    const existing = condMap[def.name];
    if (
      existing &&
      (existing.expression !== def.expression ||
        serializeConditionParams(existing.parameters) !== serializeConditionParams(def.parameters))
    ) {
      throw new ModelValidationError({
        issues: [`Conflicting definitions for condition '${def.name}'`],
        message: `Conflicting definitions for condition '${def.name}'`,
      });
    }
    condMap[def.name] = def;
  };

  for (const [name, def] of Object.entries(declaredConditions)) {
    if (!name || !/^[a-zA-Z_][a-zA-Z0-9_-]*$/.test(name)) {
      throw new ModelValidationError({
        issues: [`Invalid condition name '${name}'`],
        message: `Invalid condition name '${name}'`,
      });
    }
    if (def.name !== name) {
      throw new ModelValidationError({
        issues: [`Condition key '${name}' does not match condition('${def.name}')`],
        message: `Condition key '${name}' does not match condition('${def.name}')`,
      });
    }
    registerCondDef(def);
  }

  for (const [typeName, relMap] of Object.entries(definition)) {
    const relations: RelationDef[] = [];
    for (const [relName, builder] of Object.entries(relMap)) {
      for (const cb of builder.conditions) {
        registerCondDef(cb.def);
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

  const entities = Object.create(null) as Record<string, EntityHandle<any, any, any>>;
  for (const [typeName, relMap] of Object.entries(definition)) {
    entities[typeName] = createEntityHandle(typeName, relMap);
  }

  const conditions = Object.create(null) as Record<string, ConditionHandle<any, any>>;
  for (const [condName, condDef] of Object.entries(condMap)) {
    conditions[condName] = makeCallableCondition(condName, condDef);
  }

  const schema: WardedSchema<any, any> = Object.freeze({
    kind: "warded_schema" as const,
    model,
    entities: Object.freeze(entities),
    conditions: Object.freeze(conditions),
    toDsl: () => formatDsl(model),
    toJson: () => toOpenFgaJson(model),
  });

  schemaMetaRegistry.set(
    schema,
    meta !== undefined
      ? { def: definition, condDefs: condMap, meta }
      : { def: definition, condDefs: condMap },
  );
  return schema;
}

const normalizeConditionsInputRuntime = (
  input?: ConditionsInputMap,
): Readonly<Record<string, ConditionDef>> => {
  const out = Object.create(null) as Record<string, ConditionDef>;
  if (!input) return out;
  for (const [key, entry] of Object.entries(input)) {
    if (entry.kind === "warded_condition_template") {
      out[key] = { name: key, parameters: entry.parameters, expression: entry.expression };
    } else {
      out[key] = entry.def;
    }
  }
  return out;
};

/**
 * Define a compile-time and runtime validated OpenFGA 1.1 authorization schema.
 *
 * Returns a `WardedSchema` carrying the plain `model`, auto-generated callable `entities`,
 * callable `conditions`, and OpenFGA `toDsl()` / `toJson()` exporters.
 */
export function define<
  const TConds extends ConditionsInputMap,
  const TTypes extends ModelInput,
>(config: {
  readonly conditions: TConds;
  readonly types: TTypes &
    ValidateModelInput<
      NoInfer<TTypes>,
      (keyof NoInfer<TConds> & string) |
        (keyof InlineCondMapOfDef<NormalizeModelInput<NoInfer<TTypes>>> & string)
    >;
}): WardedSchema<
  NormalizeModelInput<TTypes>,
  MergeCondMaps<
    InlineCondMapOfDef<NormalizeModelInput<TTypes>>,
    NormalizeConditionsInput<TConds>
  >
>;
export function define<const TTypes extends ModelInput>(config: {
  readonly conditions?: undefined;
  readonly types: TTypes &
    ValidateModelInput<
      NoInfer<TTypes>,
      keyof InlineCondMapOfDef<NormalizeModelInput<NoInfer<TTypes>>> & string
    >;
}): WardedSchema<
  NormalizeModelInput<TTypes>,
  InlineCondMapOfDef<NormalizeModelInput<TTypes>>
>;
export function define(config: {
  readonly conditions?: ConditionsInputMap | undefined;
  readonly types: ModelInput;
}): WardedSchema<any, any> {
  const normalizedTypes = normalizeModelInputRuntime(config.types);
  const declaredConds = normalizeConditionsInputRuntime(config.conditions);
  return buildWardedSchema(normalizedTypes, declaredConds);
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

type ValidateModelExtension<
  TBase extends ModelDefinition,
  TExtInput extends ModelInput,
  TValidCondNames extends string,
> = {
  readonly [T in keyof TExtInput & string]: ValidateEntryInDef<
    MergeModelDefs<TBase, NormalizeModelInput<TExtInput>>,
    T,
    TExtInput[T],
    TValidCondNames
  >;
};

/**
 * Extend an existing `WardedSchema` with new types, relations, overrides, and conditions.
 */
export function extend<
  TBaseDef extends ModelDefinition,
  TBaseConds extends ConditionParamMap,
  TBaseMeta,
  const TExtConds extends ConditionsInputMap,
  const TExtTypes extends ModelInput = {},
>(
  base: WardedSchema<TBaseDef, TBaseConds, TBaseMeta>,
  extension: {
    readonly conditions: TExtConds;
    readonly types?: TExtTypes &
      ValidateModelExtension<
        TBaseDef,
        NoInfer<TExtTypes>,
        (keyof TBaseConds & string) |
          (keyof NoInfer<TExtConds> & string) |
          (keyof InlineCondMapOfDef<NormalizeModelInput<NoInfer<TExtTypes>>> & string)
      >;
  },
): WardedSchema<
  MergeModelDefs<TBaseDef, NormalizeModelInput<TExtTypes>>,
  MergeCondMaps<
    MergeCondMaps<TBaseConds, InlineCondMapOfDef<NormalizeModelInput<TExtTypes>>>,
    NormalizeConditionsInput<TExtConds>
  >,
  TBaseMeta
>;
export function extend<
  TBaseDef extends ModelDefinition,
  TBaseConds extends ConditionParamMap,
  TBaseMeta,
  const TExtTypes extends ModelInput = {},
>(
  base: WardedSchema<TBaseDef, TBaseConds, TBaseMeta>,
  extension: {
    readonly conditions?: undefined;
    readonly types?: TExtTypes &
      ValidateModelExtension<
        TBaseDef,
        NoInfer<TExtTypes>,
        (keyof TBaseConds & string) |
          (keyof InlineCondMapOfDef<NormalizeModelInput<NoInfer<TExtTypes>>> & string)
      >;
  },
): WardedSchema<
  MergeModelDefs<TBaseDef, NormalizeModelInput<TExtTypes>>,
  MergeCondMaps<TBaseConds, InlineCondMapOfDef<NormalizeModelInput<TExtTypes>>>,
  TBaseMeta
>;
export function extend(
  base: WardedSchema<any, any>,
  extension: {
    readonly conditions?: ConditionsInputMap | undefined;
    readonly types?: ModelInput;
  },
): WardedSchema<any, any> {
  const stored = schemaMetaRegistry.get(base);
  if (!stored) {
    throw new ModelValidationError({
      issues: ["Base schema passed to Schema.extend() was not created with Schema.define(), Schema.extend(), or Schema.reduce()"],
      message: "Base schema passed to Schema.extend() was not created with Schema.define(), Schema.extend(), or Schema.reduce()",
    });
  }

  const extDef = extension.types ? normalizeModelInputRuntime(extension.types) : {};
  const mergedDef = Object.create(null) as ModelDefinition;
  for (const [typeName, relMap] of Object.entries(stored.def)) {
    mergedDef[typeName] = { ...relMap };
  }
  for (const [typeName, relMap] of Object.entries(extDef)) {
    mergedDef[typeName] = { ...(mergedDef[typeName] ?? {}), ...relMap };
  }

  const extConds = normalizeConditionsInputRuntime(extension.conditions);
  const mergedConds = Object.create(null) as Record<string, ConditionDef>;
  for (const [k, v] of Object.entries(stored.condDefs)) {
    mergedConds[k] = v;
  }
  for (const [k, v] of Object.entries(extConds)) {
    mergedConds[k] = v;
  }

  return buildWardedSchema(mergedDef, mergedConds, stored.meta) as any;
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

type ValidateReducedDef<
  TDef extends ModelDefinition,
  TValidCondNames extends string,
> = {
  readonly [T in TypeNamesOfDef<TDef>]: {
    readonly [R in keyof TDef[T]]: ValidateRelationInDef<TDef, T, TDef[T][R], TValidCondNames>;
  };
};

type CheckReducedValidity<
  TDef extends ModelDefinition,
  TValidCondNames extends string,
> = ValidateReducedDef<TDef, TValidCondNames> extends TDef
  ? unknown
  : {
      readonly __wardedError: "Reduced schema leaves dangling references; omit dependent types/relations or update them in `replace`";
      readonly details: ValidateReducedDef<TDef, TValidCondNames>;
    };

export interface ReduceSchemaSpec<
  TBase extends ModelDefinition,
  TBaseConds extends ConditionParamMap = {},
  TOmitTypes extends TypeNamesOfDef<TBase> = never,
  TOmitRels extends OmitRelationsMap<TBase> = {},
  TReplace extends Partial<Record<Exclude<TypeNamesOfDef<TBase>, TOmitTypes>, ModelInputEntry>> = {},
  TOmitConds extends keyof TBaseConds & string = never,
> {
  readonly omitTypes?: readonly TOmitTypes[];
  readonly omitRelations?: TOmitRels;
  readonly replace?: TReplace;
  readonly omitConditions?: readonly TOmitConds[];
}

/**
 * Reduce a `WardedSchema` by removing types, relations, or conditions, with compile-time and runtime
 * dangling-reference checks.
 */
export function reduce<
  TBaseDef extends ModelDefinition,
  TBaseConds extends ConditionParamMap,
  TBaseMeta,
  const TOmitTypes extends TypeNamesOfDef<TBaseDef> = never,
  const TOmitRels extends OmitRelationsMap<TBaseDef> = {},
  const TReplace extends Partial<Record<Exclude<TypeNamesOfDef<TBaseDef>, TOmitTypes>, ModelInputEntry>> = {},
  const TOmitConds extends keyof TBaseConds & string = never,
>(
  base: WardedSchema<TBaseDef, TBaseConds, TBaseMeta>,
  spec: ReduceSchemaSpec<TBaseDef, TBaseConds, TOmitTypes, TOmitRels, TReplace, TOmitConds> &
    CheckReducedValidity<
      ReducedModelDef<
        TBaseDef,
        NoInfer<TOmitTypes>,
        NoInfer<TOmitRels>,
        NoInfer<TReplace> extends ModelInput ? NoInfer<TReplace> : {}
      >,
      Exclude<keyof TBaseConds & string, NoInfer<TOmitConds>>
    >,
): WardedSchema<
  ReducedModelDef<
    TBaseDef,
    TOmitTypes,
    TOmitRels,
    TReplace extends ModelInput ? TReplace : {}
  >,
  Omit<TBaseConds, TOmitConds>,
  TBaseMeta
> {
  const stored = schemaMetaRegistry.get(base);
  if (!stored) {
    throw new ModelValidationError({
      issues: ["Base schema passed to Schema.reduce() was not created with Schema.define(), Schema.extend(), or Schema.reduce()"],
      message: "Base schema passed to Schema.reduce() was not created with Schema.define(), Schema.extend(), or Schema.reduce()",
    });
  }

  const omitTypeSet = new Set<string>(spec.omitTypes ?? []);
  const omitRelMap = spec.omitRelations ?? ({} as OmitRelationsMap<TBaseDef>);
  const replaceDef = spec.replace ? normalizeModelInputRuntime(spec.replace as ModelInput) : {};
  const omitCondSet = new Set<string>(spec.omitConditions ?? []);

  const reducedDef = Object.create(null) as ModelDefinition;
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

  const remainingConds = Object.create(null) as Record<string, ConditionDef>;
  for (const [k, v] of Object.entries(stored.condDefs)) {
    if (!omitCondSet.has(k)) remainingConds[k] = v;
  }

  return buildWardedSchema(reducedDef, remainingConds, stored.meta) as any;
}

export interface SchemaDiff {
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

export function diff(
  fromInput: AuthModel | WardedSchema<any, any>,
  toInput: AuthModel | WardedSchema<any, any>,
): SchemaDiff {
  const fromModel = isWardedSchema(fromInput) ? fromInput.model : fromInput;
  const toModel = isWardedSchema(toInput) ? toInput.model : toInput;
  const fromTypes = new Map(fromModel.types.map((td) => [td.name, td]));
  const toTypes = new Map(toModel.types.map((td) => [td.name, td]));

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

  const fromConds = fromModel.conditions ?? {};
  const toConds = toModel.conditions ?? {};
  const addedConditions: string[] = [];
  const removedConditions: string[] = [];
  const changedConditions: string[] = [];

  for (const name of Object.keys(toConds)) {
    if (!Object.hasOwn(fromConds, name)) addedConditions.push(name);
  }
  for (const name of Object.keys(fromConds)) {
    if (!Object.hasOwn(toConds, name)) {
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
/*  4. Type-level extractors & relation-scoped context inference              */
/* -------------------------------------------------------------------------- */

export type SchemaDefOf<S> = S extends WardedSchema<infer TDef, any, any> ? TDef : never;
export type SchemaCondMapOf<S> = S extends WardedSchema<any, infer TCondMap, any> ? TCondMap : {};
export type SchemaMetaOf<S> = S extends WardedSchema<any, any, infer TMeta> ? TMeta : unknown;

export type SchemaTypeName<S extends WardedSchema<any, any>> = TypeNamesOfDef<SchemaDefOf<S>>;

export type SchemaRelationName<
  S extends WardedSchema<any, any>,
  T extends SchemaTypeName<S>,
> = RelNamesOfDef<SchemaDefOf<S>, T>;

export type SchemaTypesWithRelations<S extends WardedSchema<any, any>> = {
  [T in SchemaTypeName<S>]: keyof SchemaDefOf<S>[T] extends never ? never : T;
}[SchemaTypeName<S>];

export type SchemaUserInput<S extends WardedSchema<any, any>> =
  | `${SchemaTypeName<S>}:${string}`
  | `${SchemaTypeName<S>}:*`
  | {
      [T in SchemaTypesWithRelations<S>]: `${T}:${string}#${SchemaRelationName<S, T>}`;
    }[SchemaTypesWithRelations<S>]
  | DirectUserRef<SchemaTypeName<S>>
  | WildcardUserRef<SchemaTypeName<S>>
  | {
      [T in SchemaTypesWithRelations<S>]: UsersetUserRef<T, SchemaRelationName<S, T>>;
    }[SchemaTypesWithRelations<S>];

export type SchemaWriteTuple<S extends WardedSchema<any, any>> = {
  [T in SchemaTypesWithRelations<S>]: {
    [R in SchemaRelationName<S, T>]: SchemaDefOf<S>[T][R] extends RelationBuilder<
      any,
      any,
      any,
      infer TRestrictions,
      any,
      any
    >
      ? RestrictionToTuple<T, R, TRestrictions, SchemaCondMapOf<S>>
      : never;
  }[SchemaRelationName<S, T>];
}[SchemaTypesWithRelations<S>];

export type SchemaRevokeTuple<S extends WardedSchema<any, any>> = {
  [T in SchemaTypesWithRelations<S>]: {
    [R in SchemaRelationName<S, T>]: SchemaDefOf<S>[T][R] extends RelationBuilder<
      any,
      any,
      any,
      infer TRestrictions,
      any,
      any
    >
      ? RestrictionToRevokeTuple<T, R, TRestrictions>
      : never;
  }[SchemaRelationName<S, T>];
}[SchemaTypesWithRelations<S>];

export type SchemaObjectRelationTarget<S extends WardedSchema<any, any>> = {
  [T in SchemaTypesWithRelations<S>]: ObjectRelationTarget<T, SchemaRelationName<S, T>>;
}[SchemaTypesWithRelations<S>];

export type SchemaTypeRelationTarget<S extends WardedSchema<any, any>> = {
  [T in SchemaTypesWithRelations<S>]: EntityRelationHandle<T, SchemaRelationName<S, T>>;
}[SchemaTypesWithRelations<S>];

export type SchemaUserFilterInput<S extends WardedSchema<any, any>> =
  | SchemaTypeName<S>
  | {
      [T in SchemaTypesWithRelations<S>]: `${T}#${SchemaRelationName<S, T>}`;
    }[SchemaTypesWithRelations<S>]
  | {
      [T in SchemaTypeName<S>]: EntityHandle<T, any, any>;
    }[SchemaTypeName<S>]
  | {
      [T in SchemaTypesWithRelations<S>]: EntityRelationHandle<T, SchemaRelationName<S, T>>;
    }[SchemaTypesWithRelations<S>]
  | { readonly typeName: SchemaTypeName<S>; readonly relation?: undefined }
  | {
      [T in SchemaTypesWithRelations<S>]: {
        readonly typeName: T;
        readonly relation: SchemaRelationName<S, T>;
      };
    }[SchemaTypesWithRelations<S>];

/**
 * Narrow the returned `UserRef` union from the exact `filters` tuple passed to `listUsers`.
 */
export type UserRefForFilter<F> = F extends EntityRelationHandle<infer UT, infer UR>
  ? UsersetUserRef<UT, UR>
  : F extends { readonly kind: "warded_entity"; readonly typeName: infer UT extends string }
    ? DirectUserRef<UT> | WildcardUserRef<UT>
    : F extends `${infer UT}#${infer UR}`
      ? UsersetUserRef<UT, UR>
      : F extends { readonly typeName: infer UT extends string; readonly relation: infer UR extends string }
        ? UsersetUserRef<UT, UR>
        : F extends { readonly typeName: infer UT extends string }
          ? DirectUserRef<UT> | WildcardUserRef<UT>
          : F extends string
            ? DirectUserRef<F> | WildcardUserRef<F>
            : UserRef;

type StepDirectTargetsOf<
  TDef extends ModelDefinition,
  T extends TypeNamesOfDef<TDef>,
  R extends string,
> = R extends keyof TDef[T]
  ? TDef[T][R] extends RelationBuilder<infer TD, any, any, any, any, any>
    ? TD
    : never
  : never;

type StepComputedOf<
  TDef extends ModelDefinition,
  T extends TypeNamesOfDef<TDef>,
  R extends string,
> = R extends keyof TDef[T]
  ? TDef[T][R] extends RelationBuilder<any, infer TC, any, any, any, any>
    ? TC
    : never
  : never;

type StepTtuOf<
  TDef extends ModelDefinition,
  T extends TypeNamesOfDef<TDef>,
  R extends string,
> = R extends keyof TDef[T]
  ? TDef[T][R] extends RelationBuilder<any, any, infer TT, any, any, any>
    ? TT
    : never
  : never;

type StepCondNamesOf<
  TDef extends ModelDefinition,
  T extends TypeNamesOfDef<TDef>,
  R extends string,
> = R extends keyof TDef[T]
  ? TDef[T][R] extends RelationBuilder<any, any, any, any, infer TCN, any>
    ? TCN
    : never
  : never;

type NextDepth<D extends readonly unknown[]> = [...D, unknown];

type ReachableConditionsInner<
  TDef extends ModelDefinition,
  T extends TypeNamesOfDef<TDef>,
  R extends string,
  Visited extends string = never,
  Depth extends readonly unknown[] = [],
> = Depth["length"] extends 6
  ? never
  : `${T}#${R}` extends Visited
    ? never
    : R extends keyof TDef[T]
      ?
          | StepCondNamesOf<TDef, T, R>
          | (StepComputedOf<TDef, T, R> extends infer CR extends string
              ? CR extends string
                ? ReachableConditionsInner<TDef, T, CR, Visited | `${T}#${R}`, NextDepth<Depth>>
                : never
              : never)
          | (StepDirectTargetsOf<TDef, T, R> extends infer DT
              ? DT extends `${infer UT}#${infer UR}`
                ? UT extends TypeNamesOfDef<TDef>
                  ? ReachableConditionsInner<TDef, UT, UR, Visited | `${T}#${R}`, NextDepth<Depth>>
                  : never
                : never
              : never)
          | (StepTtuOf<TDef, T, R> extends infer Ttu
              ? Ttu extends TtuRefSpec<infer TS extends string, infer CR extends string>
                ?
                    | StepCondNamesOf<TDef, T, TS>
                    | (StepDirectTargetsOf<TDef, T, TS> extends infer TargetType
                        ? TargetType extends TypeNamesOfDef<TDef>
                          ? ReachableConditionsInner<
                              TDef,
                              TargetType,
                              CR,
                              Visited | `${T}#${R}`,
                              NextDepth<Depth>
                            >
                          : never
                        : never)
                : never
              : never)
      : never;

/**
 * Union of condition names reachable from `(T, R)` across computed relations, userset indirections,
 * and tuple-to-userset edges (bounded to depth 6 with cycle tracking).
 */
export type ReachableConditions<
  S extends WardedSchema<any, any>,
  T extends SchemaTypeName<S>,
  R extends string,
> = ReachableConditionsInner<SchemaDefOf<S>, T, R>;

type MergeParamRecords<U> = {
  readonly [K in U extends unknown ? keyof U : never]?: U extends unknown
    ? K extends keyof U
      ? U[K]
      : never
    : never;
};

/**
 * Relation-scoped CEL condition `context` type for `(T, R)`.
 * Only parameters from conditions reachable from `(T, R)` appear in autocomplete and type checks.
 */
export type ContextFor<
  S extends WardedSchema<any, any>,
  T extends SchemaTypeName<S>,
  R extends string,
> = [ReachableConditions<S, T, R>] extends [never]
  ? Readonly<Record<string, unknown>>
  : [Exclude<ReachableConditions<S, T, R>, "$expression">] extends [never]
    ? Readonly<Record<string, unknown>>
    : "$expression" extends ReachableConditions<S, T, R>
      ? MergeParamRecords<
          SchemaCondMapOf<S>[Exclude<ReachableConditions<S, T, R>, "$expression"> &
            keyof SchemaCondMapOf<S>]
        > &
          Readonly<Record<string, unknown>>
      : MergeParamRecords<
          SchemaCondMapOf<S>[ReachableConditions<S, T, R> & keyof SchemaCondMapOf<S>]
        >;

export type SchemaAnyContext<S extends WardedSchema<any, any>> = keyof SchemaCondMapOf<S> extends never
  ? Readonly<Record<string, unknown>>
  : MergeParamRecords<SchemaCondMapOf<S>[keyof SchemaCondMapOf<S>]> &
      Readonly<Record<string, unknown>>;

export function normalizeUserFilterInput(f: unknown): string | { readonly typeName: string; readonly relation?: string } {
  if (typeof f === "string") return f;
  if (isEntityHandle(f)) return { typeName: f.typeName };
  if (typeof f === "object" && f !== null) {
    const obj = f as { typeName?: unknown; relation?: unknown };
    if (typeof obj.typeName === "string") {
      return typeof obj.relation === "string"
        ? { typeName: obj.typeName, relation: obj.relation }
        : { typeName: obj.typeName };
    }
  }
  return f as string;
}
