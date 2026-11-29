import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Stream from "effect/Stream";
import { CheckCache } from "../cache.ts";
import { createConditionEvaluator } from "../cel.ts";
import {
  ModelParseError,
  ModelValidationError,
  ResolutionTooComplexError,
  StoreError,
  TupleConflictError,
  UnauthorizedError,
  WardedValidationError,
} from "../errors.ts";
import {
  checkStrict,
  checkStrictWithIndex,
  collectReverseReachableObjects,
  DEFAULT_MAX_DEPTH,
  evalCheckWithIndex,
  expandStrict,
  expandWithIndex,
  getOrBuildTupleIndex,
  listObjectsStrict,
  listObjectsStrictWithIndex,
  listUsersStrict,
  listUsersStrictWithIndex,
  validateListObjectsInputs,
  validateTupleAgainstModel,
} from "../eval.ts";
import type {
  BatchCanEntry,
  BatchCanOptions,
  BatchCheckItem,
  BatchCheckOptions,
  BatchCheckRequest,
  BatchCheckResponse,
  BatchCheckSingleResult,
  CheckRequest,
  CheckResponse,
  ExpandRequest,
  ListObjectsRequest,
  ListUsersRequest,
  ReadAssertionsRequest,
  ReadChangesRequest,
  ReadRequest,
  RunAssertionsRequest,
  TypedBatchCheckItem,
  TypedCheckOptions,
  TypedExpandOptions,
  TypedListOptions,
  WriteAssertionsRequest,
  WriteRequest,
} from "../runtime.ts";
import {
  normalizeUserFilterInput,
  type EntityRelationHandle,
  type ObjectRelationTarget,
  type SchemaRelationName,
  type SchemaRevokeTuple,
  type SchemaTypeName,
  type SchemaTypesWithRelations,
  type SchemaUserFilterInput,
  type SchemaUserInput,
  type SchemaWriteTuple,
  type TypedObjectInput,
  type UserRefForFilter,
  type WardedSchema,
} from "../schema.ts";
import type {
  ListStoresOptions,
  PaginationOptions,
  ReadChangesOptions,
  TupleFilter,
  WardedStore,
} from "../store.ts";
import {
  describeRefInput,
  formatObjectRef,
  formatUserRef,
  isValidRefSegment,
  normalizeObjectRef,
  normalizeTupleWithReason,
  normalizeUserRef,
  parseUserFilter,
  type AssertionInput,
  type AssertionResult,
  type AuthModel,
  type CheckOutcome,
  type ConsistencyPreference,
  type ExpandTree,
  type ModelRecord,
  type ObjectRef,
  type StoreRecord,
  type Tuple,
  type TupleChange,
  type TupleInput,
  type UserFilter,
  type UserRef,
} from "../types.ts";
import { parseDslEffect, validateModelEffect } from "./dsl.ts";
import { checkStrictEffect } from "./eval.ts";
import {
  AssertionsStore,
  MemoryStoreLive,
  ModelStore,
  StoreFromBackend,
  StoreRegistry,
  TupleStore,
  WardedBackendFastPath,
  type WardedBackendFastPathShape,
} from "./store.ts";

/* -------------------------------------------------------------------------- */
/*  1. Typed Effect Client interfaces                                         */
/* -------------------------------------------------------------------------- */

export interface EffectTenantClient<S extends WardedSchema<any, any>> {
  readonly tenantId: string;
  readonly schema: S;
  readonly entities: S["entities"];
  readonly conditions: S["conditions"];

  readonly sync: () => Effect.Effect<ModelRecord, ModelParseError | ModelValidationError | StoreError>;

  readonly grant: (
    ...tuples: readonly (SchemaWriteTuple<S> | readonly SchemaWriteTuple<S>[])[]
  ) => Effect.Effect<
    { readonly consistencyToken: number },
    WardedValidationError | TupleConflictError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly revoke: (
    ...tuples: readonly (SchemaRevokeTuple<S> | readonly SchemaRevokeTuple<S>[])[]
  ) => Effect.Effect<
    { readonly consistencyToken: number },
    WardedValidationError | TupleConflictError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly write: (req: {
    readonly writes?: readonly SchemaWriteTuple<S>[];
    readonly deletes?: readonly SchemaRevokeTuple<S>[];
    readonly modelId?: string;
    readonly validate?: boolean;
    readonly onDuplicate?: "ignore" | "error";
    readonly onMissing?: "ignore" | "error";
  }) => Effect.Effect<
    { readonly consistencyToken: number },
    WardedValidationError | TupleConflictError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly read: (req?: {
    readonly user?: SchemaUserInput<S>;
    readonly relation?: string;
    readonly object?: TypedObjectInput<SchemaTypeName<S>>;
    readonly objectType?: SchemaTypeName<S>;
    readonly consistency?: ConsistencyPreference;
    readonly pageSize?: number;
    readonly continuationToken?: string;
  }) => Effect.Effect<
    { readonly tuples: readonly Tuple[]; readonly continuationToken?: string },
    WardedValidationError | StoreError
  >;

  readonly readChanges: (
    options?: ReadChangesOptions,
  ) => Effect.Effect<
    { readonly changes: readonly TupleChange[]; readonly continuationToken?: string },
    WardedValidationError | StoreError
  >;

  readonly can: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    user: SchemaUserInput<S>,
    target: ObjectRelationTarget<T, R>,
    options?: Omit<TypedCheckOptions<S, T, R>, "signal">,
  ) => Effect.Effect<
    boolean,
    WardedValidationError | ResolutionTooComplexError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly check: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    user: SchemaUserInput<S>,
    target: ObjectRelationTarget<T, R>,
    options?: Omit<TypedCheckOptions<S, T, R>, "signal">,
  ) => Effect.Effect<
    CheckResponse,
    WardedValidationError | ResolutionTooComplexError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly assert: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    user: SchemaUserInput<S>,
    target: ObjectRelationTarget<T, R>,
    options?: Omit<TypedCheckOptions<S, T, R>, "signal">,
  ) => Effect.Effect<
    CheckResponse,
    | UnauthorizedError
    | WardedValidationError
    | ResolutionTooComplexError
    | ModelParseError
    | ModelValidationError
    | StoreError
  >;

  readonly batchCan: <const TTargets extends Readonly<Record<string, BatchCanEntry<S>>>>(
    user: SchemaUserInput<S>,
    targets: TTargets,
    options?: Omit<BatchCanOptions<S>, "signal">,
  ) => Effect.Effect<
    { readonly [K in keyof TTargets]: boolean },
    WardedValidationError | ResolutionTooComplexError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly batchCheck: (
    checks: readonly TypedBatchCheckItem<S>[],
    options?: Omit<BatchCheckOptions, "signal">,
  ) => Effect.Effect<
    BatchCheckResponse,
    WardedValidationError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly expand: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    target: ObjectRelationTarget<T, R>,
    options?: Omit<TypedExpandOptions<S>, "signal">,
  ) => Effect.Effect<
    { readonly tree: ExpandTree; readonly consistencyToken: number },
    WardedValidationError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly listObjects: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    user: SchemaUserInput<S>,
    target: EntityRelationHandle<T, R> | { readonly type: T; readonly relation: R },
    options?: Omit<TypedListOptions<S, T, R>, "signal">,
  ) => Effect.Effect<
    {
      readonly ids: readonly string[];
      readonly objects: readonly ObjectRef<T>[];
      readonly consistencyToken: number;
    },
    WardedValidationError | ResolutionTooComplexError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly streamObjects: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    user: SchemaUserInput<S>,
    target: EntityRelationHandle<T, R> | { readonly type: T; readonly relation: R },
    options?: Omit<TypedListOptions<S, T, R>, "signal">,
  ) => Stream.Stream<
    ObjectRef<T>,
    WardedValidationError | ResolutionTooComplexError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly listUsers: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
    const TFilters extends readonly [SchemaUserFilterInput<S>, ...SchemaUserFilterInput<S>[]],
  >(
    target: ObjectRelationTarget<T, R>,
    filters: TFilters,
    options?: Omit<TypedListOptions<S, T, R>, "signal">,
  ) => Effect.Effect<
    {
      readonly ids: readonly string[];
      readonly users: readonly UserRefForFilter<TFilters[number]>[];
      readonly wildcard: boolean;
      readonly consistencyToken: number;
    },
    WardedValidationError | ResolutionTooComplexError | ModelParseError | ModelValidationError | StoreError
  >;

  readonly assertions: {
    readonly write: (
      assertions: readonly AssertionInput[],
      options?: { readonly modelId?: string },
    ) => Effect.Effect<void, WardedValidationError | ModelParseError | ModelValidationError | StoreError>;
    readonly read: (options?: {
      readonly modelId?: string;
    }) => Effect.Effect<
      { readonly modelId: string; readonly assertions: readonly AssertionInput[] },
      WardedValidationError | ModelParseError | ModelValidationError | StoreError
    >;
    readonly run: (options?: {
      readonly modelId?: string;
      readonly maxDepth?: number;
    }) => Effect.Effect<
      {
        readonly modelId: string;
        readonly passed: boolean;
        readonly results: readonly AssertionResult[];
      },
      WardedValidationError | ModelParseError | ModelValidationError | StoreError
    >;
  };
}

export interface EffectWardedClient<S extends WardedSchema<any, any>> extends EffectTenantClient<S> {
  readonly tenant: (tenantId: string) => EffectTenantClient<S>;
  readonly raw: WardedServiceShape;
  readonly stores: {
    readonly create: (name: string, id?: string) => Effect.Effect<StoreRecord, StoreError>;
    readonly get: (storeId: string) => Effect.Effect<StoreRecord | undefined, StoreError>;
    readonly list: (
      options?: ListStoresOptions,
    ) => Effect.Effect<
      { readonly stores: readonly StoreRecord[]; readonly continuationToken?: string },
      WardedValidationError | StoreError
    >;
    readonly delete: (storeId: string) => Effect.Effect<boolean, StoreError>;
  };
}

/* -------------------------------------------------------------------------- */
/*  2. Untyped Effect `Warded` service shape                                  */
/* -------------------------------------------------------------------------- */

export interface WardedServiceShape {
  readonly createStore: (name: string, id?: string) => Effect.Effect<StoreRecord, StoreError>;
  readonly getStore: (storeId: string) => Effect.Effect<StoreRecord | undefined, StoreError>;
  readonly listStores: (
    options?: ListStoresOptions,
  ) => Effect.Effect<
    { readonly stores: readonly StoreRecord[]; readonly continuationToken?: string },
    WardedValidationError | StoreError
  >;
  readonly deleteStore: (storeId: string) => Effect.Effect<boolean, StoreError>;
  readonly writeAuthorizationModel: (
    tenantId: string,
    model: string | AuthModel,
  ) => Effect.Effect<ModelRecord, ModelParseError | ModelValidationError | StoreError>;
  readonly setModel: (
    tenantId: string,
    model: string | AuthModel,
  ) => Effect.Effect<AuthModel, ModelParseError | ModelValidationError | StoreError>;
  readonly readAuthorizationModel: (
    tenantId: string,
    modelId?: string,
  ) => Effect.Effect<ModelRecord | undefined, StoreError>;
  readonly readAuthorizationModels: (
    tenantId: string,
    pagination?: PaginationOptions,
  ) => Effect.Effect<
    { readonly models: readonly ModelRecord[]; readonly continuationToken?: string },
    WardedValidationError | StoreError
  >;
  readonly getModel: (
    tenantId: string,
    modelId?: string,
  ) => Effect.Effect<AuthModel | undefined, StoreError>;
  readonly write: (
    req: WriteRequest,
  ) => Effect.Effect<
    { readonly consistencyToken: number },
    WardedValidationError | TupleConflictError | StoreError
  >;
  readonly read: (
    req: ReadRequest,
  ) => Effect.Effect<
    { readonly tuples: readonly Tuple[]; readonly continuationToken?: string },
    WardedValidationError | StoreError
  >;
  readonly readChanges: (
    req: ReadChangesRequest,
  ) => Effect.Effect<
    { readonly changes: readonly TupleChange[]; readonly continuationToken?: string },
    WardedValidationError | StoreError
  >;
  readonly check: (
    req: CheckRequest,
  ) => Effect.Effect<CheckResponse, WardedValidationError | ResolutionTooComplexError | StoreError>;
  readonly batchCheck: (
    req: BatchCheckRequest,
  ) => Effect.Effect<BatchCheckResponse, WardedValidationError | StoreError>;
  readonly expand: (
    req: ExpandRequest,
  ) => Effect.Effect<
    { readonly tree: ExpandTree; readonly consistencyToken: number },
    WardedValidationError | StoreError
  >;
  readonly allowed: (
    req: CheckRequest,
  ) => Effect.Effect<
    CheckResponse,
    UnauthorizedError | WardedValidationError | ResolutionTooComplexError | StoreError
  >;
  readonly assert: (
    req: CheckRequest,
  ) => Effect.Effect<
    CheckResponse,
    UnauthorizedError | WardedValidationError | ResolutionTooComplexError | StoreError
  >;
  readonly listObjects: (
    req: ListObjectsRequest,
  ) => Effect.Effect<
    { readonly objects: readonly ObjectRef[]; readonly consistencyToken: number },
    WardedValidationError | ResolutionTooComplexError | StoreError
  >;
  readonly streamListObjects: (
    req: ListObjectsRequest,
  ) => Stream.Stream<ObjectRef, WardedValidationError | ResolutionTooComplexError | StoreError>;
  readonly listUsers: (
    req: ListUsersRequest,
  ) => Effect.Effect<
    { readonly users: readonly UserRef[]; readonly consistencyToken: number },
    WardedValidationError | ResolutionTooComplexError | StoreError
  >;
  readonly writeAssertions: (
    req: WriteAssertionsRequest,
  ) => Effect.Effect<void, WardedValidationError | StoreError>;
  readonly readAssertions: (
    req: ReadAssertionsRequest,
  ) => Effect.Effect<
    { readonly modelId: string; readonly assertions: readonly AssertionInput[] },
    WardedValidationError | StoreError
  >;
  readonly runAssertions: (
    req: RunAssertionsRequest,
  ) => Effect.Effect<
    {
      readonly modelId: string;
      readonly passed: boolean;
      readonly results: readonly AssertionResult[];
    },
    WardedValidationError | StoreError
  >;
  readonly forSchema: <S extends WardedSchema<any, any>>(
    schema: S,
    options?: { readonly tenant?: string },
  ) => EffectWardedClient<S>;
}

export class Warded extends Context.Service<Warded, WardedServiceShape>()("warded/Warded") {
  static readonly forSchema = <S extends WardedSchema<any, any>>(
    schema: S,
    options?: { readonly tenant?: string },
  ): Effect.Effect<EffectWardedClient<S>, never, Warded> =>
    Effect.map(Warded, (service) => service.forSchema(schema, options));
}

/* -------------------------------------------------------------------------- */
/*  3. Service & Typed Client implementations                                 */
/* -------------------------------------------------------------------------- */

const parseTupleInputs = (
  inputs: readonly TupleInput[] | undefined,
  errorCode: 2000 | 2027,
  label: string,
): Tuple[] | WardedValidationError => {
  if (!inputs || inputs.length === 0) return [];
  const out: Tuple[] = new Array(inputs.length);
  for (let i = 0; i < inputs.length; i++) {
    const res = normalizeTupleWithReason(inputs[i]!);
    if (!res.ok) {
      return new WardedValidationError({
        code: errorCode,
        message: `Invalid ${label}: ${res.message}`,
      });
    }
    out[i] = res.value;
  }
  return out;
};

const parseContextual = (
  inputs?: readonly TupleInput[],
): Effect.Effect<readonly Tuple[], WardedValidationError> => {
  const res = parseTupleInputs(inputs, 2027, "contextual tuple");
  return res instanceof WardedValidationError ? Effect.fail(res) : Effect.succeed(res);
};

const mapUnexpectedEvalError = (
  e: unknown,
): WardedValidationError | ResolutionTooComplexError | StoreError => {
  if (
    e instanceof WardedValidationError ||
    e instanceof ResolutionTooComplexError ||
    e instanceof StoreError
  ) {
    return e;
  }
  return new StoreError({
    message: `Unexpected authorization evaluation error: ${e instanceof Error ? e.message : String(e)}`,
    cause: e,
  });
};

const wrapEvalErrors = <A>(
  fn: () => A,
): Effect.Effect<A, WardedValidationError | ResolutionTooComplexError | StoreError> =>
  Effect.try({ try: fn, catch: mapUnexpectedEvalError });

const hasRuntimeContext = (ctx?: Readonly<Record<string, unknown>>): boolean =>
  ctx !== undefined && Object.keys(ctx).length > 0;

interface PreparedCheckRequest {
  readonly tenantId: string;
  readonly user: UserRef;
  readonly object: ObjectRef;
  readonly relation: string;
  readonly userRaw: string;
  readonly objectRaw: string;
  readonly contextual: readonly Tuple[];
  readonly context?: Readonly<Record<string, unknown>>;
  readonly modelId?: string;
  readonly minConsistencyToken?: number;
  readonly maxDepth: number;
  readonly canCache: boolean;
}

const prepareCheckRequest = (req: CheckRequest): PreparedCheckRequest | WardedValidationError => {
  const user = normalizeUserRef(req.user);
  const object = normalizeObjectRef(req.object);
  if (!user || !object || !isValidRefSegment(req.relation)) {
    return new WardedValidationError({
      code: 2000,
      message: `Invalid check request tuple (${describeRefInput(req.user)}, ${describeRefInput(req.relation)}, ${describeRefInput(req.object)})`,
    });
  }
  if (
    req.minConsistencyToken !== undefined &&
    (!Number.isSafeInteger(req.minConsistencyToken) || req.minConsistencyToken < 0)
  ) {
    return new WardedValidationError({
      code: 2000,
      message: `Invalid minConsistencyToken '${String(req.minConsistencyToken)}'`,
    });
  }
  const contextual = parseTupleInputs(req.contextualTuples, 2027, "contextual tuple");
  if (contextual instanceof WardedValidationError) return contextual;

  const maxDepth = req.maxDepth ?? DEFAULT_MAX_DEPTH;
  const bypassCache = req.consistency === "HIGHER_CONSISTENCY";
  const canCache = !bypassCache && contextual.length === 0 && !hasRuntimeContext(req.context);
  return {
    tenantId: req.tenantId,
    user,
    object,
    relation: req.relation,
    userRaw: formatUserRef(user),
    objectRaw: formatObjectRef(object),
    contextual,
    ...(req.context !== undefined ? { context: req.context } : {}),
    ...(req.modelId !== undefined ? { modelId: req.modelId } : {}),
    ...(req.minConsistencyToken !== undefined ? { minConsistencyToken: req.minConsistencyToken } : {}),
    maxDepth,
    canCache,
  };
};

const verifyMinConsistency = (
  version: number,
  minConsistencyToken?: number,
): WardedValidationError | undefined => {
  if (minConsistencyToken !== undefined && version < minConsistencyToken) {
    return new WardedValidationError({
      code: 2000,
      message: `Store consistency token (${version}) is behind requested minConsistencyToken (${minConsistencyToken})`,
    });
  }
  return undefined;
};

const modelNotFoundError = (tenantId: string, modelId?: string): WardedValidationError =>
  new WardedValidationError({
    code: 2000,
    message: modelId
      ? `Authorization model '${modelId}' not found for tenant '${tenantId}'`
      : `No authorization model registered for tenant '${tenantId}'`,
  });

const validateWritesAgainstModel = (
  model: AuthModel,
  writes: readonly Tuple[],
): WardedValidationError | StoreError | undefined => {
  try {
    for (let i = 0; i < writes.length; i++) {
      validateTupleAgainstModel(model, writes[i]!, 2000);
    }
    return undefined;
  } catch (e) {
    if (e instanceof WardedValidationError || e instanceof StoreError) return e;
    return new StoreError({
      message: `Unexpected error validating tuples: ${e instanceof Error ? e.message : String(e)}`,
      cause: e,
    });
  }
};

function createEffectTypedClient<S extends WardedSchema<any, any>>(
  service: WardedServiceShape,
  schema: S,
  options?: { readonly tenant?: string },
): EffectWardedClient<S> {
  const defaultTenant = options?.tenant ?? "default";
  const expectedModelKey = JSON.stringify(schema.model);
  const syncedTenants = new Map<string, ModelRecord>();

  const ensureSynced = (
    tenantId: string,
  ): Effect.Effect<ModelRecord, ModelParseError | ModelValidationError | StoreError> =>
    Effect.suspend(() => {
      const cached = syncedTenants.get(tenantId);
      if (cached) return Effect.succeed(cached);
      return Effect.gen(function* () {
        const current = yield* service.readAuthorizationModel(tenantId);
        if (current && JSON.stringify(current.model) === expectedModelKey) {
          syncedTenants.set(tenantId, current);
          return current;
        }
        const written = yield* service.writeAuthorizationModel(tenantId, schema.model);
        syncedTenants.set(tenantId, written);
        return written;
      });
    });

  const makeTenant = (tenantId: string): EffectTenantClient<S> => {
    const sync = () =>
      Effect.suspend(() => {
        syncedTenants.delete(tenantId);
        return ensureSynced(tenantId);
      });

    const write: EffectTenantClient<S>["write"] = (req) =>
      Effect.gen(function* () {
        if (req.modelId === undefined) yield* ensureSynced(tenantId);
        return yield* service.write({
          tenantId,
          ...(req.writes !== undefined ? { writes: req.writes as readonly TupleInput[] } : {}),
          ...(req.deletes !== undefined ? { deletes: req.deletes as readonly TupleInput[] } : {}),
          ...(req.modelId !== undefined ? { modelId: req.modelId } : {}),
          ...(req.validate !== undefined ? { validate: req.validate } : {}),
          ...(req.onDuplicate !== undefined ? { onDuplicate: req.onDuplicate } : {}),
          ...(req.onMissing !== undefined ? { onMissing: req.onMissing } : {}),
        });
      });

    const check: EffectTenantClient<S>["check"] = (user, target, opts) =>
      Effect.gen(function* () {
        if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
        return yield* service.check({
          tenantId,
          user: user as string | UserRef,
          object: target.object,
          relation: target.relation,
          ...(opts?.context !== undefined ? { context: opts.context } : {}),
          ...(opts?.contextualTuples !== undefined
            ? { contextualTuples: opts.contextualTuples as readonly TupleInput[] }
            : {}),
          ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
          ...(opts?.minConsistencyToken !== undefined
            ? { minConsistencyToken: opts.minConsistencyToken }
            : {}),
          ...(opts?.consistency !== undefined ? { consistency: opts.consistency } : {}),
          ...(opts?.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
        });
      });

    const assertFn: EffectTenantClient<S>["assert"] = (user, target, opts) =>
      Effect.gen(function* () {
        if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
        return yield* service.allowed({
          tenantId,
          user: user as string | UserRef,
          object: target.object,
          relation: target.relation,
          ...(opts?.context !== undefined ? { context: opts.context } : {}),
          ...(opts?.contextualTuples !== undefined
            ? { contextualTuples: opts.contextualTuples as readonly TupleInput[] }
            : {}),
          ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
          ...(opts?.minConsistencyToken !== undefined
            ? { minConsistencyToken: opts.minConsistencyToken }
            : {}),
          ...(opts?.consistency !== undefined ? { consistency: opts.consistency } : {}),
          ...(opts?.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
        });
      });

    return {
      tenantId,
      schema,
      entities: schema.entities,
      conditions: schema.conditions,
      sync,
      grant: (...tuples) => write({ writes: tuples.flat() as readonly SchemaWriteTuple<S>[] }),
      revoke: (...tuples) => write({ deletes: tuples.flat() as readonly SchemaRevokeTuple<S>[] }),
      write,
      read: (req) =>
        service.read({
          tenantId,
          ...(req?.user !== undefined ? { user: req.user as string | UserRef } : {}),
          ...(req?.relation !== undefined ? { relation: req.relation } : {}),
          ...(req?.object !== undefined ? { object: req.object as string | ObjectRef } : {}),
          ...(req?.objectType !== undefined ? { objectType: req.objectType } : {}),
          ...(req?.consistency !== undefined ? { consistency: req.consistency } : {}),
          ...(req?.pageSize !== undefined ? { pageSize: req.pageSize } : {}),
          ...(req?.continuationToken !== undefined
            ? { continuationToken: req.continuationToken }
            : {}),
        }),
      readChanges: (opts) =>
        service.readChanges({
          tenantId,
          ...(opts?.type !== undefined ? { type: opts.type } : {}),
          ...(opts?.startTime !== undefined ? { startTime: opts.startTime } : {}),
          ...(opts?.pageSize !== undefined ? { pageSize: opts.pageSize } : {}),
          ...(opts?.continuationToken !== undefined
            ? { continuationToken: opts.continuationToken }
            : {}),
        }),
      can: (user, target, opts) => Effect.map(check(user, target, opts), (r) => r.allowed),
      check,
      assert: assertFn,
      batchCan: (user, targets, opts) =>
        Effect.gen(function* () {
          if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
          const entries = Object.entries(targets as Record<string, any>);
          const checks: BatchCheckItem[] = entries.map(([key, entry]) => {
            const isWrapped =
              entry && typeof entry === "object" && "target" in entry && entry.target !== undefined;
            const target: ObjectRelationTarget<string, string> = isWrapped ? entry.target : entry;
            const mergedContext =
              opts?.context !== undefined || (isWrapped && entry.context !== undefined)
                ? { ...(opts?.context ?? {}), ...(isWrapped ? entry.context : {}) }
                : undefined;
            const mergedTuples =
              opts?.contextualTuples !== undefined || (isWrapped && entry.contextualTuples !== undefined)
                ? [
                    ...((opts?.contextualTuples as readonly TupleInput[] | undefined) ?? []),
                    ...((isWrapped
                      ? (entry.contextualTuples as readonly TupleInput[] | undefined)
                      : undefined) ?? []),
                  ]
                : undefined;
            return {
              correlationId: key,
              user: user as string | UserRef,
              object: target.object,
              relation: target.relation,
              ...(mergedContext !== undefined ? { context: mergedContext } : {}),
              ...(mergedTuples !== undefined && mergedTuples.length > 0
                ? { contextualTuples: mergedTuples }
                : {}),
            };
          });
          const res = yield* service.batchCheck({
            tenantId,
            checks,
            ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
            ...(opts?.minConsistencyToken !== undefined
              ? { minConsistencyToken: opts.minConsistencyToken }
              : {}),
            ...(opts?.consistency !== undefined ? { consistency: opts.consistency } : {}),
            ...(opts?.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
          });
          const out = Object.create(null) as Record<string, boolean>;
          for (const [key] of entries) {
            const item = res.results[key];
            if (!item || "error" in item) {
              const err =
                item && "error" in item
                  ? item.error
                  : { code: 2000, message: `Missing result for '${key}'` };
              if (err.code === 2002) {
                return yield* Effect.fail(
                  new ResolutionTooComplexError({
                    code: 2002,
                    maxDepth: opts?.maxDepth ?? DEFAULT_MAX_DEPTH,
                    message: err.message,
                  }),
                );
              }
              const code =
                err.code === 2021 || err.code === 2022 || err.code === 2027 ? err.code : 2000;
              return yield* Effect.fail(
                new WardedValidationError({ code, message: err.message }),
              );
            }
            out[key] = item.allowed;
          }
          return out as any;
        }),

      batchCheck: (checks, opts) =>
        Effect.gen(function* () {
          if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
          return yield* service.batchCheck({
            tenantId,
            checks: checks.map((item) => {
              const hasTarget = "target" in item && item.target !== undefined;
              const object = hasTarget ? item.target.object : (item as { object: string | ObjectRef }).object;
              const relation = hasTarget ? item.target.relation : (item as { relation: string }).relation;
              return {
                correlationId: item.correlationId,
                user: item.user as string | UserRef,
                object,
                relation,
                ...(item.context !== undefined ? { context: item.context } : {}),
                ...(item.contextualTuples !== undefined
                  ? { contextualTuples: item.contextualTuples as readonly TupleInput[] }
                  : {}),
              };
            }),
            ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
            ...(opts?.minConsistencyToken !== undefined
              ? { minConsistencyToken: opts.minConsistencyToken }
              : {}),
            ...(opts?.consistency !== undefined ? { consistency: opts.consistency } : {}),
            ...(opts?.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
          });
        }),

      expand: (target, opts) =>
        Effect.gen(function* () {
          if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
          return yield* service.expand({
            tenantId,
            object: target.object,
            relation: target.relation,
            ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
            ...(opts?.consistency !== undefined ? { consistency: opts.consistency } : {}),
            ...(opts?.contextualTuples !== undefined
              ? { contextualTuples: opts.contextualTuples as readonly TupleInput[] }
              : {}),
          });
        }),

      listObjects: (user, target, opts) =>
        Effect.gen(function* () {
          if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
          const typeName = "typeName" in target ? target.typeName : target.type;
          const res = yield* service.listObjects({
            tenantId,
            user: user as string | UserRef,
            type: typeName,
            relation: target.relation,
            ...(opts?.context !== undefined ? { context: opts.context } : {}),
            ...(opts?.contextualTuples !== undefined
              ? { contextualTuples: opts.contextualTuples as readonly TupleInput[] }
              : {}),
            ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
            ...(opts?.consistency !== undefined ? { consistency: opts.consistency } : {}),
            ...(opts?.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
          });
          return {
            ids: res.objects.map((o) => o.id),
            objects: res.objects as readonly ObjectRef<any>[],
            consistencyToken: res.consistencyToken,
          };
        }),

      streamObjects: (user, target, opts) =>
        Stream.unwrap(
          Effect.gen(function* () {
            if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
            const typeName = "typeName" in target ? target.typeName : target.type;
            return service.streamListObjects({
              tenantId,
              user: user as string | UserRef,
              type: typeName,
              relation: target.relation,
              ...(opts?.context !== undefined ? { context: opts.context } : {}),
              ...(opts?.contextualTuples !== undefined
                ? { contextualTuples: opts.contextualTuples as readonly TupleInput[] }
                : {}),
              ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
              ...(opts?.consistency !== undefined ? { consistency: opts.consistency } : {}),
              ...(opts?.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
            }) as Stream.Stream<ObjectRef<any>, any>;
          }),
        ),

      listUsers: (target, filters, opts) =>
        Effect.gen(function* () {
          if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
          const res = yield* service.listUsers({
            tenantId,
            object: target.object,
            relation: target.relation,
            filters: filters.map(normalizeUserFilterInput),
            ...(opts?.context !== undefined ? { context: opts.context } : {}),
            ...(opts?.contextualTuples !== undefined
              ? { contextualTuples: opts.contextualTuples as readonly TupleInput[] }
              : {}),
            ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
            ...(opts?.consistency !== undefined ? { consistency: opts.consistency } : {}),
            ...(opts?.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
          });
          const ids: string[] = [];
          let wildcard = false;
          for (const u of res.users) {
            if (u.kind === "direct") ids.push(u.ref.id);
            else if (u.kind === "wildcard") wildcard = true;
          }
          return {
            ids,
            users: res.users as readonly any[],
            wildcard,
            consistencyToken: res.consistencyToken,
          };
        }),

      assertions: {
        write: (assertions, opts) =>
          Effect.gen(function* () {
            if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
            return yield* service.writeAssertions({
              tenantId,
              assertions,
              ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
            });
          }),
        read: (opts) =>
          Effect.gen(function* () {
            if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
            return yield* service.readAssertions({
              tenantId,
              ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
            });
          }),
        run: (opts) =>
          Effect.gen(function* () {
            if (opts?.modelId === undefined) yield* ensureSynced(tenantId);
            return yield* service.runAssertions({
              tenantId,
              ...(opts?.modelId !== undefined ? { modelId: opts.modelId } : {}),
              ...(opts?.maxDepth !== undefined ? { maxDepth: opts.maxDepth } : {}),
            });
          }),
      },
    };
  };

  const defaultClient = makeTenant(defaultTenant);
  const tenantCache = new Map<string, EffectTenantClient<S>>([[defaultTenant, defaultClient]]);

  return {
    ...defaultClient,
    tenant(tenantId: string) {
      let c = tenantCache.get(tenantId);
      if (!c) {
        c = makeTenant(tenantId);
        tenantCache.set(tenantId, c);
      }
      return c;
    },
    raw: service,
    stores: {
      create: (name, id) => service.createStore(name, id),
      get: (storeId) => service.getStore(storeId),
      list: (opts) => service.listStores(opts),
      delete: (storeId) =>
        service.deleteStore(storeId).pipe(
          Effect.tap(() =>
            Effect.sync(() => {
              syncedTenants.delete(storeId);
              tenantCache.delete(storeId);
            }),
          ),
        ),
    },
  };
}

export const makeWardedService = Effect.gen(function* () {
  const storeRegistry = yield* StoreRegistry;
  const tupleStore = yield* TupleStore;
  const modelStore = yield* ModelStore;
  const assertionsStore = yield* AssertionsStore;
  const fastPath = Option.getOrUndefined(yield* Effect.serviceOption(WardedBackendFastPath));

  const cache = new CheckCache();
  const immutableModelCache = new Map<string, Map<string, ModelRecord>>();
  let cachedModelCount = 0;

  const getCachedModel = (tenantId: string, modelId: string): ModelRecord | undefined =>
    immutableModelCache.get(tenantId)?.get(modelId);

  const cacheModelRecord = (record: ModelRecord): void => {
    let tenantMap = immutableModelCache.get(record.tenantId);
    if (!tenantMap) {
      tenantMap = new Map();
      immutableModelCache.set(record.tenantId, tenantMap);
    }
    const existed = tenantMap.has(record.id);
    if (!existed && cachedModelCount >= 2048) {
      for (const [tid, m] of immutableModelCache) {
        const oldest = m.keys().next().value;
        if (oldest !== undefined) {
          m.delete(oldest);
          cachedModelCount--;
          if (m.size === 0) immutableModelCache.delete(tid);
          break;
        }
      }
    }
    tenantMap.set(record.id, record);
    if (!existed) cachedModelCount++;
  };

  const invalidateTenantModels = (tenantId: string): void => {
    const tenantMap = immutableModelCache.get(tenantId);
    if (tenantMap) {
      cachedModelCount -= tenantMap.size;
      immutableModelCache.delete(tenantId);
    }
  };

  const resolveModelById = (
    tenantId: string,
    modelId: string,
  ): Effect.Effect<ModelRecord, WardedValidationError | StoreError> => {
    const cached = getCachedModel(tenantId, modelId);
    if (cached) return Effect.succeed(cached);
    return Effect.flatMap(modelStore.getModel(tenantId, modelId), (record) => {
      if (!record) return Effect.fail(modelNotFoundError(tenantId, modelId));
      cacheModelRecord(record);
      return Effect.succeed(record);
    });
  };

  const requireModelRecord = (
    tenantId: string,
    modelId?: string,
  ): Effect.Effect<ModelRecord, WardedValidationError | StoreError> => {
    if (modelId !== undefined) return resolveModelById(tenantId, modelId);
    return Effect.flatMap(modelStore.getModel(tenantId, undefined), (record) => {
      if (!record) return Effect.fail(modelNotFoundError(tenantId));
      cacheModelRecord(record);
      return Effect.succeed(record);
    });
  };

  const lookupCachedVerdict = (
    prepared: PreparedCheckRequest,
    modelId: string,
    version: number,
  ): CheckResponse | undefined => {
    if (!prepared.canCache) return undefined;
    const hit = cache.lookupRaw(
      prepared.tenantId,
      modelId,
      prepared.userRaw,
      prepared.objectRaw,
      prepared.relation,
      prepared.maxDepth,
      version,
      prepared.minConsistencyToken ?? 0,
    );
    if (!hit) return undefined;
    return {
      allowed: hit.allowed,
      outcome: hit.outcome,
      consistencyToken: hit.version,
      cached: true,
    };
  };

  const storeCachedVerdict = (
    prepared: PreparedCheckRequest,
    modelId: string,
    version: number,
    res: { readonly allowed: boolean; readonly outcome: CheckOutcome },
  ): void => {
    if (!prepared.canCache) return;
    cache.putRaw(prepared.userRaw, prepared.objectRaw, {
      tenantId: prepared.tenantId,
      modelId,
      user: prepared.user,
      object: prepared.object,
      relation: prepared.relation,
      maxDepth: prepared.maxDepth,
      version,
      outcome: res.outcome,
      allowed: res.allowed,
    });
  };

  const checkMemorySync = (
    req: CheckRequest,
    getSnapSync: NonNullable<typeof tupleStore.getSnapshotIndexSync>,
    getModelSync: NonNullable<typeof modelStore.getModelSync>,
  ): Effect.Effect<CheckResponse, WardedValidationError | ResolutionTooComplexError | StoreError> =>
    Effect.suspend(() => {
      const prepared = prepareCheckRequest(req);
      if (prepared instanceof WardedValidationError) return Effect.fail(prepared);

      const modelRecord = getModelSync(prepared.tenantId, prepared.modelId);
      if (!modelRecord) return Effect.fail(modelNotFoundError(prepared.tenantId, prepared.modelId));

      const { index, version } = getSnapSync(prepared.tenantId);
      const consistencyErr = verifyMinConsistency(version, prepared.minConsistencyToken);
      if (consistencyErr) return Effect.fail(consistencyErr);

      const hit = lookupCachedVerdict(prepared, modelRecord.id, version);
      if (hit) return Effect.succeed(hit);

      try {
        const res = checkStrictWithIndex(
          modelRecord.model,
          index,
          prepared.user,
          prepared.object,
          prepared.relation,
          prepared.contextual,
          prepared.maxDepth,
          prepared.context,
        );
        storeCachedVerdict(prepared, modelRecord.id, version, res);
        return Effect.succeed({
          allowed: res.allowed,
          outcome: res.outcome,
          consistencyToken: version,
          cached: false,
        });
      } catch (e) {
        return Effect.fail(mapUnexpectedEvalError(e));
      }
    });

  const checkMemoryAsync = (
    prepared: PreparedCheckRequest,
    getSnapshotIndex: NonNullable<typeof tupleStore.getSnapshotIndex>,
  ): Effect.Effect<CheckResponse, WardedValidationError | ResolutionTooComplexError | StoreError> =>
    Effect.gen(function* () {
      const modelRecord = yield* requireModelRecord(prepared.tenantId, prepared.modelId);
      const { index, version } = yield* getSnapshotIndex(prepared.tenantId);
      const consistencyErr = verifyMinConsistency(version, prepared.minConsistencyToken);
      if (consistencyErr) return yield* Effect.fail(consistencyErr);

      const hit = lookupCachedVerdict(prepared, modelRecord.id, version);
      if (hit) return hit;

      const res = yield* wrapEvalErrors(() =>
        checkStrictWithIndex(
          modelRecord.model,
          index,
          prepared.user,
          prepared.object,
          prepared.relation,
          prepared.contextual,
          prepared.maxDepth,
          prepared.context,
        ),
      );
      storeCachedVerdict(prepared, modelRecord.id, version, res);
      return {
        allowed: res.allowed,
        outcome: res.outcome,
        consistencyToken: version,
        cached: false,
      };
    });

  const finalizeRemoteCheck = (
    prepared: PreparedCheckRequest,
    modelRecord: ModelRecord,
    indexed: { readonly allowed: boolean; readonly outcome: CheckOutcome },
    baseVersion: number,
    readOutsideInitialSnapshot: boolean,
  ): Effect.Effect<CheckResponse, WardedValidationError | ResolutionTooComplexError | StoreError> =>
    Effect.gen(function* () {
      let finalRes: { readonly allowed: boolean; readonly outcome: CheckOutcome } = indexed;
      let finalVersion = baseVersion;

      if (readOutsideInitialSnapshot) {
        const versionAfter = yield* tupleStore.getVersion(prepared.tenantId);
        if (versionAfter !== baseVersion) {
          const snapshot = yield* tupleStore.readTuples(prepared.tenantId);
          finalRes = yield* wrapEvalErrors(() =>
            checkStrict(
              modelRecord.model,
              snapshot.tuples,
              prepared.user,
              prepared.object,
              prepared.relation,
              prepared.contextual,
              prepared.maxDepth,
              prepared.context,
            ),
          );
          finalVersion = snapshot.version;
        }
      }

      const consistencyErr = verifyMinConsistency(finalVersion, prepared.minConsistencyToken);
      if (consistencyErr) return yield* Effect.fail(consistencyErr);

      storeCachedVerdict(prepared, modelRecord.id, finalVersion, finalRes);
      return {
        allowed: finalRes.allowed,
        outcome: finalRes.outcome,
        consistencyToken: finalVersion,
        cached: false,
      };
    });

  const checkWithFastPath = (
    prepared: PreparedCheckRequest,
    readCheckBootstrap: NonNullable<WardedBackendFastPathShape["readCheckBootstrap"]>,
    readVersionAndLatestModelId: WardedBackendFastPathShape["readVersionAndLatestModelId"],
  ): Effect.Effect<CheckResponse, WardedValidationError | ResolutionTooComplexError | StoreError> =>
    Effect.gen(function* () {
      if (prepared.canCache && cache.hasTenant(prepared.tenantId) && readVersionAndLatestModelId) {
        const meta = yield* readVersionAndLatestModelId(
          prepared.tenantId,
          prepared.modelId === undefined,
        );
        const consistencyErr = verifyMinConsistency(meta.version, prepared.minConsistencyToken);
        if (consistencyErr) return yield* Effect.fail(consistencyErr);

        const effectiveModelId = prepared.modelId ?? meta.modelId;
        if (effectiveModelId !== undefined) {
          const hit = lookupCachedVerdict(prepared, effectiveModelId, meta.version);
          if (hit) return hit;
        }
      }

      const boot = yield* readCheckBootstrap(
        prepared.tenantId,
        prepared.object,
        prepared.relation,
        prepared.modelId,
      );
      const effectiveModelId = prepared.modelId ?? boot.modelId;
      if (!effectiveModelId) {
        return yield* Effect.fail(modelNotFoundError(prepared.tenantId));
      }
      const modelRecord = yield* resolveModelById(prepared.tenantId, effectiveModelId);

      const hit = lookupCachedVerdict(prepared, modelRecord.id, boot.version);
      if (hit) return hit;

      const indexed = yield* checkStrictEffect(
        modelRecord.model,
        (o, r) => tupleStore.readTuplesByObjectRelation(prepared.tenantId, o, r),
        prepared.user,
        prepared.object,
        prepared.relation,
        prepared.contextual,
        prepared.maxDepth,
        prepared.context,
        [{ object: prepared.object, relation: prepared.relation, tuples: boot.tuples }],
      );

      return yield* finalizeRemoteCheck(
        prepared,
        modelRecord,
        indexed,
        boot.version,
        indexed.fetchedBuckets > 1,
      );
    });

  const checkGenericRemote = (
    prepared: PreparedCheckRequest,
  ): Effect.Effect<CheckResponse, WardedValidationError | ResolutionTooComplexError | StoreError> =>
    Effect.gen(function* () {
      const modelRecord = yield* requireModelRecord(prepared.tenantId, prepared.modelId);
      const versionBefore = yield* tupleStore.getVersion(prepared.tenantId);

      const hit = lookupCachedVerdict(prepared, modelRecord.id, versionBefore);
      if (hit) return hit;

      const indexed = yield* checkStrictEffect(
        modelRecord.model,
        (o, r) => tupleStore.readTuplesByObjectRelation(prepared.tenantId, o, r),
        prepared.user,
        prepared.object,
        prepared.relation,
        prepared.contextual,
        prepared.maxDepth,
        prepared.context,
      );

      return yield* finalizeRemoteCheck(
        prepared,
        modelRecord,
        indexed,
        versionBefore,
        indexed.fetchedBuckets > 0,
      );
    });

  const writeAuthorizationModel: WardedServiceShape["writeAuthorizationModel"] = (
    tenantId,
    modelOrDsl,
  ) =>
    Effect.gen(function* () {
      const dsl = typeof modelOrDsl === "string" ? modelOrDsl : undefined;
      const parsed = typeof modelOrDsl === "string" ? yield* parseDslEffect(modelOrDsl) : modelOrDsl;
      const validated = yield* validateModelEffect(parsed);
      const record = yield* modelStore.writeModel(tenantId, validated, dsl);
      cacheModelRecord(record);
      cache.invalidateTenant(tenantId);
      return record;
    });

  const check: WardedServiceShape["check"] = (req) => {
    if (tupleStore.getSnapshotIndexSync && modelStore.getModelSync) {
      return checkMemorySync(req, tupleStore.getSnapshotIndexSync, modelStore.getModelSync);
    }
    return Effect.suspend(() => {
      const prepared = prepareCheckRequest(req);
      if (prepared instanceof WardedValidationError) return Effect.fail(prepared);
      if (tupleStore.getSnapshotIndex) {
        return checkMemoryAsync(prepared, tupleStore.getSnapshotIndex);
      }
      if (fastPath?.readCheckBootstrap) {
        return checkWithFastPath(
          prepared,
          fastPath.readCheckBootstrap,
          fastPath.readVersionAndLatestModelId,
        );
      }
      return checkGenericRemote(prepared);
    });
  };

  const allowed: WardedServiceShape["allowed"] = (req) =>
    Effect.gen(function* () {
      const res = yield* check(req);
      if (!res.allowed) {
        const userStr = typeof req.user === "string" ? req.user : formatUserRef(req.user);
        const objStr = typeof req.object === "string" ? req.object : formatObjectRef(req.object);
        return yield* Effect.fail(
          new UnauthorizedError({
            user: userStr,
            relation: req.relation,
            object: objStr,
            message: `Access denied: ${userStr} lacks '${req.relation}' on ${objStr}`,
          }),
        );
      }
      return res;
    });

  const service: WardedServiceShape = {
    createStore: (name, id) => storeRegistry.createStore(name, id),
    getStore: (storeId) => storeRegistry.getStore(storeId),
    listStores: (options) => storeRegistry.listStores(options),
    deleteStore: (storeId) =>
      Effect.gen(function* () {
        if (fastPath?.deleteStoreAtomic) {
          const existed = yield* fastPath.deleteStoreAtomic(storeId);
          if (existed) {
            invalidateTenantModels(storeId);
            cache.invalidateTenant(storeId);
          }
          return existed;
        }
        const existing = yield* storeRegistry.getStore(storeId);
        if (!existing) return false;
        yield* tupleStore.purgeTenant(storeId);
        yield* modelStore.purgeTenant(storeId);
        yield* assertionsStore.purgeTenant(storeId);
        const deleted = yield* storeRegistry.deleteStore(storeId);
        invalidateTenantModels(storeId);
        cache.invalidateTenant(storeId);
        return deleted;
      }),

    writeAuthorizationModel,
    setModel: (tenantId, modelOrDsl) =>
      writeAuthorizationModel(tenantId, modelOrDsl).pipe(Effect.map((r) => r.model)),
    readAuthorizationModel: (tenantId, modelId) => modelStore.getModel(tenantId, modelId),
    readAuthorizationModels: (tenantId, pagination) => modelStore.listModels(tenantId, pagination),
    getModel: (tenantId, modelId) =>
      modelStore.getModel(tenantId, modelId).pipe(Effect.map((r) => r?.model)),

    write: (req) =>
      Effect.suspend(() => {
        const writes = parseTupleInputs(req.writes, 2000, "tuple");
        if (writes instanceof WardedValidationError) return Effect.fail(writes);
        const deletes = parseTupleInputs(req.deletes, 2000, "tuple");
        if (deletes instanceof WardedValidationError) return Effect.fail(deletes);

        const mutateAndInvalidate = () =>
          Effect.map(
            tupleStore.mutate(req.tenantId, {
              writes,
              deletes,
              ...(req.onDuplicate !== undefined ? { onDuplicate: req.onDuplicate } : {}),
              ...(req.onMissing !== undefined ? { onMissing: req.onMissing } : {}),
            }),
            ({ version }) => {
              cache.invalidateTenant(req.tenantId);
              return { consistencyToken: version };
            },
          );

        if (req.validate === false || writes.length === 0) {
          return mutateAndInvalidate();
        }

        if (modelStore.getModelSync) {
          const modelRecord = modelStore.getModelSync(req.tenantId, req.modelId);
          if (!modelRecord) return Effect.fail(modelNotFoundError(req.tenantId, req.modelId));
          const validationErr = validateWritesAgainstModel(modelRecord.model, writes);
          if (validationErr) return Effect.fail(validationErr);
          return mutateAndInvalidate();
        }

        return Effect.gen(function* () {
          const modelRecord = yield* requireModelRecord(req.tenantId, req.modelId);
          const validationErr = validateWritesAgainstModel(modelRecord.model, writes);
          if (validationErr) return yield* Effect.fail(validationErr);
          return yield* mutateAndInvalidate();
        });
      }),

    read: (req) =>
      Effect.gen(function* () {
        let user: UserRef | undefined;
        let object: ObjectRef | undefined;
        if (req.user !== undefined) {
          user = normalizeUserRef(req.user);
          if (!user) {
            return yield* Effect.fail(
              new WardedValidationError({
                code: 2000,
                message: `Invalid user filter ${describeRefInput(req.user)}`,
              }),
            );
          }
        }
        if (req.object !== undefined) {
          object = normalizeObjectRef(req.object);
          if (!object) {
            return yield* Effect.fail(
              new WardedValidationError({
                code: 2000,
                message: `Invalid object filter ${describeRefInput(req.object)}`,
              }),
            );
          }
        }
        const filter: TupleFilter = {
          ...(user !== undefined ? { user } : {}),
          ...(req.relation !== undefined ? { relation: req.relation } : {}),
          ...(object !== undefined ? { object } : {}),
          ...(req.objectType !== undefined ? { objectType: req.objectType } : {}),
        };
        const pagination: PaginationOptions = {
          ...(req.pageSize !== undefined ? { pageSize: req.pageSize } : {}),
          ...(req.continuationToken !== undefined
            ? { continuationToken: req.continuationToken }
            : {}),
        };
        return yield* tupleStore.readTuplesFiltered(req.tenantId, filter, pagination);
      }),

    readChanges: (req) =>
      tupleStore.readChanges(req.tenantId, {
        ...(req.type !== undefined ? { type: req.type } : {}),
        ...(req.startTime !== undefined ? { startTime: req.startTime } : {}),
        ...(req.pageSize !== undefined ? { pageSize: req.pageSize } : {}),
        ...(req.continuationToken !== undefined ? { continuationToken: req.continuationToken } : {}),
      }),

    check,
    allowed,
    assert: allowed,

    batchCheck: (req) =>
      Effect.gen(function* () {
        if (
          req.minConsistencyToken !== undefined &&
          (!Number.isSafeInteger(req.minConsistencyToken) || req.minConsistencyToken < 0)
        ) {
          return yield* Effect.fail(
            new WardedValidationError({
              code: 2000,
              message: `Invalid minConsistencyToken '${String(req.minConsistencyToken)}'`,
            }),
          );
        }
        if (!Array.isArray(req.checks)) {
          return yield* Effect.fail(
            new WardedValidationError({ code: 2000, message: "BatchCheck checks must be an array" }),
          );
        }
        const seenCorrelationIds = new Set<string>();
        for (let i = 0; i < req.checks.length; i++) {
          const item = req.checks[i];
          if (!item || typeof item !== "object") {
            return yield* Effect.fail(
              new WardedValidationError({
                code: 2000,
                message: `Invalid BatchCheck item at index ${i}: expected object`,
              }),
            );
          }
          if (typeof item.correlationId !== "string" || !item.correlationId) {
            return yield* Effect.fail(
              new WardedValidationError({
                code: 2000,
                message: "BatchCheck correlationId must be a non-empty string",
              }),
            );
          }
          if (seenCorrelationIds.has(item.correlationId)) {
            return yield* Effect.fail(
              new WardedValidationError({
                code: 2000,
                message: `Duplicate BatchCheck correlationId '${item.correlationId}'`,
              }),
            );
          }
          seenCorrelationIds.add(item.correlationId);
        }

        const modelRecord = yield* requireModelRecord(req.tenantId, req.modelId);
        const snap = tupleStore.getSnapshotIndex
          ? yield* tupleStore.getSnapshotIndex(req.tenantId)
          : yield* Effect.map(tupleStore.readTuples(req.tenantId), (s) => ({
              index: getOrBuildTupleIndex(s.tuples),
              version: s.version,
            }));
        const consistencyErr = verifyMinConsistency(snap.version, req.minConsistencyToken);
        if (consistencyErr) return yield* Effect.fail(consistencyErr);

        const maxDepth = req.maxDepth ?? DEFAULT_MAX_DEPTH;
        const results = Object.create(null) as Record<string, BatchCheckSingleResult>;

        for (const item of req.checks) {
          const user = normalizeUserRef(item.user);
          const object = normalizeObjectRef(item.object);
          if (!user || !object || !isValidRefSegment(item.relation)) {
            results[item.correlationId] = {
              error: {
                code: 2000,
                message: `Invalid tuple (${describeRefInput(item.user)}, ${describeRefInput(item.relation)}, ${describeRefInput(item.object)})`,
              },
            };
            continue;
          }
          const contextual = parseTupleInputs(item.contextualTuples, 2027, "contextual tuple");
          if (contextual instanceof WardedValidationError) {
            results[item.correlationId] = {
              error: { code: contextual.code, message: contextual.message },
            };
            continue;
          }
          try {
            const res = checkStrictWithIndex(
              modelRecord.model,
              snap.index,
              user,
              object,
              item.relation,
              contextual,
              maxDepth,
              item.context,
            );
            results[item.correlationId] = { allowed: res.allowed, outcome: res.outcome };
          } catch (err) {
            if (err instanceof WardedValidationError || err instanceof ResolutionTooComplexError) {
              results[item.correlationId] = { error: { code: err.code, message: err.message } };
            } else {
              return yield* Effect.fail(
                new StoreError({
                  message: `Unexpected error during batchCheck item '${item.correlationId}'`,
                  cause: err,
                }),
              );
            }
          }
        }

        return { consistencyToken: snap.version, results };
      }),

    expand: (req) =>
      Effect.gen(function* () {
        const object = normalizeObjectRef(req.object);
        if (!object || !isValidRefSegment(req.relation)) {
          return yield* Effect.fail(
            new WardedValidationError({
              code: 2000,
              message: `Invalid expand target (${describeRefInput(req.object)}, ${describeRefInput(req.relation)})`,
            }),
          );
        }
        const contextual = yield* parseContextual(req.contextualTuples);
        const modelRecord = yield* requireModelRecord(req.tenantId, req.modelId);
        if (tupleStore.getSnapshotIndex) {
          const { index, version } = yield* tupleStore.getSnapshotIndex(req.tenantId);
          const ctxIndex = contextual.length > 0 ? getOrBuildTupleIndex(contextual) : undefined;
          const tree = yield* Effect.try({
            try: () => expandWithIndex(modelRecord.model, index, ctxIndex, object, req.relation),
            catch: (e) =>
              e instanceof WardedValidationError
                ? e
                : new StoreError({ message: "Unexpected expand evaluation error", cause: e }),
          });
          return { tree, consistencyToken: version };
        }
        const snapshot = yield* tupleStore.readTuples(req.tenantId);
        const allTuples = contextual.length > 0 ? [...snapshot.tuples, ...contextual] : snapshot.tuples;
        const tree = yield* Effect.try({
          try: () => expandStrict(modelRecord.model, allTuples, object, req.relation),
          catch: (e) =>
            e instanceof WardedValidationError
              ? e
              : new StoreError({ message: "Unexpected expand evaluation error", cause: e }),
        });
        return { tree, consistencyToken: snapshot.version };
      }),

    listObjects: (req) =>
      Effect.gen(function* () {
        const user = normalizeUserRef(req.user);
        if (!user) {
          return yield* Effect.fail(
            new WardedValidationError({
              code: 2000,
              message: `Invalid user reference ${describeRefInput(req.user)}`,
            }),
          );
        }
        const contextual = yield* parseContextual(req.contextualTuples);
        const modelRecord = yield* requireModelRecord(req.tenantId, req.modelId);
        if (tupleStore.getSnapshotIndex) {
          const { index, version } = yield* tupleStore.getSnapshotIndex(req.tenantId);
          const objects = yield* wrapEvalErrors(() =>
            listObjectsStrictWithIndex(
              modelRecord.model,
              index,
              user,
              req.type,
              req.relation,
              contextual,
              req.maxDepth ?? DEFAULT_MAX_DEPTH,
              req.context,
            ),
          );
          return { objects, consistencyToken: version };
        }
        const snapshot = yield* tupleStore.readTuples(req.tenantId);
        const objects = yield* wrapEvalErrors(() =>
          listObjectsStrict(
            modelRecord.model,
            snapshot.tuples,
            user,
            req.type,
            req.relation,
            contextual,
            req.maxDepth ?? DEFAULT_MAX_DEPTH,
            req.context,
          ),
        );
        return { objects, consistencyToken: snapshot.version };
      }),

    streamListObjects: (req) =>
      Stream.unwrap(
        Effect.gen(function* () {
          const user = normalizeUserRef(req.user);
          if (!user) {
            return yield* Effect.fail(
              new WardedValidationError({
                code: 2000,
                message: `Invalid user reference ${describeRefInput(req.user)}`,
              }),
            );
          }
          const contextual = yield* parseContextual(req.contextualTuples);
          const modelRecord = yield* requireModelRecord(req.tenantId, req.modelId);
          const maxDepth = req.maxDepth ?? DEFAULT_MAX_DEPTH;
          yield* wrapEvalErrors(() =>
            validateListObjectsInputs(modelRecord.model, user, req.type, req.relation, contextual),
          );
          const snapshot = yield* tupleStore.readTuples(req.tenantId);
          const snapIndex = getOrBuildTupleIndex(snapshot.tuples);
          const ctxIndex = contextual.length > 0 ? getOrBuildTupleIndex(contextual) : undefined;
          const { evalCond, getLastError } = createConditionEvaluator(
            modelRecord.model,
            req.context,
          );
          const candidates = collectReverseReachableObjects(
            modelRecord.model,
            snapIndex,
            ctxIndex,
            user,
            req.type,
            req.relation,
          );

          return Stream.fromIterable(candidates).pipe(
            Stream.mapEffect((obj) =>
              wrapEvalErrors(() => {
                const outcome = evalCheckWithIndex(
                  modelRecord.model,
                  snapIndex,
                  ctxIndex,
                  evalCond,
                  maxDepth,
                  user,
                  obj,
                  req.relation,
                );
                if (outcome === "depthExceeded") {
                  throw new ResolutionTooComplexError({
                    code: 2002,
                    maxDepth,
                    message: `Resolution exceeded max depth (${maxDepth})`,
                  });
                }
                if (outcome === "conditionError") {
                  throw new WardedValidationError({
                    code: 2000,
                    message: getLastError() ?? "Condition evaluation failed",
                  });
                }
                return outcome === "allowed" ? obj : undefined;
              }),
            ),
            Stream.filter((o): o is ObjectRef => o !== undefined),
          );
        }),
      ),

    listUsers: (req) =>
      Effect.gen(function* () {
        const object = normalizeObjectRef(req.object);
        if (!object) {
          return yield* Effect.fail(
            new WardedValidationError({
              code: 2000,
              message: `Invalid object reference ${describeRefInput(req.object)}`,
            }),
          );
        }
        if (!Array.isArray(req.filters)) {
          return yield* Effect.fail(
            new WardedValidationError({ code: 2021, message: "Invalid user filters: expected array" }),
          );
        }
        const filters: UserFilter[] = [];
        for (const raw of req.filters) {
          const parsed = parseUserFilter(raw);
          if (!parsed) {
            return yield* Effect.fail(
              new WardedValidationError({
                code: 2021,
                message: `Invalid user filter ${describeRefInput(raw)}`,
              }),
            );
          }
          filters.push(parsed);
        }
        const contextual = yield* parseContextual(req.contextualTuples);
        const modelRecord = yield* requireModelRecord(req.tenantId, req.modelId);
        if (tupleStore.getSnapshotIndex) {
          const { index, version } = yield* tupleStore.getSnapshotIndex(req.tenantId);
          const users = yield* wrapEvalErrors(() =>
            listUsersStrictWithIndex(
              modelRecord.model,
              index,
              object,
              req.relation,
              filters,
              contextual,
              req.maxDepth ?? DEFAULT_MAX_DEPTH,
              req.context,
            ),
          );
          return { users, consistencyToken: version };
        }
        const snapshot = yield* tupleStore.readTuples(req.tenantId);
        const users = yield* wrapEvalErrors(() =>
          listUsersStrict(
            modelRecord.model,
            snapshot.tuples,
            object,
            req.relation,
            filters,
            contextual,
            req.maxDepth ?? DEFAULT_MAX_DEPTH,
            req.context,
          ),
        );
        return { users, consistencyToken: snapshot.version };
      }),

    writeAssertions: (req) =>
      Effect.gen(function* () {
        const modelRecord = yield* requireModelRecord(req.tenantId, req.modelId);
        yield* assertionsStore.writeAssertions(req.tenantId, modelRecord.id, req.assertions);
      }),

    readAssertions: (req) =>
      Effect.gen(function* () {
        const modelRecord = yield* requireModelRecord(req.tenantId, req.modelId);
        const assertions = yield* assertionsStore.readAssertions(req.tenantId, modelRecord.id);
        return { modelId: modelRecord.id, assertions };
      }),

    runAssertions: (req) =>
      Effect.gen(function* () {
        const modelRecord = yield* requireModelRecord(req.tenantId, req.modelId);
        const assertions = yield* assertionsStore.readAssertions(req.tenantId, modelRecord.id);
        const results: AssertionResult[] = [];
        let allPassed = true;

        for (const assertion of assertions) {
          const itemResult: AssertionResult = yield* check({
            tenantId: req.tenantId,
            modelId: modelRecord.id,
            user: assertion.user,
            relation: assertion.relation,
            object: assertion.object,
            ...(assertion.contextualTuples !== undefined
              ? { contextualTuples: assertion.contextualTuples }
              : {}),
            ...(assertion.context !== undefined ? { context: assertion.context } : {}),
            ...(req.maxDepth !== undefined ? { maxDepth: req.maxDepth } : {}),
          }).pipe(
            Effect.match({
              onFailure: (err): AssertionResult => ({
                assertion,
                passed: false,
                error: err.message,
              }),
              onSuccess: (res): AssertionResult => ({
                assertion,
                passed: res.allowed === assertion.expectation,
                actual: res.allowed,
              }),
            }),
          );
          if (!itemResult.passed) allPassed = false;
          results.push(itemResult);
        }

        return { modelId: modelRecord.id, passed: allPassed, results };
      }),

    forSchema: (schema, opts) => createEffectTypedClient(service, schema, opts),
  };

  return service;
});

export const WardedLive: Layer.Layer<
  Warded,
  never,
  StoreRegistry | TupleStore | ModelStore | AssertionsStore
> = Layer.effect(Warded, makeWardedService);

export const WardedMemoryLive: Layer.Layer<Warded> = WardedLive.pipe(
  Layer.provide(MemoryStoreLive),
);

export const WardedFromStore = (store: WardedStore): Layer.Layer<Warded> =>
  WardedLive.pipe(Layer.provide(StoreFromBackend(store)));
