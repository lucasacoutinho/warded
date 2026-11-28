import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import type * as Layer from "effect/Layer";
import * as ManagedRuntime from "effect/ManagedRuntime";
import * as Scope from "effect/Scope";
import * as Stream from "effect/Stream";
import {
  createTypedWarded,
  type ModelRelationName,
  type ModelTypeName,
  type ModelTypesWithRelations,
  type ModelUserInput,
  type ModelWriteTuple,
  type TypedAuthModel,
  type TypedBatchCheckItem,
  type TypedCheckInput,
  type TypedExpandInput,
  type TypedListObjectsInput,
  type TypedListUsersInput,
  type TypedObjectInput,
  type TypedWardedService,
} from "./builder.ts";
import {
  makeWardedService,
  Warded,
  WardedMemoryLive,
  type BatchCheckResponse,
  type CheckResponse,
  type WardedServiceShape,
} from "./service.ts";
import {
  AssertionsStore,
  makeMemoryAssertionsStore,
  makeMemoryModelStore,
  makeMemoryStoreRegistry,
  makeMemoryTupleStore,
  ModelStore,
  StoreRegistry,
  TupleStore,
} from "./store.ts";
import type {
  ConsistencyPreference,
  ExpandTree,
  ModelRecord,
  ObjectRef,
  Tuple,
  UserRef,
} from "./types.ts";

const runUnwrapped = async <A, E>(effect: Effect.Effect<A, E>): Promise<A> => {
  const exit = await Effect.runPromiseExit(effect);
  if (Exit.isSuccess(exit)) return exit.value;
  throw Cause.squash(exit.cause);
};

/**
 * Plain async/Promise Warded client for non-Effect TypeScript applications.
 * Every method is compile-time type-checked against `M` and throws Warded error
 * instances directly (such as `UnauthorizedError`, `WardedValidationError`,
 * `TupleConflictError`, or `StoreError`) without requiring any Effect imports.
 */
export interface WardedClient<M extends TypedAuthModel<any, any>> {
  /** The `TypedAuthModel` bound to this client. */
  readonly model: M;
  /** Effect-native typed service for interoperability inside Effect codebases. */
  readonly effect: TypedWardedService<M>;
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
  readonly syncModel: (tenantId: string) => Promise<ModelRecord>;

  /** Atomically write and delete type-checked tuples matching the model's direct restrictions. */
  readonly write: (req: {
    readonly tenantId: string;
    readonly writes?: readonly ModelWriteTuple<M>[];
    readonly deletes?: readonly ModelWriteTuple<M>[];
    readonly modelId?: string;
    readonly validate?: boolean;
    readonly onDuplicate?: "ignore" | "error";
    readonly onMissing?: "ignore" | "error";
  }) => Promise<{ readonly consistencyToken: number }>;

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
  }) => Promise<{ readonly tuples: readonly Tuple[]; readonly continuationToken?: string }>;

  /** Evaluate an authorization check (`target: document(id).viewer` or `{ object, relation }`). */
  readonly check: <T extends ModelTypesWithRelations<M>>(
    req: TypedCheckInput<M, T>,
  ) => Promise<CheckResponse>;

  /** Require that a check is allowed, throwing `UnauthorizedError` otherwise. */
  readonly allowed: <T extends ModelTypesWithRelations<M>>(
    req: TypedCheckInput<M, T>,
  ) => Promise<CheckResponse>;

  /** Evaluate a batch of type-checked authorization checks against one snapshot. */
  readonly batchCheck: (req: {
    readonly tenantId: string;
    readonly checks: readonly TypedBatchCheckItem<M>[];
    readonly modelId?: string;
    readonly minConsistencyToken?: number;
    readonly consistency?: ConsistencyPreference;
    readonly maxDepth?: number;
  }) => Promise<BatchCheckResponse>;

  /** Expand the userset tree for a valid `(object, relation)`. */
  readonly expand: <T extends ModelTypesWithRelations<M>>(
    req: TypedExpandInput<M, T>,
  ) => Promise<{ readonly tree: ExpandTree; readonly consistencyToken: number }>;

  /** List all objects of `type` for which `user` holds `relation`. */
  readonly listObjects: <T extends ModelTypesWithRelations<M>>(
    req: TypedListObjectsInput<M, T>,
  ) => Promise<{ readonly objects: readonly ObjectRef[]; readonly consistencyToken: number }>;

  /** Stream all objects of `type` for which `user` holds `relation` as a standard `AsyncIterable`. */
  readonly streamListObjects: <T extends ModelTypesWithRelations<M>>(
    req: TypedListObjectsInput<M, T>,
  ) => AsyncIterable<ObjectRef>;

  /** List all users matching `filters` who hold `relation` on `object`. */
  readonly listUsers: <T extends ModelTypesWithRelations<M>>(
    req: TypedListUsersInput<M, T>,
  ) => Promise<{ readonly users: readonly UserRef[]; readonly consistencyToken: number }>;

  /** Dispose any underlying managed resources (database pools, runtimes). */
  readonly dispose: () => Promise<void>;
}

/**
 * Wrap any `WardedServiceShape` into a plain async/Promise `WardedClient<M>`.
 */
export function createWardedClient<M extends TypedAuthModel<any, any>>(
  service: WardedServiceShape,
  model: M,
  options?: { readonly dispose?: () => Promise<void> },
): WardedClient<M> {
  const typed = createTypedWarded(service, model);
  return {
    model,
    effect: typed,
    raw: service,
    ref: typed.ref,
    wildcard: typed.wildcard,
    userset: typed.userset,
    syncModel: (tenantId) => runUnwrapped(typed.syncModel(tenantId)),
    write: (req) => runUnwrapped(typed.write(req)),
    read: (req) => runUnwrapped(typed.read(req)),
    check: (req) => runUnwrapped(typed.check(req)),
    allowed: (req) => runUnwrapped(typed.allowed(req)),
    batchCheck: (req) => runUnwrapped(typed.batchCheck(req)),
    expand: (req) => runUnwrapped(typed.expand(req)),
    listObjects: (req) => runUnwrapped(typed.listObjects(req)),
    streamListObjects: (req) => ({
      async *[Symbol.asyncIterator]() {
        const scope = Effect.runSync(Scope.make());
        try {
          const pull = await runUnwrapped(
            Stream.toPull(typed.streamListObjects(req)).pipe(Effect.provideService(Scope.Scope, scope)),
          );
          while (true) {
            const exit = await Effect.runPromiseExit(pull);
            if (Exit.isSuccess(exit)) {
              for (const item of exit.value) {
                yield item;
              }
            } else {
              const err = Cause.squash(exit.cause);
              if (Cause.isDone(err)) break;
              throw err;
            }
          }
        } finally {
          await Effect.runPromise(Scope.close(scope, Exit.void));
        }
      },
    }),
    listUsers: (req) => runUnwrapped(typed.listUsers(req)),
    dispose: options?.dispose ?? (async () => {}),
  };
}

/**
 * Create a standalone, in-memory, plain async/Promise Warded client bound to `model`.
 * Requires no Effect setup. For Postgres persistence, use `createPgWarded` from `@warded/pg`.
 */
export function createWarded<M extends TypedAuthModel<any, any>>(model: M): WardedClient<M> {
  const service = Effect.runSync(
    makeWardedService.pipe(
      Effect.provideService(StoreRegistry, makeMemoryStoreRegistry()),
      Effect.provideService(TupleStore, makeMemoryTupleStore()),
      Effect.provideService(ModelStore, makeMemoryModelStore()),
      Effect.provideService(AssertionsStore, makeMemoryAssertionsStore()),
    ),
  );
  return createWardedClient(service, model);
}

/**
 * Build a plain async/Promise `WardedClient<M>` backed by any Effect `Layer<Warded>`.
 * Call `await client.dispose()` on shutdown to release layer resources.
 */
export async function createWardedFromLayer<M extends TypedAuthModel<any, any>, E = never>(
  model: M,
  layer: Layer.Layer<Warded, E> = WardedMemoryLive as Layer.Layer<Warded, E>,
): Promise<WardedClient<M>> {
  const runtime = ManagedRuntime.make(layer);
  try {
    const exit = await runtime.runPromiseExit(Warded);
    if (Exit.isFailure(exit)) {
      throw Cause.squash(exit.cause);
    }
    return createWardedClient(exit.value, model, {
      dispose: () => runtime.dispose(),
    });
  } catch (err) {
    await runtime.dispose().catch(() => {});
    throw err;
  }
}
