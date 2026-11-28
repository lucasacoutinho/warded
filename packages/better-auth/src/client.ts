import type { BetterAuthClientPlugin } from "better-auth/client";
import type {
  CheckResponse,
  EntityRelationHandle,
  ModelContextInput,
  ModelRelationName,
  ModelTypesWithRelations,
  ModelWriteTuple,
  ObjectRef,
  ObjectRelationTarget,
  TupleInput,
  TypedAuthModel,
  TypedObjectInput,
} from "warded";

export interface WardedClientFetchError {
  readonly message?: string | undefined;
  readonly status: number;
  readonly statusText: string;
}

export type WardedClientResult<T> =
  | { readonly data: T; readonly error: null }
  | { readonly data: null; readonly error: WardedClientFetchError };

export interface WardedClientCallOptions<M extends TypedAuthModel<any, any>> {
  readonly tenantId?: string;
  readonly context?: ModelContextInput<M>;
  readonly contextualTuples?: readonly ModelWriteTuple<M>[];
  readonly fetchOptions?: Readonly<Record<string, unknown>>;
}

export interface WardedClientListObjectsData<T extends string = string> {
  /** Full OpenFGA object refs (e.g. `["document:q4"]`). */
  readonly objects: readonly `${T}:${string}`[];
  /** Entity IDs with the `${type}:` prefix already stripped (e.g. `["q4"]`). */
  readonly ids: readonly string[];
  readonly consistencyToken: number;
}

export interface WardedClientBatchCanData<Keys extends string> {
  readonly results: { readonly [K in Keys]: boolean };
  readonly consistencyToken: number;
}

type BetterFetchFn = <T = unknown>(
  path: string,
  options?: Record<string, unknown>,
) => Promise<WardedClientResult<T>>;

const formatObj = (input: string | ObjectRef): string =>
  typeof input === "string" ? input : `${input.typeName}:${input.id}`;

const formatUser = (user: TupleInput["user"]): string => {
  if (typeof user === "string") return user;
  if (user.kind === "direct") return `${user.ref.typeName}:${user.ref.id}`;
  if (user.kind === "wildcard") return `${user.typeName}:*`;
  return `${user.object.typeName}:${user.object.id}#${user.relation}`;
};

const serializeContextualTuples = (
  tuples?: readonly unknown[],
):
  | readonly {
      readonly user: string;
      readonly relation: string;
      readonly object: string;
      readonly condition?: { readonly name: string; readonly context?: Readonly<Record<string, unknown>> };
    }[]
  | undefined => {
  if (!tuples || tuples.length === 0) return undefined;
  return (tuples as readonly TupleInput[]).map((t) => ({
    user: formatUser(t.user),
    relation: t.relation,
    object: formatObj(t.object),
    ...(t.condition !== undefined ? { condition: t.condition } : {}),
  }));
};

const isObjectRelationTarget = (v: unknown): v is ObjectRelationTarget<any, any> =>
  typeof v === "object" && v !== null && (v as { kind?: unknown }).kind === "userset";

const isEntityRelationHandle = (v: unknown): v is EntityRelationHandle<any, any> =>
  typeof v === "object" && v !== null && (v as { kind?: unknown }).kind === "warded_relation_handle";

export type BatchCanTargetEntry<M extends TypedAuthModel<any, any>> = {
  [T in ModelTypesWithRelations<M>]:
    | ObjectRelationTarget<T, ModelRelationName<M, T>>
    | { readonly object: TypedObjectInput<T>; readonly relation: ModelRelationName<M, T> };
}[ModelTypesWithRelations<M>];

export interface WardedAuthClientActions<M extends TypedAuthModel<any, any>> {
  readonly authz: {
    /**
     * Check whether the signed-in user holds a relation on an object.
     * Example: `await authClient.authz.can(document(docId).viewer)`
     */
    readonly can: {
      <T extends ModelTypesWithRelations<M>>(
        target: ObjectRelationTarget<T, ModelRelationName<M, T>>,
        options?: WardedClientCallOptions<M>,
      ): Promise<WardedClientResult<CheckResponse>>;
      <T extends ModelTypesWithRelations<M>>(
        params: {
          readonly tenantId?: string;
          readonly object: TypedObjectInput<T>;
          readonly relation: ModelRelationName<M, T>;
          readonly context?: ModelContextInput<M>;
          readonly contextualTuples?: readonly ModelWriteTuple<M>[];
          readonly fetchOptions?: Readonly<Record<string, unknown>>;
        },
      ): Promise<WardedClientResult<CheckResponse>>;
    };

    /**
     * Check multiple permissions in one HTTP request (`POST /warded/batch-check`).
     * Example: `await authClient.authz.batchCan({ view: document(id).viewer, edit: document(id).editor })`
     */
    readonly batchCan: <const TMap extends Record<string, BatchCanTargetEntry<M>>>(
      targets: TMap,
      options?: WardedClientCallOptions<M>,
    ) => Promise<WardedClientResult<WardedClientBatchCanData<keyof TMap & string>>>;

    /**
     * List all objects of an entity type that the signed-in user holds a relation on.
     * Example: `await authClient.authz.listObjects(document.viewer)`
     */
    readonly listObjects: {
      <T extends ModelTypesWithRelations<M>>(
        target: EntityRelationHandle<T, ModelRelationName<M, T>>,
        options?: WardedClientCallOptions<M>,
      ): Promise<WardedClientResult<WardedClientListObjectsData<T>>>;
      <T extends ModelTypesWithRelations<M>>(
        params: {
          readonly tenantId?: string;
          readonly type: T;
          readonly relation: ModelRelationName<M, T>;
          readonly context?: ModelContextInput<M>;
          readonly contextualTuples?: readonly ModelWriteTuple<M>[];
          readonly fetchOptions?: Readonly<Record<string, unknown>>;
        },
      ): Promise<WardedClientResult<WardedClientListObjectsData<T>>>;
    };
  };
}

/**
 * Browser-safe Better Auth client plugin for Warded.
 * Zero Node.js or server imports; works in React, Vue, Solid, Svelte, Next.js, TanStack Start, and Expo.
 *
 * Mount on `createAuthClient({ plugins: [wardedClient(appModel)] })` to call
 * `authClient.authz.can(document(id).viewer)`, `authClient.authz.batchCan(...)`,
 * and `authClient.authz.listObjects(document.viewer)` with full compile-time type safety.
 */
export function wardedClient<M extends TypedAuthModel<any, any>>(_model?: M) {
  return {
    id: "warded" as const,
    pathMethods: {
      "/warded/check": "POST" as const,
      "/warded/batch-check": "POST" as const,
      "/warded/list-objects": "POST" as const,
    },
    getActions: ($fetch: BetterFetchFn): WardedAuthClientActions<M> => ({
      authz: {
        can: async (targetOrParams: any, options?: WardedClientCallOptions<M>) => {
          const isTarget = isObjectRelationTarget(targetOrParams);
          const object = isTarget
            ? formatObj(targetOrParams.object)
            : formatObj(targetOrParams.object);
          const relation: string = targetOrParams.relation;
          const tenantId = isTarget ? options?.tenantId : targetOrParams.tenantId;
          const context = isTarget ? options?.context : targetOrParams.context;
          const contextualTuples = serializeContextualTuples(
            isTarget ? options?.contextualTuples : targetOrParams.contextualTuples,
          );
          const fetchOptions = isTarget ? options?.fetchOptions : targetOrParams.fetchOptions;

          return $fetch<CheckResponse>("/warded/check", {
            method: "POST",
            body: {
              object,
              relation,
              ...(tenantId !== undefined ? { tenantId } : {}),
              ...(context !== undefined ? { context } : {}),
              ...(contextualTuples !== undefined ? { contextualTuples } : {}),
            },
            ...fetchOptions,
          });
        },

        batchCan: async <const TMap extends Record<string, BatchCanTargetEntry<M>>>(
          targets: TMap,
          options?: WardedClientCallOptions<M>,
        ) => {
          const checks = Object.entries(targets).map(([correlationId, entry]) => ({
            correlationId,
            object: formatObj((entry as { object: string | ObjectRef }).object),
            relation: (entry as { relation: string }).relation,
          }));
          const contextualTuples = serializeContextualTuples(options?.contextualTuples);

          return $fetch<WardedClientBatchCanData<keyof TMap & string>>("/warded/batch-check", {
            method: "POST",
            body: {
              checks,
              ...(options?.tenantId !== undefined ? { tenantId: options.tenantId } : {}),
              ...(options?.context !== undefined ? { context: options.context } : {}),
              ...(contextualTuples !== undefined ? { contextualTuples } : {}),
            },
            ...options?.fetchOptions,
          });
        },

        listObjects: async (targetOrParams: any, options?: WardedClientCallOptions<M>) => {
          const isHandle = isEntityRelationHandle(targetOrParams);
          const type: string = isHandle ? targetOrParams.typeName : targetOrParams.type;
          const relation: string = targetOrParams.relation;
          const tenantId = isHandle ? options?.tenantId : targetOrParams.tenantId;
          const context = isHandle ? options?.context : targetOrParams.context;
          const contextualTuples = serializeContextualTuples(
            isHandle ? options?.contextualTuples : targetOrParams.contextualTuples,
          );
          const fetchOptions = isHandle ? options?.fetchOptions : targetOrParams.fetchOptions;

          const res = await $fetch<{
            readonly objects: readonly string[];
            readonly consistencyToken: number;
          }>("/warded/list-objects", {
            method: "POST",
            body: {
              type,
              relation,
              ...(tenantId !== undefined ? { tenantId } : {}),
              ...(context !== undefined ? { context } : {}),
              ...(contextualTuples !== undefined ? { contextualTuples } : {}),
            },
            ...fetchOptions,
          });

          if (res.error !== null || res.data === null) {
            return res as WardedClientResult<WardedClientListObjectsData<any>>;
          }

          const prefix = `${type}:`;
          const ids = res.data.objects.map((obj) =>
            obj.startsWith(prefix) ? obj.slice(prefix.length) : obj,
          );
          return {
            data: {
              objects: res.data.objects as readonly `${any}:${string}`[],
              ids,
              consistencyToken: res.data.consistencyToken,
            },
            error: null,
          };
        },
      },
    }),
  } satisfies BetterAuthClientPlugin;
}
