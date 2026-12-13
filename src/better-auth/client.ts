// Browser-safe Better Auth client plugin for Warded (`@lucasacoutinho/warded/better-auth/client`).
// Zero Node.js, Effect, or server imports.

import type { BetterAuthClientPlugin } from "better-auth/client";
import type { CheckResponse } from "../runtime.ts";
import type {
  ContextFor,
  EntityRelationHandle,
  ObjectRelationTarget,
  SchemaAnyContext,
  SchemaRelationName,
  SchemaTypesWithRelations,
  SchemaWriteTuple,
  TypedObjectInput,
  WardedSchema,
} from "../schema.ts";
import type { ObjectRef, TupleInput } from "../types.ts";
import type { HasPermissionResponse } from "./permissions.ts";
import type {
  BetterAuthPermissionConnector,
  BetterAuthPermissionRequest,
  SchemaBetterAuthStatements,
} from "./rbac.ts";

export { betterAuthEntities, betterAuthSchema } from "./mapping.ts";
export {
  DEFAULT_ORGANIZATION_ROLE_ASSIGNEE_RELATION,
  DEFAULT_ORGANIZATION_ROLE_ORG_RELATION,
  DEFAULT_ORGANIZATION_ROLE_TYPE,
  betterAuthDefaultRoles,
  betterAuthDefaultStatements,
  createBetterAuthSchema,
  formatOrganizationRoleId,
  getBetterAuthRbacMeta,
  normalizeDynamicRoleName,
  permissionRelationName,
  type BetterAuthAccessControl,
  type BetterAuthPermissionActionEntry,
  type BetterAuthPermissionCheckEntry,
  type BetterAuthPermissionConnector,
  type BetterAuthPermissionRequest,
  type BetterAuthPermissionsMap,
  type BetterAuthRbacSchemaMeta,
  type BetterAuthRole,
  type BetterAuthRolesMap,
  type BetterAuthSchemaDef,
  type BetterAuthStatements,
  type CreateBetterAuthSchemaOptions,
  type SchemaBetterAuthRoles,
  type SchemaBetterAuthStatements,
} from "./rbac.ts";
export type { HasPermissionResponse } from "./permissions.ts";
export {
  betterAuthMcpEntities,
  betterAuthMcpSchema,
  mcpConditions,
} from "../mcp/schema.ts";

export interface WardedClientFetchError {
  readonly message?: string | undefined;
  readonly status: number;
  readonly statusText: string;
}

export type WardedClientResult<T> =
  | { readonly data: T; readonly error: null }
  | { readonly data: null; readonly error: WardedClientFetchError };

export interface WardedClientCallOptions<
  S extends WardedSchema<any, any>,
  T extends SchemaTypesWithRelations<S>,
  R extends SchemaRelationName<S, T>,
> {
  readonly tenantId?: string;
  readonly context?: ContextFor<S, T, R>;
  readonly contextualTuples?: readonly SchemaWriteTuple<S>[];
  readonly fetchOptions?: Readonly<Record<string, unknown>>;
}

export interface WardedClientBatchCallOptions<S extends WardedSchema<any, any>> {
  readonly tenantId?: string;
  readonly context?: SchemaAnyContext<S>;
  readonly contextualTuples?: readonly SchemaWriteTuple<S>[];
  readonly fetchOptions?: Readonly<Record<string, unknown>>;
}

export interface WardedClientHasPermissionParams<S extends WardedSchema<any, any>> {
  readonly permissions: BetterAuthPermissionRequest<SchemaBetterAuthStatements<S>>;
  readonly connector?: BetterAuthPermissionConnector;
  readonly organizationId?: string;
  readonly tenantId?: string;
  readonly resource?: TypedObjectInput<SchemaTypesWithRelations<S>>;
  readonly resourceId?: string;
  readonly context?: SchemaAnyContext<S>;
  readonly contextualTuples?: readonly SchemaWriteTuple<S>[];
  readonly fetchOptions?: Readonly<Record<string, unknown>>;
}

export interface WardedClientListObjectsData<T extends string = string> {
  readonly objects: readonly `${T}:${string}`[];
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

export type BatchCanTargetEntry<S extends WardedSchema<any, any>> = {
  [T in SchemaTypesWithRelations<S>]:
    | ObjectRelationTarget<T, SchemaRelationName<S, T>>
    | { readonly object: TypedObjectInput<T>; readonly relation: SchemaRelationName<S, T> };
}[SchemaTypesWithRelations<S>];

export interface WardedAuthClientActions<S extends WardedSchema<any, any>> {
  readonly authz: {
    readonly can: {
      <T extends SchemaTypesWithRelations<S>, R extends SchemaRelationName<S, T>>(
        target: ObjectRelationTarget<T, R>,
        options?: WardedClientCallOptions<S, T, R>,
      ): Promise<WardedClientResult<CheckResponse>>;
      <T extends SchemaTypesWithRelations<S>, R extends SchemaRelationName<S, T>>(params: {
        readonly tenantId?: string;
        readonly object: TypedObjectInput<T>;
        readonly relation: R;
        readonly context?: ContextFor<S, T, R>;
        readonly contextualTuples?: readonly SchemaWriteTuple<S>[];
        readonly fetchOptions?: Readonly<Record<string, unknown>>;
      }): Promise<WardedClientResult<CheckResponse>>;
    };

    readonly hasPermission: (
      params: WardedClientHasPermissionParams<S>,
    ) => Promise<WardedClientResult<HasPermissionResponse>>;

    readonly batchCan: <const TMap extends Record<string, BatchCanTargetEntry<S>>>(
      targets: TMap,
      options?: WardedClientBatchCallOptions<S>,
    ) => Promise<WardedClientResult<WardedClientBatchCanData<keyof TMap & string>>>;

    readonly listObjects: {
      <T extends SchemaTypesWithRelations<S>, R extends SchemaRelationName<S, T>>(
        target: EntityRelationHandle<T, R>,
        options?: WardedClientCallOptions<S, T, R>,
      ): Promise<WardedClientResult<WardedClientListObjectsData<T>>>;
      <T extends SchemaTypesWithRelations<S>, R extends SchemaRelationName<S, T>>(params: {
        readonly tenantId?: string;
        readonly type: T;
        readonly relation: R;
        readonly context?: ContextFor<S, T, R>;
        readonly contextualTuples?: readonly SchemaWriteTuple<S>[];
        readonly fetchOptions?: Readonly<Record<string, unknown>>;
      }): Promise<WardedClientResult<WardedClientListObjectsData<T>>>;
    };
  };
}

export function wardedClient<S extends WardedSchema<any, any>>(_schema?: S) {
  return {
    id: "warded" as const,
    pathMethods: {
      "/warded/check": "POST" as const,
      "/warded/batch-check": "POST" as const,
      "/warded/list-objects": "POST" as const,
      "/warded/has-permission": "POST" as const,
    },
    getActions: ($fetch: BetterFetchFn): WardedAuthClientActions<S> => ({
      authz: {
        can: async (targetOrParams: any, options?: any) => {
          const isTarget = isObjectRelationTarget(targetOrParams);
          const object = formatObj(targetOrParams.object);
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

        hasPermission: async (params: WardedClientHasPermissionParams<S>) => {
          const contextualTuples = serializeContextualTuples(params.contextualTuples);
          const resource =
            params.resource !== undefined
              ? formatObj(params.resource as string | ObjectRef)
              : undefined;

          return $fetch<HasPermissionResponse>("/warded/has-permission", {
            method: "POST",
            body: {
              permissions: params.permissions,
              ...(params.connector !== undefined ? { connector: params.connector } : {}),
              ...(params.organizationId !== undefined
                ? { organizationId: params.organizationId }
                : {}),
              ...(params.tenantId !== undefined ? { tenantId: params.tenantId } : {}),
              ...(resource !== undefined ? { resource } : {}),
              ...(params.resourceId !== undefined ? { resourceId: params.resourceId } : {}),
              ...(params.context !== undefined ? { context: params.context } : {}),
              ...(contextualTuples !== undefined ? { contextualTuples } : {}),
            },
            ...params.fetchOptions,
          });
        },

        batchCan: async <const TMap extends Record<string, BatchCanTargetEntry<S>>>(
          targets: TMap,
          options?: WardedClientBatchCallOptions<S>,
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

        listObjects: async (targetOrParams: any, options?: any) => {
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
