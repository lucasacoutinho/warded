import type { BetterAuthPlugin } from "better-auth";
import { APIError, createAuthEndpoint, sessionMiddleware } from "better-auth/api";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import {
  formatObjectRef,
  formatUserRef,
  normalizeTuple,
  WardedValidationError,
  type AuthModel,
  type BatchCheckRequest,
  type BatchCheckResponse,
  type CheckRequest,
  type CheckResponse,
  type EntityRelationHandle,
  type ListObjectsRequest,
  type ModelContextInput,
  type ModelRelationName,
  type ModelTypesWithRelations,
  type ModelWriteTuple,
  type ObjectRef,
  type ObjectRelationTarget,
  type ReadRequest,
  type Tuple,
  type TupleInput,
  type TupleMutationBatch,
  type TypedAuthModel,
  type TypedObjectInput,
  type WardedClient,
  type WardedServiceShape,
  type WriteRequest,
} from "warded";
import {
  BETTER_AUTH_DEFAULT_MODEL,
  mapBetterAuthEventToDelta,
  resolveMappingConfig,
  type BetterAuthOrgEvent,
  type RoleMappingOptions,
} from "./mapping.ts";

export interface WardedBetterAuthOptions extends RoleMappingOptions {
  /**
   * Callback that commits an atomic Warded write/delete batch.
   * Use `createEffectWardedAdapter(service)` to wire all callbacks to a `Warded` Effect service.
   */
  readonly writeTuples: (request: WriteRequest) => Promise<{ readonly consistencyToken: number }>;
  /**
   * Optional tuple reader used by `afterDeleteOrganization` and `afterDeleteTeam`
   * to revoke all remaining tuples attached to the deleted entity.
   */
  readonly readTuples?: (
    request: ReadRequest,
  ) => Promise<{ readonly tuples: readonly Tuple[]; readonly continuationToken?: string }>;
  /**
   * Optional authorization check callback backing `POST /warded/check`
   * and `checkSessionPermission` / `assertSessionPermission`.
   */
  readonly check?: (request: CheckRequest) => Promise<CheckResponse>;
  /**
   * Optional batch check callback backing `POST /warded/batch-check`.
   * Falls back to running `check` concurrently if omitted.
   */
  readonly batchCheck?: (request: BatchCheckRequest) => Promise<BatchCheckResponse>;
  /**
   * Optional object-listing callback backing `POST /warded/list-objects`.
   */
  readonly listObjects?: (
    request: ListObjectsRequest,
  ) => Promise<{ readonly objects: readonly ObjectRef[]; readonly consistencyToken: number }>;
  /**
   * Optional hook invoked when a new organization is created to ensure its tenant
   * has an active authorization model registered before writing creator tuples.
   */
  readonly ensureModel?: (tenantId: string) => Promise<void>;
  /**
   * Maps a Better Auth `organizationId` to a Warded `tenantId`.
   * Defaults to using `organizationId` directly as the tenant boundary.
   */
  readonly resolveTenantId?: (organizationId: string) => string;
}

export const createEffectWardedSync =
  (service: WardedServiceShape) =>
  (request: WriteRequest): Promise<{ readonly consistencyToken: number }> =>
    Effect.runPromise(service.write(request));

/**
 * Create a complete `WardedBetterAuthOptions` adapter backed by an Effect `Warded` service.
 * Automatically provisions `defaultModel` (defaults to `BETTER_AUTH_DEFAULT_MODEL`) on new
 * organizations when no model exists yet for that tenant.
 */
export const createEffectWardedAdapter = (
  service: WardedServiceShape,
  options?: RoleMappingOptions & {
    readonly defaultModel?: string | AuthModel;
    readonly resolveTenantId?: (organizationId: string) => string;
  },
): WardedBetterAuthOptions => {
  const defaultModel = options?.defaultModel ?? BETTER_AUTH_DEFAULT_MODEL;
  return {
    ...options,
    writeTuples: (req) => Effect.runPromise(service.write(req)),
    readTuples: (req) => Effect.runPromise(service.read(req)),
    check: (req) => Effect.runPromise(service.check(req)),
    batchCheck: (req) => Effect.runPromise(service.batchCheck(req)),
    listObjects: (req) => Effect.runPromise(service.listObjects(req)),
    ensureModel: async (tenantId) => {
      const existing = await Effect.runPromise(service.getModel(tenantId));
      if (!existing) {
        await Effect.runPromise(service.writeAuthorizationModel(tenantId, defaultModel));
      }
    },
  };
};

export const syncBetterAuthEvent = async (
  event: BetterAuthOrgEvent,
  options: WardedBetterAuthOptions,
): Promise<{ readonly consistencyToken: number } | undefined> => {
  const delta = mapBetterAuthEventToDelta(event, options);
  if (delta.writes.length === 0 && delta.deletes.length === 0) {
    return undefined;
  }
  return options.writeTuples({
    tenantId: delta.tenantId,
    writes: delta.writes,
    deletes: delta.deletes,
  });
};

/**
 * Translate a Better Auth or SCIM lifecycle event into normalized `TupleMutationBatch`
 * and execute it inside an Effect transaction callback (e.g. `@warded/pg`'s `mutateTuplesInTx`),
 * so domain table writes and authorization tuple updates commit or roll back atomically.
 */
export const syncBetterAuthEventInTx = <E, R>(
  event: BetterAuthOrgEvent,
  mutateInTx: (
    tenantId: string,
    batch: TupleMutationBatch,
  ) => Effect.Effect<{ readonly version: number }, E, R>,
  options?: RoleMappingOptions & {
    readonly resolveTenantId?: (organizationId: string) => string;
  },
): Effect.Effect<{ readonly consistencyToken: number } | undefined, E | WardedValidationError, R> =>
  Effect.gen(function* () {
    const delta = mapBetterAuthEventToDelta(event, options);
    if (delta.writes.length === 0 && delta.deletes.length === 0) {
      return undefined;
    }
    const writes: Tuple[] = [];
    for (const w of delta.writes) {
      const t = normalizeTuple(w);
      if (!t) {
        return yield* Effect.fail(
          new WardedValidationError({ code: 2000, message: `Invalid write tuple: ${JSON.stringify(w)}` }),
        );
      }
      writes.push(t);
    }
    const deletes: Tuple[] = [];
    for (const d of delta.deletes) {
      const t = normalizeTuple(d);
      if (!t) {
        return yield* Effect.fail(
          new WardedValidationError({ code: 2000, message: `Invalid delete tuple: ${JSON.stringify(d)}` }),
        );
      }
      deletes.push(t);
    }
    const { version } = yield* mutateInTx(delta.tenantId, { writes, deletes });
    return { consistencyToken: version };
  });

const readAllMatchingTuples = async (
  readTuples: NonNullable<WardedBetterAuthOptions["readTuples"]>,
  baseReq: Omit<ReadRequest, "continuationToken" | "pageSize">,
): Promise<TupleInput[]> => {
  const out: TupleInput[] = [];
  let token: string | undefined;
  do {
    const page = await readTuples({
      ...baseReq,
      pageSize: 200,
      ...(token !== undefined ? { continuationToken: token } : {}),
    });
    for (const t of page.tuples) {
      out.push({
        user: formatUserRef(t.user),
        relation: t.relation,
        object: formatObjectRef(t.object),
      });
    }
    token = page.continuationToken;
  } while (token !== undefined);
  return out;
};

/**
 * Helper returning lifecycle callbacks compatible with Better Auth's `organization`
 * plugin `organizationHooks` option.
 */
export function createOrganizationSyncHooks(options: WardedBetterAuthOptions) {
  const cfg = resolveMappingConfig(options);
  const toTenantId = (orgId: string) =>
    options.resolveTenantId ? options.resolveTenantId(orgId) : orgId;

  return {
    afterCreateOrganization: async (data: {
      readonly organization: { readonly id: string };
      readonly member: {
        readonly organizationId: string;
        readonly userId: string;
        readonly role: string;
      };
    }) => {
      const tenantId = toTenantId(data.organization.id);
      if (options.ensureModel) {
        await options.ensureModel(tenantId);
      }
      await syncBetterAuthEvent(
        {
          kind: "organizationCreated",
          organizationId: data.organization.id,
          creatorUserId: data.member.userId,
          creatorRole: data.member.role,
        },
        options,
      );
    },

    afterDeleteOrganization: async (data: { readonly organization: { readonly id: string } }) => {
      if (!options.readTuples) return;
      const tenantId = toTenantId(data.organization.id);
      const orgRef = `${cfg.organizationType}:${data.organization.id}`;
      const onOrg = await readAllMatchingTuples(options.readTuples, {
        tenantId,
        object: orgRef,
      });
      const fromOrg = await readAllMatchingTuples(options.readTuples, {
        tenantId,
        user: orgRef,
      });
      const deletes = [...onOrg, ...fromOrg];
      if (deletes.length > 0) {
        await options.writeTuples({ tenantId, deletes });
      }
    },

    afterAddMember: async (data: {
      readonly member: {
        readonly organizationId: string;
        readonly userId: string;
        readonly role: string;
      };
    }) => {
      await syncBetterAuthEvent(
        {
          kind: "memberCreated",
          organizationId: data.member.organizationId,
          userId: data.member.userId,
          role: data.member.role,
        },
        options,
      );
    },

    afterAcceptInvitation: async (data: {
      readonly member: {
        readonly organizationId: string;
        readonly userId: string;
        readonly role: string;
      };
    }) => {
      await syncBetterAuthEvent(
        {
          kind: "memberCreated",
          organizationId: data.member.organizationId,
          userId: data.member.userId,
          role: data.member.role,
        },
        options,
      );
    },

    afterUpdateMemberRole: async (data: {
      readonly member: {
        readonly organizationId: string;
        readonly userId: string;
        readonly role: string;
      };
      readonly previousRole: string;
    }) => {
      await syncBetterAuthEvent(
        {
          kind: "memberRoleUpdated",
          organizationId: data.member.organizationId,
          userId: data.member.userId,
          previousRole: data.previousRole,
          nextRole: data.member.role,
        },
        options,
      );
    },

    afterRemoveMember: async (data: {
      readonly member: {
        readonly organizationId: string;
        readonly userId: string;
        readonly role: string;
      };
    }) => {
      await syncBetterAuthEvent(
        {
          kind: "memberRemoved",
          organizationId: data.member.organizationId,
          userId: data.member.userId,
          role: data.member.role,
        },
        options,
      );
    },

    afterCreateTeam: async (data: {
      readonly team: {
        readonly id: string;
        readonly organizationId: string;
      };
    }) => {
      await syncBetterAuthEvent(
        {
          kind: "teamCreated",
          organizationId: data.team.organizationId,
          teamId: data.team.id,
        },
        options,
      );
    },

    afterDeleteTeam: async (data: {
      readonly team: {
        readonly id: string;
        readonly organizationId: string;
      };
    }) => {
      await syncBetterAuthEvent(
        {
          kind: "teamDeleted",
          organizationId: data.team.organizationId,
          teamId: data.team.id,
        },
        options,
      );
      if (options.readTuples) {
        const tenantId = toTenantId(data.team.organizationId);
        const teamTuples = await readAllMatchingTuples(options.readTuples, {
          tenantId,
          object: `${cfg.teamType}:${data.team.id}`,
        });
        if (teamTuples.length > 0) {
          await options.writeTuples({ tenantId, deletes: teamTuples });
        }
      }
    },

    afterAddTeamMember: async (data: {
      readonly team: { readonly id: string; readonly organizationId: string };
      readonly teamMember: { readonly userId: string };
    }) => {
      await syncBetterAuthEvent(
        {
          kind: "teamMemberAdded",
          organizationId: data.team.organizationId,
          teamId: data.team.id,
          userId: data.teamMember.userId,
        },
        options,
      );
    },

    afterRemoveTeamMember: async (data: {
      readonly team: { readonly id: string; readonly organizationId: string };
      readonly teamMember: { readonly userId: string };
    }) => {
      await syncBetterAuthEvent(
        {
          kind: "teamMemberRemoved",
          organizationId: data.team.organizationId,
          teamId: data.team.id,
          userId: data.teamMember.userId,
        },
        options,
      );
    },
  };
}

export interface SessionLike {
  readonly user: { readonly id: string };
  readonly session?:
    | { readonly activeOrganizationId?: string | null | undefined }
    | null
    | undefined;
}

export interface SessionCheckParams {
  readonly tenantId?: string;
  readonly relation: string;
  readonly object: string;
  readonly context?: Readonly<Record<string, unknown>>;
  readonly contextualTuples?: readonly TupleInput[];
}

/**
 * Evaluate a Warded authorization check for a Better Auth session.
 */
export async function checkSessionPermission(
  options: WardedBetterAuthOptions,
  session: SessionLike | null | undefined,
  params: SessionCheckParams,
): Promise<CheckResponse> {
  if (!session?.user?.id) {
    throw new APIError("UNAUTHORIZED", { message: "Authentication required" });
  }
  if (!options.check) {
    throw new APIError("INTERNAL_SERVER_ERROR", {
      message: "Warded Better Auth plugin requires 'check' callback for permission checks",
    });
  }
  const activeOrgId = session.session?.activeOrganizationId ?? undefined;
  const tenantId =
    params.tenantId ??
    (activeOrgId ? (options.resolveTenantId ? options.resolveTenantId(activeOrgId) : activeOrgId) : undefined);
  if (!tenantId) {
    throw new APIError("BAD_REQUEST", {
      message: "Missing 'tenantId' and no active organization is set on session",
    });
  }
  const cfg = resolveMappingConfig(options);
  return options.check({
    tenantId,
    user: `${cfg.userType}:${session.user.id}`,
    relation: params.relation,
    object: params.object,
    ...(params.context !== undefined ? { context: params.context } : {}),
    ...(params.contextualTuples !== undefined ? { contextualTuples: params.contextualTuples } : {}),
  });
}

/**
 * Guard helper that throws `APIError("FORBIDDEN")` when the authenticated session lacks permission.
 */
export async function assertSessionPermission(
  options: WardedBetterAuthOptions,
  session: SessionLike | null | undefined,
  params: SessionCheckParams,
): Promise<CheckResponse> {
  const res = await checkSessionPermission(options, session, params);
  if (!res.allowed) {
    throw new APIError("FORBIDDEN", {
      message: `Forbidden: lacks '${params.relation}' on '${params.object}'`,
    });
  }
  return res;
}

const TupleInputSchema = Schema.Struct({
  user: Schema.String,
  relation: Schema.String,
  object: Schema.String,
  condition: Schema.optionalKey(
    Schema.Struct({
      name: Schema.String,
      context: Schema.optionalKey(Schema.Record(Schema.String, Schema.Unknown)),
    }),
  ),
});

const WardedCheckBodySchema = Schema.Struct({
  tenantId: Schema.optionalKey(Schema.String),
  relation: Schema.String,
  object: Schema.String,
  context: Schema.optionalKey(Schema.Record(Schema.String, Schema.Unknown)),
  contextualTuples: Schema.optionalKey(Schema.Array(TupleInputSchema)),
});

const WardedListObjectsBodySchema = Schema.Struct({
  tenantId: Schema.optionalKey(Schema.String),
  type: Schema.String,
  relation: Schema.String,
  context: Schema.optionalKey(Schema.Record(Schema.String, Schema.Unknown)),
  contextualTuples: Schema.optionalKey(Schema.Array(TupleInputSchema)),
});

const WardedBatchCheckItemSchema = Schema.Struct({
  correlationId: Schema.String,
  relation: Schema.String,
  object: Schema.String,
  context: Schema.optionalKey(Schema.Record(Schema.String, Schema.Unknown)),
  contextualTuples: Schema.optionalKey(Schema.Array(TupleInputSchema)),
});

const WardedBatchCheckBodySchema = Schema.Struct({
  tenantId: Schema.optionalKey(Schema.String),
  checks: Schema.Array(WardedBatchCheckItemSchema),
  context: Schema.optionalKey(Schema.Record(Schema.String, Schema.Unknown)),
  contextualTuples: Schema.optionalKey(Schema.Array(TupleInputSchema)),
});

/**
 * Better Auth plugin exposing session-authenticated Warded permission endpoints:
 * - `POST /warded/check`
 * - `POST /warded/list-objects`
 *
 * Pair with `organization({ organizationHooks: createOrganizationSyncHooks(options) })`
 * to keep Better Auth org/member/team state synchronized with Warded in real time.
 */
export function wardedBetterAuthPlugin(options: WardedBetterAuthOptions) {
  const cfg = resolveMappingConfig(options);

  return {
    id: "warded" as const,
    endpoints: {
      wardedCheck: createAuthEndpoint(
        "/warded/check",
        {
          method: "POST",
          use: [sessionMiddleware],
          body: Schema.toStandardSchemaV1(WardedCheckBodySchema),
        },
        async (ctx) => {
          const session = ctx.context.session as SessionLike;
          const res = await checkSessionPermission(options, session, {
            ...(ctx.body.tenantId !== undefined ? { tenantId: ctx.body.tenantId } : {}),
            relation: ctx.body.relation,
            object: ctx.body.object,
            ...(ctx.body.context !== undefined ? { context: ctx.body.context } : {}),
            ...(ctx.body.contextualTuples !== undefined
              ? { contextualTuples: ctx.body.contextualTuples as readonly TupleInput[] }
              : {}),
          });
          return ctx.json(res);
        },
      ),

      wardedListObjects: createAuthEndpoint(
        "/warded/list-objects",
        {
          method: "POST",
          use: [sessionMiddleware],
          body: Schema.toStandardSchemaV1(WardedListObjectsBodySchema),
        },
        async (ctx) => {
          const session = ctx.context.session as SessionLike;
          if (!options.listObjects) {
            throw new APIError("INTERNAL_SERVER_ERROR", {
              message: "Warded Better Auth plugin requires 'listObjects' callback",
            });
          }
          const activeOrgId = session.session?.activeOrganizationId ?? undefined;
          const tenantId =
            ctx.body.tenantId ??
            (activeOrgId
              ? options.resolveTenantId
                ? options.resolveTenantId(activeOrgId)
                : activeOrgId
              : undefined);
          if (!tenantId) {
            throw new APIError("BAD_REQUEST", {
              message: "Missing 'tenantId' and no active organization is set on session",
            });
          }
          const res = await options.listObjects({
            tenantId,
            user: `${cfg.userType}:${session.user.id}`,
            type: ctx.body.type,
            relation: ctx.body.relation,
            ...(ctx.body.context !== undefined ? { context: ctx.body.context } : {}),
            ...(ctx.body.contextualTuples !== undefined
              ? { contextualTuples: ctx.body.contextualTuples as readonly TupleInput[] }
              : {}),
          });
          return ctx.json({
            objects: res.objects.map(formatObjectRef),
            consistencyToken: res.consistencyToken,
          });
        },
      ),

      wardedBatchCheck: createAuthEndpoint(
        "/warded/batch-check",
        {
          method: "POST",
          use: [sessionMiddleware],
          body: Schema.toStandardSchemaV1(WardedBatchCheckBodySchema),
        },
        async (ctx) => {
          const session = ctx.context.session as SessionLike;
          if (!session?.user?.id) {
            throw new APIError("UNAUTHORIZED", { message: "Authentication required" });
          }
          const activeOrgId = session.session?.activeOrganizationId ?? undefined;
          const tenantId =
            ctx.body.tenantId ??
            (activeOrgId
              ? options.resolveTenantId
                ? options.resolveTenantId(activeOrgId)
                : activeOrgId
              : undefined);
          if (!tenantId) {
            throw new APIError("BAD_REQUEST", {
              message: "Missing 'tenantId' and no active organization is set on session",
            });
          }

          const user = `${cfg.userType}:${session.user.id}`;
          const sharedContext = ctx.body.context;
          const sharedContextual = ctx.body.contextualTuples as readonly TupleInput[] | undefined;

          if (options.batchCheck) {
            const batch = await options.batchCheck({
              tenantId,
              checks: ctx.body.checks.map((item) => {
                const mergedCtx =
                  sharedContext && item.context
                    ? { ...sharedContext, ...item.context }
                    : (item.context ?? sharedContext);
                const mergedTuples =
                  sharedContextual && item.contextualTuples
                    ? [...sharedContextual, ...(item.contextualTuples as readonly TupleInput[])]
                    : ((item.contextualTuples as readonly TupleInput[] | undefined) ?? sharedContextual);
                return {
                  correlationId: item.correlationId,
                  user,
                  relation: item.relation,
                  object: item.object,
                  ...(mergedCtx !== undefined ? { context: mergedCtx } : {}),
                  ...(mergedTuples !== undefined ? { contextualTuples: mergedTuples } : {}),
                };
              }),
            });
            const results: Record<string, boolean> = {};
            for (const [key, entry] of Object.entries(batch.results)) {
              results[key] = "allowed" in entry ? entry.allowed : false;
            }
            return ctx.json({
              results,
              details: batch.results,
              consistencyToken: batch.consistencyToken,
            });
          }

          if (!options.check) {
            throw new APIError("INTERNAL_SERVER_ERROR", {
              message: "Warded Better Auth plugin requires 'batchCheck' or 'check' callback",
            });
          }

          const results: Record<string, boolean> = {};
          const details: Record<string, { readonly allowed: boolean }> = {};
          let consistencyToken = 0;
          await Promise.all(
            ctx.body.checks.map(async (item) => {
              const mergedCtx =
                sharedContext && item.context
                  ? { ...sharedContext, ...item.context }
                  : (item.context ?? sharedContext);
              const mergedTuples =
                sharedContextual && item.contextualTuples
                  ? [...sharedContextual, ...(item.contextualTuples as readonly TupleInput[])]
                  : ((item.contextualTuples as readonly TupleInput[] | undefined) ?? sharedContextual);
              const res = await options.check!({
                tenantId,
                user,
                relation: item.relation,
                object: item.object,
                ...(mergedCtx !== undefined ? { context: mergedCtx } : {}),
                ...(mergedTuples !== undefined ? { contextualTuples: mergedTuples } : {}),
              });
              results[item.correlationId] = res.allowed;
              details[item.correlationId] = { allowed: res.allowed };
              if (res.consistencyToken > consistencyToken) consistencyToken = res.consistencyToken;
            }),
          );
          return ctx.json({ results, details, consistencyToken });
        },
      ),
    },
  } satisfies BetterAuthPlugin;
}

export interface SessionCallOptions<M extends TypedAuthModel<any, any>> {
  readonly tenantId?: string;
  readonly context?: ModelContextInput<M>;
  readonly contextualTuples?: readonly ModelWriteTuple<M>[];
}

export interface WardedBetterAuthBridge<M extends TypedAuthModel<any, any>> {
  /** The authorization model provisioned automatically for new Better Auth organizations. */
  readonly model: M;
  /** The underlying typed `WardedClient<M>` for direct tuple writes and checks. */
  readonly client: WardedClient<M>;
  /** Underlying `WardedBetterAuthOptions` for advanced hooks or SCIM sync helpers. */
  readonly options: WardedBetterAuthOptions;
  /** Pass to `organization({ organizationHooks: authz.organizationHooks })`. */
  readonly organizationHooks: ReturnType<typeof createOrganizationSyncHooks>;
  /** Pass to `betterAuth({ plugins: [..., authz.plugin] })`. */
  readonly plugin: ReturnType<typeof wardedBetterAuthPlugin>;
  /** Shortcut to write or delete type-checked tuples on the underlying Warded client. */
  readonly write: WardedClient<M>["write"];
  /** Shortcut to run a direct check on the underlying Warded client. */
  readonly check: WardedClient<M>["check"];
  /** Shortcut to publish `model` for a tenant. */
  readonly syncModel: WardedClient<M>["syncModel"];
  /** Release underlying resources (for example Postgres pools). */
  readonly dispose: WardedClient<M>["dispose"];
  /**
   * Check whether the authenticated Better Auth session holds a relation on an object.
   * Accepts either an entity target (`authz.can(session, document(docId).viewer)`)
   * or `{ object, relation }`. Defaults `tenantId` to `session.session.activeOrganizationId`.
   */
  readonly can: {
    <T extends ModelTypesWithRelations<M>>(
      session: SessionLike | null | undefined,
      target: ObjectRelationTarget<T, ModelRelationName<M, T>>,
      options?: SessionCallOptions<M>,
    ): Promise<CheckResponse>;
    <T extends ModelTypesWithRelations<M>>(
      session: SessionLike | null | undefined,
      params: {
        readonly tenantId?: string;
        readonly object: TypedObjectInput<T>;
        readonly relation: ModelRelationName<M, T>;
        readonly context?: ModelContextInput<M>;
        readonly contextualTuples?: readonly ModelWriteTuple<M>[];
      },
    ): Promise<CheckResponse>;
  };
  /**
   * Route guard: verifies `session` holds a relation on an object and throws
   * Better Auth `APIError("UNAUTHORIZED")` or `APIError("FORBIDDEN")` otherwise.
   * Accepts either `authz.allowed(session, document(docId).viewer)` or `{ object, relation }`.
   */
  readonly allowed: {
    <T extends ModelTypesWithRelations<M>>(
      session: SessionLike | null | undefined,
      target: ObjectRelationTarget<T, ModelRelationName<M, T>>,
      options?: SessionCallOptions<M>,
    ): Promise<CheckResponse>;
    <T extends ModelTypesWithRelations<M>>(
      session: SessionLike | null | undefined,
      params: {
        readonly tenantId?: string;
        readonly object: TypedObjectInput<T>;
        readonly relation: ModelRelationName<M, T>;
        readonly context?: ModelContextInput<M>;
        readonly contextualTuples?: readonly ModelWriteTuple<M>[];
      },
    ): Promise<CheckResponse>;
  };
  /**
   * List all objects of a type that the authenticated Better Auth session holds a relation on.
   * Accepts either `authz.listObjects(session, document.viewer)` or `{ type, relation }`.
   */
  readonly listObjects: {
    <T extends ModelTypesWithRelations<M>>(
      session: SessionLike | null | undefined,
      target: EntityRelationHandle<T, ModelRelationName<M, T>>,
      options?: SessionCallOptions<M>,
    ): Promise<{ readonly objects: readonly ObjectRef[]; readonly consistencyToken: number }>;
    <T extends ModelTypesWithRelations<M>>(
      session: SessionLike | null | undefined,
      params: {
        readonly tenantId?: string;
        readonly type: T;
        readonly relation: ModelRelationName<M, T>;
        readonly context?: ModelContextInput<M>;
        readonly contextualTuples?: readonly ModelWriteTuple<M>[];
      },
    ): Promise<{ readonly objects: readonly ObjectRef[]; readonly consistencyToken: number }>;
  };
}

const formatTypedObject = (input: string | ObjectRef): string =>
  typeof input === "string" ? input : formatObjectRef(input);

const isObjectRelationTarget = (v: unknown): v is ObjectRelationTarget<any, any> =>
  typeof v === "object" && v !== null && (v as { kind?: unknown }).kind === "userset";

const isEntityRelationHandle = (v: unknown): v is EntityRelationHandle<any, any> =>
  typeof v === "object" && v !== null && (v as { kind?: unknown }).kind === "warded_relation_handle";

/**
 * Create a complete, schema-typed Better Auth + Warded integration from any `WardedClient<M>`
 * (such as `createWarded(model)` or `createPgWarded(model, ...)`).
 *
 * Returns `organizationHooks`, `plugin`, direct client shortcuts (`write`, `check`, `syncModel`,
 * `dispose`), and typed session helpers (`can`, `allowed`, `listObjects`) requiring no Effect code.
 */
export function createWardedBetterAuth<M extends TypedAuthModel<any, any>>(
  client: WardedClient<M>,
  options?: RoleMappingOptions & {
    readonly resolveTenantId?: (organizationId: string) => string;
  },
): WardedBetterAuthBridge<M> {
  const adapter = createEffectWardedAdapter(client.raw, {
    ...options,
    defaultModel: client.model,
  });
  const cfg = resolveMappingConfig(adapter);

  const resolveTenant = (
    session: SessionLike | null | undefined,
    explicitTenantId?: string,
  ): { readonly userId: string; readonly tenantId: string } => {
    if (!session?.user?.id) {
      throw new APIError("UNAUTHORIZED", { message: "Authentication required" });
    }
    const activeOrgId = session.session?.activeOrganizationId ?? undefined;
    const tenantId =
      explicitTenantId ??
      (activeOrgId
        ? adapter.resolveTenantId
          ? adapter.resolveTenantId(activeOrgId)
          : activeOrgId
        : undefined);
    if (!tenantId) {
      throw new APIError("BAD_REQUEST", {
        message: "Missing 'tenantId' and no active organization is set on session",
      });
    }
    return { userId: session.user.id, tenantId };
  };

  const toSessionCheckParams = (
    targetOrParams: any,
    opts?: SessionCallOptions<M>,
  ): SessionCheckParams => {
    if (isObjectRelationTarget(targetOrParams)) {
      return {
        ...(opts?.tenantId !== undefined ? { tenantId: opts.tenantId } : {}),
        object: formatObjectRef(targetOrParams.object),
        relation: targetOrParams.relation,
        ...(opts?.context !== undefined ? { context: opts.context } : {}),
        ...(opts?.contextualTuples !== undefined
          ? { contextualTuples: opts.contextualTuples as readonly TupleInput[] }
          : {}),
      };
    }
    return {
      ...(targetOrParams.tenantId !== undefined ? { tenantId: targetOrParams.tenantId } : {}),
      object: formatTypedObject(targetOrParams.object as string | ObjectRef),
      relation: targetOrParams.relation,
      ...(targetOrParams.context !== undefined ? { context: targetOrParams.context } : {}),
      ...(targetOrParams.contextualTuples !== undefined
        ? { contextualTuples: targetOrParams.contextualTuples as readonly TupleInput[] }
        : {}),
    };
  };

  return {
    model: client.model,
    client,
    options: adapter,
    organizationHooks: createOrganizationSyncHooks(adapter),
    plugin: wardedBetterAuthPlugin(adapter),
    write: client.write,
    check: client.check,
    syncModel: client.syncModel,
    dispose: client.dispose,
    can: (session: SessionLike | null | undefined, targetOrParams: any, opts?: SessionCallOptions<M>) =>
      checkSessionPermission(adapter, session, toSessionCheckParams(targetOrParams, opts)),
    allowed: (
      session: SessionLike | null | undefined,
      targetOrParams: any,
      opts?: SessionCallOptions<M>,
    ) => assertSessionPermission(adapter, session, toSessionCheckParams(targetOrParams, opts)),
    listObjects: (
      session: SessionLike | null | undefined,
      targetOrParams: any,
      opts?: SessionCallOptions<M>,
    ) => {
      const explicitTenantId = isEntityRelationHandle(targetOrParams)
        ? opts?.tenantId
        : targetOrParams.tenantId;
      const type = isEntityRelationHandle(targetOrParams)
        ? targetOrParams.typeName
        : targetOrParams.type;
      const relation = targetOrParams.relation;
      const context = isEntityRelationHandle(targetOrParams) ? opts?.context : targetOrParams.context;
      const contextualTuples = isEntityRelationHandle(targetOrParams)
        ? opts?.contextualTuples
        : targetOrParams.contextualTuples;
      const { userId, tenantId } = resolveTenant(session, explicitTenantId);
      return adapter.listObjects!({
        tenantId,
        user: `${cfg.userType}:${userId}`,
        type,
        relation,
        ...(context !== undefined ? { context } : {}),
        ...(contextualTuples !== undefined
          ? { contextualTuples: contextualTuples as readonly TupleInput[] }
          : {}),
      });
    },
  };
}
