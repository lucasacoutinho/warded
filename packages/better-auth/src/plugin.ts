import type { BetterAuthPlugin } from "better-auth";
import { APIError, createAuthEndpoint, sessionMiddleware } from "better-auth/api";
import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Schema from "effect/Schema";
import {
  formatObjectRef,
  formatUserRef,
  normalizeTuple,
  ResolutionTooComplexError,
  UnauthorizedError,
  WardedValidationError,
  type AuthModel,
  type BatchCheckItem,
  type BatchCheckRequest,
  type BatchCheckResponse,
  type BatchCheckSingleResult,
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

export const MAX_BETTER_AUTH_BATCH_CHECK_SIZE = 100;

const runUnwrapped = async <A, E>(effect: Effect.Effect<A, E>): Promise<A> => {
  const exit = await Effect.runPromiseExit(effect);
  if (Exit.isSuccess(exit)) return exit.value;
  throw Cause.squash(exit.cause);
};

export interface SessionLike {
  readonly user: { readonly id: string };
  readonly session?:
    | { readonly activeOrganizationId?: string | null | undefined }
    | null
    | undefined;
}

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
  /**
   * Authorizes an explicit `tenantId` override on browser session endpoints when it
   * differs from `session.session.activeOrganizationId`.
   * When omitted, browser endpoints fail closed with `403 FORBIDDEN` on cross-tenant overrides.
   */
  readonly authorizeTenant?: (session: SessionLike, tenantId: string) => boolean | Promise<boolean>;
  /**
   * Server-side CEL context provider for browser session endpoints. Values returned here
   * override any allowlisted client context keys.
   */
  readonly resolveContext?: (
    session: SessionLike,
    info: { readonly tenantId: string },
  ) => Readonly<Record<string, unknown>> | undefined | Promise<Readonly<Record<string, unknown>> | undefined>;
  /**
   * Allowlist of non-privileged `context` keys accepted from browser clients on session endpoints.
   * Defaults to empty (all client-supplied `context` keys are rejected with `403 FORBIDDEN`).
   */
  readonly allowClientContextKeys?: readonly string[];
  /**
   * Explicitly opt in to accepting client-supplied `contextualTuples` on browser session endpoints.
   * Defaults to `false` (rejected with `403 FORBIDDEN`) to prevent untrusted tuple injection.
   */
  readonly allowClientContextualTuples?: boolean;
  /**
   * Error callback invoked before re-throwing when an `organizationHooks` after-hook
   * fails to sync a role change or revocation, allowing apps to enqueue durable replay.
   */
  readonly onSyncError?: (event: BetterAuthOrgEvent, error: unknown) => void | Promise<void>;
}

export const createEffectWardedSync =
  (service: WardedServiceShape) =>
  (request: WriteRequest): Promise<{ readonly consistencyToken: number }> =>
    runUnwrapped(service.write(request));

export interface EffectWardedAdapterOptions extends RoleMappingOptions {
  readonly defaultModel?: string | AuthModel;
  readonly resolveTenantId?: (organizationId: string) => string;
  readonly authorizeTenant?: (session: SessionLike, tenantId: string) => boolean | Promise<boolean>;
  readonly resolveContext?: (
    session: SessionLike,
    info: { readonly tenantId: string },
  ) =>
    | Readonly<Record<string, unknown>>
    | undefined
    | Promise<Readonly<Record<string, unknown>> | undefined>;
  readonly allowClientContextKeys?: readonly string[];
  readonly allowClientContextualTuples?: boolean;
  readonly onSyncError?: (event: BetterAuthOrgEvent, error: unknown) => void | Promise<void>;
}

/**
 * Create a complete `WardedBetterAuthOptions` adapter backed by an Effect `Warded` service.
 * Automatically provisions `defaultModel` (defaults to `BETTER_AUTH_DEFAULT_MODEL`) on new
 * organizations when no model exists yet for that tenant.
 */
export const createEffectWardedAdapter = (
  service: WardedServiceShape,
  options?: EffectWardedAdapterOptions,
): WardedBetterAuthOptions => {
  const defaultModel = options?.defaultModel ?? BETTER_AUTH_DEFAULT_MODEL;
  const ensuredTenants = new Set<string>();
  return {
    ...options,
    writeTuples: (req) => runUnwrapped(service.write(req)),
    readTuples: (req) => runUnwrapped(service.read(req)),
    check: (req) => runUnwrapped(service.check(req)),
    batchCheck: (req) => runUnwrapped(service.batchCheck(req)),
    listObjects: (req) => runUnwrapped(service.listObjects(req)),
    ensureModel: async (tenantId) => {
      if (ensuredTenants.has(tenantId)) return;
      const existing = await runUnwrapped(service.getModel(tenantId));
      if (!existing) {
        await runUnwrapped(service.writeAuthorizationModel(tenantId, defaultModel));
      }
      ensuredTenants.add(tenantId);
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
  try {
    if (options.ensureModel && delta.writes.length > 0) {
      await options.ensureModel(delta.tenantId);
    }
    return await options.writeTuples({
      tenantId: delta.tenantId,
      writes: delta.writes,
      deletes: delta.deletes,
    });
  } catch (err) {
    await options.onSyncError?.(event, err);
    throw err;
  }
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
 * plugin `organizationHooks` option. Hooks execute after Better Auth commits its
 * own database write; configure `onSyncError` to record failed revocations or use
 * `syncBetterAuthEventInTx` when sharing a single Postgres transaction.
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
      // Better Auth's organization plugin with teams enabled creates the default team
      // before firing `afterCreateOrganization`, so ensure the tenant model exists here too.
      if (options.ensureModel) {
        await options.ensureModel(toTenantId(data.team.organizationId));
      }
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

export interface SessionCheckParams {
  readonly tenantId?: string;
  readonly relation: string;
  readonly object: string;
  readonly context?: Readonly<Record<string, unknown>>;
  readonly contextualTuples?: readonly TupleInput[];
}

const resolveActiveTenantId = (
  options: WardedBetterAuthOptions,
  session: SessionLike,
): string | undefined => {
  const activeOrgId = session.session?.activeOrganizationId ?? undefined;
  if (!activeOrgId) return undefined;
  return options.resolveTenantId ? options.resolveTenantId(activeOrgId) : activeOrgId;
};

const resolveTrustedServerScope = (
  options: WardedBetterAuthOptions,
  session: SessionLike | null | undefined,
  explicitTenantId?: string,
): { readonly userId: string; readonly tenantId: string } => {
  if (!session?.user?.id) {
    throw new APIError("UNAUTHORIZED", { message: "Authentication required" });
  }
  const tenantId = explicitTenantId ?? resolveActiveTenantId(options, session);
  if (!tenantId) {
    throw new APIError("BAD_REQUEST", {
      message: "Missing 'tenantId' and no active organization is set on session",
    });
  }
  return { userId: session.user.id, tenantId };
};

const resolveEndpointScope = async (
  options: WardedBetterAuthOptions,
  session: SessionLike | null | undefined,
  requestedTenantId?: string,
): Promise<{ readonly userId: string; readonly tenantId: string }> => {
  if (!session?.user?.id) {
    throw new APIError("UNAUTHORIZED", { message: "Authentication required" });
  }
  const activeTenantId = resolveActiveTenantId(options, session);
  if (requestedTenantId === undefined) {
    if (!activeTenantId) {
      throw new APIError("BAD_REQUEST", {
        message: "No active organization is set on session",
      });
    }
    return { userId: session.user.id, tenantId: activeTenantId };
  }
  if (activeTenantId !== undefined && requestedTenantId === activeTenantId) {
    return { userId: session.user.id, tenantId: activeTenantId };
  }
  if (!options.authorizeTenant) {
    throw new APIError("FORBIDDEN", {
      message: "Forbidden: explicit tenantId override requires server authorizeTenant policy",
    });
  }
  const permitted = await options.authorizeTenant(session, requestedTenantId);
  if (!permitted) {
    throw new APIError("FORBIDDEN", {
      message: "Forbidden: session is not authorized for the requested tenant",
    });
  }
  return { userId: session.user.id, tenantId: requestedTenantId };
};

const mapWardedToApiError = (err: unknown): never => {
  if (err instanceof APIError) throw err;
  if (err instanceof WardedValidationError || err instanceof ResolutionTooComplexError) {
    throw new APIError("BAD_REQUEST", { message: err.message });
  }
  if (err instanceof UnauthorizedError) {
    throw new APIError("FORBIDDEN", { message: err.message });
  }
  throw new APIError("INTERNAL_SERVER_ERROR", { message: "Authorization check failed" });
};

/**
 * Evaluate a Warded authorization check for a Better Auth session on the server.
 */
export async function checkSessionPermission(
  options: WardedBetterAuthOptions,
  session: SessionLike | null | undefined,
  params: SessionCheckParams,
): Promise<CheckResponse> {
  if (!options.check) {
    throw new APIError("INTERNAL_SERVER_ERROR", {
      message: "Warded Better Auth plugin requires 'check' callback for permission checks",
    });
  }
  const { userId, tenantId } = resolveTrustedServerScope(options, session, params.tenantId);
  const cfg = resolveMappingConfig(options);
  try {
    return await options.check({
      tenantId,
      user: `${cfg.userType}:${userId}`,
      relation: params.relation,
      object: params.object,
      ...(params.context !== undefined ? { context: params.context } : {}),
      ...(params.contextualTuples !== undefined ? { contextualTuples: params.contextualTuples } : {}),
    });
  } catch (err) {
    return mapWardedToApiError(err);
  }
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
 * - `POST /warded/batch-check`
 * - `POST /warded/list-objects`
 *
 * Security defaults:
 * - Scopes queries strictly to `session.session.activeOrganizationId` unless `authorizeTenant` approves an override.
 * - Rejects client-supplied `contextualTuples` unless `allowClientContextualTuples: true`.
 * - Rejects client-supplied `context` keys unless listed in `allowClientContextKeys`, and merges server `resolveContext` on top.
 *
 * Pair with `organization({ organizationHooks: createOrganizationSyncHooks(options) })`
 * to synchronize Better Auth organization, member, role, and team mutations into Warded.
 */
export function wardedBetterAuthPlugin(options: WardedBetterAuthOptions) {
  const cfg = resolveMappingConfig(options);
  const allowedClientKeys = new Set(options.allowClientContextKeys ?? []);
  const allowClientTuples = options.allowClientContextualTuples === true;

  const sanitizeClientContextualTuples = (
    tuples?: readonly TupleInput[],
  ): readonly TupleInput[] | undefined => {
    if (!tuples || tuples.length === 0) return undefined;
    if (!allowClientTuples) {
      throw new APIError("FORBIDDEN", {
        message: "Forbidden: client-supplied contextualTuples are disabled on session endpoints",
      });
    }
    return tuples;
  };

  const resolveEndpointContext = async (
    session: SessionLike,
    tenantId: string,
    clientContext?: Readonly<Record<string, unknown>>,
  ): Promise<Readonly<Record<string, unknown>> | undefined> => {
    let filteredClient: Record<string, unknown> | undefined;
    if (clientContext !== undefined) {
      const entries = Object.entries(clientContext);
      if (entries.length > 0) {
        filteredClient = {};
        for (const [k, v] of entries) {
          if (!allowedClientKeys.has(k)) {
            throw new APIError("FORBIDDEN", {
              message: `Forbidden: client-supplied context key '${k}' is not permitted`,
            });
          }
          filteredClient[k] = v;
        }
      }
    }
    const serverContext = options.resolveContext
      ? await options.resolveContext(session, { tenantId })
      : undefined;
    if (filteredClient && serverContext) {
      return { ...filteredClient, ...serverContext };
    }
    return serverContext ?? filteredClient;
  };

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
          if (!options.check) {
            throw new APIError("INTERNAL_SERVER_ERROR", {
              message: "Warded Better Auth plugin requires 'check' callback for permission checks",
            });
          }
          const { userId, tenantId } = await resolveEndpointScope(
            options,
            session,
            ctx.body.tenantId,
          );
          const contextualTuples = sanitizeClientContextualTuples(
            ctx.body.contextualTuples as readonly TupleInput[] | undefined,
          );
          const context = await resolveEndpointContext(session, tenantId, ctx.body.context);
          try {
            const res = await options.check({
              tenantId,
              user: `${cfg.userType}:${userId}`,
              relation: ctx.body.relation,
              object: ctx.body.object,
              ...(context !== undefined ? { context } : {}),
              ...(contextualTuples !== undefined ? { contextualTuples } : {}),
            });
            return ctx.json(res);
          } catch (err) {
            return mapWardedToApiError(err);
          }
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
          const { userId, tenantId } = await resolveEndpointScope(
            options,
            session,
            ctx.body.tenantId,
          );
          const contextualTuples = sanitizeClientContextualTuples(
            ctx.body.contextualTuples as readonly TupleInput[] | undefined,
          );
          const context = await resolveEndpointContext(session, tenantId, ctx.body.context);
          try {
            const res = await options.listObjects({
              tenantId,
              user: `${cfg.userType}:${userId}`,
              type: ctx.body.type,
              relation: ctx.body.relation,
              ...(context !== undefined ? { context } : {}),
              ...(contextualTuples !== undefined ? { contextualTuples } : {}),
            });
            return ctx.json({
              objects: res.objects.map(formatObjectRef),
              consistencyToken: res.consistencyToken,
            });
          } catch (err) {
            return mapWardedToApiError(err);
          }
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
          if (ctx.body.checks.length > MAX_BETTER_AUTH_BATCH_CHECK_SIZE) {
            throw new APIError("BAD_REQUEST", {
              message: `Batch check size (${ctx.body.checks.length}) exceeds maximum allowed (${MAX_BETTER_AUTH_BATCH_CHECK_SIZE})`,
            });
          }
          const { userId, tenantId } = await resolveEndpointScope(
            options,
            session,
            ctx.body.tenantId,
          );
          const user = `${cfg.userType}:${userId}`;
          const sharedTuples = sanitizeClientContextualTuples(
            ctx.body.contextualTuples as readonly TupleInput[] | undefined,
          );
          const sharedContext = await resolveEndpointContext(session, tenantId, ctx.body.context);

          const preparedChecks: BatchCheckItem[] = [];
          for (const item of ctx.body.checks) {
            const itemTuples = sanitizeClientContextualTuples(
              item.contextualTuples as readonly TupleInput[] | undefined,
            );
            const itemContext =
              item.context !== undefined
                ? await resolveEndpointContext(session, tenantId, item.context)
                : undefined;
            const mergedCtx =
              sharedContext && itemContext
                ? { ...sharedContext, ...itemContext }
                : (itemContext ?? sharedContext);
            const mergedTuples =
              sharedTuples && itemTuples
                ? [...sharedTuples, ...itemTuples]
                : (itemTuples ?? sharedTuples);
            preparedChecks.push({
              correlationId: item.correlationId,
              user,
              relation: item.relation,
              object: item.object,
              ...(mergedCtx !== undefined ? { context: mergedCtx } : {}),
              ...(mergedTuples !== undefined ? { contextualTuples: mergedTuples } : {}),
            });
          }

          if (options.batchCheck) {
            try {
              const batch = await options.batchCheck({ tenantId, checks: preparedChecks });
              const results: Record<string, boolean> = {};
              for (const [key, entry] of Object.entries(batch.results)) {
                results[key] = "allowed" in entry ? entry.allowed : false;
              }
              return ctx.json({
                results,
                details: batch.results,
                consistencyToken: batch.consistencyToken,
              });
            } catch (err) {
              return mapWardedToApiError(err);
            }
          }

          const checkFn = options.check;
          if (!checkFn) {
            throw new APIError("INTERNAL_SERVER_ERROR", {
              message: "Warded Better Auth plugin requires 'batchCheck' or 'check' callback",
            });
          }

          const results: Record<string, boolean> = {};
          const details: Record<string, BatchCheckSingleResult> = {};
          let consistencyToken = 0;
          await Promise.all(
            preparedChecks.map(async (item) => {
              try {
                const res = await checkFn({
                  tenantId,
                  user: item.user,
                  relation: item.relation,
                  object: item.object,
                  ...(item.context !== undefined ? { context: item.context } : {}),
                  ...(item.contextualTuples !== undefined
                    ? { contextualTuples: item.contextualTuples }
                    : {}),
                });
                results[item.correlationId] = res.allowed;
                details[item.correlationId] = { allowed: res.allowed, outcome: res.outcome };
                if (res.consistencyToken > consistencyToken) consistencyToken = res.consistencyToken;
              } catch (err) {
                results[item.correlationId] = false;
                const code =
                  err instanceof WardedValidationError || err instanceof ResolutionTooComplexError
                    ? err.code
                    : 5000;
                const message =
                  err instanceof WardedValidationError || err instanceof ResolutionTooComplexError
                    ? err.message
                    : "Authorization check failed";
                details[item.correlationId] = { error: { code, message } };
              }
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
  options?: Omit<EffectWardedAdapterOptions, "defaultModel">,
): WardedBetterAuthBridge<M> {
  const adapter = createEffectWardedAdapter(client.raw, {
    ...options,
    defaultModel: client.model,
  });
  const cfg = resolveMappingConfig(adapter);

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
    listObjects: async (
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
      const { userId, tenantId } = resolveTrustedServerScope(adapter, session, explicitTenantId);
      try {
        return await adapter.listObjects!({
          tenantId,
          user: `${cfg.userType}:${userId}`,
          type,
          relation,
          ...(context !== undefined ? { context } : {}),
          ...(contextualTuples !== undefined
            ? { contextualTuples: contextualTuples as readonly TupleInput[] }
            : {}),
        });
      } catch (err) {
        return mapWardedToApiError(err);
      }
    },
  };
}
