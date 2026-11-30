import type { BetterAuthPlugin } from "better-auth";
import { APIError, createAuthEndpoint, sessionMiddleware } from "better-auth/api";
import {
  McpInsufficientScopeError,
  ResolutionTooComplexError,
  TupleConflictError,
  UnauthorizedError,
  WardedValidationError,
} from "../errors.ts";
import {
  buildMcpContext,
  createMcpAuthorizer,
  isMcpPrincipal,
  principalFromAuthInfo,
  principalFromClaims,
  toMcpAuthInfo,
  type McpAccessTokenClaims,
  type McpAuthInfoLike,
  type McpAuthorizerOptions,
  type McpPrincipal,
  type McpSessionAuthz,
  type ResolveMcpPrincipalOptions,
  type WardedMcpAuthorizer,
} from "../mcp/authz.ts";
import type {
  BatchCanEntry,
  BatchCheckItem,
  BatchCheckRequest,
  BatchCheckResponse,
  BatchCheckSingleResult,
  CheckRequest,
  CheckResponse,
  ListObjectsRequest,
  ReadRequest,
  WardedClient,
  WardedEngine,
  WriteRequest,
} from "../runtime.ts";
import {
  isWardedSchema,
  type ContextFor,
  type EntityRelationHandle,
  type ObjectRelationTarget,
  type SchemaAnyContext,
  type SchemaRelationName,
  type SchemaTypesWithRelations,
  type SchemaWriteTuple,
  type TypedObjectInput,
  type WardedSchema,
} from "../schema.ts";
import type { TupleMutationBatch } from "../store.ts";
import {
  formatObjectRef,
  formatUserRef,
  normalizeTuple,
  type AuthModel,
  type ObjectRef,
  type Tuple,
  type TupleInput,
} from "../types.ts";
import {
  betterAuthSchema,
  mapBetterAuthEventToDelta,
  resolveMappingConfig,
  type BetterAuthOrgEvent,
  type RoleMappingOptions,
} from "./mapping.ts";

export const MAX_BETTER_AUTH_BATCH_CHECK_SIZE = 100;

export interface SessionLike {
  readonly user: { readonly id: string };
  readonly session?:
    | { readonly activeOrganizationId?: string | null | undefined }
    | null
    | undefined;
}

/**
 * Any authenticated Better Auth caller: either a cookie/session object or a
 * verified `@better-auth/mcp` / OAuth 2.1 `McpPrincipal`.
 */
export type BetterAuthPrincipal = SessionLike | McpPrincipal;

export interface WardedBetterAuthOptions extends RoleMappingOptions {
  readonly writeTuples: (request: WriteRequest) => Promise<{ readonly consistencyToken: number }>;
  readonly readTuples?: (
    request: ReadRequest,
  ) => Promise<{ readonly tuples: readonly Tuple[]; readonly continuationToken?: string }>;
  readonly check?: (request: CheckRequest) => Promise<CheckResponse>;
  readonly batchCheck?: (request: BatchCheckRequest) => Promise<BatchCheckResponse>;
  readonly listObjects?: (
    request: ListObjectsRequest,
  ) => Promise<{ readonly objects: readonly ObjectRef[]; readonly consistencyToken: number }>;
  readonly ensureModel?: (tenantId: string) => Promise<void>;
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
  readonly onError?: (error: unknown) => void | Promise<void>;
  readonly onDeleteOrganizationCleanup?: (organizationId: string, tenantId: string) => Promise<void>;
}

export interface WardedAdapterOptions extends RoleMappingOptions {
  readonly defaultModel?: string | AuthModel | WardedSchema<any, any>;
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
  readonly onError?: (error: unknown) => void | Promise<void>;
  readonly onDeleteOrganizationCleanup?: (organizationId: string, tenantId: string) => Promise<void>;
}

const resolveEngine = (target: WardedEngine | WardedClient<any>): WardedEngine =>
  "engine" in target ? target.engine : target;

export function createWardedAdapter(
  target: WardedEngine | WardedClient<any>,
  options?: WardedAdapterOptions,
): WardedBetterAuthOptions {
  const engine = resolveEngine(target);
  const rawDefault =
    options?.defaultModel ??
    ("schema" in target ? target.schema.model : betterAuthSchema.model);
  const defaultModel: string | AuthModel = isWardedSchema(rawDefault)
    ? rawDefault.model
    : rawDefault;
  const ensuredTenants = new Set<string>();

  return {
    ...options,
    writeTuples: (req) => engine.write(req),
    readTuples: (req) => engine.read(req),
    check: (req) => engine.check(req),
    batchCheck: (req) => engine.batchCheck(req),
    listObjects: (req) => engine.listObjects(req),
    ensureModel: async (tenantId) => {
      if (ensuredTenants.has(tenantId)) return;
      const existing = await engine.getModel(tenantId);
      if (!existing) {
        await engine.writeAuthorizationModel(tenantId, defaultModel);
      }
      ensuredTenants.add(tenantId);
    },
  };
}

const reportSyncError = async (
  options: WardedBetterAuthOptions,
  event: BetterAuthOrgEvent,
  error: unknown,
): Promise<void> => {
  if (!options.onSyncError) return;
  try {
    await options.onSyncError(event, error);
  } catch {
    // Preserve the original synchronization failure even if the error hook throws.
  }
};

const runWithSyncErrorReporting = async <T>(
  event: BetterAuthOrgEvent,
  options: WardedBetterAuthOptions,
  fn: () => Promise<T>,
): Promise<T> => {
  try {
    return await fn();
  } catch (err) {
    await reportSyncError(options, event, err);
    throw err;
  }
};

/** Also as the error that either HTTP client reports for a remote server (409, code 2017). */
export const isConditionConflict = (err: unknown): boolean => {
  if (err instanceof TupleConflictError) return err.kind === "condition";
  if (!(err instanceof Error)) return false;
  const { _tag, status, code } = err as {
    readonly _tag?: unknown;
    readonly status?: unknown;
    readonly code?: unknown;
  };
  return (status === 409 || _tag === "WardedHttpConflict") && code === 2017;
};

/**
 * Write one event atomically. If a granted role is stored with a condition, apply the revocations of
 * the event without its grants and rethrow: the conflict must not keep the old role in place.
 */
const writeKeepingRevocations = async <T, A>(
  writes: readonly T[],
  deletes: readonly T[],
  write: (batch: { readonly writes?: readonly T[]; readonly deletes: readonly T[] }) => Promise<A>,
): Promise<A> => {
  try {
    return await write({ writes, deletes });
  } catch (err) {
    if (deletes.length > 0 && isConditionConflict(err)) await write({ deletes });
    throw err;
  }
};

export const dedupeTupleInputs = (tuples: readonly TupleInput[]): TupleInput[] => {
  const seen = new Set<string>();
  const out: TupleInput[] = [];
  for (const t of tuples) {
    const obj = typeof t.object === "string" ? t.object : formatObjectRef(t.object);
    const usr = typeof t.user === "string" ? t.user : formatUserRef(t.user);
    const key = `${obj}\0${t.relation}\0${usr}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(t);
    }
  }
  return out;
};

const readAllMatchingTuples = async (
  readTuples: NonNullable<WardedBetterAuthOptions["readTuples"]>,
  baseReq: Omit<ReadRequest, "continuationToken" | "pageSize">,
): Promise<Array<{ readonly user: string; readonly relation: string; readonly object: string }>> => {
  const out: Array<{ readonly user: string; readonly relation: string; readonly object: string }> = [];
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

const readEntityCascadeDeletes = async (
  readTuples: NonNullable<WardedBetterAuthOptions["readTuples"]>,
  tenantId: string,
  entityRef: string,
  memberRelation: string,
): Promise<TupleInput[]> => [
  ...(await readAllMatchingTuples(readTuples, { tenantId, object: entityRef })),
  ...(await readAllMatchingTuples(readTuples, {
    tenantId,
    user: `${entityRef}#${memberRelation}`,
  })),
];

const cleanupDeletedOrganization = async (
  organizationId: string,
  options: WardedBetterAuthOptions,
): Promise<{ readonly consistencyToken: number } | undefined> => {
  const cfg = resolveMappingConfig(options);
  const tenantId = options.resolveTenantId ? options.resolveTenantId(organizationId) : organizationId;
  if (options.onDeleteOrganizationCleanup) {
    await options.onDeleteOrganizationCleanup(organizationId, tenantId);
    return undefined;
  }
  if (!options.readTuples) {
    throw new WardedValidationError({
      code: 2000,
      message:
        "Cannot clean up deleted organization without 'readTuples' or 'onDeleteOrganizationCleanup'",
    });
  }
  if (!options.resolveTenantId) {
    const allTenantTuples = await readAllMatchingTuples(options.readTuples, { tenantId });
    if (allTenantTuples.length > 0) {
      return options.writeTuples({ tenantId, deletes: allTenantTuples });
    }
    return undefined;
  }
  const orgRef = `${cfg.organizationType}:${organizationId}`;
  const onOrg = await readAllMatchingTuples(options.readTuples, { tenantId, object: orgRef });
  const fromOrg = await readAllMatchingTuples(options.readTuples, { tenantId, user: orgRef });
  const childDeletes: TupleInput[] = [];
  const childKinds = [
    {
      orgRelation: cfg.teamOrganizationRelation,
      prefix: `${cfg.teamType}:`,
      memberRelation: cfg.teamMemberRelation,
      seen: new Set<string>(),
    },
    {
      orgRelation: cfg.groupOrganizationRelation,
      prefix: `${cfg.groupType}:`,
      memberRelation: cfg.groupMemberRelation,
      seen: new Set<string>(),
    },
  ];
  for (const tuple of fromOrg) {
    for (const kind of childKinds) {
      if (
        tuple.relation === kind.orgRelation &&
        tuple.object.startsWith(kind.prefix) &&
        !kind.seen.has(tuple.object)
      ) {
        kind.seen.add(tuple.object);
        childDeletes.push(
          ...(await readEntityCascadeDeletes(
            options.readTuples,
            tenantId,
            tuple.object,
            kind.memberRelation,
          )),
        );
      }
    }
  }
  const deletes = dedupeTupleInputs([...onOrg, ...fromOrg, ...childDeletes]);
  if (deletes.length > 0) {
    return options.writeTuples({ tenantId, deletes });
  }
  return undefined;
};

export const syncBetterAuthEvent = async (
  event: BetterAuthOrgEvent,
  options: WardedBetterAuthOptions,
): Promise<{ readonly consistencyToken: number } | undefined> =>
  runWithSyncErrorReporting(event, options, async () => {
    if (event.kind === "organizationDeleted") {
      return cleanupDeletedOrganization(event.organizationId, options);
    }
    const delta = mapBetterAuthEventToDelta(event, options);
    if (event.kind === "teamDeleted" || event.kind === "scimGroupDeleted") {
      if (!options.readTuples) {
        throw new WardedValidationError({
          code: 2000,
          message: `Cannot clean up deleted ${event.kind === "teamDeleted" ? "team" : "SCIM group"} without 'readTuples' to revoke member tuples and userset grants`,
        });
      }
      const cfg = resolveMappingConfig(options);
      const ref =
        event.kind === "teamDeleted"
          ? `${cfg.teamType}:${event.teamId}`
          : `${cfg.groupType}:${event.groupId}`;
      const memberRel =
        event.kind === "teamDeleted" ? cfg.teamMemberRelation : cfg.groupMemberRelation;
      const cascaded = await readEntityCascadeDeletes(
        options.readTuples,
        delta.tenantId,
        ref,
        memberRel,
      );
      const deletes = dedupeTupleInputs([...delta.deletes, ...cascaded]);
      if (deletes.length === 0) return undefined;
      return options.writeTuples({ tenantId: delta.tenantId, deletes });
    }
    if (delta.writes.length === 0 && delta.deletes.length === 0) {
      return undefined;
    }
    if (options.ensureModel && delta.writes.length > 0) {
      await options.ensureModel(delta.tenantId);
    }
    return writeKeepingRevocations(delta.writes, delta.deletes, (batch) =>
      options.writeTuples({ tenantId: delta.tenantId, ...batch }),
    );
  });

/**
 * Pure-Promise transactional Better Auth event sync for Drizzle async transactions (`PgStore.inTx`).
 */
export async function syncBetterAuthEventInTx(
  event: BetterAuthOrgEvent,
  mutateInTx: (
    tenantId: string,
    batch: TupleMutationBatch,
  ) => Promise<{ readonly version: number }>,
  options?: RoleMappingOptions & {
    readonly resolveTenantId?: (organizationId: string) => string;
    readonly readTuplesInTx?: (
      request: ReadRequest,
    ) => Promise<{ readonly tuples: readonly Tuple[]; readonly continuationToken?: string }>;
  },
): Promise<{ readonly consistencyToken: number } | undefined> {
  if (event.kind === "organizationDeleted") {
    throw new WardedValidationError({
      code: 2000,
      message:
        "organizationDeleted requires tenant/child tuple enumeration and cannot be applied via static syncBetterAuthEventInTx; use syncBetterAuthEvent or purge the tenant in-transaction",
    });
  }
  const delta = mapBetterAuthEventToDelta(event, options);
  let rawDeletes: readonly TupleInput[] = delta.deletes;
  if (event.kind === "teamDeleted" || event.kind === "scimGroupDeleted") {
    if (!options?.readTuplesInTx) {
      throw new WardedValidationError({
        code: 2000,
        message: `${event.kind} requires enumerating member tuples and #member userset grants; pass options.readTuplesInTx to revoke atomically inside the transaction, or use syncBetterAuthEvent with readTuples`,
      });
    }
    const cfg = resolveMappingConfig(options);
    const ref =
      event.kind === "teamDeleted"
        ? `${cfg.teamType}:${event.teamId}`
        : `${cfg.groupType}:${event.groupId}`;
    const memberRel =
      event.kind === "teamDeleted" ? cfg.teamMemberRelation : cfg.groupMemberRelation;
    const cascaded = await readEntityCascadeDeletes(
      options.readTuplesInTx,
      delta.tenantId,
      ref,
      memberRel,
    );
    rawDeletes = dedupeTupleInputs([...delta.deletes, ...cascaded]);
  }
  if (delta.writes.length === 0 && rawDeletes.length === 0) {
    return undefined;
  }
  const writes: Tuple[] = [];
  for (const w of delta.writes) {
    const t = normalizeTuple(w);
    if (!t) {
      throw new WardedValidationError({
        code: 2000,
        message: `Invalid write tuple: ${JSON.stringify(w)}`,
      });
    }
    writes.push(t);
  }
  const deletes: Tuple[] = [];
  for (const d of rawDeletes) {
    const t = normalizeTuple(d);
    if (!t) {
      throw new WardedValidationError({
        code: 2000,
        message: `Invalid delete tuple: ${JSON.stringify(d)}`,
      });
    }
    deletes.push(t);
  }
  const { version } = await writeKeepingRevocations(writes, deletes, (batch) =>
    mutateInTx(delta.tenantId, batch),
  );
  return { consistencyToken: version };
}

export function createOrganizationSyncHooks(options: WardedBetterAuthOptions) {
  return {
    afterCreateOrganization: async (data: {
      readonly organization: { readonly id: string };
      readonly member: {
        readonly organizationId: string;
        readonly userId: string;
        readonly role: string;
      };
    }) => {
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

    beforeDeleteOrganization: async (_data: { readonly organization: { readonly id: string } }) => {
      if (!options.readTuples && !options.onDeleteOrganizationCleanup) {
        throw new WardedValidationError({
          code: 2000,
          message:
            "Cannot delete organization without 'readTuples' or 'onDeleteOrganizationCleanup' configured to revoke Warded tuples",
        });
      }
    },

    afterDeleteOrganization: async (data: { readonly organization: { readonly id: string } }) => {
      await syncBetterAuthEvent(
        { kind: "organizationDeleted", organizationId: data.organization.id },
        options,
      );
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
      readonly team: { readonly id: string; readonly organizationId: string };
    }) => {
      await syncBetterAuthEvent(
        { kind: "teamCreated", organizationId: data.team.organizationId, teamId: data.team.id },
        options,
      );
    },

    beforeDeleteTeam: async (_data: {
      readonly team: { readonly id: string; readonly organizationId: string };
    }) => {
      if (!options.readTuples) {
        throw new WardedValidationError({
          code: 2000,
          message:
            "Cannot delete team without 'readTuples' configured to revoke member tuples and userset grants",
        });
      }
    },

    afterDeleteTeam: async (data: {
      readonly team: { readonly id: string; readonly organizationId: string };
    }) => {
      await syncBetterAuthEvent(
        { kind: "teamDeleted", organizationId: data.team.organizationId, teamId: data.team.id },
        options,
      );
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
  principal: BetterAuthPrincipal | null | undefined,
  explicitTenantId?: string,
): {
  readonly userId: string;
  readonly tenantId: string;
  readonly mcpPrincipal?: McpPrincipal;
} => {
  if (isMcpPrincipal(principal)) {
    const rawTenant = principal.tenantId;
    const mappedTenant =
      rawTenant !== undefined
        ? options.resolveTenantId
          ? options.resolveTenantId(rawTenant)
          : rawTenant
        : undefined;
    const tenantId = explicitTenantId ?? mappedTenant;
    if (!tenantId) {
      throw new APIError("BAD_REQUEST", {
        message: "Missing 'tenantId' and no organization or tenant claim is set on MCP principal",
      });
    }
    return { userId: principal.userId, tenantId, mcpPrincipal: principal };
  }
  if (!principal?.user?.id) {
    throw new APIError("UNAUTHORIZED", { message: "Authentication required" });
  }
  const tenantId = explicitTenantId ?? resolveActiveTenantId(options, principal);
  if (!tenantId) {
    throw new APIError("BAD_REQUEST", {
      message: "Missing 'tenantId' and no active organization is set on session",
    });
  }
  return { userId: principal.user.id, tenantId };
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
      throw new APIError("BAD_REQUEST", { message: "No active organization is set on session" });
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

const reportEndpointError = (options: WardedBetterAuthOptions | undefined, err: unknown): void => {
  if (!options?.onError) return;
  try {
    void Promise.resolve(options.onError(err)).catch(() => {
      // Preserve API error response even if async observer rejects.
    });
  } catch {
    // Preserve API error response even if observer throws synchronously.
  }
};

const mapWardedToApiError = (err: unknown, options?: WardedBetterAuthOptions): never => {
  if (err instanceof APIError) throw err;
  if (err instanceof WardedValidationError || err instanceof ResolutionTooComplexError) {
    throw new APIError("BAD_REQUEST", { message: err.message });
  }
  if (err instanceof UnauthorizedError) {
    throw new APIError("FORBIDDEN", { message: err.message });
  }
  if (err instanceof McpInsufficientScopeError) {
    throw new APIError("FORBIDDEN", { message: err.message });
  }
  reportEndpointError(options, err);
  throw new APIError("INTERNAL_SERVER_ERROR", {
    message: "Authorization check failed",
    cause: err,
  });
};

export async function checkSessionPermission(
  options: WardedBetterAuthOptions,
  principal: BetterAuthPrincipal | null | undefined,
  params: SessionCheckParams,
): Promise<CheckResponse> {
  if (!options.check) {
    throw new APIError("INTERNAL_SERVER_ERROR", {
      message: "Warded Better Auth plugin requires 'check' callback for permission checks",
    });
  }
  try {
    const { userId, tenantId, mcpPrincipal } = resolveTrustedServerScope(
      options,
      principal,
      params.tenantId,
    );
    const cfg = resolveMappingConfig(options);
    const context = mcpPrincipal
      ? buildMcpContext(
          mcpPrincipal,
          params.context !== undefined ? { extraContext: params.context } : undefined,
        )
      : params.context;
    return await options.check({
      tenantId,
      user: `${cfg.userType}:${userId}`,
      relation: params.relation,
      object: params.object,
      ...(context !== undefined ? { context } : {}),
      ...(params.contextualTuples !== undefined ? { contextualTuples: params.contextualTuples } : {}),
    });
  } catch (err) {
    return mapWardedToApiError(err, options);
  }
}

export async function assertSessionPermission(
  options: WardedBetterAuthOptions,
  principal: BetterAuthPrincipal | null | undefined,
  params: SessionCheckParams,
): Promise<CheckResponse> {
  const res = await checkSessionPermission(options, principal, params);
  if (!res.allowed) {
    throw new APIError("FORBIDDEN", {
      message: `Forbidden: lacks '${params.relation}' on '${params.object}'`,
    });
  }
  return res;
}

/* -------------------------------------------------------------------------- */
/*  Zero-dependency Standard Schema v1 body validators for Better Auth        */
/* -------------------------------------------------------------------------- */

interface StandardSchemaIssue {
  readonly message: string;
  readonly path?: readonly (string | number)[];
}

type StandardSchemaResult<T> =
  | { readonly value: T; readonly issues?: undefined }
  | { readonly issues: readonly StandardSchemaIssue[] };

interface StandardSchemaV1<T> {
  readonly "~standard": {
    readonly version: 1;
    readonly vendor: string;
    readonly validate: (value: unknown) => StandardSchemaResult<T>;
    readonly types?: { readonly input: T; readonly output: T };
  };
}

const makeStandardSchema = <T>(
  validate: (value: unknown) => StandardSchemaResult<T>,
): StandardSchemaV1<T> => ({
  "~standard": { version: 1, vendor: "warded", validate },
});

const isPlainObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

interface WireTupleBody {
  readonly user: string;
  readonly relation: string;
  readonly object: string;
  readonly condition?: { readonly name: string; readonly context?: Readonly<Record<string, unknown>> };
}

const validateWireTuples = (
  raw: unknown,
  path: readonly (string | number)[],
): StandardSchemaResult<readonly WireTupleBody[] | undefined> => {
  if (raw === undefined) return { value: undefined };
  if (!Array.isArray(raw)) {
    return { issues: [{ message: "Expected array of tuples", path }] };
  }
  const out: WireTupleBody[] = [];
  for (let i = 0; i < raw.length; i++) {
    const item = raw[i];
    if (
      !isPlainObj(item) ||
      typeof item.user !== "string" ||
      typeof item.relation !== "string" ||
      typeof item.object !== "string"
    ) {
      return { issues: [{ message: "Expected tuple with string user, relation, object", path: [...path, i] }] };
    }
    let cond: WireTupleBody["condition"];
    if (item.condition !== undefined) {
      if (!isPlainObj(item.condition) || typeof item.condition.name !== "string") {
        return { issues: [{ message: "Expected condition object with string name", path: [...path, i, "condition"] }] };
      }
      if (item.condition.context !== undefined && !isPlainObj(item.condition.context)) {
        return { issues: [{ message: "Expected condition.context object", path: [...path, i, "condition", "context"] }] };
      }
      cond =
        item.condition.context !== undefined
          ? { name: item.condition.name, context: item.condition.context }
          : { name: item.condition.name };
    }
    out.push(
      cond !== undefined
        ? { user: item.user, relation: item.relation, object: item.object, condition: cond }
        : { user: item.user, relation: item.relation, object: item.object },
    );
  }
  return { value: out };
};

interface CheckBody {
  readonly tenantId?: string;
  readonly relation: string;
  readonly object: string;
  readonly context?: Readonly<Record<string, unknown>>;
  readonly contextualTuples?: readonly WireTupleBody[];
}

const WardedCheckBodySchema = makeStandardSchema<CheckBody>((raw) => {
  if (!isPlainObj(raw)) return { issues: [{ message: "Expected JSON object body" }] };
  if (raw.tenantId !== undefined && typeof raw.tenantId !== "string") {
    return { issues: [{ message: "Expected string tenantId", path: ["tenantId"] }] };
  }
  if (typeof raw.relation !== "string") {
    return { issues: [{ message: "Expected string relation", path: ["relation"] }] };
  }
  if (typeof raw.object !== "string") {
    return { issues: [{ message: "Expected string object", path: ["object"] }] };
  }
  if (raw.context !== undefined && !isPlainObj(raw.context)) {
    return { issues: [{ message: "Expected object context", path: ["context"] }] };
  }
  const tuples = validateWireTuples(raw.contextualTuples, ["contextualTuples"]);
  if (tuples.issues) return tuples;
  return {
    value: {
      ...(raw.tenantId !== undefined ? { tenantId: raw.tenantId } : {}),
      relation: raw.relation,
      object: raw.object,
      ...(raw.context !== undefined ? { context: raw.context } : {}),
      ...(tuples.value !== undefined ? { contextualTuples: tuples.value } : {}),
    },
  };
});

interface ListObjectsBody {
  readonly tenantId?: string;
  readonly type: string;
  readonly relation: string;
  readonly context?: Readonly<Record<string, unknown>>;
  readonly contextualTuples?: readonly WireTupleBody[];
}

const WardedListObjectsBodySchema = makeStandardSchema<ListObjectsBody>((raw) => {
  if (!isPlainObj(raw)) return { issues: [{ message: "Expected JSON object body" }] };
  if (raw.tenantId !== undefined && typeof raw.tenantId !== "string") {
    return { issues: [{ message: "Expected string tenantId", path: ["tenantId"] }] };
  }
  if (typeof raw.type !== "string") {
    return { issues: [{ message: "Expected string type", path: ["type"] }] };
  }
  if (typeof raw.relation !== "string") {
    return { issues: [{ message: "Expected string relation", path: ["relation"] }] };
  }
  if (raw.context !== undefined && !isPlainObj(raw.context)) {
    return { issues: [{ message: "Expected object context", path: ["context"] }] };
  }
  const tuples = validateWireTuples(raw.contextualTuples, ["contextualTuples"]);
  if (tuples.issues) return tuples;
  return {
    value: {
      ...(raw.tenantId !== undefined ? { tenantId: raw.tenantId } : {}),
      type: raw.type,
      relation: raw.relation,
      ...(raw.context !== undefined ? { context: raw.context } : {}),
      ...(tuples.value !== undefined ? { contextualTuples: tuples.value } : {}),
    },
  };
});

interface BatchCheckBody {
  readonly tenantId?: string;
  readonly checks: readonly {
    readonly correlationId: string;
    readonly relation: string;
    readonly object: string;
    readonly context?: Readonly<Record<string, unknown>>;
    readonly contextualTuples?: readonly WireTupleBody[];
  }[];
  readonly context?: Readonly<Record<string, unknown>>;
  readonly contextualTuples?: readonly WireTupleBody[];
}

const WardedBatchCheckBodySchema = makeStandardSchema<BatchCheckBody>((raw) => {
  if (!isPlainObj(raw)) return { issues: [{ message: "Expected JSON object body" }] };
  if (raw.tenantId !== undefined && typeof raw.tenantId !== "string") {
    return { issues: [{ message: "Expected string tenantId", path: ["tenantId"] }] };
  }
  if (!Array.isArray(raw.checks)) {
    return { issues: [{ message: "Expected array checks", path: ["checks"] }] };
  }
  if (raw.context !== undefined && !isPlainObj(raw.context)) {
    return { issues: [{ message: "Expected object context", path: ["context"] }] };
  }
  const sharedTuples = validateWireTuples(raw.contextualTuples, ["contextualTuples"]);
  if (sharedTuples.issues) return sharedTuples;

  const checks: {
    readonly correlationId: string;
    readonly relation: string;
    readonly object: string;
    readonly context?: Readonly<Record<string, unknown>>;
    readonly contextualTuples?: readonly WireTupleBody[];
  }[] = [];
  for (let i = 0; i < raw.checks.length; i++) {
    const item = raw.checks[i];
    if (
      !isPlainObj(item) ||
      typeof item.correlationId !== "string" ||
      typeof item.relation !== "string" ||
      typeof item.object !== "string"
    ) {
      return {
        issues: [{ message: "Expected check item with correlationId, relation, object", path: ["checks", i] }],
      };
    }
    if (item.context !== undefined && !isPlainObj(item.context)) {
      return { issues: [{ message: "Expected object context", path: ["checks", i, "context"] }] };
    }
    const itemTuples = validateWireTuples(item.contextualTuples, ["checks", i, "contextualTuples"]);
    if (itemTuples.issues) return itemTuples;
    checks.push({
      correlationId: item.correlationId,
      relation: item.relation,
      object: item.object,
      ...(item.context !== undefined ? { context: item.context } : {}),
      ...(itemTuples.value !== undefined ? { contextualTuples: itemTuples.value } : {}),
    });
  }

  return {
    value: {
      ...(raw.tenantId !== undefined ? { tenantId: raw.tenantId } : {}),
      checks,
      ...(raw.context !== undefined ? { context: raw.context } : {}),
      ...(sharedTuples.value !== undefined ? { contextualTuples: sharedTuples.value } : {}),
    },
  };
});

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

  const filterClientContext = (
    clientContext?: Readonly<Record<string, unknown>>,
  ): Record<string, unknown> | undefined => {
    if (clientContext === undefined) return undefined;
    const entries = Object.entries(clientContext);
    if (entries.length === 0) return undefined;
    const filtered = Object.create(null) as Record<string, unknown>;
    for (const [k, v] of entries) {
      if (!allowedClientKeys.has(k)) {
        throw new APIError("FORBIDDEN", {
          message: `Forbidden: client-supplied context key '${k}' is not permitted`,
        });
      }
      filtered[k] = v;
    }
    return filtered;
  };

  const mergeContextMaps = (
    ...maps: readonly (Readonly<Record<string, unknown>> | undefined)[]
  ): Readonly<Record<string, unknown>> | undefined => {
    let out: Record<string, unknown> | undefined;
    for (const m of maps) {
      if (!m) continue;
      if (!out) out = Object.create(null) as Record<string, unknown>;
      for (const [k, v] of Object.entries(m)) {
        out[k] = v;
      }
    }
    return out;
  };

  const resolveEndpointContext = async (
    session: SessionLike,
    tenantId: string,
    clientContext?: Readonly<Record<string, unknown>>,
  ): Promise<Readonly<Record<string, unknown>> | undefined> => {
    const filteredClient = filterClientContext(clientContext);
    const serverContext = options.resolveContext
      ? await options.resolveContext(session, { tenantId })
      : undefined;
    return mergeContextMaps(filteredClient, serverContext);
  };

  return {
    id: "warded" as const,
    endpoints: {
      wardedCheck: createAuthEndpoint(
        "/warded/check",
        {
          method: "POST",
          use: [sessionMiddleware],
          body: WardedCheckBodySchema,
        },
        async (ctx) => {
          const session = ctx.context.session as SessionLike;
          if (!options.check) {
            throw new APIError("INTERNAL_SERVER_ERROR", {
              message: "Warded Better Auth plugin requires 'check' callback for permission checks",
            });
          }
          try {
            const { userId, tenantId } = await resolveEndpointScope(
              options,
              session,
              ctx.body.tenantId,
            );
            const contextualTuples = sanitizeClientContextualTuples(
              ctx.body.contextualTuples as readonly TupleInput[] | undefined,
            );
            const context = await resolveEndpointContext(session, tenantId, ctx.body.context);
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
            return mapWardedToApiError(err, options);
          }
        },
      ),

      wardedListObjects: createAuthEndpoint(
        "/warded/list-objects",
        {
          method: "POST",
          use: [sessionMiddleware],
          body: WardedListObjectsBodySchema,
        },
        async (ctx) => {
          const session = ctx.context.session as SessionLike;
          if (!options.listObjects) {
            throw new APIError("INTERNAL_SERVER_ERROR", {
              message: "Warded Better Auth plugin requires 'listObjects' callback",
            });
          }
          try {
            const { userId, tenantId } = await resolveEndpointScope(
              options,
              session,
              ctx.body.tenantId,
            );
            const contextualTuples = sanitizeClientContextualTuples(
              ctx.body.contextualTuples as readonly TupleInput[] | undefined,
            );
            const context = await resolveEndpointContext(session, tenantId, ctx.body.context);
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
            return mapWardedToApiError(err, options);
          }
        },
      ),

      wardedBatchCheck: createAuthEndpoint(
        "/warded/batch-check",
        {
          method: "POST",
          use: [sessionMiddleware],
          body: WardedBatchCheckBodySchema,
        },
        async (ctx) => {
          if (!options.batchCheck && !options.check) {
            throw new APIError("INTERNAL_SERVER_ERROR", {
              message: "Warded Better Auth plugin requires 'batchCheck' or 'check' callback",
            });
          }
          const session = ctx.context.session as SessionLike;
          if (ctx.body.checks.length > MAX_BETTER_AUTH_BATCH_CHECK_SIZE) {
            throw new APIError("BAD_REQUEST", {
              message: `Batch check size (${ctx.body.checks.length}) exceeds maximum allowed (${MAX_BETTER_AUTH_BATCH_CHECK_SIZE})`,
            });
          }
          const seenCorrelationIds = new Set<string>();
          for (const item of ctx.body.checks) {
            if (item.correlationId.length === 0) {
              throw new APIError("BAD_REQUEST", {
                message: "Batch check 'correlationId' must be a non-empty string",
              });
            }
            if (seenCorrelationIds.has(item.correlationId)) {
              throw new APIError("BAD_REQUEST", {
                message: `Duplicate batch check correlationId '${item.correlationId}'`,
              });
            }
            seenCorrelationIds.add(item.correlationId);
          }

          let tenantId: string;
          let preparedChecks: BatchCheckItem[];
          try {
            const scope = await resolveEndpointScope(options, session, ctx.body.tenantId);
            tenantId = scope.tenantId;
            const user = `${cfg.userType}:${scope.userId}`;
            const sharedTuples = sanitizeClientContextualTuples(
              ctx.body.contextualTuples as readonly TupleInput[] | undefined,
            );
            const sharedClientContext = filterClientContext(ctx.body.context);
            const serverContext = options.resolveContext
              ? await options.resolveContext(session, { tenantId })
              : undefined;

            preparedChecks = [];
            for (const item of ctx.body.checks) {
              const itemTuples = sanitizeClientContextualTuples(
                item.contextualTuples as readonly TupleInput[] | undefined,
              );
              const itemClientContext = filterClientContext(item.context);
              const mergedCtx = mergeContextMaps(
                sharedClientContext,
                itemClientContext,
                serverContext,
              );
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
          } catch (err) {
            return mapWardedToApiError(err, options);
          }

          if (options.batchCheck) {
            try {
              const batch = await options.batchCheck({ tenantId, checks: preparedChecks });
              const results = Object.create(null) as Record<string, boolean>;
              for (const [key, entry] of Object.entries(batch.results)) {
                results[key] = "allowed" in entry ? entry.allowed : false;
              }
              return ctx.json({
                results,
                details: batch.results,
                consistencyToken: batch.consistencyToken,
              });
            } catch (err) {
              return mapWardedToApiError(err, options);
            }
          }

          const checkFn = options.check!;
          const results = Object.create(null) as Record<string, boolean>;
          const details = Object.create(null) as Record<string, BatchCheckSingleResult>;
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
                const isClientError =
                  err instanceof WardedValidationError || err instanceof ResolutionTooComplexError;
                if (!isClientError) {
                  reportEndpointError(options, err);
                }
                const code = isClientError ? err.code : 5000;
                const message = isClientError ? err.message : "Authorization check failed";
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

export interface SessionCallOptions<
  S extends WardedSchema<any, any>,
  T extends SchemaTypesWithRelations<S>,
  R extends SchemaRelationName<S, T>,
> {
  readonly tenantId?: string;
  readonly context?: ContextFor<S, T, R>;
  readonly contextualTuples?: readonly SchemaWriteTuple<S>[];
}

export interface SessionBatchCallOptions<S extends WardedSchema<any, any>> {
  readonly tenantId?: string;
  readonly context?: SchemaAnyContext<S>;
  readonly contextualTuples?: readonly SchemaWriteTuple<S>[];
}

export interface WardedBetterAuthBridge<S extends WardedSchema<any, any>> {
  readonly schema: S;
  readonly entities: S["entities"];
  readonly client: WardedClient<S>;
  readonly options: WardedBetterAuthOptions;
  readonly organizationHooks: ReturnType<typeof createOrganizationSyncHooks>;
  readonly plugin: ReturnType<typeof wardedBetterAuthPlugin>;
  readonly tenant: WardedClient<S>["tenant"];
  readonly dispose: WardedClient<S>["dispose"];

  readonly can: {
    <T extends SchemaTypesWithRelations<S>, R extends SchemaRelationName<S, T>>(
      principal: BetterAuthPrincipal | null | undefined,
      target: ObjectRelationTarget<T, R>,
      options?: SessionCallOptions<S, T, R>,
    ): Promise<CheckResponse>;
    <T extends SchemaTypesWithRelations<S>, R extends SchemaRelationName<S, T>>(
      principal: BetterAuthPrincipal | null | undefined,
      params: {
        readonly tenantId?: string;
        readonly object: TypedObjectInput<T>;
        readonly relation: R;
        readonly context?: ContextFor<S, T, R>;
        readonly contextualTuples?: readonly SchemaWriteTuple<S>[];
      },
    ): Promise<CheckResponse>;
  };

  readonly assert: {
    <T extends SchemaTypesWithRelations<S>, R extends SchemaRelationName<S, T>>(
      principal: BetterAuthPrincipal | null | undefined,
      target: ObjectRelationTarget<T, R>,
      options?: SessionCallOptions<S, T, R>,
    ): Promise<CheckResponse>;
    <T extends SchemaTypesWithRelations<S>, R extends SchemaRelationName<S, T>>(
      principal: BetterAuthPrincipal | null | undefined,
      params: {
        readonly tenantId?: string;
        readonly object: TypedObjectInput<T>;
        readonly relation: R;
        readonly context?: ContextFor<S, T, R>;
        readonly contextualTuples?: readonly SchemaWriteTuple<S>[];
      },
    ): Promise<CheckResponse>;
  };

  readonly allowed: WardedBetterAuthBridge<S>["assert"];

  readonly batchCan: <const TTargets extends Readonly<Record<string, BatchCanEntry<S>>>>(
    principal: BetterAuthPrincipal | null | undefined,
    targets: TTargets,
    options?: SessionBatchCallOptions<S>,
  ) => Promise<{ readonly [K in keyof TTargets]: boolean }>;

  readonly listObjects: {
    <T extends SchemaTypesWithRelations<S>, R extends SchemaRelationName<S, T>>(
      principal: BetterAuthPrincipal | null | undefined,
      target: EntityRelationHandle<T, R>,
      options?: SessionCallOptions<S, T, R>,
    ): Promise<{
      readonly ids: readonly string[];
      readonly objects: readonly ObjectRef<T>[];
      readonly consistencyToken: number;
    }>;
    <T extends SchemaTypesWithRelations<S>, R extends SchemaRelationName<S, T>>(
      principal: BetterAuthPrincipal | null | undefined,
      params: {
        readonly tenantId?: string;
        readonly type: T;
        readonly relation: R;
        readonly context?: ContextFor<S, T, R>;
        readonly contextualTuples?: readonly SchemaWriteTuple<S>[];
      },
    ): Promise<{
      readonly ids: readonly string[];
      readonly objects: readonly ObjectRef<T>[];
      readonly consistencyToken: number;
    }>;
  };

  /**
   * Create a unified Warded MCP authorizer sharing this Better Auth bridge's
   * client, schema, user type, and tenant mapping.
   */
  readonly mcp: (options?: Omit<McpAuthorizerOptions, "userType">) => WardedMcpAuthorizer<S>;

  /**
   * Shorthand to authorize a verified `@better-auth/mcp` JWT payload directly
   * against this Better Auth bridge.
   */
  readonly forMcpClaims: (
    claims: McpAccessTokenClaims | null | undefined,
    options?: Omit<McpAuthorizerOptions, "userType"> & { readonly tenantId?: string },
  ) => McpSessionAuthz<S>;

  /**
   * Shorthand to authorize an `@modelcontextprotocol/server` `AuthInfo`
   * produced by `toMcpAuthInfo(req, claims)` against this Better Auth bridge.
   */
  readonly forMcpAuthInfo: (
    authInfo: McpAuthInfoLike | null | undefined,
    options?: Omit<McpAuthorizerOptions, "userType"> & { readonly tenantId?: string },
  ) => McpSessionAuthz<S>;
}

const formatTypedObject = (input: string | ObjectRef): string =>
  typeof input === "string" ? input : formatObjectRef(input);

const isObjectRelationTarget = (v: unknown): v is ObjectRelationTarget<any, any> =>
  typeof v === "object" && v !== null && (v as { kind?: unknown }).kind === "userset";

const isEntityRelationHandle = (v: unknown): v is EntityRelationHandle<any, any> =>
  typeof v === "object" && v !== null && (v as { kind?: unknown }).kind === "warded_relation_handle";

export function make<S extends WardedSchema<any, any>>(
  client: WardedClient<S>,
  options?: Omit<WardedAdapterOptions, "defaultModel">,
): WardedBetterAuthBridge<S> {
  const adapter = createWardedAdapter(client, {
    ...options,
    defaultModel: client.schema.model,
  });
  const cfg = resolveMappingConfig(adapter);

  const toSessionCheckParams = (targetOrParams: any, opts?: any): SessionCheckParams => {
    if (isObjectRelationTarget(targetOrParams)) {
      return {
        ...(opts?.tenantId !== undefined ? { tenantId: opts.tenantId } : {}),
        object:
          typeof targetOrParams.object === "string"
            ? targetOrParams.object
            : formatObjectRef(targetOrParams.object),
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

  const assertFn = (
    principal: BetterAuthPrincipal | null | undefined,
    targetOrParams: any,
    opts?: any,
  ): Promise<CheckResponse> =>
    assertSessionPermission(adapter, principal, toSessionCheckParams(targetOrParams, opts));

  const mcpFactory = (mcpOpts?: Omit<McpAuthorizerOptions, "userType">): WardedMcpAuthorizer<S> => {
    const mapRawOrg = (orgId: string | undefined): string | undefined =>
      orgId === undefined
        ? undefined
        : options?.resolveTenantId
          ? options.resolveTenantId(orgId)
          : orgId;
    const resolveTenantId = (claims: McpAccessTokenClaims): string | undefined => {
      if (mcpOpts?.resolveTenantId) {
        return mapRawOrg(mcpOpts.resolveTenantId(claims));
      }
      const claimKey = mcpOpts?.tenantClaim;
      const raw =
        (claimKey !== undefined && typeof claims[claimKey] === "string"
          ? (claims[claimKey] as string)
          : undefined) ??
        (typeof claims.referenceId === "string" ? claims.referenceId : undefined) ??
        (typeof claims.org_id === "string" ? claims.org_id : undefined) ??
        (typeof claims.tenant_id === "string" ? claims.tenant_id : undefined);
      return mapRawOrg(raw);
    };

    const resolveContext: McpAuthorizerOptions["resolveContext"] =
      mcpOpts?.resolveContext ??
      (options?.resolveContext
        ? (principal, info) =>
            options.resolveContext!(
              {
                user: { id: principal.userId },
                session: { activeOrganizationId: info.tenantId },
              },
              info,
            )
        : undefined);

    return createMcpAuthorizer(client, {
      ...mcpOpts,
      userType: cfg.userType,
      resolveTenantId,
      ...(resolveContext !== undefined ? { resolveContext } : {}),
    });
  };

  let defaultMcpAuthorizer: WardedMcpAuthorizer<S> | undefined;
  const getDefaultMcpAuthorizer = (): WardedMcpAuthorizer<S> =>
    (defaultMcpAuthorizer ??= mcpFactory());

  const hasCustomMcpOptions = (
    mcpOpts?: Omit<McpAuthorizerOptions, "userType"> & { readonly tenantId?: string },
  ): boolean => {
    if (!mcpOpts) return false;
    return (
      mcpOpts.tenantClaim !== undefined ||
      mcpOpts.defaultTenantId !== undefined ||
      mcpOpts.resolveTenantId !== undefined ||
      mcpOpts.resolveContext !== undefined ||
      mcpOpts.now !== undefined ||
      mcpOpts.isScopeSatisfied !== undefined ||
      mcpOpts.onInsufficientScope !== undefined
    );
  };

  return {
    schema: client.schema,
    entities: client.schema.entities,
    client,
    options: adapter,
    organizationHooks: createOrganizationSyncHooks(adapter),
    plugin: wardedBetterAuthPlugin(adapter),
    tenant: client.tenant,
    dispose: client.dispose,
    can: (principal: BetterAuthPrincipal | null | undefined, targetOrParams: any, opts?: any) =>
      checkSessionPermission(adapter, principal, toSessionCheckParams(targetOrParams, opts)),
    assert: assertFn,
    allowed: assertFn,
    batchCan: async (principal, targets, opts) => {
      try {
        const { userId, tenantId, mcpPrincipal } = resolveTrustedServerScope(
          adapter,
          principal,
          opts?.tenantId,
        );
        const context = mcpPrincipal
          ? buildMcpContext(
              mcpPrincipal,
              opts?.context !== undefined
                ? { extraContext: opts.context as Readonly<Record<string, unknown>> }
                : undefined,
            )
          : opts?.context;
        return await client.tenant(tenantId).batchCan(`${cfg.userType}:${userId}` as any, targets, {
          ...(context !== undefined ? { context: context as any } : {}),
          ...(opts?.contextualTuples !== undefined
            ? { contextualTuples: opts.contextualTuples }
            : {}),
        });
      } catch (err) {
        return mapWardedToApiError(err, adapter);
      }
    },
    listObjects: async (
      principal: BetterAuthPrincipal | null | undefined,
      targetOrParams: any,
      opts?: any,
    ) => {
      const explicitTenantId = isEntityRelationHandle(targetOrParams)
        ? opts?.tenantId
        : targetOrParams.tenantId;
      const type = isEntityRelationHandle(targetOrParams)
        ? targetOrParams.typeName
        : targetOrParams.type;
      const relation = targetOrParams.relation;
      const rawContext = isEntityRelationHandle(targetOrParams)
        ? opts?.context
        : targetOrParams.context;
      const contextualTuples = isEntityRelationHandle(targetOrParams)
        ? opts?.contextualTuples
        : targetOrParams.contextualTuples;
      try {
        const { userId, tenantId, mcpPrincipal } = resolveTrustedServerScope(
          adapter,
          principal,
          explicitTenantId,
        );
        const context = mcpPrincipal
          ? buildMcpContext(mcpPrincipal, { extraContext: rawContext })
          : rawContext;
        const res = await adapter.listObjects!({
          tenantId,
          user: `${cfg.userType}:${userId}`,
          type,
          relation,
          ...(context !== undefined ? { context } : {}),
          ...(contextualTuples !== undefined
            ? { contextualTuples: contextualTuples as readonly TupleInput[] }
            : {}),
        });
        return {
          ids: res.objects.map((o) => o.id),
          objects: res.objects as readonly ObjectRef<any>[],
          consistencyToken: res.consistencyToken,
        };
      } catch (err) {
        return mapWardedToApiError(err, adapter);
      }
    },
    mcp: mcpFactory,
    forMcpClaims: (claims, mcpOpts) => {
      const authz = hasCustomMcpOptions(mcpOpts) ? mcpFactory(mcpOpts) : getDefaultMcpAuthorizer();
      return authz.forClaims(
        claims,
        mcpOpts?.tenantId !== undefined ? { tenantId: mcpOpts.tenantId } : undefined,
      );
    },
    forMcpAuthInfo: (authInfo, mcpOpts) => {
      const authz = hasCustomMcpOptions(mcpOpts) ? mcpFactory(mcpOpts) : getDefaultMcpAuthorizer();
      return authz.forAuthInfo(
        authInfo,
        mcpOpts?.tenantId !== undefined ? { tenantId: mcpOpts.tenantId } : undefined,
      );
    },
  };
}

export {
  isMcpPrincipal,
  principalFromAuthInfo,
  principalFromClaims,
  toMcpAuthInfo,
  type McpAccessTokenClaims,
  type McpAuthInfoLike,
  type McpPrincipal,
  type ResolveMcpPrincipalOptions,
};

export const createWardedBetterAuth = make;
export const hooks = createOrganizationSyncHooks;
export const plugin = wardedBetterAuthPlugin;
export const syncEvent = syncBetterAuthEvent;
export const syncEventInTx = syncBetterAuthEventInTx;
export const checkSession = checkSessionPermission;
export const assertSession = assertSessionPermission;
export const schema = betterAuthSchema;
