import type { BetterAuthPlugin } from "better-auth";
import {
  APIError,
  createAuthEndpoint,
  createAuthMiddleware,
  getSessionFromCtx,
  isAPIError,
  sessionMiddleware,
} from "better-auth/api";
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
  parseTeamIds,
  resolveMappingConfig,
  type BetterAuthOrgEvent,
  type RoleMappingOptions,
} from "./mapping.ts";
import {
  finalizePermissionResponse,
  formatDeniedPermissionsMessage,
  preparePermissionBatch,
  type HasPermissionResponse,
  type SessionHasPermissionParams,
} from "./permissions.ts";
import {
  createBetterAuthSchema,
  formatOrganizationRoleId,
  getBetterAuthRbacMeta,
  modelHasRelation,
  normalizeDynamicRoleName,
  permissionRelationName,
  type BetterAuthAccessControl,
  type BetterAuthPermissionConnector,
  type BetterAuthPermissionRequest,
  type BetterAuthPermissionsMap,
  type BetterAuthRolesMap,
  type BetterAuthStatements,
  type SchemaBetterAuthStatements,
} from "./rbac.ts";

export const MAX_BETTER_AUTH_BATCH_CHECK_SIZE = 100;

export interface SessionLike {
  readonly user: { readonly id: string };
  readonly session?:
    | {
        readonly activeOrganizationId?: string | null | undefined;
        readonly activeTeamId?: string | null | undefined;
      }
    | null
    | undefined;
}

/**
 * Any authenticated Better Auth caller: either a cookie/session object or a
 * verified `@better-auth/mcp` / OAuth 2.1 `McpPrincipal`.
 */
export type BetterAuthPrincipal = SessionLike | McpPrincipal;

export interface WardedRbacOptions {
  /** Better Auth access control instance (`createAccessControl(statements)`). Auto-detected from `createBetterAuthSchema`. */
  readonly ac?: BetterAuthAccessControl<any>;
  /** Better Auth static roles map (`{ owner, admin, member, ... }`). Auto-detected from `createBetterAuthSchema`. */
  readonly roles?: BetterAuthRolesMap;
  /** Explicit Better Auth statements map. Auto-detected from `ac` or `createBetterAuthSchema`. */
  readonly statements?: BetterAuthStatements;
  /** Explicit `AuthModel` used to validate relations for `hasPermission` and route guards. Auto-detected from schema. */
  readonly model?: AuthModel;
  /**
   * Intercept Better Auth's `/organization/has-permission` endpoint and evaluate it through Warded.
   * Defaults to `true` when RBAC statements are configured (via `createBetterAuthSchema`, `ac`, or `statements`),
   * and `false` otherwise.
   */
  readonly interceptHasPermission?: boolean;
  /**
   * Tighten Better Auth's built-in organization admin routes with Warded `hooks.before` checks
   * so exclusions (`butNot("suspended")`) and CEL conditions can deny built-in org mutations.
   * Defaults to `false`.
   */
  readonly enforceOrganizationRoutes?: boolean;
  /**
   * Automatically compose Warded sync hooks onto Better Auth's `organization` plugin during `init()`,
   * and sync routes Better Auth's `organizationHooks` miss (`leaveOrganization`, default team membership,
   * `addMember({ teamId })`, and `dynamicAccessControl` role CRUD). Defaults to `true`.
   */
  readonly autoSync?: boolean;
  /**
   * Custom resolver mapping a Better Auth `(resource, action)` pair to a Warded relation name on a domain object
   * for resource-scoped `hasPermission` calls. Defaults to checking `can_<action>`, `<action>`, `<resource>_<action>`.
   */
  readonly resolveResourceRelation?: (
    resource: string,
    action: string,
    objectType: string,
  ) => string | undefined;
}

export interface WardedBetterAuthOptions extends RoleMappingOptions, WardedRbacOptions {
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
    info: { readonly tenantId: string; readonly activeTeamId?: string | undefined },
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

export interface WardedAdapterOptions extends RoleMappingOptions, WardedRbacOptions {
  readonly defaultModel?: string | AuthModel | WardedSchema<any, any>;
  readonly resolveTenantId?: (organizationId: string) => string;
  readonly authorizeTenant?: (session: SessionLike, tenantId: string) => boolean | Promise<boolean>;
  readonly resolveContext?: (
    session: SessionLike,
    info: { readonly tenantId: string; readonly activeTeamId?: string | undefined },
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

interface RuntimeOrgState {
  statements?: BetterAuthStatements;
  staticRoles?: readonly string[];
  dynamicRoles?: boolean;
  teamsEnabled?: boolean;
  creatorRole?: string;
  hasExplicitRbacConfig: boolean;
}

const runtimeOrgStateMap = new WeakMap<WardedBetterAuthOptions, RuntimeOrgState>();

export const markExplicitRbacConfig = (options: WardedBetterAuthOptions): void => {
  getOrCreateRuntimeOrgState(options).hasExplicitRbacConfig = true;
};

const getOrCreateRuntimeOrgState = (options: WardedBetterAuthOptions): RuntimeOrgState => {
  let state = runtimeOrgStateMap.get(options);
  if (!state) {
    state = {
      hasExplicitRbacConfig: Boolean(
        options.ac?.statements || options.statements || options.roles || options.dynamicRoles,
      ),
    };
    runtimeOrgStateMap.set(options, state);
  }
  return state;
};

const getEffectiveOptions = (options: WardedBetterAuthOptions): WardedBetterAuthOptions => {
  const state = runtimeOrgStateMap.get(options);
  const explicitStatements = options.statements ?? options.ac?.statements;
  const explicitStaticRoles =
    options.staticRoles ?? (options.roles ? Object.keys(options.roles) : undefined);

  const statements = explicitStatements ?? state?.statements;
  const staticRoles = explicitStaticRoles ?? state?.staticRoles;
  const dynamicRoles = options.dynamicRoles ?? state?.dynamicRoles;

  if (
    statements === options.statements &&
    staticRoles === options.staticRoles &&
    dynamicRoles === options.dynamicRoles
  ) {
    return options;
  }

  return {
    ...options,
    ...(statements !== undefined ? { statements } : {}),
    ...(staticRoles !== undefined ? { staticRoles } : {}),
    ...(dynamicRoles !== undefined ? { dynamicRoles } : {}),
  };
};

export const getEffectiveBetterAuthOptions = getEffectiveOptions;

export function extractRbacOptionsFromSchema(
  schema: WardedSchema<any, any> | undefined,
  options?: WardedAdapterOptions,
): Partial<WardedBetterAuthOptions> {
  const meta = getBetterAuthRbacMeta(schema);
  const statements = options?.statements ?? options?.ac?.statements ?? meta?.statements;
  const staticRoles =
    options?.staticRoles ??
    (options?.roles ? Object.keys(options.roles) : undefined) ??
    meta?.staticRoles;
  const dynamicRoles = options?.dynamicRoles ?? meta?.dynamicRoles;
  const model = options?.model ?? schema?.model;

  return {
    ...(meta !== undefined
      ? {
          organizationType: options?.organizationType ?? meta.organizationType,
          organizationRoleType: options?.organizationRoleType ?? meta.organizationRoleType,
          organizationRoleOrganizationRelation:
            options?.organizationRoleOrganizationRelation ??
            meta.organizationRoleOrganizationRelation,
          organizationRoleAssigneeRelation:
            options?.organizationRoleAssigneeRelation ?? meta.organizationRoleAssigneeRelation,
          teamType: options?.teamType ?? meta.teamType,
          groupType: options?.groupType ?? meta.groupType,
        }
      : {}),
    ...(statements !== undefined ? { statements } : {}),
    ...(staticRoles !== undefined ? { staticRoles } : {}),
    ...(dynamicRoles !== undefined ? { dynamicRoles } : {}),
    ...(model !== undefined ? { model } : {}),
  };
}

const resolveEngine = (target: WardedEngine | WardedClient<any>): WardedEngine =>
  "engine" in target ? target.engine : target;

export function createWardedAdapter(
  target: WardedEngine | WardedClient<any>,
  options?: WardedAdapterOptions,
): WardedBetterAuthOptions {
  const engine = resolveEngine(target);
  const schema = isWardedSchema(options?.defaultModel)
    ? options.defaultModel
    : "schema" in target && isWardedSchema(target.schema)
      ? target.schema
      : undefined;
  const rawDefault = options?.defaultModel ?? schema?.model ?? betterAuthSchema.model;
  const defaultModel: string | AuthModel = isWardedSchema(rawDefault)
    ? rawDefault.model
    : rawDefault;
  const rbacFields = extractRbacOptionsFromSchema(schema, options);
  const resolvedModel =
    rbacFields.model ?? (typeof defaultModel !== "string" ? defaultModel : undefined);
  const ensuredTenants = new Set<string>();

  const adapter: WardedBetterAuthOptions = {
    ...options,
    ...rbacFields,
    ...(resolvedModel !== undefined ? { model: resolvedModel } : {}),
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

  if (getBetterAuthRbacMeta(schema) || options?.ac || options?.statements || options?.roles) {
    getOrCreateRuntimeOrgState(adapter).hasExplicitRbacConfig = true;
  }

  return adapter;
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

const readAllMatchingRawTuples = async (
  readTuples: NonNullable<WardedBetterAuthOptions["readTuples"]>,
  baseReq: Omit<ReadRequest, "continuationToken" | "pageSize">,
): Promise<Tuple[]> => {
  const out: Tuple[] = [];
  let token: string | undefined;
  do {
    const page = await readTuples({
      ...baseReq,
      pageSize: 200,
      ...(token !== undefined ? { continuationToken: token } : {}),
    });
    for (const t of page.tuples) {
      out.push(t);
    }
    token = page.continuationToken;
  } while (token !== undefined);
  return out;
};

const readAllMatchingTuples = async (
  readTuples: NonNullable<WardedBetterAuthOptions["readTuples"]>,
  baseReq: Omit<ReadRequest, "continuationToken" | "pageSize">,
): Promise<Array<{ readonly user: string; readonly relation: string; readonly object: string }>> => {
  const raw = await readAllMatchingRawTuples(readTuples, baseReq);
  return raw.map((t) => ({
    user: formatUserRef(t.user),
    relation: t.relation,
    object: formatObjectRef(t.object),
  }));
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

const readMemberTeamCleanupDeletes = async (
  readTuples: NonNullable<WardedBetterAuthOptions["readTuples"]>,
  tenantId: string,
  organizationId: string,
  userId: string,
  cfg: ReturnType<typeof resolveMappingConfig>,
  isSharedTenant: boolean,
): Promise<TupleInput[]> => {
  const userRef = `${cfg.userType}:${userId}`;
  const teamPrefix = `${cfg.teamType}:`;
  const memberTuples = await readAllMatchingTuples(readTuples, {
    tenantId,
    user: userRef,
    relation: cfg.teamMemberRelation,
  });
  const candidateTeams = memberTuples.filter((t) => t.object.startsWith(teamPrefix));
  if (candidateTeams.length === 0) return [];
  if (!isSharedTenant) return candidateTeams;

  const orgRef = `${cfg.organizationType}:${organizationId}`;
  const orgLinks = await readAllMatchingTuples(readTuples, {
    tenantId,
    user: orgRef,
    relation: cfg.teamOrganizationRelation,
  });
  const orgTeamRefs = new Set(
    orgLinks.filter((t) => t.object.startsWith(teamPrefix)).map((t) => t.object),
  );
  return candidateTeams.filter((t) => orgTeamRefs.has(t.object));
};

const buildOrganizationRoleUpdateBatch = async (
  event: Extract<BetterAuthOrgEvent, { readonly kind: "organizationRoleUpdated" }>,
  delta: { readonly tenantId: string; readonly writes: readonly TupleInput[]; readonly deletes: readonly TupleInput[] },
  cfg: ReturnType<typeof resolveMappingConfig>,
  readTuples: WardedBetterAuthOptions["readTuples"],
): Promise<{ readonly writes: readonly TupleInput[]; readonly deletes: readonly TupleInput[] }> => {
  const orgObj = `${cfg.organizationType}:${event.organizationId}`;
  const newRoleObj = `${cfg.organizationRoleType}:${formatOrganizationRoleId(event.organizationId, event.role)}`;
  const newRoleUserset = `${newRoleObj}#${cfg.organizationRoleAssigneeRelation}`;
  const isRename =
    event.previousRole !== undefined &&
    normalizeDynamicRoleName(event.previousRole) !== normalizeDynamicRoleName(event.role);

  if (isRename) {
    if (!readTuples) {
      throw new WardedValidationError({
        code: 2000,
        message:
          "Renaming an organizationRole requires 'readTuples' to migrate assignees and userset grants atomically",
      });
    }
    const oldRoleObj = `${cfg.organizationRoleType}:${formatOrganizationRoleId(event.organizationId, event.previousRole!)}`;
    const oldRoleUserset = `${oldRoleObj}#${cfg.organizationRoleAssigneeRelation}`;
    const onOldRole = await readAllMatchingRawTuples(readTuples, {
      tenantId: delta.tenantId,
      object: oldRoleObj,
    });
    const viaOldRole = await readAllMatchingRawTuples(readTuples, {
      tenantId: delta.tenantId,
      user: oldRoleUserset,
    });

    const migratedWrites: TupleInput[] = [...delta.writes];
    for (const t of onOldRole) {
      if (t.relation === cfg.organizationRoleOrganizationRelation) continue;
      migratedWrites.push({
        user: t.user,
        relation: t.relation,
        object: newRoleObj,
        ...(t.condition !== undefined ? { condition: t.condition } : {}),
      });
    }
    for (const t of viaOldRole) {
      const objStr = formatObjectRef(t.object);
      if (objStr === orgObj) continue;
      migratedWrites.push({
        user: newRoleUserset,
        relation: t.relation,
        object: objStr,
        ...(t.condition !== undefined ? { condition: t.condition } : {}),
      });
    }

    const deletes = dedupeTupleInputs([
      ...delta.deletes,
      ...onOldRole.map((t) => ({
        user: formatUserRef(t.user),
        relation: t.relation,
        object: formatObjectRef(t.object),
      })),
      ...viaOldRole.map((t) => ({
        user: formatUserRef(t.user),
        relation: t.relation,
        object: formatObjectRef(t.object),
      })),
    ]);
    return { writes: dedupeTupleInputs(migratedWrites), deletes };
  }

  if (event.previousPermissions === undefined && readTuples) {
    const existingOrgPerms = await readAllMatchingTuples(readTuples, {
      tenantId: delta.tenantId,
      user: newRoleUserset,
      object: orgObj,
    });
    const nextPermRelations = new Set<string>();
    for (const w of delta.writes) {
      const objStr = typeof w.object === "string" ? w.object : formatObjectRef(w.object);
      const usrStr = typeof w.user === "string" ? w.user : formatUserRef(w.user);
      if (objStr === orgObj && usrStr === newRoleUserset) {
        nextPermRelations.add(w.relation);
      }
    }
    const existingPermRelations = new Set(existingOrgPerms.map((t) => t.relation));
    const writes: TupleInput[] = [];
    for (const w of delta.writes) {
      const objStr = typeof w.object === "string" ? w.object : formatObjectRef(w.object);
      const usrStr = typeof w.user === "string" ? w.user : formatUserRef(w.user);
      if (objStr === orgObj && usrStr === newRoleUserset && existingPermRelations.has(w.relation)) {
        continue;
      }
      writes.push(w);
    }
    const deletes: TupleInput[] = existingOrgPerms.filter(
      (t) => !nextPermRelations.has(t.relation),
    );
    return { writes, deletes };
  }

  return { writes: delta.writes, deletes: delta.deletes };
};

const cleanupDeletedOrganization = async (
  organizationId: string,
  options: WardedBetterAuthOptions,
): Promise<{ readonly consistencyToken: number } | undefined> => {
  const effective = getEffectiveOptions(options);
  const cfg = resolveMappingConfig(effective);
  const tenantId = effective.resolveTenantId
    ? effective.resolveTenantId(organizationId)
    : organizationId;
  if (effective.onDeleteOrganizationCleanup) {
    await effective.onDeleteOrganizationCleanup(organizationId, tenantId);
    return undefined;
  }
  if (!effective.readTuples) {
    throw new WardedValidationError({
      code: 2000,
      message:
        "Cannot clean up deleted organization without 'readTuples' or 'onDeleteOrganizationCleanup'",
    });
  }
  if (!effective.resolveTenantId) {
    const allTenantTuples = await readAllMatchingTuples(effective.readTuples, { tenantId });
    if (allTenantTuples.length > 0) {
      return effective.writeTuples({ tenantId, deletes: allTenantTuples });
    }
    return undefined;
  }
  const orgRef = `${cfg.organizationType}:${organizationId}`;
  const onOrg = await readAllMatchingTuples(effective.readTuples, { tenantId, object: orgRef });
  const fromOrg = await readAllMatchingTuples(effective.readTuples, { tenantId, user: orgRef });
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
    {
      orgRelation: cfg.organizationRoleOrganizationRelation,
      prefix: `${cfg.organizationRoleType}:`,
      memberRelation: cfg.organizationRoleAssigneeRelation,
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
            effective.readTuples,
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
    return effective.writeTuples({ tenantId, deletes });
  }
  return undefined;
};

export const syncBetterAuthEvent = async (
  event: BetterAuthOrgEvent,
  options: WardedBetterAuthOptions,
): Promise<{ readonly consistencyToken: number } | undefined> => {
  const effective = getEffectiveOptions(options);
  return runWithSyncErrorReporting(event, effective, async () => {
    if (event.kind === "organizationDeleted") {
      return cleanupDeletedOrganization(event.organizationId, effective);
    }
    const delta = mapBetterAuthEventToDelta(event, effective);
    const cfg = resolveMappingConfig(effective);

    if (
      event.kind === "teamDeleted" ||
      event.kind === "scimGroupDeleted" ||
      event.kind === "organizationRoleDeleted"
    ) {
      if (!effective.readTuples) {
        const entityLabel =
          event.kind === "teamDeleted"
            ? "team"
            : event.kind === "scimGroupDeleted"
              ? "SCIM group"
              : "organization role";
        throw new WardedValidationError({
          code: 2000,
          message: `Cannot clean up deleted ${entityLabel} without 'readTuples' to revoke member tuples and userset grants`,
        });
      }
      const ref =
        event.kind === "teamDeleted"
          ? `${cfg.teamType}:${event.teamId}`
          : event.kind === "scimGroupDeleted"
            ? `${cfg.groupType}:${event.groupId}`
            : `${cfg.organizationRoleType}:${formatOrganizationRoleId(event.organizationId, event.role)}`;
      const memberRel =
        event.kind === "teamDeleted"
          ? cfg.teamMemberRelation
          : event.kind === "scimGroupDeleted"
            ? cfg.groupMemberRelation
            : cfg.organizationRoleAssigneeRelation;
      const cascaded = await readEntityCascadeDeletes(
        effective.readTuples,
        delta.tenantId,
        ref,
        memberRel,
      );
      const deletes = dedupeTupleInputs([...delta.deletes, ...cascaded]);
      if (deletes.length === 0) return undefined;
      return effective.writeTuples({ tenantId: delta.tenantId, deletes });
    }

    let writes: readonly TupleInput[] = delta.writes;
    let deletes: readonly TupleInput[] = delta.deletes;

    if (event.kind === "memberRemoved" && effective.readTuples) {
      const teamDeletes = await readMemberTeamCleanupDeletes(
        effective.readTuples,
        delta.tenantId,
        event.organizationId,
        event.userId,
        cfg,
        Boolean(effective.resolveTenantId),
      );
      if (teamDeletes.length > 0) {
        deletes = dedupeTupleInputs([...deletes, ...teamDeletes]);
      }
    } else if (event.kind === "organizationRoleUpdated") {
      const planned = await buildOrganizationRoleUpdateBatch(
        event,
        delta,
        cfg,
        effective.readTuples,
      );
      writes = planned.writes;
      deletes = planned.deletes;
    }

    if (writes.length === 0 && deletes.length === 0) {
      return undefined;
    }
    if (effective.ensureModel && writes.length > 0) {
      await effective.ensureModel(delta.tenantId);
    }
    return writeKeepingRevocations(writes, deletes, (batch) =>
      effective.writeTuples({ tenantId: delta.tenantId, ...batch }),
    );
  });
};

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
  const cfg = resolveMappingConfig(options);
  let rawWrites: readonly TupleInput[] = delta.writes;
  let rawDeletes: readonly TupleInput[] = delta.deletes;

  if (
    event.kind === "teamDeleted" ||
    event.kind === "scimGroupDeleted" ||
    event.kind === "organizationRoleDeleted"
  ) {
    if (!options?.readTuplesInTx) {
      throw new WardedValidationError({
        code: 2000,
        message: `${event.kind} requires enumerating member tuples and userset grants; pass options.readTuplesInTx to revoke atomically inside the transaction, or use syncBetterAuthEvent with readTuples`,
      });
    }
    const ref =
      event.kind === "teamDeleted"
        ? `${cfg.teamType}:${event.teamId}`
        : event.kind === "scimGroupDeleted"
          ? `${cfg.groupType}:${event.groupId}`
          : `${cfg.organizationRoleType}:${formatOrganizationRoleId(event.organizationId, event.role)}`;
    const memberRel =
      event.kind === "teamDeleted"
        ? cfg.teamMemberRelation
        : event.kind === "scimGroupDeleted"
          ? cfg.groupMemberRelation
          : cfg.organizationRoleAssigneeRelation;
    const cascaded = await readEntityCascadeDeletes(
      options.readTuplesInTx,
      delta.tenantId,
      ref,
      memberRel,
    );
    rawDeletes = dedupeTupleInputs([...delta.deletes, ...cascaded]);
  } else if (event.kind === "memberRemoved" && options?.readTuplesInTx) {
    const teamDeletes = await readMemberTeamCleanupDeletes(
      options.readTuplesInTx,
      delta.tenantId,
      event.organizationId,
      event.userId,
      cfg,
      Boolean(options.resolveTenantId),
    );
    if (teamDeletes.length > 0) {
      rawDeletes = dedupeTupleInputs([...rawDeletes, ...teamDeletes]);
    }
  } else if (event.kind === "organizationRoleUpdated") {
    const planned = await buildOrganizationRoleUpdateBatch(
      event,
      delta,
      cfg,
      options?.readTuplesInTx,
    );
    rawWrites = planned.writes;
    rawDeletes = planned.deletes;
  }

  if (rawWrites.length === 0 && rawDeletes.length === 0) {
    return undefined;
  }
  const writes: Tuple[] = [];
  for (const w of rawWrites) {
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

const WARDED_SYNC_HOOK_SYMBOL = Symbol("warded.organizationSyncHook");

const markSyncHook = <T extends (...args: any[]) => any>(fn: T): T => {
  Object.defineProperty(fn, WARDED_SYNC_HOOK_SYMBOL, { value: true });
  return fn;
};

const isWardedSyncHook = (fn: unknown): boolean =>
  typeof fn === "function" &&
  Boolean((fn as unknown as Record<symbol, unknown>)[WARDED_SYNC_HOOK_SYMBOL]);

export function createOrganizationSyncHooks(options: WardedBetterAuthOptions) {
  return {
    afterCreateOrganization: markSyncHook(
      async (data: {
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
    ),

    beforeDeleteOrganization: markSyncHook(
      async (_data: { readonly organization: { readonly id: string } }) => {
        const effective = getEffectiveOptions(options);
        if (!effective.readTuples && !effective.onDeleteOrganizationCleanup) {
          throw new WardedValidationError({
            code: 2000,
            message:
              "Cannot delete organization without 'readTuples' or 'onDeleteOrganizationCleanup' configured to revoke Warded tuples",
          });
        }
      },
    ),

    afterDeleteOrganization: markSyncHook(
      async (data: { readonly organization: { readonly id: string } }) => {
        await syncBetterAuthEvent(
          { kind: "organizationDeleted", organizationId: data.organization.id },
          options,
        );
      },
    ),

    afterAddMember: markSyncHook(
      async (data: {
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
    ),

    afterAcceptInvitation: markSyncHook(
      async (data: {
        readonly member: {
          readonly organizationId: string;
          readonly userId: string;
          readonly role: string;
        };
        readonly invitation?: {
          readonly teamId?: string | null | undefined;
        };
      }) => {
        const teamIds = parseTeamIds(data.invitation?.teamId);
        await syncBetterAuthEvent(
          {
            kind: "memberCreated",
            organizationId: data.member.organizationId,
            userId: data.member.userId,
            role: data.member.role,
            ...(teamIds.length > 0 ? { teamIds } : {}),
          },
          options,
        );
      },
    ),

    afterUpdateMemberRole: markSyncHook(
      async (data: {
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
    ),

    afterRemoveMember: markSyncHook(
      async (data: {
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
    ),

    afterCreateTeam: markSyncHook(
      async (data: {
        readonly team: { readonly id: string; readonly organizationId: string };
      }) => {
        await syncBetterAuthEvent(
          { kind: "teamCreated", organizationId: data.team.organizationId, teamId: data.team.id },
          options,
        );
      },
    ),

    beforeDeleteTeam: markSyncHook(
      async (_data: {
        readonly team: { readonly id: string; readonly organizationId: string };
      }) => {
        const effective = getEffectiveOptions(options);
        if (!effective.readTuples) {
          throw new WardedValidationError({
            code: 2000,
            message:
              "Cannot delete team without 'readTuples' configured to revoke member tuples and userset grants",
          });
        }
      },
    ),

    afterDeleteTeam: markSyncHook(
      async (data: {
        readonly team: { readonly id: string; readonly organizationId: string };
      }) => {
        await syncBetterAuthEvent(
          { kind: "teamDeleted", organizationId: data.team.organizationId, teamId: data.team.id },
          options,
        );
      },
    ),

    afterAddTeamMember: markSyncHook(
      async (data: {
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
    ),

    afterRemoveTeamMember: markSyncHook(
      async (data: {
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
    ),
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

const executePermissionBatch = async (
  options: WardedBetterAuthOptions,
  tenantId: string,
  checks: readonly BatchCheckItem[],
): Promise<{
  readonly results: Record<string, boolean>;
  readonly consistencyToken: number;
}> => {
  const results = Object.create(null) as Record<string, boolean>;
  if (checks.length === 0) {
    return { results, consistencyToken: 0 };
  }
  if (options.batchCheck) {
    const batch = await options.batchCheck({ tenantId, checks });
    for (const [key, entry] of Object.entries(batch.results)) {
      results[key] = "allowed" in entry ? entry.allowed : false;
    }
    return { results, consistencyToken: batch.consistencyToken };
  }
  if (!options.check) {
    throw new APIError("INTERNAL_SERVER_ERROR", {
      message: "Warded Better Auth plugin requires 'batchCheck' or 'check' callback for permission checks",
    });
  }
  const checkFn = options.check;
  let consistencyToken = 0;
  await Promise.all(
    checks.map(async (item) => {
      const res = await checkFn({
        tenantId,
        user: item.user,
        relation: item.relation,
        object: item.object,
        ...(item.context !== undefined ? { context: item.context } : {}),
        ...(item.contextualTuples !== undefined ? { contextualTuples: item.contextualTuples } : {}),
      });
      results[item.correlationId] = res.allowed;
      if (res.consistencyToken > consistencyToken) consistencyToken = res.consistencyToken;
    }),
  );
  return { results, consistencyToken };
};

const resolveTrustedPermissionScope = (
  options: WardedBetterAuthOptions,
  principal: BetterAuthPrincipal | null | undefined,
  params: { readonly tenantId?: string; readonly organizationId?: string },
): {
  readonly userId: string;
  readonly tenantId: string;
  readonly organizationId?: string;
  readonly mcpPrincipal?: McpPrincipal;
} => {
  const mappedExplicitOrgTenant =
    params.organizationId !== undefined
      ? options.resolveTenantId
        ? options.resolveTenantId(params.organizationId)
        : params.organizationId
      : undefined;
  const scope = resolveTrustedServerScope(
    options,
    principal,
    params.tenantId ?? mappedExplicitOrgTenant,
  );
  const organizationId =
    params.organizationId ??
    (scope.mcpPrincipal
      ? scope.mcpPrincipal.tenantId
      : (principal as SessionLike).session?.activeOrganizationId ?? undefined) ??
    (!options.resolveTenantId ? scope.tenantId : undefined);
  return {
    ...scope,
    ...(organizationId !== undefined ? { organizationId } : {}),
  };
};

const runSessionHasPermission = async (
  options: WardedBetterAuthOptions,
  principal: BetterAuthPrincipal | null | undefined,
  params: SessionHasPermissionParams,
  requireAllowed: boolean,
): Promise<HasPermissionResponse> => {
  const effective = getEffectiveOptions(options);
  if (!effective.batchCheck && !effective.check) {
    throw new APIError("INTERNAL_SERVER_ERROR", {
      message: "Warded Better Auth plugin requires 'batchCheck' or 'check' callback for permission checks",
    });
  }
  try {
    const scope = resolveTrustedPermissionScope(effective, principal, params);
    const cfg = resolveMappingConfig(effective);
    const context = scope.mcpPrincipal
      ? buildMcpContext(
          scope.mcpPrincipal,
          params.context !== undefined ? { extraContext: params.context } : undefined,
        )
      : params.context;
    const plan = preparePermissionBatch({
      config: effective,
      user: `${cfg.userType}:${scope.userId}`,
      ...(scope.organizationId !== undefined ? { organizationId: scope.organizationId } : {}),
      params: {
        permissions: params.permissions as Readonly<Record<string, unknown>>,
        ...(params.connector !== undefined ? { connector: params.connector } : {}),
        ...(params.resource !== undefined ? { resource: params.resource } : {}),
        ...(params.resourceId !== undefined ? { resourceId: params.resourceId } : {}),
        ...(context !== undefined ? { context } : {}),
        ...(params.contextualTuples !== undefined
          ? { contextualTuples: params.contextualTuples }
          : {}),
      },
    });
    const { results, consistencyToken } = await executePermissionBatch(
      effective,
      scope.tenantId,
      plan.checks,
    );
    const response = finalizePermissionResponse(plan, results, consistencyToken);
    if (requireAllowed && !response.allowed) {
      throw new APIError("FORBIDDEN", {
        message: formatDeniedPermissionsMessage(plan, response.results),
      });
    }
    return response;
  } catch (err) {
    return mapWardedToApiError(err, effective);
  }
};

export function hasSessionPermission(
  options: WardedBetterAuthOptions,
  principal: BetterAuthPrincipal | null | undefined,
  params: SessionHasPermissionParams,
): Promise<HasPermissionResponse> {
  return runSessionHasPermission(options, principal, params, false);
}

export function assertSessionHasPermission(
  options: WardedBetterAuthOptions,
  principal: BetterAuthPrincipal | null | undefined,
  params: SessionHasPermissionParams,
): Promise<HasPermissionResponse> {
  return runSessionHasPermission(options, principal, params, true);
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

interface HasPermissionBody {
  readonly tenantId?: string;
  readonly organizationId?: string;
  readonly permissions: Readonly<Record<string, unknown>>;
  readonly connector?: BetterAuthPermissionConnector;
  readonly resource?: string;
  readonly resourceId?: string;
  readonly context?: Readonly<Record<string, unknown>>;
  readonly contextualTuples?: readonly WireTupleBody[];
}

const WardedHasPermissionBodySchema = makeStandardSchema<HasPermissionBody>((raw) => {
  if (!isPlainObj(raw)) return { issues: [{ message: "Expected JSON object body" }] };
  if (raw.tenantId !== undefined && typeof raw.tenantId !== "string") {
    return { issues: [{ message: "Expected string tenantId", path: ["tenantId"] }] };
  }
  if (raw.organizationId !== undefined && typeof raw.organizationId !== "string") {
    return { issues: [{ message: "Expected string organizationId", path: ["organizationId"] }] };
  }
  if (!isPlainObj(raw.permissions)) {
    return { issues: [{ message: "Expected object permissions", path: ["permissions"] }] };
  }
  for (const [resKey, entry] of Object.entries(raw.permissions)) {
    if (entry === undefined) continue;
    if (Array.isArray(entry)) {
      if (!entry.every((a) => typeof a === "string")) {
        return {
          issues: [
            { message: "Expected string actions array", path: ["permissions", resKey] },
          ],
        };
      }
      continue;
    }
    if (isPlainObj(entry)) {
      if (!Array.isArray(entry.actions) || !entry.actions.every((a) => typeof a === "string")) {
        return {
          issues: [
            {
              message: "Expected string actions array",
              path: ["permissions", resKey, "actions"],
            },
          ],
        };
      }
      if (
        entry.connector !== undefined &&
        entry.connector !== "AND" &&
        entry.connector !== "OR"
      ) {
        return {
          issues: [
            {
              message: "Expected connector 'AND' or 'OR'",
              path: ["permissions", resKey, "connector"],
            },
          ],
        };
      }
      continue;
    }
    return {
      issues: [
        {
          message: "Expected actions array or { actions, connector } object",
          path: ["permissions", resKey],
        },
      ],
    };
  }
  if (raw.connector !== undefined && raw.connector !== "AND" && raw.connector !== "OR") {
    return { issues: [{ message: "Expected connector 'AND' or 'OR'", path: ["connector"] }] };
  }
  if (raw.resource !== undefined && typeof raw.resource !== "string") {
    return { issues: [{ message: "Expected string resource", path: ["resource"] }] };
  }
  if (raw.resourceId !== undefined && typeof raw.resourceId !== "string") {
    return { issues: [{ message: "Expected string resourceId", path: ["resourceId"] }] };
  }
  if (raw.context !== undefined && !isPlainObj(raw.context)) {
    return { issues: [{ message: "Expected object context", path: ["context"] }] };
  }
  const tuples = validateWireTuples(raw.contextualTuples, ["contextualTuples"]);
  if (tuples.issues) return tuples;
  return {
    value: {
      ...(raw.tenantId !== undefined ? { tenantId: raw.tenantId } : {}),
      ...(raw.organizationId !== undefined ? { organizationId: raw.organizationId } : {}),
      permissions: raw.permissions,
      ...(raw.connector !== undefined ? { connector: raw.connector } : {}),
      ...(raw.resource !== undefined ? { resource: raw.resource } : {}),
      ...(raw.resourceId !== undefined ? { resourceId: raw.resourceId } : {}),
      ...(raw.context !== undefined ? { context: raw.context } : {}),
      ...(tuples.value !== undefined ? { contextualTuples: tuples.value } : {}),
    },
  };
});

interface PendingRoleSnapshot {
  readonly organizationId: string;
  readonly role: string;
  readonly permissions: BetterAuthPermissionsMap;
}

interface GuardedOrgRouteSpec {
  readonly resource: string;
  readonly action: string;
  readonly resolveOrgId: (
    ctx: {
      readonly body?: unknown;
      readonly query?: unknown;
      readonly context: {
        readonly adapter: {
          readonly findOne: (q: {
            readonly model: string;
            readonly where: readonly {
              readonly field: string;
              readonly value: unknown;
              readonly operator?: string;
              readonly connector?: string;
            }[];
          }) => Promise<Record<string, unknown> | null>;
        };
      };
    },
    session: SessionLike,
  ) => Promise<string | undefined> | string | undefined;
}

const bodyOrgIdOrActive = (
  ctx: { readonly body?: unknown },
  session: SessionLike,
): string | undefined => {
  const body = isPlainObj(ctx.body) ? ctx.body : undefined;
  const fromBody =
    typeof body?.organizationId === "string" && body.organizationId.length > 0
      ? body.organizationId
      : undefined;
  return fromBody ?? session.session?.activeOrganizationId ?? undefined;
};

const queryOrgIdOrActive = (
  ctx: { readonly query?: unknown },
  session: SessionLike,
): string | undefined => {
  const query = isPlainObj(ctx.query) ? ctx.query : undefined;
  const fromQuery =
    typeof query?.organizationId === "string" && query.organizationId.length > 0
      ? query.organizationId
      : undefined;
  return fromQuery ?? session.session?.activeOrganizationId ?? undefined;
};

const GUARDED_ORG_ROUTES: Readonly<Record<string, GuardedOrgRouteSpec>> = {
  "/organization/update": {
    resource: "organization",
    action: "update",
    resolveOrgId: bodyOrgIdOrActive,
  },
  "/organization/delete": {
    resource: "organization",
    action: "delete",
    resolveOrgId: (ctx) => {
      const body = isPlainObj(ctx.body) ? ctx.body : undefined;
      return typeof body?.organizationId === "string" && body.organizationId.length > 0
        ? body.organizationId
        : undefined;
    },
  },
  "/organization/invite-member": {
    resource: "invitation",
    action: "create",
    resolveOrgId: bodyOrgIdOrActive,
  },
  "/organization/cancel-invitation": {
    resource: "invitation",
    action: "cancel",
    resolveOrgId: async (ctx, session) => {
      const body = isPlainObj(ctx.body) ? ctx.body : undefined;
      if (typeof body?.invitationId === "string" && body.invitationId.length > 0) {
        const inv = await ctx.context.adapter
          .findOne({
            model: "invitation",
            where: [{ field: "id", value: body.invitationId, operator: "eq" }],
          })
          .catch(() => null);
        if (inv && typeof inv.organizationId === "string") {
          return inv.organizationId;
        }
      }
      return session.session?.activeOrganizationId ?? undefined;
    },
  },
  "/organization/remove-member": {
    resource: "member",
    action: "delete",
    resolveOrgId: bodyOrgIdOrActive,
  },
  "/organization/update-member-role": {
    resource: "member",
    action: "update",
    resolveOrgId: bodyOrgIdOrActive,
  },
  "/organization/create-team": {
    resource: "team",
    action: "create",
    resolveOrgId: bodyOrgIdOrActive,
  },
  "/organization/update-team": {
    resource: "team",
    action: "update",
    resolveOrgId: (ctx, session) => {
      const body = isPlainObj(ctx.body) ? ctx.body : undefined;
      const data = isPlainObj(body?.data) ? body.data : undefined;
      const fromData =
        typeof data?.organizationId === "string" && data.organizationId.length > 0
          ? data.organizationId
          : undefined;
      return fromData ?? session.session?.activeOrganizationId ?? undefined;
    },
  },
  "/organization/remove-team": {
    resource: "team",
    action: "delete",
    resolveOrgId: bodyOrgIdOrActive,
  },
  "/organization/create-role": {
    resource: "ac",
    action: "create",
    resolveOrgId: bodyOrgIdOrActive,
  },
  "/organization/update-role": {
    resource: "ac",
    action: "update",
    resolveOrgId: bodyOrgIdOrActive,
  },
  "/organization/delete-role": {
    resource: "ac",
    action: "delete",
    resolveOrgId: bodyOrgIdOrActive,
  },
  "/organization/list-roles": {
    resource: "ac",
    action: "read",
    resolveOrgId: queryOrgIdOrActive,
  },
  "/organization/get-role": {
    resource: "ac",
    action: "read",
    resolveOrgId: queryOrgIdOrActive,
  },
};

const parsePermissionJson = (raw: unknown): BetterAuthPermissionsMap => {
  if (typeof raw === "string") {
    try {
      const parsed = JSON.parse(raw);
      return isPlainObj(parsed) ? (parsed as BetterAuthPermissionsMap) : {};
    } catch {
      return {};
    }
  }
  return isPlainObj(raw) ? (raw as BetterAuthPermissionsMap) : {};
};

const lookupOrganizationRoleRow = async (
  adapter: {
    readonly findOne: (q: {
      readonly model: string;
      readonly where: readonly {
        readonly field: string;
        readonly value: unknown;
        readonly operator?: string;
        readonly connector?: string;
      }[];
    }) => Promise<Record<string, unknown> | null>;
  },
  organizationId: string,
  body: Record<string, unknown>,
): Promise<Record<string, unknown> | null> => {
  const roleName =
    typeof body.roleName === "string" && body.roleName.length > 0 ? body.roleName : undefined;
  const roleId = typeof body.roleId === "string" && body.roleId.length > 0 ? body.roleId : undefined;
  if (!roleName && !roleId) return null;
  const field = roleName ? "role" : "id";
  const value = roleName ?? roleId!;
  return adapter
    .findOne({
      model: "organizationRole",
      where: [
        { field: "organizationId", value: organizationId, operator: "eq", connector: "AND" },
        { field, value, operator: "eq", connector: "AND" },
      ],
    })
    .catch(() => null);
};

export function wardedBetterAuthPlugin(options: WardedBetterAuthOptions) {
  const allowedClientKeys = new Set(options.allowClientContextKeys ?? []);
  const allowClientTuples = options.allowClientContextualTuples === true;
  const pendingRoleOps = new WeakMap<object, PendingRoleSnapshot>();
  const runtimeState = getOrCreateRuntimeOrgState(options);

  const shouldInterceptHasPermission = (): boolean => {
    if (options.interceptHasPermission !== undefined) {
      return options.interceptHasPermission;
    }
    return runtimeState.hasExplicitRbacConfig;
  };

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
    const activeTeamId = session.session?.activeTeamId ?? undefined;
    const serverContext = options.resolveContext
      ? await options.resolveContext(session, {
          tenantId,
          ...(activeTeamId !== undefined ? { activeTeamId } : {}),
        })
      : undefined;
    return mergeContextMaps(filteredClient, serverContext);
  };

  return {
    id: "warded" as const,
    init: (ctx) => {
      const orgPlugin = (ctx.getPlugin?.("organization") ??
        ctx.options.plugins?.find((p) => p.id === "organization")) as
        | {
            readonly id: string;
            readonly options?: {
              ac?: BetterAuthAccessControl<any>;
              roles?: BetterAuthRolesMap;
              dynamicAccessControl?: { readonly enabled?: boolean };
              creatorRole?: string;
              teams?: { readonly enabled?: boolean };
              organizationHooks?: Record<string, ((...args: any[]) => Promise<any>) | undefined>;
            };
          }
        | null
        | undefined;

      const orgOpts = orgPlugin?.options;
      if (!orgOpts) return;

      if (orgOpts.teams?.enabled === true) {
        runtimeState.teamsEnabled = true;
      }
      if (typeof orgOpts.creatorRole === "string" && orgOpts.creatorRole.length > 0) {
        runtimeState.creatorRole = orgOpts.creatorRole;
      }
      if (options.dynamicRoles === undefined && orgOpts.dynamicAccessControl?.enabled === true) {
        runtimeState.dynamicRoles = true;
      }
      if (options.staticRoles === undefined && !options.roles && orgOpts.roles) {
        runtimeState.staticRoles = Object.keys(orgOpts.roles);
      }
      if (options.statements === undefined && !options.ac && orgOpts.ac?.statements) {
        runtimeState.statements = orgOpts.ac.statements;
      }

      if (options.autoSync === false) return;

      const wardedHooks = createOrganizationSyncHooks(options) as Record<
        string,
        (...args: any[]) => Promise<any>
      >;
      const existingHooks: Record<string, ((...args: any[]) => Promise<any>) | undefined> =
        orgOpts.organizationHooks ?? (orgOpts.organizationHooks = {});

      for (const [hookName, wardedHook] of Object.entries(wardedHooks)) {
        const current = existingHooks[hookName];
        if (isWardedSyncHook(current)) continue;
        if (!current) {
          existingHooks[hookName] = wardedHook;
        } else {
          existingHooks[hookName] = markSyncHook(async (...args: any[]) => {
            await wardedHook(...args);
            return current(...args);
          });
        }
      }
    },
    hooks: {
      before: [
        {
          matcher: (ctx) => ctx.path === "/organization/has-permission",
          handler: createAuthMiddleware(async (ctx) => {
            if (!shouldInterceptHasPermission()) return;
            const effective = getEffectiveOptions(options);
            if (!effective.batchCheck && !effective.check) return;

            const session = (await getSessionFromCtx(ctx)) as SessionLike | null;
            if (!session?.user?.id || !session.session) {
              throw new APIError("UNAUTHORIZED", {
                message: "Unauthorized",
                code: "UNAUTHORIZED",
              });
            }
            const body = isPlainObj(ctx.body) ? ctx.body : undefined;
            const rawPerms = body?.permissions ?? body?.permission;
            if (!isPlainObj(rawPerms)) {
              throw new APIError("BAD_REQUEST", {
                message: "Expected object 'permissions' in request body",
              });
            }
            const organizationId =
              (typeof body?.organizationId === "string" && body.organizationId.length > 0
                ? body.organizationId
                : undefined) ??
              session.session.activeOrganizationId ??
              undefined;
            if (!organizationId) {
              throw new APIError("BAD_REQUEST", {
                message: "No active organization",
                code: "NO_ACTIVE_ORGANIZATION",
              });
            }
            const member = await ctx.context.adapter.findOne({
              model: "member",
              where: [
                { field: "organizationId", value: organizationId, operator: "eq", connector: "AND" },
                { field: "userId", value: session.user.id, operator: "eq", connector: "AND" },
              ],
            });
            if (!member) {
              throw new APIError("UNAUTHORIZED", {
                message: "User is not a member of the organization",
                code: "USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION",
              });
            }

            try {
              const tenantId = effective.resolveTenantId
                ? effective.resolveTenantId(organizationId)
                : organizationId;
              const cfg = resolveMappingConfig(effective);
              const context = await resolveEndpointContext(session, tenantId);
              const plan = preparePermissionBatch({
                config: effective,
                user: `${cfg.userType}:${session.user.id}`,
                organizationId,
                params: {
                  permissions: rawPerms,
                  ...(context !== undefined ? { context } : {}),
                },
                maxChecks: MAX_BETTER_AUTH_BATCH_CHECK_SIZE,
              });
              const { results, consistencyToken } = await executePermissionBatch(
                effective,
                tenantId,
                plan.checks,
              );
              const evaluated = finalizePermissionResponse(plan, results, consistencyToken);
              return { error: null, success: evaluated.allowed };
            } catch (err) {
              return mapWardedToApiError(err, effective);
            }
          }),
        },
        {
          matcher: (ctx) =>
            options.enforceOrganizationRoutes === true &&
            typeof ctx.path === "string" &&
            Object.hasOwn(GUARDED_ORG_ROUTES, ctx.path),
          handler: createAuthMiddleware(async (ctx) => {
            const effective = getEffectiveOptions(options);
            if (!effective.check && !effective.batchCheck) return;
            const spec = GUARDED_ORG_ROUTES[ctx.path!];
            if (!spec) return;

            const session = (await getSessionFromCtx(ctx)) as SessionLike | null;
            if (!session?.user?.id || !session.session) return;

            const organizationId = await spec.resolveOrgId(ctx as any, session);
            if (!organizationId) return;

            const cfg = resolveMappingConfig(effective);
            if (
              effective.statements &&
              (!Object.hasOwn(effective.statements, spec.resource) ||
                !effective.statements[spec.resource]!.includes(spec.action))
            ) {
              return;
            }
            const relation = cfg.permissionRelationName(spec.resource, spec.action);
            if (effective.model && !modelHasRelation(effective.model, cfg.organizationType, relation)) {
              return;
            }

            const tenantId = effective.resolveTenantId
              ? effective.resolveTenantId(organizationId)
              : organizationId;
            const context = await resolveEndpointContext(session, tenantId);
            try {
              let allowed = false;
              if (effective.check) {
                allowed = (
                  await effective.check({
                    tenantId,
                    user: `${cfg.userType}:${session.user.id}`,
                    relation,
                    object: `${cfg.organizationType}:${organizationId}`,
                    ...(context !== undefined ? { context } : {}),
                  })
                ).allowed;
              } else if (effective.batchCheck) {
                const batch = await effective.batchCheck({
                  tenantId,
                  checks: [
                    {
                      correlationId: "guard",
                      user: `${cfg.userType}:${session.user.id}`,
                      relation,
                      object: `${cfg.organizationType}:${organizationId}`,
                      ...(context !== undefined ? { context } : {}),
                    },
                  ],
                });
                const entry = batch.results.guard;
                allowed = Boolean(entry && "allowed" in entry && entry.allowed);
              }
              if (allowed) return;
              throw new APIError("FORBIDDEN", {
                message: `Forbidden: lacks '${spec.resource}:${spec.action}' on organization '${organizationId}'`,
              });
            } catch (err) {
              return mapWardedToApiError(err, effective);
            }
          }),
        },
        {
          matcher: (ctx) =>
            options.autoSync !== false &&
            (ctx.path === "/organization/update-role" || ctx.path === "/organization/delete-role"),
          handler: createAuthMiddleware(async (ctx) => {
            const effective = getEffectiveOptions(options);
            const session = (await getSessionFromCtx(ctx)) as SessionLike | null;
            if (!session?.user?.id || !session.session) return;
            const body = isPlainObj(ctx.body) ? ctx.body : undefined;
            if (!body) return;
            const organizationId =
              (typeof body.organizationId === "string" && body.organizationId.length > 0
                ? body.organizationId
                : undefined) ??
              session.session.activeOrganizationId ??
              undefined;
            if (!organizationId) return;

            const existing = await lookupOrganizationRoleRow(
              ctx.context.adapter as any,
              organizationId,
              body,
            );
            if (!existing || typeof existing.role !== "string") return;

            if (ctx.path === "/organization/delete-role" && !effective.readTuples) {
              throw new WardedValidationError({
                code: 2000,
                message:
                  "Cannot delete organization role without 'readTuples' configured to revoke assignees and userset grants",
              });
            }
            if (ctx.path === "/organization/update-role" && isPlainObj(body.data)) {
              const nextRoleName = body.data.roleName;
              if (
                typeof nextRoleName === "string" &&
                nextRoleName.trim().length > 0 &&
                normalizeDynamicRoleName(nextRoleName) !== normalizeDynamicRoleName(existing.role) &&
                !effective.readTuples
              ) {
                throw new WardedValidationError({
                  code: 2000,
                  message:
                    "Cannot rename organization role without 'readTuples' configured to migrate assignees and userset grants",
                });
              }
            }

            pendingRoleOps.set(ctx.context, {
              organizationId,
              role: existing.role,
              permissions: parsePermissionJson(existing.permission),
            });
          }),
        },
      ],
      after: [
        {
          matcher: (ctx) =>
            options.autoSync !== false &&
            (ctx.path === "/organization/leave" ||
              ctx.path === "/organization/create" ||
              ctx.path === "/organization/create-role" ||
              ctx.path === "/organization/update-role" ||
              ctx.path === "/organization/delete-role" ||
              (ctx.path === undefined &&
                (ctx as { readonly operationId?: unknown }).operationId ===
                  "addOrganizationMember")),
          handler: createAuthMiddleware(async (ctx) => {
            const returned = ctx.context.returned as unknown;
            if (!returned || isAPIError(returned) || returned instanceof Error) return;

            const effective = getEffectiveOptions(options);

            if (ctx.path === "/organization/leave") {
              if (
                isPlainObj(returned) &&
                typeof returned.organizationId === "string" &&
                typeof returned.userId === "string" &&
                typeof returned.role === "string"
              ) {
                await syncBetterAuthEvent(
                  {
                    kind: "memberRemoved",
                    organizationId: returned.organizationId,
                    userId: returned.userId,
                    role: returned.role,
                  },
                  effective,
                );
              }
              return;
            }

            if (ctx.path === "/organization/create") {
              if (!runtimeState.teamsEnabled || !isPlainObj(returned)) return;
              const orgId = typeof returned.id === "string" ? returned.id : undefined;
              const members = Array.isArray(returned.members) ? returned.members : undefined;
              const creatorUserId =
                members && isPlainObj(members[0]) && typeof members[0].userId === "string"
                  ? members[0].userId
                  : undefined;
              if (!orgId || !creatorUserId) return;

              const teams = (await ctx.context.adapter
                .findMany({
                  model: "team",
                  where: [{ field: "organizationId", value: orgId, operator: "eq" }],
                })
                .catch(() => [])) as readonly Record<string, unknown>[];
              for (const team of teams) {
                if (typeof team.id !== "string") continue;
                const membership = await ctx.context.adapter
                  .findOne({
                    model: "teamMember",
                    where: [
                      { field: "teamId", value: team.id, operator: "eq", connector: "AND" },
                      { field: "userId", value: creatorUserId, operator: "eq", connector: "AND" },
                    ],
                  })
                  .catch(() => null);
                if (membership) {
                  await syncBetterAuthEvent(
                    {
                      kind: "teamMemberAdded",
                      organizationId: orgId,
                      teamId: team.id,
                      userId: creatorUserId,
                    },
                    effective,
                  );
                }
              }
              return;
            }

            if (
              (ctx.path === undefined || ctx.path === "/") &&
              (ctx as { readonly operationId?: unknown }).operationId === "addOrganizationMember"
            ) {
              // Server-only `auth.api.addMember({ body: { userId, role, organizationId, teamId } })`
              if (
                isPlainObj(ctx.body) &&
                typeof ctx.body.teamId === "string" &&
                ctx.body.teamId.length > 0 &&
                isPlainObj(returned) &&
                typeof returned.organizationId === "string" &&
                typeof returned.userId === "string"
              ) {
                await syncBetterAuthEvent(
                  {
                    kind: "teamMemberAdded",
                    organizationId: returned.organizationId,
                    teamId: ctx.body.teamId,
                    userId: returned.userId,
                  },
                  effective,
                );
              }
              return;
            }

            if (ctx.path === "/organization/create-role") {
              if (
                isPlainObj(returned) &&
                returned.success === true &&
                isPlainObj(returned.roleData) &&
                typeof returned.roleData.organizationId === "string" &&
                typeof returned.roleData.role === "string"
              ) {
                await syncBetterAuthEvent(
                  {
                    kind: "organizationRoleCreated",
                    organizationId: returned.roleData.organizationId,
                    role: returned.roleData.role,
                    permissions: parsePermissionJson(returned.roleData.permission),
                  },
                  effective,
                );
              }
              return;
            }

            if (ctx.path === "/organization/update-role") {
              if (
                isPlainObj(returned) &&
                returned.success === true &&
                isPlainObj(returned.roleData) &&
                typeof returned.roleData.organizationId === "string" &&
                typeof returned.roleData.role === "string"
              ) {
                const snapshot = pendingRoleOps.get(ctx.context);
                await syncBetterAuthEvent(
                  {
                    kind: "organizationRoleUpdated",
                    organizationId: returned.roleData.organizationId,
                    role: returned.roleData.role,
                    ...(snapshot !== undefined
                      ? {
                          previousRole: snapshot.role,
                          previousPermissions: snapshot.permissions,
                        }
                      : {}),
                    permissions: parsePermissionJson(returned.roleData.permission),
                  },
                  effective,
                );
              }
              return;
            }

            if (ctx.path === "/organization/delete-role") {
              if (isPlainObj(returned) && returned.success === true) {
                const snapshot = pendingRoleOps.get(ctx.context);
                const body = isPlainObj(ctx.body) ? ctx.body : undefined;
                const session = ctx.context.session as SessionLike | null;
                const organizationId =
                  snapshot?.organizationId ??
                  (typeof body?.organizationId === "string" ? body.organizationId : undefined) ??
                  session?.session?.activeOrganizationId ??
                  undefined;
                const role =
                  snapshot?.role ??
                  (typeof body?.roleName === "string" ? body.roleName : undefined);
                if (organizationId && role) {
                  await syncBetterAuthEvent(
                    {
                      kind: "organizationRoleDeleted",
                      organizationId,
                      role,
                    },
                    effective,
                  );
                }
              }
            }
          }),
        },
      ],
    },
    endpoints: {
      wardedCheck: createAuthEndpoint(
        "/warded/check",
        {
          method: "POST",
          use: [sessionMiddleware],
          body: WardedCheckBodySchema,
        },
        async (ctx) => {
          const effective = getEffectiveOptions(options);
          const cfg = resolveMappingConfig(effective);
          const session = ctx.context.session as SessionLike;
          if (!effective.check) {
            throw new APIError("INTERNAL_SERVER_ERROR", {
              message: "Warded Better Auth plugin requires 'check' callback for permission checks",
            });
          }
          try {
            const { userId, tenantId } = await resolveEndpointScope(
              effective,
              session,
              ctx.body.tenantId,
            );
            const contextualTuples = sanitizeClientContextualTuples(
              ctx.body.contextualTuples as readonly TupleInput[] | undefined,
            );
            const context = await resolveEndpointContext(session, tenantId, ctx.body.context);
            const res = await effective.check({
              tenantId,
              user: `${cfg.userType}:${userId}`,
              relation: ctx.body.relation,
              object: ctx.body.object,
              ...(context !== undefined ? { context } : {}),
              ...(contextualTuples !== undefined ? { contextualTuples } : {}),
            });
            return ctx.json(res);
          } catch (err) {
            return mapWardedToApiError(err, effective);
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
          const effective = getEffectiveOptions(options);
          const cfg = resolveMappingConfig(effective);
          const session = ctx.context.session as SessionLike;
          if (!effective.listObjects) {
            throw new APIError("INTERNAL_SERVER_ERROR", {
              message: "Warded Better Auth plugin requires 'listObjects' callback",
            });
          }
          try {
            const { userId, tenantId } = await resolveEndpointScope(
              effective,
              session,
              ctx.body.tenantId,
            );
            const contextualTuples = sanitizeClientContextualTuples(
              ctx.body.contextualTuples as readonly TupleInput[] | undefined,
            );
            const context = await resolveEndpointContext(session, tenantId, ctx.body.context);
            const res = await effective.listObjects({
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
            return mapWardedToApiError(err, effective);
          }
        },
      ),

      wardedHasPermission: createAuthEndpoint(
        "/warded/has-permission",
        {
          method: "POST",
          use: [sessionMiddleware],
          body: WardedHasPermissionBodySchema,
        },
        async (ctx) => {
          const effective = getEffectiveOptions(options);
          const cfg = resolveMappingConfig(effective);
          if (!effective.batchCheck && !effective.check) {
            throw new APIError("INTERNAL_SERVER_ERROR", {
              message: "Warded Better Auth plugin requires 'batchCheck' or 'check' callback",
            });
          }
          const session = ctx.context.session as SessionLike;
          try {
            const activeOrgId = session.session?.activeOrganizationId ?? undefined;
            const requestedOrgId = ctx.body.organizationId;
            const mappedRequestedOrgTenant =
              requestedOrgId !== undefined
                ? effective.resolveTenantId
                  ? effective.resolveTenantId(requestedOrgId)
                  : requestedOrgId
                : undefined;

            const { userId, tenantId } = await resolveEndpointScope(
              effective,
              session,
              ctx.body.tenantId ?? mappedRequestedOrgTenant,
            );

            // Prevent cross-organization probing in shared-tenant mode when `organizationId` differs from active org.
            if (requestedOrgId !== undefined && requestedOrgId !== activeOrgId) {
              const member = await ctx.context.adapter
                .findOne({
                  model: "member",
                  where: [
                    { field: "organizationId", value: requestedOrgId, operator: "eq", connector: "AND" },
                    { field: "userId", value: userId, operator: "eq", connector: "AND" },
                  ],
                })
                .catch(() => null);
              if (!member) {
                const permittedByPolicy = effective.authorizeTenant
                  ? await effective.authorizeTenant(session, tenantId)
                  : false;
                if (!permittedByPolicy) {
                  throw new APIError("FORBIDDEN", {
                    message: "Forbidden: session is not authorized for the requested organization",
                  });
                }
              }
            }

            const organizationId =
              requestedOrgId ?? activeOrgId ?? (!effective.resolveTenantId ? tenantId : undefined);
            const contextualTuples = sanitizeClientContextualTuples(
              ctx.body.contextualTuples as readonly TupleInput[] | undefined,
            );
            const context = await resolveEndpointContext(session, tenantId, ctx.body.context);
            const plan = preparePermissionBatch({
              config: effective,
              user: `${cfg.userType}:${userId}`,
              ...(organizationId !== undefined ? { organizationId } : {}),
              params: {
                permissions: ctx.body.permissions,
                ...(ctx.body.connector !== undefined ? { connector: ctx.body.connector } : {}),
                ...(ctx.body.resource !== undefined ? { resource: ctx.body.resource } : {}),
                ...(ctx.body.resourceId !== undefined ? { resourceId: ctx.body.resourceId } : {}),
                ...(context !== undefined ? { context } : {}),
                ...(contextualTuples !== undefined ? { contextualTuples } : {}),
              },
              maxChecks: MAX_BETTER_AUTH_BATCH_CHECK_SIZE,
            });
            const { results, consistencyToken } = await executePermissionBatch(
              effective,
              tenantId,
              plan.checks,
            );
            return ctx.json(finalizePermissionResponse(plan, results, consistencyToken));
          } catch (err) {
            return mapWardedToApiError(err, effective);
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
          const effective = getEffectiveOptions(options);
          const cfg = resolveMappingConfig(effective);
          if (!effective.batchCheck && !effective.check) {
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
            const scope = await resolveEndpointScope(effective, session, ctx.body.tenantId);
            tenantId = scope.tenantId;
            const user = `${cfg.userType}:${scope.userId}`;
            const sharedTuples = sanitizeClientContextualTuples(
              ctx.body.contextualTuples as readonly TupleInput[] | undefined,
            );
            const sharedClientContext = filterClientContext(ctx.body.context);
            const activeTeamId = session.session?.activeTeamId ?? undefined;
            const serverContext = effective.resolveContext
              ? await effective.resolveContext(session, {
                  tenantId,
                  ...(activeTeamId !== undefined ? { activeTeamId } : {}),
                })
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
            return mapWardedToApiError(err, effective);
          }

          if (effective.batchCheck) {
            try {
              const batch = await effective.batchCheck({ tenantId, checks: preparedChecks });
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
              return mapWardedToApiError(err, effective);
            }
          }

          const checkFn = effective.check!;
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
                  reportEndpointError(effective, err);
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

export interface TypedHasPermissionParams<S extends WardedSchema<any, any>> {
  readonly permissions: BetterAuthPermissionRequest<SchemaBetterAuthStatements<S>>;
  readonly connector?: BetterAuthPermissionConnector;
  readonly organizationId?: string;
  readonly tenantId?: string;
  readonly resource?: TypedObjectInput<SchemaTypesWithRelations<S>>;
  readonly resourceId?: string;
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

  readonly hasPermission: (
    principal: BetterAuthPrincipal | null | undefined,
    params: TypedHasPermissionParams<S>,
  ) => Promise<HasPermissionResponse>;

  readonly assertPermission: (
    principal: BetterAuthPrincipal | null | undefined,
    params: TypedHasPermissionParams<S>,
  ) => Promise<HasPermissionResponse>;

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
    defaultModel: client.schema,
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

  const toHasPermissionParams = (
    params: TypedHasPermissionParams<S>,
  ): SessionHasPermissionParams => ({
    permissions: params.permissions,
    ...(params.connector !== undefined ? { connector: params.connector } : {}),
    ...(params.organizationId !== undefined ? { organizationId: params.organizationId } : {}),
    ...(params.tenantId !== undefined ? { tenantId: params.tenantId } : {}),
    ...(params.resource !== undefined ? { resource: params.resource } : {}),
    ...(params.resourceId !== undefined ? { resourceId: params.resourceId } : {}),
    ...(params.context !== undefined
      ? { context: params.context as Readonly<Record<string, unknown>> }
      : {}),
    ...(params.contextualTuples !== undefined
      ? { contextualTuples: params.contextualTuples as readonly TupleInput[] }
      : {}),
  });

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
    hasPermission: (principal, params) =>
      hasSessionPermission(adapter, principal, toHasPermissionParams(params)),
    assertPermission: (principal, params) =>
      assertSessionHasPermission(adapter, principal, toHasPermissionParams(params)),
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
  type HasPermissionResponse,
  type McpAccessTokenClaims,
  type McpAuthInfoLike,
  type McpPrincipal,
  type ResolveMcpPrincipalOptions,
  type SessionHasPermissionParams,
};

export const createWardedBetterAuth = make;
export const hooks = createOrganizationSyncHooks;
export const plugin = wardedBetterAuthPlugin;
export const syncEvent = syncBetterAuthEvent;
export const syncEventInTx = syncBetterAuthEventInTx;
export const checkSession = checkSessionPermission;
export const assertSession = assertSessionPermission;
export const hasPermission = hasSessionPermission;
export const assertPermission = assertSessionHasPermission;
export const createSchema = createBetterAuthSchema;
export const formatRoleId = formatOrganizationRoleId;
export const permissionRelation = permissionRelationName;
export const schema = betterAuthSchema;
