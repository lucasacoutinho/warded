// Native Effect v4 Better Auth integration helpers (`@lucasacoutinho/warded/better-auth/effect`).

import * as Cause from "effect/Cause";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import { Warded, type EffectWardedClient, type WardedServiceShape } from "../effect/service.ts";
import {
  ModelParseError,
  ModelValidationError,
  ResolutionTooComplexError,
  StoreError,
  UnauthorizedError,
  WardedValidationError,
} from "../errors.ts";
import { buildMcpContext, isMcpPrincipal, type McpPrincipal } from "../mcp/authz.ts";
import type { BatchCanEntry, CheckResponse, ReadRequest, WriteRequest } from "../runtime.ts";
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
  betterAuthEntities,
  betterAuthSchema,
  mapBetterAuthEventToDelta,
  resolveMappingConfig,
  type BetterAuthOrgEvent,
  type RoleMappingOptions,
} from "./mapping.ts";
import {
  finalizePermissionResponse,
  formatDeniedPermissionsMessage,
  preparePermissionBatch,
  type HasPermissionResponse,
} from "./permissions.ts";
import {
  createOrganizationSyncHooks,
  dedupeTupleInputs,
  extractRbacOptionsFromSchema,
  getEffectiveBetterAuthOptions,
  isConditionConflict,
  markExplicitRbacConfig,
  wardedBetterAuthPlugin,
  type BetterAuthPrincipal,
  type SessionBatchCallOptions,
  type SessionCallOptions,
  type SessionLike,
  type TypedHasPermissionParams,
  type WardedAdapterOptions,
  type WardedBetterAuthOptions,
} from "./plugin.ts";
import {
  betterAuthDefaultRoles,
  betterAuthDefaultStatements,
  createBetterAuthSchema,
  formatOrganizationRoleId,
  getBetterAuthRbacMeta,
  normalizeDynamicRoleName,
  permissionRelationName,
} from "./rbac.ts";

export {
  betterAuthDefaultRoles,
  betterAuthDefaultStatements,
  betterAuthEntities,
  betterAuthSchema,
  createBetterAuthSchema,
  formatOrganizationRoleId,
  permissionRelationName,
};

export type {
  BetterAuthPrincipal,
  HasPermissionResponse,
  SessionBatchCallOptions,
  SessionCallOptions,
  SessionLike,
  TypedHasPermissionParams,
  WardedAdapterOptions,
  WardedBetterAuthOptions,
};

export type EffectBetterAuthCheckError =
  | UnauthorizedError
  | WardedValidationError
  | ResolutionTooComplexError
  | ModelParseError
  | ModelValidationError
  | StoreError;

const runUnwrapped = async <A, E>(effect: Effect.Effect<A, E>): Promise<A> => {
  const exit = await Effect.runPromiseExit(effect);
  if (Exit.isSuccess(exit)) return exit.value;
  throw Cause.squash(exit.cause);
};

export const createEffectWardedSync =
  (service: WardedServiceShape) =>
  (request: WriteRequest): Promise<{ readonly consistencyToken: number }> =>
    runUnwrapped(service.write(request));

export const createEffectWardedAdapter = (
  service: WardedServiceShape,
  options?: WardedAdapterOptions,
): WardedBetterAuthOptions => {
  const schema = isWardedSchema(options?.defaultModel) ? options.defaultModel : undefined;
  const rawDefault = options?.defaultModel ?? betterAuthSchema.model;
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

  if (getBetterAuthRbacMeta(schema) || options?.ac || options?.statements || options?.roles) {
    markExplicitRbacConfig(adapter);
  }

  return adapter;
};

const readAllMatchingRawTuplesEffect = <E, R>(
  readTuplesInTx: (
    request: ReadRequest,
  ) => Effect.Effect<{ readonly tuples: readonly Tuple[]; readonly continuationToken?: string }, E, R>,
  baseReq: Omit<ReadRequest, "continuationToken" | "pageSize">,
): Effect.Effect<Tuple[], E, R> =>
  Effect.gen(function* () {
    const out: Tuple[] = [];
    let token: string | undefined;
    do {
      const page = yield* readTuplesInTx({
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
  });

const readAllMatchingTuplesEffect = <E, R>(
  readTuplesInTx: (
    request: ReadRequest,
  ) => Effect.Effect<{ readonly tuples: readonly Tuple[]; readonly continuationToken?: string }, E, R>,
  baseReq: Omit<ReadRequest, "continuationToken" | "pageSize">,
): Effect.Effect<
  Array<{ readonly user: string; readonly relation: string; readonly object: string }>,
  E,
  R
> =>
  Effect.map(readAllMatchingRawTuplesEffect(readTuplesInTx, baseReq), (raw) =>
    raw.map((t) => ({
      user: formatUserRef(t.user),
      relation: t.relation,
      object: formatObjectRef(t.object),
    })),
  );

const readEntityCascadeDeletesEffect = <E, R>(
  readTuplesInTx: (
    request: ReadRequest,
  ) => Effect.Effect<{ readonly tuples: readonly Tuple[]; readonly continuationToken?: string }, E, R>,
  tenantId: string,
  entityRef: string,
  memberRelation: string,
): Effect.Effect<TupleInput[], E, R> =>
  Effect.gen(function* () {
    const onEntity = yield* readAllMatchingTuplesEffect(readTuplesInTx, {
      tenantId,
      object: entityRef,
    });
    const viaMembers = yield* readAllMatchingTuplesEffect(readTuplesInTx, {
      tenantId,
      user: `${entityRef}#${memberRelation}`,
    });
    return [...onEntity, ...viaMembers];
  });

const readMemberTeamCleanupDeletesEffect = <E, R>(
  readTuplesInTx: (
    request: ReadRequest,
  ) => Effect.Effect<{ readonly tuples: readonly Tuple[]; readonly continuationToken?: string }, E, R>,
  tenantId: string,
  organizationId: string,
  userId: string,
  cfg: ReturnType<typeof resolveMappingConfig>,
  isSharedTenant: boolean,
): Effect.Effect<TupleInput[], E, R> =>
  Effect.gen(function* () {
    const userRef = `${cfg.userType}:${userId}`;
    const teamPrefix = `${cfg.teamType}:`;
    const memberTuples = yield* readAllMatchingTuplesEffect(readTuplesInTx, {
      tenantId,
      user: userRef,
      relation: cfg.teamMemberRelation,
    });
    const candidateTeams = memberTuples.filter((t) => t.object.startsWith(teamPrefix));
    if (candidateTeams.length === 0) return [];
    if (!isSharedTenant) return candidateTeams;

    const orgRef = `${cfg.organizationType}:${organizationId}`;
    const orgLinks = yield* readAllMatchingTuplesEffect(readTuplesInTx, {
      tenantId,
      user: orgRef,
      relation: cfg.teamOrganizationRelation,
    });
    const orgTeamRefs = new Set(
      orgLinks.filter((t) => t.object.startsWith(teamPrefix)).map((t) => t.object),
    );
    return candidateTeams.filter((t) => orgTeamRefs.has(t.object));
  });

/**
 * Transactional Effect sync for Better Auth & SCIM lifecycle events inside a Postgres transaction.
 * Defaults reader error/requirement channels to `ERead = E, RRead = R` so callers passing
 * explicit `<E, R>` type arguments get matching reader channels automatically.
 */
export const syncBetterAuthEventInTxEffect = <E, R, ERead = E, RRead = R>(
  event: BetterAuthOrgEvent,
  mutateInTx: (
    tenantId: string,
    batch: TupleMutationBatch,
  ) => Effect.Effect<{ readonly version: number }, E, R>,
  options?: RoleMappingOptions & {
    readonly resolveTenantId?: (organizationId: string) => string;
    readonly readTuplesInTx?: (
      request: ReadRequest,
    ) => Effect.Effect<{ readonly tuples: readonly Tuple[]; readonly continuationToken?: string }, ERead, RRead>;
  },
): Effect.Effect<
  { readonly consistencyToken: number } | undefined,
  E | ERead | WardedValidationError,
  R | RRead
> =>
  Effect.gen(function* () {
    if (event.kind === "organizationDeleted") {
      return yield* Effect.fail(
        new WardedValidationError({
          code: 2000,
          message:
            "organizationDeleted requires tenant/child tuple enumeration and cannot be applied via static syncBetterAuthEventInTxEffect; use syncBetterAuthEvent or purge the tenant in-transaction",
        }),
      );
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
        return yield* Effect.fail(
          new WardedValidationError({
            code: 2000,
            message: `${event.kind} requires enumerating member tuples and userset grants; pass options.readTuplesInTx to revoke atomically inside the transaction, or use syncBetterAuthEvent with readTuples`,
          }),
        );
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
      const cascaded = yield* readEntityCascadeDeletesEffect(
        options.readTuplesInTx,
        delta.tenantId,
        ref,
        memberRel,
      );
      rawDeletes = dedupeTupleInputs([...delta.deletes, ...cascaded]);
    } else if (event.kind === "memberRemoved" && options?.readTuplesInTx) {
      const teamDeletes = yield* readMemberTeamCleanupDeletesEffect(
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
      const orgObj = `${cfg.organizationType}:${event.organizationId}`;
      const newRoleObj = `${cfg.organizationRoleType}:${formatOrganizationRoleId(event.organizationId, event.role)}`;
      const newRoleUserset = `${newRoleObj}#${cfg.organizationRoleAssigneeRelation}`;
      const isRename =
        event.previousRole !== undefined &&
        normalizeDynamicRoleName(event.previousRole) !== normalizeDynamicRoleName(event.role);

      if (isRename) {
        if (!options?.readTuplesInTx) {
          return yield* Effect.fail(
            new WardedValidationError({
              code: 2000,
              message:
                "Renaming an organizationRole requires options.readTuplesInTx to migrate assignees and userset grants atomically",
            }),
          );
        }
        const oldRoleObj = `${cfg.organizationRoleType}:${formatOrganizationRoleId(event.organizationId, event.previousRole!)}`;
        const oldRoleUserset = `${oldRoleObj}#${cfg.organizationRoleAssigneeRelation}`;
        const onOldRole = yield* readAllMatchingRawTuplesEffect(options.readTuplesInTx, {
          tenantId: delta.tenantId,
          object: oldRoleObj,
        });
        const viaOldRole = yield* readAllMatchingRawTuplesEffect(options.readTuplesInTx, {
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
        rawWrites = dedupeTupleInputs(migratedWrites);
        rawDeletes = dedupeTupleInputs([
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
      } else if (event.previousPermissions === undefined && options?.readTuplesInTx) {
        const existingOrgPerms = yield* readAllMatchingTuplesEffect(options.readTuplesInTx, {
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
        const filteredWrites: TupleInput[] = [];
        for (const w of delta.writes) {
          const objStr = typeof w.object === "string" ? w.object : formatObjectRef(w.object);
          const usrStr = typeof w.user === "string" ? w.user : formatUserRef(w.user);
          if (
            objStr === orgObj &&
            usrStr === newRoleUserset &&
            existingPermRelations.has(w.relation)
          ) {
            continue;
          }
          filteredWrites.push(w);
        }
        rawWrites = filteredWrites;
        rawDeletes = existingOrgPerms.filter((t) => !nextPermRelations.has(t.relation));
      }
    }

    if (rawWrites.length === 0 && rawDeletes.length === 0) {
      return undefined;
    }
    const writes: Tuple[] = [];
    for (const w of rawWrites) {
      const t = normalizeTuple(w);
      if (!t) {
        return yield* Effect.fail(
          new WardedValidationError({
            code: 2000,
            message: `Invalid write tuple: ${JSON.stringify(w)}`,
          }),
        );
      }
      writes.push(t);
    }
    const deletes: Tuple[] = [];
    for (const d of rawDeletes) {
      const t = normalizeTuple(d);
      if (!t) {
        return yield* Effect.fail(
          new WardedValidationError({
            code: 2000,
            message: `Invalid delete tuple: ${JSON.stringify(d)}`,
          }),
        );
      }
      deletes.push(t);
    }
    // See `writeKeepingRevocations` in `./plugin.ts`.
    const { version } = yield* mutateInTx(delta.tenantId, { writes, deletes }).pipe(
      Effect.tapError((err) =>
        deletes.length > 0 && isConditionConflict(err)
          ? mutateInTx(delta.tenantId, { deletes })
          : Effect.void,
      ),
    );
    return { consistencyToken: version };
  });

export const syncBetterAuthEventInTx = syncBetterAuthEventInTxEffect;

/* -------------------------------------------------------------------------- */
/*  Native Effect v4 Better Auth bridge (`fromClient` / `forSchema`)          */
/* -------------------------------------------------------------------------- */

const formatTypedObject = (input: string | ObjectRef): string =>
  typeof input === "string" ? input : formatObjectRef(input);

const isObjectRelationTarget = (v: unknown): v is ObjectRelationTarget<any, any> =>
  typeof v === "object" && v !== null && (v as { kind?: unknown }).kind === "userset";

const isEntityRelationHandle = (v: unknown): v is EntityRelationHandle<any, any> =>
  typeof v === "object" && v !== null && (v as { kind?: unknown }).kind === "warded_relation_handle";

const resolveEffectScope = (
  options: WardedBetterAuthOptions,
  principal: BetterAuthPrincipal | null | undefined,
  params: { readonly tenantId?: string; readonly organizationId?: string },
): Effect.Effect<
  {
    readonly userId: string;
    readonly tenantId: string;
    readonly organizationId?: string;
    readonly mcpPrincipal?: McpPrincipal;
  },
  UnauthorizedError | WardedValidationError
> => {
  const mappedOrgTenant =
    params.organizationId !== undefined
      ? options.resolveTenantId
        ? options.resolveTenantId(params.organizationId)
        : params.organizationId
      : undefined;
  const explicitTenantId = params.tenantId ?? mappedOrgTenant;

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
      return Effect.fail(
        new WardedValidationError({
          code: 2000,
          message: "Missing 'tenantId' and no organization or tenant claim is set on MCP principal",
        }),
      );
    }
    const organizationId =
      params.organizationId ??
      principal.tenantId ??
      (!options.resolveTenantId ? tenantId : undefined);
    return Effect.succeed({
      userId: principal.userId,
      tenantId,
      ...(organizationId !== undefined ? { organizationId } : {}),
      mcpPrincipal: principal,
    });
  }

  if (!principal?.user?.id) {
    return Effect.fail(
      new UnauthorizedError({
        user: "anonymous",
        relation: "authenticate",
        object: "session",
        message: "Authentication required",
      }),
    );
  }

  const activeOrgId = principal.session?.activeOrganizationId ?? undefined;
  const activeTenantId =
    activeOrgId !== undefined
      ? options.resolveTenantId
        ? options.resolveTenantId(activeOrgId)
        : activeOrgId
      : undefined;
  const tenantId = explicitTenantId ?? activeTenantId;
  if (!tenantId) {
    return Effect.fail(
      new WardedValidationError({
        code: 2000,
        message: "Missing 'tenantId' and no active organization is set on session",
      }),
    );
  }
  const organizationId =
    params.organizationId ?? activeOrgId ?? (!options.resolveTenantId ? tenantId : undefined);
  return Effect.succeed({
    userId: principal.user.id,
    tenantId,
    ...(organizationId !== undefined ? { organizationId } : {}),
  });
};

export interface WardedBetterAuthEffectBridge<S extends WardedSchema<any, any>> {
  readonly schema: S;
  readonly entities: S["entities"];
  readonly client: EffectWardedClient<S>;
  readonly options: WardedBetterAuthOptions;
  readonly organizationHooks: ReturnType<typeof createOrganizationSyncHooks>;
  readonly plugin: ReturnType<typeof wardedBetterAuthPlugin>;
  readonly tenant: EffectWardedClient<S>["tenant"];

  readonly can: {
    <T extends SchemaTypesWithRelations<S>, R extends SchemaRelationName<S, T>>(
      principal: BetterAuthPrincipal | null | undefined,
      target: ObjectRelationTarget<T, R>,
      options?: SessionCallOptions<S, T, R>,
    ): Effect.Effect<CheckResponse, EffectBetterAuthCheckError>;
    <T extends SchemaTypesWithRelations<S>, R extends SchemaRelationName<S, T>>(
      principal: BetterAuthPrincipal | null | undefined,
      params: {
        readonly tenantId?: string;
        readonly object: TypedObjectInput<T>;
        readonly relation: R;
        readonly context?: ContextFor<S, T, R>;
        readonly contextualTuples?: readonly SchemaWriteTuple<S>[];
      },
    ): Effect.Effect<CheckResponse, EffectBetterAuthCheckError>;
  };

  readonly assert: {
    <T extends SchemaTypesWithRelations<S>, R extends SchemaRelationName<S, T>>(
      principal: BetterAuthPrincipal | null | undefined,
      target: ObjectRelationTarget<T, R>,
      options?: SessionCallOptions<S, T, R>,
    ): Effect.Effect<CheckResponse, EffectBetterAuthCheckError>;
    <T extends SchemaTypesWithRelations<S>, R extends SchemaRelationName<S, T>>(
      principal: BetterAuthPrincipal | null | undefined,
      params: {
        readonly tenantId?: string;
        readonly object: TypedObjectInput<T>;
        readonly relation: R;
        readonly context?: ContextFor<S, T, R>;
        readonly contextualTuples?: readonly SchemaWriteTuple<S>[];
      },
    ): Effect.Effect<CheckResponse, EffectBetterAuthCheckError>;
  };

  readonly allowed: WardedBetterAuthEffectBridge<S>["assert"];

  readonly hasPermission: (
    principal: BetterAuthPrincipal | null | undefined,
    params: TypedHasPermissionParams<S>,
  ) => Effect.Effect<HasPermissionResponse, EffectBetterAuthCheckError>;

  readonly assertPermission: (
    principal: BetterAuthPrincipal | null | undefined,
    params: TypedHasPermissionParams<S>,
  ) => Effect.Effect<HasPermissionResponse, EffectBetterAuthCheckError>;

  readonly batchCan: <const TTargets extends Readonly<Record<string, BatchCanEntry<S>>>>(
    principal: BetterAuthPrincipal | null | undefined,
    targets: TTargets,
    options?: SessionBatchCallOptions<S>,
  ) => Effect.Effect<{ readonly [K in keyof TTargets]: boolean }, EffectBetterAuthCheckError>;

  readonly listObjects: {
    <T extends SchemaTypesWithRelations<S>, R extends SchemaRelationName<S, T>>(
      principal: BetterAuthPrincipal | null | undefined,
      target: EntityRelationHandle<T, R>,
      options?: SessionCallOptions<S, T, R>,
    ): Effect.Effect<
      {
        readonly ids: readonly string[];
        readonly objects: readonly ObjectRef<T>[];
        readonly consistencyToken: number;
      },
      EffectBetterAuthCheckError
    >;
    <T extends SchemaTypesWithRelations<S>, R extends SchemaRelationName<S, T>>(
      principal: BetterAuthPrincipal | null | undefined,
      params: {
        readonly tenantId?: string;
        readonly type: T;
        readonly relation: R;
        readonly context?: ContextFor<S, T, R>;
        readonly contextualTuples?: readonly SchemaWriteTuple<S>[];
      },
    ): Effect.Effect<
      {
        readonly ids: readonly string[];
        readonly objects: readonly ObjectRef<T>[];
        readonly consistencyToken: number;
      },
      EffectBetterAuthCheckError
    >;
  };
}

export function fromClient<S extends WardedSchema<any, any>>(
  client: EffectWardedClient<S>,
  options?: Omit<WardedAdapterOptions, "defaultModel">,
): WardedBetterAuthEffectBridge<S> {
  const adapter = createEffectWardedAdapter(client.raw, {
    ...options,
    defaultModel: client.schema,
  });

  const canEffect = (
    principal: BetterAuthPrincipal | null | undefined,
    targetOrParams: any,
    opts?: any,
  ): Effect.Effect<CheckResponse, EffectBetterAuthCheckError> =>
    Effect.gen(function* () {
      const effective = getEffectiveBetterAuthOptions(adapter);
      const cfg = resolveMappingConfig(effective);
      const isTarget = isObjectRelationTarget(targetOrParams);
      const explicitTenantId = isTarget ? opts?.tenantId : targetOrParams.tenantId;
      const object = isTarget
        ? typeof targetOrParams.object === "string"
          ? targetOrParams.object
          : formatObjectRef(targetOrParams.object)
        : formatTypedObject(targetOrParams.object as string | ObjectRef);
      const relation: string = targetOrParams.relation;
      const rawContext = isTarget ? opts?.context : targetOrParams.context;
      const contextualTuples = isTarget ? opts?.contextualTuples : targetOrParams.contextualTuples;

      const scope = yield* resolveEffectScope(effective, principal, {
        ...(explicitTenantId !== undefined ? { tenantId: explicitTenantId } : {}),
      });
      const context = scope.mcpPrincipal
        ? buildMcpContext(
            scope.mcpPrincipal,
            rawContext !== undefined ? { extraContext: rawContext } : undefined,
          )
        : rawContext;

      return yield* client.raw.check({
        tenantId: scope.tenantId,
        user: `${cfg.userType}:${scope.userId}`,
        relation,
        object,
        ...(context !== undefined ? { context } : {}),
        ...(contextualTuples !== undefined
          ? { contextualTuples: contextualTuples as readonly TupleInput[] }
          : {}),
      });
    });

  const assertEffect = (
    principal: BetterAuthPrincipal | null | undefined,
    targetOrParams: any,
    opts?: any,
  ): Effect.Effect<CheckResponse, EffectBetterAuthCheckError> =>
    Effect.gen(function* () {
      const res = yield* canEffect(principal, targetOrParams, opts);
      if (!res.allowed) {
        const effective = getEffectiveBetterAuthOptions(adapter);
        const cfg = resolveMappingConfig(effective);
        const userId = isMcpPrincipal(principal)
          ? principal.userId
          : (principal?.user?.id ?? "anonymous");
        const object = formatTypedObject(targetOrParams.object as string | ObjectRef);
        return yield* Effect.fail(
          new UnauthorizedError({
            user: `${cfg.userType}:${userId}`,
            relation: targetOrParams.relation,
            object,
            message: `Forbidden: lacks '${targetOrParams.relation}' on '${object}'`,
          }),
        );
      }
      return res;
    });

  const runHasPermissionEffect = (
    principal: BetterAuthPrincipal | null | undefined,
    params: TypedHasPermissionParams<S>,
    requireAllowed: boolean,
  ): Effect.Effect<HasPermissionResponse, EffectBetterAuthCheckError> =>
    Effect.gen(function* () {
      const effective = getEffectiveBetterAuthOptions(adapter);
      const cfg = resolveMappingConfig(effective);
      const scope = yield* resolveEffectScope(effective, principal, {
        ...(params.tenantId !== undefined ? { tenantId: params.tenantId } : {}),
        ...(params.organizationId !== undefined ? { organizationId: params.organizationId } : {}),
      });
      const context = scope.mcpPrincipal
        ? buildMcpContext(
            scope.mcpPrincipal,
            params.context !== undefined
              ? { extraContext: params.context as Readonly<Record<string, unknown>> }
              : undefined,
          )
        : (params.context as Readonly<Record<string, unknown>> | undefined);

      const plan = yield* Effect.try({
        try: () =>
          preparePermissionBatch({
            config: effective,
            user: `${cfg.userType}:${scope.userId}`,
            ...(scope.organizationId !== undefined
              ? { organizationId: scope.organizationId }
              : {}),
            params: {
              permissions: params.permissions as Readonly<Record<string, unknown>>,
              ...(params.connector !== undefined ? { connector: params.connector } : {}),
              ...(params.resource !== undefined ? { resource: params.resource } : {}),
              ...(params.resourceId !== undefined ? { resourceId: params.resourceId } : {}),
              ...(context !== undefined ? { context } : {}),
              ...(params.contextualTuples !== undefined
                ? { contextualTuples: params.contextualTuples as readonly TupleInput[] }
                : {}),
            },
          }),
        catch: (err) =>
          err instanceof WardedValidationError
            ? err
            : new WardedValidationError({
                code: 2000,
                message: err instanceof Error ? err.message : String(err),
              }),
      });

      const batchResults = Object.create(null) as Record<string, boolean>;
      let consistencyToken = 0;
      if (plan.checks.length > 0) {
        const batch = yield* client.raw.batchCheck({
          tenantId: scope.tenantId,
          checks: plan.checks,
        });
        consistencyToken = batch.consistencyToken;
        for (const [key, entry] of Object.entries(batch.results)) {
          batchResults[key] = "allowed" in entry ? entry.allowed : false;
        }
      }

      const response = finalizePermissionResponse(plan, batchResults, consistencyToken);
      if (requireAllowed && !response.allowed) {
        const firstDeniedCheck = plan.checks.find((c) => response.results[c.correlationId] !== true);
        const fallbackTarget =
          params.resource !== undefined
            ? formatTypedObject(params.resource as string | ObjectRef)
            : params.resourceId !== undefined && plan.entries.length === 1
              ? `${plan.entries[0]!.resource}:${params.resourceId}`
              : `${cfg.organizationType}:${scope.organizationId ?? scope.tenantId}`;
        return yield* Effect.fail(
          new UnauthorizedError({
            user: `${cfg.userType}:${scope.userId}`,
            relation: firstDeniedCheck?.relation ?? "hasPermission",
            object: firstDeniedCheck ? formatTypedObject(firstDeniedCheck.object) : fallbackTarget,
            message: formatDeniedPermissionsMessage(plan, response.results),
          }),
        );
      }
      return response;
    });

  return {
    schema: client.schema,
    entities: client.schema.entities,
    client,
    options: adapter,
    organizationHooks: createOrganizationSyncHooks(adapter),
    plugin: wardedBetterAuthPlugin(adapter),
    tenant: client.tenant,
    can: canEffect,
    assert: assertEffect,
    allowed: assertEffect,
    hasPermission: (principal, params) => runHasPermissionEffect(principal, params, false),
    assertPermission: (principal, params) => runHasPermissionEffect(principal, params, true),
    batchCan: (principal, targets, opts) =>
      Effect.gen(function* () {
        const effective = getEffectiveBetterAuthOptions(adapter);
        const cfg = resolveMappingConfig(effective);
        const scope = yield* resolveEffectScope(effective, principal, {
          ...(opts?.tenantId !== undefined ? { tenantId: opts.tenantId } : {}),
        });
        const context = scope.mcpPrincipal
          ? buildMcpContext(
              scope.mcpPrincipal,
              opts?.context !== undefined
                ? { extraContext: opts.context as Readonly<Record<string, unknown>> }
                : undefined,
            )
          : opts?.context;
        return yield* client
          .tenant(scope.tenantId)
          .batchCan(`${cfg.userType}:${scope.userId}` as any, targets, {
            ...(context !== undefined ? { context: context as any } : {}),
            ...(opts?.contextualTuples !== undefined
              ? { contextualTuples: opts.contextualTuples }
              : {}),
          });
      }),
    listObjects: (principal: BetterAuthPrincipal | null | undefined, targetOrParams: any, opts?: any) =>
      Effect.gen(function* () {
        const effective = getEffectiveBetterAuthOptions(adapter);
        const cfg = resolveMappingConfig(effective);
        const isHandle = isEntityRelationHandle(targetOrParams);
        const explicitTenantId = isHandle ? opts?.tenantId : targetOrParams.tenantId;
        const type = isHandle ? targetOrParams.typeName : targetOrParams.type;
        const relation: string = targetOrParams.relation;
        const rawContext = isHandle ? opts?.context : targetOrParams.context;
        const contextualTuples = isHandle ? opts?.contextualTuples : targetOrParams.contextualTuples;

        const scope = yield* resolveEffectScope(effective, principal, {
          ...(explicitTenantId !== undefined ? { tenantId: explicitTenantId } : {}),
        });
        const context = scope.mcpPrincipal
          ? buildMcpContext(
              scope.mcpPrincipal,
              rawContext !== undefined ? { extraContext: rawContext } : undefined,
            )
          : rawContext;

        const res = yield* client.raw.listObjects({
          tenantId: scope.tenantId,
          user: `${cfg.userType}:${scope.userId}`,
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
      }),
  };
}

export function forSchema<S extends WardedSchema<any, any>>(
  schema: S,
  options?: Omit<WardedAdapterOptions, "defaultModel">,
): Effect.Effect<WardedBetterAuthEffectBridge<S>, never, Warded> {
  return Effect.map(Warded.forSchema(schema), (client) => fromClient(client, options));
}

export const BetterAuthEffect = {
  fromClient,
  forSchema,
  createAdapter: createEffectWardedAdapter,
  createSync: createEffectWardedSync,
  syncEventInTx: syncBetterAuthEventInTxEffect,
  createSchema: createBetterAuthSchema,
} as const;
