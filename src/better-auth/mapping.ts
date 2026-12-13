import * as Schema from "../schema.ts";
import type { TupleInput } from "../types.ts";
import {
  DEFAULT_ORGANIZATION_ROLE_ASSIGNEE_RELATION,
  DEFAULT_ORGANIZATION_ROLE_ORG_RELATION,
  DEFAULT_ORGANIZATION_ROLE_TYPE,
  formatOrganizationRoleId,
  normalizeDynamicRoleName,
  permissionRelationName as defaultPermissionRelationName,
  type BetterAuthPermissionsMap,
} from "./rbac.ts";

/**
 * Default OpenFGA 1.1 authorization schema aligned with Better Auth's
 * organization, member, group, and team tables.
 * Extend with `Schema.extend(betterAuthSchema, { ... })` or narrow with `Schema.reduce(...)`.
 *
 * For Better Auth RBAC (`ac`, `roles`, `dynamicAccessControl`), prefer `createBetterAuthSchema({ ac, roles, dynamicRoles })`.
 */
export const betterAuthSchema = Schema.define({
  types: {
    user: {},
    organization: {
      owner: Schema.direct("user"),
      admin: Schema.direct("user").or("owner"),
      member: Schema.direct("user").or("admin"),
    },
    group: {
      organization: Schema.direct("organization"),
      member: Schema.direct("user").or(Schema.from("organization", "admin")),
    },
    team: {
      organization: Schema.direct("organization"),
      member: Schema.direct("user", "group#member").or(Schema.from("organization", "admin")),
    },
  },
});

export const betterAuthEntities = betterAuthSchema.entities;

export interface RoleMappingOptions {
  readonly userType?: string;
  readonly organizationType?: string;
  readonly teamType?: string;
  readonly groupType?: string;
  readonly organizationRoleType?: string;
  readonly teamOrganizationRelation?: string;
  readonly teamMemberRelation?: string;
  readonly groupOrganizationRelation?: string;
  readonly groupMemberRelation?: string;
  readonly organizationRoleOrganizationRelation?: string;
  readonly organizationRoleAssigneeRelation?: string;
  readonly roleMap?: Readonly<Record<string, string>>;
  /** Static organization roles that map directly onto `organization:<id>#<role>`. */
  readonly staticRoles?: readonly string[];
  /** Route roles outside `staticRoles` onto `organization_role:<org>/<role>#assignee`. */
  readonly dynamicRoles?: boolean;
  /** Custom mapping from Better Auth `(resource, action)` to an `organization` permission relation name. */
  readonly permissionRelationName?: (resource: string, action: string) => string;
}

export const resolveMappingConfig = (opts?: RoleMappingOptions) => {
  const staticRoles = opts?.staticRoles ?? ["owner", "admin", "member"];
  return {
    userType: opts?.userType ?? "user",
    organizationType: opts?.organizationType ?? "organization",
    teamType: opts?.teamType ?? "team",
    groupType: opts?.groupType ?? "group",
    organizationRoleType: opts?.organizationRoleType ?? DEFAULT_ORGANIZATION_ROLE_TYPE,
    teamOrganizationRelation: opts?.teamOrganizationRelation ?? "organization",
    teamMemberRelation: opts?.teamMemberRelation ?? "member",
    groupOrganizationRelation: opts?.groupOrganizationRelation ?? "organization",
    groupMemberRelation: opts?.groupMemberRelation ?? "member",
    organizationRoleOrganizationRelation:
      opts?.organizationRoleOrganizationRelation ?? DEFAULT_ORGANIZATION_ROLE_ORG_RELATION,
    organizationRoleAssigneeRelation:
      opts?.organizationRoleAssigneeRelation ?? DEFAULT_ORGANIZATION_ROLE_ASSIGNEE_RELATION,
    roleMap: opts?.roleMap ?? {},
    staticRoles,
    staticRoleSet: new Set(staticRoles),
    dynamicRoles: opts?.dynamicRoles === true,
    permissionRelationName: opts?.permissionRelationName ?? defaultPermissionRelationName,
  };
};

export function parseRoles(
  roleInput: string | readonly string[] | undefined,
  roleMap: Readonly<Record<string, string>> = {},
): string[] {
  if (!roleInput) return [];
  const raw = typeof roleInput === "string" ? roleInput.split(",") : roleInput;
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    const trimmed = item.trim();
    if (!trimmed) continue;
    const mapped = roleMap[trimmed] ?? trimmed;
    if (!seen.has(mapped)) {
      seen.add(mapped);
      out.push(mapped);
    }
  }
  return out;
}

export function parseTeamIds(
  teamIdInput: string | readonly string[] | null | undefined,
): string[] {
  if (!teamIdInput) return [];
  const raw = typeof teamIdInput === "string" ? teamIdInput.split(",") : teamIdInput;
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    const trimmed = item.trim();
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

export interface TupleMutationDelta {
  readonly tenantId: string;
  readonly writes: readonly TupleInput[];
  readonly deletes: readonly TupleInput[];
}

export type BetterAuthOrgEvent =
  | {
      readonly kind: "organizationCreated";
      readonly organizationId: string;
      readonly creatorUserId: string;
      readonly creatorRole: string | readonly string[];
    }
  | {
      readonly kind: "organizationDeleted";
      readonly organizationId: string;
    }
  | {
      readonly kind: "memberCreated";
      readonly organizationId: string;
      readonly userId: string;
      readonly role: string | readonly string[];
      readonly teamIds?: readonly string[];
    }
  | {
      readonly kind: "memberRoleUpdated";
      readonly organizationId: string;
      readonly userId: string;
      readonly previousRole: string | readonly string[];
      readonly nextRole: string | readonly string[];
    }
  | {
      readonly kind: "memberRemoved";
      readonly organizationId: string;
      readonly userId: string;
      readonly role: string | readonly string[];
    }
  | {
      readonly kind: "organizationRoleCreated";
      readonly organizationId: string;
      readonly role: string;
      readonly permissions: BetterAuthPermissionsMap;
    }
  | {
      readonly kind: "organizationRoleUpdated";
      readonly organizationId: string;
      readonly role: string;
      readonly previousRole?: string;
      readonly previousPermissions?: BetterAuthPermissionsMap;
      readonly permissions: BetterAuthPermissionsMap;
    }
  | {
      readonly kind: "organizationRoleDeleted";
      readonly organizationId: string;
      readonly role: string;
    }
  | {
      readonly kind: "teamCreated";
      readonly organizationId: string;
      readonly teamId: string;
    }
  | {
      readonly kind: "teamDeleted";
      readonly organizationId: string;
      readonly teamId: string;
    }
  | {
      readonly kind: "teamMemberAdded";
      readonly organizationId: string;
      readonly teamId: string;
      readonly userId: string;
    }
  | {
      readonly kind: "teamMemberRemoved";
      readonly organizationId: string;
      readonly teamId: string;
      readonly userId: string;
    }
  | {
      readonly kind: "scimGroupCreated";
      readonly organizationId: string;
      readonly groupId: string;
    }
  | {
      readonly kind: "scimGroupDeleted";
      readonly organizationId: string;
      readonly groupId: string;
    }
  | {
      readonly kind: "scimGroupMemberAdded";
      readonly organizationId: string;
      readonly groupId: string;
      readonly userId: string;
    }
  | {
      readonly kind: "scimGroupMemberRemoved";
      readonly organizationId: string;
      readonly groupId: string;
      readonly userId: string;
    };

type ResolvedMappingConfig = ReturnType<typeof resolveMappingConfig>;

const buildRoleAssignmentTuple = (
  cfg: ResolvedMappingConfig,
  organizationId: string,
  orgObj: string,
  user: string,
  roleName: string,
): { readonly key: string; readonly tuple: TupleInput } => {
  if (cfg.dynamicRoles && !cfg.staticRoleSet.has(roleName)) {
    const roleObj = `${cfg.organizationRoleType}:${formatOrganizationRoleId(organizationId, roleName)}`;
    const relation = cfg.organizationRoleAssigneeRelation;
    return {
      key: `${roleObj}\0${relation}\0${user}`,
      tuple: { user, relation, object: roleObj },
    };
  }
  return {
    key: `${orgObj}\0${roleName}\0${user}`,
    tuple: { user, relation: roleName, object: orgObj },
  };
};

const collectRoleAssignmentTuples = (
  cfg: ResolvedMappingConfig,
  organizationId: string,
  orgObj: string,
  user: string,
  roleInput: string | readonly string[] | undefined,
): Map<string, TupleInput> => {
  const out = new Map<string, TupleInput>();
  for (const r of parseRoles(roleInput, cfg.roleMap)) {
    const entry = buildRoleAssignmentTuple(cfg, organizationId, orgObj, user, r);
    if (!out.has(entry.key)) {
      out.set(entry.key, entry.tuple);
    }
  }
  return out;
};

const collectRolePermissionTuples = (
  cfg: ResolvedMappingConfig,
  orgObj: string,
  roleObj: string,
  permissions: BetterAuthPermissionsMap | undefined,
): Map<string, TupleInput> => {
  const out = new Map<string, TupleInput>();
  if (!permissions) return out;
  const roleUserset = `${roleObj}#${cfg.organizationRoleAssigneeRelation}`;
  for (const [resource, actions] of Object.entries(permissions)) {
    if (!Array.isArray(actions)) continue;
    for (const action of actions) {
      if (typeof action !== "string" || !action) continue;
      const relation = cfg.permissionRelationName(resource, action);
      const key = `${orgObj}\0${relation}\0${roleUserset}`;
      if (!out.has(key)) {
        out.set(key, { user: roleUserset, relation, object: orgObj });
      }
    }
  }
  return out;
};

export function mapBetterAuthEventToDelta(
  event: BetterAuthOrgEvent,
  options?: RoleMappingOptions & {
    readonly resolveTenantId?: (organizationId: string) => string;
  },
): TupleMutationDelta {
  const cfg = resolveMappingConfig(options);
  const tenantId = options?.resolveTenantId
    ? options.resolveTenantId(event.organizationId)
    : event.organizationId;

  const orgObj = `${cfg.organizationType}:${event.organizationId}`;

  switch (event.kind) {
    case "organizationCreated": {
      const user = `${cfg.userType}:${event.creatorUserId}`;
      const writes = Array.from(
        collectRoleAssignmentTuples(cfg, event.organizationId, orgObj, user, event.creatorRole).values(),
      );
      return { tenantId, writes, deletes: [] };
    }
    case "organizationDeleted":
      return { tenantId, writes: [], deletes: [] };
    case "memberCreated": {
      const user = `${cfg.userType}:${event.userId}`;
      const writes = Array.from(
        collectRoleAssignmentTuples(cfg, event.organizationId, orgObj, user, event.role).values(),
      );
      for (const teamId of parseTeamIds(event.teamIds)) {
        writes.push({
          user,
          relation: cfg.teamMemberRelation,
          object: `${cfg.teamType}:${teamId}`,
        });
      }
      return { tenantId, writes, deletes: [] };
    }
    case "memberRoleUpdated": {
      const user = `${cfg.userType}:${event.userId}`;
      const prev = collectRoleAssignmentTuples(
        cfg,
        event.organizationId,
        orgObj,
        user,
        event.previousRole,
      );
      const next = collectRoleAssignmentTuples(
        cfg,
        event.organizationId,
        orgObj,
        user,
        event.nextRole,
      );
      const writes: TupleInput[] = [];
      const deletes: TupleInput[] = [];
      for (const [k, tuple] of next) {
        if (!prev.has(k)) writes.push(tuple);
      }
      for (const [k, tuple] of prev) {
        if (!next.has(k)) deletes.push(tuple);
      }
      return { tenantId, writes, deletes };
    }
    case "memberRemoved": {
      const user = `${cfg.userType}:${event.userId}`;
      const deletes = Array.from(
        collectRoleAssignmentTuples(cfg, event.organizationId, orgObj, user, event.role).values(),
      );
      return { tenantId, writes: [], deletes };
    }
    case "organizationRoleCreated": {
      const roleObj = `${cfg.organizationRoleType}:${formatOrganizationRoleId(event.organizationId, event.role)}`;
      const permTuples = collectRolePermissionTuples(cfg, orgObj, roleObj, event.permissions);
      return {
        tenantId,
        writes: [
          {
            user: orgObj,
            relation: cfg.organizationRoleOrganizationRelation,
            object: roleObj,
          },
          ...permTuples.values(),
        ],
        deletes: [],
      };
    }
    case "organizationRoleUpdated": {
      const roleObj = `${cfg.organizationRoleType}:${formatOrganizationRoleId(event.organizationId, event.role)}`;
      const isRename =
        event.previousRole !== undefined &&
        normalizeDynamicRoleName(event.previousRole) !== normalizeDynamicRoleName(event.role);
      const nextPerms = collectRolePermissionTuples(cfg, orgObj, roleObj, event.permissions);
      if (isRename) {
        const oldRoleObj = `${cfg.organizationRoleType}:${formatOrganizationRoleId(event.organizationId, event.previousRole!)}`;
        const prevPerms = collectRolePermissionTuples(
          cfg,
          orgObj,
          oldRoleObj,
          event.previousPermissions,
        );
        return {
          tenantId,
          writes: [
            {
              user: orgObj,
              relation: cfg.organizationRoleOrganizationRelation,
              object: roleObj,
            },
            ...nextPerms.values(),
          ],
          deletes: [
            {
              user: orgObj,
              relation: cfg.organizationRoleOrganizationRelation,
              object: oldRoleObj,
            },
            ...prevPerms.values(),
          ],
        };
      }
      if (event.previousPermissions === undefined) {
        return {
          tenantId,
          writes: [
            {
              user: orgObj,
              relation: cfg.organizationRoleOrganizationRelation,
              object: roleObj,
            },
            ...nextPerms.values(),
          ],
          deletes: [],
        };
      }
      const prevPerms = collectRolePermissionTuples(
        cfg,
        orgObj,
        roleObj,
        event.previousPermissions,
      );
      const writes: TupleInput[] = [];
      const deletes: TupleInput[] = [];
      for (const [k, tuple] of nextPerms) {
        if (!prevPerms.has(k)) writes.push(tuple);
      }
      for (const [k, tuple] of prevPerms) {
        if (!nextPerms.has(k)) deletes.push(tuple);
      }
      return { tenantId, writes, deletes };
    }
    case "organizationRoleDeleted": {
      const roleObj = `${cfg.organizationRoleType}:${formatOrganizationRoleId(event.organizationId, event.role)}`;
      return {
        tenantId,
        writes: [],
        deletes: [
          {
            user: orgObj,
            relation: cfg.organizationRoleOrganizationRelation,
            object: roleObj,
          },
        ],
      };
    }
    case "teamCreated":
      return {
        tenantId,
        writes: [
          {
            user: orgObj,
            relation: cfg.teamOrganizationRelation,
            object: `${cfg.teamType}:${event.teamId}`,
          },
        ],
        deletes: [],
      };
    case "teamDeleted":
      return {
        tenantId,
        writes: [],
        deletes: [
          {
            user: orgObj,
            relation: cfg.teamOrganizationRelation,
            object: `${cfg.teamType}:${event.teamId}`,
          },
        ],
      };
    case "teamMemberAdded":
      return {
        tenantId,
        writes: [
          {
            user: `${cfg.userType}:${event.userId}`,
            relation: cfg.teamMemberRelation,
            object: `${cfg.teamType}:${event.teamId}`,
          },
        ],
        deletes: [],
      };
    case "teamMemberRemoved":
      return {
        tenantId,
        writes: [],
        deletes: [
          {
            user: `${cfg.userType}:${event.userId}`,
            relation: cfg.teamMemberRelation,
            object: `${cfg.teamType}:${event.teamId}`,
          },
        ],
      };
    case "scimGroupCreated":
      return {
        tenantId,
        writes: [
          {
            user: orgObj,
            relation: cfg.groupOrganizationRelation,
            object: `${cfg.groupType}:${event.groupId}`,
          },
        ],
        deletes: [],
      };
    case "scimGroupDeleted":
      return {
        tenantId,
        writes: [],
        deletes: [
          {
            user: orgObj,
            relation: cfg.groupOrganizationRelation,
            object: `${cfg.groupType}:${event.groupId}`,
          },
        ],
      };
    case "scimGroupMemberAdded":
      return {
        tenantId,
        writes: [
          {
            user: `${cfg.userType}:${event.userId}`,
            relation: cfg.groupMemberRelation,
            object: `${cfg.groupType}:${event.groupId}`,
          },
        ],
        deletes: [],
      };
    case "scimGroupMemberRemoved":
      return {
        tenantId,
        writes: [],
        deletes: [
          {
            user: `${cfg.userType}:${event.userId}`,
            relation: cfg.groupMemberRelation,
            object: `${cfg.groupType}:${event.groupId}`,
          },
        ],
      };
  }
}
