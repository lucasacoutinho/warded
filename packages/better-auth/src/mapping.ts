import { defineModel, entity, r, type TupleInput } from "warded";

const user = entity("user");

const organization = entity("organization", {
  owner: r.direct(user),
  admin: r.direct(user).or("owner"),
  member: r.direct(user).or("admin"),
});

const group = entity("group", {
  organization: r.direct(organization),
  member: r.direct(user).or(organization.admin.from("organization")),
});

const team = entity("team", {
  organization: r.direct(organization),
  member: r.direct(user, group.member).or(organization.admin.from("organization")),
});

/**
 * First-class callable entity handles (`user`, `organization`, `group`, `team`) matching
 * Better Auth's organization plugin tables. Use them directly in `entity()`, `extendModel()`,
 * `.grant()`, `authz.can()`, `authz.allowed()`, and `authz.listObjects()`.
 */
export const betterAuthEntities = {
  user,
  organization,
  group,
  team,
} as const;

/**
 * Default OpenFGA 1.1 authorization model aligned with Better Auth's
 * organization, member, group, and team tables.
 * Extend with `extendModel(BETTER_AUTH_DEFAULT_MODEL, { ... })` or narrow with `reduceModel(...)`.
 */
export const BETTER_AUTH_DEFAULT_MODEL = defineModel(betterAuthEntities);

export interface RoleMappingOptions {
  readonly userType?: string;
  readonly organizationType?: string;
  readonly teamType?: string;
  readonly groupType?: string;
  readonly teamOrganizationRelation?: string;
  readonly teamMemberRelation?: string;
  readonly groupOrganizationRelation?: string;
  readonly groupMemberRelation?: string;
  /** Optional map from Better Auth role string to Warded relation name. */
  readonly roleMap?: Readonly<Record<string, string>>;
}

export const resolveMappingConfig = (opts?: RoleMappingOptions) => ({
  userType: opts?.userType ?? "user",
  organizationType: opts?.organizationType ?? "organization",
  teamType: opts?.teamType ?? "team",
  groupType: opts?.groupType ?? "group",
  teamOrganizationRelation: opts?.teamOrganizationRelation ?? "organization",
  teamMemberRelation: opts?.teamMemberRelation ?? "member",
  groupOrganizationRelation: opts?.groupOrganizationRelation ?? "organization",
  groupMemberRelation: opts?.groupMemberRelation ?? "member",
  roleMap: opts?.roleMap ?? {},
});

/**
 * Split Better Auth's comma-separated role string (e.g. `"admin,member"`)
 * into deduplicated Warded relation names.
 */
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

/**
 * Pure translation from Better Auth organization/member/team lifecycle events
 * into atomic Warded tuple write/delete deltas.
 */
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
      const roles = parseRoles(event.creatorRole, cfg.roleMap);
      return {
        tenantId,
        writes: roles.map((relation) => ({ user, relation, object: orgObj })),
        deletes: [],
      };
    }

    case "organizationDeleted":
      return { tenantId, writes: [], deletes: [] };

    case "memberCreated": {
      const user = `${cfg.userType}:${event.userId}`;
      const roles = parseRoles(event.role, cfg.roleMap);
      return {
        tenantId,
        writes: roles.map((relation) => ({ user, relation, object: orgObj })),
        deletes: [],
      };
    }

    case "memberRoleUpdated": {
      const user = `${cfg.userType}:${event.userId}`;
      const prev = new Set(parseRoles(event.previousRole, cfg.roleMap));
      const next = new Set(parseRoles(event.nextRole, cfg.roleMap));
      const writes: TupleInput[] = [];
      const deletes: TupleInput[] = [];
      for (const r of next) {
        if (!prev.has(r)) writes.push({ user, relation: r, object: orgObj });
      }
      for (const r of prev) {
        if (!next.has(r)) deletes.push({ user, relation: r, object: orgObj });
      }
      return { tenantId, writes, deletes };
    }

    case "memberRemoved": {
      const user = `${cfg.userType}:${event.userId}`;
      const roles = parseRoles(event.role, cfg.roleMap);
      return {
        tenantId,
        writes: [],
        deletes: roles.map((relation) => ({ user, relation, object: orgObj })),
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
