// Browser-safe Better Auth RBAC schema compiler and permission helpers.
// Zero Node.js, Effect, or better-auth runtime imports.

import { ModelValidationError } from "../errors.ts";
import * as Schema from "../schema.ts";
import {
  attachSchemaMeta,
  getSchemaMeta,
  type DirectRestrictionSpec,
  type RelationBuilder,
  type SchemaMetaOf,
  type WardedSchema,
} from "../schema.ts";
import { isValidRefSegment, type AuthModel } from "../types.ts";

export type BetterAuthStatements = Readonly<Record<string, readonly string[]>>;

export interface BetterAuthAccessControl<
  TStatements extends BetterAuthStatements = BetterAuthStatements,
> {
  readonly statements: TStatements;
}

export interface BetterAuthRole<
  TStatements extends BetterAuthStatements = BetterAuthStatements,
> {
  readonly statements: TStatements;
}

export type BetterAuthRolesMap = Readonly<Record<string, BetterAuthRole<any>>>;

export type BetterAuthPermissionsMap = Readonly<Record<string, readonly string[]>>;

export type BetterAuthPermissionConnector = "AND" | "OR";

export type BetterAuthPermissionActionEntry<TActions extends string = string> =
  | readonly TActions[]
  | {
      readonly actions: readonly TActions[];
      readonly connector?: BetterAuthPermissionConnector;
    };

export type BetterAuthPermissionRequest<
  TStatements extends BetterAuthStatements = BetterAuthStatements,
> = {
  readonly [K in keyof TStatements]?: BetterAuthPermissionActionEntry<
    TStatements[K] extends readonly (infer A extends string)[] ? A : string
  >;
};

export interface BetterAuthPermissionCheckEntry {
  readonly resource: string;
  readonly actions: readonly string[];
  readonly connector: BetterAuthPermissionConnector;
}

/**
 * Default statements matching Better Auth's organization plugin (`defaultStatements`).
 */
export const betterAuthDefaultStatements = {
  organization: ["update", "delete"],
  member: ["create", "update", "delete"],
  invitation: ["create", "cancel"],
  team: ["create", "update", "delete"],
  ac: ["create", "read", "update", "delete"],
} as const;

/**
 * Default roles matching Better Auth's organization plugin (`defaultRoles`).
 */
export const betterAuthDefaultRoles = {
  owner: {
    statements: {
      organization: ["update", "delete"],
      member: ["create", "update", "delete"],
      invitation: ["create", "cancel"],
      team: ["create", "update", "delete"],
      ac: ["create", "read", "update", "delete"],
    },
  },
  admin: {
    statements: {
      organization: ["update"],
      member: ["create", "update", "delete"],
      invitation: ["create", "cancel"],
      team: ["create", "update", "delete"],
      ac: ["create", "read", "update", "delete"],
    },
  },
  member: {
    statements: {
      organization: [],
      member: [],
      invitation: [],
      team: [],
      ac: ["read"],
    },
  },
} as const;

export const DEFAULT_ORGANIZATION_ROLE_TYPE = "organization_role";
export const DEFAULT_ORGANIZATION_ROLE_ORG_RELATION = "organization";
export const DEFAULT_ORGANIZATION_ROLE_ASSIGNEE_RELATION = "assignee";

/**
 * Canonical organization-level Warded relation name for a Better Auth `(resource, action)` statement.
 */
export function permissionRelationName<
  const TResource extends string,
  const TAction extends string,
>(resource: TResource, action: TAction): `${TResource}_${TAction}` {
  return `${resource}_${action}`;
}

/**
 * Normalizes a Better Auth dynamic role name (Better Auth stores dynamic role names lowercased).
 */
export function normalizeDynamicRoleName(role: string): string {
  return role.trim().toLowerCase();
}

/**
 * Encodes an `(organizationId, roleName)` pair into a Warded-safe, injective `organization_role`
 * object ID (`encodeURIComponent(orgId) + "/" + encodeURIComponent(roleName.toLowerCase())`).
 */
export function formatOrganizationRoleId(organizationId: string, roleName: string): string {
  const normalizedRole = normalizeDynamicRoleName(roleName);
  if (!organizationId || !normalizedRole) {
    throw new ModelValidationError({
      issues: ["organizationId and roleName must be non-empty strings"],
      message: "organizationId and roleName must be non-empty strings",
    });
  }
  return `${encodeURIComponent(organizationId)}/${encodeURIComponent(normalizedRole)}`;
}

export interface BetterAuthRbacSchemaMeta<
  TStatements extends BetterAuthStatements = BetterAuthStatements,
  TRoles extends BetterAuthRolesMap = BetterAuthRolesMap,
  TDynamicRoles extends boolean = boolean,
> {
  readonly kind: "warded_better_auth_rbac";
  readonly statements: TStatements;
  readonly staticRoles: readonly (keyof TRoles & string)[];
  readonly dynamicRoles: TDynamicRoles;
  readonly organizationType: string;
  readonly organizationRoleType: string;
  readonly organizationRoleOrganizationRelation: string;
  readonly organizationRoleAssigneeRelation: string;
  readonly teamType: string;
  readonly groupType: string;
}

export type SchemaBetterAuthStatements<S extends WardedSchema<any, any>> =
  SchemaMetaOf<S> extends BetterAuthRbacSchemaMeta<infer TStatements, any, any>
    ? TStatements
    : BetterAuthStatements;

export type SchemaBetterAuthRoles<S extends WardedSchema<any, any>> =
  SchemaMetaOf<S> extends BetterAuthRbacSchemaMeta<any, infer TRoles, any>
    ? keyof TRoles & string
    : string;

export function getBetterAuthRbacMeta(
  schema: WardedSchema<any, any> | undefined,
): BetterAuthRbacSchemaMeta | undefined {
  if (!schema) return undefined;
  const meta = getSchemaMeta(schema);
  if (
    typeof meta === "object" &&
    meta !== null &&
    (meta as { kind?: unknown }).kind === "warded_better_auth_rbac"
  ) {
    return meta as BetterAuthRbacSchemaMeta;
  }
  return undefined;
}

type PermissionKeys<TStatements extends BetterAuthStatements> = {
  [Res in keyof TStatements & string]: TStatements[Res] extends readonly (infer Act extends string)[]
    ? `${Res}_${Act}`
    : never;
}[keyof TStatements & string];

type RoleDirectTarget<TTeams extends boolean, TGroups extends boolean> =
  | "user"
  | (TTeams extends false ? never : "team#member")
  | (TGroups extends false ? never : "group#member");

type RoleDirectRestrictions<TTeams extends boolean, TGroups extends boolean> =
  | DirectRestrictionSpec<"user", undefined>
  | (TTeams extends false ? never : DirectRestrictionSpec<"team#member", undefined>)
  | (TGroups extends false ? never : DirectRestrictionSpec<"group#member", undefined>);

type ActiveBetterAuthEntityNames<
  TDynamicRoles extends boolean,
  TTeams extends boolean,
  TGroups extends boolean,
> =
  | "user"
  | "organization"
  | (TGroups extends false ? never : "group")
  | (TTeams extends false ? never : "team")
  | (TDynamicRoles extends true ? "organization_role" : never);

type BetterAuthEntityTable<
  TStatements extends BetterAuthStatements,
  TRoles extends BetterAuthRolesMap,
  TDynamicRoles extends boolean,
  TTeams extends boolean,
  TGroups extends boolean,
> = {
  readonly user: Record<never, RelationBuilder<any, any, any, any, any, any>>;
  readonly organization: {
    readonly [K in (keyof TRoles & string) | PermissionKeys<TStatements>]: K extends keyof TRoles
      ? RelationBuilder<
          RoleDirectTarget<TTeams, TGroups>,
          never,
          never,
          RoleDirectRestrictions<TTeams, TGroups>,
          never,
          never
        >
      : TDynamicRoles extends true
        ? RelationBuilder<
            "organization_role#assignee",
            keyof TRoles & string,
            never,
            DirectRestrictionSpec<"organization_role#assignee", undefined>,
            never,
            never
          >
        : RelationBuilder<never, keyof TRoles & string, never, never, never, never>;
  };
  readonly group: {
    readonly organization: RelationBuilder<
      "organization",
      never,
      never,
      DirectRestrictionSpec<"organization", undefined>,
      never,
      never
    >;
    readonly member: RelationBuilder<
      "user",
      never,
      never,
      DirectRestrictionSpec<"user", undefined>,
      never,
      never
    >;
  };
  readonly team: {
    readonly organization: RelationBuilder<
      "organization",
      never,
      never,
      DirectRestrictionSpec<"organization", undefined>,
      never,
      never
    >;
    readonly member: RelationBuilder<
      TGroups extends false ? "user" : "user" | "group#member",
      never,
      never,
      TGroups extends false
        ? DirectRestrictionSpec<"user", undefined>
        : DirectRestrictionSpec<"user", undefined> | DirectRestrictionSpec<"group#member", undefined>,
      never,
      never
    >;
  };
  readonly organization_role: {
    readonly organization: RelationBuilder<
      "organization",
      never,
      never,
      DirectRestrictionSpec<"organization", undefined>,
      never,
      never
    >;
    readonly assignee: RelationBuilder<
      RoleDirectTarget<TTeams, TGroups>,
      never,
      never,
      RoleDirectRestrictions<TTeams, TGroups>,
      never,
      never
    >;
  };
};

export type BetterAuthSchemaDef<
  TStatements extends BetterAuthStatements,
  TRoles extends BetterAuthRolesMap,
  TDynamicRoles extends boolean,
  TTeams extends boolean,
  TGroups extends boolean,
> = {
  readonly [K in ActiveBetterAuthEntityNames<TDynamicRoles, TTeams, TGroups>]: BetterAuthEntityTable<
    TStatements,
    TRoles,
    TDynamicRoles,
    TTeams,
    TGroups
  >[K];
};

export interface CreateBetterAuthSchemaOptions<
  TStatements extends BetterAuthStatements = typeof betterAuthDefaultStatements,
  TRoles extends BetterAuthRolesMap = typeof betterAuthDefaultRoles,
  TDynamicRoles extends boolean = false,
  TTeams extends boolean = true,
  TGroups extends boolean = true,
> {
  /** Better Auth access control instance (`createAccessControl(statements)`). Defaults to Better Auth's built-in `defaultStatements`. */
  readonly ac?: BetterAuthAccessControl<TStatements>;
  /** Better Auth static roles map (`{ owner, admin, member, ... }`). Defaults to Better Auth's built-in `defaultRoles`. */
  readonly roles?: TRoles;
  /** Enable first-class `organization_role` entity for Better Auth `dynamicAccessControl`. Defaults to `false`. */
  readonly dynamicRoles?: TDynamicRoles;
  /** Include the `team` entity and allow `team#member` on org roles and dynamic roles. Defaults to `true`. */
  readonly teams?: TTeams;
  /** Include the `group` entity and allow `group#member` on teams, org roles, and dynamic roles. Defaults to `true`. */
  readonly groups?: TGroups;
}

const isValidRelationIdent = (name: string): boolean =>
  isValidRefSegment(name) && !/[\s*]/.test(name);

/**
 * Compile Better Auth's `ac` statements, static `roles`, and optional `dynamicAccessControl`
 * (`organization_role`) directly into a strictly typed, cycle-free Warded OpenFGA 1.1 schema.
 *
 * Extend the returned schema with domain entities via `Schema.extend(...)`: RBAC metadata
 * (`statements`, `staticRoles`, `dynamicRoles`) is preserved at both type level and runtime.
 */
export function createBetterAuthSchema<
  const TStatements extends BetterAuthStatements = typeof betterAuthDefaultStatements,
  const TRoles extends BetterAuthRolesMap = typeof betterAuthDefaultRoles,
  const TDynamicRoles extends boolean = false,
  const TTeams extends boolean = true,
  const TGroups extends boolean = true,
>(
  options?: CreateBetterAuthSchemaOptions<TStatements, TRoles, TDynamicRoles, TTeams, TGroups>,
): WardedSchema<
  BetterAuthSchemaDef<TStatements, TRoles, TDynamicRoles, TTeams, TGroups>,
  {},
  BetterAuthRbacSchemaMeta<TStatements, TRoles, TDynamicRoles>
> {
  const statements: BetterAuthStatements =
    options?.ac?.statements ?? betterAuthDefaultStatements;
  const roles: BetterAuthRolesMap = options?.roles ?? betterAuthDefaultRoles;
  const dynamicRoles = (options?.dynamicRoles ?? false) as TDynamicRoles;
  const includeTeams = options?.teams !== false;
  const includeGroups = options?.groups !== false;

  const roleTargets: [string, ...string[]] = ["user"];
  if (includeTeams) roleTargets.push("team#member");
  if (includeGroups) roleTargets.push("group#member");

  const orgRelations: Record<string, RelationBuilder<any, any, any, any, any, any>> = {};
  const roleEntries = Object.entries(roles);
  const staticRoleNames: string[] = [];

  for (const [roleName] of roleEntries) {
    if (!isValidRelationIdent(roleName)) {
      throw new ModelValidationError({
        issues: [`Invalid Better Auth role name '${roleName}' for Warded relation`],
        message: `Invalid Better Auth role name '${roleName}' for Warded relation`,
      });
    }
    staticRoleNames.push(roleName);
    orgRelations[roleName] = Schema.direct(...roleTargets);
  }

  const normalizedStatements: Record<string, readonly string[]> = {};
  const permissionOwners = new Map<string, string>();

  for (const [resource, rawActions] of Object.entries(statements)) {
    const actions: string[] = [];
    const seenActions = new Set<string>();
    for (const action of rawActions) {
      if (seenActions.has(action)) continue;
      seenActions.add(action);
      actions.push(action);

      const relName = permissionRelationName(resource, action);
      if (!isValidRelationIdent(relName)) {
        throw new ModelValidationError({
          issues: [
            `Invalid Better Auth permission relation '${relName}' derived from '${resource}:${action}'`,
          ],
          message: `Invalid Better Auth permission relation '${relName}' derived from '${resource}:${action}'`,
        });
      }
      if (Object.hasOwn(orgRelations, relName)) {
        const previousSource = permissionOwners.get(relName);
        const detail = previousSource
          ? `Permission '${resource}:${action}' collides with permission '${previousSource}' on relation '${relName}'`
          : `Permission '${resource}:${action}' collides with static role '${relName}' on type 'organization'`;
        throw new ModelValidationError({ issues: [detail], message: detail });
      }
      permissionOwners.set(relName, `${resource}:${action}`);

      const grantingRoles: string[] = [];
      for (const [roleName, roleDef] of roleEntries) {
        const allowedForResource = roleDef?.statements?.[resource];
        if (Array.isArray(allowedForResource) && allowedForResource.includes(action)) {
          grantingRoles.push(roleName);
        }
      }

      if (dynamicRoles) {
        let builder: RelationBuilder<any, any, any, any, any, any> = Schema.direct(
          `${DEFAULT_ORGANIZATION_ROLE_TYPE}#${DEFAULT_ORGANIZATION_ROLE_ASSIGNEE_RELATION}`,
        );
        for (const r of grantingRoles) {
          builder = builder.or(r);
        }
        orgRelations[relName] = builder;
      } else if (grantingRoles.length > 0) {
        let builder: RelationBuilder<any, any, any, any, any, any> = Schema.computed(
          grantingRoles[0]!,
        );
        for (let i = 1; i < grantingRoles.length; i++) {
          builder = builder.or(grantingRoles[i]!);
        }
        orgRelations[relName] = builder;
      } else {
        // Valid OpenFGA placeholder so `Schema.from("organization", relName)` works even before any static role grants it.
        orgRelations[relName] = Schema.direct("user");
      }
    }
    normalizedStatements[resource] = Object.freeze(actions);
  }

  const types: Record<string, Record<string, RelationBuilder<any, any, any, any, any, any>>> = {
    user: {},
    organization: orgRelations,
  };

  if (includeGroups) {
    types.group = {
      organization: Schema.direct("organization"),
      member: Schema.direct("user"),
    };
  }

  if (includeTeams) {
    types.team = {
      organization: Schema.direct("organization"),
      member: includeGroups
        ? Schema.direct("user", "group#member")
        : Schema.direct("user"),
    };
  }

  if (dynamicRoles) {
    types[DEFAULT_ORGANIZATION_ROLE_TYPE] = {
      [DEFAULT_ORGANIZATION_ROLE_ORG_RELATION]: Schema.direct("organization"),
      [DEFAULT_ORGANIZATION_ROLE_ASSIGNEE_RELATION]: Schema.direct(...roleTargets),
    };
  }

  const baseSchema = Schema.define({ types } as any);

  const meta: BetterAuthRbacSchemaMeta<TStatements, TRoles, TDynamicRoles> = Object.freeze({
    kind: "warded_better_auth_rbac" as const,
    statements: Object.freeze(normalizedStatements) as unknown as TStatements,
    staticRoles: Object.freeze(staticRoleNames) as readonly (keyof TRoles & string)[],
    dynamicRoles,
    organizationType: "organization",
    organizationRoleType: DEFAULT_ORGANIZATION_ROLE_TYPE,
    organizationRoleOrganizationRelation: DEFAULT_ORGANIZATION_ROLE_ORG_RELATION,
    organizationRoleAssigneeRelation: DEFAULT_ORGANIZATION_ROLE_ASSIGNEE_RELATION,
    teamType: "team",
    groupType: "group",
  });

  return attachSchemaMeta(baseSchema, meta) as unknown as WardedSchema<
    BetterAuthSchemaDef<TStatements, TRoles, TDynamicRoles, TTeams, TGroups>,
    {},
    BetterAuthRbacSchemaMeta<TStatements, TRoles, TDynamicRoles>
  >;
}

/**
 * Parse a Better Auth permission request (`{ project: ["read", "update"] }` or
 * `{ project: { actions: ["read", "update"], connector: "OR" } }`) into normalized entries.
 */
export function normalizePermissionRequest(
  raw: Readonly<Record<string, unknown>>,
): BetterAuthPermissionCheckEntry[] | undefined {
  const entries: BetterAuthPermissionCheckEntry[] = [];
  for (const [resource, spec] of Object.entries(raw)) {
    if (spec === undefined) continue;
    if (Array.isArray(spec)) {
      const actions: string[] = [];
      for (const a of spec) {
        if (typeof a !== "string") return undefined;
        actions.push(a);
      }
      entries.push({ resource, actions, connector: "AND" });
      continue;
    }
    if (typeof spec === "object" && spec !== null) {
      const rec = spec as { readonly actions?: unknown; readonly connector?: unknown };
      if (!Array.isArray(rec.actions)) return undefined;
      const actions: string[] = [];
      for (const a of rec.actions) {
        if (typeof a !== "string") return undefined;
        actions.push(a);
      }
      if (rec.connector !== undefined && rec.connector !== "AND" && rec.connector !== "OR") {
        return undefined;
      }
      entries.push({
        resource,
        actions,
        connector: rec.connector === "OR" ? "OR" : "AND",
      });
      continue;
    }
    return undefined;
  }
  return entries;
}

/**
 * Evaluate Better Auth AND/OR permission aggregation semantics over a map of `"resource:action" -> boolean`.
 * Mirrors `better-auth/plugins/access` (`empty` or `actions: []` always fails closed as `false`).
 */
export function evaluatePermissionEntries(
  entries: readonly BetterAuthPermissionCheckEntry[],
  results: Readonly<Record<string, boolean>>,
  connector: BetterAuthPermissionConnector = "AND",
): boolean {
  if (entries.length === 0) return false;
  let hasAuthorizedResource = false;
  for (const entry of entries) {
    const resourceAuthorized =
      entry.actions.length === 0
        ? false
        : entry.connector === "OR"
          ? entry.actions.some((action) => results[`${entry.resource}:${action}`] === true)
          : entry.actions.every((action) => results[`${entry.resource}:${action}`] === true);
    if (resourceAuthorized) hasAuthorizedResource = true;
    if (resourceAuthorized && connector === "OR") return true;
    if (!resourceAuthorized && connector === "AND") return false;
  }
  return hasAuthorizedResource;
}

/**
 * Resolve the Warded relation name on a domain entity type for a Better Auth `(resource, action)` check.
 * Checks custom resolver first, then `can_<action>`, `<action>`, `<resource>_<action>` against the model.
 */
export function resolveResourcePermissionRelation(
  model: AuthModel | undefined,
  objectType: string,
  resource: string,
  action: string,
  customResolver?: (resource: string, action: string, objectType: string) => string | undefined,
): string | undefined {
  if (customResolver) {
    return customResolver(resource, action, objectType);
  }
  const canRel = `can_${action}`;
  const scopedRel = permissionRelationName(resource, action);
  if (!model) {
    return canRel;
  }
  const typeDef = model.types.find((t) => t.name === objectType);
  if (!typeDef) return undefined;
  const relNames = new Set(typeDef.relations.map((r) => r.name));
  if (relNames.has(canRel)) return canRel;
  if (relNames.has(action)) return action;
  if (relNames.has(scopedRel)) return scopedRel;
  return undefined;
}

/**
 * Check whether a relation exists on a given type in an `AuthModel`.
 */
export function modelHasRelation(
  model: AuthModel | undefined,
  typeName: string,
  relation: string,
): boolean {
  if (!model) return true;
  const typeDef = model.types.find((t) => t.name === typeName);
  if (!typeDef) return false;
  return typeDef.relations.some((r) => r.name === relation);
}
