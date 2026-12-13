// Pure-Promise Better Auth integration for Warded (`@lucasacoutinho/warded/better-auth`). Zero `effect` imports.
// For browser clients, import `wardedClient` from `@lucasacoutinho/warded/better-auth/client`.
// For native Effect v4 helpers, import from `@lucasacoutinho/warded/better-auth/effect`.

export * as BetterAuth from "./plugin.ts";

export {
  betterAuthEntities,
  betterAuthSchema,
  mapBetterAuthEventToDelta,
  parseRoles,
  parseTeamIds,
  resolveMappingConfig,
  type BetterAuthOrgEvent,
  type RoleMappingOptions,
  type TupleMutationDelta,
} from "./mapping.ts";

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

export {
  betterAuthMcpEntities,
  betterAuthMcpSchema,
  mcpConditions,
} from "../mcp/schema.ts";

export {
  MAX_BETTER_AUTH_BATCH_CHECK_SIZE,
  assertSessionHasPermission,
  assertSessionPermission,
  checkSessionPermission,
  createOrganizationSyncHooks,
  createWardedAdapter,
  createWardedBetterAuth,
  hasSessionPermission,
  isMcpPrincipal,
  make,
  principalFromAuthInfo,
  principalFromClaims,
  syncBetterAuthEvent,
  syncBetterAuthEventInTx,
  toMcpAuthInfo,
  wardedBetterAuthPlugin,
  type BetterAuthPrincipal,
  type HasPermissionResponse,
  type McpAccessTokenClaims,
  type McpAuthInfoLike,
  type McpPrincipal,
  type ResolveMcpPrincipalOptions,
  type SessionBatchCallOptions,
  type SessionCallOptions,
  type SessionCheckParams,
  type SessionHasPermissionParams,
  type SessionLike,
  type TypedHasPermissionParams,
  type WardedAdapterOptions,
  type WardedBetterAuthBridge,
  type WardedBetterAuthOptions,
  type WardedRbacOptions,
} from "./plugin.ts";
