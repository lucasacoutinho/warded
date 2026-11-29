// Pure-Promise Better Auth integration for Warded (`@lucasacoutinho/warded/better-auth`). Zero `effect` imports.
// For browser clients, import `wardedClient` from `@lucasacoutinho/warded/better-auth/client`.
// For native Effect v4 helpers, import from `@lucasacoutinho/warded/better-auth/effect`.

export * as BetterAuth from "./plugin.ts";

export {
  betterAuthEntities,
  betterAuthSchema,
  mapBetterAuthEventToDelta,
  parseRoles,
  resolveMappingConfig,
  type BetterAuthOrgEvent,
  type RoleMappingOptions,
  type TupleMutationDelta,
} from "./mapping.ts";

export {
  MAX_BETTER_AUTH_BATCH_CHECK_SIZE,
  assertSessionPermission,
  checkSessionPermission,
  createOrganizationSyncHooks,
  createWardedAdapter,
  createWardedBetterAuth,
  make,
  syncBetterAuthEvent,
  syncBetterAuthEventInTx,
  wardedBetterAuthPlugin,
  type SessionCallOptions,
  type SessionCheckParams,
  type SessionLike,
  type WardedAdapterOptions,
  type WardedBetterAuthBridge,
  type WardedBetterAuthOptions,
} from "./plugin.ts";
