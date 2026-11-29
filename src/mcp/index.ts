// Pure Web-standard MCP authorization & modeling server for Warded (`@lucasacoutinho/warded/mcp`).
// Zero Node.js or Effect imports. For native Effect v4 helpers, import from `@lucasacoutinho/warded/mcp/effect`.

import * as authz from "./authz.ts";
import * as schema from "./schema.ts";
import * as server from "./server.ts";

export const Mcp = {
  ...authz,
  ...schema,
  ...server,
} as const;

export { McpInsufficientScopeError } from "../errors.ts";

export {
  betterAuthMcpEntities,
  betterAuthMcpSchema,
  mcpConditions,
  mcpEntities,
  mcpSchema,
} from "./schema.ts";

export {
  buildMcpContext,
  createMcpAuthorizer,
  createMcpTokenCache,
  extractAuthToken,
  isMcpPrincipal,
  make,
  parseScopes,
  principalFromAuthInfo,
  principalFromClaims,
  toMcpAuthInfo,
  toScopeChallenge,
  type AnySchemaTarget,
  type McpAccessTokenClaims,
  type McpAuthInfoLike,
  type McpAuthorizerOptions,
  type McpBatchCallOptions,
  type McpCheckCallOptions,
  type McpListCallOptions,
  type McpPrincipal,
  type McpResourceGuardPolicy,
  type McpScopeChallenge,
  type McpSessionAuthz,
  type McpTokenCache,
  type McpTokenCacheOptions,
  type McpToolGuardPolicy,
  type McpToolPolicy,
  type ResolveMcpPrincipalOptions,
  type WardedMcpAuthorizer,
} from "./authz.ts";

export {
  SUPPORTED_MCP_PROTOCOL_VERSIONS,
  createMcpServer,
  type JsonRpcErrorResponse,
  type JsonRpcRequest,
  type JsonRpcResponse,
  type JsonRpcSuccessResponse,
  type WardedMcpServer,
  type WardedMcpServerOptions,
} from "./server.ts";
