// Browser/Worker/Node-safe OpenFGA 1.1 MCP schemas and CEL conditions for Warded.
// Zero Node.js or Effect imports.

import * as Cel from "../cel-builder.ts";
import * as Schema from "../schema.ts";
import { betterAuthSchema } from "../better-auth/mapping.ts";

/**
 * Reusable CEL conditions for MCP tool and resource authorization:
 * - `temporalGrant`: time-boxed access window (`current_time < grant_time + grant_duration`)
 * - `hasScope`: verifies the OAuth token carries a required scope
 * - `mcpToken`: verifies both OAuth scope and allowed MCP client ID
 */
export const mcpConditions = {
  temporalGrant: Schema.condition("temporal_grant", {
    params: {
      grant_time: Cel.timestamp(),
      grant_duration: Cel.duration(),
      current_time: Cel.timestamp(),
    },
    expr: (p) => p.current_time.lt(p.grant_time.add(p.grant_duration)),
  }),
  hasScope: Schema.condition("has_scope", {
    params: {
      required_scope: Cel.string(),
      granted_scopes: Cel.list(Cel.string()),
    },
    expr: (p) => p.granted_scopes.includes(p.required_scope),
  }),
  mcpToken: Schema.condition("mcp_token", {
    params: {
      required_scope: Cel.string(),
      granted_scopes: Cel.list(Cel.string()),
      allowed_clients: Cel.list(Cel.string()),
      client_id: Cel.string(),
    },
    expr: (p) =>
      p.granted_scopes
        .includes(p.required_scope)
        .and(p.allowed_clients.includes(p.client_id)),
  }),
} as const;

/**
 * Standalone OpenFGA 1.1 MCP tool authorization schema (`user`, `group`, `role`, `tool`),
 * aligned with OpenFGA's tool-level MCP authorization model plus fail-closed `blocked`
 * exclusions and OAuth scope/client CEL conditions.
 *
 * Extend with domain entities via `Schema.extend(mcpSchema, { ... })`.
 */
export const mcpSchema = Schema.define({
  conditions: {
    temporal_grant: mcpConditions.temporalGrant,
    has_scope: mcpConditions.hasScope,
    mcp_token: mcpConditions.mcpToken,
  },
  types: {
    user: {},
    group: {
      member: Schema.direct("user"),
    },
    role: {
      assignee: Schema.direct("user", "group#member"),
    },
    tool: {
      blocked: Schema.direct("user", "user:*"),
      can_call: Schema.direct(
        "user:*",
        "user",
        "role#assignee",
        Schema.when("user", "temporal_grant"),
        Schema.when("role#assignee", "temporal_grant"),
        Schema.when("user:*", "has_scope"),
        Schema.when("user", "has_scope"),
        Schema.when("user:*", "mcp_token"),
      ).butNot("blocked"),
    },
  },
});

export const mcpEntities = mcpSchema.entities;

/**
 * Unified Better Auth + MCP authorization schema extending `betterAuthSchema`
 * (`user`, `organization`, `group`, `team`) with organization-level MCP read/write
 * policies and a first-class `tool` entity (`can_call` + fail-closed `blocked`).
 *
 * Extend with application resources via `Schema.extend(betterAuthMcpSchema, { ... })`.
 */
export const betterAuthMcpSchema = Schema.extend(betterAuthSchema, {
  conditions: {
    temporal_grant: mcpConditions.temporalGrant,
    has_scope: mcpConditions.hasScope,
    mcp_token: mcpConditions.mcpToken,
  },
  types: {
    organization: {
      mcp_read_policy: Schema.direct(
        Schema.when("user:*", "has_scope"),
        Schema.when("user:*", "mcp_token"),
      ),
      mcp_write_policy: Schema.direct(
        Schema.when("user:*", "has_scope"),
        Schema.when("user:*", "mcp_token"),
      ),
    },
    tool: {
      organization: Schema.direct("organization"),
      blocked: Schema.direct("user", "user:*"),
      can_call: Schema.direct(
        "user:*",
        "user",
        "team#member",
        "group#member",
        "organization#member",
        "organization#admin",
        "organization#owner",
        Schema.when("user", "temporal_grant"),
        Schema.when("team#member", "temporal_grant"),
        Schema.when("organization#member", "has_scope"),
        Schema.when("organization#admin", "has_scope"),
        Schema.when("user:*", "has_scope"),
        Schema.when("user", "has_scope"),
        Schema.when("user:*", "mcp_token"),
      ).butNot("blocked"),
    },
  },
});

export const betterAuthMcpEntities = betterAuthMcpSchema.entities;
