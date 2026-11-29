// Pure Web-standard MCP authorization helpers for Warded (`@lucasacoutinho/warded/mcp`).
// Zero Node.js or Effect imports. Works across Cloudflare Workers, Node, Bun, Deno, and browsers.

import { McpInsufficientScopeError, UnauthorizedError, WardedValidationError } from "../errors.ts";
import { getActiveReachableContextKeys, type ReadonlyTupleIndex } from "../eval.ts";
import type { OidcTokenVerifier } from "../http/auth.ts";
import type {
  BatchCanEntry,
  BatchCanOptions,
  CheckResponse,
  TypedCheckOptions,
  TypedListOptions,
  WardedClient,
} from "../runtime.ts";
import type {
  ContextFor,
  EntityRelationHandle,
  ObjectRelationTarget,
  SchemaAnyContext,
  SchemaRelationName,
  SchemaTypesWithRelations,
  SchemaWriteTuple,
  WardedSchema,
} from "../schema.ts";
import type { ObjectRef } from "../types.ts";

/* -------------------------------------------------------------------------- */
/*  1. MCP Principal & Better Auth / OAuth 2.1 Claim Conversion               */
/* -------------------------------------------------------------------------- */

/**
 * Verified OAuth 2.1 / OIDC / `@better-auth/mcp` JWT access token payload.
 * Structurally compatible with `JWTPayload` from `jose`, `@better-auth/mcp`'s
 * `requireMcpAuth`, and Warded's `createOidcJwksVerifier`.
 */
export interface McpAccessTokenClaims {
  readonly sub?: string;
  readonly azp?: string;
  readonly client_id?: string;
  readonly scope?: string | readonly string[];
  readonly aud?: string | readonly string[];
  readonly iss?: string;
  readonly exp?: number;
  readonly iat?: number;
  readonly jti?: string;
  readonly referenceId?: string;
  readonly org_id?: string;
  readonly tenant_id?: string;
  readonly [key: string]: unknown;
}

/**
 * Normalized, server-verified MCP principal derived from an OAuth 2.1 /
 * `@better-auth/mcp` access token.
 */
export interface McpPrincipal {
  readonly kind: "mcp";
  readonly userId: string;
  readonly clientId?: string;
  readonly scopes: readonly string[];
  readonly tenantId?: string;
  readonly audience?: string | readonly string[];
  readonly issuer?: string;
  readonly expiresAt?: number;
  readonly claims?: Readonly<Record<string, unknown>>;
}

/**
 * Structural match for `@modelcontextprotocol/server`'s `AuthInfo` without
 * requiring `@modelcontextprotocol/server` as a runtime dependency.
 */
export interface McpAuthInfoLike {
  readonly token: string;
  readonly clientId: string;
  readonly scopes: string[];
  readonly expiresAt?: number;
  readonly resource?: URL;
  readonly resourceMetadataUrl?: string;
  readonly extra?: Record<string, unknown>;
}

/**
 * Structural match for `@modelcontextprotocol/server`'s `ScopeChallenge`.
 */
export interface McpScopeChallenge {
  readonly scopes: readonly [string, ...string[]];
  readonly errorDescription?: string;
}

export interface ResolveMcpPrincipalOptions {
  /** Custom claim key holding the tenant / organization ID (e.g. `"https://example.com/org"`). */
  readonly tenantClaim?: string;
  /** Fallback tenant / organization ID when the token does not carry an org claim. */
  readonly defaultTenantId?: string;
  /** Custom tenant extractor from verified JWT claims (runs before default claim keys). */
  readonly resolveTenantId?: (claims: McpAccessTokenClaims) => string | undefined;
}

const nonEmptyString = (value: unknown): string | undefined =>
  typeof value === "string" && value.trim().length > 0 ? value.trim() : undefined;

const parseUrlSafe = (value: unknown): URL | undefined => {
  const raw = nonEmptyString(value);
  if (!raw) return undefined;
  try {
    return new URL(raw);
  } catch {
    return undefined;
  }
};

/**
 * Parse an OAuth 2.1 `scope` claim (space-delimited string or string array)
 * into a deduplicated list of scope tokens.
 */
export function parseScopes(scope: string | readonly string[] | undefined): readonly string[] {
  if (scope === undefined) return [];
  const raw = typeof scope === "string" ? scope.split(/\s+/) : scope;
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const trimmed = item.trim();
    if (trimmed.length === 0 || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

export function isMcpPrincipal(value: unknown): value is McpPrincipal {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as Partial<McpPrincipal>;
  return (
    candidate.kind === "mcp" &&
    typeof candidate.userId === "string" &&
    candidate.userId.trim().length > 0 &&
    Array.isArray(candidate.scopes)
  );
}

/**
 * Convert verified `@better-auth/mcp` or OAuth 2.1 JWT claims into a typed `McpPrincipal`.
 * Fails closed with `UnauthorizedError` when `sub` is absent or empty.
 */
export function principalFromClaims(
  claims: McpAccessTokenClaims | null | undefined,
  options?: ResolveMcpPrincipalOptions,
): McpPrincipal {
  const userId = nonEmptyString(claims?.sub);
  if (!userId) {
    throw new UnauthorizedError({
      user: "user:anonymous",
      relation: "authenticate",
      object: "mcp:token",
      message: "MCP access token is missing a valid 'sub' claim",
    });
  }
  const clientId = nonEmptyString(claims?.azp) ?? nonEmptyString(claims?.client_id);
  const scopes = parseScopes(claims?.scope);
  const tenantFromResolver = options?.resolveTenantId
    ? nonEmptyString(options.resolveTenantId(claims!))
    : undefined;
  const tenantFromClaimKey =
    options?.tenantClaim !== undefined ? nonEmptyString(claims?.[options.tenantClaim]) : undefined;
  const tenantId =
    tenantFromResolver ??
    tenantFromClaimKey ??
    nonEmptyString(claims?.referenceId) ??
    nonEmptyString(claims?.org_id) ??
    nonEmptyString(claims?.tenant_id) ??
    nonEmptyString(options?.defaultTenantId);
  const audience =
    typeof claims?.aud === "string" || Array.isArray(claims?.aud) ? claims.aud : undefined;
  const issuer = nonEmptyString(claims?.iss);
  const expiresAt =
    typeof claims?.exp === "number" && Number.isFinite(claims.exp) ? claims.exp : undefined;

  return {
    kind: "mcp",
    userId,
    scopes,
    ...(clientId !== undefined ? { clientId } : {}),
    ...(tenantId !== undefined ? { tenantId } : {}),
    ...(audience !== undefined ? { audience } : {}),
    ...(issuer !== undefined ? { issuer } : {}),
    ...(expiresAt !== undefined ? { expiresAt } : {}),
    claims: claims as Readonly<Record<string, unknown>>,
  };
}

/**
 * Extract the raw access token from an `Authorization: Bearer <token>` or
 * `Authorization: DPoP <token>` header.
 */
export function extractAuthToken(request: Request): string | undefined {
  const header = request.headers.get("authorization");
  if (!header) return undefined;
  const match = /^(?:Bearer|DPoP)\s+(\S+)$/i.exec(header.trim());
  return match?.[1];
}

/**
 * Bridge `@better-auth/mcp`'s `requireMcpAuth(auth, (req, claims) => ...)` into
 * `@modelcontextprotocol/server`'s `handler.fetch(req, { authInfo })`.
 */
export function toMcpAuthInfo(
  request: Request,
  claims: McpAccessTokenClaims,
  options?: ResolveMcpPrincipalOptions & {
    readonly resource?: string | URL;
    readonly resourceMetadataUrl?: string;
  },
): McpAuthInfoLike {
  const principal = principalFromClaims(claims, options);
  const token = extractAuthToken(request) ?? "";
  const explicitResource =
    options?.resource instanceof URL ? options.resource : parseUrlSafe(options?.resource);
  const audUrl =
    typeof principal.audience === "string"
      ? parseUrlSafe(principal.audience)
      : Array.isArray(principal.audience)
        ? principal.audience.map(parseUrlSafe).find((u): u is URL => u !== undefined)
        : undefined;
  const resource = explicitResource ?? audUrl;

  return {
    token,
    clientId: principal.clientId ?? "",
    scopes: [...principal.scopes],
    ...(principal.expiresAt !== undefined ? { expiresAt: principal.expiresAt } : {}),
    ...(resource !== undefined ? { resource } : {}),
    ...(options?.resourceMetadataUrl !== undefined
      ? { resourceMetadataUrl: options.resourceMetadataUrl }
      : {}),
    extra: {
      sub: principal.userId,
      ...(principal.tenantId !== undefined ? { tenantId: principal.tenantId } : {}),
      claims,
      principal,
    },
  };
}

/**
 * Extract a validated `McpPrincipal` from `@modelcontextprotocol/server`'s `AuthInfo`.
 * Fails closed with `UnauthorizedError` when authentication info or subject is missing.
 */
export function principalFromAuthInfo(
  authInfo: McpAuthInfoLike | null | undefined,
  options?: ResolveMcpPrincipalOptions,
): McpPrincipal {
  if (!authInfo) {
    throw new UnauthorizedError({
      user: "user:anonymous",
      relation: "authenticate",
      object: "mcp:request",
      message: "Missing authenticated MCP AuthInfo",
    });
  }
  const extra = authInfo.extra;
  if (extra && isMcpPrincipal(extra.principal)) {
    const existing = extra.principal;
    if (existing.tenantId !== undefined || !options) {
      return existing;
    }
    const claims = (existing.claims ?? extra.claims) as McpAccessTokenClaims | undefined;
    const resolvedTenant =
      (claims && options.resolveTenantId ? nonEmptyString(options.resolveTenantId(claims)) : undefined) ??
      (claims && options.tenantClaim ? nonEmptyString(claims[options.tenantClaim]) : undefined) ??
      nonEmptyString(options.defaultTenantId);
    return resolvedTenant !== undefined ? { ...existing, tenantId: resolvedTenant } : existing;
  }
  if (extra && typeof extra.claims === "object" && extra.claims !== null) {
    return principalFromClaims(extra.claims as McpAccessTokenClaims, options);
  }
  const sub = nonEmptyString(extra?.sub);
  const clientId = nonEmptyString(authInfo.clientId);
  const tenantId = nonEmptyString(extra?.tenantId);
  return principalFromClaims(
    {
      ...(extra ?? {}),
      ...(sub !== undefined ? { sub } : {}),
      ...(clientId !== undefined ? { client_id: clientId } : {}),
      scope: authInfo.scopes,
      ...(authInfo.expiresAt !== undefined ? { exp: authInfo.expiresAt } : {}),
      ...(authInfo.resource !== undefined ? { aud: authInfo.resource.href } : {}),
      ...(tenantId !== undefined ? { tenant_id: tenantId } : {}),
    },
    options,
  );
}

/**
 * Build server-trusted CEL condition context from a verified `McpPrincipal`.
 * Server-derived `granted_scopes`, `client_id`, and `current_time` always override
 * any colliding keys from `extraContext`.
 */
export function buildMcpContext(
  principal: McpPrincipal,
  options?: {
    readonly now?: () => Date;
    readonly extraContext?: Readonly<Record<string, unknown>>;
  },
): Readonly<Record<string, unknown>> {
  const nowDate = (options?.now ?? (() => new Date()))();
  return {
    ...(options?.extraContext ?? {}),
    granted_scopes: [...principal.scopes],
    client_id: principal.clientId ?? "",
    current_time: nowDate.toISOString(),
  };
}

/**
 * Convert a Warded `McpInsufficientScopeError` into an `@modelcontextprotocol/server`
 * `ScopeChallenge` (`{ scopes, errorDescription }`) for RFC 6750 scope step-up.
 */
export function toScopeChallenge(
  error: McpInsufficientScopeError,
  errorDescription?: string,
): McpScopeChallenge {
  const scopes = error.missingScopes.length > 0 ? error.missingScopes : error.requiredScopes;
  if (scopes.length === 0) {
    throw new WardedValidationError({
      code: 2000,
      message: "Cannot build an MCP ScopeChallenge with zero scopes",
    });
  }
  return {
    scopes: [scopes[0]!, ...scopes.slice(1)],
    errorDescription: errorDescription ?? error.message,
  };
}

/* -------------------------------------------------------------------------- */
/*  2. Unified Warded MCP Authorizer (`Mcp.make`)                             */
/* -------------------------------------------------------------------------- */

export interface McpAuthorizerOptions extends ResolveMcpPrincipalOptions {
  /** User entity type name in the schema. Defaults to `"user"`. */
  readonly userType?: string;
  /** Optional server-side context resolver merged beneath MCP-derived fields. */
  readonly resolveContext?: (
    principal: McpPrincipal,
    info: { readonly tenantId: string },
  ) =>
    | Readonly<Record<string, unknown>>
    | undefined
    | Promise<Readonly<Record<string, unknown>> | undefined>;
  /** Custom clock for deterministic `current_time` CEL evaluation. */
  readonly now?: () => Date;
  /** Custom scope matcher. Defaults to exact string membership. */
  readonly isScopeSatisfied?: (requiredScope: string, grantedScopes: ReadonlySet<string>) => boolean;
  /**
   * Optional error mapper invoked when ReBAC succeeds but the OAuth token lacks
   * required scopes. Pass `(err) => createInsufficientScopeError(err.missingScopes)`
   * from `better-auth/oauth2` so `@better-auth/mcp`'s `requireMcpAuth` returns
   * an RFC 6750 `403 insufficient_scope` challenge automatically.
   */
  readonly onInsufficientScope?: (error: McpInsufficientScopeError) => unknown;
}

export interface McpCheckCallOptions<
  S extends WardedSchema<any, any>,
  T extends SchemaTypesWithRelations<S>,
  R extends SchemaRelationName<S, T>,
> extends Omit<TypedCheckOptions<S, T, R>, "context"> {
  readonly context?: Partial<ContextFor<S, T, R>> & Readonly<Record<string, unknown>>;
}

export interface McpListCallOptions<
  S extends WardedSchema<any, any>,
  T extends SchemaTypesWithRelations<S>,
  R extends SchemaRelationName<S, T>,
> extends Omit<TypedListOptions<S, T, R>, "context"> {
  readonly context?: Partial<ContextFor<S, T, R>> & Readonly<Record<string, unknown>>;
}

export interface McpBatchCallOptions<S extends WardedSchema<any, any>>
  extends Omit<BatchCanOptions<S>, "context"> {
  readonly context?: Partial<SchemaAnyContext<S>> & Readonly<Record<string, unknown>>;
}

export type AnySchemaTarget<S extends WardedSchema<any, any>> = {
  [T in SchemaTypesWithRelations<S>]: ObjectRelationTarget<T, SchemaRelationName<S, T>>;
}[SchemaTypesWithRelations<S>];

export interface McpToolPolicy<S extends WardedSchema<any, any>> {
  readonly name: string;
  /** Tool-level Warded target checked during discovery (`tools/list`). */
  readonly target?:
    | AnySchemaTarget<S>
    | ((principal: McpPrincipal) => AnySchemaTarget<S> | undefined);
  /** OAuth scopes required to invoke the tool. */
  readonly requiredScopes?: readonly string[];
  /**
   * When `true`, `filterTools` omits this tool if the token lacks `requiredScopes`.
   * Defaults to `false` so clients can discover tools the user is allowed to use in
   * Warded and trigger an RFC 6750 scope step-up on `tools/call`.
   */
  readonly hideWhenMissingScope?: boolean;
}

export interface McpToolGuardPolicy<S extends WardedSchema<any, any>, TArgs = unknown> {
  /** Optional tool-level Warded target (e.g. `tool("delete_note").can_call`). */
  readonly tool?:
    | AnySchemaTarget<S>
    | ((args: TArgs, principal: McpPrincipal) => AnySchemaTarget<S> | undefined);
  /** Optional per-object Warded target(s) derived from tool arguments. */
  readonly resource?: (
    args: TArgs,
    principal: McpPrincipal,
  ) => AnySchemaTarget<S> | readonly AnySchemaTarget<S>[] | undefined;
  /** OAuth scopes checked after Warded ReBAC succeeds (fail-closed step-up). */
  readonly requiredScopes?: readonly string[];
  /** Extra non-privileged CEL context merged beneath server-derived MCP fields. */
  readonly context?: (
    args: TArgs,
    principal: McpPrincipal,
  ) => Readonly<Record<string, unknown>> | undefined;
  /** Server-side contextual tuples for the check. */
  readonly contextualTuples?: (
    args: TArgs,
    principal: McpPrincipal,
  ) => readonly SchemaWriteTuple<S>[] | undefined;
}

export interface McpResourceGuardPolicy<S extends WardedSchema<any, any>, TInput = unknown> {
  /** Target Warded relation for the requested resource. */
  readonly target: (
    input: TInput,
    principal: McpPrincipal,
  ) => AnySchemaTarget<S> | readonly AnySchemaTarget<S>[];
  /** OAuth scopes checked after Warded ReBAC succeeds. */
  readonly requiredScopes?: readonly string[];
  readonly context?: (
    input: TInput,
    principal: McpPrincipal,
  ) => Readonly<Record<string, unknown>> | undefined;
  readonly contextualTuples?: (
    input: TInput,
    principal: McpPrincipal,
  ) => readonly SchemaWriteTuple<S>[] | undefined;
}

export interface McpSessionAuthz<S extends WardedSchema<any, any>> {
  readonly principal: McpPrincipal;
  readonly tenantId: string;
  readonly userRef: string;
  readonly schema: S;
  readonly entities: S["entities"];
  readonly conditions: S["conditions"];

  readonly checkScopes: (requiredScopes: readonly string[]) => readonly string[];
  readonly requireScopes: (...requiredScopes: readonly string[]) => void;

  readonly can: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    target: ObjectRelationTarget<T, R>,
    options?: McpCheckCallOptions<S, T, R>,
  ) => Promise<boolean>;

  readonly check: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    target: ObjectRelationTarget<T, R>,
    options?: McpCheckCallOptions<S, T, R>,
  ) => Promise<CheckResponse>;

  readonly assert: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    target: ObjectRelationTarget<T, R>,
    options?: McpCheckCallOptions<S, T, R>,
  ) => Promise<CheckResponse>;

  readonly allowed: McpSessionAuthz<S>["assert"];

  readonly batchCan: <const TTargets extends Readonly<Record<string, BatchCanEntry<S>>>>(
    targets: TTargets,
    options?: McpBatchCallOptions<S>,
  ) => Promise<{ readonly [K in keyof TTargets]: boolean }>;

  readonly listObjects: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    target: EntityRelationHandle<T, R> | { readonly type: T; readonly relation: R },
    options?: McpListCallOptions<S, T, R>,
  ) => Promise<{
    readonly ids: readonly string[];
    readonly objects: readonly ObjectRef<T>[];
    readonly consistencyToken: number;
  }>;

  /**
   * Filter candidate MCP tools for `tools/list` in a single batched Warded check.
   */
  readonly filterTools: <TTool extends McpToolPolicy<S>>(
    tools: readonly TTool[],
    options?: McpBatchCallOptions<S>,
  ) => Promise<readonly TTool[]>;

  /**
   * Wrap an MCP `tools/call` handler with fail-closed Warded ReBAC enforcement
   * followed by OAuth scope verification (so unauthorized users are denied
   * without triggering an OAuth scope step-up loop).
   */
  readonly guardTool: <TArgs, TResult>(
    policy: McpToolGuardPolicy<S, TArgs>,
    handler: (args: TArgs, authz: McpSessionAuthz<S>) => TResult | Promise<TResult>,
  ) => (args: TArgs) => Promise<TResult>;

  /**
   * Wrap an MCP `resources/read` handler with fail-closed Warded ReBAC + scope checks.
   */
  readonly guardResource: <TInput, TResult>(
    policy: McpResourceGuardPolicy<S, TInput>,
    handler: (input: TInput, authz: McpSessionAuthz<S>) => TResult | Promise<TResult>,
  ) => (input: TInput) => Promise<TResult>;

  /**
   * Power `resources/list` directly from Warded `listObjects`.
   */
  readonly listAuthorizedResources: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
    TResource,
  >(
    target: EntityRelationHandle<T, R> | { readonly type: T; readonly relation: R },
    mapObject: (id: string, ref: ObjectRef<T>) => TResource | Promise<TResource>,
    options?: McpListCallOptions<S, T, R>,
  ) => Promise<readonly TResource[]>;
}

export interface WardedMcpAuthorizer<S extends WardedSchema<any, any>> {
  readonly schema: S;
  readonly entities: S["entities"];
  readonly conditions: S["conditions"];
  readonly client: WardedClient<S>;
  readonly forPrincipal: (
    principal: McpPrincipal,
    options?: { readonly tenantId?: string },
  ) => McpSessionAuthz<S>;
  readonly forClaims: (
    claims: McpAccessTokenClaims | null | undefined,
    options?: ResolveMcpPrincipalOptions & { readonly tenantId?: string },
  ) => McpSessionAuthz<S>;
  readonly forAuthInfo: (
    authInfo: McpAuthInfoLike | null | undefined,
    options?: ResolveMcpPrincipalOptions & { readonly tenantId?: string },
  ) => McpSessionAuthz<S>;
  readonly verifyRequest: (
    request: Request,
    verifier: OidcTokenVerifier,
    options?: ResolveMcpPrincipalOptions & { readonly tenantId?: string },
  ) => Promise<McpSessionAuthz<S>>;
}

const normalizeTargets = <S extends WardedSchema<any, any>>(
  input: AnySchemaTarget<S> | readonly AnySchemaTarget<S>[] | undefined,
): readonly AnySchemaTarget<S>[] => {
  if (input === undefined) return [];
  return Array.isArray(input) ? input : [input as AnySchemaTarget<S>];
};

const resolveMissingScopes = (
  requiredScopes: readonly string[],
  grantedSet: ReadonlySet<string>,
  isScopeSatisfied?: (requiredScope: string, granted: ReadonlySet<string>) => boolean,
): readonly string[] => {
  if (requiredScopes.length === 0) return [];
  const matcher = isScopeSatisfied ?? ((req: string, set: ReadonlySet<string>) => set.has(req));
  let missing: string[] | undefined;
  let seen: Set<string> | undefined;
  for (let i = 0; i < requiredScopes.length; i++) {
    const scope = requiredScopes[i]!;
    if (!matcher(scope, grantedSet)) {
      if (!missing) {
        missing = [scope];
      } else if (missing.length === 1) {
        if (missing[0] !== scope) missing.push(scope);
      } else {
        if (!seen) seen = new Set(missing);
        if (!seen.has(scope)) {
          seen.add(scope);
          missing.push(scope);
        }
      }
    }
  }
  return missing ?? [];
};

const isPromiseLike = <T>(value: T | Promise<T>): value is Promise<T> =>
  typeof value === "object" &&
  value !== null &&
  typeof (value as { then?: unknown }).then === "function";

const targetNeedsCurrentTime = (
  model: WardedSchema<any, any>["model"],
  index: ReadonlyTupleIndex | undefined,
  objectType: string,
  relation: string,
): boolean => {
  const keys = getActiveReachableContextKeys(model, index, objectType, relation);
  if (keys === undefined) return true;
  return keys.includes("current_time");
};

const objectTypeOfTarget = (object: string | ObjectRef): string => {
  if (typeof object !== "string") return object.typeName;
  const idx = object.indexOf(":");
  return idx > 0 ? object.slice(0, idx) : "";
};

/**
 * Create a typed MCP authorization facade bound to a Warded schema client.
 */
export function make<S extends WardedSchema<any, any>>(
  client: WardedClient<S>,
  options?: McpAuthorizerOptions,
): WardedMcpAuthorizer<S> {
  const userType = options?.userType ?? "user";
  const schemaModel = client.schema.model;
  const hasResolveContext = options?.resolveContext !== undefined;
  const nowFn = options?.now;
  const isScopeSatisfied = options?.isScopeSatisfied;
  const onInsufficientScope = options?.onInsufficientScope;

  const forPrincipal = (
    principal: McpPrincipal,
    override?: { readonly tenantId?: string },
  ): McpSessionAuthz<S> => {
    const tenantId =
      nonEmptyString(override?.tenantId) ??
      nonEmptyString(principal.tenantId) ??
      nonEmptyString(options?.defaultTenantId);
    if (!tenantId) {
      throw new WardedValidationError({
        code: 2000,
        message:
          "Missing MCP tenantId: include a tenant/organization claim on the token, pass tenantId, or configure defaultTenantId",
      });
    }

    const userRef = `${userType}:${principal.userId}`;
    const tenant = client.tenant(tenantId);
    const getSnapshotIndexSync = client.engine.store.tuples.getSnapshotIndexSync;
    const getSyncIndex = (hasContextualTuples: boolean): ReadonlyTupleIndex | undefined =>
      !hasContextualTuples && getSnapshotIndexSync
        ? getSnapshotIndexSync(tenantId).index
        : undefined;
    const grantedScopes = Object.freeze([...principal.scopes]);
    const grantedScopeSet = new Set(principal.scopes);
    const clientId = principal.clientId ?? "";
    const staticMcpContext: Readonly<Record<string, unknown>> = Object.freeze({
      granted_scopes: grantedScopes,
      client_id: clientId,
    });

    const buildContextSync = (
      callContext: Readonly<Record<string, unknown>> | undefined,
      needsCurrentTime: boolean,
    ): Readonly<Record<string, unknown>> => {
      if (!needsCurrentTime && callContext === undefined) {
        return staticMcpContext;
      }
      if (callContext === undefined) {
        return {
          granted_scopes: grantedScopes,
          client_id: clientId,
          current_time: (nowFn ? nowFn() : new Date()).toISOString(),
        };
      }
      return {
        ...callContext,
        granted_scopes: grantedScopes,
        client_id: clientId,
        ...(needsCurrentTime
          ? { current_time: (nowFn ? nowFn() : new Date()).toISOString() }
          : {}),
      };
    };

    const resolveMergedContext = async (
      callContext: Readonly<Record<string, unknown>> | undefined,
      needsCurrentTime: boolean,
    ): Promise<Readonly<Record<string, unknown>>> => {
      const serverCtx = await options!.resolveContext!(principal, { tenantId });
      return buildMcpContext(principal, {
        ...(nowFn ? { now: nowFn } : {}),
        extraContext: {
          ...(callContext ?? {}),
          ...(serverCtx ?? {}),
        },
      });
    };

    const checkScopes = (requiredScopes: readonly string[]): readonly string[] =>
      resolveMissingScopes(requiredScopes, grantedScopeSet, isScopeSatisfied);

    const requireScopes = (...requiredScopes: readonly string[]): void => {
      const missingScopes = checkScopes(requiredScopes);
      if (missingScopes.length === 0) return;
      const err = new McpInsufficientScopeError({
        requiredScopes,
        missingScopes,
        grantedScopes: principal.scopes,
      });
      if (onInsufficientScope) {
        throw onInsufficientScope(err);
      }
      throw err;
    };

    const can: McpSessionAuthz<S>["can"] = (target, opts) => {
      const hasCtx = opts?.contextualTuples !== undefined && opts.contextualTuples.length > 0;
      const needsTime = targetNeedsCurrentTime(
        schemaModel,
        getSyncIndex(hasCtx),
        objectTypeOfTarget(target.object as string | ObjectRef),
        target.relation,
      );
      if (!hasResolveContext) {
        const context = buildContextSync(opts?.context, needsTime);
        return tenant.can(
          userRef as any,
          target,
          opts ? { ...opts, context: context as any } : ({ context: context as any } as any),
        );
      }
      return resolveMergedContext(opts?.context, needsTime).then((context) =>
        tenant.can(userRef as any, target, {
          ...(opts ?? {}),
          context: context as any,
        }),
      );
    };

    const check: McpSessionAuthz<S>["check"] = (target, opts) => {
      const hasCtx = opts?.contextualTuples !== undefined && opts.contextualTuples.length > 0;
      const needsTime = targetNeedsCurrentTime(
        schemaModel,
        getSyncIndex(hasCtx),
        objectTypeOfTarget(target.object as string | ObjectRef),
        target.relation,
      );
      if (!hasResolveContext) {
        const context = buildContextSync(opts?.context, needsTime);
        return tenant.check(
          userRef as any,
          target,
          opts ? { ...opts, context: context as any } : ({ context: context as any } as any),
        );
      }
      return resolveMergedContext(opts?.context, needsTime).then((context) =>
        tenant.check(userRef as any, target, {
          ...(opts ?? {}),
          context: context as any,
        }),
      );
    };

    const assertFn: McpSessionAuthz<S>["assert"] = (target, opts) => {
      const hasCtx = opts?.contextualTuples !== undefined && opts.contextualTuples.length > 0;
      const needsTime = targetNeedsCurrentTime(
        schemaModel,
        getSyncIndex(hasCtx),
        objectTypeOfTarget(target.object as string | ObjectRef),
        target.relation,
      );
      if (!hasResolveContext) {
        const context = buildContextSync(opts?.context, needsTime);
        return tenant.assert(
          userRef as any,
          target,
          opts ? { ...opts, context: context as any } : ({ context: context as any } as any),
        );
      }
      return resolveMergedContext(opts?.context, needsTime).then((context) =>
        tenant.assert(userRef as any, target, {
          ...(opts ?? {}),
          context: context as any,
        }),
      );
    };

    const batchCan: McpSessionAuthz<S>["batchCan"] = (targets, opts) => {
      const hasCtx = opts?.contextualTuples !== undefined && opts.contextualTuples.length > 0;
      const syncIdx = getSyncIndex(hasCtx);
      let needsTime = false;
      for (const entry of Object.values(targets as Record<string, any>)) {
        const hasItemCtx =
          entry && typeof entry === "object" && "contextualTuples" in entry && entry.contextualTuples?.length > 0;
        const target =
          entry && typeof entry === "object" && "target" in entry && entry.target !== undefined
            ? entry.target
            : entry;
        if (
          target &&
          targetNeedsCurrentTime(
            schemaModel,
            hasItemCtx ? undefined : syncIdx,
            objectTypeOfTarget(target.object as string | ObjectRef),
            target.relation,
          )
        ) {
          needsTime = true;
          break;
        }
      }
      if (!hasResolveContext) {
        const context = buildContextSync(opts?.context, needsTime);
        return tenant.batchCan(
          userRef as any,
          targets,
          opts ? { ...opts, context: context as any } : ({ context: context as any } as any),
        );
      }
      return resolveMergedContext(opts?.context, needsTime).then((context) =>
        tenant.batchCan(userRef as any, targets, {
          ...(opts ?? {}),
          context: context as any,
        }),
      );
    };

    const listObjects: McpSessionAuthz<S>["listObjects"] = (target, opts) => {
      const hasCtx = opts?.contextualTuples !== undefined && opts.contextualTuples.length > 0;
      const typeName = "typeName" in target ? target.typeName : target.type;
      const needsTime = targetNeedsCurrentTime(
        schemaModel,
        getSyncIndex(hasCtx),
        typeName,
        target.relation,
      );
      if (!hasResolveContext) {
        const context = buildContextSync(opts?.context, needsTime);
        return tenant.listObjects(
          userRef as any,
          target,
          opts ? { ...opts, context: context as any } : ({ context: context as any } as any),
        );
      }
      return resolveMergedContext(opts?.context, needsTime).then((context) =>
        tenant.listObjects(userRef as any, target, {
          ...(opts ?? {}),
          context: context as any,
        }),
      );
    };

    const session: McpSessionAuthz<S> = {
      principal,
      tenantId,
      userRef,
      schema: client.schema,
      entities: client.schema.entities,
      conditions: client.schema.conditions,
      checkScopes,
      requireScopes,
      can,
      check,
      assert: assertFn,
      allowed: assertFn,
      batchCan,
      listObjects,

      filterTools: async (tools, opts) => {
        if (tools.length === 0) return [];
        const checksRecord: Record<string, BatchCanEntry<S>> = Object.create(null);
        const hidden = new Uint8Array(tools.length);
        const keys: (string | undefined)[] = new Array(tools.length);
        let checkCount = 0;

        for (let i = 0; i < tools.length; i++) {
          const item = tools[i]!;
          if (
            item.hideWhenMissingScope &&
            item.requiredScopes &&
            checkScopes(item.requiredScopes).length > 0
          ) {
            hidden[i] = 1;
            continue;
          }
          const resolved =
            typeof item.target === "function" ? item.target(principal) : item.target;
          if (resolved !== undefined) {
            const key = `t_${i}`;
            checksRecord[key] = resolved as BatchCanEntry<S>;
            keys[i] = key;
            checkCount++;
          }
        }

        const results = checkCount > 0 ? await batchCan(checksRecord, opts) : undefined;

        const out: typeof tools[number][] = [];
        for (let i = 0; i < tools.length; i++) {
          if (hidden[i] === 1) continue;
          const key = keys[i];
          if (key === undefined || results?.[key] === true) {
            out.push(tools[i]!);
          }
        }
        return out;
      },

      guardTool: (policy, handler) => async (args) => {
        const extraCtx = policy.context?.(args, principal);
        const contextualTuples = policy.contextualTuples?.(args, principal);
        const callOpts =
          extraCtx !== undefined || contextualTuples !== undefined
            ? {
                ...(extraCtx !== undefined ? { context: extraCtx } : {}),
                ...(contextualTuples !== undefined ? { contextualTuples } : {}),
              }
            : undefined;

        const toolTarget =
          typeof policy.tool === "function" ? policy.tool(args, principal) : policy.tool;
        if (toolTarget !== undefined) {
          await assertFn(toolTarget as any, callOpts as any);
        }

        const resourceTargets = normalizeTargets(policy.resource?.(args, principal));
        for (let i = 0; i < resourceTargets.length; i++) {
          await assertFn(resourceTargets[i] as any, callOpts as any);
        }

        if (policy.requiredScopes && policy.requiredScopes.length > 0) {
          requireScopes(...policy.requiredScopes);
        }

        return handler(args, session);
      },

      guardResource: (policy, handler) => async (input) => {
        const extraCtx = policy.context?.(input, principal);
        const contextualTuples = policy.contextualTuples?.(input, principal);
        const callOpts =
          extraCtx !== undefined || contextualTuples !== undefined
            ? {
                ...(extraCtx !== undefined ? { context: extraCtx } : {}),
                ...(contextualTuples !== undefined ? { contextualTuples } : {}),
              }
            : undefined;

        const targets = normalizeTargets(policy.target(input, principal));
        for (let i = 0; i < targets.length; i++) {
          await assertFn(targets[i] as any, callOpts as any);
        }

        if (policy.requiredScopes && policy.requiredScopes.length > 0) {
          requireScopes(...policy.requiredScopes);
        }

        return handler(input, session);
      },

      listAuthorizedResources: async (target, mapObject, opts) => {
        const res = await listObjects(target, opts);
        const objs = res.objects;
        const len = objs.length;
        const mapped: (any | Promise<any>)[] = new Array(len);
        let hasAsync = false;
        for (let i = 0; i < len; i++) {
          const ref = objs[i]!;
          const item = mapObject(ref.id, ref);
          mapped[i] = item;
          if (!hasAsync && isPromiseLike(item)) hasAsync = true;
        }
        return hasAsync ? Promise.all(mapped) : mapped;
      },
    };

    return session;
  };

  const mergePrincipalOptions = (
    override?: ResolveMcpPrincipalOptions,
  ): ResolveMcpPrincipalOptions => ({
    ...(options?.tenantClaim !== undefined ? { tenantClaim: options.tenantClaim } : {}),
    ...(options?.defaultTenantId !== undefined ? { defaultTenantId: options.defaultTenantId } : {}),
    ...(options?.resolveTenantId !== undefined ? { resolveTenantId: options.resolveTenantId } : {}),
    ...(override ?? {}),
  });

  return {
    schema: client.schema,
    entities: client.schema.entities,
    conditions: client.schema.conditions,
    client,
    forPrincipal,
    forClaims: (claims, override) => {
      const principal = principalFromClaims(claims, mergePrincipalOptions(override));
      return forPrincipal(
        principal,
        override?.tenantId !== undefined ? { tenantId: override.tenantId } : undefined,
      );
    },
    forAuthInfo: (authInfo, override) => {
      const principal = principalFromAuthInfo(authInfo, mergePrincipalOptions(override));
      return forPrincipal(
        principal,
        override?.tenantId !== undefined ? { tenantId: override.tenantId } : undefined,
      );
    },
    verifyRequest: async (request, verifier, override) => {
      const token = extractAuthToken(request);
      if (!token) {
        throw new UnauthorizedError({
          user: "user:anonymous",
          relation: "authenticate",
          object: "mcp:request",
          message: "Missing Authorization bearer token on MCP request",
        });
      }
      const res = await verifier.verifyResult(token);
      if (!res.ok) {
        throw new UnauthorizedError({
          user: "user:anonymous",
          relation: "authenticate",
          object: "mcp:request",
          message: res.message,
        });
      }
      const principal = principalFromClaims(res.claims, mergePrincipalOptions(override));
      return forPrincipal(
        principal,
        override?.tenantId !== undefined ? { tenantId: override.tenantId } : undefined,
      );
    },
  };
}

export const createMcpAuthorizer = make;

/* -------------------------------------------------------------------------- */
/*  3. Verified Bearer Token Cache (`createMcpTokenCache`)                    */
/* -------------------------------------------------------------------------- */

export interface McpTokenCacheOptions {
  /** Maximum TTL in milliseconds for cached verified Bearer tokens. Defaults to `30_000` (30s). */
  readonly ttlMs?: number;
  /** Maximum number of cached verified tokens (oldest evicted when full). Defaults to `2_048`. */
  readonly maxEntries?: number;
  /** Safety margin subtracted from JWT `exp` in milliseconds. Defaults to `1_000` (1s). */
  readonly expSkewMs?: number;
  /** Custom clock returning epoch milliseconds (for deterministic tests). Defaults to `Date.now`. */
  readonly nowMs?: () => number;
}

export interface McpTokenCache<TClaims extends McpAccessTokenClaims = McpAccessTokenClaims> {
  readonly getForRequest: (request: Request) => TClaims | undefined;
  readonly setForRequest: (request: Request, claims: TClaims) => void;
  readonly wrapProtectedHandler: (
    createProtected: (
      onVerified: (request: Request, claims: TClaims) => Promise<Response>,
    ) => (request: Request) => Promise<Response>,
    onVerified: (request: Request, claims: TClaims) => Promise<Response>,
  ) => (request: Request) => Promise<Response>;
  readonly invalidate: (token: string) => boolean;
  readonly clear: () => void;
  readonly size: () => number;
}

const MAX_CACHEABLE_TOKEN_LENGTH = 16_384;

const extractCacheableBearerToken = (request: Request): string | undefined => {
  // Always bypass cache for DPoP requests so proof signatures, htm/htu/ath, and replay checks run every time.
  if (request.headers.get("dpop") !== null) return undefined;
  const header = request.headers.get("authorization");
  if (!header || header.length < 8 || header.length > MAX_CACHEABLE_TOKEN_LENGTH) return undefined;
  // Fast case-insensitive check for "Bearer " prefix with a single non-whitespace token.
  const c0 = header.charCodeAt(0);
  if (c0 !== 66 && c0 !== 98) return undefined; // 'B' or 'b'
  const match = /^Bearer\s+(\S+)$/i.exec(header.trim());
  return match?.[1];
};

/**
 * Security-hardened bounded TTL cache for verified OAuth 2.1 / `@better-auth/mcp`
 * Bearer JWT access token claims.
 *
 * Security invariants:
 * - Strictly bypasses cache for any `DPoP` request (`Authorization: DPoP` or `DPoP` header).
 * - Never caches sender-constrained tokens carrying a `cnf` confirmation claim.
 * - Never caches unverified, failed, or expired tokens; clamps TTL to `min(ttlMs, exp - expSkewMs)`.
 * - Bounded size with oldest-entry eviction; supports explicit `invalidate(token)` and `clear()`.
 */
export function createMcpTokenCache<TClaims extends McpAccessTokenClaims = McpAccessTokenClaims>(
  options?: McpTokenCacheOptions,
): McpTokenCache<TClaims> {
  const ttlMs = Math.max(0, options?.ttlMs ?? 30_000);
  const maxEntries = Math.max(1, options?.maxEntries ?? 2_048);
  const expSkewMs = Math.max(0, options?.expSkewMs ?? 1_000);
  const nowMs = options?.nowMs ?? Date.now;

  const entries = new Map<string, { readonly claims: TClaims; readonly expiresAtMs: number }>();

  const getForRequest = (request: Request): TClaims | undefined => {
    if (ttlMs <= 0) return undefined;
    const token = extractCacheableBearerToken(request);
    if (!token) return undefined;
    const entry = entries.get(token);
    if (!entry) return undefined;
    if (nowMs() >= entry.expiresAtMs) {
      entries.delete(token);
      return undefined;
    }
    return entry.claims;
  };

  const setForRequest = (request: Request, claims: TClaims): void => {
    if (ttlMs <= 0) return;
    if ((claims as { readonly cnf?: unknown }).cnf !== undefined) return;
    const token = extractCacheableBearerToken(request);
    if (!token) return;
    const now = nowMs();
    const expDeadline =
      typeof claims.exp === "number" && Number.isFinite(claims.exp)
        ? claims.exp * 1000 - expSkewMs
        : now + ttlMs;
    const expiresAtMs = Math.min(now + ttlMs, expDeadline);
    if (expiresAtMs <= now) return;
    if (!entries.has(token) && entries.size >= maxEntries) {
      const oldest = entries.keys().next().value;
      if (oldest !== undefined) entries.delete(oldest);
    }
    entries.set(token, { claims, expiresAtMs });
  };

  const wrapProtectedHandler: McpTokenCache<TClaims>["wrapProtectedHandler"] = (
    createProtected,
    onVerified,
  ) => {
    const slowPath = createProtected((req, claims) => {
      setForRequest(req, claims);
      return onVerified(req, claims);
    });

    return async (request) => {
      const cachedClaims = getForRequest(request);
      if (cachedClaims !== undefined) {
        try {
          return await onVerified(request, cachedClaims);
        } catch (err) {
          if (
            typeof err === "object" &&
            err !== null &&
            (err as { readonly code?: unknown }).code === "insufficient_scope"
          ) {
            return slowPath(request);
          }
          throw err;
        }
      }
      return slowPath(request);
    };
  };

  return {
    getForRequest,
    setForRequest,
    wrapProtectedHandler,
    invalidate: (token) => entries.delete(token),
    clear: () => entries.clear(),
    size: () => entries.size,
  };
}
