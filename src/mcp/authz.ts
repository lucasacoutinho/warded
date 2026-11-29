// Pure Web-standard MCP authorization helpers for Warded (`@lucasacoutinho/warded/mcp`).
// Zero Node.js or Effect imports. Works across Cloudflare Workers, Node, Bun, Deno, and browsers.

import { McpInsufficientScopeError, UnauthorizedError, WardedValidationError } from "../errors.ts";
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
  grantedScopes: readonly string[],
  isScopeSatisfied?: (requiredScope: string, granted: ReadonlySet<string>) => boolean,
): readonly string[] => {
  if (requiredScopes.length === 0) return [];
  const grantedSet = new Set(grantedScopes);
  const matcher = isScopeSatisfied ?? ((req: string, set: ReadonlySet<string>) => set.has(req));
  const missing: string[] = [];
  const seen = new Set<string>();
  for (const scope of requiredScopes) {
    if (!seen.has(scope) && !matcher(scope, grantedSet)) {
      seen.add(scope);
      missing.push(scope);
    }
  }
  return missing;
};

/**
 * Create a typed MCP authorization facade bound to a Warded schema client.
 */
export function make<S extends WardedSchema<any, any>>(
  client: WardedClient<S>,
  options?: McpAuthorizerOptions,
): WardedMcpAuthorizer<S> {
  const userType = options?.userType ?? "user";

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

    const resolveMergedContext = async (
      callContext?: Readonly<Record<string, unknown>>,
    ): Promise<Readonly<Record<string, unknown>>> => {
      const serverCtx = options?.resolveContext
        ? await options.resolveContext(principal, { tenantId })
        : undefined;
      return buildMcpContext(principal, {
        ...(options?.now ? { now: options.now } : {}),
        extraContext: {
          ...(callContext ?? {}),
          ...(serverCtx ?? {}),
        },
      });
    };

    const checkScopes = (requiredScopes: readonly string[]): readonly string[] =>
      resolveMissingScopes(requiredScopes, principal.scopes, options?.isScopeSatisfied);

    const requireScopes = (...requiredScopes: readonly string[]): void => {
      const missingScopes = checkScopes(requiredScopes);
      if (missingScopes.length === 0) return;
      const err = new McpInsufficientScopeError({
        requiredScopes,
        missingScopes,
        grantedScopes: principal.scopes,
      });
      if (options?.onInsufficientScope) {
        throw options.onInsufficientScope(err);
      }
      throw err;
    };

    const can: McpSessionAuthz<S>["can"] = async (target, opts) => {
      const context = await resolveMergedContext(opts?.context);
      return tenant.can(userRef as any, target, {
        ...(opts ?? {}),
        context: context as any,
      });
    };

    const check: McpSessionAuthz<S>["check"] = async (target, opts) => {
      const context = await resolveMergedContext(opts?.context);
      return tenant.check(userRef as any, target, {
        ...(opts ?? {}),
        context: context as any,
      });
    };

    const assertFn: McpSessionAuthz<S>["assert"] = async (target, opts) => {
      const context = await resolveMergedContext(opts?.context);
      return tenant.assert(userRef as any, target, {
        ...(opts ?? {}),
        context: context as any,
      });
    };

    const batchCan: McpSessionAuthz<S>["batchCan"] = async (targets, opts) => {
      const context = await resolveMergedContext(opts?.context);
      return tenant.batchCan(userRef as any, targets, {
        ...(opts ?? {}),
        context: context as any,
      });
    };

    const listObjects: McpSessionAuthz<S>["listObjects"] = async (target, opts) => {
      const context = await resolveMergedContext(opts?.context);
      return tenant.listObjects(userRef as any, target, {
        ...(opts ?? {}),
        context: context as any,
      });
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
        const indexToKey = new Map<number, string>();

        for (let i = 0; i < tools.length; i++) {
          const item = tools[i]!;
          if (
            item.hideWhenMissingScope &&
            item.requiredScopes &&
            checkScopes(item.requiredScopes).length > 0
          ) {
            continue;
          }
          const resolved =
            typeof item.target === "function" ? item.target(principal) : item.target;
          if (resolved !== undefined) {
            const key = `t_${i}`;
            checksRecord[key] = resolved as BatchCanEntry<S>;
            indexToKey.set(i, key);
          }
        }

        const results =
          indexToKey.size > 0 ? await batchCan(checksRecord, opts) : undefined;

        const out: typeof tools[number][] = [];
        for (let i = 0; i < tools.length; i++) {
          const item = tools[i]!;
          if (
            item.hideWhenMissingScope &&
            item.requiredScopes &&
            checkScopes(item.requiredScopes).length > 0
          ) {
            continue;
          }
          const key = indexToKey.get(i);
          if (key === undefined || results?.[key] === true) {
            out.push(item);
          }
        }
        return out;
      },

      guardTool: (policy, handler) => async (args) => {
        const extraCtx = policy.context?.(args, principal);
        const contextualTuples = policy.contextualTuples?.(args, principal);
        const callOpts = {
          ...(extraCtx !== undefined ? { context: extraCtx } : {}),
          ...(contextualTuples !== undefined ? { contextualTuples } : {}),
        };

        const toolTarget =
          typeof policy.tool === "function" ? policy.tool(args, principal) : policy.tool;
        if (toolTarget !== undefined) {
          await assertFn(toolTarget as any, callOpts as any);
        }

        const resourceTargets = normalizeTargets(policy.resource?.(args, principal));
        for (const target of resourceTargets) {
          await assertFn(target as any, callOpts as any);
        }

        if (policy.requiredScopes && policy.requiredScopes.length > 0) {
          requireScopes(...policy.requiredScopes);
        }

        return handler(args, session);
      },

      guardResource: (policy, handler) => async (input) => {
        const extraCtx = policy.context?.(input, principal);
        const contextualTuples = policy.contextualTuples?.(input, principal);
        const callOpts = {
          ...(extraCtx !== undefined ? { context: extraCtx } : {}),
          ...(contextualTuples !== undefined ? { contextualTuples } : {}),
        };

        const targets = normalizeTargets(policy.target(input, principal));
        for (const target of targets) {
          await assertFn(target as any, callOpts as any);
        }

        if (policy.requiredScopes && policy.requiredScopes.length > 0) {
          requireScopes(...policy.requiredScopes);
        }

        return handler(input, session);
      },

      listAuthorizedResources: async (target, mapObject, opts) => {
        const res = await listObjects(target, opts);
        return Promise.all(res.objects.map((ref) => mapObject(ref.id, ref)));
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
