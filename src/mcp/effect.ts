// Native Effect v4 MCP authorization helpers (`@lucasacoutinho/warded/mcp/effect`).

import * as Effect from "effect/Effect";
import { Warded, type EffectWardedClient } from "../effect/service.ts";
import {
  McpInsufficientScopeError,
  ModelParseError,
  ModelValidationError,
  ResolutionTooComplexError,
  StoreError,
  UnauthorizedError,
  WardedValidationError,
} from "../errors.ts";
import type { OidcTokenVerifier } from "../http/auth.ts";
import type { BatchCanEntry, CheckResponse } from "../runtime.ts";
import type {
  EntityRelationHandle,
  ObjectRelationTarget,
  SchemaRelationName,
  SchemaTypesWithRelations,
  WardedSchema,
} from "../schema.ts";
import type { ObjectRef } from "../types.ts";
import {
  buildMcpContext,
  extractAuthToken,
  principalFromAuthInfo,
  principalFromClaims,
  type AnySchemaTarget,
  type McpAccessTokenClaims,
  type McpAuthInfoLike,
  type McpBatchCallOptions,
  type McpCheckCallOptions,
  type McpListCallOptions,
  type McpPrincipal,
  type McpResourceGuardPolicy,
  type McpToolGuardPolicy,
  type McpToolPolicy,
  type ResolveMcpPrincipalOptions,
} from "./authz.ts";

export { McpInsufficientScopeError } from "../errors.ts";

export {
  buildMcpContext,
  extractAuthToken,
  isMcpPrincipal,
  parseScopes,
  principalFromAuthInfo,
  principalFromClaims,
  toMcpAuthInfo,
  toScopeChallenge,
  type AnySchemaTarget,
  type McpAccessTokenClaims,
  type McpAuthInfoLike,
  type McpPrincipal,
  type McpResourceGuardPolicy,
  type McpScopeChallenge,
  type McpToolGuardPolicy,
  type McpToolPolicy,
  type ResolveMcpPrincipalOptions,
} from "./authz.ts";

export {
  betterAuthMcpEntities,
  betterAuthMcpSchema,
  mcpConditions,
  mcpEntities,
  mcpSchema,
} from "./schema.ts";

export type EffectMcpCheckError =
  | WardedValidationError
  | ResolutionTooComplexError
  | ModelParseError
  | ModelValidationError
  | StoreError;

export type EffectMcpGuardError =
  | UnauthorizedError
  | McpInsufficientScopeError
  | EffectMcpCheckError;

export interface EffectMcpAuthorizerOptions extends ResolveMcpPrincipalOptions {
  readonly userType?: string;
  readonly resolveContext?: (
    principal: McpPrincipal,
    info: { readonly tenantId: string },
  ) => Effect.Effect<Readonly<Record<string, unknown>> | undefined, StoreError>;
  readonly now?: () => Date;
  readonly isScopeSatisfied?: (requiredScope: string, grantedScopes: ReadonlySet<string>) => boolean;
}

export interface EffectMcpSessionAuthz<S extends WardedSchema<any, any>> {
  readonly principal: McpPrincipal;
  readonly tenantId: string;
  readonly userRef: string;
  readonly schema: S;
  readonly entities: S["entities"];
  readonly conditions: S["conditions"];

  readonly checkScopes: (requiredScopes: readonly string[]) => readonly string[];
  readonly requireScopes: (
    ...requiredScopes: readonly string[]
  ) => Effect.Effect<void, McpInsufficientScopeError>;

  readonly can: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    target: ObjectRelationTarget<T, R>,
    options?: Omit<McpCheckCallOptions<S, T, R>, "signal">,
  ) => Effect.Effect<boolean, EffectMcpCheckError>;

  readonly check: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    target: ObjectRelationTarget<T, R>,
    options?: Omit<McpCheckCallOptions<S, T, R>, "signal">,
  ) => Effect.Effect<CheckResponse, EffectMcpCheckError>;

  readonly assert: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    target: ObjectRelationTarget<T, R>,
    options?: Omit<McpCheckCallOptions<S, T, R>, "signal">,
  ) => Effect.Effect<CheckResponse, UnauthorizedError | EffectMcpCheckError>;

  readonly allowed: EffectMcpSessionAuthz<S>["assert"];

  readonly batchCan: <const TTargets extends Readonly<Record<string, BatchCanEntry<S>>>>(
    targets: TTargets,
    options?: Omit<McpBatchCallOptions<S>, "signal">,
  ) => Effect.Effect<{ readonly [K in keyof TTargets]: boolean }, EffectMcpCheckError>;

  readonly listObjects: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
  >(
    target: EntityRelationHandle<T, R> | { readonly type: T; readonly relation: R },
    options?: Omit<McpListCallOptions<S, T, R>, "signal">,
  ) => Effect.Effect<
    {
      readonly ids: readonly string[];
      readonly objects: readonly ObjectRef<T>[];
      readonly consistencyToken: number;
    },
    EffectMcpCheckError
  >;

  readonly filterTools: <TTool extends McpToolPolicy<S>>(
    tools: readonly TTool[],
    options?: Omit<McpBatchCallOptions<S>, "signal">,
  ) => Effect.Effect<readonly TTool[], EffectMcpCheckError>;

  readonly guardTool: <TArgs, A, E, R>(
    policy: McpToolGuardPolicy<S, TArgs>,
    handler: (args: TArgs, authz: EffectMcpSessionAuthz<S>) => Effect.Effect<A, E, R>,
  ) => (args: TArgs) => Effect.Effect<A, E | EffectMcpGuardError, R>;

  readonly guardResource: <TInput, A, E, R>(
    policy: McpResourceGuardPolicy<S, TInput>,
    handler: (input: TInput, authz: EffectMcpSessionAuthz<S>) => Effect.Effect<A, E, R>,
  ) => (input: TInput) => Effect.Effect<A, E | EffectMcpGuardError, R>;

  readonly listAuthorizedResources: <
    T extends SchemaTypesWithRelations<S>,
    R extends SchemaRelationName<S, T>,
    TResource,
    E = never,
    Env = never,
  >(
    target: EntityRelationHandle<T, R> | { readonly type: T; readonly relation: R },
    mapObject: (id: string, ref: ObjectRef<T>) => TResource | Effect.Effect<TResource, E, Env>,
    options?: Omit<McpListCallOptions<S, T, R>, "signal">,
  ) => Effect.Effect<readonly TResource[], E | EffectMcpCheckError, Env>;
}

export interface EffectMcpAuthorizer<S extends WardedSchema<any, any>> {
  readonly schema: S;
  readonly entities: S["entities"];
  readonly conditions: S["conditions"];
  readonly client: EffectWardedClient<S>;
  readonly forPrincipal: (
    principal: McpPrincipal,
    options?: { readonly tenantId?: string },
  ) => Effect.Effect<EffectMcpSessionAuthz<S>, WardedValidationError>;
  readonly forClaims: (
    claims: McpAccessTokenClaims | null | undefined,
    options?: ResolveMcpPrincipalOptions & { readonly tenantId?: string },
  ) => Effect.Effect<EffectMcpSessionAuthz<S>, UnauthorizedError | WardedValidationError>;
  readonly forAuthInfo: (
    authInfo: McpAuthInfoLike | null | undefined,
    options?: ResolveMcpPrincipalOptions & { readonly tenantId?: string },
  ) => Effect.Effect<EffectMcpSessionAuthz<S>, UnauthorizedError | WardedValidationError>;
  readonly verifyRequest: (
    request: Request,
    verifier: OidcTokenVerifier,
    options?: ResolveMcpPrincipalOptions & { readonly tenantId?: string },
  ) => Effect.Effect<EffectMcpSessionAuthz<S>, UnauthorizedError | WardedValidationError | StoreError>;
}

const nonEmpty = (value: unknown): string | undefined =>
  typeof value === "string" && value.trim().length > 0 ? value.trim() : undefined;

const normalizeTargets = <S extends WardedSchema<any, any>>(
  input: AnySchemaTarget<S> | readonly AnySchemaTarget<S>[] | undefined,
): readonly AnySchemaTarget<S>[] => {
  if (input === undefined) return [];
  return Array.isArray(input) ? input : [input as AnySchemaTarget<S>];
};

const computeMissingScopes = (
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

export function fromClient<S extends WardedSchema<any, any>>(
  client: EffectWardedClient<S>,
  options?: EffectMcpAuthorizerOptions,
): EffectMcpAuthorizer<S> {
  const userType = options?.userType ?? "user";

  const forPrincipal: EffectMcpAuthorizer<S>["forPrincipal"] = (principal, override) =>
    Effect.gen(function* () {
      const tenantId =
        nonEmpty(override?.tenantId) ??
        nonEmpty(principal.tenantId) ??
        nonEmpty(options?.defaultTenantId);
      if (!tenantId) {
        return yield* Effect.fail(
          new WardedValidationError({
            code: 2000,
            message:
              "Missing MCP tenantId: include a tenant/organization claim on the token, pass tenantId, or configure defaultTenantId",
          }),
        );
      }

      const userRef = `${userType}:${principal.userId}`;
      const tenant = client.tenant(tenantId);

      const resolveMergedContext = (
        callContext?: Readonly<Record<string, unknown>>,
      ): Effect.Effect<Readonly<Record<string, unknown>>, StoreError> =>
        Effect.gen(function* () {
          const serverCtx = options?.resolveContext
            ? yield* options.resolveContext(principal, { tenantId })
            : undefined;
          return buildMcpContext(principal, {
            ...(options?.now ? { now: options.now } : {}),
            extraContext: {
              ...(callContext ?? {}),
              ...(serverCtx ?? {}),
            },
          });
        });

      const checkScopes = (requiredScopes: readonly string[]): readonly string[] =>
        computeMissingScopes(requiredScopes, principal.scopes, options?.isScopeSatisfied);

      const requireScopes = (
        ...requiredScopes: readonly string[]
      ): Effect.Effect<void, McpInsufficientScopeError> => {
        const missingScopes = checkScopes(requiredScopes);
        if (missingScopes.length === 0) return Effect.void;
        return Effect.fail(
          new McpInsufficientScopeError({
            requiredScopes,
            missingScopes,
            grantedScopes: principal.scopes,
          }),
        );
      };

      const can: EffectMcpSessionAuthz<S>["can"] = (target, opts) =>
        resolveMergedContext(opts?.context).pipe(
          Effect.flatMap((context) =>
            tenant.can(userRef as any, target, {
              ...(opts ?? {}),
              context: context as any,
            }),
          ),
        );

      const check: EffectMcpSessionAuthz<S>["check"] = (target, opts) =>
        resolveMergedContext(opts?.context).pipe(
          Effect.flatMap((context) =>
            tenant.check(userRef as any, target, {
              ...(opts ?? {}),
              context: context as any,
            }),
          ),
        );

      const assertFn: EffectMcpSessionAuthz<S>["assert"] = (target, opts) =>
        resolveMergedContext(opts?.context).pipe(
          Effect.flatMap((context) =>
            tenant.assert(userRef as any, target, {
              ...(opts ?? {}),
              context: context as any,
            }),
          ),
        );

      const batchCan: EffectMcpSessionAuthz<S>["batchCan"] = (targets, opts) =>
        resolveMergedContext(opts?.context).pipe(
          Effect.flatMap((context) =>
            tenant.batchCan(userRef as any, targets, {
              ...(opts ?? {}),
              context: context as any,
            }),
          ),
        );

      const listObjects: EffectMcpSessionAuthz<S>["listObjects"] = (target, opts) =>
        resolveMergedContext(opts?.context).pipe(
          Effect.flatMap((context) =>
            tenant.listObjects(userRef as any, target, {
              ...(opts ?? {}),
              context: context as any,
            }),
          ),
        );

      const session: EffectMcpSessionAuthz<S> = {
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

        filterTools: (tools, opts) =>
          Effect.gen(function* () {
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
              indexToKey.size > 0 ? yield* batchCan(checksRecord, opts) : undefined;

            const out: (typeof tools)[number][] = [];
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
          }),

        guardTool: (policy, handler) => (args) =>
          Effect.gen(function* () {
            const extraCtx = policy.context?.(args, principal);
            const contextualTuples = policy.contextualTuples?.(args, principal);
            const callOpts = {
              ...(extraCtx !== undefined ? { context: extraCtx } : {}),
              ...(contextualTuples !== undefined ? { contextualTuples } : {}),
            };

            const toolTarget =
              typeof policy.tool === "function" ? policy.tool(args, principal) : policy.tool;
            if (toolTarget !== undefined) {
              yield* assertFn(toolTarget as any, callOpts as any);
            }

            const resourceTargets = normalizeTargets(policy.resource?.(args, principal));
            for (const target of resourceTargets) {
              yield* assertFn(target as any, callOpts as any);
            }

            if (policy.requiredScopes && policy.requiredScopes.length > 0) {
              yield* requireScopes(...policy.requiredScopes);
            }

            return yield* handler(args, session);
          }),

        guardResource: (policy, handler) => (input) =>
          Effect.gen(function* () {
            const extraCtx = policy.context?.(input, principal);
            const contextualTuples = policy.contextualTuples?.(input, principal);
            const callOpts = {
              ...(extraCtx !== undefined ? { context: extraCtx } : {}),
              ...(contextualTuples !== undefined ? { contextualTuples } : {}),
            };

            const targets = normalizeTargets(policy.target(input, principal));
            for (const target of targets) {
              yield* assertFn(target as any, callOpts as any);
            }

            if (policy.requiredScopes && policy.requiredScopes.length > 0) {
              yield* requireScopes(...policy.requiredScopes);
            }

            return yield* handler(input, session);
          }),

        listAuthorizedResources: (target, mapObject, opts) =>
          Effect.gen(function* () {
            const res = yield* listObjects(target, opts);
            const out: any[] = [];
            for (const ref of res.objects) {
              const mapped = mapObject(ref.id, ref);
              out.push(Effect.isEffect(mapped) ? yield* mapped : mapped);
            }
            return out;
          }),
      };

      return session;
    });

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
    forClaims: (claims, override) =>
      Effect.try({
        try: () => principalFromClaims(claims, mergePrincipalOptions(override)),
        catch: (err) =>
          err instanceof UnauthorizedError
            ? err
            : new UnauthorizedError({
                user: "user:anonymous",
                relation: "authenticate",
                object: "mcp:token",
                message: err instanceof Error ? err.message : String(err),
              }),
      }).pipe(
        Effect.flatMap((principal) =>
          forPrincipal(
            principal,
            override?.tenantId !== undefined ? { tenantId: override.tenantId } : undefined,
          ),
        ),
      ),
    forAuthInfo: (authInfo, override) =>
      Effect.try({
        try: () => principalFromAuthInfo(authInfo, mergePrincipalOptions(override)),
        catch: (err) =>
          err instanceof UnauthorizedError
            ? err
            : new UnauthorizedError({
                user: "user:anonymous",
                relation: "authenticate",
                object: "mcp:request",
                message: err instanceof Error ? err.message : String(err),
              }),
      }).pipe(
        Effect.flatMap((principal) =>
          forPrincipal(
            principal,
            override?.tenantId !== undefined ? { tenantId: override.tenantId } : undefined,
          ),
        ),
      ),
    verifyRequest: (request, verifier, override) =>
      Effect.gen(function* () {
        const token = extractAuthToken(request);
        if (!token) {
          return yield* Effect.fail(
            new UnauthorizedError({
              user: "user:anonymous",
              relation: "authenticate",
              object: "mcp:request",
              message: "Missing Authorization bearer token on MCP request",
            }),
          );
        }
        const verifyRes = yield* Effect.tryPromise({
          try: () => verifier.verifyResult(token),
          catch: (cause) =>
            new StoreError({
              message: `OIDC token verification failed: ${cause instanceof Error ? cause.message : String(cause)}`,
              cause,
            }),
        });
        if (!verifyRes.ok) {
          return yield* Effect.fail(
            new UnauthorizedError({
              user: "user:anonymous",
              relation: "authenticate",
              object: "mcp:request",
              message: verifyRes.message,
            }),
          );
        }
        const principal = yield* Effect.try({
          try: () => principalFromClaims(verifyRes.claims, mergePrincipalOptions(override)),
          catch: (err) =>
            err instanceof UnauthorizedError
              ? err
              : new UnauthorizedError({
                  user: "user:anonymous",
                  relation: "authenticate",
                  object: "mcp:token",
                  message: err instanceof Error ? err.message : String(err),
                }),
        });
        return yield* forPrincipal(
          principal,
          override?.tenantId !== undefined ? { tenantId: override.tenantId } : undefined,
        );
      }),
  };
}

/**
 * Effect namespace mirroring `Warded.forSchema(...)` for MCP authorization.
 */
export const WardedMcp = {
  fromClient,
  forSchema: <S extends WardedSchema<any, any>>(
    schema: S,
    options?: EffectMcpAuthorizerOptions,
  ): Effect.Effect<EffectMcpAuthorizer<S>, never, Warded> =>
    Effect.map(Warded.forSchema(schema), (client) => fromClient(client, options)),
} as const;
