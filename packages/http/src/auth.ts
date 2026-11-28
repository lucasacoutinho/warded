import * as Cause from "effect/Cause";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as Signature from "effect/crypto/Signature";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import { FetchHttpClient } from "effect/http";
import { JoseError, type Jwk, Jwks, Jwt } from "effect/jose";
import * as Layer from "effect/Layer";
import * as ManagedRuntime from "effect/ManagedRuntime";
import * as Schema from "effect/Schema";
import * as Scope from "effect/Scope";

export const DEFAULT_OIDC_ALGORITHMS: readonly Jwk.AsymmetricAlgorithm[] = [
  "RS256",
  "RS384",
  "RS512",
  "PS256",
  "PS384",
  "PS512",
  "ES256",
  "ES384",
  "ES512",
  "EdDSA",
];

const ALLOWED_ASYMMETRIC_ALGS = new Set<string>(DEFAULT_OIDC_ALGORITHMS);

export const DEFAULT_MAX_TOKEN_LENGTH = 16_384;
export const DEFAULT_DISCOVERY_TIMEOUT_MS = 10_000;

export interface OidcJwksConfig {
  /** Expected `iss` claim (and OIDC Discovery base URL when `jwksUri`/`keySet` are omitted). Must use `https:` unless `allowInsecureHttp` is enabled. */
  readonly issuer: string;
  /** Expected `aud` claim (required to prevent confused-deputy token acceptance across services). */
  readonly audience: string | readonly string[];
  /** Explicit HTTPS JWKS URL (e.g. Better Auth `/api/auth/jwks` or IdP `/.well-known/jwks.json`). */
  readonly jwksUri?: string;
  /** Optional static public JWKS (skips network fetches; for air-gapped deployments or tests). */
  readonly keySet?: Jwks.KeySet;
  /** Asymmetric signature allowlist. Defaults to standard RSA/ECDSA/EdDSA algorithms (never HS* or none). */
  readonly algorithms?: readonly Jwk.AsymmetricAlgorithm[];
  /** Clock skew tolerance for `exp`, `nbf`, `iat`. Defaults to 5 seconds. */
  readonly clockTolerance?: Duration.Input;
  /** Required registered claims. Defaults to `["exp"]`. */
  readonly requiredClaims?: readonly (keyof Jwt.RegisteredClaims)[];
  /** Maximum bearer token UTF-8 byte length checked before parsing/verifying. Defaults to 16384. */
  readonly maxTokenLength?: number;
  /** Remote JWKS cache TTL. Defaults to 10 minutes. */
  readonly timeToLive?: Duration.Input;
  /** Minimum cooldown between remote JWKS refetches on unknown `kid`. Defaults to 30 seconds. */
  readonly cooldown?: Duration.Input;
  /** Discovery fetch timeout in milliseconds. Defaults to 10000. */
  readonly discoveryTimeoutMs?: number;
  /** Allow plain `http:` URLs for issuer/JWKS (strictly for local dev/testing; defaults to `false`). */
  readonly allowInsecureHttp?: boolean;
  /** Optional custom Fetch implementation (e.g. service bindings or tests). */
  readonly fetch?: typeof globalThis.fetch;
}

export type OidcVerifyResult =
  | { readonly ok: true; readonly claims: Jwt.RegisteredClaims }
  | { readonly ok: false; readonly kind: "invalid"; readonly message: string }
  | { readonly ok: false; readonly kind: "unavailable"; readonly message: string; readonly cause?: unknown };

export interface OidcTokenVerifier {
  /**
   * Verify a bearer JWT; returns validated `RegisteredClaims` or `undefined` when credentials are invalid.
   * Throws on verification infrastructure outages (discovery/JWKS unavailable) so callers can surface HTTP 503.
   */
  readonly verify: (token: string) => Promise<Jwt.RegisteredClaims | undefined>;
  /** Typed verification result distinguishing invalid credentials (`invalid`) from IdP/JWKS outages (`unavailable`). */
  readonly verifyResult: (token: string) => Promise<OidcVerifyResult>;
  /** Effectful JWT verification preserving typed `JoseError` / `SchemaError`. */
  readonly verifyEffect: (
    token: string,
  ) => Effect.Effect<Jwt.RegisteredClaims, JoseError.JoseError | Schema.SchemaError>;
  /** Release the underlying runtime and cancel any in-flight JWKS fetches. */
  readonly dispose: () => Promise<void>;
}

const DiscoveryDocumentSchema = Schema.Struct({
  issuer: Schema.String,
  jwks_uri: Schema.String,
});

const utf8ByteLength = (s: string): number => new TextEncoder().encode(s).byteLength;

const validateRemoteUrl = (raw: string, label: string, allowInsecureHttp: boolean): string => {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error(`Invalid OIDC ${label} URL '${raw}'`);
  }
  const protocolOk = parsed.protocol === "https:" || (allowInsecureHttp && parsed.protocol === "http:");
  if (!protocolOk) {
    throw new Error(
      `OIDC ${label} URL '${raw}' must use https: (set allowInsecureHttp: true only for local testing)`,
    );
  }
  if (parsed.username || parsed.password) {
    throw new Error(`OIDC ${label} URL must not embed credentials`);
  }
  return parsed.href;
};

const isKeySetUnavailableError = (err: unknown): boolean =>
  err instanceof JoseError.JoseError && err.reason instanceof JoseError.KeySetUnavailable;

/**
 * Create an OIDC + JWKS JWT verifier backed by Effect 4's native `effect/jose`
 * (`Jwks.makeRemote` / `Jwks.makeLocal` + `Jwt.verifyWithKeySet`).
 *
 * Security invariants:
 * - Requires explicit `audience` and exact `issuer` validation.
 * - Requires `https:` URLs for discovery and remote JWKS fetches by default.
 * - Rejects tokens exceeding `maxTokenLength` UTF-8 bytes before parsing.
 * - Rejects symmetric (`HS*`) and `none` algorithms at construction time.
 * - Disables HTTP redirects (`redirect: "manual"`) and bounds discovery fetches with `AbortSignal.timeout`.
 * - Coalesces concurrent JWKS fetches and rate-limits unknown-`kid` refreshes via `cooldown`.
 */
export function createOidcJwksVerifier(config: OidcJwksConfig): OidcTokenVerifier {
  const allowInsecureHttp = config.allowInsecureHttp ?? false;

  if (!config.issuer || !config.issuer.trim()) {
    throw new Error("OIDC config requires a non-empty 'issuer'");
  }
  if (!config.keySet) {
    validateRemoteUrl(config.issuer, "issuer", allowInsecureHttp);
  }
  if (config.jwksUri !== undefined) {
    validateRemoteUrl(config.jwksUri, "jwksUri", allowInsecureHttp);
  }

  const audience = config.audience;
  const audienceValid =
    typeof audience === "string"
      ? audience.trim().length > 0
      : Array.isArray(audience) &&
        audience.length > 0 &&
        audience.every((a) => typeof a === "string" && a.trim().length > 0);
  if (!audienceValid) {
    throw new Error("OIDC config requires a non-empty 'audience' string or non-empty string array");
  }

  const algorithms = config.algorithms ?? DEFAULT_OIDC_ALGORITHMS;
  if (algorithms.length === 0) {
    throw new Error("OIDC config 'algorithms' must contain at least one asymmetric algorithm");
  }
  for (const alg of algorithms) {
    if (!ALLOWED_ASYMMETRIC_ALGS.has(alg)) {
      throw new Error(
        `Disallowed OIDC signature algorithm '${String(alg)}': only asymmetric algorithms (${DEFAULT_OIDC_ALGORITHMS.join(", ")}) are permitted`,
      );
    }
  }

  const maxTokenLength = config.maxTokenLength ?? DEFAULT_MAX_TOKEN_LENGTH;
  const discoveryTimeoutMs = config.discoveryTimeoutMs ?? DEFAULT_DISCOVERY_TIMEOUT_MS;
  const requiredClaims = config.requiredClaims ?? (["exp"] as const);
  const clockTolerance = config.clockTolerance ?? "5 seconds";
  const fetchImpl = config.fetch ?? globalThis.fetch;

  const baseFetchLayer = FetchHttpClient.layer.pipe(
    Layer.provide(Layer.succeed(FetchHttpClient.Fetch, fetchImpl)),
    Layer.provide(Layer.succeed(FetchHttpClient.RequestInit, { redirect: "manual" })),
  );
  const cryptoLayer = Signature.layerWebCrypto.pipe(Layer.provide(SecureRandom.layerWebCrypto));

  const jwksLayer: Layer.Layer<Jwks.Jwks, JoseError.JoseError> = config.keySet
    ? Jwks.layerLocal(config.keySet)
    : Layer.effect(
        Jwks.Jwks,
        Effect.gen(function* () {
          const scope = yield* Scope.Scope;
          let resolvedJwks: Jwks.Jwks["Service"] | undefined;
          let inFlight: Promise<Jwks.Jwks["Service"]> | undefined;

          const getService = async (): Promise<Jwks.Jwks["Service"]> => {
            if (resolvedJwks) return resolvedJwks;
            if (!inFlight) {
              inFlight = (async () => {
                let jwksUrl = config.jwksUri;
                if (!jwksUrl) {
                  const discoveryUrl = validateRemoteUrl(
                    `${config.issuer.replace(/\/$/, "")}/.well-known/openid-configuration`,
                    "discovery",
                    allowInsecureHttp,
                  );
                  const res = await fetchImpl(discoveryUrl, {
                    method: "GET",
                    headers: { accept: "application/json" },
                    redirect: "manual",
                    signal: AbortSignal.timeout(discoveryTimeoutMs),
                  });
                  if (res.status !== 200) {
                    throw new Error(`OIDC discovery failed with status ${res.status}`);
                  }
                  const raw = (await res.json()) as unknown;
                  const doc = Schema.decodeUnknownSync(DiscoveryDocumentSchema)(raw);
                  if (doc.issuer !== config.issuer) {
                    throw new Error(
                      `OIDC discovery issuer mismatch: expected '${config.issuer}', got '${doc.issuer}'`,
                    );
                  }
                  jwksUrl = validateRemoteUrl(doc.jwks_uri, "discovered jwks_uri", allowInsecureHttp);
                }

                const svc = await Effect.runPromise(
                  Jwks.makeRemote({
                    url: jwksUrl,
                    ...(config.timeToLive !== undefined ? { timeToLive: config.timeToLive } : {}),
                    ...(config.cooldown !== undefined ? { cooldown: config.cooldown } : {}),
                  }).pipe(
                    Effect.provide(baseFetchLayer),
                    Effect.provideService(Scope.Scope, scope),
                  ),
                );
                resolvedJwks = svc;
                return svc;
              })().catch((err) => {
                inFlight = undefined;
                throw err;
              });
            }
            return inFlight;
          };

          return {
            resolve: (selection) =>
              Effect.tryPromise({
                try: () => getService(),
                catch: (cause) =>
                  new JoseError.JoseError({
                    reason: new JoseError.KeySetUnavailable({
                      description: cause instanceof Error ? cause.message : String(cause),
                      cause,
                    }),
                  }),
              }).pipe(Effect.flatMap((svc) => svc.resolve(selection))),
          };
        }),
      );

  const runtimeLayer = Layer.mergeAll(cryptoLayer, jwksLayer);
  const runtime = ManagedRuntime.make(runtimeLayer);

  const runVerifyUnwrapped = async (token: string): Promise<Jwt.RegisteredClaims> => {
    const exit = await runtime.runPromiseExit(
      Jwt.verifyWithKeySet(Jwt.RegisteredClaims, token, {
        algorithms,
        issuer: config.issuer,
        audience,
        clockTolerance,
        requiredClaims,
      }),
    );
    if (Exit.isSuccess(exit)) return exit.value.registeredClaims;
    throw Cause.squash(exit.cause);
  };

  const verifyEffect: OidcTokenVerifier["verifyEffect"] = (token) =>
    Effect.suspend(() => {
      if (!token || utf8ByteLength(token) > maxTokenLength) {
        return Effect.fail(
          new JoseError.JoseError({
            reason: new JoseError.InvalidToken({
              description: `Bearer token exceeds maximum UTF-8 byte length (${maxTokenLength})`,
            }),
          }),
        );
      }
      return Effect.tryPromise({
        try: () => runVerifyUnwrapped(token),
        catch: (e) => {
          if (e instanceof JoseError.JoseError || Schema.isSchemaError(e)) return e;
          return new JoseError.JoseError({
            reason: new JoseError.KeySetUnavailable({
              description: e instanceof Error ? e.message : String(e),
              cause: e,
            }),
          });
        },
      });
    });

  const verifyResult: OidcTokenVerifier["verifyResult"] = async (token) => {
    if (!token || utf8ByteLength(token) > maxTokenLength) {
      return {
        ok: false,
        kind: "invalid",
        message: `Bearer token missing or exceeds maximum UTF-8 byte length (${maxTokenLength})`,
      };
    }
    try {
      const claims = await runVerifyUnwrapped(token);
      return { ok: true, claims };
    } catch (err) {
      if (isKeySetUnavailableError(err)) {
        return {
          ok: false,
          kind: "unavailable",
          message: err instanceof Error ? err.message : "OIDC key set unavailable",
          cause: err,
        };
      }
      if (err instanceof JoseError.JoseError || Schema.isSchemaError(err)) {
        return {
          ok: false,
          kind: "invalid",
          message: err instanceof Error ? err.message : "Invalid JWT",
        };
      }
      return {
        ok: false,
        kind: "unavailable",
        message: err instanceof Error ? err.message : String(err),
        cause: err,
      };
    }
  };

  return {
    verifyEffect,
    verifyResult,
    verify: async (token) => {
      const res = await verifyResult(token);
      if (res.ok) return res.claims;
      if (res.kind === "unavailable") {
        throw res.cause instanceof Error ? res.cause : new Error(res.message);
      }
      return undefined;
    },
    dispose: () => runtime.dispose(),
  };
}
