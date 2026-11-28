import * as SecureRandom from "effect/crypto/SecureRandom";
import * as Signature from "effect/crypto/Signature";
import type * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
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

export const DEFAULT_MAX_TOKEN_LENGTH = 16_384;

export interface OidcJwksConfig {
  /** Expected `iss` claim (and OIDC Discovery base URL when `jwksUri`/`keySet` are omitted). */
  readonly issuer: string;
  /** Expected `aud` claim (single audience or list where any match succeeds). */
  readonly audience?: string | readonly string[];
  /** Explicit HTTPS JWKS URL (e.g. Better Auth `/api/auth/jwks` or IdP `/.well-known/jwks.json`). */
  readonly jwksUri?: string;
  /** Optional static public JWKS (skips network fetches; useful for air-gapped deployments/tests). */
  readonly keySet?: Jwks.KeySet;
  /** Asymmetric signature allowlist. Defaults to standard RSA/ECDSA/EdDSA algorithms (never HS* or none). */
  readonly algorithms?: readonly Jwk.AsymmetricAlgorithm[];
  /** Clock skew tolerance for `exp`, `nbf`, `iat`. Defaults to 5 seconds. */
  readonly clockTolerance?: Duration.Input;
  /** Required registered claims. Defaults to `["exp"]`. */
  readonly requiredClaims?: readonly (keyof Jwt.RegisteredClaims)[];
  /** Maximum bearer token byte length checked before parsing/verifying. Defaults to 16384. */
  readonly maxTokenLength?: number;
  /** Remote JWKS cache TTL. Defaults to 10 minutes. */
  readonly timeToLive?: Duration.Input;
  /** Minimum cooldown between remote JWKS refetches on unknown `kid`. Defaults to 30 seconds. */
  readonly cooldown?: Duration.Input;
  /** Optional custom Fetch implementation (e.g. service bindings or tests). */
  readonly fetch?: typeof globalThis.fetch;
}

export interface OidcTokenVerifier {
  /** Verify a bearer JWT; returns validated `RegisteredClaims` or `undefined` if invalid. */
  readonly verify: (token: string) => Promise<Jwt.RegisteredClaims | undefined>;
  /** Effectful JWT verification preserving typed `JoseError` / `SchemaError`. */
  readonly verifyEffect: (
    token: string,
  ) => Effect.Effect<Jwt.RegisteredClaims, JoseError.JoseError | Schema.SchemaError>;
  /** Release the underlying runtime and cancel any in-flight JWKS fetches. */
  readonly dispose: () => Promise<void>;
}

const DiscoveryDocumentSchema = Schema.Struct({
  issuer: Schema.optionalKey(Schema.String),
  jwks_uri: Schema.String,
});

/**
 * Create an OIDC + JWKS JWT verifier backed by Effect 4's native `effect/jose`
 * (`Jwks.makeRemote` / `Jwks.makeLocal` + `Jwt.verifyWithKeySet`).
 *
 * Security invariants:
 * - Rejects tokens exceeding `maxTokenLength` before parsing.
 * - Rejects symmetric (`HS*`) and `none` algorithms (asymmetric allowlist only).
 * - Disables HTTP redirects (`redirect: "manual"`) on discovery and JWKS fetches.
 * - Coalesces concurrent JWKS fetches and rate-limits unknown-`kid` refreshes via `cooldown`.
 */
export function createOidcJwksVerifier(config: OidcJwksConfig): OidcTokenVerifier {
  const maxTokenLength = config.maxTokenLength ?? DEFAULT_MAX_TOKEN_LENGTH;
  const algorithms = config.algorithms ?? DEFAULT_OIDC_ALGORITHMS;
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
                  const discoveryUrl = `${config.issuer.replace(/\/$/, "")}/.well-known/openid-configuration`;
                  const res = await fetchImpl(discoveryUrl, {
                    method: "GET",
                    headers: { accept: "application/json" },
                    redirect: "manual",
                  });
                  if (res.status !== 200) {
                    throw new Error(`OIDC discovery failed with status ${res.status}`);
                  }
                  const raw = (await res.json()) as unknown;
                  const doc = Schema.decodeUnknownSync(DiscoveryDocumentSchema)(raw);
                  if (doc.issuer !== undefined && doc.issuer !== config.issuer) {
                    throw new Error(
                      `OIDC discovery issuer mismatch: expected '${config.issuer}', got '${doc.issuer}'`,
                    );
                  }
                  jwksUrl = doc.jwks_uri;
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

  const verifyEffect: OidcTokenVerifier["verifyEffect"] = (token) =>
    Effect.suspend(() => {
      if (!token || token.length > maxTokenLength) {
        return Effect.fail(
          new JoseError.JoseError({
            reason: new JoseError.InvalidToken({
              description: `Bearer token length exceeds maximum allowed (${maxTokenLength})`,
            }),
          }),
        );
      }
      return Effect.tryPromise({
        try: () =>
          runtime.runPromise(
            Jwt.verifyWithKeySet(Jwt.RegisteredClaims, token, {
              algorithms,
              issuer: config.issuer,
              ...(config.audience !== undefined ? { audience: config.audience } : {}),
              clockTolerance,
              requiredClaims,
            }),
          ),
        catch: (e) =>
          e instanceof JoseError.JoseError || Schema.isSchemaError(e)
            ? e
            : new JoseError.JoseError({
                reason: new JoseError.InvalidToken({
                  description: e instanceof Error ? e.message : String(e),
                }),
              }),
      }).pipe(Effect.map((verified) => verified.registeredClaims));
    });

  return {
    verifyEffect,
    verify: async (token) => {
      if (!token || token.length > maxTokenLength) return undefined;
      try {
        const verified = await runtime.runPromise(
          Jwt.verifyWithKeySet(Jwt.RegisteredClaims, token, {
            algorithms,
            issuer: config.issuer,
            ...(config.audience !== undefined ? { audience: config.audience } : {}),
            clockTolerance,
            requiredClaims,
          }),
        );
        return verified.registeredClaims;
      } catch {
        return undefined;
      }
    },
    dispose: () => runtime.dispose(),
  };
}
