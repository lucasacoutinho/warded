// Pure Web Fetch OpenFGA 1.1 HTTP server & client for Warded (`@lucasacoutinho/warded/http`). Zero `effect` imports.
// For native Effect v4 `HttpApi` & `HttpApiClient`, import from `@lucasacoutinho/warded/http/effect`.

export * as Http from "./handler.ts";

export {
  MAX_HTTP_BATCH_CHECK_SIZE,
  MAX_HTTP_BODY_BYTES,
  WardedHttpClientError,
  client,
  make,
  openApi,
  type HttpClientOptions,
  type HttpHandlerOptions,
  type WardedHttpApp,
} from "./handler.ts";

export {
  DEFAULT_DISCOVERY_TIMEOUT_MS,
  DEFAULT_JWKS_COOLDOWN_MS,
  DEFAULT_JWKS_TTL_MS,
  DEFAULT_MAX_TOKEN_LENGTH,
  DEFAULT_OIDC_ALGORITHMS,
  createBearerAuthenticator,
  createOidcJwksVerifier,
  type BearerAuthenticator,
  type JwkKey,
  type JwkKeySet,
  type JwtRegisteredClaims,
  type OidcAsymmetricAlgorithm,
  type OidcJwksConfig,
  type OidcTokenVerifier,
  type OidcVerifyResult,
  type WardedAuthErrorEvent,
  type WardedHttpAuthOptions,
} from "./auth.ts";
