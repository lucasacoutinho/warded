export type OidcAsymmetricAlgorithm =
  | "RS256"
  | "RS384"
  | "RS512"
  | "PS256"
  | "PS384"
  | "PS512"
  | "ES256"
  | "ES384"
  | "ES512"
  | "EdDSA";

export const DEFAULT_OIDC_ALGORITHMS: readonly OidcAsymmetricAlgorithm[] = [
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
export const DEFAULT_JWKS_TTL_MS = 10 * 60 * 1000;
export const DEFAULT_JWKS_COOLDOWN_MS = 30 * 1000;

export interface JwkKey extends JsonWebKey {
  readonly kid?: string;
  readonly use?: string;
  readonly alg?: string;
}

export interface JwkKeySet {
  readonly keys: readonly JwkKey[];
}

export interface JwtRegisteredClaims {
  readonly iss?: string;
  readonly sub?: string;
  readonly aud?: string | readonly string[];
  readonly exp?: number;
  readonly nbf?: number;
  readonly iat?: number;
  readonly jti?: string;
  readonly [key: string]: unknown;
}

export interface OidcJwksConfig {
  /** Expected `iss` claim (and OIDC Discovery base URL when `jwksUri`/`keySet` are omitted). Must use `https:` unless `allowInsecureHttp` is enabled. */
  readonly issuer: string;
  /** Expected `aud` claim (required to prevent confused-deputy token acceptance across services). */
  readonly audience: string | readonly string[];
  /** Explicit HTTPS JWKS URL (e.g. Better Auth `/api/auth/jwks` or IdP `/.well-known/jwks.json`). */
  readonly jwksUri?: string;
  /** Optional static public JWKS (skips network fetches; for air-gapped deployments or tests). */
  readonly keySet?: JwkKeySet;
  /** Asymmetric signature allowlist. Defaults to standard RSA/ECDSA/EdDSA algorithms (never HS* or none). */
  readonly algorithms?: readonly OidcAsymmetricAlgorithm[];
  /** Clock skew tolerance in seconds for `exp`, `nbf`, `iat`. Defaults to 5 seconds. */
  readonly clockToleranceSeconds?: number;
  /** Required registered claims. Defaults to `["exp"]`. */
  readonly requiredClaims?: readonly (keyof JwtRegisteredClaims & string)[];
  /** Maximum bearer token UTF-8 byte length checked before parsing/verifying. Defaults to 16384. */
  readonly maxTokenLength?: number;
  /** Remote JWKS cache TTL in milliseconds. Defaults to 600000 (10 minutes). */
  readonly timeToLiveMs?: number;
  /** Minimum cooldown in milliseconds between remote JWKS refetches on unknown `kid`. Defaults to 30000 (30 seconds). */
  readonly cooldownMs?: number;
  /** Discovery and JWKS fetch timeout in milliseconds. Defaults to 10000. */
  readonly discoveryTimeoutMs?: number;
  /** Allow plain `http:` URLs for issuer/JWKS (strictly for local dev/testing; defaults to `false`). */
  readonly allowInsecureHttp?: boolean;
  /** Optional custom Fetch implementation (e.g. service bindings or tests). */
  readonly fetch?: typeof globalThis.fetch;
}

export type OidcVerifyResult =
  | { readonly ok: true; readonly claims: JwtRegisteredClaims }
  | { readonly ok: false; readonly kind: "invalid"; readonly message: string }
  | { readonly ok: false; readonly kind: "unavailable"; readonly message: string; readonly cause?: unknown };

export interface OidcTokenVerifier {
  readonly verify: (token: string) => Promise<JwtRegisteredClaims | undefined>;
  readonly verifyResult: (token: string) => Promise<OidcVerifyResult>;
  readonly dispose: () => Promise<void>;
}

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder();

const utf8ByteLength = (s: string): number => utf8Encoder.encode(s).byteLength;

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

const base64UrlDecode = (segment: string): Uint8Array<ArrayBuffer> => {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) {
    throw new Error("Malformed base64url segment");
  }
  const padded = segment.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (segment.length % 4)) % 4);
  const bin = atob(padded);
  const buf = new ArrayBuffer(bin.length);
  const bytes = new Uint8Array(buf);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
};

interface WebCryptoAlgSpec {
  readonly importAlg: AlgorithmIdentifier | RsaHashedImportParams | EcKeyImportParams;
  readonly verifyAlg: AlgorithmIdentifier | RsaPssParams | EcdsaParams;
  readonly kty: string;
  readonly crv?: string;
}

const algToWebCrypto = (alg: OidcAsymmetricAlgorithm): WebCryptoAlgSpec => {
  switch (alg) {
    case "RS256":
      return { importAlg: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, verifyAlg: { name: "RSASSA-PKCS1-v1_5" }, kty: "RSA" };
    case "RS384":
      return { importAlg: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-384" }, verifyAlg: { name: "RSASSA-PKCS1-v1_5" }, kty: "RSA" };
    case "RS512":
      return { importAlg: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-512" }, verifyAlg: { name: "RSASSA-PKCS1-v1_5" }, kty: "RSA" };
    case "PS256":
      return { importAlg: { name: "RSA-PSS", hash: "SHA-256" }, verifyAlg: { name: "RSA-PSS", saltLength: 32 }, kty: "RSA" };
    case "PS384":
      return { importAlg: { name: "RSA-PSS", hash: "SHA-384" }, verifyAlg: { name: "RSA-PSS", saltLength: 48 }, kty: "RSA" };
    case "PS512":
      return { importAlg: { name: "RSA-PSS", hash: "SHA-512" }, verifyAlg: { name: "RSA-PSS", saltLength: 64 }, kty: "RSA" };
    case "ES256":
      return { importAlg: { name: "ECDSA", namedCurve: "P-256" }, verifyAlg: { name: "ECDSA", hash: "SHA-256" }, kty: "EC", crv: "P-256" };
    case "ES384":
      return { importAlg: { name: "ECDSA", namedCurve: "P-384" }, verifyAlg: { name: "ECDSA", hash: "SHA-384" }, kty: "EC", crv: "P-384" };
    case "ES512":
      return { importAlg: { name: "ECDSA", namedCurve: "P-521" }, verifyAlg: { name: "ECDSA", hash: "SHA-512" }, kty: "EC", crv: "P-521" };
    case "EdDSA":
      return { importAlg: { name: "Ed25519" }, verifyAlg: { name: "Ed25519" }, kty: "OKP", crv: "Ed25519" };
  }
};

const jwkMatchesAlg = (jwk: JwkKey, alg: OidcAsymmetricAlgorithm, spec: WebCryptoAlgSpec): boolean => {
  if (jwk.use !== undefined && jwk.use !== "sig") return false;
  if (jwk.alg !== undefined && jwk.alg !== alg) return false;
  if (jwk.kty !== spec.kty) return false;
  if (spec.crv !== undefined && jwk.crv !== spec.crv) return false;
  return true;
};

class JwksUnavailableError extends Error {
  override readonly cause?: unknown;
  constructor(message: string, cause?: unknown) {
    super(message);
    this.name = "JwksUnavailableError";
    this.cause = cause;
  }
}

/**
 * Pure Web Crypto API OIDC + JWKS JWT verifier (zero external dependencies).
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

  const audienceList = typeof config.audience === "string" ? [config.audience] : [...config.audience];
  const audienceValid =
    audienceList.length > 0 &&
    audienceList.every((a) => typeof a === "string" && a.trim().length > 0);
  if (!audienceValid) {
    throw new Error("OIDC config requires a non-empty 'audience' string or non-empty string array");
  }
  const audienceSet = new Set(audienceList);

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
  const allowedAlgSet = new Set<string>(algorithms);

  const maxTokenLength = config.maxTokenLength ?? DEFAULT_MAX_TOKEN_LENGTH;
  const discoveryTimeoutMs = config.discoveryTimeoutMs ?? DEFAULT_DISCOVERY_TIMEOUT_MS;
  const ttlMs = config.timeToLiveMs ?? DEFAULT_JWKS_TTL_MS;
  const cooldownMs = config.cooldownMs ?? DEFAULT_JWKS_COOLDOWN_MS;
  const requiredClaims = config.requiredClaims ?? (["exp"] as const);
  const clockToleranceSec = config.clockToleranceSeconds ?? 5;
  const fetchImpl = config.fetch ?? globalThis.fetch;

  let resolvedJwksUrl: string | undefined = config.jwksUri;
  let cachedKeys: readonly JwkKey[] | undefined = config.keySet ? [...config.keySet.keys] : undefined;
  let fetchedAtMs = config.keySet ? Date.now() : 0;
  let lastRefreshAttemptMs = 0;
  let inFlightFetch: Promise<readonly JwkKey[]> | undefined;
  let disposed = false;

  const importedKeyCache = new WeakMap<JwkKey, Map<string, Promise<CryptoKey>>>();

  const importPublicKey = (jwk: JwkKey, alg: OidcAsymmetricAlgorithm): Promise<CryptoKey> => {
    let byAlg = importedKeyCache.get(jwk);
    if (!byAlg) {
      byAlg = new Map();
      importedKeyCache.set(jwk, byAlg);
    }
    let promise = byAlg.get(alg);
    if (!promise) {
      const spec = algToWebCrypto(alg);
      // Strip private key components before importing as a verification key
      const { d: _d, p: _p, q: _q, dp: _dp, dq: _dq, qi: _qi, oth: _oth, ...publicJwk } = jwk;
      promise = globalThis.crypto.subtle
        .importKey("jwk", publicJwk, spec.importAlg, false, ["verify"])
        .catch((err) => {
          byAlg!.delete(alg);
          throw err;
        });
      byAlg.set(alg, promise);
    }
    return promise;
  };

  const fetchRemoteKeys = async (forceRefresh: boolean): Promise<readonly JwkKey[]> => {
    if (disposed) {
      throw new JwksUnavailableError("OIDC verifier has been disposed");
    }
    const now = Date.now();
    if (!forceRefresh && cachedKeys && now - fetchedAtMs < ttlMs) {
      return cachedKeys;
    }
    if (forceRefresh && cachedKeys && now - lastRefreshAttemptMs < cooldownMs) {
      return cachedKeys;
    }
    if (inFlightFetch) return inFlightFetch;

    lastRefreshAttemptMs = now;
    inFlightFetch = (async () => {
      try {
        if (!resolvedJwksUrl) {
          const discoveryUrl = validateRemoteUrl(
            `${config.issuer.replace(/\/$/, "")}/.well-known/openid-configuration`,
            "discovery",
            allowInsecureHttp,
          );
          const discRes = await fetchImpl(discoveryUrl, {
            method: "GET",
            headers: { accept: "application/json" },
            redirect: "manual",
            signal: AbortSignal.timeout(discoveryTimeoutMs),
          });
          if (discRes.status !== 200) {
            throw new JwksUnavailableError(`OIDC discovery failed with status ${discRes.status}`);
          }
          const doc = (await discRes.json()) as { issuer?: unknown; jwks_uri?: unknown };
          if (typeof doc?.issuer !== "string" || typeof doc?.jwks_uri !== "string") {
            throw new JwksUnavailableError("Invalid OIDC discovery document");
          }
          if (doc.issuer !== config.issuer) {
            throw new JwksUnavailableError(
              `OIDC discovery issuer mismatch: expected '${config.issuer}', got '${doc.issuer}'`,
            );
          }
          resolvedJwksUrl = validateRemoteUrl(doc.jwks_uri, "discovered jwks_uri", allowInsecureHttp);
        }

        const jwksRes = await fetchImpl(resolvedJwksUrl, {
          method: "GET",
          headers: { accept: "application/json" },
          redirect: "manual",
          signal: AbortSignal.timeout(discoveryTimeoutMs),
        });
        if (jwksRes.status !== 200) {
          throw new JwksUnavailableError(`JWKS fetch failed with status ${jwksRes.status}`);
        }
        const raw = (await jwksRes.json()) as { keys?: unknown };
        if (!raw || !Array.isArray(raw.keys)) {
          throw new JwksUnavailableError("Invalid JWKS payload: missing 'keys' array");
        }
        const keys = raw.keys.filter(
          (k): k is JwkKey => typeof k === "object" && k !== null && typeof (k as JwkKey).kty === "string",
        );
        cachedKeys = keys;
        fetchedAtMs = Date.now();
        return keys;
      } catch (err) {
        if (err instanceof JwksUnavailableError) throw err;
        throw new JwksUnavailableError(
          err instanceof Error ? err.message : String(err),
          err,
        );
      } finally {
        inFlightFetch = undefined;
      }
    })();

    return inFlightFetch;
  };

  const getCandidateKeys = async (
    alg: OidcAsymmetricAlgorithm,
    kid: string | undefined,
    allowRefresh: boolean,
  ): Promise<readonly JwkKey[]> => {
    const spec = algToWebCrypto(alg);
    const filterKeys = (keys: readonly JwkKey[]): JwkKey[] =>
      keys.filter((k) => (kid === undefined || k.kid === kid) && jwkMatchesAlg(k, alg, spec));

    if (config.keySet) {
      return filterKeys(cachedKeys ?? []);
    }

    let keys = await fetchRemoteKeys(false);
    let matches = filterKeys(keys);
    if (matches.length === 0 && allowRefresh) {
      keys = await fetchRemoteKeys(true);
      matches = filterKeys(keys);
    }
    return matches;
  };

  const verifyClaims = (claims: JwtRegisteredClaims): string | undefined => {
    const nowSec = Math.floor(Date.now() / 1000);
    if (claims.iss !== config.issuer) {
      return "JWT issuer mismatch";
    }
    const aud = claims.aud;
    const audOk =
      typeof aud === "string"
        ? audienceSet.has(aud)
        : Array.isArray(aud) && aud.some((a) => typeof a === "string" && audienceSet.has(a));
    if (!audOk) {
      return "JWT audience mismatch";
    }
    for (const reqClaim of requiredClaims) {
      if (claims[reqClaim] === undefined) {
        return `Missing required JWT claim '${reqClaim}'`;
      }
    }
    if (claims.exp !== undefined) {
      if (typeof claims.exp !== "number" || !Number.isFinite(claims.exp)) {
        return "Malformed 'exp' claim";
      }
      if (nowSec >= claims.exp + clockToleranceSec) {
        return "JWT token has expired";
      }
    }
    if (claims.nbf !== undefined) {
      if (typeof claims.nbf !== "number" || !Number.isFinite(claims.nbf)) {
        return "Malformed 'nbf' claim";
      }
      if (nowSec + clockToleranceSec < claims.nbf) {
        return "JWT token is not yet valid";
      }
    }
    if (claims.iat !== undefined) {
      if (typeof claims.iat !== "number" || !Number.isFinite(claims.iat)) {
        return "Malformed 'iat' claim";
      }
    }
    return undefined;
  };

  const verifyResult: OidcTokenVerifier["verifyResult"] = async (token) => {
    if (!token || utf8ByteLength(token) > maxTokenLength) {
      return {
        ok: false,
        kind: "invalid",
        message: `Bearer token missing or exceeds maximum UTF-8 byte length (${maxTokenLength})`,
      };
    }

    const parts = token.split(".");
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
      return { ok: false, kind: "invalid", message: "Malformed compact JWS token" };
    }

    let header: { alg?: unknown; kid?: unknown };
    let claims: JwtRegisteredClaims;
    let signatureBytes: Uint8Array<ArrayBuffer>;
    try {
      header = JSON.parse(utf8Decoder.decode(base64UrlDecode(parts[0]))) as {
        alg?: unknown;
        kid?: unknown;
      };
      const rawPayload = JSON.parse(utf8Decoder.decode(base64UrlDecode(parts[1]))) as unknown;
      if (typeof rawPayload !== "object" || rawPayload === null || Array.isArray(rawPayload)) {
        return { ok: false, kind: "invalid", message: "JWT payload must be a JSON object" };
      }
      claims = rawPayload as JwtRegisteredClaims;
      signatureBytes = base64UrlDecode(parts[2]);
    } catch {
      return { ok: false, kind: "invalid", message: "Malformed JWT encoding" };
    }

    if (typeof header.alg !== "string" || !allowedAlgSet.has(header.alg)) {
      return { ok: false, kind: "invalid", message: `Disallowed or missing JWT alg '${String(header.alg)}'` };
    }
    if (header.kid !== undefined && typeof header.kid !== "string") {
      return { ok: false, kind: "invalid", message: "Malformed JWT 'kid' header" };
    }

    const alg = header.alg as OidcAsymmetricAlgorithm;
    const spec = algToWebCrypto(alg);
    const signingInput = utf8Encoder.encode(`${parts[0]}.${parts[1]}`);

    let candidates: readonly JwkKey[];
    try {
      candidates = await getCandidateKeys(alg, header.kid, true);
    } catch (err) {
      return {
        ok: false,
        kind: "unavailable",
        message: err instanceof Error ? err.message : "OIDC key set unavailable",
        cause: err instanceof JwksUnavailableError ? (err.cause ?? err) : err,
      };
    }

    if (candidates.length === 0) {
      return { ok: false, kind: "invalid", message: "No matching verification key in JWKS" };
    }

    let signatureValid = false;
    for (let i = 0; i < candidates.length; i++) {
      try {
        const key = await importPublicKey(candidates[i]!, alg);
        const ok = await globalThis.crypto.subtle.verify(spec.verifyAlg, key, signatureBytes, signingInput);
        if (ok) {
          signatureValid = true;
          break;
        }
      } catch {
        // Try next candidate key if multiple keys match
      }
    }

    if (!signatureValid) {
      return { ok: false, kind: "invalid", message: "Invalid JWT signature" };
    }

    const claimError = verifyClaims(claims);
    if (claimError !== undefined) {
      return { ok: false, kind: "invalid", message: claimError };
    }

    return { ok: true, claims };
  };

  return {
    verifyResult,
    verify: async (token) => {
      const res = await verifyResult(token);
      if (res.ok) return res.claims;
      if (res.kind === "unavailable") {
        throw res.cause instanceof Error ? res.cause : new Error(res.message);
      }
      return undefined;
    },
    dispose: async () => {
      disposed = true;
      inFlightFetch = undefined;
    },
  };
}

/* -------------------------------------------------------------------------- */
/*  Shared Bearer Auth Middleware (PSK + OIDC/JWKS + custom verifyToken)      */
/* -------------------------------------------------------------------------- */

export interface WardedAuthErrorEvent {
  readonly kind: "oidc_unavailable" | "verify_token_error";
  readonly pathname: string;
  readonly message: string;
  readonly cause?: unknown;
}

export interface WardedHttpAuthOptions {
  readonly preSharedKeys?: readonly string[];
  readonly oidc?: OidcJwksConfig;
  readonly verifyToken?: (token: string, request: Request) => boolean | Promise<boolean>;
  readonly onAuthError?: (event: WardedAuthErrorEvent) => void | Promise<void>;
}

const sha256Bytes = async (input: string): Promise<Uint8Array> => {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", utf8Encoder.encode(input));
  return new Uint8Array(digest);
};

const constantTimeEqual = (a: Uint8Array, b: Uint8Array): boolean => {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
};

export interface BearerAuthenticator {
  readonly authenticate: (request: Request, pathname: string) => Promise<Response | undefined>;
  readonly dispose: () => Promise<void>;
}

export function createBearerAuthenticator(auth: WardedHttpAuthOptions): BearerAuthenticator {
  const preSharedKeys = auth.preSharedKeys ?? [];
  for (const key of preSharedKeys) {
    if (typeof key !== "string" || key.trim().length === 0) {
      throw new Error("Warded HTTP auth 'preSharedKeys' entries must be non-empty strings");
    }
  }
  const oidcVerifier = auth.oidc ? createOidcJwksVerifier(auth.oidc) : undefined;
  const hashedKeysPromise: Promise<readonly Uint8Array[]> | undefined =
    preSharedKeys.length > 0 ? Promise.all(preSharedKeys.map(sha256Bytes)) : undefined;
  const verifyToken = auth.verifyToken;

  const reportAuthError = (event: WardedAuthErrorEvent): void => {
    if (!auth.onAuthError) return;
    try {
      void Promise.resolve(auth.onAuthError(event)).catch(() => {
        // Preserve auth response status even if async telemetry hook rejects.
      });
    } catch {
      // Preserve auth response status even if telemetry hook throws synchronously.
    }
  };

  return {
    async authenticate(request: Request, pathname: string): Promise<Response | undefined> {
      if (pathname === "/health" || pathname === "/openapi.json") {
        return undefined;
      }
      const header = request.headers.get("authorization");
      const token = header?.startsWith("Bearer ") ? header.slice("Bearer ".length).trim() : undefined;

      let ok = false;
      if (token) {
        if (hashedKeysPromise) {
          const [candidateHash, validHashes] = await Promise.all([
            sha256Bytes(token),
            hashedKeysPromise,
          ]);
          for (let i = 0; i < validHashes.length; i++) {
            if (constantTimeEqual(candidateHash, validHashes[i]!)) {
              ok = true;
            }
          }
        }
        if (!ok && oidcVerifier) {
          const oidcRes = await oidcVerifier.verifyResult(token);
          if (oidcRes.ok) {
            ok = true;
          } else if (oidcRes.kind === "unavailable") {
            reportAuthError({
              kind: "oidc_unavailable",
              pathname,
              message: oidcRes.message,
              cause: oidcRes.cause,
            });
            return new Response(
              JSON.stringify({ code: 5003, message: "Authentication service unavailable" }),
              { status: 503, headers: { "content-type": "application/json" } },
            );
          }
        }
        if (!ok && verifyToken) {
          try {
            ok = Boolean(await verifyToken(token, request));
          } catch (cause) {
            reportAuthError({
              kind: "verify_token_error",
              pathname,
              message: cause instanceof Error ? cause.message : String(cause),
              cause,
            });
            ok = false;
          }
        }
      }
      if (!ok) {
        return new Response(
          JSON.stringify({ code: 4001, message: "Unauthorized: invalid or missing bearer token" }),
          { status: 401, headers: { "content-type": "application/json" } },
        );
      }
      return undefined;
    },
    dispose: async () => {
      if (oidcVerifier) await oidcVerifier.dispose();
    },
  };
}
