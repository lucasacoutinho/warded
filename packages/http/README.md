# @warded/http

OpenFGA 1.1 compatible HTTP API server, OpenAPI 3.1.0 specification, constant-time pre-shared key and HTTPS OIDC JWKS bearer auth, and typed Effect HTTP client for Warded.

## Install

```sh
pnpm add warded @warded/http effect
```

## Quickstart

```ts
import { WardedMemoryLive } from "warded";
import { createWardedWebHandler } from "@warded/http";

const app = createWardedWebHandler(WardedMemoryLive, {
	auth: {
		preSharedKeys: [process.env.WARDED_API_KEY!],
		oidc: {
			issuer: "https://auth.example.com",
			audience: "warded-api",
		},
	},
});

// Mount `app.handler` on Bun.serve, Deno.serve, Node http, or Cloudflare Workers.
// Call `await app.dispose()` on shutdown.
```

Built-in `preSharedKeys` and `oidc` credentials authorize access to all `/stores/*` routes (leaving `/health` and `/openapi.json` public). Custom `verifyToken(token, request)` runs only as a fallback when neither `preSharedKeys` nor `oidc` matches, so applications enforcing per-store tenancy or scopes in `verifyToken` should configure it as the sole verifier (or enforce store scope in an upstream gateway). OIDC verification requires `audience` and `https:` URLs by default.

## Main exports

- `createWardedWebHandler(layer, options?)`: builds a portable Web Fetch handler (`(request: Request) => Promise<Response>`) with optional bearer auth middleware serving `/health`, `/openapi.json`, and OpenFGA-compatible `/stores/*` routes (including NDJSON `POST /stores/:storeId/streamed-list-objects`).
- `makeWardedHttpClient({ baseUrl })`: returns a typed Effect HTTP client matching `WardedHttpApi`. Attach bearer credentials on the provided `HttpClient` via `HttpClient.mapRequest(HttpClientRequest.bearerToken(token))`.
- `generateWardedOpenApi()`: returns the OpenAPI 3.1.0 document object.
- `WardedHttpApi`, `WardedHttpApiLive`: Effect `HttpApi` definition and handler layer for composing into an existing Effect HTTP server (apply your own auth middleware when mounting `WardedHttpApiLive` directly).

Full documentation: [github.com/lucasacoutinho/warded](https://github.com/lucasacoutinho/warded).

## License

MIT
