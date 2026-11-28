# @warded/http

OpenFGA 1.1 compatible HTTP API server, OpenAPI 3.1.0 specification, pre-shared key and OIDC JWKS bearer auth, and typed Effect HTTP client for Warded.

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

## Main exports

- `createWardedWebHandler(layer, options?)`: builds a portable Web Fetch handler (`(request: Request) => Promise<Response>`) serving `/health`, `/openapi.json`, and OpenFGA-compatible `/stores/*` routes (including NDJSON `POST /stores/:storeId/streamed-list-objects`).
- `makeWardedHttpClient({ baseUrl })`: returns a typed Effect HTTP client matching `WardedHttpApi`.
- `generateWardedOpenApi()`: returns the OpenAPI 3.1.0 document object.
- `WardedHttpApi`, `WardedApiLive`: Effect `HttpApi` definition and handler layer for composing into an existing Effect HTTP server.

Full documentation: [github.com/lucasacoutinho/warded](https://github.com/lucasacoutinho/warded).

## License

MIT
