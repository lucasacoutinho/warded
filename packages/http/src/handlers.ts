import * as Effect from "effect/Effect";
import { HttpRouter, HttpServer } from "effect/http";
import { HttpApiBuilder } from "effect/http-api";
import * as Layer from "effect/Layer";
import * as Stream from "effect/Stream";
import {
  formatObjectRef,
  formatUserRef,
  fromOpenFgaJson,
  ModelParseError,
  ModelValidationError,
  normalizeObjectRef,
  ResolutionTooComplexError,
  StoreError,
  toOpenFgaExpandTree,
  toOpenFgaJson,
  TupleConflictError,
  Warded,
  WardedValidationError,
  type AssertionInput,
  type ModelRecord,
  type OpenFgaAuthorizationModelJson,
  type Tuple,
  type TupleInput,
} from "warded";
import { createOidcJwksVerifier, type OidcJwksConfig } from "./auth.ts";
import {
  WardedHttpApi,
  WardedHttpBadRequest,
  WardedHttpConflict,
  WardedHttpInternalError,
  WardedHttpNotFound,
} from "./spec.ts";

type HttpMappedError =
  | WardedHttpBadRequest
  | WardedHttpNotFound
  | WardedHttpConflict
  | WardedHttpInternalError;

const mapWardedError = (
  err:
    | WardedValidationError
    | ResolutionTooComplexError
    | ModelParseError
    | ModelValidationError
    | TupleConflictError
    | StoreError,
): HttpMappedError => {
  if (err instanceof WardedValidationError) {
    return new WardedHttpBadRequest({ code: err.code, message: err.message });
  }
  if (err instanceof ResolutionTooComplexError) {
    return new WardedHttpBadRequest({ code: err.code, message: err.message });
  }
  if (err instanceof ModelParseError || err instanceof ModelValidationError) {
    return new WardedHttpBadRequest({ code: 2000, message: err.message });
  }
  if (err instanceof TupleConflictError) {
    return new WardedHttpConflict({
      code: err.kind === "duplicate" ? 2000 : 2000,
      message: err.message,
    });
  }
  return new WardedHttpInternalError({ code: 5000, message: err.message });
};

const toTupleWire = (t: Tuple) => ({
  user: formatUserRef(t.user),
  relation: t.relation,
  object: formatObjectRef(t.object),
  ...(t.condition !== undefined ? { condition: t.condition } : {}),
});

const toAssertionWire = (a: AssertionInput) => ({
  tuple_key: {
    user: typeof a.user === "string" ? a.user : formatUserRef(a.user),
    relation: a.relation,
    object: typeof a.object === "string" ? a.object : formatObjectRef(a.object),
  },
  expectation: a.expectation,
  ...(a.contextualTuples !== undefined
    ? {
        contextual_tuples: a.contextualTuples.map((ct) => ({
          user: typeof ct.user === "string" ? ct.user : formatUserRef(ct.user),
          relation: ct.relation,
          object: typeof ct.object === "string" ? ct.object : formatObjectRef(ct.object),
          ...(ct.condition !== undefined ? { condition: ct.condition } : {}),
        })),
      }
    : {}),
  ...(a.context !== undefined ? { context: a.context } : {}),
});

const toModelSummary = (rec: ModelRecord) => {
  const json = toOpenFgaJson(rec.model);
  return {
    id: rec.id,
    schema_version: json.schema_version,
    type_definitions: [...json.type_definitions],
    ...(json.conditions !== undefined
      ? { conditions: json.conditions as Record<string, unknown> }
      : {}),
    ...(rec.dsl !== undefined ? { dsl: rec.dsl } : {}),
    created_at: rec.createdAt,
  };
};

const parseOptionalInt = (raw?: string): number | undefined => {
  if (raw === undefined) return undefined;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n > 0 ? n : undefined;
};

export const WardedSystemGroupLive = HttpApiBuilder.group(WardedHttpApi, "system", (handlers) =>
  handlers.handle("health", () =>
    Effect.succeed({ status: "ok" as const, engine: "warded" as const }),
  ),
);

export const WardedStoresGroupLive = HttpApiBuilder.group(WardedHttpApi, "stores", (handlers) =>
  handlers
    .handle("createStore", ({ payload }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        const store = yield* warded.createStore(payload.name).pipe(Effect.mapError(mapWardedError));
        return {
          id: store.id,
          name: store.name,
          created_at: store.createdAt,
          updated_at: store.updatedAt,
        };
      }),
    )
    .handle("listStores", ({ query }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        const pageSize = parseOptionalInt(query.page_size);
        const res = yield* warded
          .listStores({
            ...(query.name !== undefined ? { name: query.name } : {}),
            ...(pageSize !== undefined ? { pageSize } : {}),
            ...(query.continuation_token !== undefined
              ? { continuationToken: query.continuation_token }
              : {}),
          })
          .pipe(Effect.mapError(mapWardedError));
        return {
          stores: res.stores.map((s) => ({
            id: s.id,
            name: s.name,
            created_at: s.createdAt,
            updated_at: s.updatedAt,
          })),
          ...(res.continuationToken !== undefined
            ? { continuation_token: res.continuationToken }
            : {}),
        };
      }),
    )
    .handle("getStore", ({ params }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        const store = yield* warded.getStore(params.storeId).pipe(Effect.mapError(mapWardedError));
        if (!store) {
          return yield* Effect.fail(
            new WardedHttpNotFound({
              code: 4000,
              message: `Store '${params.storeId}' not found`,
            }),
          );
        }
        return {
          id: store.id,
          name: store.name,
          created_at: store.createdAt,
          updated_at: store.updatedAt,
        };
      }),
    )
    .handle("deleteStore", ({ params }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        const existed = yield* warded
          .deleteStore(params.storeId)
          .pipe(Effect.mapError(mapWardedError));
        if (!existed) {
          return yield* Effect.fail(
            new WardedHttpNotFound({
              code: 4000,
              message: `Store '${params.storeId}' not found`,
            }),
          );
        }
        return undefined;
      }),
    )
    .handle("writeAuthorizationModel", ({ params, payload }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        let modelInput: string | ReturnType<typeof fromOpenFgaJson>;
        if (payload.dsl !== undefined) {
          modelInput = payload.dsl;
        } else if (payload.type_definitions !== undefined) {
          const rawJson: OpenFgaAuthorizationModelJson =
            payload.conditions !== undefined
              ? {
                  schema_version: "1.1",
                  type_definitions:
                    payload.type_definitions as OpenFgaAuthorizationModelJson["type_definitions"],
                  conditions: payload.conditions as NonNullable<
                    OpenFgaAuthorizationModelJson["conditions"]
                  >,
                }
              : {
                  schema_version: "1.1",
                  type_definitions:
                    payload.type_definitions as OpenFgaAuthorizationModelJson["type_definitions"],
                };
          modelInput = yield* Effect.try({
            try: () => fromOpenFgaJson(rawJson),
            catch: (e) =>
              new WardedHttpBadRequest({
                code: 2000,
                message: e instanceof Error ? e.message : String(e),
              }),
          });
        } else {
          return yield* Effect.fail(
            new WardedHttpBadRequest({
              code: 2000,
              message: "Provide either 'dsl' or OpenFGA JSON 'type_definitions'",
            }),
          );
        }

        const record = yield* warded
          .writeAuthorizationModel(params.storeId, modelInput)
          .pipe(Effect.mapError(mapWardedError));
        return { authorization_model_id: record.id };
      }),
    )
    .handle("readAuthorizationModels", ({ params, query }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        const pageSize = parseOptionalInt(query.page_size);
        const res = yield* warded
          .readAuthorizationModels(params.storeId, {
            ...(pageSize !== undefined ? { pageSize } : {}),
            ...(query.continuation_token !== undefined
              ? { continuationToken: query.continuation_token }
              : {}),
          })
          .pipe(Effect.mapError(mapWardedError));
        return {
          authorization_models: res.models.map(toModelSummary),
          ...(res.continuationToken !== undefined
            ? { continuation_token: res.continuationToken }
            : {}),
        };
      }),
    )
    .handle("readAuthorizationModel", ({ params }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        const rec = yield* warded
          .readAuthorizationModel(params.storeId, params.modelId)
          .pipe(Effect.mapError(mapWardedError));
        if (!rec) {
          return yield* Effect.fail(
            new WardedHttpNotFound({
              code: 4001,
              message: `Authorization model '${params.modelId}' not found`,
            }),
          );
        }
        return { authorization_model: toModelSummary(rec) };
      }),
    )
    .handle("write", ({ params, payload }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        const res = yield* warded
          .write({
            tenantId: params.storeId,
            ...(payload.writes?.tuple_keys !== undefined
              ? { writes: payload.writes.tuple_keys as readonly TupleInput[] }
              : {}),
            ...(payload.deletes?.tuple_keys !== undefined
              ? { deletes: payload.deletes.tuple_keys as readonly TupleInput[] }
              : {}),
            ...(payload.writes?.on_duplicate !== undefined
              ? { onDuplicate: payload.writes.on_duplicate }
              : {}),
            ...(payload.deletes?.on_missing !== undefined
              ? { onMissing: payload.deletes.on_missing }
              : {}),
            ...(payload.authorization_model_id !== undefined
              ? { modelId: payload.authorization_model_id }
              : {}),
          })
          .pipe(Effect.mapError(mapWardedError));
        return { consistency_token: res.consistencyToken };
      }),
    )
    .handle("read", ({ params, payload }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        const rawObj = payload.tuple_key?.object;
        const isTypePrefix = rawObj !== undefined && rawObj.endsWith(":") && rawObj.length > 1;
        const res = yield* warded
          .read({
            tenantId: params.storeId,
            ...(payload.tuple_key?.user !== undefined ? { user: payload.tuple_key.user } : {}),
            ...(payload.tuple_key?.relation !== undefined
              ? { relation: payload.tuple_key.relation }
              : {}),
            ...(rawObj !== undefined && !isTypePrefix ? { object: rawObj } : {}),
            ...(isTypePrefix ? { objectType: rawObj.slice(0, -1) } : {}),
            ...(payload.page_size !== undefined ? { pageSize: payload.page_size } : {}),
            ...(payload.continuation_token !== undefined
              ? { continuationToken: payload.continuation_token }
              : {}),
          })
          .pipe(Effect.mapError(mapWardedError));
        return {
          tuples: res.tuples.map((t) => ({ key: toTupleWire(t) })),
          ...(res.continuationToken !== undefined
            ? { continuation_token: res.continuationToken }
            : {}),
        };
      }),
    )
    .handle("readChanges", ({ params, query }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        const pageSize = parseOptionalInt(query.page_size);
        const res = yield* warded
          .readChanges({
            tenantId: params.storeId,
            ...(query.type !== undefined ? { type: query.type } : {}),
            ...(query.start_time !== undefined ? { startTime: query.start_time } : {}),
            ...(pageSize !== undefined ? { pageSize } : {}),
            ...(query.continuation_token !== undefined
              ? { continuationToken: query.continuation_token }
              : {}),
          })
          .pipe(Effect.mapError(mapWardedError));
        return {
          changes: res.changes.map((c) => ({
            sequence: c.sequence,
            operation: c.operation,
            tuple_key: toTupleWire(c.tuple),
            timestamp: c.timestamp,
          })),
          ...(res.continuationToken !== undefined
            ? { continuation_token: res.continuationToken }
            : {}),
        };
      }),
    )
    .handle("check", ({ params, payload }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        const res = yield* warded
          .check({
            tenantId: params.storeId,
            user: payload.tuple_key.user,
            relation: payload.tuple_key.relation,
            object: payload.tuple_key.object,
            ...(payload.contextual_tuples !== undefined
              ? { contextualTuples: payload.contextual_tuples.tuple_keys as readonly TupleInput[] }
              : {}),
            ...(payload.context !== undefined ? { context: payload.context } : {}),
            ...(payload.authorization_model_id !== undefined
              ? { modelId: payload.authorization_model_id }
              : {}),
            ...(payload.min_consistency_token !== undefined
              ? { minConsistencyToken: payload.min_consistency_token }
              : {}),
            ...(payload.consistency !== undefined ? { consistency: payload.consistency } : {}),
          })
          .pipe(Effect.mapError(mapWardedError));
        return {
          allowed: res.allowed,
          outcome: res.outcome,
          consistency_token: res.consistencyToken,
          cached: res.cached,
        };
      }),
    )
    .handle("batchCheck", ({ params, payload }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        const res = yield* warded
          .batchCheck({
            tenantId: params.storeId,
            checks: payload.checks.map((c) => ({
              correlationId: c.correlation_id,
              user: c.tuple_key.user,
              relation: c.tuple_key.relation,
              object: c.tuple_key.object,
              ...(c.contextual_tuples !== undefined
                ? { contextualTuples: c.contextual_tuples.tuple_keys as readonly TupleInput[] }
                : {}),
              ...(c.context !== undefined ? { context: c.context } : {}),
            })),
            ...(payload.authorization_model_id !== undefined
              ? { modelId: payload.authorization_model_id }
              : {}),
            ...(payload.min_consistency_token !== undefined
              ? { minConsistencyToken: payload.min_consistency_token }
              : {}),
            ...(payload.consistency !== undefined ? { consistency: payload.consistency } : {}),
          })
          .pipe(Effect.mapError(mapWardedError));

        const result: Record<
          string,
          {
            readonly allowed?: boolean;
            readonly outcome?: "allowed" | "denied" | "cycle" | "depthExceeded" | "conditionError";
            readonly error?: { readonly code: number; readonly message: string };
          }
        > = {};
        for (const [k, v] of Object.entries(res.results)) {
          result[k] = "error" in v ? { error: v.error } : { allowed: v.allowed, outcome: v.outcome };
        }
        return { consistency_token: res.consistencyToken, result };
      }),
    )
    .handle("expand", ({ params, payload }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        const res = yield* warded
          .expand({
            tenantId: params.storeId,
            object: payload.tuple_key.object,
            relation: payload.tuple_key.relation,
            ...(payload.contextual_tuples !== undefined
              ? { contextualTuples: payload.contextual_tuples.tuple_keys as readonly TupleInput[] }
              : {}),
            ...(payload.authorization_model_id !== undefined
              ? { modelId: payload.authorization_model_id }
              : {}),
          })
          .pipe(Effect.mapError(mapWardedError));
        const objRef = normalizeObjectRef(payload.tuple_key.object)!;
        return {
          tree: toOpenFgaExpandTree(objRef, payload.tuple_key.relation, res.tree),
          consistency_token: res.consistencyToken,
        };
      }),
    )
    .handle("listObjects", ({ params, payload }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        const res = yield* warded
          .listObjects({
            tenantId: params.storeId,
            user: payload.user,
            relation: payload.relation,
            type: payload.type,
            ...(payload.contextual_tuples !== undefined
              ? { contextualTuples: payload.contextual_tuples.tuple_keys as readonly TupleInput[] }
              : {}),
            ...(payload.context !== undefined ? { context: payload.context } : {}),
            ...(payload.authorization_model_id !== undefined
              ? { modelId: payload.authorization_model_id }
              : {}),
            ...(payload.consistency !== undefined ? { consistency: payload.consistency } : {}),
          })
          .pipe(Effect.mapError(mapWardedError));
        return {
          objects: res.objects.map(formatObjectRef),
          consistency_token: res.consistencyToken,
        };
      }),
    )
    .handle("streamedListObjects", ({ params, payload }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        const res = yield* warded
          .listObjects({
            tenantId: params.storeId,
            user: payload.user,
            relation: payload.relation,
            type: payload.type,
            ...(payload.contextual_tuples !== undefined
              ? { contextualTuples: payload.contextual_tuples.tuple_keys as readonly TupleInput[] }
              : {}),
            ...(payload.context !== undefined ? { context: payload.context } : {}),
            ...(payload.authorization_model_id !== undefined
              ? { modelId: payload.authorization_model_id }
              : {}),
            ...(payload.consistency !== undefined ? { consistency: payload.consistency } : {}),
          })
          .pipe(Effect.mapError(mapWardedError));
        return Stream.fromIterable(
          res.objects.map((o) => ({ result: { object: formatObjectRef(o) } })),
        );
      }),
    )
    .handle("listUsers", ({ params, payload }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        const res = yield* warded
          .listUsers({
            tenantId: params.storeId,
            object: { typeName: payload.object.type, id: payload.object.id },
            relation: payload.relation,
            filters: payload.user_filters.map((f) => ({
              typeName: f.type,
              ...(f.relation !== undefined ? { relation: f.relation } : {}),
            })),
            ...(payload.contextual_tuples !== undefined
              ? { contextualTuples: payload.contextual_tuples.tuple_keys as readonly TupleInput[] }
              : {}),
            ...(payload.context !== undefined ? { context: payload.context } : {}),
            ...(payload.authorization_model_id !== undefined
              ? { modelId: payload.authorization_model_id }
              : {}),
          })
          .pipe(Effect.mapError(mapWardedError));
        return {
          users: res.users.map(formatUserRef),
          consistency_token: res.consistencyToken,
        };
      }),
    )
    .handle("writeAssertions", ({ params, payload }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        yield* warded
          .writeAssertions({
            tenantId: params.storeId,
            modelId: params.modelId,
            assertions: payload.assertions.map((a) => ({
              user: a.tuple_key.user,
              relation: a.tuple_key.relation,
              object: a.tuple_key.object,
              expectation: a.expectation,
              ...(a.contextual_tuples !== undefined
                ? { contextualTuples: a.contextual_tuples as readonly TupleInput[] }
                : {}),
              ...(a.context !== undefined ? { context: a.context } : {}),
            })),
          })
          .pipe(Effect.mapError(mapWardedError));
        return { ok: true as const };
      }),
    )
    .handle("readAssertions", ({ params }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        const res = yield* warded
          .readAssertions({
            tenantId: params.storeId,
            modelId: params.modelId,
          })
          .pipe(Effect.mapError(mapWardedError));
        return {
          authorization_model_id: res.modelId,
          assertions: res.assertions.map(toAssertionWire),
        };
      }),
    )
    .handle("runAssertions", ({ params }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        const res = yield* warded
          .runAssertions({
            tenantId: params.storeId,
            modelId: params.modelId,
          })
          .pipe(Effect.mapError(mapWardedError));
        return {
          authorization_model_id: res.modelId,
          passed: res.passed,
          results: res.results.map((r) => ({
            passed: r.passed,
            ...(r.actual !== undefined ? { actual: r.actual } : {}),
            ...(r.error !== undefined ? { error: r.error } : {}),
            assertion: toAssertionWire(r.assertion),
          })),
        };
      }),
    ),
);

/**
 * Composable Effect `HttpRouter` layer implementing Warded's OpenFGA 1.1 HTTP API
 * plus OpenAPI 3.1 JSON at `/openapi.json`.
 */
export const WardedHttpApiLive = HttpApiBuilder.layer(WardedHttpApi, {
  openapiPath: "/openapi.json",
}).pipe(Layer.provide(Layer.mergeAll(WardedSystemGroupLive, WardedStoresGroupLive)));

export interface WardedWebHandlerOptions {
  /**
   * Optional bearer authentication for `/stores*` endpoints (leaving `/health` and `/openapi.json` public).
   * Supports static `preSharedKeys`, OIDC/JWKS asymmetric JWT verification (`oidc`), and custom `verifyToken`.
   */
  readonly auth?: {
    readonly preSharedKeys?: readonly string[];
    readonly oidc?: OidcJwksConfig;
    readonly verifyToken?: (token: string, request: Request) => boolean | Promise<boolean>;
  };
}

/**
 * Build a portable Web Standards Fetch handler (`(request: Request) => Promise<Response>`)
 * from any `Layer<Warded>` (e.g. `WardedMemoryLive`, `WardedPgLive`, or `WardedPgRlsLive`).
 */
export const createWardedWebHandler = <E>(
  wardedLayer: Layer.Layer<Warded, E>,
  options?: WardedWebHandlerOptions,
) => {
  const webApp = HttpRouter.toWebHandler(
    WardedHttpApiLive.pipe(
      Layer.provide(HttpServer.layerServices),
      Layer.provideMerge(wardedLayer),
    ),
    { disableLogger: true },
  );

  if (!options?.auth) {
    return webApp;
  }

  const keySet = new Set(options.auth.preSharedKeys ?? []);
  const oidcVerifier = options.auth.oidc ? createOidcJwksVerifier(options.auth.oidc) : undefined;
  const verifyToken = options.auth.verifyToken;

  return {
    dispose: async () => {
      await Promise.all([webApp.dispose(), oidcVerifier?.dispose() ?? Promise.resolve()]);
    },
    handler: async (request: Request): Promise<Response> => {
      const url = new URL(request.url);
      if (url.pathname === "/health" || url.pathname === "/openapi.json") {
        return webApp.handler(request);
      }
      const header = request.headers.get("authorization");
      const token = header?.startsWith("Bearer ") ? header.slice("Bearer ".length).trim() : undefined;
      let ok = false;
      if (token) {
        if (keySet.has(token)) {
          ok = true;
        } else if (oidcVerifier && (await oidcVerifier.verify(token)) !== undefined) {
          ok = true;
        } else if (verifyToken) {
          ok = await verifyToken(token, request);
        }
      }
      if (!ok) {
        return new Response(
          JSON.stringify({ code: 4001, message: "Unauthorized: invalid or missing bearer token" }),
          { status: 401, headers: { "content-type": "application/json" } },
        );
      }
      return webApp.handler(request);
    },
  };
};
