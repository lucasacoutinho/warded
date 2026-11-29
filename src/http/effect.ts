// Native Effect v4 HttpApi & HttpApiClient for Warded (`@lucasacoutinho/warded/http/effect`).

import * as Effect from "effect/Effect";
import { HttpRouter, HttpServer } from "effect/http";
import { HttpApi, HttpApiBuilder, HttpApiClient, HttpApiEndpoint, HttpApiGroup, HttpApiSchema, OpenApi } from "effect/http-api";
import * as Layer from "effect/Layer";
import * as Schema from "effect/Schema";
import * as Stream from "effect/Stream";
import { fromOpenFgaJson, toOpenFgaJson } from "../dsl.ts";
import { Warded } from "../effect/index.ts";
import {
  ModelParseError,
  ModelValidationError,
  ResolutionTooComplexError,
  StoreError,
  TupleConflictError,
  WardedValidationError,
} from "../errors.ts";
import { toOpenFgaExpandTree } from "../eval.ts";
import {
  formatObjectRef,
  formatUserRef,
  normalizeObjectRef,
  type AssertionInput,
  type ModelRecord,
  type Tuple,
  type TupleInput,
} from "../types.ts";
import {
  createBearerAuthenticator,
  createOidcJwksVerifier,
  type OidcJwksConfig,
  type WardedAuthErrorEvent,
  type WardedHttpAuthOptions,
} from "./auth.ts";
import { MAX_HTTP_BATCH_CHECK_SIZE } from "./handler.ts";

export {
  MAX_HTTP_BATCH_CHECK_SIZE,
  createOidcJwksVerifier,
  type OidcJwksConfig,
  type WardedAuthErrorEvent,
  type WardedHttpAuthOptions,
};

export class WardedHttpBadRequest extends Schema.TaggedError<WardedHttpBadRequest>()(
  "WardedHttpBadRequest",
  { code: Schema.Number, message: Schema.String },
) {}

export class WardedHttpNotFound extends Schema.TaggedError<WardedHttpNotFound>()(
  "WardedHttpNotFound",
  { code: Schema.Number, message: Schema.String },
) {}

export class WardedHttpConflict extends Schema.TaggedError<WardedHttpConflict>()(
  "WardedHttpConflict",
  { code: Schema.Number, message: Schema.String },
) {}

export class WardedHttpInternalError extends Schema.TaggedError<WardedHttpInternalError>()(
  "WardedHttpInternalError",
  { code: Schema.Number, message: Schema.String },
) {}

const StandardErrors = [
  WardedHttpBadRequest.pipe(HttpApiSchema.status(400)),
  WardedHttpNotFound.pipe(HttpApiSchema.status(404)),
  WardedHttpConflict.pipe(HttpApiSchema.status(409)),
  WardedHttpInternalError.pipe(HttpApiSchema.status(500)),
] as const;

const ConsistencySchema = Schema.Literals([
  "UNSPECIFIED",
  "MINIMIZE_LATENCY",
  "HIGHER_CONSISTENCY",
]);
const StoreSchema = Schema.Struct({
  id: Schema.String,
  name: Schema.String,
  created_at: Schema.String,
  updated_at: Schema.String,
});
const JsonRecordSchema = Schema.Record(Schema.String, Schema.Unknown);
const TupleConditionSchema = Schema.Struct({
  name: Schema.String,
  context: Schema.optionalKey(JsonRecordSchema),
});
const TupleKeySchema = Schema.Struct({
  user: Schema.String,
  relation: Schema.String,
  object: Schema.String,
  condition: Schema.optionalKey(TupleConditionSchema),
});
const ContextualTuplesSchema = Schema.Struct({ tuple_keys: Schema.Array(TupleKeySchema) });
const ModelSummarySchema = Schema.Struct({
  id: Schema.String,
  schema_version: Schema.Literal("1.1"),
  type_definitions: Schema.Array(Schema.Unknown),
  conditions: Schema.optionalKey(JsonRecordSchema),
  dsl: Schema.optionalKey(Schema.String),
  created_at: Schema.String,
});
const AssertionWireSchema = Schema.Struct({
  tuple_key: TupleKeySchema,
  expectation: Schema.Boolean,
  contextual_tuples: Schema.optionalKey(Schema.Array(TupleKeySchema)),
  context: Schema.optionalKey(JsonRecordSchema),
});

const SystemGroup = HttpApiGroup.make("system").add(
  HttpApiEndpoint.get("health", "/health", {
    success: Schema.Struct({
      status: Schema.Literal("ok"),
      engine: Schema.Literal("warded"),
    }),
  }),
);

const StoresGroup = HttpApiGroup.make("stores")
  .add(
    HttpApiEndpoint.post("createStore", "/stores", {
      payload: Schema.Struct({ name: Schema.String }),
      success: StoreSchema.pipe(HttpApiSchema.status(201)),
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.get("listStores", "/stores", {
      query: {
        name: Schema.optionalKey(Schema.String),
        page_size: Schema.optionalKey(Schema.String),
        continuation_token: Schema.optionalKey(Schema.String),
      },
      success: Schema.Struct({
        stores: Schema.Array(StoreSchema),
        continuation_token: Schema.optionalKey(Schema.String),
      }),
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.get("getStore", "/stores/:storeId", {
      params: { storeId: Schema.String },
      success: StoreSchema,
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.delete("deleteStore", "/stores/:storeId", {
      params: { storeId: Schema.String },
      success: HttpApiSchema.NoContent,
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.post("writeAuthorizationModel", "/stores/:storeId/authorization-models", {
      params: { storeId: Schema.String },
      payload: Schema.Struct({
        dsl: Schema.optionalKey(Schema.String),
        schema_version: Schema.optionalKey(Schema.Literal("1.1")),
        type_definitions: Schema.optionalKey(Schema.Array(Schema.Unknown)),
        conditions: Schema.optionalKey(JsonRecordSchema),
      }),
      success: Schema.Struct({ authorization_model_id: Schema.String }),
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.get("readAuthorizationModels", "/stores/:storeId/authorization-models", {
      params: { storeId: Schema.String },
      query: {
        page_size: Schema.optionalKey(Schema.String),
        continuation_token: Schema.optionalKey(Schema.String),
      },
      success: Schema.Struct({
        authorization_models: Schema.Array(ModelSummarySchema),
        continuation_token: Schema.optionalKey(Schema.String),
      }),
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.get(
      "readAuthorizationModel",
      "/stores/:storeId/authorization-models/:modelId",
      {
        params: { storeId: Schema.String, modelId: Schema.String },
        success: Schema.Struct({ authorization_model: ModelSummarySchema }),
        error: StandardErrors,
      },
    ),
  )
  .add(
    HttpApiEndpoint.post("write", "/stores/:storeId/write", {
      params: { storeId: Schema.String },
      payload: Schema.Struct({
        writes: Schema.optionalKey(
          Schema.Struct({
            tuple_keys: Schema.Array(TupleKeySchema),
            on_duplicate: Schema.optionalKey(Schema.Literals(["ignore", "error"])),
          }),
        ),
        deletes: Schema.optionalKey(
          Schema.Struct({
            tuple_keys: Schema.Array(TupleKeySchema),
            on_missing: Schema.optionalKey(Schema.Literals(["ignore", "error"])),
          }),
        ),
        authorization_model_id: Schema.optionalKey(Schema.String),
      }),
      success: Schema.Struct({ consistency_token: Schema.Number }),
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.post("read", "/stores/:storeId/read", {
      params: { storeId: Schema.String },
      payload: Schema.Struct({
        tuple_key: Schema.optionalKey(
          Schema.Struct({
            user: Schema.optionalKey(Schema.String),
            relation: Schema.optionalKey(Schema.String),
            object: Schema.optionalKey(Schema.String),
          }),
        ),
        page_size: Schema.optionalKey(Schema.Number),
        continuation_token: Schema.optionalKey(Schema.String),
        consistency: Schema.optionalKey(ConsistencySchema),
      }),
      success: Schema.Struct({
        tuples: Schema.Array(Schema.Struct({ key: TupleKeySchema })),
        continuation_token: Schema.optionalKey(Schema.String),
      }),
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.get("readChanges", "/stores/:storeId/changes", {
      params: { storeId: Schema.String },
      query: {
        type: Schema.optionalKey(Schema.String),
        start_time: Schema.optionalKey(Schema.String),
        page_size: Schema.optionalKey(Schema.String),
        continuation_token: Schema.optionalKey(Schema.String),
      },
      success: Schema.Struct({
        changes: Schema.Array(
          Schema.Struct({
            sequence: Schema.Number,
            operation: Schema.Literals(["TUPLE_OPERATION_WRITE", "TUPLE_OPERATION_DELETE"]),
            tuple_key: TupleKeySchema,
            timestamp: Schema.String,
          }),
        ),
        continuation_token: Schema.optionalKey(Schema.String),
      }),
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.post("check", "/stores/:storeId/check", {
      params: { storeId: Schema.String },
      payload: Schema.Struct({
        tuple_key: TupleKeySchema,
        contextual_tuples: Schema.optionalKey(ContextualTuplesSchema),
        context: Schema.optionalKey(JsonRecordSchema),
        authorization_model_id: Schema.optionalKey(Schema.String),
        min_consistency_token: Schema.optionalKey(Schema.Number),
        consistency: Schema.optionalKey(ConsistencySchema),
      }),
      success: Schema.Struct({
        allowed: Schema.Boolean,
        outcome: Schema.Literals(["allowed", "denied", "cycle", "depthExceeded", "conditionError"]),
        consistency_token: Schema.Number,
        cached: Schema.Boolean,
      }),
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.post("batchCheck", "/stores/:storeId/batch-check", {
      params: { storeId: Schema.String },
      payload: Schema.Struct({
        checks: Schema.Array(
          Schema.Struct({
            correlation_id: Schema.String,
            tuple_key: TupleKeySchema,
            contextual_tuples: Schema.optionalKey(ContextualTuplesSchema),
            context: Schema.optionalKey(JsonRecordSchema),
          }),
        ),
        authorization_model_id: Schema.optionalKey(Schema.String),
        min_consistency_token: Schema.optionalKey(Schema.Number),
        consistency: Schema.optionalKey(ConsistencySchema),
      }),
      success: Schema.Struct({
        consistency_token: Schema.Number,
        result: Schema.Record(
          Schema.String,
          Schema.Struct({
            allowed: Schema.optionalKey(Schema.Boolean),
            outcome: Schema.optionalKey(
              Schema.Literals(["allowed", "denied", "cycle", "depthExceeded", "conditionError"]),
            ),
            error: Schema.optionalKey(Schema.Struct({ code: Schema.Number, message: Schema.String })),
          }),
        ),
      }),
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.post("expand", "/stores/:storeId/expand", {
      params: { storeId: Schema.String },
      payload: Schema.Struct({
        tuple_key: Schema.Struct({ relation: Schema.String, object: Schema.String }),
        contextual_tuples: Schema.optionalKey(ContextualTuplesSchema),
        authorization_model_id: Schema.optionalKey(Schema.String),
      }),
      success: Schema.Struct({ tree: Schema.Unknown, consistency_token: Schema.Number }),
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.post("listObjects", "/stores/:storeId/list-objects", {
      params: { storeId: Schema.String },
      payload: Schema.Struct({
        user: Schema.String,
        relation: Schema.String,
        type: Schema.String,
        contextual_tuples: Schema.optionalKey(ContextualTuplesSchema),
        context: Schema.optionalKey(JsonRecordSchema),
        authorization_model_id: Schema.optionalKey(Schema.String),
        consistency: Schema.optionalKey(ConsistencySchema),
      }),
      success: Schema.Struct({ objects: Schema.Array(Schema.String), consistency_token: Schema.Number }),
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.post("streamedListObjects", "/stores/:storeId/streamed-list-objects", {
      params: { storeId: Schema.String },
      payload: Schema.Struct({
        user: Schema.String,
        relation: Schema.String,
        type: Schema.String,
        contextual_tuples: Schema.optionalKey(ContextualTuplesSchema),
        context: Schema.optionalKey(JsonRecordSchema),
        authorization_model_id: Schema.optionalKey(Schema.String),
        consistency: Schema.optionalKey(ConsistencySchema),
      }),
      success: HttpApiSchema.StreamNdjson({
        schema: Schema.Struct({ result: Schema.Struct({ object: Schema.String }) }),
      }),
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.post("listUsers", "/stores/:storeId/list-users", {
      params: { storeId: Schema.String },
      payload: Schema.Struct({
        object: Schema.Struct({ type: Schema.String, id: Schema.String }),
        relation: Schema.String,
        user_filters: Schema.Array(
          Schema.Struct({ type: Schema.String, relation: Schema.optionalKey(Schema.String) }),
        ),
        contextual_tuples: Schema.optionalKey(ContextualTuplesSchema),
        context: Schema.optionalKey(JsonRecordSchema),
        authorization_model_id: Schema.optionalKey(Schema.String),
      }),
      success: Schema.Struct({ users: Schema.Array(Schema.String), consistency_token: Schema.Number }),
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.put("writeAssertions", "/stores/:storeId/assertions/:modelId", {
      params: { storeId: Schema.String, modelId: Schema.String },
      payload: Schema.Struct({ assertions: Schema.Array(AssertionWireSchema) }),
      success: Schema.Struct({ ok: Schema.Literal(true) }),
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.get("readAssertions", "/stores/:storeId/assertions/:modelId", {
      params: { storeId: Schema.String, modelId: Schema.String },
      success: Schema.Struct({
        authorization_model_id: Schema.String,
        assertions: Schema.Array(AssertionWireSchema),
      }),
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.post("runAssertions", "/stores/:storeId/assertions/:modelId/run", {
      params: { storeId: Schema.String, modelId: Schema.String },
      success: Schema.Struct({
        authorization_model_id: Schema.String,
        passed: Schema.Boolean,
        results: Schema.Array(
          Schema.Struct({
            passed: Schema.Boolean,
            actual: Schema.optionalKey(Schema.Boolean),
            error: Schema.optionalKey(Schema.String),
            assertion: AssertionWireSchema,
          }),
        ),
      }),
      error: StandardErrors,
    }),
  );

export const WardedHttpApi = HttpApi.make("warded")
  .add(SystemGroup)
  .add(StoresGroup)
  .annotateMerge(
    OpenApi.annotations({
      title: "Warded Authorization API",
      version: "0.1.0",
      description:
        "OpenFGA 1.1 compatible authorization API backed by Warded's Lean 4 verified evaluator.",
    }),
  );

type HttpMappedError =
  | WardedHttpBadRequest
  | WardedHttpNotFound
  | WardedHttpConflict
  | WardedHttpInternalError;

const mapWardedError = (
  route: string,
  err:
    | WardedValidationError
    | ResolutionTooComplexError
    | ModelParseError
    | ModelValidationError
    | TupleConflictError
    | StoreError,
): Effect.Effect<never, HttpMappedError> => {
  if (err instanceof WardedValidationError || err instanceof ResolutionTooComplexError) {
    return Effect.fail(new WardedHttpBadRequest({ code: err.code, message: err.message }));
  }
  if (err instanceof ModelParseError || err instanceof ModelValidationError) {
    return Effect.fail(new WardedHttpBadRequest({ code: 2000, message: err.message }));
  }
  if (err instanceof TupleConflictError) {
    return Effect.fail(
      new WardedHttpConflict({
        code: err.kind === "duplicate" ? 2009 : 2017,
        message: err.message,
      }),
    );
  }
  return Effect.logError("Warded HTTP store error").pipe(
    Effect.annotateLogs({
      route,
      error: err.message,
      cause: err.cause instanceof Error ? err.cause.message : err.cause !== undefined ? String(err.cause) : undefined,
    }),
    Effect.andThen(
      Effect.fail(new WardedHttpInternalError({ code: 5000, message: "Internal server error" })),
    ),
  );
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

const parseStrictQueryPageSize = (
  raw?: string,
): Effect.Effect<number | undefined, WardedHttpBadRequest> => {
  if (raw === undefined) return Effect.succeed(undefined);
  if (!/^\d+$/.test(raw)) {
    return Effect.fail(
      new WardedHttpBadRequest({
        code: 2000,
        message: `Invalid page_size '${raw}': expected positive integer`,
      }),
    );
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 1 || n > 1000) {
    return Effect.fail(
      new WardedHttpBadRequest({
        code: 2000,
        message: `Invalid page_size '${raw}': expected integer between 1 and 1000`,
      }),
    );
  }
  return Effect.succeed(n);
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
        const store = yield* warded
          .createStore(payload.name)
          .pipe(Effect.catch((e) => mapWardedError("createStore", e)));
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
        const pageSize = yield* parseStrictQueryPageSize(query.page_size);
        const res = yield* warded
          .listStores({
            ...(query.name !== undefined ? { name: query.name } : {}),
            ...(pageSize !== undefined ? { pageSize } : {}),
            ...(query.continuation_token !== undefined
              ? { continuationToken: query.continuation_token }
              : {}),
          })
          .pipe(Effect.catch((e) => mapWardedError("listStores", e)));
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
        const store = yield* warded
          .getStore(params.storeId)
          .pipe(Effect.catch((e) => mapWardedError("getStore", e)));
        if (!store) {
          return yield* Effect.fail(
            new WardedHttpNotFound({ code: 4000, message: `Store '${params.storeId}' not found` }),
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
          .pipe(Effect.catch((e) => mapWardedError("deleteStore", e)));
        if (!existed) {
          return yield* Effect.fail(
            new WardedHttpNotFound({ code: 4000, message: `Store '${params.storeId}' not found` }),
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
          const rawJson: Record<string, unknown> = {
            schema_version: "1.1",
            type_definitions: payload.type_definitions,
            ...(payload.conditions !== undefined ? { conditions: payload.conditions } : {}),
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
          .pipe(Effect.catch((e) => mapWardedError("writeAuthorizationModel", e)));
        return { authorization_model_id: record.id };
      }),
    )
    .handle("readAuthorizationModels", ({ params, query }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        const pageSize = yield* parseStrictQueryPageSize(query.page_size);
        const res = yield* warded
          .readAuthorizationModels(params.storeId, {
            ...(pageSize !== undefined ? { pageSize } : {}),
            ...(query.continuation_token !== undefined
              ? { continuationToken: query.continuation_token }
              : {}),
          })
          .pipe(Effect.catch((e) => mapWardedError("readAuthorizationModels", e)));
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
          .pipe(Effect.catch((e) => mapWardedError("readAuthorizationModel", e)));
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
          .pipe(Effect.catch((e) => mapWardedError("write", e)));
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
          .pipe(Effect.catch((e) => mapWardedError("read", e)));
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
        const pageSize = yield* parseStrictQueryPageSize(query.page_size);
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
          .pipe(Effect.catch((e) => mapWardedError("readChanges", e)));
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
          .pipe(Effect.catch((e) => mapWardedError("check", e)));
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
        if (payload.checks.length > MAX_HTTP_BATCH_CHECK_SIZE) {
          return yield* Effect.fail(
            new WardedHttpBadRequest({
              code: 2000,
              message: `Batch check size (${payload.checks.length}) exceeds maximum allowed (${MAX_HTTP_BATCH_CHECK_SIZE})`,
            }),
          );
        }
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
          .pipe(Effect.catch((e) => mapWardedError("batchCheck", e)));

        const result = Object.create(null) as Record<
          string,
          {
            readonly allowed?: boolean;
            readonly outcome?: "allowed" | "denied" | "cycle" | "depthExceeded" | "conditionError";
            readonly error?: { readonly code: number; readonly message: string };
          }
        >;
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
          .pipe(Effect.catch((e) => mapWardedError("expand", e)));
        const objRef = normalizeObjectRef(payload.tuple_key.object);
        if (!objRef) {
          return yield* Effect.fail(
            new WardedHttpBadRequest({
              code: 2000,
              message: `Invalid expand object '${payload.tuple_key.object}'`,
            }),
          );
        }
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
          .pipe(Effect.catch((e) => mapWardedError("listObjects", e)));
        return {
          objects: res.objects.map(formatObjectRef),
          consistency_token: res.consistencyToken,
        };
      }),
    )
    .handle("streamedListObjects", ({ params, payload }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        return warded
          .streamListObjects({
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
          .pipe(
            Stream.map((o) => ({ result: { object: formatObjectRef(o) } })),
            Stream.catch((e) => Stream.fromEffect(mapWardedError("streamedListObjects", e))),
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
          .pipe(Effect.catch((e) => mapWardedError("listUsers", e)));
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
          .pipe(Effect.catch((e) => mapWardedError("writeAssertions", e)));
        return { ok: true as const };
      }),
    )
    .handle("readAssertions", ({ params }) =>
      Effect.gen(function* () {
        const warded = yield* Warded;
        const res = yield* warded
          .readAssertions({ tenantId: params.storeId, modelId: params.modelId })
          .pipe(Effect.catch((e) => mapWardedError("readAssertions", e)));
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
          .runAssertions({ tenantId: params.storeId, modelId: params.modelId })
          .pipe(Effect.catch((e) => mapWardedError("runAssertions", e)));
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

export const WardedHttpApiLive = HttpApiBuilder.layer(WardedHttpApi, {
  openapiPath: "/openapi.json",
}).pipe(Layer.provide(Layer.mergeAll(WardedSystemGroupLive, WardedStoresGroupLive)));

export interface WardedWebHandlerOptions {
  readonly auth?: WardedHttpAuthOptions;
  readonly disableLogger?: boolean;
}

export const createWardedWebHandler = <E>(
  wardedLayer: Layer.Layer<Warded, E>,
  options?: WardedWebHandlerOptions,
) => {
  const authenticator = options?.auth ? createBearerAuthenticator(options.auth) : undefined;
  const webApp = (() => {
    try {
      return HttpRouter.toWebHandler(
        WardedHttpApiLive.pipe(
          Layer.provide(HttpServer.layerServices),
          Layer.provideMerge(wardedLayer),
        ),
        { disableLogger: options?.disableLogger ?? false },
      );
    } catch (err) {
      void authenticator?.dispose();
      throw err;
    }
  })();

  if (!authenticator) return webApp;

  return {
    dispose: async () => {
      await Promise.all([webApp.dispose(), authenticator.dispose()]);
    },
    handler: async (request: Request): Promise<Response> => {
      const url = new URL(request.url);
      const authErr = await authenticator.authenticate(request, url.pathname);
      if (authErr) return authErr;
      return webApp.handler(request);
    },
  };
};

export const makeWardedHttpClient = (options?: { readonly baseUrl?: string | URL }) =>
  HttpApiClient.make(WardedHttpApi, options);

export const generateWardedOpenApi = () => OpenApi.fromApi(WardedHttpApi);
