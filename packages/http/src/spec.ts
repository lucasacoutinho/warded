import { HttpApi, HttpApiEndpoint, HttpApiGroup, HttpApiSchema, OpenApi } from "effect/http-api";
import * as Schema from "effect/Schema";

/* -------------------------------------------------------------------------- */
/*  OpenFGA-compatible HTTP error schemas                                     */
/* -------------------------------------------------------------------------- */

export class WardedHttpBadRequest extends Schema.TaggedError<WardedHttpBadRequest>()(
  "WardedHttpBadRequest",
  {
    code: Schema.Number,
    message: Schema.String,
  },
) {}

export class WardedHttpNotFound extends Schema.TaggedError<WardedHttpNotFound>()(
  "WardedHttpNotFound",
  {
    code: Schema.Number,
    message: Schema.String,
  },
) {}

export class WardedHttpConflict extends Schema.TaggedError<WardedHttpConflict>()(
  "WardedHttpConflict",
  {
    code: Schema.Number,
    message: Schema.String,
  },
) {}

export class WardedHttpInternalError extends Schema.TaggedError<WardedHttpInternalError>()(
  "WardedHttpInternalError",
  {
    code: Schema.Number,
    message: Schema.String,
  },
) {}

export const BadRequestErrorSchema = WardedHttpBadRequest.pipe(HttpApiSchema.status(400));
export const NotFoundErrorSchema = WardedHttpNotFound.pipe(HttpApiSchema.status(404));
export const ConflictErrorSchema = WardedHttpConflict.pipe(HttpApiSchema.status(409));
export const InternalErrorSchema = WardedHttpInternalError.pipe(HttpApiSchema.status(500));

const StandardErrors = [
  BadRequestErrorSchema,
  NotFoundErrorSchema,
  ConflictErrorSchema,
  InternalErrorSchema,
] as const;

/* -------------------------------------------------------------------------- */
/*  Shared OpenFGA 1.1 JSON wire schemas                                      */
/* -------------------------------------------------------------------------- */

export const ConsistencySchema = Schema.Literals([
  "UNSPECIFIED",
  "MINIMIZE_LATENCY",
  "HIGHER_CONSISTENCY",
]);

export const StoreSchema = Schema.Struct({
  id: Schema.String,
  name: Schema.String,
  created_at: Schema.String,
  updated_at: Schema.String,
});

export const CreateStorePayloadSchema = Schema.Struct({
  name: Schema.String,
});

export const ListStoresResponseSchema = Schema.Struct({
  stores: Schema.Array(StoreSchema),
  continuation_token: Schema.optionalKey(Schema.String),
});

export const StreamedListObjectsChunkSchema = Schema.Struct({
  result: Schema.Struct({
    object: Schema.String,
  }),
});

export const JsonRecordSchema = Schema.Record(Schema.String, Schema.Unknown);

export const TupleConditionSchema = Schema.Struct({
  name: Schema.String,
  context: Schema.optionalKey(JsonRecordSchema),
});

export const TupleKeySchema = Schema.Struct({
  user: Schema.String,
  relation: Schema.String,
  object: Schema.String,
  condition: Schema.optionalKey(TupleConditionSchema),
});

export const ContextualTuplesSchema = Schema.Struct({
  tuple_keys: Schema.Array(TupleKeySchema),
});

export const WriteModelPayloadSchema = Schema.Struct({
  dsl: Schema.optionalKey(Schema.String),
  schema_version: Schema.optionalKey(Schema.Literal("1.1")),
  type_definitions: Schema.optionalKey(Schema.Array(Schema.Unknown)),
  conditions: Schema.optionalKey(JsonRecordSchema),
});

export const WriteModelResponseSchema = Schema.Struct({
  authorization_model_id: Schema.String,
});

export const ModelSummarySchema = Schema.Struct({
  id: Schema.String,
  schema_version: Schema.Literal("1.1"),
  type_definitions: Schema.Array(Schema.Unknown),
  conditions: Schema.optionalKey(JsonRecordSchema),
  dsl: Schema.optionalKey(Schema.String),
  created_at: Schema.String,
});

export const ReadModelResponseSchema = Schema.Struct({
  authorization_model: ModelSummarySchema,
});

export const ReadModelsResponseSchema = Schema.Struct({
  authorization_models: Schema.Array(ModelSummarySchema),
  continuation_token: Schema.optionalKey(Schema.String),
});

export const WritePayloadSchema = Schema.Struct({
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
});

export const WriteResponseSchema = Schema.Struct({
  consistency_token: Schema.Number,
});

export const ReadPayloadSchema = Schema.Struct({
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
});

export const ReadResponseSchema = Schema.Struct({
  tuples: Schema.Array(Schema.Struct({ key: TupleKeySchema })),
  continuation_token: Schema.optionalKey(Schema.String),
});

export const ReadChangesResponseSchema = Schema.Struct({
  changes: Schema.Array(
    Schema.Struct({
      sequence: Schema.Number,
      operation: Schema.Literals(["TUPLE_OPERATION_WRITE", "TUPLE_OPERATION_DELETE"]),
      tuple_key: TupleKeySchema,
      timestamp: Schema.String,
    }),
  ),
  continuation_token: Schema.optionalKey(Schema.String),
});

export const CheckPayloadSchema = Schema.Struct({
  tuple_key: TupleKeySchema,
  contextual_tuples: Schema.optionalKey(ContextualTuplesSchema),
  context: Schema.optionalKey(JsonRecordSchema),
  authorization_model_id: Schema.optionalKey(Schema.String),
  min_consistency_token: Schema.optionalKey(Schema.Number),
  consistency: Schema.optionalKey(ConsistencySchema),
});

export const CheckResponseSchema = Schema.Struct({
  allowed: Schema.Boolean,
  outcome: Schema.Literals(["allowed", "denied", "cycle", "depthExceeded", "conditionError"]),
  consistency_token: Schema.Number,
  cached: Schema.Boolean,
});

export const BatchCheckPayloadSchema = Schema.Struct({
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
});

export const BatchCheckSingleResultSchema = Schema.Struct({
  allowed: Schema.optionalKey(Schema.Boolean),
  outcome: Schema.optionalKey(
    Schema.Literals(["allowed", "denied", "cycle", "depthExceeded", "conditionError"]),
  ),
  error: Schema.optionalKey(
    Schema.Struct({
      code: Schema.Number,
      message: Schema.String,
    }),
  ),
});

export const BatchCheckResponseSchema = Schema.Struct({
  consistency_token: Schema.Number,
  result: Schema.Record(Schema.String, BatchCheckSingleResultSchema),
});

export const ExpandPayloadSchema = Schema.Struct({
  tuple_key: Schema.Struct({
    relation: Schema.String,
    object: Schema.String,
  }),
  contextual_tuples: Schema.optionalKey(ContextualTuplesSchema),
  authorization_model_id: Schema.optionalKey(Schema.String),
});

export const ExpandResponseSchema = Schema.Struct({
  tree: Schema.Unknown,
  consistency_token: Schema.Number,
});

export const ListObjectsPayloadSchema = Schema.Struct({
  user: Schema.String,
  relation: Schema.String,
  type: Schema.String,
  contextual_tuples: Schema.optionalKey(ContextualTuplesSchema),
  context: Schema.optionalKey(JsonRecordSchema),
  authorization_model_id: Schema.optionalKey(Schema.String),
  consistency: Schema.optionalKey(ConsistencySchema),
});

export const ListObjectsResponseSchema = Schema.Struct({
  objects: Schema.Array(Schema.String),
  consistency_token: Schema.Number,
});

export const ListUsersPayloadSchema = Schema.Struct({
  object: Schema.Struct({
    type: Schema.String,
    id: Schema.String,
  }),
  relation: Schema.String,
  user_filters: Schema.Array(
    Schema.Struct({
      type: Schema.String,
      relation: Schema.optionalKey(Schema.String),
    }),
  ),
  contextual_tuples: Schema.optionalKey(ContextualTuplesSchema),
  context: Schema.optionalKey(JsonRecordSchema),
  authorization_model_id: Schema.optionalKey(Schema.String),
});

export const ListUsersResponseSchema = Schema.Struct({
  users: Schema.Array(Schema.String),
  consistency_token: Schema.Number,
});

export const AssertionWireSchema = Schema.Struct({
  tuple_key: TupleKeySchema,
  expectation: Schema.Boolean,
  contextual_tuples: Schema.optionalKey(Schema.Array(TupleKeySchema)),
  context: Schema.optionalKey(JsonRecordSchema),
});

export const WriteAssertionsPayloadSchema = Schema.Struct({
  assertions: Schema.Array(AssertionWireSchema),
});

export const ReadAssertionsResponseSchema = Schema.Struct({
  authorization_model_id: Schema.String,
  assertions: Schema.Array(AssertionWireSchema),
});

export const RunAssertionsResponseSchema = Schema.Struct({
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
});

/* -------------------------------------------------------------------------- */
/*  Warded OpenFGA-compatible HttpApi Definition                              */
/* -------------------------------------------------------------------------- */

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
      payload: CreateStorePayloadSchema,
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
      success: ListStoresResponseSchema,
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
      payload: WriteModelPayloadSchema,
      success: WriteModelResponseSchema,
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
      success: ReadModelsResponseSchema,
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.get(
      "readAuthorizationModel",
      "/stores/:storeId/authorization-models/:modelId",
      {
        params: { storeId: Schema.String, modelId: Schema.String },
        success: ReadModelResponseSchema,
        error: StandardErrors,
      },
    ),
  )
  .add(
    HttpApiEndpoint.post("write", "/stores/:storeId/write", {
      params: { storeId: Schema.String },
      payload: WritePayloadSchema,
      success: WriteResponseSchema,
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.post("read", "/stores/:storeId/read", {
      params: { storeId: Schema.String },
      payload: ReadPayloadSchema,
      success: ReadResponseSchema,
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
      success: ReadChangesResponseSchema,
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.post("check", "/stores/:storeId/check", {
      params: { storeId: Schema.String },
      payload: CheckPayloadSchema,
      success: CheckResponseSchema,
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.post("batchCheck", "/stores/:storeId/batch-check", {
      params: { storeId: Schema.String },
      payload: BatchCheckPayloadSchema,
      success: BatchCheckResponseSchema,
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.post("expand", "/stores/:storeId/expand", {
      params: { storeId: Schema.String },
      payload: ExpandPayloadSchema,
      success: ExpandResponseSchema,
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.post("listObjects", "/stores/:storeId/list-objects", {
      params: { storeId: Schema.String },
      payload: ListObjectsPayloadSchema,
      success: ListObjectsResponseSchema,
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.post("streamedListObjects", "/stores/:storeId/streamed-list-objects", {
      params: { storeId: Schema.String },
      payload: ListObjectsPayloadSchema,
      success: HttpApiSchema.StreamNdjson({ schema: StreamedListObjectsChunkSchema }),
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.post("listUsers", "/stores/:storeId/list-users", {
      params: { storeId: Schema.String },
      payload: ListUsersPayloadSchema,
      success: ListUsersResponseSchema,
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.put("writeAssertions", "/stores/:storeId/assertions/:modelId", {
      params: { storeId: Schema.String, modelId: Schema.String },
      payload: WriteAssertionsPayloadSchema,
      success: Schema.Struct({ ok: Schema.Literal(true) }),
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.get("readAssertions", "/stores/:storeId/assertions/:modelId", {
      params: { storeId: Schema.String, modelId: Schema.String },
      success: ReadAssertionsResponseSchema,
      error: StandardErrors,
    }),
  )
  .add(
    HttpApiEndpoint.post("runAssertions", "/stores/:storeId/assertions/:modelId/run", {
      params: { storeId: Schema.String, modelId: Schema.String },
      success: RunAssertionsResponseSchema,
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
