import { fromOpenFgaJson, toOpenFgaJson } from "../dsl.ts";
import {
  ModelParseError,
  ModelValidationError,
  ResolutionTooComplexError,
  TupleConflictError,
  WardedValidationError,
} from "../errors.ts";
import { toOpenFgaExpandTree } from "../eval.ts";
import type { WardedClient, WardedEngine } from "../runtime.ts";
import {
  formatObjectRef,
  formatUserRef,
  normalizeObjectRef,
  type AssertionInput,
  type ConsistencyPreference,
  type ModelRecord,
  type Tuple,
  type TupleCondition,
  type TupleInput,
} from "../types.ts";
import {
  createBearerAuthenticator,
  type BearerAuthenticator,
  type WardedHttpAuthOptions,
} from "./auth.ts";

export const MAX_HTTP_BATCH_CHECK_SIZE = 100;
export const MAX_HTTP_BODY_BYTES = 2 * 1024 * 1024;

export interface HttpHandlerOptions {
  readonly auth?: WardedHttpAuthOptions;
  readonly onInternalError?: (info: { readonly route: string; readonly error: unknown }) => void | Promise<void>;
}

export interface WardedHttpApp {
  readonly handler: (request: Request) => Promise<Response>;
  readonly dispose: () => Promise<void>;
}

const JSON_HEADERS = { "content-type": "application/json" } as const;

const jsonResponse = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: JSON_HEADERS });

const errorResponse = (status: number, code: number, message: string): Response =>
  jsonResponse({ code, message }, status);

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const VALID_CONSISTENCIES = new Set<string>([
  "UNSPECIFIED",
  "MINIMIZE_LATENCY",
  "HIGHER_CONSISTENCY",
]);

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

class HttpBadRequestError extends Error {
  readonly code: number;
  constructor(message: string, code = 2000) {
    super(message);
    this.code = code;
  }
}

const parseStrictQueryPageSize = (raw: string | null): number | undefined => {
  if (raw === null) return undefined;
  if (!/^\d+$/.test(raw)) {
    throw new HttpBadRequestError(`Invalid page_size '${raw}': expected positive integer`);
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 1 || n > 1000) {
    throw new HttpBadRequestError(`Invalid page_size '${raw}': expected integer between 1 and 1000`);
  }
  return n;
};

const parseJsonBody = async (request: Request): Promise<Record<string, unknown>> => {
  const raw = await request.text();
  if (new TextEncoder().encode(raw).byteLength > MAX_HTTP_BODY_BYTES) {
    throw new HttpBadRequestError(`Request body exceeds maximum size (${MAX_HTTP_BODY_BYTES} bytes)`);
  }
  if (!raw.trim()) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new HttpBadRequestError("Malformed JSON request body");
  }
  if (!isPlainObject(parsed)) {
    throw new HttpBadRequestError("Request body must be a JSON object");
  }
  return parsed;
};

const requireString = (val: unknown, field: string): string => {
  if (typeof val !== "string") {
    throw new HttpBadRequestError(`Field '${field}' must be a string`);
  }
  return val;
};

const optionalString = (val: unknown, field: string): string | undefined => {
  if (val === undefined) return undefined;
  if (typeof val !== "string") {
    throw new HttpBadRequestError(`Field '${field}' must be a string`);
  }
  return val;
};

const optionalNumber = (val: unknown, field: string): number | undefined => {
  if (val === undefined) return undefined;
  if (typeof val !== "number" || !Number.isFinite(val)) {
    throw new HttpBadRequestError(`Field '${field}' must be a finite number`);
  }
  return val;
};

const optionalRecord = (val: unknown, field: string): Readonly<Record<string, unknown>> | undefined => {
  if (val === undefined) return undefined;
  if (!isPlainObject(val)) {
    throw new HttpBadRequestError(`Field '${field}' must be an object`);
  }
  return val;
};

const optionalConsistency = (val: unknown): ConsistencyPreference | undefined => {
  if (val === undefined) return undefined;
  if (typeof val !== "string" || !VALID_CONSISTENCIES.has(val)) {
    throw new HttpBadRequestError(`Invalid consistency '${String(val)}'`);
  }
  return val as ConsistencyPreference;
};

const parseTupleKeyWire = (
  raw: unknown,
  label: string,
): {
  readonly user: string;
  readonly relation: string;
  readonly object: string;
  readonly condition?: TupleCondition;
} => {
  if (!isPlainObject(raw)) {
    throw new HttpBadRequestError(`${label} must be an object`);
  }
  const user = requireString(raw.user, `${label}.user`);
  const relation = requireString(raw.relation, `${label}.relation`);
  const object = requireString(raw.object, `${label}.object`);
  let condition: TupleInput["condition"];
  if (raw.condition !== undefined) {
    if (!isPlainObject(raw.condition)) {
      throw new HttpBadRequestError(`${label}.condition must be an object`);
    }
    const name = requireString(raw.condition.name, `${label}.condition.name`);
    const context = optionalRecord(raw.condition.context, `${label}.condition.context`);
    condition = context !== undefined ? { name, context } : { name };
  }
  return condition !== undefined ? { user, relation, object, condition } : { user, relation, object };
};

const parseContextualTuplesWire = (raw: unknown): readonly TupleInput[] | undefined => {
  if (raw === undefined) return undefined;
  if (!isPlainObject(raw) || !Array.isArray(raw.tuple_keys)) {
    throw new HttpBadRequestError("'contextual_tuples.tuple_keys' must be an array");
  }
  return raw.tuple_keys.map((t, i) => parseTupleKeyWire(t, `contextual_tuples.tuple_keys[${i}]`));
};

/**
 * Generate an OpenAPI 3.1.0 specification object for Warded's OpenFGA 1.1 HTTP API.
 */
export function openApi() {
  return {
    openapi: "3.1.0",
    info: {
      title: "Warded Authorization API",
      version: "0.1.0",
      description:
        "OpenFGA 1.1 compatible authorization API backed by Warded's Lean 4 verified evaluator.",
    },
    paths: {
      "/health": { get: { operationId: "health", summary: "Health check" } },
      "/stores": {
        post: { operationId: "createStore", summary: "Create a store" },
        get: { operationId: "listStores", summary: "List stores" },
      },
      "/stores/{storeId}": {
        get: { operationId: "getStore", summary: "Get a store" },
        delete: { operationId: "deleteStore", summary: "Delete a store" },
      },
      "/stores/{storeId}/authorization-models": {
        post: { operationId: "writeAuthorizationModel", summary: "Write an authorization model" },
        get: { operationId: "readAuthorizationModels", summary: "List authorization models" },
      },
      "/stores/{storeId}/authorization-models/{modelId}": {
        get: { operationId: "readAuthorizationModel", summary: "Read an authorization model" },
      },
      "/stores/{storeId}/write": { post: { operationId: "write", summary: "Write or delete relationship tuples" } },
      "/stores/{storeId}/read": { post: { operationId: "read", summary: "Read relationship tuples" } },
      "/stores/{storeId}/changes": { get: { operationId: "readChanges", summary: "Read tuple changelog" } },
      "/stores/{storeId}/check": { post: { operationId: "check", summary: "Check authorization" } },
      "/stores/{storeId}/batch-check": { post: { operationId: "batchCheck", summary: "Batch check authorization" } },
      "/stores/{storeId}/expand": { post: { operationId: "expand", summary: "Expand userset tree" } },
      "/stores/{storeId}/list-objects": { post: { operationId: "listObjects", summary: "List authorized objects" } },
      "/stores/{storeId}/streamed-list-objects": {
        post: { operationId: "streamedListObjects", summary: "Stream authorized objects (NDJSON)" },
      },
      "/stores/{storeId}/list-users": { post: { operationId: "listUsers", summary: "List authorized users" } },
      "/stores/{storeId}/assertions/{modelId}": {
        put: { operationId: "writeAssertions", summary: "Write assertions" },
        get: { operationId: "readAssertions", summary: "Read assertions" },
      },
      "/stores/{storeId}/assertions/{modelId}/run": {
        post: { operationId: "runAssertions", summary: "Run assertions" },
      },
    },
  } as const;
}

const resolveEngine = (target: WardedEngine | WardedClient<any>): WardedEngine =>
  "engine" in target ? target.engine : target;

/**
 * Build a pure Web Standards Fetch handler (`(request: Request) => Promise<Response>`)
 * exposing Warded's OpenFGA 1.1 HTTP API with zero `effect` imports.
 */
export function make(
  target: WardedEngine | WardedClient<any>,
  options?: HttpHandlerOptions,
): WardedHttpApp {
  const engine = resolveEngine(target);
  const authenticator: BearerAuthenticator | undefined = options?.auth
    ? createBearerAuthenticator(options.auth)
    : undefined;

  const reportInternal = (route: string, error: unknown): void => {
    if (!options?.onInternalError) return;
    try {
      void Promise.resolve(options.onInternalError({ route, error })).catch(() => {});
    } catch {
      // Swallow observer failures to preserve HTTP 500 response.
    }
  };

  const mapErrorToResponse = (route: string, err: unknown): Response => {
    if (err instanceof HttpBadRequestError) {
      return errorResponse(400, err.code, err.message);
    }
    if (err instanceof WardedValidationError || err instanceof ResolutionTooComplexError) {
      return errorResponse(400, err.code, err.message);
    }
    if (err instanceof ModelParseError || err instanceof ModelValidationError) {
      return errorResponse(400, 2000, err.message);
    }
    if (err instanceof TupleConflictError) {
      return errorResponse(409, err.kind === "duplicate" ? 2009 : 2017, err.message);
    }
    reportInternal(route, err);
    return errorResponse(500, 5000, "Internal server error");
  };

  const routeRequest = async (request: Request, url: URL): Promise<Response> => {
    const method = request.method.toUpperCase();
    const pathname = url.pathname.length > 1 && url.pathname.endsWith("/")
      ? url.pathname.slice(0, -1)
      : url.pathname;

    if (method === "GET" && pathname === "/health") {
      return jsonResponse({ status: "ok", engine: "warded" });
    }
    if (method === "GET" && pathname === "/openapi.json") {
      return jsonResponse(openApi());
    }

    const segments = pathname.split("/").filter((s) => s.length > 0);
    if (segments[0] !== "stores") {
      return errorResponse(404, 4004, `Route '${method} ${pathname}' not found`);
    }

    // /stores
    if (segments.length === 1) {
      if (method === "POST") {
        const body = await parseJsonBody(request);
        const name = requireString(body.name, "name");
        const store = await engine.createStore(name);
        return jsonResponse(
          {
            id: store.id,
            name: store.name,
            created_at: store.createdAt,
            updated_at: store.updatedAt,
          },
          201,
        );
      }
      if (method === "GET") {
        const name = url.searchParams.get("name") ?? undefined;
        const pageSize = parseStrictQueryPageSize(url.searchParams.get("page_size"));
        const continuationToken = url.searchParams.get("continuation_token") ?? undefined;
        const res = await engine.listStores({
          ...(name !== undefined ? { name } : {}),
          ...(pageSize !== undefined ? { pageSize } : {}),
          ...(continuationToken !== undefined ? { continuationToken } : {}),
        });
        return jsonResponse({
          stores: res.stores.map((s) => ({
            id: s.id,
            name: s.name,
            created_at: s.createdAt,
            updated_at: s.updatedAt,
          })),
          ...(res.continuationToken !== undefined ? { continuation_token: res.continuationToken } : {}),
        });
      }
      return errorResponse(405, 4005, `Method '${method}' not allowed`);
    }

    const storeId = decodeURIComponent(segments[1]!);

    // /stores/:storeId
    if (segments.length === 2) {
      if (method === "GET") {
        const store = await engine.getStore(storeId);
        if (!store) return errorResponse(404, 4000, `Store '${storeId}' not found`);
        return jsonResponse({
          id: store.id,
          name: store.name,
          created_at: store.createdAt,
          updated_at: store.updatedAt,
        });
      }
      if (method === "DELETE") {
        const existed = await engine.deleteStore(storeId);
        if (!existed) return errorResponse(404, 4000, `Store '${storeId}' not found`);
        return new Response(null, { status: 204 });
      }
      return errorResponse(405, 4005, `Method '${method}' not allowed`);
    }

    const action = segments[2]!;

    // /stores/:storeId/authorization-models[/:modelId]
    if (action === "authorization-models") {
      if (segments.length === 3) {
        if (method === "POST") {
          const body = await parseJsonBody(request);
          let modelInput: string | ReturnType<typeof fromOpenFgaJson>;
          if (body.dsl !== undefined) {
            modelInput = requireString(body.dsl, "dsl");
          } else if (body.type_definitions !== undefined) {
            if (!Array.isArray(body.type_definitions)) {
              throw new HttpBadRequestError("'type_definitions' must be an array");
            }
            const rawJson: Record<string, unknown> = {
              schema_version: "1.1",
              type_definitions: body.type_definitions,
              ...(body.conditions !== undefined ? { conditions: body.conditions } : {}),
            };
            modelInput = fromOpenFgaJson(rawJson);
          } else {
            throw new HttpBadRequestError("Provide either 'dsl' or OpenFGA JSON 'type_definitions'");
          }
          const rec = await engine.writeAuthorizationModel(storeId, modelInput);
          return jsonResponse({ authorization_model_id: rec.id });
        }
        if (method === "GET") {
          const pageSize = parseStrictQueryPageSize(url.searchParams.get("page_size"));
          const continuationToken = url.searchParams.get("continuation_token") ?? undefined;
          const res = await engine.readAuthorizationModels(storeId, {
            ...(pageSize !== undefined ? { pageSize } : {}),
            ...(continuationToken !== undefined ? { continuationToken } : {}),
          });
          return jsonResponse({
            authorization_models: res.models.map(toModelSummary),
            ...(res.continuationToken !== undefined
              ? { continuation_token: res.continuationToken }
              : {}),
          });
        }
      } else if (segments.length === 4 && method === "GET") {
        const modelId = decodeURIComponent(segments[3]!);
        const rec = await engine.readAuthorizationModel(storeId, modelId);
        if (!rec) return errorResponse(404, 4001, `Authorization model '${modelId}' not found`);
        return jsonResponse({ authorization_model: toModelSummary(rec) });
      }
      return errorResponse(404, 4004, `Route '${method} ${pathname}' not found`);
    }

    // /stores/:storeId/write
    if (action === "write" && segments.length === 3 && method === "POST") {
      const body = await parseJsonBody(request);
      let writes: readonly TupleInput[] | undefined;
      let onDuplicate: "ignore" | "error" | undefined;
      if (body.writes !== undefined) {
        if (!isPlainObject(body.writes) || !Array.isArray(body.writes.tuple_keys)) {
          throw new HttpBadRequestError("'writes.tuple_keys' must be an array");
        }
        writes = body.writes.tuple_keys.map((t, i) => parseTupleKeyWire(t, `writes.tuple_keys[${i}]`));
        if (body.writes.on_duplicate !== undefined) {
          if (body.writes.on_duplicate !== "ignore" && body.writes.on_duplicate !== "error") {
            throw new HttpBadRequestError("Invalid 'writes.on_duplicate'");
          }
          onDuplicate = body.writes.on_duplicate;
        }
      }
      let deletes: readonly TupleInput[] | undefined;
      let onMissing: "ignore" | "error" | undefined;
      if (body.deletes !== undefined) {
        if (!isPlainObject(body.deletes) || !Array.isArray(body.deletes.tuple_keys)) {
          throw new HttpBadRequestError("'deletes.tuple_keys' must be an array");
        }
        deletes = body.deletes.tuple_keys.map((t, i) => parseTupleKeyWire(t, `deletes.tuple_keys[${i}]`));
        if (body.deletes.on_missing !== undefined) {
          if (body.deletes.on_missing !== "ignore" && body.deletes.on_missing !== "error") {
            throw new HttpBadRequestError("Invalid 'deletes.on_missing'");
          }
          onMissing = body.deletes.on_missing;
        }
      }
      const modelId = optionalString(body.authorization_model_id, "authorization_model_id");
      const res = await engine.write({
        tenantId: storeId,
        ...(writes !== undefined ? { writes } : {}),
        ...(deletes !== undefined ? { deletes } : {}),
        ...(onDuplicate !== undefined ? { onDuplicate } : {}),
        ...(onMissing !== undefined ? { onMissing } : {}),
        ...(modelId !== undefined ? { modelId } : {}),
      });
      return jsonResponse({ consistency_token: res.consistencyToken });
    }

    // /stores/:storeId/read
    if (action === "read" && segments.length === 3 && method === "POST") {
      const body = await parseJsonBody(request);
      const tk = optionalRecord(body.tuple_key, "tuple_key");
      const user = tk ? optionalString(tk.user, "tuple_key.user") : undefined;
      const relation = tk ? optionalString(tk.relation, "tuple_key.relation") : undefined;
      const rawObj = tk ? optionalString(tk.object, "tuple_key.object") : undefined;
      const isTypePrefix = rawObj !== undefined && rawObj.endsWith(":") && rawObj.length > 1;
      const pageSize = optionalNumber(body.page_size, "page_size");
      const continuationToken = optionalString(body.continuation_token, "continuation_token");
      const res = await engine.read({
        tenantId: storeId,
        ...(user !== undefined ? { user } : {}),
        ...(relation !== undefined ? { relation } : {}),
        ...(rawObj !== undefined && !isTypePrefix ? { object: rawObj } : {}),
        ...(isTypePrefix ? { objectType: rawObj.slice(0, -1) } : {}),
        ...(pageSize !== undefined ? { pageSize } : {}),
        ...(continuationToken !== undefined ? { continuationToken } : {}),
      });
      return jsonResponse({
        tuples: res.tuples.map((t) => ({ key: toTupleWire(t) })),
        ...(res.continuationToken !== undefined ? { continuation_token: res.continuationToken } : {}),
      });
    }

    // /stores/:storeId/changes
    if (action === "changes" && segments.length === 3 && method === "GET") {
      const type = url.searchParams.get("type") ?? undefined;
      const startTime = url.searchParams.get("start_time") ?? undefined;
      const pageSize = parseStrictQueryPageSize(url.searchParams.get("page_size"));
      const continuationToken = url.searchParams.get("continuation_token") ?? undefined;
      const res = await engine.readChanges({
        tenantId: storeId,
        ...(type !== undefined ? { type } : {}),
        ...(startTime !== undefined ? { startTime } : {}),
        ...(pageSize !== undefined ? { pageSize } : {}),
        ...(continuationToken !== undefined ? { continuationToken } : {}),
      });
      return jsonResponse({
        changes: res.changes.map((c) => ({
          sequence: c.sequence,
          operation: c.operation,
          tuple_key: toTupleWire(c.tuple),
          timestamp: c.timestamp,
        })),
        ...(res.continuationToken !== undefined ? { continuation_token: res.continuationToken } : {}),
      });
    }

    // /stores/:storeId/check
    if (action === "check" && segments.length === 3 && method === "POST") {
      const body = await parseJsonBody(request);
      const tk = parseTupleKeyWire(body.tuple_key, "tuple_key");
      const contextualTuples = parseContextualTuplesWire(body.contextual_tuples);
      const context = optionalRecord(body.context, "context");
      const modelId = optionalString(body.authorization_model_id, "authorization_model_id");
      const minConsistencyToken = optionalNumber(body.min_consistency_token, "min_consistency_token");
      const consistency = optionalConsistency(body.consistency);
      const res = await engine.check({
        tenantId: storeId,
        user: tk.user,
        relation: tk.relation,
        object: tk.object,
        ...(contextualTuples !== undefined ? { contextualTuples } : {}),
        ...(context !== undefined ? { context } : {}),
        ...(modelId !== undefined ? { modelId } : {}),
        ...(minConsistencyToken !== undefined ? { minConsistencyToken } : {}),
        ...(consistency !== undefined ? { consistency } : {}),
        signal: request.signal,
      });
      return jsonResponse({
        allowed: res.allowed,
        outcome: res.outcome,
        consistency_token: res.consistencyToken,
        cached: res.cached,
      });
    }

    // /stores/:storeId/batch-check
    if (action === "batch-check" && segments.length === 3 && method === "POST") {
      const body = await parseJsonBody(request);
      if (!Array.isArray(body.checks)) {
        throw new HttpBadRequestError("'checks' must be an array");
      }
      if (body.checks.length > MAX_HTTP_BATCH_CHECK_SIZE) {
        throw new HttpBadRequestError(
          `Batch check size (${body.checks.length}) exceeds maximum allowed (${MAX_HTTP_BATCH_CHECK_SIZE})`,
        );
      }
      const checks = body.checks.map((rawItem, idx) => {
        if (!isPlainObject(rawItem)) {
          throw new HttpBadRequestError(`checks[${idx}] must be an object`);
        }
        const correlationId = requireString(rawItem.correlation_id, `checks[${idx}].correlation_id`);
        const tk = parseTupleKeyWire(rawItem.tuple_key, `checks[${idx}].tuple_key`);
        const contextualTuples = parseContextualTuplesWire(rawItem.contextual_tuples);
        const context = optionalRecord(rawItem.context, `checks[${idx}].context`);
        return {
          correlationId,
          user: tk.user,
          relation: tk.relation,
          object: tk.object,
          ...(contextualTuples !== undefined ? { contextualTuples } : {}),
          ...(context !== undefined ? { context } : {}),
        };
      });
      const modelId = optionalString(body.authorization_model_id, "authorization_model_id");
      const minConsistencyToken = optionalNumber(body.min_consistency_token, "min_consistency_token");
      const consistency = optionalConsistency(body.consistency);

      const res = await engine.batchCheck({
        tenantId: storeId,
        checks,
        ...(modelId !== undefined ? { modelId } : {}),
        ...(minConsistencyToken !== undefined ? { minConsistencyToken } : {}),
        ...(consistency !== undefined ? { consistency } : {}),
        signal: request.signal,
      });
      const result = Object.create(null) as Record<string, unknown>;
      for (const [k, v] of Object.entries(res.results)) {
        result[k] = "error" in v ? { error: v.error } : { allowed: v.allowed, outcome: v.outcome };
      }
      return jsonResponse({ consistency_token: res.consistencyToken, result });
    }

    // /stores/:storeId/expand
    if (action === "expand" && segments.length === 3 && method === "POST") {
      const body = await parseJsonBody(request);
      if (!isPlainObject(body.tuple_key)) {
        throw new HttpBadRequestError("'tuple_key' must be an object");
      }
      const objectStr = requireString(body.tuple_key.object, "tuple_key.object");
      const relation = requireString(body.tuple_key.relation, "tuple_key.relation");
      const contextualTuples = parseContextualTuplesWire(body.contextual_tuples);
      const modelId = optionalString(body.authorization_model_id, "authorization_model_id");
      const res = await engine.expand({
        tenantId: storeId,
        object: objectStr,
        relation,
        ...(contextualTuples !== undefined ? { contextualTuples } : {}),
        ...(modelId !== undefined ? { modelId } : {}),
        signal: request.signal,
      });
      const objRef = normalizeObjectRef(objectStr);
      if (!objRef) {
        throw new HttpBadRequestError(`Invalid expand object '${objectStr}'`);
      }
      return jsonResponse({
        tree: toOpenFgaExpandTree(objRef, relation, res.tree),
        consistency_token: res.consistencyToken,
      });
    }

    // /stores/:storeId/list-objects
    if (action === "list-objects" && segments.length === 3 && method === "POST") {
      const body = await parseJsonBody(request);
      const user = requireString(body.user, "user");
      const relation = requireString(body.relation, "relation");
      const type = requireString(body.type, "type");
      const contextualTuples = parseContextualTuplesWire(body.contextual_tuples);
      const context = optionalRecord(body.context, "context");
      const modelId = optionalString(body.authorization_model_id, "authorization_model_id");
      const consistency = optionalConsistency(body.consistency);
      const res = await engine.listObjects({
        tenantId: storeId,
        user,
        relation,
        type,
        ...(contextualTuples !== undefined ? { contextualTuples } : {}),
        ...(context !== undefined ? { context } : {}),
        ...(modelId !== undefined ? { modelId } : {}),
        ...(consistency !== undefined ? { consistency } : {}),
        signal: request.signal,
      });
      return jsonResponse({
        objects: res.objects.map(formatObjectRef),
        consistency_token: res.consistencyToken,
      });
    }

    // /stores/:storeId/streamed-list-objects
    if (action === "streamed-list-objects" && segments.length === 3 && method === "POST") {
      const body = await parseJsonBody(request);
      const user = requireString(body.user, "user");
      const relation = requireString(body.relation, "relation");
      const type = requireString(body.type, "type");
      const contextualTuples = parseContextualTuplesWire(body.contextual_tuples);
      const context = optionalRecord(body.context, "context");
      const modelId = optionalString(body.authorization_model_id, "authorization_model_id");
      const consistency = optionalConsistency(body.consistency);

      const iterable = engine.streamListObjects({
        tenantId: storeId,
        user,
        relation,
        type,
        ...(contextualTuples !== undefined ? { contextualTuples } : {}),
        ...(context !== undefined ? { context } : {}),
        ...(modelId !== undefined ? { modelId } : {}),
        ...(consistency !== undefined ? { consistency } : {}),
        signal: request.signal,
      });

      // Pull the first item eagerly so validation/model errors return HTTP 400 cleanly before 200 headers.
      const iterator = iterable[Symbol.asyncIterator]();
      const first = await iterator.next();
      const encoder = new TextEncoder();

      const stream = new ReadableStream<Uint8Array>({
        async start(controller) {
          try {
            if (!first.done) {
              controller.enqueue(
                encoder.encode(`${JSON.stringify({ result: { object: formatObjectRef(first.value) } })}\n`),
              );
              while (true) {
                const next = await iterator.next();
                if (next.done) break;
                controller.enqueue(
                  encoder.encode(`${JSON.stringify({ result: { object: formatObjectRef(next.value) } })}\n`),
                );
              }
            }
            controller.close();
          } catch (err) {
            controller.error(err);
          }
        },
        async cancel() {
          if (iterator.return) await iterator.return();
        },
      });

      return new Response(stream, {
        status: 200,
        headers: { "content-type": "application/x-ndjson" },
      });
    }

    // /stores/:storeId/list-users
    if (action === "list-users" && segments.length === 3 && method === "POST") {
      const body = await parseJsonBody(request);
      if (!isPlainObject(body.object)) {
        throw new HttpBadRequestError("'object' must be an object with 'type' and 'id'");
      }
      const objType = requireString(body.object.type, "object.type");
      const objId = requireString(body.object.id, "object.id");
      const relation = requireString(body.relation, "relation");
      if (!Array.isArray(body.user_filters)) {
        throw new HttpBadRequestError("'user_filters' must be an array");
      }
      const filters = body.user_filters.map((f, idx) => {
        if (!isPlainObject(f)) {
          throw new HttpBadRequestError(`user_filters[${idx}] must be an object`);
        }
        const fType = requireString(f.type, `user_filters[${idx}].type`);
        const fRel = optionalString(f.relation, `user_filters[${idx}].relation`);
        return fRel !== undefined ? { typeName: fType, relation: fRel } : { typeName: fType };
      });
      const contextualTuples = parseContextualTuplesWire(body.contextual_tuples);
      const context = optionalRecord(body.context, "context");
      const modelId = optionalString(body.authorization_model_id, "authorization_model_id");
      const res = await engine.listUsers({
        tenantId: storeId,
        object: { typeName: objType, id: objId },
        relation,
        filters,
        ...(contextualTuples !== undefined ? { contextualTuples } : {}),
        ...(context !== undefined ? { context } : {}),
        ...(modelId !== undefined ? { modelId } : {}),
        signal: request.signal,
      });
      return jsonResponse({
        users: res.users.map(formatUserRef),
        consistency_token: res.consistencyToken,
      });
    }

    // /stores/:storeId/assertions/:modelId[/run]
    if (action === "assertions" && (segments.length === 4 || segments.length === 5)) {
      const modelId = decodeURIComponent(segments[3]!);
      if (segments.length === 4 && method === "PUT") {
        const body = await parseJsonBody(request);
        if (!Array.isArray(body.assertions)) {
          throw new HttpBadRequestError("'assertions' must be an array");
        }
        const assertions: AssertionInput[] = body.assertions.map((rawA, idx) => {
          if (!isPlainObject(rawA)) {
            throw new HttpBadRequestError(`assertions[${idx}] must be an object`);
          }
          const tk = parseTupleKeyWire(rawA.tuple_key, `assertions[${idx}].tuple_key`);
          if (typeof rawA.expectation !== "boolean") {
            throw new HttpBadRequestError(`assertions[${idx}].expectation must be a boolean`);
          }
          const contextualTuples =
            rawA.contextual_tuples !== undefined
              ? (() => {
                  if (!Array.isArray(rawA.contextual_tuples)) {
                    throw new HttpBadRequestError(`assertions[${idx}].contextual_tuples must be an array`);
                  }
                  return rawA.contextual_tuples.map((ct, ci) =>
                    parseTupleKeyWire(ct, `assertions[${idx}].contextual_tuples[${ci}]`),
                  );
                })()
              : undefined;
          const context = optionalRecord(rawA.context, `assertions[${idx}].context`);
          return {
            user: tk.user,
            relation: tk.relation,
            object: tk.object,
            expectation: rawA.expectation,
            ...(contextualTuples !== undefined ? { contextualTuples } : {}),
            ...(context !== undefined ? { context } : {}),
          };
        });
        await engine.writeAssertions({ tenantId: storeId, modelId, assertions });
        return jsonResponse({ ok: true });
      }
      if (segments.length === 4 && method === "GET") {
        const res = await engine.readAssertions({ tenantId: storeId, modelId });
        return jsonResponse({
          authorization_model_id: res.modelId,
          assertions: res.assertions.map(toAssertionWire),
        });
      }
      if (segments.length === 5 && segments[4] === "run" && method === "POST") {
        const res = await engine.runAssertions({ tenantId: storeId, modelId });
        return jsonResponse({
          authorization_model_id: res.modelId,
          passed: res.passed,
          results: res.results.map((r) => ({
            passed: r.passed,
            ...(r.actual !== undefined ? { actual: r.actual } : {}),
            ...(r.error !== undefined ? { error: r.error } : {}),
            assertion: toAssertionWire(r.assertion),
          })),
        });
      }
    }

    return errorResponse(404, 4004, `Route '${method} ${pathname}' not found`);
  };

  return {
    async handler(request: Request): Promise<Response> {
      const url = new URL(request.url);
      if (authenticator) {
        const authErr = await authenticator.authenticate(request, url.pathname);
        if (authErr) return authErr;
      }
      try {
        return await routeRequest(request, url);
      } catch (err) {
        return mapErrorToResponse(`${request.method} ${url.pathname}`, err);
      }
    },
    async dispose() {
      await Promise.all([
        authenticator?.dispose() ?? Promise.resolve(),
        engine.dispose(),
      ]);
    },
  };
}

/* -------------------------------------------------------------------------- */
/*  Pure Fetch OpenFGA 1.1 HTTP Client (`Http.client`)                        */
/* -------------------------------------------------------------------------- */

export interface HttpClientOptions {
  readonly baseUrl: string | URL;
  readonly token?: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly fetch?: typeof globalThis.fetch;
}

export class WardedHttpClientError extends Error {
  readonly status: number;
  readonly code: number;
  constructor(status: number, code: number, message: string) {
    super(message);
    this.name = "WardedHttpClientError";
    this.status = status;
    this.code = code;
  }
}

export function client(options: HttpClientOptions) {
  const base = String(options.baseUrl).replace(/\/$/, "");
  const fetchImpl = options.fetch ?? globalThis.fetch;

  const requestJson = async <T>(
    method: string,
    path: string,
    body?: unknown,
  ): Promise<T> => {
    const headers: Record<string, string> = {
      accept: "application/json",
      ...(body !== undefined ? { "content-type": "application/json" } : {}),
      ...(options.token ? { authorization: `Bearer ${options.token}` } : {}),
      ...(options.headers ?? {}),
    };
    const res = await fetchImpl(`${base}${path}`, {
      method,
      headers,
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    if (res.status === 204) return undefined as T;
    const text = await res.text();
    const parsed = text ? (JSON.parse(text) as any) : undefined;
    if (!res.ok) {
      throw new WardedHttpClientError(
        res.status,
        typeof parsed?.code === "number" ? parsed.code : res.status,
        typeof parsed?.message === "string" ? parsed.message : `HTTP ${res.status}`,
      );
    }
    return parsed as T;
  };

  return {
    health: () => requestJson<{ readonly status: "ok"; readonly engine: "warded" }>("GET", "/health"),
    createStore: (nameOrBody: string | { readonly name: string }) =>
      requestJson<{ readonly id: string; readonly name: string; readonly created_at: string; readonly updated_at: string }>(
        "POST",
        "/stores",
        typeof nameOrBody === "string" ? { name: nameOrBody } : nameOrBody,
      ),
    listStores: (query?: { readonly name?: string; readonly page_size?: number; readonly continuation_token?: string }) => {
      const qs = new URLSearchParams();
      if (query?.name !== undefined) qs.set("name", query.name);
      if (query?.page_size !== undefined) qs.set("page_size", String(query.page_size));
      if (query?.continuation_token !== undefined) qs.set("continuation_token", query.continuation_token);
      const suffix = qs.size > 0 ? `?${qs.toString()}` : "";
      return requestJson<{ readonly stores: readonly any[]; readonly continuation_token?: string }>(
        "GET",
        `/stores${suffix}`,
      );
    },
    getStore: (storeId: string) =>
      requestJson<{ readonly id: string; readonly name: string; readonly created_at: string; readonly updated_at: string }>(
        "GET",
        `/stores/${encodeURIComponent(storeId)}`,
      ),
    deleteStore: (storeId: string) =>
      requestJson<void>("DELETE", `/stores/${encodeURIComponent(storeId)}`),
    writeAuthorizationModel: (storeId: string, payload: Record<string, unknown>) =>
      requestJson<{ readonly authorization_model_id: string }>(
        "POST",
        `/stores/${encodeURIComponent(storeId)}/authorization-models`,
        payload,
      ),
    readAuthorizationModel: (storeId: string, modelId: string) =>
      requestJson<{ readonly authorization_model: { readonly id: string; readonly [k: string]: unknown } }>(
        "GET",
        `/stores/${encodeURIComponent(storeId)}/authorization-models/${encodeURIComponent(modelId)}`,
      ),
    readAuthorizationModels: (
      storeId: string,
      query?: { readonly page_size?: number; readonly continuation_token?: string },
    ) => {
      const qs = new URLSearchParams();
      if (query?.page_size !== undefined) qs.set("page_size", String(query.page_size));
      if (query?.continuation_token !== undefined) qs.set("continuation_token", query.continuation_token);
      const suffix = qs.size > 0 ? `?${qs.toString()}` : "";
      return requestJson<{ readonly authorization_models: readonly any[]; readonly continuation_token?: string }>(
        "GET",
        `/stores/${encodeURIComponent(storeId)}/authorization-models${suffix}`,
      );
    },
    write: (storeId: string, payload: Record<string, unknown>) =>
      requestJson<{ readonly consistency_token: number }>(
        "POST",
        `/stores/${encodeURIComponent(storeId)}/write`,
        payload,
      ),
    read: (storeId: string, payload: Record<string, unknown>) =>
      requestJson<{ readonly tuples: readonly any[]; readonly continuation_token?: string }>(
        "POST",
        `/stores/${encodeURIComponent(storeId)}/read`,
        payload,
      ),
    readChanges: (
      storeId: string,
      query?: { readonly type?: string; readonly start_time?: string; readonly page_size?: number; readonly continuation_token?: string },
    ) => {
      const qs = new URLSearchParams();
      if (query?.type !== undefined) qs.set("type", query.type);
      if (query?.start_time !== undefined) qs.set("start_time", query.start_time);
      if (query?.page_size !== undefined) qs.set("page_size", String(query.page_size));
      if (query?.continuation_token !== undefined) qs.set("continuation_token", query.continuation_token);
      const suffix = qs.size > 0 ? `?${qs.toString()}` : "";
      return requestJson<{ readonly changes: readonly any[]; readonly continuation_token?: string }>(
        "GET",
        `/stores/${encodeURIComponent(storeId)}/changes${suffix}`,
      );
    },
    check: (storeId: string, payload: Record<string, unknown>) =>
      requestJson<{
        readonly allowed: boolean;
        readonly outcome: string;
        readonly consistency_token: number;
        readonly cached: boolean;
      }>("POST", `/stores/${encodeURIComponent(storeId)}/check`, payload),
    batchCheck: (storeId: string, payload: Record<string, unknown>) =>
      requestJson<{ readonly consistency_token: number; readonly result: Record<string, any> }>(
        "POST",
        `/stores/${encodeURIComponent(storeId)}/batch-check`,
        payload,
      ),
    expand: (storeId: string, payload: Record<string, unknown>) =>
      requestJson<{ readonly tree: unknown; readonly consistency_token: number }>(
        "POST",
        `/stores/${encodeURIComponent(storeId)}/expand`,
        payload,
      ),
    listObjects: (storeId: string, payload: Record<string, unknown>) =>
      requestJson<{ readonly objects: readonly string[]; readonly consistency_token: number }>(
        "POST",
        `/stores/${encodeURIComponent(storeId)}/list-objects`,
        payload,
      ),
    listUsers: (storeId: string, payload: Record<string, unknown>) =>
      requestJson<{ readonly users: readonly string[]; readonly consistency_token: number }>(
        "POST",
        `/stores/${encodeURIComponent(storeId)}/list-users`,
        payload,
      ),
    writeAssertions: (storeId: string, modelId: string, payload: Record<string, unknown>) =>
      requestJson<{ readonly ok: boolean }>(
        "PUT",
        `/stores/${encodeURIComponent(storeId)}/assertions/${encodeURIComponent(modelId)}`,
        payload,
      ),
    readAssertions: (storeId: string, modelId: string) =>
      requestJson<{ readonly authorization_model_id: string; readonly assertions: readonly any[] }>(
        "GET",
        `/stores/${encodeURIComponent(storeId)}/assertions/${encodeURIComponent(modelId)}`,
      ),
    runAssertions: (storeId: string, modelId: string) =>
      requestJson<{ readonly authorization_model_id: string; readonly passed: boolean; readonly results: readonly any[] }>(
        "POST",
        `/stores/${encodeURIComponent(storeId)}/assertions/${encodeURIComponent(modelId)}/run`,
      ),
  };
}
