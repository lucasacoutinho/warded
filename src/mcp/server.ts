// Protocol-native MCP JSON-RPC 2.0 server for Warded (`openfga-mcp` style offline modeling + online store inspection).
// Zero external dependencies and zero Node.js or Effect imports.

import {
  composeModularDsl,
  formatDsl,
  fromOpenFgaJson,
  parseDsl,
  toOpenFgaJson,
  validateModel,
  type OpenFgaAuthorizationModelJson,
} from "../dsl.ts";
import { checkStrict, expandStrict, listObjectsStrict, listUsersStrict } from "../eval.ts";
import { client as createHttpClient } from "../http/handler.ts";
import type { WardedClient, WardedEngine } from "../runtime.ts";
import { diff as diffModels } from "../schema.ts";
import {
  formatObjectRef,
  formatUserRef,
  normalizeTuple,
  parseObjectRef,
  parseUserFilter,
  parseUserRef,
  type AuthModel,
  type Tuple,
  type TupleInput,
} from "../types.ts";

export const SUPPORTED_MCP_PROTOCOL_VERSIONS = [
  "2026-07-28",
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
] as const;

export interface JsonRpcRequest {
  readonly jsonrpc: "2.0";
  readonly id?: string | number | null;
  readonly method: string;
  readonly params?: Record<string, unknown>;
}

export interface JsonRpcSuccessResponse {
  readonly jsonrpc: "2.0";
  readonly id: string | number | null;
  readonly result: unknown;
}

export interface JsonRpcErrorResponse {
  readonly jsonrpc: "2.0";
  readonly id: string | number | null;
  readonly error: {
    readonly code: number;
    readonly message: string;
    readonly data?: unknown;
  };
}

export type JsonRpcResponse = JsonRpcSuccessResponse | JsonRpcErrorResponse;

export interface WardedMcpServerOptions {
  /** Server version advertised in `initialize`. Defaults to `"0.5.1"`. */
  readonly version?: string;
  /** Optional preloaded authorization model (DSL string or parsed `AuthModel`) for offline sandbox queries. */
  readonly model?: string | AuthModel;
  /** Optional preloaded tuples for offline sandbox queries. */
  readonly tuples?: readonly TupleInput[];
  /** Optional embedded Warded engine or typed client for in-process online inspection. */
  readonly engine?: WardedEngine | WardedClient<any>;
  /** Optional remote Warded or OpenFGA 1.1 HTTP base URL for online store inspection. */
  readonly apiUrl?: string;
  /** Optional bearer token for `apiUrl`. */
  readonly apiKey?: string;
  /** Default store / tenant ID when querying an online engine or remote HTTP API. */
  readonly storeId?: string;
  /** Custom Fetch implementation for `apiUrl`. */
  readonly fetch?: typeof globalThis.fetch;
  /**
   * Enable mutating MCP tools (`warded_write_tuples`, `warded_write_model`).
   * Defaults to `false` (read-only) so AI agents cannot modify live authorization state unless opted in.
   */
  readonly allowWrite?: boolean;
}

export interface WardedMcpServer {
  /** Handle a single parsed JSON-RPC 2.0 request or notification. Returns `undefined` for notifications. */
  readonly handleMessage: (message: unknown) => Promise<JsonRpcResponse | undefined>;
  /** Handle a Web Fetch `POST` JSON-RPC 2.0 request (stateless HTTP transport). */
  readonly fetch: (request: Request) => Promise<Response>;
}

interface McpToolDescriptor {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Readonly<Record<string, unknown>>;
}

const MODELING_GUIDE_TEXT = [
  "# Warded & OpenFGA 1.1 Modeling Guide",
  "",
  "## Core syntax",
  "```dsl",
  "model",
  "  schema 1.1",
  "",
  "type user",
  "",
  "type organization",
  "  relations",
  "    define owner: [user]",
  "    define admin: [user] or owner",
  "    define member: [user] or admin",
  "",
  "type tool",
  "  relations",
  "    define blocked: [user, user:*]",
  "    define can_call: [user:*, user, organization#member, user with temporal_grant] but not blocked",
  "",
  "condition temporal_grant(grant_time: timestamp, grant_duration: duration, current_time: timestamp) {",
  "  current_time < grant_time + grant_duration",
  "}",
  "```",
  "",
  "## Warded security guarantees",
  "- `but not` fails closed on cycles, depth limits (cap: 26), or CEL condition errors.",
  "- Persisted tuple condition context takes precedence over runtime request context on key collision.",
  "- Never supply untrusted client/LLM tool arguments as privileged CEL context keys (`granted_scopes`, `client_id`, `current_time`).",
  "- Use `warded_validate_model`, `warded_diff_models`, and `warded_check` to verify changes before deploying.",
].join("\n");

const formatErr = (err: unknown): string => (err instanceof Error ? err.message : String(err));

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);

const parseModelInput = (args: Record<string, unknown>): AuthModel => {
  if (Array.isArray(args.modules) && args.modules.length > 0) {
    const sources = args.modules.map((m) => {
      if (typeof m !== "string") throw new Error("'modules' entries must be DSL strings");
      return m;
    });
    return composeModularDsl(sources);
  }
  if (typeof args.dsl === "string" && args.dsl.trim().length > 0) {
    return parseDsl(args.dsl);
  }
  if (isRecord(args.json)) {
    return fromOpenFgaJson(args.json as unknown as OpenFgaAuthorizationModelJson);
  }
  throw new Error("Provide 'dsl' (string), 'modules' (string[]), or 'json' (OpenFGA model JSON)");
};

const parseTuplesArg = (raw: unknown, fallback: readonly Tuple[]): readonly Tuple[] => {
  if (raw === undefined) return fallback;
  if (!Array.isArray(raw)) throw new Error("'tuples' must be an array");
  const out: Tuple[] = [];
  for (const item of raw) {
    const norm = normalizeTuple(item as TupleInput);
    if (!norm) throw new Error(`Invalid tuple: ${JSON.stringify(item)}`);
    out.push(norm);
  }
  return out;
};

const okTool = (payload: unknown) => ({
  content: [{ type: "text" as const, text: JSON.stringify(payload, null, 2) }],
  structuredContent: payload,
});

const errTool = (message: string) => ({
  isError: true,
  content: [{ type: "text" as const, text: message }],
});

const resolveEngine = (target: WardedEngine | WardedClient<any> | undefined): WardedEngine | undefined =>
  target === undefined ? undefined : "engine" in target ? target.engine : target;

/**
 * Create a protocol-native Warded MCP server supporting both offline model
 * validation/testing and online Warded/OpenFGA store inspection.
 */
export function createMcpServer(options?: WardedMcpServerOptions): WardedMcpServer {
  const version = options?.version ?? "0.5.1";
  const allowWrite = options?.allowWrite ?? false;
  const engine = resolveEngine(options?.engine);
  const httpClient = options?.apiUrl
    ? createHttpClient({
        baseUrl: options.apiUrl,
        ...(options.apiKey !== undefined ? { token: options.apiKey } : {}),
        ...(options.fetch !== undefined ? { fetch: options.fetch } : {}),
      })
    : undefined;
  const isOnline = engine !== undefined || httpClient !== undefined;
  const defaultStoreId = options?.storeId;

  const preloadedModel: AuthModel | undefined =
    options?.model === undefined
      ? undefined
      : typeof options.model === "string"
        ? parseDsl(options.model)
        : options.model;

  const preloadedTuples: readonly Tuple[] = (options?.tuples ?? []).map((t) => {
    const norm = normalizeTuple(t);
    if (!norm) throw new Error(`Invalid preloaded tuple: ${JSON.stringify(t)}`);
    return norm;
  });

  const requireStoreId = (args: Record<string, unknown>): string => {
    const sid =
      typeof args.storeId === "string" && args.storeId.trim().length > 0
        ? args.storeId.trim()
        : defaultStoreId;
    if (!sid) {
      throw new Error("Missing 'storeId' (pass storeId in tool arguments or start with --store-id)");
    }
    return sid;
  };

  const baseTools: readonly McpToolDescriptor[] = [
    {
      name: "warded_validate_model",
      description: "Validate an OpenFGA 1.1/1.2 DSL, modular DSL array, or OpenFGA JSON authorization model.",
      inputSchema: {
        type: "object",
        properties: {
          dsl: { type: "string", description: "OpenFGA 1.1 DSL source" },
          modules: { type: "array", items: { type: "string" }, description: "Modular OpenFGA 1.2 DSL files" },
          json: { type: "object", description: "OpenFGA JSON authorization model" },
        },
      },
    },
    {
      name: "warded_transform_model",
      description: "Convert an authorization model between OpenFGA DSL and OpenFGA JSON.",
      inputSchema: {
        type: "object",
        required: ["to"],
        properties: {
          dsl: { type: "string" },
          modules: { type: "array", items: { type: "string" } },
          json: { type: "object" },
          to: { type: "string", enum: ["json", "dsl"] },
        },
      },
    },
    {
      name: "warded_diff_models",
      description: "Diff two authorization models and report breaking vs non-breaking schema changes.",
      inputSchema: {
        type: "object",
        properties: {
          fromDsl: { type: "string" },
          fromJson: { type: "object" },
          toDsl: { type: "string" },
          toJson: { type: "object" },
        },
      },
    },
    {
      name: "warded_check",
      description:
        "Evaluate an authorization Check (user, relation, object) against an inline/preloaded model (offline) or live store (online).",
      inputSchema: {
        type: "object",
        required: ["user", "relation", "object"],
        properties: {
          user: { type: "string", description: "Subject ref, e.g. 'user:alice'" },
          relation: { type: "string", description: "Relation name, e.g. 'can_call' or 'viewer'" },
          object: { type: "string", description: "Object ref, e.g. 'document:q4' or 'tool:delete_note'" },
          modelDsl: { type: "string", description: "Inline OpenFGA DSL for offline check" },
          tuples: { type: "array", items: { type: "object" }, description: "Inline stored tuples for offline check" },
          contextualTuples: { type: "array", items: { type: "object" } },
          context: { type: "object", description: "CEL condition evaluation context" },
          storeId: { type: "string", description: "Online store / tenant ID" },
        },
      },
    },
    {
      name: "warded_list_objects",
      description: "List all objects of a type for which a user holds a relation (offline sandbox or online store).",
      inputSchema: {
        type: "object",
        required: ["user", "type", "relation"],
        properties: {
          user: { type: "string" },
          type: { type: "string" },
          relation: { type: "string" },
          modelDsl: { type: "string" },
          tuples: { type: "array", items: { type: "object" } },
          contextualTuples: { type: "array", items: { type: "object" } },
          context: { type: "object" },
          storeId: { type: "string" },
        },
      },
    },
    {
      name: "warded_list_users",
      description: "List all users matching userFilters who hold a relation on an object.",
      inputSchema: {
        type: "object",
        required: ["object", "relation", "userFilters"],
        properties: {
          object: { type: "string" },
          relation: { type: "string" },
          userFilters: {
            type: "array",
            items: {
              type: "object",
              required: ["type"],
              properties: {
                type: { type: "string" },
                relation: { type: "string" },
              },
            },
          },
          modelDsl: { type: "string" },
          tuples: { type: "array", items: { type: "object" } },
          contextualTuples: { type: "array", items: { type: "object" } },
          context: { type: "object" },
          storeId: { type: "string" },
        },
      },
    },
    {
      name: "warded_expand",
      description: "Expand the userset relationship tree for (object, relation).",
      inputSchema: {
        type: "object",
        required: ["object", "relation"],
        properties: {
          object: { type: "string" },
          relation: { type: "string" },
          modelDsl: { type: "string" },
          tuples: { type: "array", items: { type: "object" } },
          contextualTuples: { type: "array", items: { type: "object" } },
          storeId: { type: "string" },
        },
      },
    },
  ];

  const onlineReadTools: readonly McpToolDescriptor[] = [
    {
      name: "warded_list_stores",
      description: "List registered Warded/OpenFGA stores on the connected instance.",
      inputSchema: {
        type: "object",
        properties: {
          name: { type: "string" },
          pageSize: { type: "integer" },
        },
      },
    },
    {
      name: "warded_get_model",
      description: "Read the latest authorization model from a live store as OpenFGA DSL and JSON.",
      inputSchema: {
        type: "object",
        properties: {
          storeId: { type: "string" },
          modelId: { type: "string" },
        },
      },
    },
    {
      name: "warded_read_tuples",
      description: "Read stored relationship tuples from a live store.",
      inputSchema: {
        type: "object",
        properties: {
          storeId: { type: "string" },
          user: { type: "string" },
          relation: { type: "string" },
          object: { type: "string" },
          pageSize: { type: "integer" },
        },
      },
    },
  ];

  const onlineWriteTools: readonly McpToolDescriptor[] = [
    {
      name: "warded_write_model",
      description: "Write a new authorization model (DSL or JSON) to a live store (requires --allow-write).",
      inputSchema: {
        type: "object",
        properties: {
          storeId: { type: "string" },
          dsl: { type: "string" },
          modules: { type: "array", items: { type: "string" } },
          json: { type: "object" },
        },
      },
    },
    {
      name: "warded_write_tuples",
      description: "Write and/or delete relationship tuples in a live store (requires --allow-write).",
      inputSchema: {
        type: "object",
        properties: {
          storeId: { type: "string" },
          writes: { type: "array", items: { type: "object" } },
          deletes: { type: "array", items: { type: "object" } },
        },
      },
    },
  ];

  const tools: readonly McpToolDescriptor[] = [
    ...baseTools,
    ...(isOnline ? onlineReadTools : []),
    ...(isOnline && allowWrite ? onlineWriteTools : []),
  ];

  const resolveOfflineModel = (args: Record<string, unknown>): AuthModel | undefined => {
    if (typeof args.modelDsl === "string" && args.modelDsl.trim().length > 0) {
      return parseDsl(args.modelDsl);
    }
    return preloadedModel;
  };

  const callTool = async (name: string, rawArgs: unknown): Promise<unknown> => {
    const args: Record<string, unknown> = isRecord(rawArgs) ? rawArgs : {};
    try {
      switch (name) {
        case "warded_validate_model": {
          try {
            const model = parseModelInput(args);
            const issues = validateModel(model);
            return okTool({
              valid: issues.length === 0,
              issues,
              types: model.types.map((t) => ({
                name: t.name,
                relations: t.relations.map((r) => r.name),
              })),
              conditions: Object.keys(model.conditions ?? {}),
            });
          } catch (err) {
            return okTool({ valid: false, issues: [formatErr(err)] });
          }
        }

        case "warded_transform_model": {
          const to = args.to;
          if (to !== "json" && to !== "dsl") {
            return errTool("Parameter 'to' must be 'json' or 'dsl'");
          }
          const model = parseModelInput(args);
          const issues = validateModel(model);
          if (issues.length > 0) {
            return errTool(`Invalid model: ${issues.join("; ")}`);
          }
          return okTool(
            to === "json"
              ? { format: "json", json: toOpenFgaJson(model) }
              : { format: "dsl", dsl: formatDsl(model) },
          );
        }

        case "warded_diff_models": {
          const fromModel =
            typeof args.fromDsl === "string"
              ? parseDsl(args.fromDsl)
              : isRecord(args.fromJson)
                ? fromOpenFgaJson(args.fromJson as unknown as OpenFgaAuthorizationModelJson)
                : preloadedModel;
          if (!fromModel) {
            return errTool("Provide 'fromDsl' or 'fromJson' (or preload a model with --model)");
          }
          const toModel =
            typeof args.toDsl === "string"
              ? parseDsl(args.toDsl)
              : isRecord(args.toJson)
                ? fromOpenFgaJson(args.toJson as unknown as OpenFgaAuthorizationModelJson)
                : undefined;
          if (!toModel) {
            return errTool("Provide 'toDsl' or 'toJson'");
          }
          return okTool(diffModels(fromModel, toModel));
        }

        case "warded_check": {
          const userStr = String(args.user ?? "");
          const relation = String(args.relation ?? "");
          const objectStr = String(args.object ?? "");
          const context = isRecord(args.context) ? args.context : undefined;
          const offlineModel = resolveOfflineModel(args);
          const useOffline =
            typeof args.modelDsl === "string" ||
            args.tuples !== undefined ||
            (!isOnline && offlineModel !== undefined);

          if (useOffline) {
            if (!offlineModel) {
              return errTool("Offline check requires 'modelDsl' or a preloaded --model file");
            }
            const user = parseUserRef(userStr);
            const object = parseObjectRef(objectStr);
            if (!user || !object || !relation) {
              return errTool(`Invalid check inputs: (${userStr}, ${relation}, ${objectStr})`);
            }
            const stored = parseTuplesArg(args.tuples, preloadedTuples);
            const contextual = parseTuplesArg(args.contextualTuples, []);
            const res = checkStrict(offlineModel, stored, user, object, relation, contextual, undefined, context);
            return okTool({ mode: "offline", allowed: res.allowed, outcome: res.outcome });
          }

          if (engine) {
            const tenantId = requireStoreId(args);
            const res = await engine.check({
              tenantId,
              user: userStr,
              relation,
              object: objectStr,
              ...(context !== undefined ? { context } : {}),
              ...(Array.isArray(args.contextualTuples)
                ? { contextualTuples: args.contextualTuples as readonly TupleInput[] }
                : {}),
            });
            return okTool({ mode: "engine", ...res });
          }

          if (httpClient) {
            const storeId = requireStoreId(args);
            const res = await httpClient.check(storeId, {
              tuple_key: { user: userStr, relation, object: objectStr },
              ...(context !== undefined ? { context } : {}),
              ...(Array.isArray(args.contextualTuples)
                ? { contextual_tuples: { tuple_keys: args.contextualTuples } }
                : {}),
            });
            return okTool({ mode: "http", ...res });
          }

          return errTool("No model or live store configured. Pass 'modelDsl' or start with --model / --api-url.");
        }

        case "warded_list_objects": {
          const userStr = String(args.user ?? "");
          const typeName = String(args.type ?? "");
          const relation = String(args.relation ?? "");
          const context = isRecord(args.context) ? args.context : undefined;
          const offlineModel = resolveOfflineModel(args);
          const useOffline =
            typeof args.modelDsl === "string" ||
            args.tuples !== undefined ||
            (!isOnline && offlineModel !== undefined);

          if (useOffline) {
            if (!offlineModel) {
              return errTool("Offline list_objects requires 'modelDsl' or a preloaded --model file");
            }
            const user = parseUserRef(userStr);
            if (!user || !typeName || !relation) {
              return errTool(`Invalid list_objects inputs: (${userStr}, ${relation}, ${typeName})`);
            }
            const stored = parseTuplesArg(args.tuples, preloadedTuples);
            const contextual = parseTuplesArg(args.contextualTuples, []);
            const objs = listObjectsStrict(
              offlineModel,
              stored,
              user,
              typeName,
              relation,
              contextual,
              undefined,
              context,
            );
            return okTool({ mode: "offline", objects: objs.map(formatObjectRef) });
          }

          if (engine) {
            const tenantId = requireStoreId(args);
            const res = await engine.listObjects({
              tenantId,
              user: userStr,
              type: typeName,
              relation,
              ...(context !== undefined ? { context } : {}),
              ...(Array.isArray(args.contextualTuples)
                ? { contextualTuples: args.contextualTuples as readonly TupleInput[] }
                : {}),
            });
            return okTool({
              mode: "engine",
              objects: res.objects.map(formatObjectRef),
              consistencyToken: res.consistencyToken,
            });
          }

          if (httpClient) {
            const storeId = requireStoreId(args);
            const res = await httpClient.listObjects(storeId, {
              user: userStr,
              type: typeName,
              relation,
              ...(context !== undefined ? { context } : {}),
              ...(Array.isArray(args.contextualTuples)
                ? { contextual_tuples: { tuple_keys: args.contextualTuples } }
                : {}),
            });
            return okTool({ mode: "http", ...res });
          }

          return errTool("No model or live store configured.");
        }

        case "warded_list_users": {
          const objectStr = String(args.object ?? "");
          const relation = String(args.relation ?? "");
          const rawFilters = Array.isArray(args.userFilters) ? args.userFilters : [];
          const context = isRecord(args.context) ? args.context : undefined;
          const offlineModel = resolveOfflineModel(args);
          const useOffline =
            typeof args.modelDsl === "string" ||
            args.tuples !== undefined ||
            (!isOnline && offlineModel !== undefined);

          if (useOffline) {
            if (!offlineModel) {
              return errTool("Offline list_users requires 'modelDsl' or a preloaded --model file");
            }
            const object = parseObjectRef(objectStr);
            if (!object || !relation || rawFilters.length === 0) {
              return errTool("Invalid list_users inputs: provide object, relation, and userFilters");
            }
            const filters = rawFilters.map((f) => {
              const rec = isRecord(f) ? f : {};
              const parsed = parseUserFilter(
                typeof rec.relation === "string"
                  ? { typeName: String(rec.type ?? ""), relation: rec.relation }
                  : { typeName: String(rec.type ?? "") },
              );
              if (!parsed) throw new Error(`Invalid user filter: ${JSON.stringify(f)}`);
              return parsed;
            });
            const stored = parseTuplesArg(args.tuples, preloadedTuples);
            const contextual = parseTuplesArg(args.contextualTuples, []);
            const users = listUsersStrict(
              offlineModel,
              stored,
              object,
              relation,
              filters,
              contextual,
              undefined,
              context,
            );
            return okTool({ mode: "offline", users: users.map(formatUserRef) });
          }

          if (engine) {
            const tenantId = requireStoreId(args);
            const filters = rawFilters.map((f) => {
              const rec = isRecord(f) ? f : {};
              return typeof rec.relation === "string"
                ? { typeName: String(rec.type ?? ""), relation: rec.relation }
                : { typeName: String(rec.type ?? "") };
            });
            const res = await engine.listUsers({
              tenantId,
              object: objectStr,
              relation,
              filters,
              ...(context !== undefined ? { context } : {}),
              ...(Array.isArray(args.contextualTuples)
                ? { contextualTuples: args.contextualTuples as readonly TupleInput[] }
                : {}),
            });
            return okTool({
              mode: "engine",
              users: res.users.map(formatUserRef),
              consistencyToken: res.consistencyToken,
            });
          }

          if (httpClient) {
            const storeId = requireStoreId(args);
            const object = parseObjectRef(objectStr);
            if (!object) return errTool(`Invalid object '${objectStr}'`);
            const res = await httpClient.listUsers(storeId, {
              object: { type: object.typeName, id: object.id },
              relation,
              user_filters: rawFilters,
              ...(context !== undefined ? { context } : {}),
              ...(Array.isArray(args.contextualTuples)
                ? { contextual_tuples: args.contextualTuples }
                : {}),
            });
            return okTool({ mode: "http", ...res });
          }

          return errTool("No model or live store configured.");
        }

        case "warded_expand": {
          const objectStr = String(args.object ?? "");
          const relation = String(args.relation ?? "");
          const offlineModel = resolveOfflineModel(args);
          const useOffline =
            typeof args.modelDsl === "string" ||
            args.tuples !== undefined ||
            (!isOnline && offlineModel !== undefined);

          if (useOffline) {
            if (!offlineModel) {
              return errTool("Offline expand requires 'modelDsl' or a preloaded --model file");
            }
            const object = parseObjectRef(objectStr);
            if (!object || !relation) {
              return errTool(`Invalid expand inputs: (${objectStr}, ${relation})`);
            }
            const stored = parseTuplesArg(args.tuples, preloadedTuples);
            const contextual = parseTuplesArg(args.contextualTuples, []);
            const merged = contextual.length > 0 ? [...stored, ...contextual] : stored;
            const tree = expandStrict(offlineModel, merged, object, relation);
            return okTool({ mode: "offline", tree });
          }

          if (engine) {
            const tenantId = requireStoreId(args);
            const res = await engine.expand({
              tenantId,
              object: objectStr,
              relation,
              ...(Array.isArray(args.contextualTuples)
                ? { contextualTuples: args.contextualTuples as readonly TupleInput[] }
                : {}),
            });
            return okTool({ mode: "engine", ...res });
          }

          if (httpClient) {
            const storeId = requireStoreId(args);
            const res = await httpClient.expand(storeId, {
              tuple_key: { relation, object: objectStr },
              ...(Array.isArray(args.contextualTuples)
                ? { contextual_tuples: { tuple_keys: args.contextualTuples } }
                : {}),
            });
            return okTool({ mode: "http", ...res });
          }

          return errTool("No model or live store configured.");
        }

        case "warded_list_stores": {
          if (!isOnline) return errTool("warded_list_stores requires an online engine or --api-url");
          if (engine) {
            const res = await engine.listStores({
              ...(typeof args.name === "string" ? { name: args.name } : {}),
              ...(typeof args.pageSize === "number" ? { pageSize: args.pageSize } : {}),
            });
            return okTool(res);
          }
          const res = await httpClient!.listStores({
            ...(typeof args.name === "string" ? { name: args.name } : {}),
            ...(typeof args.pageSize === "number" ? { page_size: args.pageSize } : {}),
          });
          return okTool(res);
        }

        case "warded_get_model": {
          if (!isOnline) return errTool("warded_get_model requires an online engine or --api-url");
          const storeId = requireStoreId(args);
          const modelId = typeof args.modelId === "string" ? args.modelId : undefined;
          if (engine) {
            const rec = await engine.readAuthorizationModel(storeId, modelId);
            if (!rec) return errTool(`No authorization model found for store '${storeId}'`);
            return okTool({
              id: rec.id,
              dsl: formatDsl(rec.model),
              json: toOpenFgaJson(rec.model),
            });
          }
          if (modelId) {
            const res = await httpClient!.readAuthorizationModel(storeId, modelId);
            const parsed = fromOpenFgaJson(res.authorization_model as unknown as OpenFgaAuthorizationModelJson);
            return okTool({
              id: res.authorization_model.id,
              dsl: formatDsl(parsed),
              json: res.authorization_model,
            });
          }
          const list = await httpClient!.readAuthorizationModels(storeId, { page_size: 1 });
          const latest = list.authorization_models[0];
          if (!latest) return errTool(`No authorization model found for store '${storeId}'`);
          const parsed = fromOpenFgaJson(latest as OpenFgaAuthorizationModelJson);
          return okTool({ id: latest.id, dsl: formatDsl(parsed), json: latest });
        }

        case "warded_read_tuples": {
          if (!isOnline) return errTool("warded_read_tuples requires an online engine or --api-url");
          const storeId = requireStoreId(args);
          if (engine) {
            const res = await engine.read({
              tenantId: storeId,
              ...(typeof args.user === "string" ? { user: args.user } : {}),
              ...(typeof args.relation === "string" ? { relation: args.relation } : {}),
              ...(typeof args.object === "string" ? { object: args.object } : {}),
              ...(typeof args.pageSize === "number" ? { pageSize: args.pageSize } : {}),
            });
            return okTool({
              tuples: res.tuples.map((t) => ({
                user: formatUserRef(t.user),
                relation: t.relation,
                object: formatObjectRef(t.object),
                ...(t.condition !== undefined ? { condition: t.condition } : {}),
              })),
              ...(res.continuationToken !== undefined ? { continuationToken: res.continuationToken } : {}),
            });
          }
          const tupleKey: Record<string, string> = {};
          if (typeof args.user === "string") tupleKey.user = args.user;
          if (typeof args.relation === "string") tupleKey.relation = args.relation;
          if (typeof args.object === "string") tupleKey.object = args.object;
          const res = await httpClient!.read(storeId, {
            ...(Object.keys(tupleKey).length > 0 ? { tuple_key: tupleKey } : {}),
            ...(typeof args.pageSize === "number" ? { page_size: args.pageSize } : {}),
          });
          return okTool(res);
        }

        case "warded_write_model": {
          if (!isOnline || !allowWrite) {
            return errTool("warded_write_model is disabled (start with --allow-write and an online store)");
          }
          const storeId = requireStoreId(args);
          const model = parseModelInput(args);
          const issues = validateModel(model);
          if (issues.length > 0) return errTool(`Invalid model: ${issues.join("; ")}`);
          if (engine) {
            const rec = await engine.writeAuthorizationModel(storeId, model);
            return okTool({ authorizationModelId: rec.id });
          }
          const res = await httpClient!.writeAuthorizationModel(
            storeId,
            toOpenFgaJson(model) as unknown as Record<string, unknown>,
          );
          return okTool({ authorizationModelId: res.authorization_model_id });
        }

        case "warded_write_tuples": {
          if (!isOnline || !allowWrite) {
            return errTool("warded_write_tuples is disabled (start with --allow-write and an online store)");
          }
          const storeId = requireStoreId(args);
          const writes = Array.isArray(args.writes) ? (args.writes as readonly TupleInput[]) : undefined;
          const deletes = Array.isArray(args.deletes) ? (args.deletes as readonly TupleInput[]) : undefined;
          if (engine) {
            const res = await engine.write({
              tenantId: storeId,
              ...(writes !== undefined ? { writes } : {}),
              ...(deletes !== undefined ? { deletes } : {}),
            });
            return okTool(res);
          }
          const res = await httpClient!.write(storeId, {
            ...(writes !== undefined ? { writes: { tuple_keys: writes } } : {}),
            ...(deletes !== undefined ? { deletes: { tuple_keys: deletes } } : {}),
          });
          return okTool(res);
        }

        default:
          return errTool(`Unknown tool '${name}'`);
      }
    } catch (err) {
      return errTool(formatErr(err));
    }
  };

  const listResources = () => {
    const out: Array<{
      readonly uri: string;
      readonly name: string;
      readonly description: string;
      readonly mimeType: string;
    }> = [
      {
        uri: "warded://guide/modeling",
        name: "Warded & OpenFGA 1.1 Modeling Guide",
        description: "OpenFGA 1.1 DSL syntax, CEL conditions, and Warded security invariants.",
        mimeType: "text/markdown",
      },
    ];
    if (preloadedModel || (isOnline && defaultStoreId)) {
      out.push({
        uri: "warded://model/current",
        name: "Current Authorization Model",
        description: "The active OpenFGA 1.1 DSL authorization model.",
        mimeType: "text/plain",
      });
    }
    return out;
  };

  const readResource = async (uri: string) => {
    if (uri === "warded://guide/modeling") {
      return {
        contents: [
          {
            uri,
            mimeType: "text/markdown",
            text: MODELING_GUIDE_TEXT,
          },
        ],
      };
    }
    if (uri === "warded://model/current") {
      if (preloadedModel) {
        return {
          contents: [
            {
              uri,
              mimeType: "text/plain",
              text: formatDsl(preloadedModel),
            },
          ],
        };
      }
      if (engine && defaultStoreId) {
        const rec = await engine.readAuthorizationModel(defaultStoreId);
        if (rec) {
          return {
            contents: [{ uri, mimeType: "text/plain", text: formatDsl(rec.model) }],
          };
        }
      }
      if (httpClient && defaultStoreId) {
        const list = await httpClient.readAuthorizationModels(defaultStoreId, { page_size: 1 });
        const latest = list.authorization_models[0];
        if (latest) {
          const parsed = fromOpenFgaJson(latest as OpenFgaAuthorizationModelJson);
          return {
            contents: [{ uri, mimeType: "text/plain", text: formatDsl(parsed) }],
          };
        }
      }
      throw new Error(`Resource '${uri}' is not available`);
    }
    throw new Error(`Unknown resource URI '${uri}'`);
  };

  const prompts = [
    {
      name: "design_authz_model",
      description: "Design and validate a Warded / OpenFGA 1.1 schema for an app and its MCP tools.",
      arguments: [
        { name: "domain", description: "Application domain and resources to protect", required: true },
        { name: "mcpTools", description: "Optional comma-separated MCP tool names", required: false },
      ],
    },
  ] as const;

  const getPrompt = (name: string, args: Record<string, unknown>) => {
    if (name !== "design_authz_model") {
      throw new Error(`Unknown prompt '${name}'`);
    }
    const domain = typeof args.domain === "string" && args.domain.trim() ? args.domain.trim() : "multi-tenant app";
    const mcpTools = typeof args.mcpTools === "string" && args.mcpTools.trim() ? args.mcpTools.trim() : "";
    const toolLine = mcpTools ? `Include MCP tool permissions for: ${mcpTools}.` : "Include MCP tool#can_call permissions.";
    return {
      description: "Warded / OpenFGA 1.1 schema design workflow",
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: [
              `Design an OpenFGA 1.1 authorization model for ${domain}.`,
              toolLine,
              "Use fail-closed `but not` exclusions for sensitive resources, CEL conditions for time or OAuth scope checks, validate the DSL with `warded_validate_model`, and test allow and deny scenarios with `warded_check` and `warded_list_objects`.",
            ].join(" "),
          },
        },
      ],
    };
  };

  const handleMessage = async (raw: unknown): Promise<JsonRpcResponse | undefined> => {
    if (!isRecord(raw) || raw.jsonrpc !== "2.0" || typeof raw.method !== "string") {
      return {
        jsonrpc: "2.0",
        id: isRecord(raw) && (typeof raw.id === "string" || typeof raw.id === "number") ? raw.id : null,
        error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" },
      };
    }

    const hasId = "id" in raw && raw.id !== undefined;
    const id: string | number | null =
      typeof raw.id === "string" || typeof raw.id === "number" ? raw.id : null;
    const method = raw.method;
    const params = isRecord(raw.params) ? raw.params : {};

    // Notifications (no id) require no response
    if (!hasId) {
      return undefined;
    }

    try {
      switch (method) {
        case "initialize": {
          const requested =
            typeof params.protocolVersion === "string" ? params.protocolVersion : undefined;
          const protocolVersion =
            requested && (SUPPORTED_MCP_PROTOCOL_VERSIONS as readonly string[]).includes(requested)
              ? requested
              : SUPPORTED_MCP_PROTOCOL_VERSIONS[1];
          return {
            jsonrpc: "2.0",
            id,
            result: {
              protocolVersion,
              capabilities: {
                tools: {},
                resources: {},
                prompts: {},
              },
              serverInfo: {
                name: "warded",
                version,
              },
              instructions:
                "Warded OpenFGA 1.1 authorization modeling and verification server. Validate schemas with warded_validate_model and test tuples with warded_check.",
            },
          };
        }

        case "ping":
          return { jsonrpc: "2.0", id, result: {} };

        case "tools/list":
          return { jsonrpc: "2.0", id, result: { tools } };

        case "tools/call": {
          const toolName = typeof params.name === "string" ? params.name : "";
          const toolArgs = params.arguments;
          const result = await callTool(toolName, toolArgs);
          return { jsonrpc: "2.0", id, result };
        }

        case "resources/list":
          return { jsonrpc: "2.0", id, result: { resources: listResources() } };

        case "resources/read": {
          const uri = typeof params.uri === "string" ? params.uri : "";
          const result = await readResource(uri);
          return { jsonrpc: "2.0", id, result };
        }

        case "prompts/list":
          return { jsonrpc: "2.0", id, result: { prompts } };

        case "prompts/get": {
          const promptName = typeof params.name === "string" ? params.name : "";
          const promptArgs = isRecord(params.arguments) ? params.arguments : {};
          return { jsonrpc: "2.0", id, result: getPrompt(promptName, promptArgs) };
        }

        default:
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32601, message: `Method not found: '${method}'` },
          };
      }
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32603, message: formatErr(err) },
      };
    }
  };

  const fetch = async (request: Request): Promise<Response> => {
    if (request.method !== "POST") {
      return new Response(JSON.stringify({ error: "Method not allowed" }), {
        status: 405,
        headers: { "content-type": "application/json", allow: "POST" },
      });
    }
    let parsed: unknown;
    try {
      parsed = await request.json();
    } catch {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error: invalid JSON" },
        }),
        { status: 400, headers: { "content-type": "application/json" } },
      );
    }
    const response = await handleMessage(parsed);
    if (response === undefined) {
      return new Response(null, { status: 202 });
    }
    return new Response(JSON.stringify(response), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  };

  return { handleMessage, fetch };
}
