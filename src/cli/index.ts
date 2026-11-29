import { readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createRequire } from "node:module";
import type { AddressInfo } from "node:net";
import { dirname, resolve } from "node:path";
import {
  composeModularDsl,
  formatDsl,
  fromOpenFgaJson,
  parseDsl,
  toOpenFgaJson,
  validateModel,
  type OpenFgaAuthorizationModelJson,
} from "../dsl.ts";
import { checkStrict, listObjectsStrict, listUsersStrict } from "../eval.ts";
import {
  make as makeHttpHandler,
  type HttpHandlerOptions,
  type WardedHttpApp,
} from "../http/handler.ts";
import { createEngine, type WardedClient, type WardedEngine } from "../runtime.ts";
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
import {
  DEFAULT_MAX_MCP_LINE_BYTES,
  runWardedMcpStdioServer,
  type StartWardedMcpStdioOptions,
} from "./mcp.ts";

export { DEFAULT_MAX_MCP_LINE_BYTES, runWardedMcpStdioServer, type StartWardedMcpStdioOptions };

export const DEFAULT_MAX_BODY_BYTES = 1024 * 1024; // 1 MiB

const requireFromHere = createRequire(import.meta.url);

interface YamlModule {
  parse(src: string): unknown;
}

function loadYamlModule(): YamlModule {
  try {
    return requireFromHere("yaml") as YamlModule;
  } catch (err) {
    throw new Error(
      `Optional peer dependency 'yaml' is required to run .fga.yaml test suites (${err instanceof Error ? err.message : String(err)})`,
    );
  }
}

class PayloadTooLargeError extends Error {
  constructor(readonly limitBytes: number) {
    super(`Request body exceeds maximum size (${limitBytes} bytes)`);
    this.name = "PayloadTooLargeError";
  }
}

const formatErrorMessage = (err: unknown): string =>
  err instanceof Error ? err.message : String(err);

function reportServerError(
  err: unknown,
  observer: ((err: unknown) => void | Promise<void>) | undefined,
  fallbackStderr: (line: string) => void,
): void {
  if (!observer) {
    fallbackStderr(`[warded-server] unhandled request error: ${formatErrorMessage(err)}\n`);
    return;
  }
  const writeObserverFallback = (observerErr: unknown) => {
    fallbackStderr(
      `[warded-server] onServerError failed (${formatErrorMessage(observerErr)}) while reporting unhandled request error: ${formatErrorMessage(err)}\n`,
    );
  };
  try {
    void Promise.resolve(observer(err)).catch((observerErr: unknown) => {
      writeObserverFallback(observerErr);
    });
  } catch (observerErr) {
    writeObserverFallback(observerErr);
  }
}

export function loadAuthModelFromFiles(filePaths: readonly string[]): AuthModel {
  if (filePaths.length === 0) {
    throw new Error("At least one model file path is required");
  }
  if (filePaths.length === 1) {
    const raw = readFileSync(filePaths[0]!, "utf8").trim();
    if (raw.startsWith("{")) {
      return fromOpenFgaJson(JSON.parse(raw) as OpenFgaAuthorizationModelJson);
    }
    return parseDsl(raw);
  }
  const sources = filePaths.map((p) => readFileSync(p, "utf8"));
  return composeModularDsl(sources);
}

export function validateModelFiles(filePaths: readonly string[]): {
  readonly valid: boolean;
  readonly issues: readonly string[];
  readonly model?: AuthModel;
} {
  try {
    const model = loadAuthModelFromFiles(filePaths);
    const issues = validateModel(model);
    return { valid: issues.length === 0, issues, model };
  } catch (err) {
    return {
      valid: false,
      issues: [formatErrorMessage(err)],
    };
  }
}

export function transformModelFiles(
  filePaths: readonly string[],
  target: "json" | "dsl",
): string {
  const model = loadAuthModelFromFiles(filePaths);
  const issues = validateModel(model);
  if (issues.length > 0) {
    throw new Error(`Invalid model: ${issues.join("; ")}`);
  }
  return target === "json" ? JSON.stringify(toOpenFgaJson(model), null, 2) : formatDsl(model);
}

interface FgaYamlTestFile {
  readonly name?: string;
  readonly model?: string;
  readonly model_file?: string;
  readonly tuples?: readonly TupleInput[];
  readonly tests?: readonly {
    readonly name?: string;
    readonly check?: readonly {
      readonly user: string;
      readonly object: string;
      readonly assertions: Readonly<Record<string, boolean>>;
      readonly context?: Readonly<Record<string, unknown>>;
      readonly contextual_tuples?: readonly TupleInput[];
    }[];
    readonly list_objects?: readonly {
      readonly user: string;
      readonly type: string;
      readonly assertions: Readonly<Record<string, readonly string[]>>;
      readonly context?: Readonly<Record<string, unknown>>;
      readonly contextual_tuples?: readonly TupleInput[];
    }[];
    readonly list_users?: readonly {
      readonly object: string;
      readonly user_filter: readonly { readonly type: string; readonly relation?: string }[];
      readonly assertions: Readonly<Record<string, readonly string[]>>;
      readonly context?: Readonly<Record<string, unknown>>;
      readonly contextual_tuples?: readonly TupleInput[];
    }[];
  }[];
}

export interface FgaTestFailure {
  readonly testName: string;
  readonly detail: string;
}

export interface FgaTestSummary {
  readonly passed: number;
  readonly failed: number;
  readonly failures: readonly FgaTestFailure[];
}

const parseTupleInputs = (inputs?: readonly TupleInput[]): Tuple[] => {
  const out: Tuple[] = [];
  for (const item of inputs ?? []) {
    const norm = normalizeTuple(item);
    if (!norm) throw new Error(`Invalid tuple in test file: ${JSON.stringify(item)}`);
    out.push(norm);
  }
  return out;
};

/**
 * Run an OpenFGA `.fga.yaml` test file locally against Warded's verified evaluator.
 */
export function runFgaTestFile(yamlPath: string): FgaTestSummary {
  const YAML = loadYamlModule();
  const absPath = resolve(yamlPath);
  const parsed = YAML.parse(readFileSync(absPath, "utf8")) as FgaYamlTestFile;
  const model = parsed.model
    ? parseDsl(parsed.model)
    : parsed.model_file
      ? loadAuthModelFromFiles([resolve(dirname(absPath), parsed.model_file)])
      : (() => {
          throw new Error("Test file must declare either 'model' or 'model_file'");
        })();

  const modelIssues = validateModel(model);
  if (modelIssues.length > 0) {
    return {
      passed: 0,
      failed: 1,
      failures: [{ testName: "model_validation", detail: modelIssues.join("; ") }],
    };
  }

  const storedTuples = parseTupleInputs(parsed.tuples);
  let passed = 0;
  let failed = 0;
  const failures: FgaTestFailure[] = [];

  for (const testCase of parsed.tests ?? []) {
    const name = testCase.name ?? "unnamed";

    for (const chk of testCase.check ?? []) {
      const user = parseUserRef(chk.user);
      const object = parseObjectRef(chk.object);
      const contextual = parseTupleInputs(chk.contextual_tuples);
      for (const [relation, expected] of Object.entries(chk.assertions)) {
        try {
          if (!user || !object) throw new Error(`Invalid user/object (${chk.user}, ${chk.object})`);
          const res = checkStrict(
            model,
            storedTuples,
            user,
            object,
            relation,
            contextual,
            undefined,
            chk.context,
          );
          if (res.allowed === expected) {
            passed++;
          } else {
            failed++;
            failures.push({
              testName: name,
              detail: `check(${chk.user}, ${relation}, ${chk.object}): expected ${expected}, got ${res.allowed}`,
            });
          }
        } catch (err) {
          failed++;
          failures.push({
            testName: name,
            detail: `check(${chk.user}, ${relation}, ${chk.object}) threw: ${formatErrorMessage(err)}`,
          });
        }
      }
    }

    for (const lo of testCase.list_objects ?? []) {
      const user = parseUserRef(lo.user);
      const contextual = parseTupleInputs(lo.contextual_tuples);
      for (const [relation, expectedList] of Object.entries(lo.assertions)) {
        try {
          if (!user) throw new Error(`Invalid user '${lo.user}'`);
          const got = listObjectsStrict(
            model,
            storedTuples,
            user,
            lo.type,
            relation,
            contextual,
            undefined,
            lo.context,
          )
            .map(formatObjectRef)
            .sort();
          const exp = [...expectedList].sort();
          if (JSON.stringify(got) === JSON.stringify(exp)) {
            passed++;
          } else {
            failed++;
            failures.push({
              testName: name,
              detail: `list_objects(${lo.user}, ${relation}, ${lo.type}): expected ${JSON.stringify(exp)}, got ${JSON.stringify(got)}`,
            });
          }
        } catch (err) {
          failed++;
          failures.push({
            testName: name,
            detail: `list_objects(${lo.user}, ${relation}, ${lo.type}) threw: ${formatErrorMessage(err)}`,
          });
        }
      }
    }

    for (const lu of testCase.list_users ?? []) {
      const object = parseObjectRef(lu.object);
      const contextual = parseTupleInputs(lu.contextual_tuples);
      const filters = lu.user_filter.map((f) => {
        const parsedFilter = parseUserFilter(
          f.relation !== undefined ? { typeName: f.type, relation: f.relation } : { typeName: f.type },
        );
        if (!parsedFilter) throw new Error(`Invalid filter ${JSON.stringify(f)}`);
        return parsedFilter;
      });
      for (const [relation, expectedList] of Object.entries(lu.assertions)) {
        try {
          if (!object) throw new Error(`Invalid object '${lu.object}'`);
          const got = listUsersStrict(
            model,
            storedTuples,
            object,
            relation,
            filters,
            contextual,
            undefined,
            lu.context,
          )
            .map(formatUserRef)
            .sort();
          const exp = [...expectedList].sort();
          if (JSON.stringify(got) === JSON.stringify(exp)) {
            passed++;
          } else {
            failed++;
            failures.push({
              testName: name,
              detail: `list_users(${lu.object}, ${relation}): expected ${JSON.stringify(exp)}, got ${JSON.stringify(got)}`,
            });
          }
        } catch (err) {
          failed++;
          failures.push({
            testName: name,
            detail: `list_users(${lu.object}, ${relation}) threw: ${formatErrorMessage(err)}`,
          });
        }
      }
    }
  }

  return { passed, failed, failures };
}

async function readNodeRequestBody(
  req: IncomingMessage,
  maxBodyBytes: number,
): Promise<Uint8Array | undefined> {
  if (req.method === "GET" || req.method === "HEAD") return undefined;
  const contentLengthHeader = req.headers["content-length"];
  if (contentLengthHeader !== undefined) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBodyBytes) {
      throw new PayloadTooLargeError(maxBodyBytes);
    }
  }
  const chunks: Buffer[] = [];
  let totalBytes = 0;
  // Keep destroyOnReturn: false so throwing on chunked overflow leaves the socket open to send 413.
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    const buf = typeof chunk === "string" ? Buffer.from(chunk) : (chunk as Buffer);
    totalBytes += buf.byteLength;
    if (totalBytes > maxBodyBytes) {
      throw new PayloadTooLargeError(maxBodyBytes);
    }
    chunks.push(buf);
  }
  return chunks.length > 0 ? new Uint8Array(Buffer.concat(chunks)) : undefined;
}

async function pipeWebResponseToNode(
  webRes: Response,
  req: IncomingMessage,
  res: ServerResponse,
): Promise<void> {
  res.statusCode = webRes.status;
  webRes.headers.forEach((value, key) => {
    res.setHeader(key, value);
  });
  if (!webRes.body) {
    res.end();
    return;
  }
  const reader = webRes.body.getReader();
  let completed = false;
  const onDisconnect = () => {
    void reader.cancel().catch(() => {});
  };
  req.once("aborted", onDisconnect);
  res.once("close", onDisconnect);
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        completed = true;
        break;
      }
      if (res.destroyed || res.writableEnded) {
        completed = true;
        await reader.cancel().catch(() => {});
        return;
      }
      if (!res.write(value)) {
        await new Promise<void>((resolveDrain, rejectDrain) => {
          const cleanup = () => {
            res.off("drain", onDrain);
            res.off("error", onErr);
            res.off("close", onClose);
          };
          const onDrain = () => {
            cleanup();
            resolveDrain();
          };
          const onErr = (err: Error) => {
            cleanup();
            rejectDrain(err);
          };
          const onClose = () => {
            cleanup();
            resolveDrain();
          };
          res.once("drain", onDrain);
          res.once("error", onErr);
          res.once("close", onClose);
        });
      }
    }
    if (!res.destroyed && !res.writableEnded) {
      res.end();
    }
  } finally {
    req.off("aborted", onDisconnect);
    res.off("close", onDisconnect);
    if (!completed) {
      await reader.cancel().catch(() => {});
    }
    reader.releaseLock();
  }
}

const formatHostForUrl = (host: string): string =>
  host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;

export interface RunningWardedServer {
  readonly url: string;
  readonly port: number;
  readonly close: () => Promise<void>;
}

export interface StartWardedNodeServerOptions {
  readonly port?: number;
  readonly host?: string;
  readonly maxBodyBytes?: number;
  readonly engine?: WardedEngine | WardedClient<any>;
  readonly webApp?: WardedHttpApp;
  readonly webOptions?: HttpHandlerOptions;
  readonly onServerError?: (err: unknown) => void | Promise<void>;
  readonly fallbackStderr?: (line: string) => void;
}

/**
 * Start a standalone Node HTTP server exposing Warded's OpenFGA 1.1 API + `/openapi.json` + `/health`.
 */
export async function startWardedNodeServer(
  options?: StartWardedNodeServerOptions,
): Promise<RunningWardedServer> {
  const host = options?.host ?? "127.0.0.1";
  const requestedPort = options?.port ?? 8080;
  const maxBodyBytes = options?.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  const webApp =
    options?.webApp ?? makeHttpHandler(options?.engine ?? createEngine(), options?.webOptions);
  const fallbackStderr =
    options?.fallbackStderr ??
    ((line: string) => {
      process.stderr.write(line);
    });

  const urlHost = formatHostForUrl(host);
  let baseOrigin = `http://${urlHost}:${requestedPort}`;

  const server = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      let url: URL;
      try {
        url = new URL(req.url ?? "/", baseOrigin);
      } catch {
        res.statusCode = 400;
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify({ code: 2000, message: "Malformed request URL" }));
        return;
      }

      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (Array.isArray(v)) {
          for (const item of v) headers.append(k, item);
        } else if (v !== undefined) {
          headers.set(k, v);
        }
      }
      const body = await readNodeRequestBody(req, maxBodyBytes);
      const init: RequestInit = { method: req.method ?? "GET", headers };
      if (body !== undefined) {
        init.body = Buffer.from(body);
      }
      const webRes = await webApp.handler(new Request(url, init));
      await pipeWebResponseToNode(webRes, req, res);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        if (!res.headersSent) {
          res.removeHeader("content-length");
          res.removeHeader("transfer-encoding");
          res.removeHeader("content-encoding");
          res.statusCode = 413;
          res.setHeader("content-type", "application/json");
          res.setHeader("connection", "close");
          res.end(JSON.stringify({ code: 4013, message: err.message }), () => {
            req.destroy();
          });
        } else {
          res.destroy();
        }
        return;
      }
      reportServerError(err, options?.onServerError, fallbackStderr);
      if (!res.headersSent) {
        res.removeHeader("content-length");
        res.removeHeader("transfer-encoding");
        res.removeHeader("content-encoding");
        res.statusCode = 500;
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify({ code: 5000, message: "Internal server error" }));
      } else {
        res.destroy();
      }
    }
  });

  try {
    await new Promise<void>((resolveListen, rejectListen) => {
      server.once("error", rejectListen);
      server.listen(requestedPort, host, () => resolveListen());
    });
  } catch (err) {
    await webApp.dispose().catch(() => {});
    throw err;
  }

  const addr = server.address() as AddressInfo;
  const url = `http://${urlHost}:${addr.port}`;
  baseOrigin = url;

  return {
    url,
    port: addr.port,
    close: async () => {
      try {
        await new Promise<void>((resolveClose, rejectClose) => {
          server.close((err) => (err ? rejectClose(err) : resolveClose()));
        });
      } finally {
        await webApp.dispose();
      }
    },
  };
}

const KNOWN_SERVE_FLAGS = new Set([
  "--port",
  "--host",
  "--api-key",
  "--oidc-issuer",
  "--oidc-audience",
  "--oidc-jwks-uri",
  "--max-body-bytes",
]);

function parseServeArgs(args: readonly string[]): {
  readonly port: number;
  readonly host: string;
  readonly maxBodyBytes?: number;
  readonly apiKey?: string;
  readonly oidcIssuer?: string;
  readonly oidcAudience?: string;
  readonly oidcJwksUri?: string;
} {
  const values = new Map<string, string>();
  for (let i = 0; i < args.length; i++) {
    const flag = args[i]!;
    if (!KNOWN_SERVE_FLAGS.has(flag)) {
      throw new Error(`Unknown serve flag '${flag}'`);
    }
    const next = args[i + 1];
    if (next === undefined || next.startsWith("--") || next.trim().length === 0) {
      throw new Error(`Missing value for flag '${flag}'`);
    }
    values.set(flag, next);
    i++;
  }

  const rawPort = values.get("--port") ?? "8080";
  if (!/^\d+$/.test(rawPort)) {
    throw new Error(`Invalid --port '${rawPort}': expected integer between 0 and 65535`);
  }
  const port = Number(rawPort);
  if (!Number.isSafeInteger(port) || port < 0 || port > 65535) {
    throw new Error(`Invalid --port '${rawPort}': expected integer between 0 and 65535`);
  }

  let maxBodyBytes: number | undefined;
  const rawMaxBody = values.get("--max-body-bytes");
  if (rawMaxBody !== undefined) {
    if (!/^\d+$/.test(rawMaxBody) || Number(rawMaxBody) < 1) {
      throw new Error(`Invalid --max-body-bytes '${rawMaxBody}': expected positive integer`);
    }
    maxBodyBytes = Number(rawMaxBody);
  }

  const oidcIssuer = values.get("--oidc-issuer");
  const oidcAudience = values.get("--oidc-audience");
  const oidcJwksUri = values.get("--oidc-jwks-uri");

  if (!oidcIssuer && (oidcAudience || oidcJwksUri)) {
    throw new Error("--oidc-audience and --oidc-jwks-uri require --oidc-issuer");
  }
  if (oidcIssuer && !oidcAudience) {
    throw new Error("--oidc-issuer requires --oidc-audience");
  }

  const apiKey = values.get("--api-key");
  return {
    port,
    host: values.get("--host") ?? "127.0.0.1",
    ...(maxBodyBytes !== undefined ? { maxBodyBytes } : {}),
    ...(apiKey !== undefined ? { apiKey } : {}),
    ...(oidcIssuer !== undefined ? { oidcIssuer } : {}),
    ...(oidcAudience !== undefined ? { oidcAudience } : {}),
    ...(oidcJwksUri !== undefined ? { oidcJwksUri } : {}),
  };
}

const KNOWN_MCP_VALUE_FLAGS = new Set([
  "--model",
  "--api-url",
  "--store-id",
  "--api-key",
]);

function parseMcpArgs(args: readonly string[]): {
  readonly modelPaths: readonly string[];
  readonly apiUrl?: string;
  readonly storeId?: string;
  readonly apiKey?: string;
  readonly allowWrite: boolean;
} {
  const modelPaths: string[] = [];
  const values = new Map<string, string>();
  let allowWrite = false;

  for (let i = 0; i < args.length; i++) {
    const flag = args[i]!;
    if (flag === "--allow-write") {
      allowWrite = true;
      continue;
    }
    if (!KNOWN_MCP_VALUE_FLAGS.has(flag)) {
      throw new Error(`Unknown mcp flag '${flag}'`);
    }
    const next = args[i + 1];
    if (next === undefined || next.startsWith("--") || next.trim().length === 0) {
      throw new Error(`Missing value for flag '${flag}'`);
    }
    if (flag === "--model") {
      modelPaths.push(next);
    } else {
      values.set(flag, next);
    }
    i++;
  }

  const apiUrl = values.get("--api-url") ?? process.env.WARDED_API_URL;
  const storeId = values.get("--store-id") ?? process.env.WARDED_STORE_ID;
  const apiKey = values.get("--api-key") ?? (apiUrl ? process.env.WARDED_API_KEY : undefined);

  if (allowWrite && !apiUrl) {
    throw new Error("--allow-write requires --api-url (or WARDED_API_URL)");
  }

  return {
    modelPaths,
    allowWrite,
    ...(apiUrl !== undefined ? { apiUrl } : {}),
    ...(storeId !== undefined ? { storeId } : {}),
    ...(apiKey !== undefined ? { apiKey } : {}),
  };
}

export async function runCli(
  argv: readonly string[],
  io: { readonly stdout: (s: string) => void; readonly stderr: (s: string) => void } = {
    stdout: (s) => process.stdout.write(s + "\n"),
    stderr: (s) => process.stderr.write(s + "\n"),
  },
): Promise<number> {
  const [cmd, sub, ...rest] = argv;

  if (!cmd || cmd === "--help" || cmd === "-h") {
    io.stdout(
      [
        "warded - Lean 4 verified OpenFGA 1.1 / Zanzibar authorization CLI",
        "",
        "Commands:",
        "  warded model validate <file.fga|model.json> [...moduleFiles]",
        "  warded model transform <file.fga|model.json> [--to json|dsl]",
        "  warded model test <suite.fga.yaml>",
        "  warded serve [--port 8080] [--host 127.0.0.1] [--api-key <token>] [--oidc-issuer <url> --oidc-audience <aud>] [--oidc-jwks-uri <url>] [--max-body-bytes <bytes>]",
        "  warded mcp [--model <file.fga>] [--api-url <url>] [--store-id <id>] [--api-key <token>] [--allow-write]",
      ].join("\n"),
    );
    return 0;
  }

  if (cmd === "model" && sub === "validate") {
    const res = validateModelFiles(rest);
    if (!res.valid) {
      for (const issue of res.issues) io.stderr(`ERROR: ${issue}`);
      return 1;
    }
    io.stdout(`OK: valid authorization model (${res.model!.types.length} types)`);
    return 0;
  }

  if (cmd === "model" && sub === "transform") {
    const toIdx = rest.indexOf("--to");
    const target = toIdx !== -1 ? rest[toIdx + 1] : "json";
    const files = toIdx !== -1 ? rest.filter((_, i) => i !== toIdx && i !== toIdx + 1) : rest;
    if (target !== "json" && target !== "dsl") {
      io.stderr(`ERROR: --to must be 'json' or 'dsl', got '${String(target)}'`);
      return 1;
    }
    try {
      io.stdout(transformModelFiles(files, target));
      return 0;
    } catch (err) {
      io.stderr(`ERROR: ${formatErrorMessage(err)}`);
      return 1;
    }
  }

  if (cmd === "model" && sub === "test") {
    const yamlPath = rest[0];
    if (!yamlPath) {
      io.stderr("ERROR: specify a .fga.yaml test file");
      return 1;
    }
    try {
      const summary = runFgaTestFile(yamlPath);
      for (const f of summary.failures) {
        io.stderr(`FAIL [${f.testName}]: ${f.detail}`);
      }
      io.stdout(`Assertions: ${summary.passed} passed, ${summary.failed} failed`);
      return summary.failed === 0 ? 0 : 1;
    } catch (err) {
      io.stderr(`ERROR: ${formatErrorMessage(err)}`);
      return 1;
    }
  }

  if (cmd === "serve") {
    try {
      const allArgs = [sub, ...rest].filter((x): x is string => x !== undefined);
      const parsed = parseServeArgs(allArgs);
      const authConfig =
        parsed.apiKey || parsed.oidcIssuer
          ? {
              ...(parsed.apiKey ? { preSharedKeys: [parsed.apiKey] } : {}),
              ...(parsed.oidcIssuer && parsed.oidcAudience
                ? {
                    oidc: {
                      issuer: parsed.oidcIssuer,
                      audience: parsed.oidcAudience,
                      ...(parsed.oidcJwksUri ? { jwksUri: parsed.oidcJwksUri } : {}),
                    },
                  }
                : {}),
            }
          : undefined;
      const server = await startWardedNodeServer({
        port: parsed.port,
        host: parsed.host,
        ...(parsed.maxBodyBytes !== undefined ? { maxBodyBytes: parsed.maxBodyBytes } : {}),
        ...(authConfig ? { webOptions: { auth: authConfig } } : {}),
      });
      io.stdout(`Warded server listening on ${server.url} (OpenAPI: ${server.url}/openapi.json)`);
      await new Promise<void>((resolveWait) => {
        const stop = () => {
          void server.close().finally(resolveWait);
        };
        process.once("SIGINT", stop);
        process.once("SIGTERM", stop);
      });
      return 0;
    } catch (err) {
      io.stderr(`ERROR: ${formatErrorMessage(err)}`);
      return 1;
    }
  }

  if (cmd === "mcp") {
    try {
      const allArgs = [sub, ...rest].filter((x): x is string => x !== undefined);
      const parsed = parseMcpArgs(allArgs);
      const model =
        parsed.modelPaths.length > 0 ? loadAuthModelFromFiles(parsed.modelPaths) : undefined;
      if (model) {
        const issues = validateModel(model);
        if (issues.length > 0) {
          throw new Error(`Invalid preloaded model: ${issues.join("; ")}`);
        }
      }
      await runWardedMcpStdioServer({
        ...(model !== undefined ? { model } : {}),
        ...(parsed.apiUrl !== undefined ? { apiUrl: parsed.apiUrl } : {}),
        ...(parsed.storeId !== undefined ? { storeId: parsed.storeId } : {}),
        ...(parsed.apiKey !== undefined ? { apiKey: parsed.apiKey } : {}),
        allowWrite: parsed.allowWrite,
      });
      return 0;
    } catch (err) {
      io.stderr(`ERROR: ${formatErrorMessage(err)}`);
      return 1;
    }
  }

  io.stderr(`Unknown command: ${argv.join(" ")}`);
  return 1;
}
