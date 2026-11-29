import { createInterface } from "node:readline";
import type { Readable, Writable } from "node:stream";
import { createMcpServer, type WardedMcpServerOptions } from "../mcp/server.ts";

export const DEFAULT_MAX_MCP_LINE_BYTES = 4 * 1024 * 1024; // 4 MiB

export interface StartWardedMcpStdioOptions extends WardedMcpServerOptions {
  readonly input?: Readable;
  readonly output?: Writable;
  readonly stderr?: (line: string) => void;
  readonly maxLineBytes?: number;
}

/**
 * Run the Warded MCP JSON-RPC 2.0 server over stdio (newline-delimited JSON).
 * Resolves when the input stream closes.
 */
export async function runWardedMcpStdioServer(
  options?: StartWardedMcpStdioOptions,
): Promise<void> {
  const input = options?.input ?? process.stdin;
  const output = options?.output ?? process.stdout;
  const maxLineBytes = options?.maxLineBytes ?? DEFAULT_MAX_MCP_LINE_BYTES;
  const server = createMcpServer(options);

  const rl = createInterface({ input, crlfDelay: Infinity });

  const writeResponse = (payload: unknown): Promise<void> =>
    new Promise<void>((resolveWrite, rejectWrite) => {
      const line = JSON.stringify(payload) + "\n";
      const ok = output.write(line, (err) => {
        if (err) rejectWrite(err);
      });
      if (ok) {
        resolveWrite();
      } else {
        output.once("drain", resolveWrite);
      }
    });

  for await (const rawLine of rl) {
    const trimmed = rawLine.trim();
    if (trimmed.length === 0) continue;

    if (Buffer.byteLength(trimmed, "utf8") > maxLineBytes) {
      await writeResponse({
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32600,
          message: `Message exceeds maximum size (${maxLineBytes} bytes)`,
        },
      });
      continue;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      await writeResponse({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error: invalid JSON" },
      });
      continue;
    }

    const res = await server.handleMessage(parsed);
    if (res !== undefined) {
      await writeResponse(res);
    }
  }
}
