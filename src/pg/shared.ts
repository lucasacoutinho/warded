import { fileURLToPath } from "node:url";
import { StoreError, TupleConflictError } from "../errors.ts";
import {
  formatObjectRef,
  formatUserRef,
  freezeTupleImmutable,
  parseUserRef,
  type ModelRecord,
  type StoreRecord,
  type Tuple,
} from "../types.ts";

export interface PgStoreOptions {
  /**
   * When `true`, every tenant-scoped query runs inside a Postgres transaction
   * with `SELECT set_config('app.tenant_id', $tenantId, true)` so Postgres
   * Row-Level Security policies are enforced automatically.
   */
  readonly enforceRls?: boolean;
}

export const DEFAULT_MIGRATIONS_FOLDER = fileURLToPath(
  new URL("../../drizzle", import.meta.url),
);

const RLS_TABLES = [
  "warded_tenants",
  "warded_models",
  "warded_tuples",
  "warded_changelog",
  "warded_assertions",
] as const;

export interface RlsStatementSpec {
  readonly table: (typeof RLS_TABLES)[number];
  readonly operation: string;
  readonly sql: string;
}

export const WARDED_RLS_SPECS: readonly RlsStatementSpec[] = RLS_TABLES.flatMap((table) => [
  {
    table,
    operation: "ENABLE ROW LEVEL SECURITY",
    sql: `ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY`,
  },
  {
    table,
    operation: "FORCE ROW LEVEL SECURITY",
    sql: `ALTER TABLE ${table} FORCE ROW LEVEL SECURITY`,
  },
  {
    table,
    operation: "DROP POLICY",
    sql: `DROP POLICY IF EXISTS ${table}_isolation ON ${table}`,
  },
  {
    table,
    operation: "CREATE POLICY",
    sql: `CREATE POLICY ${table}_isolation ON ${table} USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true))`,
  },
]);

export const WARDED_RLS_STATEMENTS: readonly string[] = WARDED_RLS_SPECS.map((s) => s.sql);

export interface RawTupleRow {
  readonly objectType: string;
  readonly objectId: string;
  readonly relation: string;
  readonly userRaw: string;
  readonly conditionName: string | null;
  readonly conditionContext: Readonly<Record<string, unknown>> | null;
}

/** Generous read ceiling for append-only historical changelog compatibility while preserving deep-freeze isolation. */
export const HISTORICAL_CHANGELOG_READ_OPTIONS = {
  maxContextBytes: 1_048_576,
  maxContextDepth: 64,
} as const;

export const rowToTupleSync = (
  tenantId: string,
  row: RawTupleRow,
  freezeOptions?: { readonly maxContextBytes?: number; readonly maxContextDepth?: number },
): Tuple | StoreError => {
  const user = parseUserRef(row.userRaw);
  if (!user) {
    return new StoreError({
      message: `Corrupt stored user reference '${row.userRaw}' for tenant '${tenantId}'`,
    });
  }
  const condition =
    row.conditionName !== null
      ? row.conditionContext !== null
        ? { name: row.conditionName, context: row.conditionContext }
        : { name: row.conditionName }
      : undefined;
  const frozen = freezeTupleImmutable(
    {
      object: { typeName: row.objectType, id: row.objectId },
      relation: row.relation,
      user,
      ...(condition !== undefined ? { condition } : {}),
    },
    freezeOptions,
  );
  if (!frozen.ok) {
    return new StoreError({
      message: `Corrupt stored tuple for tenant '${tenantId}': ${frozen.message}`,
    });
  }
  return frozen.value;
};

export const rowsToTuplesSync = (
  tenantId: string,
  rows: readonly RawTupleRow[],
): Tuple[] | StoreError => {
  const out: Tuple[] = new Array(rows.length);
  for (let i = 0; i < rows.length; i++) {
    const res = rowToTupleSync(tenantId, rows[i]!);
    if (res instanceof StoreError) return res;
    out[i] = res;
  }
  return out;
};

export interface PreparedWriteRow {
  readonly tenantId: string;
  readonly objectType: string;
  readonly objectId: string;
  readonly relation: string;
  readonly userRaw: string;
  readonly conditionName: string | null;
  readonly conditionContext: Readonly<Record<string, unknown>> | null;
}

/**
 * Validate, freeze, and deduplicate all incoming write tuples BEFORE any SQL
 * DELETE or INSERT executes inside a transaction, preventing partial mutations
 * if a caller catches an error inside a surrounding transaction.
 */
export const prepareWriteRowsSync = (
  tenantId: string,
  writes: readonly Tuple[],
  onDuplicate: "ignore" | "error",
): PreparedWriteRow[] | StoreError | TupleConflictError => {
  const seenWriteKeys = new Set<string>();
  const dedupedRows: PreparedWriteRow[] = [];

  for (let i = 0; i < writes.length; i++) {
    const rawTuple = writes[i]!;
    const frozen = freezeTupleImmutable(rawTuple);
    if (!frozen.ok) {
      return new StoreError({ message: frozen.message });
    }
    const t = frozen.value;
    const userRaw = formatUserRef(t.user);
    const key = `${t.object.typeName}:${t.object.id}\0${t.relation}\0${userRaw}`;
    if (seenWriteKeys.has(key)) {
      if (onDuplicate === "error") {
        return new TupleConflictError({
          kind: "duplicate",
          message: `Cannot write duplicate tuple (${userRaw}, ${t.relation}, ${formatObjectRef(t.object)})`,
        });
      }
      continue;
    }
    seenWriteKeys.add(key);
    dedupedRows.push({
      tenantId,
      objectType: t.object.typeName,
      objectId: t.object.id,
      relation: t.relation,
      userRaw,
      conditionName: t.condition?.name ?? null,
      conditionContext: t.condition?.context ?? null,
    });
  }

  return dedupedRows;
};

export const decodeExecutedRowsSync = (
  res: unknown,
  operation: string,
): readonly Record<string, unknown>[] | StoreError => {
  if (Array.isArray(res)) {
    return res as readonly Record<string, unknown>[];
  }
  if (
    res &&
    typeof res === "object" &&
    "rows" in res &&
    Array.isArray((res as { rows: unknown }).rows)
  ) {
    return (res as { rows: readonly Record<string, unknown>[] }).rows;
  }
  return new StoreError({
    message: `Unexpected Postgres driver result shape during ${operation}`,
    cause: res,
  });
};

export const decodeSafePgVersionSync = (raw: unknown, operation: string): number | StoreError => {
  if (typeof raw === "number") {
    return Number.isSafeInteger(raw) && raw >= 0
      ? raw
      : new StoreError({ message: `Unsafe Postgres version '${raw}' in ${operation}` });
  }
  if (typeof raw === "bigint") {
    const n = Number(raw);
    return raw >= 0n && Number.isSafeInteger(n)
      ? n
      : new StoreError({ message: `Unsafe Postgres bigint version '${raw}' in ${operation}` });
  }
  if (typeof raw === "string" && /^\d+$/.test(raw)) {
    const n = Number(raw);
    return Number.isSafeInteger(n)
      ? n
      : new StoreError({ message: `Unsafe Postgres string version '${raw}' in ${operation}` });
  }
  return new StoreError({
    message: `Malformed Postgres version value '${String(raw)}' in ${operation}`,
  });
};

export const decodeTuplesJsonAggregateSync = (
  tenantId: string,
  rawJson: unknown,
): readonly Tuple[] | StoreError => {
  let decoded: unknown = rawJson;
  if (typeof rawJson === "string") {
    try {
      decoded = JSON.parse(rawJson) as unknown;
    } catch (cause) {
      return new StoreError({
        message: `Corrupt tuples_json aggregate for tenant '${tenantId}'`,
        cause,
      });
    }
  }
  if (!Array.isArray(decoded)) {
    return new StoreError({
      message: `Expected array in tuples_json aggregate for tenant '${tenantId}'`,
    });
  }

  const tuples: Tuple[] = [];
  for (let i = 0; i < decoded.length; i++) {
    const entry = decoded[i];
    if (
      !Array.isArray(entry) ||
      entry.length < 6 ||
      typeof entry[0] !== "string" ||
      typeof entry[1] !== "string" ||
      typeof entry[2] !== "string" ||
      typeof entry[3] !== "string" ||
      (entry[4] !== null && typeof entry[4] !== "string") ||
      (entry[5] !== null && (typeof entry[5] !== "object" || Array.isArray(entry[5])))
    ) {
      return new StoreError({
        message: `Malformed tuple row [${i}] in tuples_json aggregate for tenant '${tenantId}'`,
      });
    }
    const parsed = rowToTupleSync(tenantId, {
      objectType: entry[0],
      objectId: entry[1],
      relation: entry[2],
      userRaw: entry[3],
      conditionName: entry[4],
      conditionContext: entry[5] as Readonly<Record<string, unknown>> | null,
    });
    if (parsed instanceof StoreError) return parsed;
    tuples.push(parsed);
  }
  return tuples;
};

export const storeRowToRecord = (row: {
  readonly id: string;
  readonly name: string;
  readonly createdAt: Date;
  readonly updatedAt: Date;
}): StoreRecord => ({
  id: row.id,
  name: row.name,
  createdAt: row.createdAt.toISOString(),
  updatedAt: row.updatedAt.toISOString(),
});

export const modelRowToRecord = (row: {
  readonly id: string;
  readonly tenantId: string;
  readonly modelJson: ModelRecord["model"];
  readonly dsl: string | null;
  readonly createdAt: Date;
}): ModelRecord => ({
  id: row.id,
  tenantId: row.tenantId,
  model: row.modelJson,
  ...(row.dsl !== null ? { dsl: row.dsl } : {}),
  createdAt: row.createdAt.toISOString(),
});
