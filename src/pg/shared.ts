import { sql, type SQL } from "drizzle-orm";
import { fileURLToPath } from "node:url";
import { StoreError, TupleConflictError } from "../errors.ts";
import type { TupleRead, TupleReadResult } from "../store.ts";
import {
  formatObjectRef,
  formatUserRef,
  freezeTupleImmutable,
  parseUserRef,
  type ModelRecord,
  type ObjectRef,
  type StoreRecord,
  type Tuple,
  type TupleChangeOperation,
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

export const changelogRows = <Op extends TupleChangeOperation>(
  tenantId: string,
  operation: Op,
  rows: readonly RawTupleRow[],
) =>
  rows.map((row) => ({
    tenantId,
    operation,
    objectType: row.objectType,
    objectId: row.objectId,
    relation: row.relation,
    userRaw: row.userRaw,
    conditionName: row.conditionName,
    conditionContext: row.conditionContext,
  }));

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

const TUPLE_COLUMNS = sql.raw(
  "t.object_type, t.object_id, t.relation, t.user_raw, t.condition_name, t.condition_context",
);

const USERSET_PREDICATE = sql.raw("t.user_raw LIKE '%#%'");

/**
 * Reads of one kind that go out as one plain arm each. Planning such an arm costs about half of the
 * set form below, which pays off from the third read on.
 */
const MAX_PLAIN_ARMS = 2;

/** SQL for the values of one read: a parameter, or a field of the row it is expanded from. */
interface ReadValues {
  readonly text: (position: number) => SQL;
  readonly json: (position: number) => SQL;
}

/**
 * One statement that answers every read, so the rows and the tenant version come from a single
 * MVCC snapshot even at READ COMMITTED. The first row carries the version and the latest model id;
 * each other row carries the position of the read it answers.
 *
 * The set form is a lateral subquery behind `OFFSET 0`. That keeps the planner on one index probe
 * per read instead of a join order that scans the tenant.
 */
export const tupleReadsSql = (
  tenantId: string,
  reads: readonly TupleRead[],
  includeModelId: boolean,
): SQL => {
  const modelExpr = includeModelId
    ? sql`(SELECT id FROM warded_models WHERE tenant_id = ${tenantId} ORDER BY id DESC LIMIT 1)`
    : sql`NULL::text`;
  const arms: SQL[] = [
    sql`SELECT
      -1 AS read_index,
      COALESCE((SELECT version FROM warded_tenants WHERE tenant_id = ${tenantId} LIMIT 1), 0)::bigint AS version,
      ${modelExpr} AS latest_model_id,
      NULL::text AS object_type, NULL::text AS object_id, NULL::text AS relation,
      NULL::text AS user_raw, NULL::text AS condition_name, NULL::jsonb AS condition_context`,
  ];

  /** `toRows` lists the values of one read after its position, which is value 0. */
  const arm = <K extends TupleRead["kind"]>(
    kind: K,
    toRows: (read: Extract<TupleRead, { readonly kind: K }>) => readonly (readonly unknown[])[],
    where: (values: ReadValues) => SQL,
    limit?: SQL,
  ): void => {
    const rows: (readonly unknown[])[] = [];
    for (let i = 0; i < reads.length; i++) {
      const read = reads[i]!;
      if (read.kind !== kind) continue;
      for (const row of toRows(read as Extract<TupleRead, { readonly kind: K }>)) {
        rows.push([i, ...row]);
      }
    }
    if (rows.length === 0) return;
    if (rows.length <= MAX_PLAIN_ARMS) {
      for (const row of rows) {
        const values: ReadValues = {
          text: (n) => sql`${row[n]}`,
          json: (n) => sql`${JSON.stringify(row[n])}::text::jsonb`,
        };
        arms.push(sql`(SELECT ${sql.raw(String(row[0]))}, NULL::bigint, NULL::text, ${TUPLE_COLUMNS}
          FROM warded_tuples t
          WHERE t.tenant_id = ${tenantId} AND ${where(values)} ${limit ?? sql.empty()})`);
      }
      return;
    }
    const fields: ReadValues = {
      text: (n) => sql.raw(`(r.v->>${n})`),
      json: (n) => sql.raw(`(r.v->${n})`),
    };
    arms.push(sql`SELECT (r.v->>0)::int, NULL::bigint, NULL::text, ${TUPLE_COLUMNS}
      FROM jsonb_array_elements(${JSON.stringify(rows)}::text::jsonb) AS r(v)
      CROSS JOIN LATERAL (
        SELECT ${TUPLE_COLUMNS} FROM warded_tuples t
        WHERE t.tenant_id = ${tenantId} AND ${where(fields)} ${limit ?? sql.raw("OFFSET 0")}
      ) t`);
  };

  const onObject = (v: ReadValues) => sql`t.object_type = ${v.text(1)} AND t.object_id = ${v.text(2)}`;
  const onRelation = (v: ReadValues) => sql`${onObject(v)} AND t.relation = ${v.text(3)}`;
  const bucketOf = (r: { readonly object: ObjectRef; readonly relation: string }) => [
    r.object.typeName,
    r.object.id,
    r.relation,
  ];
  const one = sql.raw("LIMIT 1");

  arm(
    "tuple",
    (r) => [[...bucketOf(r), r.user]],
    (v) => sql`${onRelation(v)} AND t.user_raw = ${v.text(4)}`,
  );
  arm("usersets", (r) => [bucketOf(r)], (v) => sql`${onRelation(v)} AND ${USERSET_PREDICATE}`);
  arm("bucket", (r) => [bucketOf(r)], onRelation);
  arm(
    "user",
    (r) => [[r.user, r.on.map((p) => [p.objectType, p.relation])]],
    (v) => sql`t.user_raw = ${v.text(1)} AND (t.object_type, t.relation) IN (
      SELECT p.v->>0, p.v->>1 FROM jsonb_array_elements(${v.json(2)}) AS p(v)
    )`,
  );
  arm("mentions", (r) => [[r.object.typeName, r.object.id]], onObject, one);
  arm(
    "mentions",
    (r) => {
      const ref = formatObjectRef(r.object);
      return [[ref], ...r.usersetRelations.map((relation) => [`${ref}#${relation}`])];
    },
    (v) => sql`t.user_raw = ${v.text(1)}`,
    one,
  );

  return sql.join(arms, sql.raw(" UNION ALL "));
};

export const decodeTupleReads = (
  tenantId: string,
  reads: readonly TupleRead[],
  res: unknown,
): TupleReadResult | StoreError => {
  const rows = decodeExecutedRowsSync(res, "readTupleSets");
  if (rows instanceof StoreError) return rows;
  const tuples: Tuple[][] = reads.map(() => []);
  let version: number | undefined;
  let modelId: string | undefined;

  for (let n = 0; n < rows.length; n++) {
    const row = rows[n]!;
    const at = row.read_index;
    if (at === -1) {
      const decoded = decodeSafePgVersionSync(row.version, "readTupleSets");
      if (decoded instanceof StoreError) return decoded;
      version = decoded;
      if (row.latest_model_id !== null && row.latest_model_id !== undefined) {
        if (typeof row.latest_model_id !== "string") {
          return new StoreError({
            message: `Malformed latest_model_id in readTupleSets for tenant '${tenantId}'`,
          });
        }
        modelId = row.latest_model_id;
      }
      continue;
    }
    const bucket = typeof at === "number" ? tuples[at] : undefined;
    let context: unknown = row.condition_context;
    if (typeof context === "string") {
      try {
        context = JSON.parse(context) as unknown;
      } catch (cause) {
        return new StoreError({
          message: `Corrupt condition_context in readTupleSets for tenant '${tenantId}'`,
          cause,
        });
      }
    }
    if (
      bucket === undefined ||
      typeof row.object_type !== "string" ||
      typeof row.object_id !== "string" ||
      typeof row.relation !== "string" ||
      typeof row.user_raw !== "string" ||
      (row.condition_name !== null && typeof row.condition_name !== "string") ||
      (context !== null && (typeof context !== "object" || Array.isArray(context)))
    ) {
      return new StoreError({
        message: `Malformed row [${n}] in readTupleSets for tenant '${tenantId}'`,
      });
    }
    const tuple = rowToTupleSync(tenantId, {
      objectType: row.object_type,
      objectId: row.object_id,
      relation: row.relation,
      userRaw: row.user_raw,
      conditionName: row.condition_name,
      conditionContext: context as Readonly<Record<string, unknown>> | null,
    });
    if (tuple instanceof StoreError) return tuple;
    bucket.push(tuple);
  }
  if (version === undefined) {
    return new StoreError({ message: `readTupleSets returned no version for tenant '${tenantId}'` });
  }
  return { version, ...(modelId !== undefined ? { modelId } : {}), tuples };
};
