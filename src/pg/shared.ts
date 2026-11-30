import { sql, type SQL } from "drizzle-orm";
import { fileURLToPath } from "node:url";
import { conditionConflict, StoreError, TupleConflictError, WardedValidationError } from "../errors.ts";
import type { TenantState, TupleMutationBatch, TupleRead, TupleReadResult } from "../store.ts";
import {
  conditionEq,
  formatObjectRef,
  formatUserRef,
  freezeTupleImmutable,
  parseUserRef,
  type ModelRecord,
  type ObjectRef,
  type StoreRecord,
  type Tuple,
  type TupleChange,
  type TupleChangeOperation,
  type TupleCondition,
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

const rowCondition = (
  row: Pick<RawTupleRow, "conditionName" | "conditionContext">,
): TupleCondition | undefined =>
  row.conditionName === null
    ? undefined
    : row.conditionContext !== null
      ? { name: row.conditionName, context: row.conditionContext }
      : { name: row.conditionName };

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
  const condition = rowCondition(row);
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
  const seen = new Map<string, Tuple>();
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
    const earlier = seen.get(key);
    if (earlier !== undefined) {
      if (onDuplicate === "error") {
        return new TupleConflictError({
          kind: "duplicate",
          message: `Cannot write duplicate tuple (${userRaw}, ${t.relation}, ${formatObjectRef(t.object)})`,
        });
      }
      if (!conditionEq(earlier.condition, t.condition)) return conditionConflict(t);
      continue;
    }
    seen.set(key, t);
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

/** Inserts a batch retries when a concurrent delete removes the tuple that made one skip. */
export const MAX_INSERT_ATTEMPTS = 16;

const rowKey = (row: Pick<RawTupleRow, "objectType" | "objectId" | "relation" | "userRaw">): string =>
  `${row.objectType}:${row.objectId}\0${row.relation}\0${row.userRaw}`;

/** Rows an `ON CONFLICT DO NOTHING` insert skipped. */
export const skippedRows = (
  rows: readonly PreparedWriteRow[],
  inserted: readonly RawTupleRow[],
): readonly PreparedWriteRow[] => {
  if (inserted.length === rows.length) return [];
  const keys = new Set(inserted.map(rowKey));
  return rows.filter((row) => !keys.has(rowKey(row)));
};

/** Condition on `warded_tuples` that selects the stored rows with the keys of `rows`. */
export const sameKeySql = (tenantId: string, rows: readonly PreparedWriteRow[]): SQL => {
  const keys = rows.map((r) => sql`(${r.objectType}, ${r.objectId}, ${r.relation}, ${r.userRaw})`);
  return sql`tenant_id = ${tenantId} AND (object_type, object_id, relation, user_raw) IN (${sql.join(keys, sql.raw(", "))})`;
};

/**
 * Compare skipped rows with the stored ones. Returns the rows that are not stored any more, because
 * a concurrent delete committed after the insert skipped them. The batch must insert those again:
 * "already stored" would be a verdict about a tuple whose condition nobody compared.
 */
export const compareSkippedRows = (
  skipped: readonly PreparedWriteRow[],
  stored: readonly RawTupleRow[],
): readonly PreparedWriteRow[] | StoreError | TupleConflictError => {
  const byKey = new Map(stored.map((row) => [rowKey(row), row]));
  const gone: PreparedWriteRow[] = [];
  for (const row of skipped) {
    const existing = byKey.get(rowKey(row));
    if (existing === undefined) {
      gone.push(row);
      continue;
    }
    if (conditionEq(rowCondition(existing), rowCondition(row))) continue;
    const tuple = rowToTupleSync(row.tenantId, row);
    return tuple instanceof StoreError ? tuple : conditionConflict(tuple);
  }
  return gone;
};

/** A batch of one tuple has changed nothing when it fails. */
export const needsSavepoint = (batch: TupleMutationBatch): boolean =>
  (batch.writes?.length ?? 0) + (batch.deletes?.length ?? 0) > 1;

export const insertAttemptsExhausted = (tenantId: string): StoreError =>
  new StoreError({
    message: `Concurrent deletes kept removing tuples that a write for tenant '${tenantId}' found stored`,
  });

/** Counters a tenant's version is spread over. Raising it is safe; lowering it would hide changes. */
export const TENANT_STRIPES = 32;

/**
 * Sum of the stripes. Each one only grows and later snapshots see every earlier commit, so two
 * snapshots with the same sum saw the same tuples (Lean O12, `striped_equal_version_same_history`).
 */
export const tenantVersionSql = (tenantId: string): SQL =>
  sql`(SELECT COALESCE(sum(stripe_version), 0)::bigint FROM warded_tenants WHERE tenant_id = ${tenantId})`;

/** Whether this transaction has written something. Taking row locks counts as well. */
export const UNCOMMITTED_SQL: SQL = sql`(pg_current_xact_id_if_assigned() IS NOT NULL)`;

/** Version, latest model id and commit state of a tenant, in one statement. */
export const tenantStateSql = (tenantId: string, includeModelId: boolean): SQL => sql`SELECT
  ${tenantVersionSql(tenantId)} AS version,
  ${includeModelId ? latestModelIdSql(tenantId) : sql`NULL::text`} AS latest_model_id,
  ${UNCOMMITTED_SQL} AS uncommitted`;

const latestModelIdSql = (tenantId: string): SQL =>
  sql`(SELECT id FROM warded_models WHERE tenant_id = ${tenantId} ORDER BY id DESC LIMIT 1)`;

/** Decode the columns that `tenantStateSql` and the first arm of `tupleReadsSql` return. */
export const decodeTenantState = (
  tenantId: string,
  row: Record<string, unknown> | undefined,
  operation: string,
): TenantState | StoreError => {
  if (!row) {
    return new StoreError({ message: `${operation} returned no version for tenant '${tenantId}'` });
  }
  const version = decodeSafePgVersionSync(row.version, operation);
  if (version instanceof StoreError) return version;
  const modelId = row.latest_model_id ?? undefined;
  if (modelId !== undefined && typeof modelId !== "string") {
    return new StoreError({
      message: `Malformed latest_model_id in ${operation} for tenant '${tenantId}'`,
    });
  }
  if (typeof row.uncommitted !== "boolean") {
    return new StoreError({ message: `Malformed uncommitted in ${operation} for tenant '${tenantId}'` });
  }
  return {
    version,
    ...(modelId !== undefined ? { modelId } : {}),
    ...(row.uncommitted ? { uncommitted: true } : {}),
  };
};

/**
 * Bump the stripe of this connection and return it with the new version. The row lock lasts until
 * commit. A transaction keeps its backend, so it always locks the same stripe of a tenant.
 */
export const bumpTenantVersionSql = (tenantId: string): SQL => sql`
  WITH bumped AS (
    INSERT INTO warded_tenants (tenant_id, stripe, stripe_version)
    VALUES (${tenantId}, abs(pg_backend_pid()) % ${sql.raw(String(TENANT_STRIPES))}, 1)
    ON CONFLICT (tenant_id, stripe)
    DO UPDATE SET stripe_version = warded_tenants.stripe_version + 1, updated_at = now()
    RETURNING stripe, stripe_version
  )
  SELECT b.stripe, (b.stripe_version + COALESCE((
    SELECT sum(t.stripe_version) FROM warded_tenants t
    WHERE t.tenant_id = ${tenantId} AND t.stripe <> b.stripe
  ), 0))::bigint AS version
  FROM bumped b`;

export const decodeBumpedVersion = (
  tenantId: string,
  res: unknown,
): { readonly stripe: number; readonly version: number } | StoreError => {
  const rows = decodeExecutedRowsSync(res, "bumpTenantVersion");
  if (rows instanceof StoreError) return rows;
  const row = rows[0];
  if (!row || typeof row.stripe !== "number") {
    return new StoreError({ message: `Failed to bump consistency version for tenant '${tenantId}'` });
  }
  const version = decodeSafePgVersionSync(row.version, "bumpTenantVersion");
  return version instanceof StoreError ? version : { stripe: row.stripe, version };
};

export const changelogRows = <Op extends TupleChangeOperation>(
  tenantId: string,
  stripe: number,
  operation: Op,
  rows: readonly RawTupleRow[],
) =>
  rows.map((row) => ({
    tenantId,
    stripe,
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
  const arms: SQL[] = [
    sql`SELECT
      -1 AS read_index,
      ${tenantVersionSql(tenantId)} AS version,
      ${includeModelId ? latestModelIdSql(tenantId) : sql`NULL::text`} AS latest_model_id,
      ${UNCOMMITTED_SQL} AS uncommitted,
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
        arms.push(sql`(SELECT ${sql.raw(String(row[0]))}, NULL::bigint, NULL::text, NULL::boolean, ${TUPLE_COLUMNS}
          FROM warded_tuples t
          WHERE t.tenant_id = ${tenantId} AND ${where(values)} ${limit ?? sql.empty()})`);
      }
      return;
    }
    const fields: ReadValues = {
      text: (n) => sql.raw(`(r.v->>${n})`),
      json: (n) => sql.raw(`(r.v->${n})`),
    };
    arms.push(sql`SELECT (r.v->>0)::int, NULL::bigint, NULL::text, NULL::boolean, ${TUPLE_COLUMNS}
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

/** Tuple columns of a raw result row. Drivers return `jsonb` as a value or as text. */
const decodeTupleColumns = (row: Readonly<Record<string, unknown>>): RawTupleRow | undefined => {
  let context: unknown = row.condition_context;
  if (typeof context === "string") {
    try {
      context = JSON.parse(context) as unknown;
    } catch {
      return undefined;
    }
  }
  if (
    typeof row.object_type !== "string" ||
    typeof row.object_id !== "string" ||
    typeof row.relation !== "string" ||
    typeof row.user_raw !== "string" ||
    (row.condition_name !== null && typeof row.condition_name !== "string") ||
    (context !== null && (typeof context !== "object" || Array.isArray(context)))
  ) {
    return undefined;
  }
  return {
    objectType: row.object_type,
    objectId: row.object_id,
    relation: row.relation,
    userRaw: row.user_raw,
    conditionName: row.condition_name,
    conditionContext: context as Readonly<Record<string, unknown>> | null,
  };
};

/* -------------------------------------------------------------------------- */
/*  Changelog                                                                 */
/* -------------------------------------------------------------------------- */

const CHANGES_TOKEN_RE = /^\d{1,16}(?:\.\d{1,2}-\d{1,16}){0,32}$/;

/**
 * Last sequence read in each stripe. The token `120.3-145` means 145 in stripe 3 and 120 in every
 * other one, so a plain sequence number is a token as well.
 */
export const parseChangesToken = (token?: string): number[] => {
  if (token === undefined || token === "") return new Array<number>(TENANT_STRIPES).fill(0);
  const invalid = () =>
    new WardedValidationError({
      code: 2000,
      message: `Invalid continuation token '${token.slice(0, 64)}'`,
    });
  if (!CHANGES_TOKEN_RE.test(token)) throw invalid();
  const [base, ...entries] = token.split(".");
  const cursor = new Array<number>(TENANT_STRIPES).fill(Number(base));
  for (const entry of entries) {
    const [stripe, sequence] = entry.split("-").map(Number) as [number, number];
    if (stripe >= TENANT_STRIPES) throw invalid();
    cursor[stripe] = sequence;
  }
  if (!cursor.every(Number.isSafeInteger)) throw invalid();
  return cursor;
};

export const formatChangesToken = (cursor: readonly number[]): string => {
  const base = Math.min(...cursor);
  return cursor.reduce((out, seq, stripe) => (seq > base ? `${out}.${stripe}-${seq}` : out), String(base));
};

/**
 * The next changes after `cursor`, oldest first. Sequence order is commit order only within a
 * stripe, so each stripe resumes from its own position. Across stripes the order still follows
 * cause: a change made after another one committed has the larger sequence, and two changes of the
 * same tuple never run at the same time.
 */
export const readChangesSql = (
  tenantId: string,
  cursor: readonly number[],
  limit: number,
  filter: { readonly type?: string | undefined; readonly startTime?: Date | undefined },
): SQL => {
  const conditions: SQL[] = [
    sql`l.tenant_id = ${tenantId}`,
    sql`l.stripe = c.stripe`,
    sql`l.sequence > c.after`,
  ];
  if (filter.type !== undefined) conditions.push(sql`l.object_type = ${filter.type}`);
  if (filter.startTime !== undefined) {
    conditions.push(sql`l.created_at >= ${filter.startTime.toISOString()}::timestamptz`);
  }
  return sql`
    SELECT l.*
    FROM (
      SELECT (e.ord - 1)::int AS stripe, e.after::bigint AS after
      FROM jsonb_array_elements_text(${JSON.stringify(cursor)}::text::jsonb) WITH ORDINALITY AS e(after, ord)
    ) c
    CROSS JOIN LATERAL (
      SELECT l.sequence, l.stripe, l.operation, l.object_type, l.object_id, l.relation, l.user_raw,
        l.condition_name, l.condition_context,
        floor(extract(epoch FROM l.created_at) * 1000)::bigint AS created_ms
      FROM warded_changelog l
      WHERE ${sql.join(conditions, sql.raw(" AND "))}
      ORDER BY l.sequence
      LIMIT ${sql.raw(String(limit))}
    ) l
    ORDER BY l.sequence
    LIMIT ${sql.raw(String(limit))}`;
};

export const decodeChanges = (
  tenantId: string,
  cursor: readonly number[],
  res: unknown,
): { readonly changes: readonly TupleChange[]; readonly continuationToken?: string } | StoreError => {
  const rows = decodeExecutedRowsSync(res, "readChanges");
  if (rows instanceof StoreError) return rows;
  const next = [...cursor];
  const changes: TupleChange[] = [];
  for (const row of rows) {
    const raw = decodeTupleColumns(row);
    const sequence = decodeSafePgVersionSync(row.sequence, "readChanges");
    const createdMs = decodeSafePgVersionSync(row.created_ms, "readChanges");
    const { operation, stripe } = row;
    if (sequence instanceof StoreError) return sequence;
    if (createdMs instanceof StoreError) return createdMs;
    if (
      raw === undefined ||
      typeof stripe !== "number" ||
      (operation !== "TUPLE_OPERATION_WRITE" && operation !== "TUPLE_OPERATION_DELETE")
    ) {
      return new StoreError({ message: `Malformed changelog row for tenant '${tenantId}'` });
    }
    const tuple = rowToTupleSync(tenantId, raw, HISTORICAL_CHANGELOG_READ_OPTIONS);
    if (tuple instanceof StoreError) return tuple;
    changes.push({ sequence, operation, tuple, timestamp: new Date(createdMs).toISOString() });
    next[stripe] = sequence;
  }
  const seen = next.some((n) => n > 0);
  return { changes, ...(seen ? { continuationToken: formatChangesToken(next) } : {}) };
};

export const decodeTupleReads = (
  tenantId: string,
  reads: readonly TupleRead[],
  res: unknown,
): TupleReadResult | StoreError => {
  const rows = decodeExecutedRowsSync(res, "readTupleSets");
  if (rows instanceof StoreError) return rows;
  const tuples: Tuple[][] = reads.map(() => []);
  let state: TenantState | undefined;

  for (let n = 0; n < rows.length; n++) {
    const row = rows[n]!;
    const at = row.read_index;
    if (at === -1) {
      const decoded = decodeTenantState(tenantId, row, "readTupleSets");
      if (decoded instanceof StoreError) return decoded;
      state = decoded;
      continue;
    }
    const bucket = typeof at === "number" ? tuples[at] : undefined;
    const raw = decodeTupleColumns(row);
    if (bucket === undefined || raw === undefined) {
      return new StoreError({
        message: `Malformed row [${n}] in readTupleSets for tenant '${tenantId}'`,
      });
    }
    const tuple = rowToTupleSync(tenantId, raw);
    if (tuple instanceof StoreError) return tuple;
    bucket.push(tuple);
  }
  if (state === undefined) {
    return new StoreError({ message: `readTupleSets returned no version for tenant '${tenantId}'` });
  }
  return { ...state, tuples };
};
