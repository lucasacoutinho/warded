import {
  bigint,
  bigserial,
  index,
  jsonb,
  pgTable,
  primaryKey,
  text,
  timestamp,
} from "drizzle-orm/pg-core";
import type { AssertionInput, AuthModel, TupleChangeOperation } from "warded";

/**
 * OpenFGA store registry metadata (maps store IDs to display names and lifecycle timestamps).
 */
export const wardedStores = pgTable(
  "warded_stores",
  {
    id: text("id").primaryKey(),
    name: text("name").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index("warded_stores_name_idx").on(table.name)],
);

/**
 * Per-tenant monotonic consistency version counter.
 * Mirrors `Warded.Eval.VersionedStore.version` (Lean obligation O12).
 */
export const wardedTenants = pgTable("warded_tenants", {
  tenantId: text("tenant_id").primaryKey(),
  version: bigint("version", { mode: "number" }).notNull().default(0),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
});

/**
 * Immutable versioned OpenFGA 1.1 authorization models per tenant.
 * Lexicographically sortable `id` determines the latest active model.
 */
export const wardedModels = pgTable(
  "warded_models",
  {
    id: text("id").primaryKey(),
    tenantId: text("tenant_id").notNull(),
    modelJson: jsonb("model_json").$type<AuthModel>().notNull(),
    dsl: text("dsl"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index("warded_models_tenant_id_idx").on(table.tenantId, table.id)],
);

/**
 * Multi-tenant ReBAC/ABAC relationship tuples.
 * Composite primary key enforces OpenFGA's `(object, relation, user)` uniqueness;
 * indexes serve O14 indexed `(object, relation)` check lookups, filtered reads,
 * and reverse user lookups.
 */
export const wardedTuples = pgTable(
  "warded_tuples",
  {
    tenantId: text("tenant_id").notNull(),
    objectType: text("object_type").notNull(),
    objectId: text("object_id").notNull(),
    relation: text("relation").notNull(),
    userRaw: text("user_raw").notNull(),
    conditionName: text("condition_name"),
    conditionContext: jsonb("condition_context").$type<Readonly<Record<string, unknown>>>(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    primaryKey({
      name: "warded_tuples_pk",
      columns: [
        table.tenantId,
        table.objectType,
        table.objectId,
        table.relation,
        table.userRaw,
      ],
    }),
    index("warded_tuples_tenant_user_idx").on(table.tenantId, table.userRaw),
  ],
);

/**
 * Append-only tuple mutation audit log backing OpenFGA `ReadChanges`.
 */
export const wardedChangelog = pgTable(
  "warded_changelog",
  {
    sequence: bigserial("sequence", { mode: "number" }).primaryKey(),
    tenantId: text("tenant_id").notNull(),
    operation: text("operation").$type<TupleChangeOperation>().notNull(),
    objectType: text("object_type").notNull(),
    objectId: text("object_id").notNull(),
    relation: text("relation").notNull(),
    userRaw: text("user_raw").notNull(),
    conditionName: text("condition_name"),
    conditionContext: jsonb("condition_context").$type<Readonly<Record<string, unknown>>>(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    index("warded_changelog_tenant_seq_idx").on(table.tenantId, table.sequence),
    index("warded_changelog_tenant_type_seq_idx").on(
      table.tenantId,
      table.objectType,
      table.sequence,
    ),
  ],
);

/**
 * Per-(tenant, authorization model) stored test assertions backing OpenFGA Assertions API.
 */
export const wardedAssertions = pgTable(
  "warded_assertions",
  {
    tenantId: text("tenant_id").notNull(),
    modelId: text("model_id").notNull(),
    assertionsJson: jsonb("assertions_json").$type<readonly AssertionInput[]>().notNull(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    primaryKey({
      name: "warded_assertions_pk",
      columns: [table.tenantId, table.modelId],
    }),
  ],
);

export const wardedSchema = {
  wardedStores,
  wardedTenants,
  wardedModels,
  wardedTuples,
  wardedChangelog,
  wardedAssertions,
} as const;
