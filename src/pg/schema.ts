import { sql } from "drizzle-orm";
import {
  bigint,
  bigserial,
  index,
  integer,
  jsonb,
  pgTable,
  primaryKey,
  text,
  timestamp,
} from "drizzle-orm/pg-core";
import type { AssertionInput, AuthModel, TupleChangeOperation } from "../types.ts";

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
 * The version of a tenant is the sum of its stripes. A transaction that changes tuples bumps the
 * stripe of its connection, so writers on different connections rarely wait for each other.
 */
export const wardedTenants = pgTable(
  "warded_tenants",
  {
    tenantId: text("tenant_id").notNull(),
    stripe: integer("stripe").notNull().default(0),
    // Not "version", which 0.3.0 read as the whole: its queries must fail rather than use one part.
    stripeVersion: bigint("stripe_version", { mode: "number" }).notNull().default(0),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [primaryKey({ name: "warded_tenants_pk", columns: [table.tenantId, table.stripe] })],
);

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
    // `#` is rejected inside ids, so it identifies a userset.
    index("warded_tuples_userset_idx")
      .on(table.tenantId, table.objectType, table.objectId, table.relation)
      .where(sql`${table.userRaw} LIKE '%#%'`),
  ],
);

export const wardedChangelog = pgTable(
  "warded_changelog",
  {
    sequence: bigserial("sequence", { mode: "number" }).primaryKey(),
    tenantId: text("tenant_id").notNull(),
    /** Stripe whose lock ordered this row: within one, sequence order is commit order. */
    stripe: integer("stripe").notNull().default(0),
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
    index("warded_changelog_tenant_stripe_seq_idx").on(
      table.tenantId,
      table.stripe,
      table.sequence,
    ),
    index("warded_changelog_tenant_type_stripe_seq_idx").on(
      table.tenantId,
      table.objectType,
      table.stripe,
      table.sequence,
    ),
  ],
);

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
