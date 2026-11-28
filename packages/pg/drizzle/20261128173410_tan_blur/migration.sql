CREATE TABLE "warded_assertions" (
	"tenant_id" text,
	"model_id" text,
	"assertions_json" jsonb NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "warded_assertions_pk" PRIMARY KEY("tenant_id","model_id")
);
--> statement-breakpoint
CREATE TABLE "warded_changelog" (
	"sequence" bigserial PRIMARY KEY,
	"tenant_id" text NOT NULL,
	"operation" text NOT NULL,
	"object_type" text NOT NULL,
	"object_id" text NOT NULL,
	"relation" text NOT NULL,
	"user_raw" text NOT NULL,
	"condition_name" text,
	"condition_context" jsonb,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "warded_models" (
	"id" text PRIMARY KEY,
	"tenant_id" text NOT NULL,
	"model_json" jsonb NOT NULL,
	"dsl" text,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "warded_stores" (
	"id" text PRIMARY KEY,
	"name" text NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "warded_tenants" (
	"tenant_id" text PRIMARY KEY,
	"version" bigint DEFAULT 0 NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "warded_tuples" (
	"tenant_id" text,
	"object_type" text,
	"object_id" text,
	"relation" text,
	"user_raw" text,
	"condition_name" text,
	"condition_context" jsonb,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "warded_tuples_pk" PRIMARY KEY("tenant_id","object_type","object_id","relation","user_raw")
);
--> statement-breakpoint
CREATE INDEX "warded_changelog_tenant_seq_idx" ON "warded_changelog" ("tenant_id","sequence");--> statement-breakpoint
CREATE INDEX "warded_changelog_tenant_type_seq_idx" ON "warded_changelog" ("tenant_id","object_type","sequence");--> statement-breakpoint
CREATE INDEX "warded_models_tenant_id_idx" ON "warded_models" ("tenant_id","id");--> statement-breakpoint
CREATE INDEX "warded_stores_name_idx" ON "warded_stores" ("name");--> statement-breakpoint
CREATE INDEX "warded_tuples_tenant_object_rel_idx" ON "warded_tuples" ("tenant_id","object_type","object_id","relation");--> statement-breakpoint
CREATE INDEX "warded_tuples_tenant_object_type_idx" ON "warded_tuples" ("tenant_id","object_type");--> statement-breakpoint
CREATE INDEX "warded_tuples_tenant_user_idx" ON "warded_tuples" ("tenant_id","user_raw");