ALTER TABLE "warded_tenants" RENAME COLUMN "version" TO "stripe_version";--> statement-breakpoint
DROP INDEX "warded_changelog_tenant_seq_idx";--> statement-breakpoint
DROP INDEX "warded_changelog_tenant_type_seq_idx";--> statement-breakpoint
ALTER TABLE "warded_tenants" DROP CONSTRAINT "warded_tenants_pkey";--> statement-breakpoint
ALTER TABLE "warded_changelog" ADD COLUMN "stripe" integer DEFAULT 0 NOT NULL;--> statement-breakpoint
ALTER TABLE "warded_tenants" ADD COLUMN "stripe" integer DEFAULT 0;--> statement-breakpoint
ALTER TABLE "warded_tenants" ADD CONSTRAINT "warded_tenants_pk" PRIMARY KEY("tenant_id","stripe");--> statement-breakpoint
CREATE INDEX "warded_changelog_tenant_stripe_seq_idx" ON "warded_changelog" ("tenant_id","stripe","sequence");--> statement-breakpoint
CREATE INDEX "warded_changelog_tenant_type_stripe_seq_idx" ON "warded_changelog" ("tenant_id","object_type","stripe","sequence");--> statement-breakpoint
ALTER TABLE "warded_tenants" SET (fillfactor = 50);