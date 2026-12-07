ALTER TABLE "magic_link_codes" ADD COLUMN "purpose" text DEFAULT 'sign-in' NOT NULL;--> statement-breakpoint
DROP INDEX "magic_link_codes_email_idx";--> statement-breakpoint
CREATE INDEX "magic_link_codes_email_purpose_idx" ON "magic_link_codes" USING btree ("email","purpose");
