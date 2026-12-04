CREATE TABLE "magic_link_codes" (
	"id" text PRIMARY KEY NOT NULL,
	"key" text NOT NULL,
	"hash" text NOT NULL,
	"link_id" text NOT NULL,
	"email" text NOT NULL,
	"attempts" integer NOT NULL,
	"created_at" timestamp with time zone NOT NULL,
	"expires_at" timestamp with time zone NOT NULL
);
--> statement-breakpoint
CREATE INDEX "magic_link_codes_key_idx" ON "magic_link_codes" USING btree ("key");--> statement-breakpoint
CREATE INDEX "magic_link_codes_email_idx" ON "magic_link_codes" USING btree ("email");--> statement-breakpoint
CREATE INDEX "magic_link_codes_expires_at_idx" ON "magic_link_codes" USING btree ("expires_at");
