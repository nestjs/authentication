import { MigrationInterface, QueryRunner } from "typeorm";

export class MagicLinkCodes1790668800000 implements MigrationInterface {
    name = 'MagicLinkCodes1790668800000'

    public async up(queryRunner: QueryRunner): Promise<void> {
        await queryRunner.query(`
            CREATE TABLE "magic_link_codes" (
                "id" text NOT NULL,
                "key" text NOT NULL,
                "hash" text NOT NULL,
                "link_id" text NOT NULL,
                "email" text NOT NULL,
                "attempts" integer NOT NULL,
                "created_at" TIMESTAMP WITH TIME ZONE NOT NULL,
                "expires_at" TIMESTAMP WITH TIME ZONE NOT NULL,
                CONSTRAINT "PK_magic_link_codes" PRIMARY KEY ("id")
            )
        `);
        await queryRunner.query(`
            CREATE INDEX "magic_link_codes_key_idx" ON "magic_link_codes" ("key")
        `);
        await queryRunner.query(`
            CREATE INDEX "magic_link_codes_email_idx" ON "magic_link_codes" ("email")
        `);
        await queryRunner.query(`
            CREATE INDEX "magic_link_codes_expires_at_idx" ON "magic_link_codes" ("expires_at")
        `);
    }

    public async down(queryRunner: QueryRunner): Promise<void> {
        await queryRunner.query(`
            DROP INDEX "public"."magic_link_codes_expires_at_idx"
        `);
        await queryRunner.query(`
            DROP INDEX "public"."magic_link_codes_email_idx"
        `);
        await queryRunner.query(`
            DROP INDEX "public"."magic_link_codes_key_idx"
        `);
        await queryRunner.query(`
            DROP TABLE "magic_link_codes"
        `);
    }
}
