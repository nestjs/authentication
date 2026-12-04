import { MigrationInterface, QueryRunner } from "typeorm";

export class Handoffs1790672400000 implements MigrationInterface {
    name = 'Handoffs1790672400000'

    public async up(queryRunner: QueryRunner): Promise<void> {
        await queryRunner.query(`
            CREATE TABLE "handoffs" (
                "id" text NOT NULL,
                "user_id" text NOT NULL,
                "code_challenge" text NOT NULL,
                "method" text,
                "created_at" TIMESTAMP WITH TIME ZONE NOT NULL,
                "expires_at" TIMESTAMP WITH TIME ZONE NOT NULL,
                CONSTRAINT "PK_handoffs" PRIMARY KEY ("id")
            )
        `);
        await queryRunner.query(`
            CREATE INDEX "handoffs_expires_at_idx" ON "handoffs" ("expires_at")
        `);
    }

    public async down(queryRunner: QueryRunner): Promise<void> {
        await queryRunner.query(`
            DROP INDEX "public"."handoffs_expires_at_idx"
        `);
        await queryRunner.query(`
            DROP TABLE "handoffs"
        `);
    }
}
