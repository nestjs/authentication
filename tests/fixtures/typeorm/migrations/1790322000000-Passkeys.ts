import { MigrationInterface, QueryRunner } from "typeorm";

export class Passkeys1790322000000 implements MigrationInterface {
    name = 'Passkeys1790322000000'

    public async up(queryRunner: QueryRunner): Promise<void> {
        await queryRunner.query(`
            CREATE TABLE "passkeys" (
                "id" text NOT NULL,
                "user_id" text NOT NULL,
                "user_handle" text NOT NULL,
                "public_key" text NOT NULL,
                "algorithm" text NOT NULL,
                "counter" bigint NOT NULL,
                "transports" text array,
                "created_at" TIMESTAMP WITH TIME ZONE NOT NULL,
                "last_used_at" TIMESTAMP WITH TIME ZONE,
                CONSTRAINT "PK_db928e6fd79e7098911268a74c3" PRIMARY KEY ("id")
            )
        `);
        await queryRunner.query(`
            CREATE INDEX "passkeys_user_id_idx" ON "passkeys" ("user_id")
        `);
        await queryRunner.query(`
            CREATE TABLE "passkey_challenges" (
                "id" text NOT NULL,
                "type" text NOT NULL,
                "user_id" text,
                "user_handle" text,
                "created_at" TIMESTAMP WITH TIME ZONE NOT NULL,
                "expires_at" TIMESTAMP WITH TIME ZONE NOT NULL,
                CONSTRAINT "PK_6e53152b7ac3d0c599f2cffdd7e" PRIMARY KEY ("id")
            )
        `);
        await queryRunner.query(`
            CREATE INDEX "passkey_challenges_expires_at_idx" ON "passkey_challenges" ("expires_at")
        `);
    }

    public async down(queryRunner: QueryRunner): Promise<void> {
        await queryRunner.query(`
            DROP INDEX "public"."passkey_challenges_expires_at_idx"
        `);
        await queryRunner.query(`
            DROP TABLE "passkey_challenges"
        `);
        await queryRunner.query(`
            DROP INDEX "public"."passkeys_user_id_idx"
        `);
        await queryRunner.query(`
            DROP TABLE "passkeys"
        `);
    }
}
