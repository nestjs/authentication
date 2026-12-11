import { MigrationInterface, QueryRunner } from "typeorm";

export class MagicLinkCodePurpose1796256000000 implements MigrationInterface {
    name = 'MagicLinkCodePurpose1796256000000'

    public async up(queryRunner: QueryRunner): Promise<void> {
        await queryRunner.query(`
            ALTER TABLE "magic_link_codes" ADD "purpose" text NOT NULL DEFAULT 'sign-in'
        `);
        await queryRunner.query(`
            DROP INDEX "public"."magic_link_codes_email_idx"
        `);
        await queryRunner.query(`
            CREATE INDEX "magic_link_codes_email_purpose_idx" ON "magic_link_codes" ("email", "purpose")
        `);
    }

    public async down(queryRunner: QueryRunner): Promise<void> {
        await queryRunner.query(`
            DROP INDEX "public"."magic_link_codes_email_purpose_idx"
        `);
        await queryRunner.query(`
            CREATE INDEX "magic_link_codes_email_idx" ON "magic_link_codes" ("email")
        `);
        await queryRunner.query(`
            ALTER TABLE "magic_link_codes" DROP COLUMN "purpose"
        `);
    }
}
