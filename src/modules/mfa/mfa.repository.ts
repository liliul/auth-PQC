import type { Sql } from "postgres";

export type MfaSecretRecord = {
  secret: string;
  enabled: boolean;
  lastUsedTimeStep: number | null;
};

export class MfaRepository {
  constructor(private readonly database: Sql) {}

  async upsertSetupSecret(
    userId: string,
    secret: string,
  ): Promise<void> {
    await this.database`
      INSERT INTO mfa_secrets (user_id, secret, enabled)
      VALUES (${userId}::uuid, ${secret}, false)
      ON CONFLICT (user_id)
      DO UPDATE SET
        secret = EXCLUDED.secret,
        enabled = false,
        confirmed_at = NULL,
        last_used_time_step = NULL
    `;
  }

  async getSecret(userId: string): Promise<MfaSecretRecord | null> {
    const [record] = await this.database<
      {
        secret: string;
        enabled: boolean;
        last_used_time_step: string | number | null;
      }[]
    >`
      SELECT secret, enabled, last_used_time_step
      FROM mfa_secrets
      WHERE user_id = ${userId}::uuid
      LIMIT 1
    `;

    if (!record) {
      return null;
    }

    return {
      secret: record.secret,
      enabled: record.enabled,
      lastUsedTimeStep:
        record.last_used_time_step === null
          ? null
          : Number(record.last_used_time_step),
    };
  }

  async confirmAndEnable(
    userId: string,
    _timeStep: number,
  ): Promise<boolean> {
    return this.database.begin(async (transaction) => {
      const updatedSecrets = await transaction`
        UPDATE mfa_secrets
        SET
          enabled = true,
          confirmed_at = now(),
          last_used_time_step = NULL
        WHERE user_id = ${userId}::uuid
          AND enabled = false
        RETURNING id
      `;

      if (updatedSecrets.length !== 1) {
        return false;
      }

      await transaction`
        UPDATE users
        SET mfa_enabled = true
        WHERE id = ${userId}::uuid
      `;
      return true;
    });
  }

  async verifyTimeStep(
    userId: string,
    timeStep: number,
  ): Promise<boolean> {
    const updatedSecrets = await this.database`
      UPDATE mfa_secrets
      SET last_used_time_step = ${timeStep}
      WHERE user_id = ${userId}::uuid
        AND enabled = true
        AND (last_used_time_step IS NULL OR last_used_time_step < ${timeStep})
      RETURNING id
    `;
    return updatedSecrets.length === 1;
  }

  async disable(userId: string): Promise<boolean> {
    return this.database.begin(async (transaction) => {
      const updatedSecrets = await transaction`
        UPDATE mfa_secrets
        SET enabled = false, confirmed_at = NULL, last_used_time_step = NULL
        WHERE user_id = ${userId}::uuid
          AND enabled = true
        RETURNING id
      `;
      if (updatedSecrets.length !== 1) {
        return false;
      }

      await transaction`
        UPDATE users
        SET mfa_enabled = false
        WHERE id = ${userId}::uuid
      `;
      await transaction`
        DELETE FROM recovery_codes
        WHERE user_id = ${userId}::uuid
      `;
      return true;
    });
  }

  async replaceRecoveryCodes(
    userId: string,
    codeHashes: string[],
  ): Promise<void> {
    await this.database.begin(async (transaction) => {
      await transaction`
        DELETE FROM recovery_codes
        WHERE user_id = ${userId}::uuid
      `;
      for (const codeHash of codeHashes) {
        await transaction`
          INSERT INTO recovery_codes (user_id, code_hash)
          VALUES (${userId}::uuid, ${codeHash})
        `;
      }
    });
  }

  async consumeRecoveryCode(
    userId: string,
    codeHash: string,
  ): Promise<boolean> {
    const consumedCodes = await this.database`
      UPDATE recovery_codes
      SET used_at = now()
      WHERE user_id = ${userId}::uuid
        AND code_hash = ${codeHash}
        AND used_at IS NULL
      RETURNING id
    `;
    return consumedCodes.length === 1;
  }
}
