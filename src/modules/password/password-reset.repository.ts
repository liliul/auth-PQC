import type { Sql, TransactionSql } from "postgres";

export class PasswordResetRepository {
  constructor(private readonly database: Sql) {}

  async issue(
    userId: string,
    tokenHash: string,
    expiresAt: Date,
  ): Promise<void> {
    await this.database.begin(async (transaction) => {
      await transaction`
        UPDATE password_reset_tokens
        SET used_at = now()
        WHERE user_id = ${userId}::uuid
          AND used_at IS NULL
      `;
      await transaction`
        INSERT INTO password_reset_tokens (
          user_id,
          token_hash,
          expires_at
        )
        VALUES (
          ${userId}::uuid,
          ${tokenHash},
          ${expiresAt}
        )
      `;
    });
  }

  async findUserIdByEmail(email: string): Promise<string | null> {
    const [user] = await this.database<{ id: string }[]>`
      SELECT id
      FROM users
      WHERE lower(email) = ${email}
        AND is_active = true
      LIMIT 1
    `;
    return user?.id ?? null;
  }

  async changePassword(
    userId: string,
    passwordHash: string,
  ): Promise<boolean> {
    return this.database.begin(async (transaction) => {
      const updatedUsers = await transaction`
        UPDATE users
        SET
          password_hash = ${passwordHash},
          password_changed_at = now(),
          failed_login_attempts = 0,
          locked_until = NULL,
          updated_at = now()
        WHERE id = ${userId}::uuid
          AND is_active = true
        RETURNING id
      `;
      if (updatedUsers.length !== 1) {
        return false;
      }

      await this.revokeSessions(transaction, userId);
      return true;
    });
  }

  async resetPassword(
    tokenHash: string,
    passwordHash: string,
  ): Promise<string | null> {
    return this.database.begin(async (transaction) => {
      const [token] = await transaction<
        {
          id: string;
          user_id: string;
          used_at: Date | null;
          expires_at: Date;
        }[]
      >`
        SELECT id, user_id, used_at, expires_at
        FROM password_reset_tokens
        WHERE token_hash = ${tokenHash}
        FOR UPDATE
      `;

      if (
        !token ||
        token.used_at ||
        token.expires_at <= new Date()
      ) {
        return null;
      }

      const consumedTokens = await transaction`
        UPDATE password_reset_tokens
        SET used_at = now()
        WHERE id = ${token.id}::uuid
          AND used_at IS NULL
        RETURNING id
      `;
      if (consumedTokens.length !== 1) {
        return null;
      }

      const updatedUsers = await transaction`
        UPDATE users
        SET
          password_hash = ${passwordHash},
          password_changed_at = now(),
          failed_login_attempts = 0,
          locked_until = NULL,
          updated_at = now()
        WHERE id = ${token.user_id}::uuid
          AND is_active = true
        RETURNING id
      `;
      if (updatedUsers.length !== 1) {
        return null;
      }

      await this.revokeSessions(transaction, token.user_id);
      return token.user_id;
    });
  }

  private async revokeSessions(
    transaction: TransactionSql,
    userId: string,
  ): Promise<void> {
    await transaction`
      UPDATE refresh_tokens
      SET revoked_at = COALESCE(revoked_at, now())
      WHERE session_id IN (
        SELECT id FROM sessions WHERE user_id = ${userId}::uuid
      )
    `;
    await transaction`
      UPDATE sessions
      SET revoked_at = COALESCE(revoked_at, now())
      WHERE user_id = ${userId}::uuid
        AND revoked_at IS NULL
    `;
  }
}
