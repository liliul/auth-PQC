import type { Sql } from "postgres";

export class SessionsRepository {
  constructor(private readonly database: Sql) {}

  async create(
    sessionId: string,
    userId: string,
    expiresAt: Date,
  ): Promise<void> {
    await this.database`
      INSERT INTO sessions (id, user_id, expires_at)
      VALUES (${sessionId}::uuid, ${userId}::uuid, ${expiresAt})
    `;
  }

  async isActive(sessionId: string, userId: string): Promise<boolean> {
    const [result] = await this.database<{ active: boolean }[]>`
      SELECT EXISTS (
        SELECT 1
        FROM sessions
        JOIN users ON users.id = sessions.user_id
        WHERE sessions.id = ${sessionId}::uuid
          AND sessions.user_id = ${userId}::uuid
          AND sessions.revoked_at IS NULL
          AND sessions.expires_at > now()
          AND users.is_active = true
      ) AS active
    `;

    return result?.active ?? false;
  }

  async findUserId(sessionId: string): Promise<string | null> {
    const [session] = await this.database<{ user_id: string }[]>`
      SELECT user_id
      FROM sessions
      JOIN users ON users.id = sessions.user_id
      WHERE sessions.id = ${sessionId}::uuid
        AND sessions.revoked_at IS NULL
        AND sessions.expires_at > now()
        AND users.is_active = true
      LIMIT 1
    `;
    return session?.user_id ?? null;
  }

  async revoke(sessionId: string, userId: string): Promise<boolean> {
    return this.database.begin(async (transaction) => {
      await transaction`
        UPDATE refresh_tokens
        SET revoked_at = COALESCE(revoked_at, now())
        WHERE session_id = ${sessionId}::uuid
      `;
      const revokedSessions = await transaction`
        UPDATE sessions
        SET revoked_at = COALESCE(revoked_at, now())
        WHERE id = ${sessionId}::uuid
          AND user_id = ${userId}::uuid
          AND revoked_at IS NULL
        RETURNING id
      `;

      return revokedSessions.length === 1;
    });
  }
}
