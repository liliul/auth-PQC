import type { Sql } from "postgres";

export type AdminSession = {
  id: string;
  userId: string;
  createdAt: Date;
  expiresAt: Date;
  lastSeenAt: Date | null;
  revokedAt: Date | null;
};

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

  async list(
    limit = 100,
    offset = 0,
  ): Promise<AdminSession[]> {
    const rows = await this.database<
      {
        id: string;
        user_id: string;
        created_at: Date;
        expires_at: Date;
        last_seen_at: Date | null;
        revoked_at: Date | null;
      }[]
    >`
      SELECT id, user_id, created_at, expires_at, last_seen_at, revoked_at
      FROM sessions
      ORDER BY created_at DESC, id DESC
      LIMIT ${limit}
      OFFSET ${offset}
    `;
    return rows.map((row) => ({
      id: row.id,
      userId: row.user_id,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
      lastSeenAt: row.last_seen_at,
      revokedAt: row.revoked_at,
    }));
  }

  async revokeById(sessionId: string): Promise<boolean> {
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
          AND revoked_at IS NULL
        RETURNING id
      `;
      return revokedSessions.length === 1;
    });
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

  async revokeAllForUser(userId: string): Promise<number> {
    return this.database.begin(async (transaction) => {
      const activeSessions = await transaction`
        SELECT id
        FROM sessions
        WHERE user_id = ${userId}::uuid
          AND revoked_at IS NULL
      `;

      if (activeSessions.length === 0) {
        return 0;
      }

      const sessionIds = activeSessions.map((session) => session.id);
      await transaction`
        UPDATE refresh_tokens
        SET revoked_at = COALESCE(revoked_at, now())
        WHERE session_id = ANY(${sessionIds}::uuid[])
      `;
      const revokedSessions = await transaction`
        UPDATE sessions
        SET revoked_at = now()
        WHERE user_id = ${userId}::uuid
          AND revoked_at IS NULL
        RETURNING id
      `;

      return revokedSessions.length;
    });
  }
}
