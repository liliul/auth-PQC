import type { Sql } from "postgres";
import {
  InvalidRefreshTokenError,
  RefreshTokenReuseError,
} from "./refresh-token.service";

export type RefreshTokenRecord = {
  id: string;
  session_id: string;
  family_id: string;
  expires_at: Date;
};

export type RefreshTokenStoreRecord = {
  id: string;
  sessionId: string;
  familyId: string;
  expiresAt: Date;
};

type RotationRow = {
  id: string;
  session_id: string;
  family_id: string;
  expires_at: Date;
  used_at: Date | null;
  revoked_at: Date | null;
  session_revoked_at: Date | null;
  session_expires_at: Date;
  is_active: boolean;
};

export class RefreshTokenRepository {
  constructor(private readonly database: Sql) {}

  async create(
    sessionId: string,
    familyId: string,
    tokenHash: string,
    expiresAt: Date,
  ): Promise<RefreshTokenStoreRecord> {
    const [record] = await this.database<RefreshTokenRecord[]>`
      INSERT INTO refresh_tokens (
        session_id,
        family_id,
        token_hash,
        expires_at
      )
      VALUES (
        ${sessionId}::uuid,
        ${familyId}::uuid,
        ${tokenHash},
        ${expiresAt}
      )
      RETURNING id, session_id, family_id, expires_at
    `;

    if (!record) {
      throw new Error("Refresh token insert did not return a row");
    }

    return this.mapRecord(record);
  }

  async rotate(
    currentTokenHash: string,
    nextTokenHash: string,
    nextExpiresAt: Date,
  ): Promise<RefreshTokenStoreRecord> {
    const reuseResult = await this.database.begin(async (transaction) => {
      const [current] = await transaction<RotationRow[]>`
        SELECT refresh_tokens.id,
               refresh_tokens.session_id,
               refresh_tokens.family_id,
               refresh_tokens.expires_at,
               refresh_tokens.used_at,
               refresh_tokens.revoked_at,
               sessions.revoked_at AS session_revoked_at,
               sessions.expires_at AS session_expires_at,
               users.is_active
        FROM refresh_tokens
        JOIN sessions ON sessions.id = refresh_tokens.session_id
        JOIN users ON users.id = sessions.user_id
        WHERE refresh_tokens.token_hash = ${currentTokenHash}
        FOR UPDATE OF refresh_tokens
      `;

      if (
        !current ||
        current.session_revoked_at ||
        current.session_expires_at <= new Date() ||
        !current.is_active ||
        current.expires_at <= new Date()
      ) {
        throw new InvalidRefreshTokenError();
      }

      if (current.used_at || current.revoked_at) {
        await transaction`
          UPDATE refresh_tokens
          SET revoked_at = COALESCE(revoked_at, now())
          WHERE family_id = ${current.family_id}::uuid
        `;
        await transaction`
          UPDATE sessions
          SET revoked_at = COALESCE(revoked_at, now())
          WHERE id = ${current.session_id}::uuid
        `;
        return { reused: true };
      }

      const [next] = await transaction<RefreshTokenRecord[]>`
        INSERT INTO refresh_tokens (
          session_id,
          family_id,
          token_hash,
          expires_at
        )
        VALUES (
          ${current.session_id}::uuid,
          ${current.family_id}::uuid,
          ${nextTokenHash},
          ${nextExpiresAt}
        )
        RETURNING id, session_id, family_id, expires_at
      `;

      if (!next) {
        throw new Error("Rotated refresh token insert did not return a row");
      }

      await transaction`
        UPDATE refresh_tokens
        SET
          used_at = now(),
          replaced_by_token_id = ${next.id}::uuid
        WHERE id = ${current.id}::uuid
      `;

      return { reused: false, record: this.mapRecord(next) };
    });

    if (reuseResult.reused) {
      throw new RefreshTokenReuseError();
    }

    if (!reuseResult.record) {
      throw new InvalidRefreshTokenError();
    }

    return reuseResult.record;
  }

  async revokeSession(sessionId: string): Promise<boolean> {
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

  private mapRecord(record: RefreshTokenRecord): RefreshTokenStoreRecord {
    return {
      id: record.id,
      sessionId: record.session_id,
      familyId: record.family_id,
      expiresAt: record.expires_at,
    };
  }
}
