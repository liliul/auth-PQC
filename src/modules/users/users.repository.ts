import type { Sql } from "postgres";

export type UserCredential = {
  id: string;
  email: string;
  passwordHash: string;
  isActive: boolean;
  mfaEnabled: boolean;
  lockedUntil: Date | null;
};

export type CreatedUser = {
  id: string;
  email: string;
  isActive: boolean;
  createdAt: Date;
};

export type AdminUser = {
  id: string;
  email: string;
  isActive: boolean;
  mfaEnabled: boolean;
  createdAt: Date;
};

type UserCredentialRow = {
  id: string;
  email: string;
  password_hash: string;
  is_active: boolean;
  mfa_enabled: boolean;
  locked_until: Date | null;
};

type CreatedUserRow = {
  id: string;
  email: string;
  is_active: boolean;
  created_at: Date;
};

export class UsersRepository {
  constructor(private readonly database: Sql) {}

  async findCredentialByEmail(email: string): Promise<UserCredential | null> {
    const [user] = await this.database<UserCredentialRow[]>`
      SELECT id, email, password_hash, is_active, mfa_enabled, locked_until
      FROM users
      WHERE lower(email) = ${email}
      LIMIT 1
    `;

    if (!user) {
      return null;
    }

    return {
      id: user.id,
      email: user.email,
      passwordHash: user.password_hash,
      isActive: user.is_active,
      mfaEnabled: user.mfa_enabled,
      lockedUntil: user.locked_until,
    };
  }

  async findEmailById(userId: string): Promise<string | null> {
    const [user] = await this.database<{ email: string }[]>`
      SELECT email
      FROM users
      WHERE id = ${userId}::uuid
      LIMIT 1
    `;
    return user?.email ?? null;
  }

  async list(limit = 100, offset = 0): Promise<AdminUser[]> {
    const rows = await this.database<
      {
        id: string;
        email: string;
        is_active: boolean;
        mfa_enabled: boolean;
        created_at: Date;
      }[]
    >`
      SELECT id, email, is_active, mfa_enabled, created_at
      FROM users
      ORDER BY created_at DESC, id DESC
      LIMIT ${limit}
      OFFSET ${offset}
    `;
    return rows.map((row) => ({
      id: row.id,
      email: row.email,
      isActive: row.is_active,
      mfaEnabled: row.mfa_enabled,
      createdAt: row.created_at,
    }));
  }

  async setActive(userId: string, isActive: boolean): Promise<boolean> {
    const users = await this.database`
      UPDATE users
      SET is_active = ${isActive}, updated_at = now()
      WHERE id = ${userId}::uuid
      RETURNING id
    `;
    return users.length === 1;
  }

  async create(
    email: string,
    passwordHash: string,
  ): Promise<CreatedUser> {
    const [user] = await this.database<CreatedUserRow[]>`
      INSERT INTO users (email, password_hash)
      VALUES (${email}, ${passwordHash})
      RETURNING id, email, is_active, created_at
    `;

    if (!user) {
      throw new Error("User insert did not return a row");
    }

    return {
      id: user.id,
      email: user.email,
      isActive: user.is_active,
      createdAt: user.created_at,
    };
  }

  async recordFailedLogin(
    userId: string,
    maximumAttempts: number,
    lockoutSeconds: number,
  ): Promise<void> {
    await this.database`
      UPDATE users
      SET
        failed_login_attempts = failed_login_attempts + 1,
        locked_until = CASE
          WHEN failed_login_attempts + 1 >= ${maximumAttempts}
            THEN now() + (${lockoutSeconds} * interval '1 second')
          ELSE locked_until
        END
      WHERE id = ${userId}::uuid
        AND is_active = true
        AND (locked_until IS NULL OR locked_until <= now())
    `;
  }

  async resetFailedLogins(userId: string): Promise<boolean> {
    const updatedUsers = await this.database`
      UPDATE users
      SET failed_login_attempts = 0, locked_until = NULL
      WHERE id = ${userId}::uuid
        AND is_active = true
        AND (locked_until IS NULL OR locked_until <= now())
      RETURNING id
    `;

    return updatedUsers.length === 1;
  }
}
