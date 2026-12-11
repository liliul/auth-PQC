import { createHash, randomBytes } from "node:crypto";

export type RefreshTokenRecord = {
  id: string;
  sessionId: string;
  familyId: string;
  expiresAt: Date;
};

export interface RefreshTokenStore {
  create(
    sessionId: string,
    familyId: string,
    tokenHash: string,
    expiresAt: Date,
  ): Promise<RefreshTokenRecord>;
  rotate(
    currentTokenHash: string,
    nextTokenHash: string,
    nextExpiresAt: Date,
  ): Promise<RefreshTokenRecord>;
  revokeSession(sessionId: string): Promise<boolean>;
}

export type IssuedRefreshToken = {
  token: string;
  tokenId: string;
  sessionId: string;
  familyId: string;
  expiresAt: Date;
};

export class InvalidRefreshTokenError extends Error {
  constructor() {
    super("Invalid refresh token");
    this.name = "InvalidRefreshTokenError";
  }
}

export class RefreshTokenReuseError extends InvalidRefreshTokenError {
  constructor() {
    super();
    this.name = "RefreshTokenReuseError";
  }
}

export class RefreshTokenService {
  constructor(private readonly store: RefreshTokenStore) {}

  hash(token: string): string {
    return createHash("sha256").update(token, "utf8").digest("hex");
  }

  async issue(
    sessionId: string,
    ttlSeconds: number,
    familyId: string = crypto.randomUUID(),
  ): Promise<IssuedRefreshToken> {
    if (!sessionId) {
      throw new Error("Refresh tokens require a session identifier");
    }
    if (!Number.isSafeInteger(ttlSeconds) || ttlSeconds <= 0) {
      throw new Error("Refresh token TTL must be a positive integer");
    }

    const token = this.generateToken();
    const expiresAt = new Date(Date.now() + ttlSeconds * 1_000);
    const record = await this.store.create(
      sessionId,
      familyId,
      this.hash(token),
      expiresAt,
    );

    return {
      token,
      tokenId: record.id,
      sessionId: record.sessionId,
      familyId: record.familyId,
      expiresAt: record.expiresAt,
    };
  }

  async rotate(
    currentToken: string,
    ttlSeconds: number,
  ): Promise<IssuedRefreshToken> {
    if (!Number.isSafeInteger(ttlSeconds) || ttlSeconds <= 0) {
      throw new Error("Refresh token TTL must be a positive integer");
    }

    const nextToken = this.generateToken();
    const nextExpiresAt = new Date(Date.now() + ttlSeconds * 1_000);
    const record = await this.store.rotate(
      this.hash(currentToken),
      this.hash(nextToken),
      nextExpiresAt,
    );

    return {
      token: nextToken,
      tokenId: record.id,
      sessionId: record.sessionId,
      familyId: record.familyId,
      expiresAt: record.expiresAt,
    };
  }

  revokeSession(sessionId: string): Promise<boolean> {
    return this.store.revokeSession(sessionId);
  }

  private generateToken(): string {
    return randomBytes(32).toString("base64url");
  }
}
