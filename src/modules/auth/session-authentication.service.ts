import type {
  AuthenticationService,
  CredentialVerification,
} from "./authentication.service";
import type {
  AccessTokenInput,
  AccessTokenResult,
  AccessTokenService,
  VerifiedAccessToken,
} from "../../security/jwt/access-token.service";

export interface SessionStore {
  create(sessionId: string, userId: string, expiresAt: Date): Promise<void>;
  isActive(sessionId: string, userId: string): Promise<boolean>;
  findUserId?(sessionId: string): Promise<string | null>;
  revoke(sessionId: string, userId: string): Promise<boolean>;
}

export interface CredentialAuthenticator {
  verifyCredentials(email: string, password: string): Promise<CredentialVerification>;
}

export interface AccessTokenIssuer {
  issue(input: AccessTokenInput): Promise<AccessTokenResult>;
  verify(token: string): Promise<VerifiedAccessToken>;
}

export class MfaRequiredError extends Error {
  constructor() {
    super("A second authentication factor is required");
    this.name = "MfaRequiredError";
  }
}

export class InvalidSessionError extends Error {
  constructor() {
    super("Session is invalid or inactive");
    this.name = "InvalidSessionError";
  }
}

export type LoginSessionResult = {
  accessToken: string;
  tokenType: "Bearer";
  expiresAt: Date;
  refreshToken?: string;
  refreshTokenExpiresAt?: Date;
};

export interface RefreshTokenIssuer {
  issue(sessionId: string, ttlSeconds: number): Promise<{
    token: string;
    sessionId: string;
    expiresAt: Date;
  }>;
  rotate(currentToken: string, ttlSeconds: number): Promise<{
    token: string;
    sessionId: string;
    expiresAt: Date;
  }>;
  revokeSession(sessionId: string): Promise<boolean>;
}

export type RefreshSessionResult = {
  accessToken: string;
  tokenType: "Bearer";
  expiresAt: Date;
  refreshToken: string;
  refreshTokenExpiresAt: Date;
};

export class SessionAuthenticationService {
  constructor(
    private readonly credentials: CredentialAuthenticator,
    private readonly sessions: SessionStore,
    private readonly accessTokens: AccessTokenIssuer,
    private readonly refreshTokens?: RefreshTokenIssuer,
    private readonly refreshTokenTtlSeconds = 604_800,
  ) {}

  async login(email: string, password: string): Promise<LoginSessionResult> {
    const user = await this.credentials.verifyCredentials(email, password);
    if (user.mfaRequired) {
      throw new MfaRequiredError();
    }

    const sessionId = crypto.randomUUID();
    const token = await this.accessTokens.issue({
      userId: user.userId,
      sessionId,
    });

    let refreshTokenExpiresAt: Date | undefined;
    if (this.refreshTokens) {
      refreshTokenExpiresAt = new Date(
        Date.now() + this.refreshTokenTtlSeconds * 1_000,
      );
    }

    await this.sessions.create(
      sessionId,
      user.userId,
      refreshTokenExpiresAt ?? token.expiresAt,
    );

    let refreshToken: string | undefined;
    if (this.refreshTokens && refreshTokenExpiresAt) {
      try {
        const issued = await this.refreshTokens.issue(
          sessionId,
          this.refreshTokenTtlSeconds,
        );
        refreshToken = issued.token;
        refreshTokenExpiresAt = issued.expiresAt;
      } catch (error) {
        await this.sessions.revoke(sessionId, user.userId);
        throw error;
      }
    }

    return {
      accessToken: token.token,
      tokenType: "Bearer",
      expiresAt: token.expiresAt,
      refreshToken,
      refreshTokenExpiresAt,
    };
  }

  async refresh(refreshToken: string): Promise<RefreshSessionResult> {
    if (!this.refreshTokens) {
      throw new InvalidSessionError();
    }

    const rotated = await this.refreshTokens.rotate(
      refreshToken,
      this.refreshTokenTtlSeconds,
    );
    const userId = await this.sessions.findUserId?.(rotated.sessionId);
    if (!userId) {
      throw new InvalidSessionError();
    }

    const accessToken = await this.accessTokens.issue({
      userId,
      sessionId: rotated.sessionId,
    });

    return {
      accessToken: accessToken.token,
      tokenType: "Bearer",
      expiresAt: accessToken.expiresAt,
      refreshToken: rotated.token,
      refreshTokenExpiresAt: rotated.expiresAt,
    };
  }

  async authenticateAccessToken(token: string): Promise<VerifiedAccessToken> {
    const verifiedToken = await this.accessTokens.verify(token);
    const active = await this.sessions.isActive(
      verifiedToken.sessionId,
      verifiedToken.userId,
    );

    if (!active) {
      throw new InvalidSessionError();
    }

    return verifiedToken;
  }

  revokeCurrentSession(
    sessionId: string,
    userId: string,
  ): Promise<boolean> {
    return this.sessions.revoke(sessionId, userId);
  }
}
