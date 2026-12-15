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
  revokeAllForUser?(userId: string): Promise<number>;
}

export interface MfaAuthenticator {
  verifyTotp(userId: string, code: string): Promise<boolean>;
  verifyRecoveryCode(userId: string, code: string): Promise<boolean>;
}

export interface CredentialAuthenticator {
  verifyCredentials(email: string, password: string): Promise<CredentialVerification>;
}

export interface AccessTokenIssuer {
  issue(input: AccessTokenInput): Promise<AccessTokenResult>;
  verify(token: string): Promise<VerifiedAccessToken>;
}

export class MfaRequiredError extends Error {
  constructor(public readonly challengeId?: string) {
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
  actorUserId?: string;
  sessionId?: string;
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
  actorUserId?: string;
  sessionId?: string;
};

export class SessionAuthenticationService {
  constructor(
    private readonly credentials: CredentialAuthenticator,
    private readonly sessions: SessionStore,
    private readonly accessTokens: AccessTokenIssuer,
    private readonly refreshTokens?: RefreshTokenIssuer,
    private readonly refreshTokenTtlSeconds = 604_800,
    private readonly mfa?: MfaAuthenticator,
  ) {}

  private readonly mfaChallenges = new Map<
    string,
    { userId: string; expiresAt: number }
  >();

  async login(email: string, password: string): Promise<LoginSessionResult> {
    const user = await this.credentials.verifyCredentials(email, password);
    if (user.mfaRequired) {
      if (!this.mfa) {
        throw new MfaRequiredError();
      }
      const challengeId = crypto.randomUUID();
      this.mfaChallenges.set(challengeId, {
        userId: user.userId,
        expiresAt: Date.now() + 5 * 60 * 1_000,
      });
      throw new MfaRequiredError(challengeId);
    }

    return this.createAuthenticatedSession(user.userId);
  }

  async verifyMfa(
    challengeId: string,
    code: string,
    useRecoveryCode = false,
  ): Promise<LoginSessionResult> {
    const challenge = this.mfaChallenges.get(challengeId);
    if (!challenge || challenge.expiresAt <= Date.now()) {
      this.mfaChallenges.delete(challengeId);
      throw new InvalidSessionError();
    }
    if (!this.mfa) {
      throw new InvalidSessionError();
    }

    const verified = useRecoveryCode
      ? await this.mfa.verifyRecoveryCode(challenge.userId, code)
      : await this.mfa.verifyTotp(challenge.userId, code);
    if (!verified) {
      throw new InvalidSessionError();
    }

    this.mfaChallenges.delete(challengeId);
    return this.createAuthenticatedSession(challenge.userId);
  }

  private async createAuthenticatedSession(
    userId: string,
  ): Promise<LoginSessionResult> {
    const sessionId = crypto.randomUUID();
    const token = await this.accessTokens.issue({
      userId,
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
      userId,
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
        await this.sessions.revoke(sessionId, userId);
        throw error;
      }
    }

    return {
      accessToken: token.token,
      tokenType: "Bearer",
      expiresAt: token.expiresAt,
      refreshToken,
      refreshTokenExpiresAt,
      actorUserId: userId,
      sessionId,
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
      actorUserId: userId,
      sessionId: rotated.sessionId,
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

  revokeAllSessions(userId: string): Promise<number> {
    if (!this.sessions.revokeAllForUser) {
      return Promise.resolve(0);
    }
    return this.sessions.revokeAllForUser(userId);
  }
}
