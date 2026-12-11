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
};

export class SessionAuthenticationService {
  constructor(
    private readonly credentials: CredentialAuthenticator,
    private readonly sessions: SessionStore,
    private readonly accessTokens: AccessTokenIssuer,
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

    await this.sessions.create(sessionId, user.userId, token.expiresAt);

    return {
      accessToken: token.token,
      tokenType: "Bearer",
      expiresAt: token.expiresAt,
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
