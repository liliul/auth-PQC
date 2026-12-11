import { describe, expect, test } from "bun:test";
import {
  InvalidSessionError,
  MfaRequiredError,
  SessionAuthenticationService,
  type AccessTokenIssuer,
  type CredentialAuthenticator,
  type SessionStore,
} from "../../src/modules/auth/session-authentication.service";
import type {
  AccessTokenInput,
  AccessTokenResult,
  VerifiedAccessToken,
} from "../../src/security/jwt/access-token.service";

const accessTokenResult: AccessTokenResult = {
  token: "signed-access-token",
  tokenId: "token-id",
  expiresAt: new Date("2026-12-10T20:00:00.000Z"),
};

const verifiedToken: VerifiedAccessToken = {
  userId: "user-id",
  sessionId: "session-id",
  tokenId: "token-id",
  issuedAt: 1_800_000_000,
  expiresAt: 1_800_000_900,
};

describe("SessionAuthenticationService", () => {
  test("creates a session that matches the issued access token", async () => {
    const createdSessions: Array<[string, string, Date]> = [];
    let issuedInput: AccessTokenInput | undefined;
    const credentials: CredentialAuthenticator = {
      async verifyCredentials() {
        return {
          userId: "user-id",
          email: "admin@example.com",
          mfaRequired: false,
        };
      },
    };
    const sessions: SessionStore = {
      async create(sessionId, userId, expiresAt) {
        createdSessions.push([sessionId, userId, expiresAt]);
      },
      async isActive() {
        return true;
      },
      async revoke() {
        return true;
      },
    };
    const accessTokens: AccessTokenIssuer = {
      async issue(input) {
        issuedInput = input;
        return accessTokenResult;
      },
      async verify() {
        return verifiedToken;
      },
    };
    const service = new SessionAuthenticationService(
      credentials,
      sessions,
      accessTokens,
    );

    const result = await service.login("admin@example.com", "password");
    const createdSession = createdSessions[0];
    if (!issuedInput || !createdSession) {
      throw new Error("Expected session and token to be created");
    }

    expect(issuedInput.userId).toBe("user-id");
    expect(issuedInput.sessionId).toBe(createdSession[0]);
    expect(createdSessions).toEqual([
      [issuedInput.sessionId, "user-id", accessTokenResult.expiresAt],
    ]);
    expect(result).toEqual({
      accessToken: "signed-access-token",
      tokenType: "Bearer",
      expiresAt: accessTokenResult.expiresAt,
      actorUserId: "user-id",
      sessionId: createdSession[0],
    });
  });

  test("does not issue a session or token when MFA is required", async () => {
    let tokenIssued = false;
    let sessionCreated = false;
    const service = new SessionAuthenticationService(
      {
        async verifyCredentials() {
          return {
            userId: "user-id",
            email: "admin@example.com",
            mfaRequired: true,
          };
        },
      },
      {
        async create() {
          sessionCreated = true;
        },
        async isActive() {
          return true;
        },
        async revoke() {
          return true;
        },
      },
      {
        async issue() {
          tokenIssued = true;
          return accessTokenResult;
        },
        async verify() {
          return verifiedToken;
        },
      },
    );

    await expect(service.login("admin@example.com", "password")).rejects.toBeInstanceOf(
      MfaRequiredError,
    );
    expect(tokenIssued).toBe(false);
    expect(sessionCreated).toBe(false);
  });

  test("requires an active database session when validating a token", async () => {
    const service = new SessionAuthenticationService(
      {
        async verifyCredentials() {
          throw new Error("not used");
        },
      },
      {
        async create() {},
        async isActive(sessionId, userId) {
          return sessionId === "session-id" && userId === "user-id";
        },
        async revoke() {
          return true;
        },
      },
      {
        async issue() {
          return accessTokenResult;
        },
        async verify() {
          return verifiedToken;
        },
      },
    );

    expect(await service.authenticateAccessToken("token")).toEqual(verifiedToken);

    const inactiveService = new SessionAuthenticationService(
      {
        async verifyCredentials() {
          throw new Error("not used");
        },
      },
      {
        async create() {},
        async isActive() {
          return false;
        },
        async revoke() {
          return true;
        },
      },
      {
        async issue() {
          return accessTokenResult;
        },
        async verify() {
          return verifiedToken;
        },
      },
    );

    await expect(
      inactiveService.authenticateAccessToken("token"),
    ).rejects.toBeInstanceOf(InvalidSessionError);
  });
});
