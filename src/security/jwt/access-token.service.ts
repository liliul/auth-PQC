import { jwtVerify, SignJWT } from "jose";
import type { JwtConfiguration } from "../../config/jwt";

export type AccessTokenInput = {
  userId: string;
  sessionId: string;
};

export type AccessTokenResult = {
  token: string;
  tokenId: string;
  expiresAt: Date;
};

export type VerifiedAccessToken = {
  userId: string;
  sessionId: string;
  tokenId: string;
  issuedAt: number;
  expiresAt: number;
};

export class InvalidAccessTokenError extends Error {
  constructor() {
    super("Invalid access token");
    this.name = "InvalidAccessTokenError";
  }
}

export class AccessTokenService {
  private readonly key: Uint8Array;

  constructor(
    private readonly configuration: JwtConfiguration,
    private readonly nowSeconds: () => number = () =>
      Math.floor(Date.now() / 1_000),
  ) {
    this.key = new TextEncoder().encode(configuration.secret);
    if (this.key.byteLength < 32) {
      throw new Error("JWT signing key must contain at least 32 bytes");
    }

    if (
      !configuration.issuer ||
      !configuration.audience ||
      !Number.isSafeInteger(configuration.accessTokenTtlSeconds) ||
      configuration.accessTokenTtlSeconds <= 0
    ) {
      throw new Error("Invalid access token configuration");
    }
  }

  async issue(input: AccessTokenInput): Promise<AccessTokenResult> {
    if (!input.userId || !input.sessionId) {
      throw new Error("Access tokens require a user and session identifier");
    }

    const issuedAt = this.nowSeconds();
    const expiresAt = issuedAt + this.configuration.accessTokenTtlSeconds;
    const tokenId = crypto.randomUUID();

    const token = await new SignJWT({ sid: input.sessionId })
      .setProtectedHeader({ alg: "HS256", typ: "JWT" })
      .setIssuer(this.configuration.issuer)
      .setAudience(this.configuration.audience)
      .setSubject(input.userId)
      .setJti(tokenId)
      .setIssuedAt(issuedAt)
      .setExpirationTime(expiresAt)
      .sign(this.key);

    return {
      token,
      tokenId,
      expiresAt: new Date(expiresAt * 1_000),
    };
  }

  async verify(token: string): Promise<VerifiedAccessToken> {
    const { payload } = await jwtVerify(token, this.key, {
      algorithms: ["HS256"],
      issuer: this.configuration.issuer,
      audience: this.configuration.audience,
      currentDate: new Date(this.nowSeconds() * 1_000),
      requiredClaims: ["sub", "sid", "jti", "iat", "exp"],
    });

    if (
      typeof payload.sub !== "string" ||
      typeof payload.sid !== "string" ||
      typeof payload.jti !== "string" ||
      typeof payload.iat !== "number" ||
      typeof payload.exp !== "number"
    ) {
      throw new InvalidAccessTokenError();
    }

    return {
      userId: payload.sub,
      sessionId: payload.sid,
      tokenId: payload.jti,
      issuedAt: payload.iat,
      expiresAt: payload.exp,
    };
  }
}
