import { describe, expect, test } from "bun:test";
import { getJwtConfiguration } from "../../src/config/jwt";
import {
  AccessTokenService,
  type AccessTokenInput,
} from "../../src/security/jwt/access-token.service";

const configuration = getJwtConfiguration({
  JWT_SECRET: "test-secret-with-more-than-thirty-two-bytes",
  JWT_ISSUER: "test-issuer",
  JWT_AUDIENCE: "test-audience",
  ACCESS_TOKEN_TTL: "15m",
});

const identity: AccessTokenInput = {
  userId: "user-123",
  sessionId: "session-456",
};

describe("AccessTokenService", () => {
  test("issues and verifies a signed token with user and session claims", async () => {
    const service = new AccessTokenService(configuration, () => 1_800_000_000);
    const issued = await service.issue(identity);

    expect(await service.verify(issued.token)).toEqual({
      userId: identity.userId,
      sessionId: identity.sessionId,
      tokenId: issued.tokenId,
      issuedAt: 1_800_000_000,
      expiresAt: 1_800_000_900,
    });
    expect(issued.expiresAt).toEqual(new Date(1_800_000_900_000));
  });

  test("rejects altered tokens", async () => {
    const service = new AccessTokenService(configuration);
    const issued = await service.issue(identity);
    const [header, payload, signature] = issued.token.split(".");
    const alteredSignature = `${signature?.[0] === "a" ? "b" : "a"}${signature?.slice(1)}`;
    const alteredToken = `${header}.${payload}.${alteredSignature}`;

    await expect(service.verify(alteredToken)).rejects.toThrow();
  });

  test("rejects tokens after their configured expiry", async () => {
    let now = 1_800_000_000;
    const service = new AccessTokenService(
      { ...configuration, accessTokenTtlSeconds: 1 },
      () => now,
    );
    const issued = await service.issue(identity);

    now += 2;
    await expect(service.verify(issued.token)).rejects.toThrow();
  });

  test("requires a sufficiently strong configured secret", () => {
    expect(() =>
      getJwtConfiguration({
        JWT_SECRET: "too-short",
      }),
    ).toThrow("JWT_SECRET must contain at least 32 bytes");
  });
});
