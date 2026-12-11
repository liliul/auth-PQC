import { describe, expect, test } from "bun:test";
import {
  RefreshTokenReuseError,
  RefreshTokenService,
  type RefreshTokenStore,
} from "../../src/modules/tokens/refresh-token.service";

describe("RefreshTokenService", () => {
  test("issues a refresh token without storing its plaintext", async () => {
    let storedHash = "";
    const store: RefreshTokenStore = {
      async create(_sessionId, familyId, tokenHash, expiresAt) {
        storedHash = tokenHash;
        return {
          id: "initial-token-id",
          sessionId: "session-id",
          familyId,
          expiresAt,
        };
      },
      async rotate() {
        throw new Error("not used");
      },
      async revokeSession() {
        return true;
      },
    };
    const service = new RefreshTokenService(store);

    const issued = await service.issue("session-id", 604_800);

    expect(issued.token).not.toContain(storedHash);
    expect(issued.token.length).toBeGreaterThanOrEqual(43);
    expect(storedHash).toHaveLength(64);
    expect(issued.familyId).toBeTruthy();
  });

  test("rotates a token and sends only hashes to the store", async () => {
    let receivedHash = "";
    let nextHash = "";
    const store: RefreshTokenStore = {
      async create() {
        throw new Error("not used");
      },
      async rotate(currentHash, nextTokenHash, expiresAt) {
        receivedHash = currentHash;
        nextHash = nextTokenHash;
        return {
          id: "next-token-id",
          sessionId: "session-id",
          familyId: "family-id",
          expiresAt,
        };
      },
      async revokeSession() {
        return true;
      },
    };
    const service = new RefreshTokenService(store);

    const rotated = await service.rotate("current-refresh-token", 604_800);

    expect(receivedHash).toHaveLength(64);
    expect(nextHash).toHaveLength(64);
    expect(receivedHash).not.toBe(nextHash);
    expect(rotated.tokenId).toBe("next-token-id");
  });

  test("preserves reuse errors returned by the repository", async () => {
    const store: RefreshTokenStore = {
      async create() {
        throw new Error("not used");
      },
      async rotate() {
        throw new RefreshTokenReuseError();
      },
      async revokeSession() {
        return true;
      },
    };
    const service = new RefreshTokenService(store);

    await expect(
      service.rotate("reused-token", 604_800),
    ).rejects.toBeInstanceOf(RefreshTokenReuseError);
  });
});
