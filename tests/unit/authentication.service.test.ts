import { describe, expect, test } from "bun:test";
import {
  AuthenticationService,
  InvalidCredentialsError,
  type CredentialLookup,
  type PasswordVerifier,
} from "../../src/modules/auth/authentication.service";
import type { UserCredential } from "../../src/modules/users/users.repository";

const activeUser: UserCredential = {
  id: "user-id",
  email: "admin@example.com",
  passwordHash: "user-hash",
  isActive: true,
  mfaEnabled: false,
  lockedUntil: null,
};

function createPasswordVerifier(
  matches: boolean,
  verifiedHashes: string[],
): PasswordVerifier {
  return {
    async hash() {
      return "dummy-hash";
    },
    async verify(_password, passwordHash) {
      verifiedHashes.push(passwordHash);
      return matches;
    },
  };
}

describe("AuthenticationService", () => {
  test("normalizes email and returns whether MFA is required", async () => {
    let lookedUpEmail = "";
    const users: CredentialLookup = {
      async findCredentialByEmail(email) {
        lookedUpEmail = email;
        return { ...activeUser, mfaEnabled: true };
      },
    };
    const service = await AuthenticationService.create(
      users,
      createPasswordVerifier(true, []),
    );

    const result = await service.verifyCredentials(
      " Admin@Example.com ",
      "password",
    );

    expect(lookedUpEmail).toBe("admin@example.com");
    expect(result).toEqual({
      userId: "user-id",
      email: "admin@example.com",
      mfaRequired: true,
    });
  });

  test("verifies against a dummy hash and returns the same error for unknown users", async () => {
    const verifiedHashes: string[] = [];
    const users: CredentialLookup = {
      async findCredentialByEmail() {
        return null;
      },
    };
    const service = await AuthenticationService.create(
      users,
      createPasswordVerifier(false, verifiedHashes),
    );

    await expect(
      service.verifyCredentials("missing@example.com", "password"),
    ).rejects.toBeInstanceOf(InvalidCredentialsError);
    expect(verifiedHashes).toEqual(["dummy-hash"]);
  });

  test("rejects a wrong password with the generic credential error", async () => {
    const service = await AuthenticationService.create(
      {
        async findCredentialByEmail() {
          return activeUser;
        },
      },
      createPasswordVerifier(false, []),
    );

    await expect(
      service.verifyCredentials("admin@example.com", "wrong password"),
    ).rejects.toThrow("Invalid email or password");
  });

  test("rejects inactive and locked users even when their password matches", async () => {
    const users: CredentialLookup = {
      async findCredentialByEmail(email) {
        return email.startsWith("inactive")
          ? { ...activeUser, isActive: false }
          : { ...activeUser, lockedUntil: new Date(Date.now() + 60_000) };
      },
    };
    const service = await AuthenticationService.create(
      users,
      createPasswordVerifier(true, []),
    );

    await expect(
      service.verifyCredentials("inactive@example.com", "password"),
    ).rejects.toThrow("Invalid email or password");
    await expect(
      service.verifyCredentials("locked@example.com", "password"),
    ).rejects.toThrow("Invalid email or password");
  });
});
