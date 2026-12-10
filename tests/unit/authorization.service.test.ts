import { describe, expect, test } from "bun:test";
import {
  AuthorizationDeniedError,
  AuthorizationService,
} from "../../src/modules/authorization/authorization.service";

describe("AuthorizationService", () => {
  test("allows a user with the requested permission", async () => {
    const service = new AuthorizationService({
      userHasPermission: async () => true,
    });

    await expect(
      service.requirePermission("user-id", "users:read"),
    ).resolves.toBeUndefined();
  });

  test("denies a user without the requested permission", async () => {
    const service = new AuthorizationService({
      userHasPermission: async () => false,
    });

    await expect(
      service.requirePermission("user-id", "users:read"),
    ).rejects.toBeInstanceOf(AuthorizationDeniedError);
  });
});
