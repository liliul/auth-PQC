import { describe, expect, test } from "bun:test";
import {
  UsersService,
  type UserWriter,
} from "../../src/modules/users/users.service";

describe("UsersService", () => {
  test("normalizes email and stores only the password hash", async () => {
    const saved: Array<{ email: string; passwordHash: string }> = [];
    const repository: UserWriter = {
      async create(email, passwordHash) {
        saved.push({ email, passwordHash });
        return {
          id: "user-id",
          email,
          isActive: true,
          createdAt: new Date("2026-01-01T00:00:00.000Z"),
        };
      },
    };
    const service = new UsersService(repository, {
      async hash(password) {
        return `argon2id:${password}`;
      },
    });

    const user = await service.create("  Admin@Example.com ", "a password");

    expect(saved).toEqual([
      { email: "admin@example.com", passwordHash: "argon2id:a password" },
    ]);
    expect(user).toEqual({
      id: "user-id",
      email: "admin@example.com",
      isActive: true,
      createdAt: new Date("2026-01-01T00:00:00.000Z"),
    });
  });

  test("rejects malformed email before hashing or saving", async () => {
    let hashCalled = false;
    let saveCalled = false;
    const service = new UsersService(
      {
        async create() {
          saveCalled = true;
          throw new Error("should not be called");
        },
      },
      {
        async hash() {
          hashCalled = true;
          throw new Error("should not be called");
        },
      },
    );

    await expect(service.create("invalid-email", "a password")).rejects.toThrow(
      "A valid email address is required",
    );
    expect(hashCalled).toBe(false);
    expect(saveCalled).toBe(false);
  });
});
