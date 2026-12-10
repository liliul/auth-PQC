import { describe, expect, test } from "bun:test";
import { PasswordService } from "../../src/modules/password/password.service";

describe("PasswordService", () => {
  const passwords = new PasswordService();

  test("hashes and verifies passwords with Argon2id", async () => {
    const hash = await passwords.hash("correct horse battery staple");

    expect(hash.startsWith("$argon2id$")).toBe(true);
    expect(await passwords.verify("correct horse battery staple", hash)).toBe(
      true,
    );
    expect(await passwords.verify("incorrect password", hash)).toBe(false);
  });

  test("does not hash an empty password", async () => {
    await expect(passwords.hash("")).rejects.toThrow(
      "Password must not be empty",
    );
  });
});
