import { describe, expect, test } from "bun:test";

function validateBootstrap(
  email: string | null,
  password: string | null,
) {
  if (!email || !password) {
    throw new Error(
      "BOOTSTRAP_SUPER_ADMIN_EMAIL and BOOTSTRAP_SUPER_ADMIN_PASSWORD must be configured",
    );
  }
  if (password.length < 12 || password.length > 1024) {
    throw new Error(
      "BOOTSTRAP_SUPER_ADMIN_PASSWORD must be between 12 and 1024 characters",
    );
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
    throw new Error("BOOTSTRAP_SUPER_ADMIN_EMAIL must be a valid email");
  }
  return {
    email: email.trim().toLowerCase(),
    password,
  };
}

describe("Super admin bootstrap validation", () => {
  test("requires both bootstrap credentials", () => {
    expect(() => validateBootstrap(null, null)).toThrow(
      "must be configured",
    );
  });

  test("rejects weak passwords", () => {
    expect(() =>
      validateBootstrap("admin@example.com", "short"),
    ).toThrow("between 12 and 1024");
  });

  test("normalizes a valid bootstrap email", () => {
    expect(
      validateBootstrap(
        "  Admin@Example.com ",
        "a-strong-bootstrap-password",
      ),
    ).toEqual({
      email: "admin@example.com",
      password: "a-strong-bootstrap-password",
    });
  });
});
