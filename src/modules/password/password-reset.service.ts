import { createHash, randomBytes } from "node:crypto";
import type { PasswordService } from "./password.service";

export interface PasswordResetStore {
  issue(userId: string, tokenHash: string, expiresAt: Date): Promise<void>;
  findUserIdByEmail(email: string): Promise<string | null>;
  changePassword(
    userId: string,
    passwordHash: string,
  ): Promise<boolean>;
  resetPassword(
    tokenHash: string,
    passwordHash: string,
  ): Promise<string | null>;
}

export type PasswordResetResult = {
  success: boolean;
};

export class InvalidPasswordResetTokenError extends Error {
  constructor() {
    super("Invalid or expired password reset token");
    this.name = "InvalidPasswordResetTokenError";
  }
}

export class PasswordResetService {
  constructor(
    private readonly store: PasswordResetStore,
    private readonly passwords: PasswordService,
  ) {}

  async forgotPassword(
    email: string,
    ttlSeconds = 900,
  ): Promise<string | null> {
    if (!Number.isSafeInteger(ttlSeconds) || ttlSeconds <= 0) {
      throw new Error("Password reset TTL must be a positive integer");
    }
    const normalizedEmail = email.trim().toLowerCase();
    const userId = await this.store.findUserIdByEmail(normalizedEmail);

    if (!userId) {
      return null;
    }

    const token = randomBytes(32).toString("base64url");
    const expiresAt = new Date(Date.now() + ttlSeconds * 1_000);
    await this.store.issue(userId, this.hashToken(token), expiresAt);
    return token;
  }

  async resetPassword(
    token: string,
    newPassword: string,
  ): Promise<PasswordResetResult> {
    this.validatePassword(newPassword);
    const passwordHash = await this.passwords.hash(newPassword);
    const userId = await this.store.resetPassword(
      this.hashToken(token),
      passwordHash,
    );

    if (!userId) {
      throw new InvalidPasswordResetTokenError();
    }

    return { success: true };
  }

  async changePassword(
    userId: string,
    currentPasswordHash: string,
    currentPassword: string,
    newPassword: string,
  ): Promise<boolean> {
    this.validatePassword(newPassword);
    if (!(await this.passwords.verify(currentPassword, currentPasswordHash))) {
      return false;
    }
    if (currentPassword === newPassword) {
      return false;
    }

    const passwordHash = await this.passwords.hash(newPassword);
    return this.store.changePassword(userId, passwordHash);
  }

  hashToken(token: string): string {
    return createHash("sha256").update(token, "utf8").digest("hex");
  }

  validatePassword(password: string): void {
    if (password.length < 12 || password.length > 1024) {
      throw new Error("Password must be between 12 and 1024 characters");
    }
  }
}
