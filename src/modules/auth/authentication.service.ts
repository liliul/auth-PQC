import type { UserCredential } from "../users/users.repository";

export interface CredentialLookup {
  findCredentialByEmail(email: string): Promise<UserCredential | null>;
  recordFailedLogin(
    userId: string,
    maximumAttempts: number,
    lockoutSeconds: number,
  ): Promise<void>;
  resetFailedLogins(userId: string): Promise<boolean>;
}

export interface PasswordVerifier {
  hash(password: string): Promise<string>;
  verify(password: string, passwordHash: string): Promise<boolean>;
}

export type CredentialVerification = {
  userId: string;
  email: string;
  mfaRequired: boolean;
};

export type AuthenticationPolicy = {
  maximumFailedAttempts: number;
  lockoutSeconds: number;
};

export class InvalidCredentialsError extends Error {
  constructor() {
    super("Invalid email or password");
    this.name = "InvalidCredentialsError";
  }
}

export class AuthenticationService {
  private constructor(
    private readonly users: CredentialLookup,
    private readonly passwords: PasswordVerifier,
    private readonly dummyPasswordHash: string,
    private readonly policy: AuthenticationPolicy,
  ) {}

  static async create(
    users: CredentialLookup,
    passwords: PasswordVerifier,
    policy: AuthenticationPolicy,
  ): Promise<AuthenticationService> {
    if (
      !Number.isSafeInteger(policy.maximumFailedAttempts) ||
      policy.maximumFailedAttempts <= 0 ||
      !Number.isSafeInteger(policy.lockoutSeconds) ||
      policy.lockoutSeconds <= 0
    ) {
      throw new Error("Authentication lockout policy must use positive integers");
    }

    const dummyPasswordHash = await passwords.hash(crypto.randomUUID());
    return new AuthenticationService(users, passwords, dummyPasswordHash, policy);
  }

  async verifyCredentials(
    email: string,
    password: string,
  ): Promise<CredentialVerification> {
    const normalizedEmail = email.trim().toLowerCase();
    const user = await this.users.findCredentialByEmail(normalizedEmail);
    const passwordMatches = await this.passwords.verify(
      password,
      user?.passwordHash ?? this.dummyPasswordHash,
    );
    const isLocked =
      user?.lockedUntil !== null &&
      user?.lockedUntil !== undefined &&
      user.lockedUntil > new Date();

    if (!user || !user.isActive || isLocked) {
      throw new InvalidCredentialsError();
    }

    if (!passwordMatches) {
      await this.users.recordFailedLogin(
        user.id,
        this.policy.maximumFailedAttempts,
        this.policy.lockoutSeconds,
      );
      throw new InvalidCredentialsError();
    }

    const resetSucceeded = await this.users.resetFailedLogins(user.id);
    if (!resetSucceeded) {
      throw new InvalidCredentialsError();
    }

    return {
      userId: user.id,
      email: user.email,
      mfaRequired: user.mfaEnabled,
    };
  }
}
