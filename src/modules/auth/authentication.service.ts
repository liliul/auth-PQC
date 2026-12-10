import type { UserCredential } from "../users/users.repository";

export interface CredentialLookup {
  findCredentialByEmail(email: string): Promise<UserCredential | null>;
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
  ) {}

  static async create(
    users: CredentialLookup,
    passwords: PasswordVerifier,
  ): Promise<AuthenticationService> {
    const dummyPasswordHash = await passwords.hash(crypto.randomUUID());
    return new AuthenticationService(users, passwords, dummyPasswordHash);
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

    if (!user || !user.isActive || isLocked || !passwordMatches) {
      throw new InvalidCredentialsError();
    }

    return {
      userId: user.id,
      email: user.email,
      mfaRequired: user.mfaEnabled,
    };
  }
}
