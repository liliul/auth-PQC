import type { CreatedUser } from "./users.repository";

export interface PasswordHasher {
  hash(password: string): Promise<string>;
}

export interface UserWriter {
  create(email: string, passwordHash: string): Promise<CreatedUser>;
}

export class UsersService {
  constructor(
    private readonly repository: UserWriter,
    private readonly passwords: PasswordHasher,
  ) {}

  async create(email: string, password: string): Promise<CreatedUser> {
    const normalizedEmail = email.trim().toLowerCase();
    const atIndex = normalizedEmail.indexOf("@");

    if (
      normalizedEmail.length > 320 ||
      atIndex <= 0 ||
      atIndex === normalizedEmail.length - 1 ||
      atIndex !== normalizedEmail.lastIndexOf("@") ||
      /\s/.test(normalizedEmail)
    ) {
      throw new Error("A valid email address is required");
    }

    const passwordHash = await this.passwords.hash(password);
    return this.repository.create(normalizedEmail, passwordHash);
  }
}
