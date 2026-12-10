export class PasswordService {
  async hash(password: string): Promise<string> {
    if (password.length === 0) {
      throw new Error("Password must not be empty");
    }

    return Bun.password.hash(password, {
      algorithm: "argon2id",
      memoryCost: 65_536,
      timeCost: 2,
    });
  }

  verify(password: string, passwordHash: string): Promise<boolean> {
    return Bun.password.verify(password, passwordHash);
  }
}
