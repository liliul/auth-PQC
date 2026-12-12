export type ManagedCryptoKey = {
  keyId: string;
  keyVersion: number;
  provider: "classical";
  privateKey: Uint8Array;
};

export class EnvironmentKeyStore {
  constructor(private readonly secret: string) {}

  getKey(keyVersion: number): ManagedCryptoKey {
    if (!Number.isSafeInteger(keyVersion) || keyVersion < 1) {
      throw new Error("Crypto key version must be a positive integer");
    }

    const bytes = new TextEncoder().encode(this.secret);
    if (bytes.length < 32) {
      throw new Error(
        "Crypto key material must contain at least 32 bytes",
      );
    }

    return {
      keyId: `classical-v${keyVersion}`,
      keyVersion,
      provider: "classical",
      privateKey: bytes,
    };
  }
}
