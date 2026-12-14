import { generateKeyPairSync } from "node:crypto";
import type {
  CryptoProvider,
  CryptoSigner,
  CryptoKeySet,
  SlhDsaVariant,
} from "../interfaces/crypto-provider";

export class SlhDsaUnavailableError extends Error {
  constructor(variant: SlhDsaVariant) {
    super(
      `SLH-DSA ${variant} is unavailable in this runtime`,
    );
    this.name = "SlhDsaUnavailableError";
  }
}

export class SlhDsaProvider implements CryptoProvider {
  readonly name = "slh-dsa";
  readonly algorithm = "slh-dsa" as const;

  constructor(readonly variant: SlhDsaVariant = "slh-dsa-sha2-128f") {}

  async createSigner(_keySet: CryptoKeySet): Promise<CryptoSigner> {
    throw new SlhDsaUnavailableError(this.variant);
  }

  generateKeySet(
    keyId: string,
    keyVersion: number,
  ): CryptoKeySet {
    try {
      const pair = generateKeyPairSync(this.variant, {
        publicKeyEncoding: { type: "spki", format: "der" },
        privateKeyEncoding: { type: "pkcs8", format: "der" },
      });

      return {
        keyId,
        keyVersion,
        publicKey: new Uint8Array(pair.publicKey),
        privateKey: new Uint8Array(pair.privateKey),
      };
    } catch {
      throw new SlhDsaUnavailableError(this.variant);
    }
  }
}
