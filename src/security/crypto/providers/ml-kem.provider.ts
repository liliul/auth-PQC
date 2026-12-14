import { generateKeyPairSync } from "node:crypto";
import type {
  CryptoKemProvider,
  CryptoKeySet,
  EncapsulationResult,
  MlKemVariant,
} from "../interfaces/crypto-provider";

export class MlKemUnavailableError extends Error {
  constructor(variant: MlKemVariant) {
    super(
      `ML-KEM ${variant} is unavailable: this runtime does not expose KeyObject encapsulateKey/decapsulateKey`,
    );
    this.name = "MlKemUnavailableError";
  }
}

export class MlKemProvider implements CryptoKemProvider {
  readonly name = "ml-kem";

  constructor(readonly variant: MlKemVariant = "ml-kem-768") {}

  generateKeySet(keyId: string, keyVersion: number): CryptoKeySet {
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
    } catch (error) {
      throw new MlKemUnavailableError(this.variant);
    }
  }

  async encapsulate(
    _publicKey: Uint8Array,
  ): Promise<EncapsulationResult> {
    throw new MlKemUnavailableError(this.variant);
  }

  async decapsulate(
    _privateKey: Uint8Array,
    _ciphertext: Uint8Array,
  ): Promise<Uint8Array> {
    throw new MlKemUnavailableError(this.variant);
  }
}
