import { createHmac, timingSafeEqual } from "node:crypto";
import type {
  CryptoProvider,
  CryptoSigner,
  CryptoKeySet,
} from "../interfaces/crypto-provider";

export class ClassicalHmacSigner implements CryptoSigner {
  readonly algorithm = "classical-hmac" as const;

  constructor(
    readonly keyId: string,
    private readonly secret: Uint8Array,
  ) {}

  async sign(payload: Uint8Array): Promise<Uint8Array> {
    const hmac = createHmac("sha256", this.secret);
    hmac.update(payload);
    return new Uint8Array(hmac.digest());
  }

  async verify(
    payload: Uint8Array,
    signature: Uint8Array,
  ): Promise<boolean> {
    const expected = await this.sign(payload);
    if (expected.length !== signature.length) {
      return false;
    }
    return timingSafeEqual(expected, signature);
  }
}

export class ClassicalHmacProvider implements CryptoProvider {
  readonly name = "classical-hmac";
  readonly algorithm = "classical-hmac" as const;

  async createSigner(keySet: CryptoKeySet): Promise<CryptoSigner> {
    if (!keySet.privateKey || keySet.privateKey.length < 32) {
      throw new Error(
        "The classical HMAC provider requires a private key with at least 32 bytes",
      );
    }

    return new ClassicalHmacSigner(keySet.keyId, keySet.privateKey);
  }
}
