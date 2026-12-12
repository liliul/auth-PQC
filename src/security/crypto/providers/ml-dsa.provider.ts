import {
  createPrivateKey,
  createPublicKey,
  sign,
  verify,
  generateKeyPairSync,
  type KeyObject,
} from "node:crypto";
import type {
  CryptoProvider,
  CryptoSigner,
  CryptoKeySet,
} from "../interfaces/crypto-provider";

export type MlDsaVariant = "ml-dsa-44" | "ml-dsa-65" | "ml-dsa-87";

export class MlDsaSigner implements CryptoSigner {
  readonly algorithm = "ml-dsa" as const;

  constructor(
    readonly keyId: string,
    private readonly privateKey: KeyObject,
    private readonly publicKey: KeyObject,
  ) {}

  async sign(payload: Uint8Array): Promise<Uint8Array> {
    return new Uint8Array(sign(null, payload, this.privateKey));
  }

  async verify(
    payload: Uint8Array,
    signature: Uint8Array,
  ): Promise<boolean> {
    return verify(null, payload, this.publicKey, signature);
  }
}

export class MlDsaProvider implements CryptoProvider {
  readonly name = "ml-dsa";
  readonly algorithm = "ml-dsa" as const;

  constructor(private readonly variant: MlDsaVariant = "ml-dsa-44") {}

  async createSigner(keySet: CryptoKeySet): Promise<CryptoSigner> {
    if (!keySet.privateKey || !keySet.publicKey) {
      throw new Error(
        "ML-DSA requires both private and public key material",
      );
    }

    const privateKey = createPrivateKey({
      key: keySet.privateKey,
      format: "der",
      type: "pkcs8",
    });
    const publicKey = createPublicKey({
      key: keySet.publicKey,
      format: "der",
      type: "spki",
    });

    return new MlDsaSigner(keySet.keyId, privateKey, publicKey);
  }

  generateKeySet(keyId: string, keyVersion: number): CryptoKeySet {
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
  }
}
