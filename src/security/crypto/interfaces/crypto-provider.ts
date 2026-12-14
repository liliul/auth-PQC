export type CryptoAlgorithmFamily =
  | "classical-hmac"
  | "ml-kem"
  | "ml-dsa"
  | "slh-dsa";

export type CryptoKeySet = {
  keyId: string;
  keyVersion: number;
  publicKey: Uint8Array | null;
  privateKey: Uint8Array | null;
};

export interface CryptoSigner {
  readonly algorithm: CryptoAlgorithmFamily;
  readonly keyId: string;

  sign(payload: Uint8Array): Promise<Uint8Array>;
  verify(
    payload: Uint8Array,
    signature: Uint8Array,
  ): Promise<boolean>;
}

export interface CryptoProvider {
  readonly name: string;
  readonly algorithm: CryptoAlgorithmFamily;

  createSigner(keySet: CryptoKeySet): Promise<CryptoSigner>;
}

export type MlKemVariant = "ml-kem-768" | "ml-kem-1024";

export type EncapsulationResult = {
  ciphertext: Uint8Array;
  sharedSecret: Uint8Array;
};

export interface CryptoKemProvider {
  readonly name: string;
  readonly variant: MlKemVariant;

  generateKeySet(
    keyId: string,
    keyVersion: number,
  ): CryptoKeySet;
  encapsulate(publicKey: Uint8Array): Promise<EncapsulationResult>;
  decapsulate(
    privateKey: Uint8Array,
    ciphertext: Uint8Array,
  ): Promise<Uint8Array>;
}

export type SlhDsaVariant =
  | "slh-dsa-sha2-128f"
  | "slh-dsa-sha2-128s"
  | "slh-dsa-sha2-192f"
  | "slh-dsa-sha2-192s"
  | "slh-dsa-sha2-256f"
  | "slh-dsa-sha2-256s"
  | "slh-dsa-shake-128f"
  | "slh-dsa-shake-128s"
  | "slh-dsa-shake-192f"
  | "slh-dsa-shake-192s"
  | "slh-dsa-shake-256f"
  | "slh-dsa-shake-256s";
