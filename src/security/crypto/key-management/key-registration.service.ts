import type {
  CryptoKeyRecord,
} from "./key-record.repository";

export interface CryptoKeyRecordStore {
  register(
    input: KeyRegistrationInput,
  ): Promise<CryptoKeyRecord>;
  list(): Promise<CryptoKeyRecord[]>;
  retire(keyId: string): Promise<boolean>;
}

export type KeyRegistrationInput = {
  keyId: string;
  keyVersion: number;
  provider: "classical" | "ml-dsa";
  mode: "classical-only" | "pqc-only" | "hybrid";
  publicKeyRef: string | null;
};

export class KeyRegistrationService {
  constructor(private readonly repository: CryptoKeyRecordStore) {}

  async register(input: KeyRegistrationInput): Promise<CryptoKeyRecord> {
    if (!input.keyId || !Number.isSafeInteger(input.keyVersion) || input.keyVersion < 1) {
      throw new Error("Valid key ID and key version are required");
    }
    return this.repository.register(input);
  }

  list(): Promise<CryptoKeyRecord[]> {
    return this.repository.list();
  }

  retire(keyId: string): Promise<boolean> {
    return this.repository.retire(keyId);
  }
}
