import type {
  CryptoAlgorithmFamily,
  CryptoProvider,
  CryptoSigner,
  CryptoKeySet,
} from "./interfaces/crypto-provider";
import { ClassicalHmacProvider } from "./providers/classical-hmac.provider";

export type CryptoProviderName =
  | "classical"
  | "ml-kem"
  | "ml-dsa"
  | "slh-dsa";

export class UnsupportedCryptoProviderError extends Error {
  constructor(provider: string) {
    super(`Cryptographic provider is not implemented: ${provider}`);
    this.name = "UnsupportedCryptoProviderError";
  }
}

export class CryptoService {
  private readonly providers = new Map<
    CryptoProviderName,
    CryptoProvider
  >();

  constructor(classicalProvider = new ClassicalHmacProvider()) {
    this.providers.set("classical", classicalProvider);
  }

  async createSigner(
    providerName: CryptoProviderName,
    keySet: CryptoKeySet,
  ): Promise<CryptoSigner> {
    const provider = this.providers.get(providerName);
    if (!provider) {
      throw new UnsupportedCryptoProviderError(providerName);
    }

    if (!keySet.keyId || keySet.keyVersion < 1) {
      throw new Error("Crypto key ID and key version are required");
    }

    return provider.createSigner(keySet);
  }

  getAlgorithm(providerName: CryptoProviderName): CryptoAlgorithmFamily {
    if (providerName === "classical") {
      return "classical-hmac";
    }
    throw new UnsupportedCryptoProviderError(providerName);
  }
}
