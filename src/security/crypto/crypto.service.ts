import type {
  CryptoAlgorithmFamily,
  CryptoProvider,
  CryptoSigner,
  CryptoKeySet,
} from "./interfaces/crypto-provider";
import { ClassicalHmacProvider } from "./providers/classical-hmac.provider";
import { MlDsaProvider } from "./providers/ml-dsa.provider";
import { HybridSigner } from "./hybrid/hybrid-signature";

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

export type HybridCryptoMode =
  | "classical-only"
  | "pqc-only"
  | "hybrid";

export class CryptoService {
  private readonly providers = new Map<
    CryptoProviderName,
    CryptoProvider
  >();

  constructor(
    classicalProvider = new ClassicalHmacProvider(),
    mlDsaProvider = new MlDsaProvider("ml-dsa-44"),
  ) {
    this.providers.set("classical", classicalProvider);
    this.providers.set("ml-dsa", mlDsaProvider);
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

  async createHybridSigner(
    classicalKeySet: CryptoKeySet,
    mlDsaKeySet: CryptoKeySet,
  ): Promise<CryptoSigner> {
    const classicalSigner = await this.createSigner(
      "classical",
      classicalKeySet,
    );
    const mlDsaSigner = await this.createSigner(
      "ml-dsa",
      mlDsaKeySet,
    );
    const hybridKeyId = `${classicalKeySet.keyId}+${mlDsaKeySet.keyId}`;

    return new HybridSigner(
      hybridKeyId,
      classicalSigner,
      mlDsaSigner,
    );
  }

  getAlgorithm(providerName: CryptoProviderName): CryptoAlgorithmFamily {
    if (providerName === "classical") {
      return "classical-hmac";
    }
    if (providerName === "ml-dsa") {
      return "ml-dsa";
    }
    throw new UnsupportedCryptoProviderError(providerName);
  }
}
