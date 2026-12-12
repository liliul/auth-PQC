import type {
  CryptoSigner,
  CryptoKeySet,
} from "../interfaces/crypto-provider";

export type HybridSignatureEnvelope = {
  classical: string;
  mlDsa: string;
};

function toBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

function fromBase64Url(value: string): Uint8Array {
  return new Uint8Array(Buffer.from(value, "base64url"));
}

export class HybridSignatureEnvelopeError extends Error {
  constructor() {
    super("Invalid hybrid signature envelope");
    this.name = "HybridSignatureEnvelopeError";
  }
}

export class HybridSigner implements CryptoSigner {
  readonly algorithm = "ml-dsa" as const;

  constructor(
    readonly keyId: string,
    private readonly classicalSigner: CryptoSigner,
    private readonly mlDsaSigner: CryptoSigner,
  ) {}

  async sign(payload: Uint8Array): Promise<Uint8Array> {
    const classical = await this.classicalSigner.sign(payload);
    const mlDsa = await this.mlDsaSigner.sign(payload);
    const envelope: HybridSignatureEnvelope = {
      classical: toBase64Url(classical),
      mlDsa: toBase64Url(mlDsa),
    };
    return new TextEncoder().encode(JSON.stringify(envelope));
  }

  async verify(
    payload: Uint8Array,
    signature: Uint8Array,
  ): Promise<boolean> {
    let envelope: unknown;
    try {
      envelope = JSON.parse(new TextDecoder().decode(signature));
    } catch {
      throw new HybridSignatureEnvelopeError();
    }

    if (
      !envelope ||
      typeof envelope !== "object" ||
      !("classical" in envelope) ||
      !("mlDsa" in envelope) ||
      typeof envelope.classical !== "string" ||
      typeof envelope.mlDsa !== "string"
    ) {
      throw new HybridSignatureEnvelopeError();
    }

    const typedEnvelope = envelope as HybridSignatureEnvelope;
    const [classicalValid, mlDsaValid] = await Promise.all([
      this.classicalSigner.verify(
        payload,
        fromBase64Url(typedEnvelope.classical),
      ),
      this.mlDsaSigner.verify(
        payload,
        fromBase64Url(typedEnvelope.mlDsa),
      ),
    ]);

    return classicalValid && mlDsaValid;
  }
}

export type HybridKeySet = {
  keyId: string;
  keyVersion: number;
  classical: CryptoKeySet;
  mlDsa: CryptoKeySet;
};
