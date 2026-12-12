import { describe, expect, test } from "bun:test";
import {
  CryptoService,
  UnsupportedCryptoProviderError,
} from "../../src/security/crypto/crypto.service";
import { EnvironmentKeyStore } from "../../src/security/crypto/key-management/key-store";
import { MlDsaProvider } from "../../src/security/crypto/providers/ml-dsa.provider";
import { HybridSignatureEnvelopeError } from "../../src/security/crypto/hybrid/hybrid-signature";

describe("Crypto Agility", () => {
  test("requires both classical and ML-DSA signatures in hybrid mode", async () => {
    const crypto = new CryptoService();
    const mlDsaProvider = new MlDsaProvider("ml-dsa-44");
    const mlDsaKeySet = mlDsaProvider.generateKeySet("ml-dsa-v1", 1);

    const signer = await crypto.createHybridSigner(
      {
        keyId: "classical-v1",
        keyVersion: 1,
        publicKey: null,
        privateKey: new TextEncoder().encode(
          "hybrid-test-secret-with-at-least-32-bytes",
        ),
      },
      mlDsaKeySet,
    );
    const payload = new TextEncoder().encode("hybrid-payload");
    const signature = await signer.sign(payload);

    expect(signer.algorithm).toBe("ml-dsa");
    expect(await signer.verify(payload, signature)).toBe(true);
    expect(
      await signer.verify(
        new TextEncoder().encode("tampered"),
        signature,
      ),
    ).toBe(false);
  });

  test("rejects malformed hybrid signature envelopes", async () => {
    const crypto = new CryptoService();
    const mlDsaProvider = new MlDsaProvider("ml-dsa-44");
    const mlDsaKeySet = mlDsaProvider.generateKeySet("ml-dsa-v1", 1);
    const signer = await crypto.createHybridSigner(
      {
        keyId: "classical-v1",
        keyVersion: 1,
        publicKey: null,
        privateKey: new TextEncoder().encode(
          "hybrid-test-secret-with-at-least-32-bytes",
        ),
      },
      mlDsaKeySet,
    );

    await expect(
      signer.verify(
        new TextEncoder().encode("payload"),
        new TextEncoder().encode("not-json"),
      ),
    ).rejects.toBeInstanceOf(HybridSignatureEnvelopeError);
  });
  test("creates a classic HMAC signer and verifies payload integrity", async () => {
    const keyStore = new EnvironmentKeyStore(
      "test-secret-with-at-least-32-bytes",
    );
    const key = keyStore.getKey(1);
    const crypto = new CryptoService();
    const signer = await crypto.createSigner("classical", {
      keyId: key.keyId,
      keyVersion: key.keyVersion,
      publicKey: null,
      privateKey: key.privateKey,
    });

    const payload = new TextEncoder().encode('{"sub":"user-id"}');
    const signature = await signer.sign(payload);

    expect(signer.algorithm).toBe("classical-hmac");
    expect(await signer.verify(payload, signature)).toBe(true);
    expect(
      await signer.verify(
        new TextEncoder().encode("tampered"),
        signature,
      ),
    ).toBe(false);
  });

  test("signs and verifies with a real ML-DSA-44 provider", async () => {
    const provider = new MlDsaProvider("ml-dsa-44");
    const keySet = provider.generateKeySet("ml-dsa-v1", 1);
    const crypto = new CryptoService();
    const signer = await crypto.createSigner("ml-dsa", keySet);
    const payload = new TextEncoder().encode("post-quantum-payload");
    const signature = await signer.sign(payload);

    expect(signer.algorithm).toBe("ml-dsa");
    expect(signature.length).toBeGreaterThan(0);
    expect(await signer.verify(payload, signature)).toBe(true);
    expect(
      await signer.verify(
        new TextEncoder().encode("tampered"),
        signature,
      ),
    ).toBe(false);
  });

  test("rejects unsupported ML-KEM and SLH-DSA providers explicitly", async () => {
    const crypto = new CryptoService();

    await expect(
      crypto.createSigner("ml-kem", {
        keyId: "ml-kem-v1",
        keyVersion: 1,
        publicKey: null,
        privateKey: null,
      }),
    ).rejects.toBeInstanceOf(UnsupportedCryptoProviderError);
    await expect(
      crypto.createSigner("slh-dsa", {
        keyId: "slh-dsa-v1",
        keyVersion: 1,
        publicKey: null,
        privateKey: null,
      }),
    ).rejects.toBeInstanceOf(UnsupportedCryptoProviderError);
  });

  test("rejects weak key material", async () => {
    const keyStore = new EnvironmentKeyStore("too-short");

    expect(() => keyStore.getKey(1)).toThrow(
      "at least 32 bytes",
    );
  });
});
