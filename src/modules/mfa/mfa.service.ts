import { createHash, randomBytes } from "node:crypto";
import {
  generateSecret,
  generateSync,
  generateURI,
  verifySync,
} from "otplib";
import QRCode from "qrcode";
import type { MfaRepository } from "./mfa.repository";

export type MfaSetup = {
  secret: string;
  otpauthUri: string;
  qrCodeDataUrl: string;
  recoveryCodes: string[];
};

export class InvalidMfaCodeError extends Error {
  constructor() {
    super("Invalid MFA code");
    this.name = "InvalidMfaCodeError";
  }
}

export class MfaAlreadyEnabledError extends Error {
  constructor() {
    super("MFA is already enabled");
    this.name = "MfaAlreadyEnabledError";
  }
}

export class MfaNotEnabledError extends Error {
  constructor() {
    super("MFA is not enabled");
    this.name = "MfaNotEnabledError";
  }
}

export class MfaService {
  constructor(
    private readonly repository: MfaRepository,
    private readonly issuer = "Quantum Auth API",
  ) {}

  async setup(userId: string, email: string): Promise<MfaSetup> {
    const secret = generateSecret({ length: 20 });
    const otpauthUri = generateURI({
      issuer: this.issuer,
      label: email,
      secret,
      period: 30,
      digits: 6,
    });
    const qrCodeDataUrl = await QRCode.toDataURL(otpauthUri);
    const recoveryCodes = this.generateRecoveryCodes();

    await this.repository.upsertSetupSecret(userId, secret);
    await this.repository.replaceRecoveryCodes(
      userId,
      recoveryCodes.map((code) => this.hashRecoveryCode(code)),
    );

    return {
      secret,
      otpauthUri,
      qrCodeDataUrl,
      recoveryCodes,
    };
  }

  async enable(userId: string, code: string): Promise<void> {
    const record = await this.repository.getSecret(userId);
    if (!record) {
      throw new InvalidMfaCodeError();
    }
    if (record.enabled) {
      throw new MfaAlreadyEnabledError();
    }

    let result;
    try {
      result = verifySync({
        secret: record.secret,
        token: code,
        epochTolerance: 1,
      });
    } catch {
      throw new InvalidMfaCodeError();
    }
    if (!result.valid || !("timeStep" in result)) {
      throw new InvalidMfaCodeError();
    }

    const enabled = await this.repository.confirmAndEnable(
      userId,
      result.timeStep,
    );
    if (!enabled) {
      throw new MfaAlreadyEnabledError();
    }
  }

  async verifyTotp(userId: string, code: string): Promise<boolean> {
    const record = await this.repository.getSecret(userId);
    if (!record?.enabled) {
      return false;
    }

    let result;
    try {
      result = verifySync({
        secret: record.secret,
        token: code,
        epochTolerance: 1,
        afterTimeStep: record.lastUsedTimeStep ?? undefined,
      });
    } catch {
      return false;
    }
    if (!result.valid || !("timeStep" in result)) {
      return false;
    }

    return this.repository.verifyTimeStep(userId, result.timeStep);
  }

  async verifyRecoveryCode(userId: string, code: string): Promise<boolean> {
    return this.repository.consumeRecoveryCode(
      userId,
      this.hashRecoveryCode(code),
    );
  }

  async disable(userId: string): Promise<void> {
    const disabled = await this.repository.disable(userId);
    if (!disabled) {
      throw new MfaNotEnabledError();
    }
  }

  generateRecoveryCodes(count = 10): string[] {
    if (!Number.isSafeInteger(count) || count <= 0) {
      throw new Error("Recovery code count must be a positive integer");
    }

    return Array.from({ length: count }, () => {
      const bytes = randomBytes(5).toString("hex").toUpperCase();
      return `${bytes.slice(0, 5)}-${bytes.slice(5)}`;
    });
  }

  hashRecoveryCode(code: string): string {
    const normalized = code.trim().replace(/[\s-]/g, "").toUpperCase();
    return createHash("sha256").update(normalized, "utf8").digest("hex");
  }

  generateCode(secret: string, epochSeconds?: number): string {
    return generateSync({
      secret,
      epoch: epochSeconds,
      period: 30,
      digits: 6,
    });
  }
}
