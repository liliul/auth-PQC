import { Elysia, t } from "elysia";
import type { MfaSetup } from "./mfa.service";
import {
  InvalidMfaCodeError,
  MfaAlreadyEnabledError,
  MfaNotEnabledError,
} from "./mfa.service";

export interface MfaRoutes {
  authenticateAccessToken(token: string): Promise<{
    sessionId: string;
    userId: string;
  }>;
  setup(userId: string, email: string): Promise<MfaSetup>;
  enable(userId: string, code: string): Promise<void>;
  disable(userId: string): Promise<void>;
  verifyTotp(userId: string, code: string): Promise<boolean>;
  verifyRecoveryCode(userId: string, code: string): Promise<boolean>;
  findEmailById(userId: string): Promise<string | null>;
  verifyMfa(
    challengeId: string,
    code: string,
    useRecoveryCode: boolean,
  ): Promise<unknown>;
}

function readBearerToken(headers: Record<string, string | undefined>): string | null {
  const authorization = headers.authorization ?? headers.Authorization;
  const match = /^Bearer ([^\s]+)$/i.exec(authorization ?? "");
  return match?.[1] ?? null;
}

export function createMfaRoutes(mfa: MfaRoutes) {
  return new Elysia({ name: "mfa-routes" })
    .post(
      "/auth/2fa/setup",
      async ({ headers, set }) => {
        const token = readBearerToken(headers);
        if (!token) {
          set.status = 401;
          return { error: "Bearer access token required" };
        }

        try {
          const identity = await mfa.authenticateAccessToken(token);
          const email = await mfa.findEmailById(identity.userId);
          if (!email) {
            set.status = 401;
            return { error: "User not found" };
          }
          const setup = await mfa.setup(identity.userId, email);
          return {
            secret: setup.secret,
            otpauthUri: setup.otpauthUri,
            qrCodeDataUrl: setup.qrCodeDataUrl,
            recoveryCodes: setup.recoveryCodes,
          };
        } catch {
          set.status = 401;
          return { error: "Invalid or inactive session" };
        }
      },
    )
    .post(
      "/auth/2fa/enable",
      async ({ headers, body, set }) => {
        const token = readBearerToken(headers);
        if (!token) {
          set.status = 401;
          return { error: "Bearer access token required" };
        }

        try {
          const identity = await mfa.authenticateAccessToken(token);
          await mfa.enable(identity.userId, body.code);
          return { status: "enabled" };
        } catch (error) {
          if (
            error instanceof InvalidMfaCodeError
          ) {
            set.status = 400;
            return { error: "Invalid MFA code" };
          }
          if (error instanceof MfaAlreadyEnabledError) {
            set.status = 409;
            return { error: "MFA is already enabled" };
          }
          set.status = 401;
          return { error: "Invalid or inactive session" };
        }
      },
      {
        body: t.Object({
          code: t.String({ minLength: 6, maxLength: 10 }),
        }),
      },
    )
    .post(
      "/auth/2fa/disable",
      async ({ headers, body, set }) => {
        const token = readBearerToken(headers);
        if (!token) {
          set.status = 401;
          return { error: "Bearer access token required" };
        }

        try {
          const identity = await mfa.authenticateAccessToken(token);
          const verified = body.recoveryCode
            ? await mfa.verifyRecoveryCode(identity.userId, body.code)
            : await mfa.verifyTotp(identity.userId, body.code);
          if (!verified) {
            throw new InvalidMfaCodeError();
          }
          await mfa.disable(identity.userId);
          return { status: "disabled" };
        } catch (error) {
          if (
            error instanceof InvalidMfaCodeError ||
            error instanceof MfaNotEnabledError
          ) {
            set.status = 400;
            return { error: "MFA verification failed" };
          }
          set.status = 401;
          return { error: "Invalid or inactive session" };
        }
      },
      {
        body: t.Object({
          code: t.String({ minLength: 6, maxLength: 10 }),
          recoveryCode: t.Optional(t.Boolean()),
        }),
      },
    )
    .post(
      "/auth/2fa/verify",
      async ({ body, set }) => {
        try {
          return await mfa.verifyMfa(body.challengeId, body.code, false);
        } catch {
          set.status = 401;
          return { error: "Invalid MFA code or challenge" };
        }
      },
      {
        body: t.Object({
          challengeId: t.String({ format: "uuid" }),
          code: t.String({ minLength: 6, maxLength: 10 }),
        }),
      },
    )
    .post(
      "/auth/2fa/recovery",
      async ({ body, set }) => {
        try {
          return await mfa.verifyMfa(
            body.challengeId,
            body.recoveryCode,
            true,
          );
        } catch {
          set.status = 401;
          return { error: "Invalid recovery code or challenge" };
        }
      },
      {
        body: t.Object({
          challengeId: t.String({ format: "uuid" }),
          recoveryCode: t.String({ minLength: 10, maxLength: 32 }),
        }),
      },
    );
}
