import { Elysia, t } from "elysia";
import type { MfaSetup } from "./mfa.service";
import type { LoginSessionResult } from "../auth/session-authentication.service";
import {
  InvalidMfaCodeError,
  MfaAlreadyEnabledError,
  MfaNotEnabledError,
} from "./mfa.service";
import type { AuditRecorder } from "../audit/audit.service";
import {
  getAuditRequestContext,
  recordAuditSafely,
} from "../audit/audit-context";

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
  ): Promise<LoginSessionResult>;
}

function readBearerToken(headers: Record<string, string | undefined>): string | null {
  const authorization = headers.authorization ?? headers.Authorization;
  const match = /^Bearer ([^\s]+)$/i.exec(authorization ?? "");
  return match?.[1] ?? null;
}

export function createMfaRoutes(
  mfa: MfaRoutes,
  audit?: AuditRecorder,
) {
  return new Elysia({ name: "mfa-routes" })
    .post(
      "/auth/2fa/setup",
      async ({ headers, set, request, server }) => {
        const context = getAuditRequestContext(request, server);
        const token = readBearerToken(headers);
        if (!token) {
          await recordAuditSafely(audit, {
            eventType: "mfa.setup.failure",
            outcome: "failure",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
          });
          set.status = 401;
          return { error: "Bearer access token required" };
        }

        try {
          const identity = await mfa.authenticateAccessToken(token);
          const email = await mfa.findEmailById(identity.userId);
          if (!email) {
            await recordAuditSafely(audit, {
              eventType: "mfa.setup.failure",
              actorUserId: identity.userId,
              sessionId: identity.sessionId,
              outcome: "failure",
              ipAddress: context.ipAddress,
              userAgent: context.userAgent,
              details: { reason: "user_not_found" },
            });
            set.status = 401;
            return { error: "User not found" };
          }
          const setup = await mfa.setup(identity.userId, email);
          await recordAuditSafely(audit, {
            eventType: "mfa.setup.success",
            actorUserId: identity.userId,
            sessionId: identity.sessionId,
            outcome: "success",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
          });
          return {
            secret: setup.secret,
            otpauthUri: setup.otpauthUri,
            qrCodeDataUrl: setup.qrCodeDataUrl,
            recoveryCodes: setup.recoveryCodes,
          };
        } catch {
          await recordAuditSafely(audit, {
            eventType: "mfa.setup.failure",
            outcome: "failure",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
          });
          set.status = 401;
          return { error: "Invalid or inactive session" };
        }
      },
    )
    .post(
      "/auth/2fa/enable",
      async ({ headers, body, set, request, server }) => {
        const context = getAuditRequestContext(request, server);
        const token = readBearerToken(headers);
        if (!token) {
          await recordAuditSafely(audit, {
            eventType: "mfa.enable.failure",
            outcome: "failure",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
            details: { reason: "missing_bearer_token" },
          });
          set.status = 401;
          return { error: "Bearer access token required" };
        }

        try {
          const identity = await mfa.authenticateAccessToken(token);
          await mfa.enable(identity.userId, body.code);
          await recordAuditSafely(audit, {
            eventType: "mfa.enable.success",
            actorUserId: identity.userId,
            sessionId: identity.sessionId,
            outcome: "success",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
          });
          return { status: "enabled" };
        } catch (error) {
          await recordAuditSafely(audit, {
            eventType: "mfa.enable.failure",
            outcome: error instanceof InvalidMfaCodeError ? "failure" : "denied",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
          });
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
      async ({ headers, body, set, request, server }) => {
        const context = getAuditRequestContext(request, server);
        const token = readBearerToken(headers);
        if (!token) {
          await recordAuditSafely(audit, {
            eventType: "mfa.disable.failure",
            outcome: "failure",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
            details: { reason: "missing_bearer_token" },
          });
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
          await recordAuditSafely(audit, {
            eventType: "mfa.disable.success",
            actorUserId: identity.userId,
            sessionId: identity.sessionId,
            outcome: "success",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
            details: { recoveryCode: Boolean(body.recoveryCode) },
          });
          return { status: "disabled" };
        } catch (error) {
          await recordAuditSafely(audit, {
            eventType: "mfa.disable.failure",
            outcome: error instanceof InvalidMfaCodeError ? "failure" : "denied",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
            details: { recoveryCode: Boolean(body.recoveryCode) },
          });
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
      async ({ body, set, request, server }) => {
        const context = getAuditRequestContext(request, server);
        try {
          const result = await mfa.verifyMfa(body.challengeId, body.code, false);
          await recordAuditSafely(audit, {
            eventType: "mfa.verify.success",
            actorUserId: result.actorUserId,
            sessionId: result.sessionId,
            outcome: "success",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
            details: { method: "totp" },
          });
          return {
            accessToken: result.accessToken,
            tokenType: result.tokenType,
            expiresAt: result.expiresAt,
            refreshToken: result.refreshToken,
            refreshTokenExpiresAt: result.refreshTokenExpiresAt,
          };
        } catch {
          await recordAuditSafely(audit, {
            eventType: "mfa.verify.failure",
            outcome: "failure",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
            details: { method: "totp" },
          });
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
      async ({ body, set, request, server }) => {
        const context = getAuditRequestContext(request, server);
        try {
          const result = await mfa.verifyMfa(
            body.challengeId,
            body.recoveryCode,
            true,
          );
          await recordAuditSafely(audit, {
            eventType: "mfa.verify.success",
            actorUserId: result.actorUserId,
            sessionId: result.sessionId,
            outcome: "success",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
            details: { method: "recovery_code" },
          });
          return {
            accessToken: result.accessToken,
            tokenType: result.tokenType,
            expiresAt: result.expiresAt,
            refreshToken: result.refreshToken,
            refreshTokenExpiresAt: result.refreshTokenExpiresAt,
          };
        } catch {
          await recordAuditSafely(audit, {
            eventType: "mfa.verify.failure",
            outcome: "failure",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
            details: { method: "recovery_code" },
          });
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
