import { Elysia, t } from "elysia";
import type { AuditRecorder } from "../audit/audit.service";
import {
  getAuditRequestContext,
  recordAuditSafely,
} from "../audit/audit-context";
import { InvalidPasswordResetTokenError } from "./password-reset.service";

export interface PasswordRoutes {
  authenticateAccessToken(token: string): Promise<{
    sessionId: string;
    userId: string;
  }>;
  findCredentialById(userId: string): Promise<{
    passwordHash: string;
  } | null>;
  changePassword(
    userId: string,
    currentPasswordHash: string,
    currentPassword: string,
    newPassword: string,
  ): Promise<boolean>;
  forgotPassword(email: string): Promise<string | null>;
  resetPassword(
    token: string,
    newPassword: string,
  ): Promise<{ success: boolean }>;
}

function bearer(headers: Record<string, string | undefined>): string | null {
  const match = /^Bearer ([^\s]+)$/i.exec(
    headers.authorization ?? headers.Authorization ?? "",
  );
  return match?.[1] ?? null;
}

export function createPasswordRoutes(
  passwords: PasswordRoutes,
  audit?: AuditRecorder,
) {
  return new Elysia({ name: "password-routes" })
    .post(
      "/auth/change-password",
      async ({ headers, body, set, request, server }) => {
        const context = getAuditRequestContext(request, server);
        const token = bearer(headers);
        if (!token) {
          set.status = 401;
          return { error: "Bearer access token required" };
        }

        try {
          const identity = await passwords.authenticateAccessToken(token);
          const credential = await passwords.findCredentialById(
            identity.userId,
          );
          if (!credential) {
            set.status = 401;
            return { error: "Invalid or inactive session" };
          }

          const changed = await passwords.changePassword(
            identity.userId,
            credential.passwordHash,
            body.currentPassword,
            body.newPassword,
          );
          await recordAuditSafely(audit, {
            eventType: "auth.password.change",
            actorUserId: identity.userId,
            sessionId: identity.sessionId,
            outcome: changed ? "success" : "failure",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
          });
          if (!changed) {
            set.status = 400;
            return { error: "Current password is invalid or password is unchanged" };
          }
          return { status: "password_changed" };
        } catch (error) {
          await recordAuditSafely(audit, {
            eventType: "auth.password.change",
            outcome: "failure",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
          });
          if (error instanceof Error && error.message.includes("between")) {
            set.status = 400;
            return { error: error.message };
          }
          set.status = 401;
          return { error: "Invalid or inactive session" };
        }
      },
      {
        detail: {
          tags: ["Password"],
          summary: "Change password",
          security: [{ bearerAuth: [] }],
        },
        body: t.Object({
          currentPassword: t.String({ minLength: 1, maxLength: 1024 }),
          newPassword: t.String({ minLength: 12, maxLength: 1024 }),
        }),
      },
    )
    .post(
      "/auth/forgot-password",
      async ({ body, set, request, server }) => {
        const context = getAuditRequestContext(request, server);
        await passwords.forgotPassword(body.email);
        await recordAuditSafely(audit, {
          eventType: "auth.password.forgot",
          outcome: "success",
          ipAddress: context.ipAddress,
          userAgent: context.userAgent,
          details: { enumerationProtected: true },
        });
        set.status = 200;
        return { status: "If the account exists, a reset link has been sent" };
      },
      {
        detail: {
          tags: ["Password"],
          summary: "Request password reset",
          description:
            "Always returns a generic response to prevent account enumeration.",
        },
        body: t.Object({
          email: t.String({ minLength: 1, maxLength: 320 }),
        }),
      },
    )
    .post(
      "/auth/reset-password",
      async ({ body, set, request, server }) => {
        const context = getAuditRequestContext(request, server);
        try {
          await passwords.resetPassword(body.token, body.newPassword);
          await recordAuditSafely(audit, {
            eventType: "auth.password.reset",
            outcome: "success",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
          });
          return { status: "password_reset" };
        } catch (error) {
          await recordAuditSafely(audit, {
            eventType: "auth.password.reset",
            outcome: "failure",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
          });
          if (
            error instanceof InvalidPasswordResetTokenError
          ) {
            set.status = 400;
            return { error: "Invalid or expired password reset token" };
          }
          if (error instanceof Error && error.message.includes("between")) {
            set.status = 400;
            return { error: error.message };
          }
          throw error;
        }
      },
      {
        detail: {
          tags: ["Password"],
          summary: "Reset password",
        },
        body: t.Object({
          token: t.String({ minLength: 43, maxLength: 512 }),
          newPassword: t.String({ minLength: 12, maxLength: 1024 }),
        }),
      },
    );
}
