import { Elysia, t } from "elysia";
import { InvalidCredentialsError } from "./authentication.service";
import { MfaRequiredError } from "./session-authentication.service";
import type {
  LoginSessionResult,
} from "./session-authentication.service";
import type { AuditRecorder } from "../audit/audit.service";
import {
  getAuditRequestContext,
  recordAuditSafely,
} from "../audit/audit-context";

export interface AuthenticationRoutes {
  login(email: string, password: string): Promise<LoginSessionResult>;
  authenticateAccessToken(token: string): Promise<{ sessionId: string; userId: string }>;
  revokeCurrentSession(sessionId: string, userId: string): Promise<boolean>;
  verifyMfa?(challengeId: string, code: string, useRecoveryCode: boolean): Promise<LoginSessionResult>;
  revokeAllSessions?(userId: string): Promise<number>;
}

function readBearerToken(headers: Record<string, string | undefined>): string | null {
  const authorization = headers.authorization ?? headers.Authorization;
  const match = /^Bearer ([^\s]+)$/i.exec(authorization ?? "");
  return match?.[1] ?? null;
}

export function createAuthRoutes(
  authentication: AuthenticationRoutes,
  audit?: AuditRecorder,
) {
  return new Elysia({ name: "auth-routes" })
    .post(
      "/auth/login",
      async ({ body, set, request, server }) => {
        const context = getAuditRequestContext(request, server);
        try {
          const result = await authentication.login(body.email, body.password);
          await recordAuditSafely(audit, {
            eventType: "auth.login.success",
            actorUserId: result.actorUserId,
            sessionId: result.sessionId,
            outcome: "success",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
            details: { method: "password" },
          });
          return {
            accessToken: result.accessToken,
            tokenType: result.tokenType,
            expiresAt: result.expiresAt,
            refreshToken: result.refreshToken,
            refreshTokenExpiresAt: result.refreshTokenExpiresAt,
          };
        } catch (error) {
          if (error instanceof InvalidCredentialsError) {
            await recordAuditSafely(audit, {
              eventType: "auth.login.failure",
              outcome: "failure",
              ipAddress: context.ipAddress,
              userAgent: context.userAgent,
              details: { reason: "invalid_credentials" },
            });
            set.status = 401;
            return { error: "Invalid email or password" };
          }

          if (error instanceof MfaRequiredError) {
            await recordAuditSafely(audit, {
              eventType: "auth.login.mfa_required",
              outcome: "denied",
              ipAddress: context.ipAddress,
              userAgent: context.userAgent,
              details: { challengeCreated: Boolean(error.challengeId) },
            });
            set.status = 401;
            return {
              error: "MFA verification required",
              challengeId: error.challengeId,
            };
          }

          await recordAuditSafely(audit, {
            eventType: "auth.login.failure",
            outcome: "failure",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
            details: { reason: "internal_error" },
          });
          throw error;
        }
      },
      {
        detail: {
          tags: ["Authentication"],
          summary: "Authenticate an administrator",
          description:
            "Returns tokens or an MFA challenge for users with MFA enabled.",
        },
        body: t.Object({
          email: t.String({ minLength: 1, maxLength: 320 }),
          password: t.String({ minLength: 1, maxLength: 1024 }),
        }),
      },
    )
    .post("/auth/logout", async ({ headers, set, request, server }) => {
      const context = getAuditRequestContext(request, server);
      const token = readBearerToken(headers);
      if (!token) {
        await recordAuditSafely(audit, {
          eventType: "auth.logout.failure",
          outcome: "failure",
          ipAddress: context.ipAddress,
          userAgent: context.userAgent,
          details: { reason: "missing_bearer_token" },
        });
        set.status = 401;
        return { error: "Bearer access token required" };
      }

      try {
        const identity = await authentication.authenticateAccessToken(token);
        const revoked = await authentication.revokeCurrentSession(
          identity.sessionId,
          identity.userId,
        );

        if (!revoked) {
          await recordAuditSafely(audit, {
            eventType: "auth.logout.failure",
            actorUserId: identity.userId,
            sessionId: identity.sessionId,
            outcome: "failure",
            ipAddress: context.ipAddress,
            userAgent: context.userAgent,
          });
          set.status = 401;
          return { error: "Session is already inactive" };
        }

        await recordAuditSafely(audit, {
          eventType: "auth.logout.success",
          actorUserId: identity.userId,
          sessionId: identity.sessionId,
          outcome: "success",
          ipAddress: context.ipAddress,
          userAgent: context.userAgent,
        });
        return { status: "logged_out" };
      } catch {
        await recordAuditSafely(audit, {
          eventType: "auth.logout.failure",
          outcome: "failure",
          ipAddress: context.ipAddress,
          userAgent: context.userAgent,
          details: { reason: "invalid_or_inactive_session" },
        });
        set.status = 401;
        return { error: "Invalid or inactive session" };
      }
    })
    .post("/auth/logout-all", async ({ headers, set, request, server }) => {
      const context = getAuditRequestContext(request, server);
      const token = readBearerToken(headers);
      if (!token) {
        set.status = 401;
        return { error: "Bearer access token required" };
      }

      try {
        const identity = await authentication.authenticateAccessToken(token);
        const revokedCount = authentication.revokeAllSessions
          ? await authentication.revokeAllSessions(identity.userId)
          : 0;
        await recordAuditSafely(audit, {
          eventType: "auth.logout_all.success",
          actorUserId: identity.userId,
          sessionId: identity.sessionId,
          outcome: "success",
          ipAddress: context.ipAddress,
          userAgent: context.userAgent,
          details: { revokedSessionCount: revokedCount },
        });
        return { status: "logged_out_all", revokedSessionCount: revokedCount };
      } catch {
        await recordAuditSafely(audit, {
          eventType: "auth.logout_all.failure",
          outcome: "failure",
          ipAddress: context.ipAddress,
          userAgent: context.userAgent,
          details: { reason: "invalid_or_inactive_session" },
        });
        set.status = 401;
        return { error: "Invalid or inactive session" };
      }
    });
}
