import { Elysia, t } from "elysia";
import { InvalidCredentialsError } from "./authentication.service";
import { MfaRequiredError } from "./session-authentication.service";
import type {
  LoginSessionResult,
} from "./session-authentication.service";

export interface AuthenticationRoutes {
  login(email: string, password: string): Promise<LoginSessionResult>;
  authenticateAccessToken(token: string): Promise<{ sessionId: string; userId: string }>;
  revokeCurrentSession(sessionId: string, userId: string): Promise<boolean>;
  verifyMfa?(challengeId: string, code: string, useRecoveryCode: boolean): Promise<LoginSessionResult>;
}

function readBearerToken(headers: Record<string, string | undefined>): string | null {
  const authorization = headers.authorization ?? headers.Authorization;
  const match = /^Bearer ([^\s]+)$/i.exec(authorization ?? "");
  return match?.[1] ?? null;
}

export function createAuthRoutes(authentication: AuthenticationRoutes) {
  return new Elysia({ name: "auth-routes" })
    .post(
      "/auth/login",
      async ({ body, set }) => {
        try {
          const result = await authentication.login(body.email, body.password);
          return result;
        } catch (error) {
          if (error instanceof InvalidCredentialsError) {
            set.status = 401;
            return { error: "Invalid email or password" };
          }

          if (error instanceof MfaRequiredError) {
            set.status = 401;
            return {
              error: "MFA verification required",
              challengeId: error.challengeId,
            };
          }

          throw error;
        }
      },
      {
        body: t.Object({
          email: t.String({ minLength: 1, maxLength: 320 }),
          password: t.String({ minLength: 1, maxLength: 1024 }),
        }),
      },
    )
    .post("/auth/logout", async ({ headers, set }) => {
      const token = readBearerToken(headers);
      if (!token) {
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
          set.status = 401;
          return { error: "Session is already inactive" };
        }

        return { status: "logged_out" };
      } catch {
        set.status = 401;
        return { error: "Invalid or inactive session" };
      }
    });
}
