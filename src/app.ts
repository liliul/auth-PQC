import { Elysia } from "elysia";
import { openapi } from "@elysiajs/openapi";
import { createRateLimitPlugin } from "./security/rate-limit/rate-limit.plugin";
import { FixedWindowRateLimiter } from "./security/rate-limit/rate-limiter";
import { createAuthRoutes } from "./modules/auth/auth.routes";
import type { AuthenticationRoutes } from "./modules/auth/auth.routes";
import { createRefreshRoutes } from "./modules/tokens/refresh-token-routes";
import type { RefreshRoutes } from "./modules/tokens/refresh-token-routes";
import { createMfaRoutes } from "./modules/mfa/mfa.routes";
import type { MfaRoutes } from "./modules/mfa/mfa.routes";
import { createAuditRoutes } from "./modules/audit/audit.routes";
import type { AuditRoutes } from "./modules/audit/audit.routes";
import type { AuditRecorder } from "./modules/audit/audit.service";
import { createAdminRoutes } from "./modules/admin/admin.routes";
import type { AdminRoutes } from "./modules/admin/admin.routes";
import { createRolesRoutes } from "./modules/roles/roles.routes";
import type { RolesRoutes } from "./modules/roles/roles.routes";
import { createPasswordRoutes } from "./modules/password/password.routes";
import type { PasswordRoutes } from "./modules/password/password.routes";
import type { CryptoService, CryptoProviderName } from "./security/crypto/crypto.service";

type ReadinessCheck = () => Promise<void>;

export function createApp(
  checkDatabase: ReadinessCheck,
  rateLimiter: FixedWindowRateLimiter,
  authentication?: AuthenticationRoutes,
  refreshRoutes?: RefreshRoutes,
  mfaRoutes?: MfaRoutes,
  auditRoutes?: AuditRoutes,
  audit?: AuditRecorder,
  adminRoutes?: AdminRoutes,
  rolesRoutes?: RolesRoutes,
  passwordRoutes?: PasswordRoutes,
  cryptoStatus?: {
    provider: CryptoProviderName;
    algorithm: string;
    mode: "classical-only" | "pqc-only" | "hybrid";
    mlKem: "unavailable";
    slhDsa: "unavailable";
  },
) {
  const app = new Elysia()
    .use(
      openapi({
        path: "/openapi",
        specPath: "/openapi/json",
        provider: "swagger-ui",
        documentation: {
          openapi: "3.1.1",
          info: {
            title: "Quantum Auth API",
            version: "1.0.0",
            description:
              "Post-Quantum Ready Authentication and Authorization API",
          },
          components: {
            securitySchemes: {
              bearerAuth: {
                type: "http",
                scheme: "bearer",
                bearerFormat: "JWT",
                description:
                  "Access Token JWT recebido em POST /auth/login ou /auth/2fa/verify",
              },
            },
          },
          security: [{ bearerAuth: [] }],
        },
      }),
    )
    .use(createRateLimitPlugin(rateLimiter))
    .get("/", () => ({
      name: "Quantum Auth API",
      status: "initialized",
    }))
    .get("/health", () => ({
      status: "ok",
      crypto: cryptoStatus ?? {
        provider: "classical",
        algorithm: "classical-hmac",
        mode: "classical-only",
        mlKem: "unavailable",
        slhDsa: "unavailable",
      },
    }))
    .get("/health/ready", async ({ set }) => {
      try {
        await checkDatabase();
        return { status: "ok", database: "connected" };
      } catch (error) {
        console.error("Database readiness check failed", error);
        set.status = 503;
        return { status: "unavailable", database: "disconnected" };
      }
    });

  const withAuthentication =
    authentication ? app.use(createAuthRoutes(authentication, audit)) : app;
  const withRefresh = refreshRoutes
    ? withAuthentication.use(createRefreshRoutes(refreshRoutes, audit))
    : withAuthentication;
  const withMfa =
    mfaRoutes ? withRefresh.use(createMfaRoutes(mfaRoutes, audit)) : withRefresh;
  const withAudit =
    auditRoutes ? withMfa.use(createAuditRoutes(auditRoutes)) : withMfa;
  const withAdmin =
    adminRoutes ? withAudit.use(createAdminRoutes(adminRoutes, audit)) : withAudit;
  const withRoles = rolesRoutes
    ? withAdmin.use(createRolesRoutes(rolesRoutes, audit))
    : withAdmin;
  return passwordRoutes
    ? withRoles.use(createPasswordRoutes(passwordRoutes, audit))
    : withRoles;
}
