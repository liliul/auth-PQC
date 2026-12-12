import { Elysia } from "elysia";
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
) {
  const app = new Elysia()
    .use(createRateLimitPlugin(rateLimiter))
    .get("/", () => ({
      name: "Quantum Auth API",
      status: "initialized",
    }))
    .get("/health", () => ({
      status: "ok",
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
