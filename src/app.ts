import { Elysia } from "elysia";
import { createRateLimitPlugin } from "./security/rate-limit/rate-limit.plugin";
import { FixedWindowRateLimiter } from "./security/rate-limit/rate-limiter";
import { createAuthRoutes } from "./modules/auth/auth.routes";
import type { AuthenticationRoutes } from "./modules/auth/auth.routes";
import { createRefreshRoutes } from "./modules/tokens/refresh-token-routes";
import type { RefreshRoutes } from "./modules/tokens/refresh-token-routes";

type ReadinessCheck = () => Promise<void>;

export function createApp(
  checkDatabase: ReadinessCheck,
  rateLimiter: FixedWindowRateLimiter,
  authentication?: AuthenticationRoutes,
  refreshRoutes?: RefreshRoutes,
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
    authentication ? app.use(createAuthRoutes(authentication)) : app;
  return refreshRoutes
    ? withAuthentication.use(createRefreshRoutes(refreshRoutes))
    : withAuthentication;
}
