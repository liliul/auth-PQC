import { Elysia } from "elysia";
import { createRateLimitPlugin } from "./security/rate-limit/rate-limit.plugin";
import { FixedWindowRateLimiter } from "./security/rate-limit/rate-limiter";

type ReadinessCheck = () => Promise<void>;

export function createApp(
  checkDatabase: ReadinessCheck,
  rateLimiter: FixedWindowRateLimiter,
) {
  return new Elysia()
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
}
