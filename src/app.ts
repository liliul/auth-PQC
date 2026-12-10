import { Elysia } from "elysia";

type ReadinessCheck = () => Promise<void>;

export function createApp(checkDatabase: ReadinessCheck) {
  return new Elysia()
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
