import { Elysia } from "elysia";

export function createApp() {
  return new Elysia()
    .get("/", () => ({
      name: "Quantum Auth API",
      status: "initialized",
    }))
    .get("/health", () => ({
      status: "ok",
    }));
}
