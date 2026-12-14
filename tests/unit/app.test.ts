import { describe, expect, test } from "bun:test";
import { createApp } from "../../src/app";
import { FixedWindowRateLimiter } from "../../src/security/rate-limit/rate-limiter";

describe("API initialization", () => {
  const app = createApp(
    async () => {},
    new FixedWindowRateLimiter(10, 60),
  );

  test("returns API status", async () => {
    const response = await app.handle(
      new Request("http://localhost/"),
    );

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      name: "Quantum Auth API",
      status: "initialized",
    });
  });

  test("returns health status", async () => {
    const response = await app.handle(
      new Request("http://localhost/health"),
    );

    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      status: "ok",
      crypto: {
        mlKem: "unavailable",
        slhDsa: "unavailable",
      },
    });
  });

  test("reports database readiness", async () => {
    const response = await app.handle(
      new Request("http://localhost/health/ready"),
    );

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      status: "ok",
      database: "connected",
    });
  });

  test("returns unavailable when the database check fails", async () => {
    const app = createApp(
      async () => {
        throw new Error("connection failed");
      },
      new FixedWindowRateLimiter(10, 60),
    );
    const response = await app.handle(
      new Request("http://localhost/health/ready"),
    );

    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({
      status: "unavailable",
      database: "disconnected",
    });
  });
});
