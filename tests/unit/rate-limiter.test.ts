import { describe, expect, test } from "bun:test";
import { Elysia } from "elysia";
import { createRateLimitPlugin } from "../../src/security/rate-limit/rate-limit.plugin";
import { FixedWindowRateLimiter } from "../../src/security/rate-limit/rate-limiter";

describe("FixedWindowRateLimiter", () => {
  test("limits each key independently and resets after the window", () => {
    let now = 1_000;
    const limiter = new FixedWindowRateLimiter(2, 60, 10, () => now);

    expect(limiter.consume("client-a")).toMatchObject({
      allowed: true,
      remaining: 1,
    });
    expect(limiter.consume("client-a")).toMatchObject({
      allowed: true,
      remaining: 0,
    });
    expect(limiter.consume("client-a")).toMatchObject({
      allowed: false,
      remaining: 0,
      retryAfterSeconds: 60,
    });
    expect(limiter.consume("client-b").allowed).toBe(true);

    now += 60_000;
    expect(limiter.consume("client-a").allowed).toBe(true);
  });

  test("fails closed when the tracked-key capacity is reached", () => {
    const limiter = new FixedWindowRateLimiter(10, 60, 1, () => 1_000);

    expect(limiter.consume("client-a").allowed).toBe(true);
    expect(limiter.consume("client-b")).toMatchObject({
      allowed: false,
      remaining: 0,
    });
  });

  test("limits /auth routes and returns Retry-After when exhausted", async () => {
    const limiter = new FixedWindowRateLimiter(1, 60);
    const app = new Elysia()
      .use(
        createRateLimitPlugin(limiter, () => "test-client"),
      )
      .post("/auth/login", () => ({ status: "accepted" }))
      .get("/health", () => ({ status: "ok" }));

    const firstResponse = await app.handle(
      new Request("http://localhost/auth/login", { method: "POST" }),
    );
    const limitedResponse = await app.handle(
      new Request("http://localhost/auth/login", { method: "POST" }),
    );
    const healthResponse = await app.handle(
      new Request("http://localhost/health"),
    );

    expect(firstResponse.status).toBe(200);
    expect(firstResponse.headers.get("RateLimit-Remaining")).toBe("0");
    expect(limitedResponse.status).toBe(429);
    expect(limitedResponse.headers.get("Retry-After")).toBeTruthy();
    expect(healthResponse.status).toBe(200);
  });
});
