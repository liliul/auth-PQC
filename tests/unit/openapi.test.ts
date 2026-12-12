import { describe, expect, test } from "bun:test";
import { createApp } from "../../src/app";
import { FixedWindowRateLimiter } from "../../src/security/rate-limit/rate-limiter";

describe("OpenAPI documentation", () => {
  const app = createApp(
    async () => {},
    new FixedWindowRateLimiter(10, 60),
  );

  test("serves the Swagger UI page", async () => {
    const response = await app.handle(
      new Request("http://localhost/openapi"),
    );

    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("text/html");
  });

  test("serves an OpenAPI 3 JSON document with bearer auth", async () => {
    const response = await app.handle(
      new Request("http://localhost/openapi/json"),
    );
    const document = await response.json() as {
      openapi: string;
      info: { title: string };
      components: {
        securitySchemes: Record<string, unknown>;
      };
    };

    expect(response.status).toBe(200);
    expect(document.openapi).toStartWith("3.");
    expect(document.info.title).toBe("Quantum Auth API");
    expect(document.components.securitySchemes.bearerAuth).toBeDefined();
  });
});
