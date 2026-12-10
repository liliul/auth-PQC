import { describe, expect, test } from "bun:test";
import { createApp } from "../../src/app";

describe("API initialization", () => {
  test("returns API status", async () => {
    const response = await createApp().handle(
      new Request("http://localhost/"),
    );

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      name: "Quantum Auth API",
      status: "initialized",
    });
  });

  test("returns health status", async () => {
    const response = await createApp().handle(
      new Request("http://localhost/health"),
    );

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({
      status: "ok",
    });
  });
});
