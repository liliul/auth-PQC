import { describe, expect, test } from "bun:test";
import { AuditService } from "../../src/modules/audit/audit.service";
import type {
  AuditRepository,
} from "../../src/modules/audit/audit.repository";

describe("AuditService", () => {
  test("trims validation and limits user agent length", async () => {
    let recordedInput:
      | Parameters<AuditRepository["record"]>[0]
      | undefined;
    const repository = {
      async record(input: Parameters<AuditRepository["record"]>[0]) {
        recordedInput = input;
      },
      async list() {
        return [];
      },
    };
    const service = new AuditService(repository);

    await service.record({
      eventType: "auth.login.success",
      actorUserId: "user-id",
      outcome: "success",
      ipAddress: "127.0.0.1",
      userAgent: "x".repeat(600),
      details: { method: "password" },
    });

    expect(recordedInput).toEqual({
      eventType: "auth.login.success",
      actorUserId: "user-id",
      outcome: "success",
      ipAddress: "127.0.0.1",
      userAgent: "x".repeat(512),
      details: { method: "password" },
    });
  });

  test("rejects empty event types", async () => {
    const repository = {
      async record() {},
      async list() {
        return [];
      },
    };
    const service = new AuditService(repository);

    await expect(
      service.record({
        eventType: " ",
        outcome: "failure",
      }),
    ).rejects.toThrow("Audit event type must not be empty");
  });
});
