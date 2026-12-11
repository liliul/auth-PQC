import type {
  AuditEventInput,
  AuditRepository,
} from "./audit.repository";

export interface AuditRecorder {
  record(input: AuditEventInput): Promise<void>;
  list(limit?: number, offset?: number): Promise<
    Array<AuditEventInput & { id: string; createdAt: Date }>
  >;
}

export class AuditService implements AuditRecorder {
  constructor(private readonly repository: AuditRecorder) {}

  async record(input: AuditEventInput): Promise<void> {
    if (!input.eventType.trim()) {
      throw new Error("Audit event type must not be empty");
    }
    if (input.eventType.length > 120) {
      throw new Error("Audit event type exceeds 120 characters");
    }

    return this.repository.record({
      ...input,
      ipAddress: this.normalizeIpAddress(input.ipAddress),
      userAgent: input.userAgent?.slice(0, 512),
    });
  }

  list(limit = 100, offset = 0) {
    return this.repository.list(limit, offset);
  }

  private normalizeIpAddress(ipAddress?: string | null): string | null {
    if (!ipAddress) {
      return null;
    }
    if (ipAddress.length > 45) {
      return null;
    }
    return ipAddress;
  }
}
