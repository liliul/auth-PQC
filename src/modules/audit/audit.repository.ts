import type { Sql } from "postgres";

export type AuditEventInput = {
  eventType: string;
  actorUserId?: string | null;
  sessionId?: string | null;
  outcome: "success" | "failure" | "denied";
  ipAddress?: string | null;
  userAgent?: string | null;
  details?: Record<string, unknown>;
};

export type AuditLog = AuditEventInput & {
  id: string;
  createdAt: Date;
};

export class AuditRepository {
  constructor(private readonly database: Sql) {}

  async record(input: AuditEventInput): Promise<void> {
    await this.database`
      INSERT INTO audit_logs (
        event_type,
        actor_user_id,
        session_id,
        outcome,
        ip_address,
        user_agent,
        details
      )
      VALUES (
        ${input.eventType},
        ${input.actorUserId ?? null}::uuid,
        ${input.sessionId ?? null}::uuid,
        ${input.outcome},
        ${input.ipAddress ?? null},
        ${input.userAgent ?? null},
        ${JSON.stringify(input.details ?? {})}::jsonb
      )
    `;
  }

  async list(limit = 100, offset = 0): Promise<AuditLog[]> {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 1_000) {
      throw new Error("Audit log limit must be between 1 and 1000");
    }
    if (!Number.isSafeInteger(offset) || offset < 0) {
      throw new Error("Audit log offset must be non-negative");
    }

    const rows = await this.database<
      {
        id: string;
        event_type: string;
        actor_user_id: string | null;
        session_id: string | null;
        outcome: "success" | "failure" | "denied";
        ip_address: string | null;
        user_agent: string | null;
        details: Record<string, unknown> | string;
        created_at: Date;
      }[]
    >`
      SELECT id, event_type, actor_user_id, session_id, outcome,
             ip_address, user_agent, details, created_at
      FROM audit_logs
      ORDER BY created_at DESC, id DESC
      LIMIT ${limit}
      OFFSET ${offset}
    `;

    return rows.map((row) => ({
      id: row.id,
      eventType: row.event_type,
      actorUserId: row.actor_user_id,
      sessionId: row.session_id,
      outcome: row.outcome,
      ipAddress: row.ip_address,
      userAgent: row.user_agent,
      details: this.normalizeDetails(row.details),
      createdAt: row.created_at,
    }));
  }

  private normalizeDetails(
    details: Record<string, unknown> | string,
  ): Record<string, unknown> {
    if (typeof details === "object" && details !== null) {
      return details;
    }

    try {
      const parsed = JSON.parse(details);
      return parsed !== null && typeof parsed === "object" ? parsed : {};
    } catch {
      return {};
    }
  }
}
