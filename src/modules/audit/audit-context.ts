import type { AuditRecorder } from "./audit.service";
import type { AuditEventInput } from "./audit.repository";

export type AuditRequestContext = {
  ipAddress: string | null;
  userAgent: string | null;
};

export function getAuditRequestContext(
  request: Request,
  server: { requestIP(request: Request): { address: string } | null } | null,
): AuditRequestContext {
  return {
    ipAddress: server?.requestIP(request)?.address ?? null,
    userAgent: request.headers.get("user-agent")?.slice(0, 512) ?? null,
  };
}

export async function recordAuditSafely(
  audit: AuditRecorder | undefined,
  input: AuditEventInput,
): Promise<void> {
  if (!audit) {
    return;
  }

  try {
    await audit.record(input);
  } catch (error) {
    console.error("Failed to persist audit event", {
      eventType: input.eventType,
      error,
    });
  }
}
