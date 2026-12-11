import { Elysia } from "elysia";
import { FixedWindowRateLimiter } from "./rate-limiter";

type ClientAddressResolver = (
  request: Request,
  serverAddress: () => string | null,
) => string | null;

export function createRateLimitPlugin(
  limiter: FixedWindowRateLimiter,
  resolveClientAddress: ClientAddressResolver = (_request, serverAddress) =>
    serverAddress() ?? "unknown",
) {
  return new Elysia({ name: "auth-rate-limit" }).onBeforeHandle(
    { as: "global" },
    ({ request, server, set }) => {
      const { pathname } = new URL(request.url);
      if (!pathname.startsWith("/auth/")) {
        return;
      }

      const clientAddress = resolveClientAddress(
        request,
        () => server?.requestIP(request)?.address ?? null,
      );
      if (!clientAddress) {
        set.status = 503;
        return { error: "Client address unavailable" };
      }

      const decision = limiter.consume(clientAddress);
      set.headers["RateLimit-Limit"] = String(decision.limit);
      set.headers["RateLimit-Remaining"] = String(decision.remaining);

      if (!decision.allowed) {
        set.status = 429;
        set.headers["Retry-After"] = String(decision.retryAfterSeconds);
        return { error: "Too many requests" };
      }
    },
  );
}
