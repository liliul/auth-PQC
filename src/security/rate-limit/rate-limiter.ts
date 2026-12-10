type WindowEntry = {
  count: number;
  resetsAt: number;
};

export type RateLimitDecision = {
  allowed: boolean;
  limit: number;
  remaining: number;
  retryAfterSeconds: number;
};

export class FixedWindowRateLimiter {
  private readonly windows = new Map<string, WindowEntry>();
  private readonly windowMilliseconds: number;

  constructor(
    private readonly limit: number,
    windowSeconds: number,
    private readonly maximumTrackedKeys = 10_000,
    private readonly now: () => number = Date.now,
  ) {
    if (!Number.isSafeInteger(limit) || limit <= 0) {
      throw new Error("Rate limit must be a positive integer");
    }

    if (!Number.isSafeInteger(windowSeconds) || windowSeconds <= 0) {
      throw new Error("Rate limit window must be a positive integer");
    }

    if (!Number.isSafeInteger(maximumTrackedKeys) || maximumTrackedKeys <= 0) {
      throw new Error("Maximum tracked rate-limit keys must be a positive integer");
    }

    this.windowMilliseconds = windowSeconds * 1_000;
  }

  consume(key: string): RateLimitDecision {
    if (!key) {
      throw new Error("Rate limit key must not be empty");
    }

    const now = this.now();
    const current = this.windows.get(key);

    if (current && current.resetsAt > now) {
      if (current.count >= this.limit) {
        return {
          allowed: false,
          limit: this.limit,
          remaining: 0,
          retryAfterSeconds: this.retryAfter(current.resetsAt, now),
        };
      }

      current.count += 1;
      return {
        allowed: true,
        limit: this.limit,
        remaining: this.limit - current.count,
        retryAfterSeconds: this.retryAfter(current.resetsAt, now),
      };
    }

    if (!current && this.windows.size >= this.maximumTrackedKeys) {
      this.removeExpiredWindows(now);

      if (this.windows.size >= this.maximumTrackedKeys) {
        const nextReset = Math.min(
          ...Array.from(this.windows.values(), (entry) => entry.resetsAt),
        );
        return {
          allowed: false,
          limit: this.limit,
          remaining: 0,
          retryAfterSeconds: this.retryAfter(nextReset, now),
        };
      }
    }

    const resetsAt = now + this.windowMilliseconds;
    this.windows.set(key, { count: 1, resetsAt });

    return {
      allowed: true,
      limit: this.limit,
      remaining: this.limit - 1,
      retryAfterSeconds: this.retryAfter(resetsAt, now),
    };
  }

  private removeExpiredWindows(now: number): void {
    for (const [key, entry] of this.windows) {
      if (entry.resetsAt <= now) {
        this.windows.delete(key);
      }
    }
  }

  private retryAfter(resetsAt: number, now: number): number {
    return Math.max(1, Math.ceil((resetsAt - now) / 1_000));
  }
}
