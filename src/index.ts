import { createApp } from "./app";
import { getEnvironment } from "./config/env";
import { createDatabaseClient } from "./database/client";
import { FixedWindowRateLimiter } from "./security/rate-limit/rate-limiter";

const env = getEnvironment();
const database = createDatabaseClient(env.DATABASE_URL);
const rateLimiter = new FixedWindowRateLimiter(
  env.AUTH_RATE_LIMIT_MAX_REQUESTS,
  env.AUTH_RATE_LIMIT_WINDOW_SECONDS,
);

const app = createApp(
  async () => {
    await database`SELECT 1`;
  },
  rateLimiter,
);

app.listen({
  hostname: "0.0.0.0",
  port: env.PORT,
});

console.log(`Quantum Auth API running at http://localhost:${env.PORT}`);
