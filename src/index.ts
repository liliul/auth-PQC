import { createApp } from "./app";
import { getEnvironment } from "./config/env";
import { createDatabaseClient } from "./database/client";
import { FixedWindowRateLimiter } from "./security/rate-limit/rate-limiter";
import { UsersRepository } from "./modules/users/users.repository";
import { PasswordService } from "./modules/password/password.service";
import { AuthenticationService } from "./modules/auth/authentication.service";
import { SessionsRepository } from "./modules/sessions/sessions.repository";
import { SessionAuthenticationService } from "./modules/auth/session-authentication.service";
import { getJwtConfiguration } from "./config/jwt";
import { AccessTokenService } from "./security/jwt/access-token.service";
import { RefreshTokenRepository } from "./modules/tokens/refresh-token.repository";
import { RefreshTokenService } from "./modules/tokens/refresh-token.service";

const env = getEnvironment();
const database = createDatabaseClient(env.DATABASE_URL);
const rateLimiter = new FixedWindowRateLimiter(
  env.AUTH_RATE_LIMIT_MAX_REQUESTS,
  env.AUTH_RATE_LIMIT_WINDOW_SECONDS,
);
const users = new UsersRepository(database);
const passwords = new PasswordService();
const credentials = await AuthenticationService.create(users, passwords, {
  maximumFailedAttempts: env.AUTH_MAX_FAILED_ATTEMPTS,
  lockoutSeconds: env.AUTH_LOCKOUT_SECONDS,
});
const sessions = new SessionsRepository(database);
const accessTokens = new AccessTokenService(getJwtConfiguration());
const refreshTokens = new RefreshTokenService(
  new RefreshTokenRepository(database),
);
const authentication = new SessionAuthenticationService(
  credentials,
  sessions,
  accessTokens,
  refreshTokens,
  env.REFRESH_TOKEN_TTL_SECONDS,
);

const app = createApp(
  async () => {
    await database`SELECT 1`;
  },
  rateLimiter,
  authentication,
  authentication,
);

app.listen({
  hostname: "0.0.0.0",
  port: env.PORT,
});

console.log(`Quantum Auth API running at http://localhost:${env.PORT}`);
