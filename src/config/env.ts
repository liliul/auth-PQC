type Environment = {
  NODE_ENV: "development" | "test" | "production";
  PORT: number;
  DATABASE_URL: string;
  JWT_ISSUER: string;
  JWT_AUDIENCE: string;
  AUTH_MAX_FAILED_ATTEMPTS: number;
  AUTH_LOCKOUT_SECONDS: number;
  AUTH_RATE_LIMIT_MAX_REQUESTS: number;
  AUTH_RATE_LIMIT_WINDOW_SECONDS: number;
};

function readPort(): number {
  const value = Number(Bun.env.PORT ?? "3000");
  return Number.isInteger(value) && value > 0 ? value : 3000;
}

function readDatabaseUrl(): string {
  const value = Bun.env.DATABASE_URL;

  if (!value) {
    throw new Error("DATABASE_URL must be configured");
  }

  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error("DATABASE_URL must be a valid PostgreSQL connection URL");
  }

  if (url.protocol !== "postgres:" && url.protocol !== "postgresql:") {
    throw new Error("DATABASE_URL must use the postgres or postgresql protocol");
  }

  return value;
}

function readPositiveInteger(name: string, defaultValue: number): number {
  const value = Number(Bun.env[name] ?? defaultValue);

  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new Error(`${name} must be a positive integer`);
  }

  return value;
}

export function getEnvironment(): Environment {
  const nodeEnv = Bun.env.NODE_ENV ?? "development";

  return {
    NODE_ENV:
      nodeEnv === "test" || nodeEnv === "production"
        ? nodeEnv
        : "development",
    PORT: readPort(),
    DATABASE_URL: readDatabaseUrl(),
    JWT_ISSUER: Bun.env.JWT_ISSUER ?? "quantum-auth-api",
    JWT_AUDIENCE: Bun.env.JWT_AUDIENCE ?? "quantum-admin",
    AUTH_MAX_FAILED_ATTEMPTS: readPositiveInteger(
      "AUTH_MAX_FAILED_ATTEMPTS",
      5,
    ),
    AUTH_LOCKOUT_SECONDS: readPositiveInteger("AUTH_LOCKOUT_SECONDS", 900),
    AUTH_RATE_LIMIT_MAX_REQUESTS: readPositiveInteger(
      "AUTH_RATE_LIMIT_MAX_REQUESTS",
      10,
    ),
    AUTH_RATE_LIMIT_WINDOW_SECONDS: readPositiveInteger(
      "AUTH_RATE_LIMIT_WINDOW_SECONDS",
      60,
    ),
  };
}
