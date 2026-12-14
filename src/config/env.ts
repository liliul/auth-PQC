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
  REFRESH_TOKEN_TTL_SECONDS: number;
  CRYPTO_PROVIDER: "classical" | "ml-dsa";
  CRYPTO_KEY_VERSION: number;
  CRYPTO_MODE: "classical-only" | "pqc-only" | "hybrid";
  BOOTSTRAP_SUPER_ADMIN_EMAIL: string | null;
  BOOTSTRAP_SUPER_ADMIN_PASSWORD: string | null;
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

function readCryptoKeyVersion(): number {
  const value = Bun.env.CRYPTO_KEY_VERSION ?? "1";
  const match = /^v([1-9]\d*)$/i.exec(value);
  const numericValue = match ? Number(match[1]) : Number(value);

  if (!Number.isSafeInteger(numericValue) || numericValue <= 0) {
    throw new Error("CRYPTO_KEY_VERSION must be a positive integer or v1-style version");
  }

  return numericValue;
}

function readCryptoProvider(): "classical" | "ml-dsa" {
  const provider = Bun.env.CRYPTO_PROVIDER ?? "classical";
  if (provider === "ml-dsa") {
    return "ml-dsa";
  }
  if (provider === "classical") {
    return "classical";
  }
  throw new Error(
    "CRYPTO_PROVIDER must be classical or ml-dsa; ML-KEM and SLH-DSA are not implemented",
  );
}

function readCryptoMode(): "classical-only" | "pqc-only" | "hybrid" {
  const mode = Bun.env.CRYPTO_MODE ?? "classical-only";
  if (
    mode === "classical-only" ||
    mode === "pqc-only" ||
    mode === "hybrid"
  ) {
    return mode;
  }
  throw new Error(
    "CRYPTO_MODE must be classical-only, pqc-only or hybrid",
  );
}

function readBootstrapValue(
  name: "BOOTSTRAP_SUPER_ADMIN_EMAIL" | "BOOTSTRAP_SUPER_ADMIN_PASSWORD",
): string | null {
  const value = Bun.env[name]?.trim();
  return value ? value : null;
}

function readDurationSeconds(name: string, defaultValue: string): number {
  const match = /^([1-9]\d*)(s|m|h|d)$/.exec(
    Bun.env[name] ?? defaultValue,
  );
  if (!match) {
    throw new Error(`${name} must be a positive duration such as 7d`);
  }

  const amount = Number(match[1]);
  const unitSeconds = {
    s: 1,
    m: 60,
    h: 3_600,
    d: 86_400,
  }[match[2] as "s" | "m" | "h" | "d"];
  const seconds = amount * unitSeconds;

  if (!Number.isSafeInteger(seconds)) {
    throw new Error(`${name} exceeds the supported duration`);
  }

  return seconds;
}

export function getEnvironment(): Environment {
  const nodeEnv = Bun.env.NODE_ENV ?? "development";
  const cryptoProvider = readCryptoProvider();
  const cryptoMode = readCryptoMode();

  if (cryptoMode === "classical-only" && cryptoProvider !== "classical") {
    throw new Error(
      "classical-only mode requires CRYPTO_PROVIDER=classical",
    );
  }
  if (cryptoMode === "hybrid" && cryptoProvider !== "ml-dsa") {
    throw new Error(
      "hybrid mode requires CRYPTO_PROVIDER=ml-dsa",
    );
  }
  if (cryptoMode === "pqc-only") {
    throw new Error(
      "pqc-only mode is not available without an interoperable PQC JOSE/JWT provider",
    );
  }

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
    REFRESH_TOKEN_TTL_SECONDS: readDurationSeconds(
      "REFRESH_TOKEN_TTL",
      "7d",
    ),
    CRYPTO_PROVIDER: cryptoProvider,
    CRYPTO_KEY_VERSION: readCryptoKeyVersion(),
    CRYPTO_MODE: cryptoMode,
    BOOTSTRAP_SUPER_ADMIN_EMAIL: readBootstrapValue(
      "BOOTSTRAP_SUPER_ADMIN_EMAIL",
    ),
    BOOTSTRAP_SUPER_ADMIN_PASSWORD: readBootstrapValue(
      "BOOTSTRAP_SUPER_ADMIN_PASSWORD",
    ),
  };
}
