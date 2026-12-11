export type JwtConfiguration = {
  secret: string;
  issuer: string;
  audience: string;
  accessTokenTtlSeconds: number;
};

function parseDurationSeconds(value: string): number {
  const match = /^([1-9]\d*)(s|m|h|d)$/.exec(value);
  if (!match) {
    throw new Error("ACCESS_TOKEN_TTL must be a positive duration such as 15m");
  }

  const amount = Number(match[1]);
  const unitSeconds = {
    s: 1,
    m: 60,
    h: 3_600,
    d: 86_400,
  }[match[2] as "s" | "m" | "h" | "d"];
  const durationSeconds = amount * unitSeconds;

  if (!Number.isSafeInteger(durationSeconds)) {
    throw new Error("ACCESS_TOKEN_TTL exceeds the supported duration");
  }

  return durationSeconds;
}

export function getJwtConfiguration(
  environment: Record<string, string | undefined> = Bun.env,
): JwtConfiguration {
  const secret = environment.JWT_SECRET;
  if (!secret) {
    throw new Error("JWT_SECRET must be configured before enabling access tokens");
  }

  if (new TextEncoder().encode(secret).byteLength < 32) {
    throw new Error("JWT_SECRET must contain at least 32 bytes");
  }

  return {
    secret,
    issuer: environment.JWT_ISSUER ?? "quantum-auth-api",
    audience: environment.JWT_AUDIENCE ?? "quantum-admin",
    accessTokenTtlSeconds: parseDurationSeconds(
      environment.ACCESS_TOKEN_TTL ?? "15m",
    ),
  };
}
