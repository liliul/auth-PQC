type Environment = {
  NODE_ENV: "development" | "test" | "production";
  PORT: number;
  JWT_ISSUER: string;
  JWT_AUDIENCE: string;
};

function readPort(): number {
  const value = Number(Bun.env.PORT ?? "3000");
  return Number.isInteger(value) && value > 0 ? value : 3000;
}

export function getEnvironment(): Environment {
  const nodeEnv = Bun.env.NODE_ENV ?? "development";

  return {
    NODE_ENV:
      nodeEnv === "test" || nodeEnv === "production"
        ? nodeEnv
        : "development",
    PORT: readPort(),
    JWT_ISSUER: Bun.env.JWT_ISSUER ?? "quantum-auth-api",
    JWT_AUDIENCE: Bun.env.JWT_AUDIENCE ?? "quantum-admin",
  };
}
