import { createApp } from "./app";
import { getEnvironment } from "./config/env";
import { createDatabaseClient } from "./database/client";

const env = getEnvironment();
const database = createDatabaseClient(env.DATABASE_URL);

const app = createApp(async () => {
  await database`SELECT 1`;
});

app.listen({
  hostname: "0.0.0.0",
  port: env.PORT,
});

console.log(`Quantum Auth API running at http://localhost:${env.PORT}`);
