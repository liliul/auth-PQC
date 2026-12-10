import { getEnvironment } from "../config/env";
import { createDatabaseClient } from "./client";
import { runMigrations } from "./migrate";

const database = createDatabaseClient(getEnvironment().DATABASE_URL);

try {
  const appliedMigrations = await runMigrations(database);

  if (appliedMigrations.length === 0) {
    console.log("Database schema is up to date.");
  } else {
    for (const migration of appliedMigrations) {
      console.log(`Applied migration: ${migration}`);
    }
  }
} finally {
  await database.end();
}
