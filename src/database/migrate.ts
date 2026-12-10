import type { Sql } from "postgres";

const migrationsDirectory = `${import.meta.dir}/migrations`;
const migrationNamePattern = /^\d{3}_[a-z0-9_]+$/;

export async function runMigrations(database: Sql): Promise<string[]> {
  const migrationFiles: string[] = [];

  for await (const file of new Bun.Glob("*.sql").scan({
    cwd: migrationsDirectory,
  })) {
    migrationFiles.push(file);
  }

  migrationFiles.sort();

  if (migrationFiles.length === 0) {
    throw new Error(`No SQL migrations found in ${migrationsDirectory}`);
  }

  const appliedMigrations: string[] = [];

  for (const file of migrationFiles) {
    const version = file.slice(0, -".sql".length);
    if (!migrationNamePattern.test(version)) {
      throw new Error(`Invalid migration filename: ${file}`);
    }

    const wasApplied = await database.begin(async (transaction) => {
      await transaction`SELECT pg_advisory_xact_lock(hashtext('auth-pqc:migrations'))`;
      const [migrationTable] = await transaction`
        SELECT to_regclass('schema_migrations') AS name
      `;
      if (!migrationTable?.name) {
        await transaction`
          CREATE TABLE schema_migrations (
            version text PRIMARY KEY,
            applied_at timestamptz NOT NULL DEFAULT now()
          )
        `;
      }

      const existing = await transaction`
        SELECT version FROM schema_migrations WHERE version = ${version}
      `;
      if (existing.length > 0) {
        return false;
      }

      const migrationSql = await Bun.file(
        `${migrationsDirectory}/${file}`,
      ).text();
      if (migrationSql.trim().length === 0) {
        throw new Error(`Migration is empty: ${file}`);
      }

      await transaction.unsafe(migrationSql);
      await transaction`
        INSERT INTO schema_migrations (version) VALUES (${version})
      `;
      return true;
    });

    if (wasApplied) {
      appliedMigrations.push(version);
    }
  }

  return appliedMigrations;
}
