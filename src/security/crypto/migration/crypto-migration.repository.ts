import type { Sql } from "postgres";
import type {
  CryptoMigrationState,
  CryptoMigrationStore,
} from "./crypto-migration.service";

type MigrationRow = {
  current_mode: CryptoMigrationState["currentMode"];
  target_mode: CryptoMigrationState["targetMode"];
  status: CryptoMigrationState["status"];
  current_key_id: string | null;
  target_key_id: string | null;
  reason: string | null;
};

export class CryptoMigrationRepository implements CryptoMigrationStore {
  constructor(private readonly database: Sql) {}

  async get(): Promise<CryptoMigrationState | null> {
    const [row] = await this.database<MigrationRow[]>`
      SELECT current_mode, target_mode, status,
             current_key_id, target_key_id, reason
      FROM crypto_migration_state
      WHERE id = 1
    `;
    return row
      ? {
          currentMode: row.current_mode,
          targetMode: row.target_mode,
          status: row.status,
          currentKeyId: row.current_key_id,
          targetKeyId: row.target_key_id,
          reason: row.reason,
        }
      : null;
  }

  async set(state: CryptoMigrationState): Promise<CryptoMigrationState> {
    const [row] = await this.database<MigrationRow[]>`
      UPDATE crypto_migration_state
      SET
        current_mode = ${state.currentMode},
        target_mode = ${state.targetMode},
        status = ${state.status},
        current_key_id = ${state.currentKeyId},
        target_key_id = ${state.targetKeyId},
        reason = ${state.reason},
        started_at = CASE
          WHEN ${state.status} = 'in_progress' THEN COALESCE(started_at, now())
          ELSE started_at
        END,
        completed_at = CASE
          WHEN ${state.status} = 'completed' THEN now()
          ELSE completed_at
        END,
        updated_at = now()
      WHERE id = 1
      RETURNING current_mode, target_mode, status,
                current_key_id, target_key_id, reason
    `;

    if (!row) {
      throw new Error("Crypto migration state could not be updated");
    }

    return {
      currentMode: row.current_mode,
      targetMode: row.target_mode,
      status: row.status,
      currentKeyId: row.current_key_id,
      targetKeyId: row.target_key_id,
      reason: row.reason,
    };
  }
}
