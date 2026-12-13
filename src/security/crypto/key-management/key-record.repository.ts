import type { Sql } from "postgres";
import type { KeyRegistrationInput } from "./key-registration.service";

export type CryptoKeyRecord = {
  id: string;
  keyId: string;
  keyVersion: number;
  provider: "classical" | "ml-dsa" | "ml-kem" | "slh-dsa";
  mode: "classical-only" | "pqc-only" | "hybrid";
  status: "active" | "retiring" | "retired";
  publicKeyRef: string | null;
  privateKeyRef: string | null;
  createdAt: Date;
  activatedAt: Date | null;
  retiredAt: Date | null;
};

export class CryptoKeyRecordRepository {
  constructor(private readonly database: Sql) {}

  async register(input: {
    keyId: string;
    keyVersion: number;
    provider: "classical" | "ml-dsa";
    mode: "classical-only" | "pqc-only" | "hybrid";
    publicKeyRef: string | null;
  }): Promise<CryptoKeyRecord> {
    const [row] = await this.database<
      {
        id: string;
        key_id: string;
        key_version: number;
        provider: "classical" | "ml-dsa";
        mode: "classical-only" | "pqc-only" | "hybrid";
        status: "active" | "retiring" | "retired";
        public_key_ref: string | null;
        private_key_ref: string | null;
        created_at: Date;
        activated_at: Date | null;
        retired_at: Date | null;
      }[]
    >`
      INSERT INTO cryptographic_keys (
        key_id,
        key_version,
        provider,
        mode,
        status,
        public_key_ref,
        private_key_ref,
        activated_at
      )
      VALUES (
        ${input.keyId},
        ${input.keyVersion},
        ${input.provider},
        ${input.mode},
        'active',
        ${input.publicKeyRef},
        ${`env://${input.provider}:${input.keyVersion}`},
        now()
      )
      ON CONFLICT (key_id)
      DO UPDATE SET
        key_version = EXCLUDED.key_version,
        provider = EXCLUDED.provider,
        mode = EXCLUDED.mode,
        public_key_ref = EXCLUDED.public_key_ref,
        private_key_ref = EXCLUDED.private_key_ref,
        activated_at = COALESCE(
          cryptographic_keys.activated_at,
          now()
        )
      RETURNING id, key_id, key_version, provider, mode, status,
                public_key_ref, private_key_ref, created_at,
                activated_at, retired_at
    `;

    if (!row) {
      throw new Error("Cryptographic key insert did not return a row");
    }

    return this.mapRow(row);
  }

  async list(): Promise<CryptoKeyRecord[]> {
    const rows = await this.database<
      {
        id: string;
        key_id: string;
        key_version: number;
        provider: "classical" | "ml-dsa";
        mode: "classical-only" | "pqc-only" | "hybrid";
        status: "active" | "retiring" | "retired";
        public_key_ref: string | null;
        private_key_ref: string | null;
        created_at: Date;
        activated_at: Date | null;
        retired_at: Date | null;
      }[]
    >`
      SELECT id, key_id, key_version, provider, mode, status,
             public_key_ref, private_key_ref, created_at,
             activated_at, retired_at
      FROM cryptographic_keys
      ORDER BY created_at DESC, key_version DESC
    `;

    return rows.map((row) => this.mapRow(row));
  }

  async retire(keyId: string): Promise<boolean> {
    const rows = await this.database`
      UPDATE cryptographic_keys
      SET status = 'retired', retired_at = now()
      WHERE key_id = ${keyId}
        AND status != 'retired'
      RETURNING id
    `;
    return rows.length === 1;
  }

  private mapRow(row: {
    id: string;
    key_id: string;
    key_version: number;
    provider: "classical" | "ml-dsa";
    mode: "classical-only" | "pqc-only" | "hybrid";
    status: "active" | "retiring" | "retired";
    public_key_ref: string | null;
    private_key_ref: string | null;
    created_at: Date;
    activated_at: Date | null;
    retired_at: Date | null;
  }): CryptoKeyRecord {
    return {
      id: row.id,
      keyId: row.key_id,
      keyVersion: row.key_version,
      provider: row.provider,
      mode: row.mode,
      status: row.status,
      publicKeyRef: row.public_key_ref,
      privateKeyRef: row.private_key_ref,
      createdAt: row.created_at,
      activatedAt: row.activated_at,
      retiredAt: row.retired_at,
    };
  }
}
