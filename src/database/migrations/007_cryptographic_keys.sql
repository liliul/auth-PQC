CREATE TABLE cryptographic_keys (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  key_id varchar(160) NOT NULL UNIQUE,
  key_version integer NOT NULL CHECK (key_version > 0),
  provider varchar(40) NOT NULL,
  mode varchar(40) NOT NULL,
  status varchar(20) NOT NULL DEFAULT 'active',
  public_key_ref text,
  private_key_ref text,
  created_at timestamptz NOT NULL DEFAULT now(),
  activated_at timestamptz,
  retired_at timestamptz,
  CONSTRAINT cryptographic_keys_status_valid
    CHECK (status IN ('active', 'retiring', 'retired')),
  CONSTRAINT cryptographic_keys_provider_valid
    CHECK (provider IN ('classical', 'ml-dsa', 'ml-kem', 'slh-dsa')),
  CONSTRAINT cryptographic_keys_mode_valid
    CHECK (mode IN ('classical-only', 'pqc-only', 'hybrid')),
  UNIQUE (key_version, provider)
);

CREATE INDEX cryptographic_keys_status_created_idx
  ON cryptographic_keys (status, created_at DESC);
