CREATE TABLE mfa_secrets (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL UNIQUE REFERENCES users (id) ON DELETE CASCADE,
  secret text NOT NULL,
  enabled boolean NOT NULL DEFAULT false,
  last_used_time_step bigint,
  created_at timestamptz NOT NULL DEFAULT now(),
  confirmed_at timestamptz,
  CONSTRAINT mfa_secret_not_blank CHECK (length(trim(secret)) >= 16)
);

CREATE TABLE recovery_codes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  code_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  used_at timestamptz,
  CONSTRAINT recovery_code_hash_not_blank CHECK (length(trim(code_hash)) = 64)
);

CREATE UNIQUE INDEX recovery_codes_hash_unique ON recovery_codes (code_hash);
CREATE INDEX recovery_codes_active_user_idx
  ON recovery_codes (user_id)
  WHERE used_at IS NULL;
