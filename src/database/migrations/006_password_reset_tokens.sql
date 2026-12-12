CREATE TABLE password_reset_tokens (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  token_hash text NOT NULL UNIQUE,
  expires_at timestamptz NOT NULL,
  used_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT password_reset_token_hash_not_blank
    CHECK (length(token_hash) = 64),
  CONSTRAINT password_reset_expiration_after_creation
    CHECK (expires_at > created_at)
);

CREATE INDEX password_reset_tokens_active_user_idx
  ON password_reset_tokens (user_id)
  WHERE used_at IS NULL;
