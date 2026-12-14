CREATE TABLE crypto_migration_state (
  id smallint PRIMARY KEY DEFAULT 1,
  current_mode varchar(40) NOT NULL
    CHECK (current_mode IN ('classical-only', 'hybrid', 'pqc-only')),
  target_mode varchar(40) NOT NULL
    CHECK (target_mode IN ('classical-only', 'hybrid', 'pqc-only')),
  status varchar(30) NOT NULL
    CHECK (status IN ('planned', 'in_progress', 'completed', 'blocked')),
  current_key_id varchar(160),
  target_key_id varchar(160),
  reason text,
  started_at timestamptz,
  completed_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT crypto_migration_singleton CHECK (id = 1)
);

INSERT INTO crypto_migration_state (
  id,
  current_mode,
  target_mode,
  status,
  reason
)
VALUES (
  1,
  'classical-only',
  'hybrid',
  'planned',
  'Migration to hybrid signature mode requires ML-DSA key interoperability.'
)
ON CONFLICT (id) DO NOTHING;
