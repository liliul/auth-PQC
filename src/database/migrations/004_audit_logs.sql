CREATE TABLE audit_logs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  event_type varchar(120) NOT NULL,
  actor_user_id uuid REFERENCES users (id) ON DELETE SET NULL,
  session_id uuid,
  outcome varchar(20) NOT NULL,
  ip_address varchar(45),
  user_agent varchar(512),
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT audit_logs_event_type_not_blank
    CHECK (length(trim(event_type)) > 0),
  CONSTRAINT audit_logs_outcome_valid
    CHECK (outcome IN ('success', 'failure', 'denied'))
);

CREATE INDEX audit_logs_created_at_idx
  ON audit_logs (created_at DESC);
CREATE INDEX audit_logs_actor_created_at_idx
  ON audit_logs (actor_user_id, created_at DESC);
CREATE INDEX audit_logs_event_created_at_idx
  ON audit_logs (event_type, created_at DESC);
