-- Agent SOC: initial schema (Phase 0 design reference).
-- Phase 1 turns this into Alembic migrations; after that the migrations are authoritative.
-- Verified against PostgreSQL 17 by verify_phase0.py. Rationale: DATABASE_DESIGN.md.
--
-- Conventions
--   * Tenant tables carry org_id, a UNIQUE (org_id, id), and composite foreign keys, so a
--     row cannot reference another tenant's row even if application code is wrong.
--   * Row-level security is enabled and forced; the tenant comes from the transaction-local
--     setting app.org_id. If it is unset, no rows match.
--   * Services connect as asoc_api, asoc_gateway or asoc_worker. None owns tables.

CREATE ROLE asoc_api     LOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE asoc_gateway LOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE asoc_worker  LOGIN NOSUPERUSER NOBYPASSRLS;
-- Owns only the three cross-tenant lookup functions below. FORCE ROW LEVEL SECURITY also binds
-- the table owner, so without BYPASSRLS on this role those functions would return nothing.
CREATE ROLE asoc_lookup  NOLOGIN NOSUPERUSER BYPASSRLS;

CREATE FUNCTION current_org() RETURNS uuid LANGUAGE sql STABLE
  AS $$ SELECT nullif(current_setting('app.org_id', true), '')::uuid $$;
CREATE FUNCTION current_app_user() RETURNS uuid LANGUAGE sql STABLE
  AS $$ SELECT nullif(current_setting('app.user_id', true), '')::uuid $$;

-- ---------------------------------------------------------------- identity
CREATE TABLE organisations (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name        text NOT NULL,
  slug        text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  settings    jsonb NOT NULL DEFAULT '{}',          -- retention, risk thresholds, payload capture
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (                                 -- global: one person may join several orgs
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email          text NOT NULL,
  password_hash  text NOT NULL,                      -- argon2id
  display_name   text NOT NULL,
  disabled_at    timestamptz,
  created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_email_uq ON users (lower(email));

CREATE TABLE memberships (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      uuid NOT NULL REFERENCES organisations(id),
  user_id     uuid NOT NULL REFERENCES users(id),
  role        text NOT NULL CHECK (role IN ('owner','admin','analyst','approver','viewer')),
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, user_id)
);

CREATE TABLE user_sessions (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id       uuid NOT NULL,
  org_id        uuid NOT NULL,                       -- a session works in one organisation
  token_hash    bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_seen_at  timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz NOT NULL,
  revoked_at    timestamptz,
  FOREIGN KEY (org_id, user_id) REFERENCES memberships (org_id, user_id) ON DELETE CASCADE
);
CREATE INDEX user_sessions_user ON user_sessions (org_id, user_id);

-- ---------------------------------------------------------------- registry
CREATE TABLE agents (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id            uuid NOT NULL REFERENCES organisations(id),
  name              text NOT NULL,
  agent_type        text NOT NULL,
  framework         text NOT NULL,
  owner_user_id     uuid NOT NULL,
  integration_mode  text NOT NULL DEFAULT 'monitoring_only'
                    CHECK (integration_mode IN ('monitoring_only','enforcement')),
  status            text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','retired')),
  risk_profile      text NOT NULL DEFAULT 'medium' CHECK (risk_profile IN ('low','medium','high')),
  metadata          jsonb NOT NULL DEFAULT '{}',
  is_demo           boolean NOT NULL DEFAULT false,
  last_activity_at  timestamptz,
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id),
  UNIQUE (org_id, name),
  FOREIGN KEY (org_id, owner_user_id) REFERENCES memberships (org_id, user_id)
);

CREATE TABLE agent_api_keys (                        -- several live keys per agent allow rotation
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      uuid NOT NULL,
  agent_id    uuid NOT NULL,
  prefix      text NOT NULL UNIQUE,
  key_hash    bytea NOT NULL CHECK (length(key_hash) = 32),   -- SHA-256 of a 256-bit random key
  scopes      text[] NOT NULL CHECK (scopes <@ ARRAY['events:write','gateway:invoke']),
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz,
  revoked_at  timestamptz,
  UNIQUE (org_id, id),
  FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id)
);

CREATE TABLE tools (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id           uuid NOT NULL REFERENCES organisations(id),
  name             text NOT NULL,
  version          integer NOT NULL DEFAULT 1,
  action_class     text NOT NULL
                   CHECK (action_class IN ('read','write','delete','execute','transmit','admin')),
  args_schema      jsonb NOT NULL,                   -- JSON Schema enforced by the gateway
  resource_arg     text,                             -- which argument names the resource
  adapter          text,                             -- NULL: no gateway adapter, monitor only
  is_sensitive     boolean NOT NULL DEFAULT false,
  is_idempotent    boolean NOT NULL DEFAULT false,
  timeout_ms       integer NOT NULL DEFAULT 10000 CHECK (timeout_ms BETWEEN 1 AND 300000),
  created_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id),
  UNIQUE (org_id, name, version)
);

CREATE TABLE agent_permissions (                     -- also the agent's tool inventory
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id            uuid NOT NULL,
  agent_id          uuid NOT NULL,
  tool_id           uuid NOT NULL,
  route             text NOT NULL CHECK (route IN ('gateway','direct')),
  effect            text NOT NULL CHECK (effect IN ('allow','deny','require_approval')),
  resource_pattern  text NOT NULL DEFAULT '**',
  valid_from        timestamptz NOT NULL DEFAULT now(),
  valid_until       timestamptz,
  granted_by        uuid NOT NULL,
  revoked_at        timestamptz,
  created_at        timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id),
  CHECK (valid_until IS NULL OR valid_until > valid_from),
  FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id),
  FOREIGN KEY (org_id, tool_id)  REFERENCES tools (org_id, id),
  FOREIGN KEY (org_id, granted_by) REFERENCES memberships (org_id, user_id)
);
CREATE INDEX agent_permissions_lookup ON agent_permissions (org_id, agent_id, tool_id)
  WHERE revoked_at IS NULL;

-- ---------------------------------------------------------------- telemetry
CREATE TABLE agent_sessions (
  id             uuid NOT NULL,                      -- generated by the client
  org_id         uuid NOT NULL,
  agent_id       uuid NOT NULL,
  task_scope     jsonb NOT NULL DEFAULT '{}',
  started_at     timestamptz NOT NULL,
  ended_at       timestamptz,
  last_event_at  timestamptz NOT NULL,
  PRIMARY KEY (org_id, id),
  UNIQUE (org_id, agent_id, id),
  FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id)
);

CREATE TABLE security_events (                       -- append-only, except processing columns
  id                   uuid NOT NULL,                -- client event_id; unique within a tenant
  org_id               uuid NOT NULL,
  ingest_seq           bigint GENERATED ALWAYS AS IDENTITY,
  agent_id             uuid NOT NULL,
  session_id           uuid NOT NULL,
  execution_id         uuid NOT NULL,
  parent_event_id      uuid,                         -- no FK: a parent may arrive later or never
  sequence             integer NOT NULL CHECK (sequence >= 0),
  event_type           text NOT NULL,
  schema_version       text NOT NULL,
  reporter             text NOT NULL CHECK (reporter IN ('sdk','gateway')),
  occurred_at          timestamptz NOT NULL,         -- claimed by the reporter
  received_at          timestamptz NOT NULL DEFAULT now(),
  tool_name            text,
  resource             text,
  destination_host     text,
  data_classification  text NOT NULL DEFAULT 'unknown'
      CHECK (data_classification IN ('public','internal','confidential','restricted','unknown')),
  source_trust         text NOT NULL DEFAULT 'unknown'
      CHECK (source_trust IN ('trusted','untrusted','unknown')),
  status               text CHECK (status IN ('ok','error','timeout','denied','cancelled')),
  duration_ms          integer CHECK (duration_ms >= 0),
  enforcement_outcome  text NOT NULL DEFAULT 'not_enforced'
      CHECK (enforcement_outcome IN ('not_enforced','allowed','blocked','pending_approval')),
  content_hash         bytea NOT NULL CHECK (length(content_hash) = 32),
  redaction_count      integer NOT NULL DEFAULT 0,
  processing_status    text NOT NULL DEFAULT 'pending'
      CHECK (processing_status IN ('pending','processed','failed')),
  processing_attempts  integer NOT NULL DEFAULT 0,
  processed_at         timestamptz,
  PRIMARY KEY (org_id, id),
  UNIQUE (org_id, ingest_seq),
  -- Only the gateway can assert that an action was allowed or blocked.
  CHECK (reporter = 'gateway' OR enforcement_outcome = 'not_enforced'),
  FOREIGN KEY (org_id, agent_id, session_id) REFERENCES agent_sessions (org_id, agent_id, id)
);
CREATE INDEX security_events_session  ON security_events (org_id, session_id, ingest_seq);
CREATE INDEX security_events_recent   ON security_events (org_id, received_at DESC);
CREATE INDEX security_events_agent    ON security_events (org_id, agent_id, received_at DESC);
CREATE INDEX security_events_pending  ON security_events (org_id, received_at) WHERE processing_status = 'pending';

CREATE TABLE event_payloads (                        -- redacted; purged by retention, event row stays
  org_id       uuid NOT NULL,
  event_id     uuid NOT NULL,
  event        jsonb NOT NULL,               -- the whole event, so its hash can be recomputed
  purge_after  timestamptz NOT NULL,
  PRIMARY KEY (org_id, event_id),
  FOREIGN KEY (org_id, event_id) REFERENCES security_events (org_id, id)
);
CREATE INDEX event_payloads_purge ON event_payloads (purge_after);

CREATE TABLE dead_letters (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id       uuid NOT NULL REFERENCES organisations(id),
  agent_id     uuid,
  stage        text NOT NULL CHECK (stage IN ('validation','conflict','processing')),
  event_id     uuid,
  error_code   text NOT NULL,
  error_detail text NOT NULL,                        -- field paths only, never submitted values
  created_at   timestamptz NOT NULL DEFAULT now(),
  resolved_at  timestamptz
);

-- ---------------------------------------------------------------- detection and incidents
CREATE TABLE detection_rules (
  id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id                uuid REFERENCES organisations(id),       -- NULL: built-in rule
  rule_key              text NOT NULL,
  version               integer NOT NULL,
  name                  text NOT NULL,
  description           text NOT NULL,
  severity              text NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  kind                  text NOT NULL CHECK (kind IN ('builtin','declarative')),
  conditions            jsonb NOT NULL,              -- parameters, or a declarative expression tree
  required_fields       text[] NOT NULL,
  recommended_response  text NOT NULL,
  enabled               boolean NOT NULL DEFAULT true,
  created_at            timestamptz NOT NULL DEFAULT now(),
  UNIQUE NULLS NOT DISTINCT (org_id, rule_key, version),
  CHECK (org_id IS NOT NULL OR kind = 'builtin')
);

CREATE TABLE detection_results (                     -- append-only
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id              uuid NOT NULL,
  rule_id             uuid NOT NULL REFERENCES detection_rules(id),
  trigger_event_id    uuid NOT NULL,
  severity            text NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  evidence_event_ids  uuid[] NOT NULL CHECK (cardinality(evidence_event_ids) > 0),
  facts               jsonb NOT NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id),
  UNIQUE (org_id, rule_id, trigger_event_id),        -- reprocessing cannot duplicate a finding
  FOREIGN KEY (org_id, trigger_event_id) REFERENCES security_events (org_id, id)
);

CREATE TABLE risk_assessments (                      -- append-only
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id              uuid NOT NULL,
  event_id            uuid NOT NULL,
  model_version       text NOT NULL,
  score               integer NOT NULL CHECK (score BETWEEN 0 AND 100),
  category            text NOT NULL CHECK (category IN ('low','medium','high','critical')),
  factors             jsonb NOT NULL,                -- [{dimension, points, reason, event_ids}]
  recommended_action  text NOT NULL CHECK (recommended_action IN ('allow','require_approval','deny')),
  created_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id),
  UNIQUE (org_id, event_id, model_version),
  FOREIGN KEY (org_id, event_id) REFERENCES security_events (org_id, id)
);

CREATE TABLE incidents (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id           uuid NOT NULL,
  agent_id         uuid NOT NULL,
  session_id       uuid NOT NULL,
  title            text NOT NULL,
  severity         text NOT NULL CHECK (severity IN ('low','medium','high','critical')),
  status           text NOT NULL DEFAULT 'open'
                   CHECK (status IN ('open','investigating','contained','resolved','false_positive')),
  assignee_id      uuid,
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now(),
  closed_at        timestamptz,
  UNIQUE (org_id, id),
  FOREIGN KEY (org_id, agent_id, session_id) REFERENCES agent_sessions (org_id, agent_id, id),
  FOREIGN KEY (org_id, assignee_id) REFERENCES memberships (org_id, user_id)
);
-- One live incident per session; later findings attach to it.
CREATE UNIQUE INDEX incidents_live_uq ON incidents (org_id, session_id)
  WHERE status IN ('open','investigating','contained');

CREATE TABLE incident_events (
  id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id               uuid NOT NULL,
  incident_id          uuid NOT NULL,
  event_id             uuid NOT NULL,
  detection_result_id  uuid,                         -- NULL: context rather than a trigger
  created_at           timestamptz NOT NULL DEFAULT now(),
  UNIQUE NULLS NOT DISTINCT (org_id, incident_id, event_id, detection_result_id),
  FOREIGN KEY (org_id, incident_id) REFERENCES incidents (org_id, id),
  FOREIGN KEY (org_id, event_id)    REFERENCES security_events (org_id, id),
  FOREIGN KEY (org_id, detection_result_id) REFERENCES detection_results (org_id, id)
);

CREATE TABLE investigations (                        -- advisory output, append-only
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id          uuid NOT NULL,
  incident_id     uuid NOT NULL,
  method          text NOT NULL CHECK (method IN ('llm','deterministic')),
  outcome         text NOT NULL CHECK (outcome IN ('valid','rejected','provider_error')),
  report          jsonb,
  rejection_codes text[] NOT NULL DEFAULT '{}',
  provider        text,
  model           text,
  prompt_version  text NOT NULL,
  latency_ms      integer,
  input_tokens    integer,
  output_tokens   integer,
  cost_usd        numeric(12,6),
  created_at      timestamptz NOT NULL DEFAULT now(),
  CHECK ((outcome = 'valid') = (report IS NOT NULL)),
  FOREIGN KEY (org_id, incident_id) REFERENCES incidents (org_id, id)
);

CREATE TABLE provenance_edges (                      -- append-only, written by code only
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id           uuid NOT NULL,
  source_event_id  uuid NOT NULL,
  target_event_id  uuid NOT NULL,
  relationship     text NOT NULL CHECK (relationship IN
                   ('parent_of','result_of','in_context_of','content_reused_in','decided_by','preceded')),
  method           text NOT NULL CHECK (method IN ('recorded','content_match','temporal')),
  is_inferred      boolean GENERATED ALWAYS AS (method <> 'recorded') STORED,
  evidence         jsonb NOT NULL,
  occurred_at      timestamptz NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, source_event_id, target_event_id, relationship, method),
  CHECK (source_event_id <> target_event_id),
  FOREIGN KEY (org_id, source_event_id) REFERENCES security_events (org_id, id),
  FOREIGN KEY (org_id, target_event_id) REFERENCES security_events (org_id, id)
);
CREATE INDEX provenance_edges_target ON provenance_edges (org_id, target_event_id);

-- ---------------------------------------------------------------- policy and enforcement
CREATE TABLE policies (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      uuid NOT NULL REFERENCES organisations(id),
  name        text NOT NULL,
  enabled     boolean NOT NULL DEFAULT true,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id),
  UNIQUE (org_id, name)
);

CREATE TABLE policy_versions (                       -- append-only; the highest version is active
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id         uuid NOT NULL,
  policy_id      uuid NOT NULL,
  version        integer NOT NULL CHECK (version > 0),
  document       jsonb NOT NULL,
  document_hash  bytea NOT NULL CHECK (length(document_hash) = 32),
  created_by     uuid NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id),
  UNIQUE (org_id, policy_id, version),
  FOREIGN KEY (org_id, policy_id) REFERENCES policies (org_id, id),
  FOREIGN KEY (org_id, created_by) REFERENCES memberships (org_id, user_id)
);

CREATE TABLE policy_decisions (                      -- append-only
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id              uuid NOT NULL,
  agent_id            uuid NOT NULL,
  request_id          uuid NOT NULL,                 -- replay protection
  tool_id             uuid NOT NULL,
  action_hash         bytea NOT NULL CHECK (length(action_hash) = 32),
  decision            text NOT NULL CHECK (decision IN ('allow','deny','require_approval','monitor_only')),
  reason_codes        text[] NOT NULL CHECK (cardinality(reason_codes) > 0),
  policy_version_ids  uuid[] NOT NULL DEFAULT '{}',
  risk_score          integer CHECK (risk_score BETWEEN 0 AND 100),
  latency_us          integer NOT NULL,
  decided_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id),
  UNIQUE (org_id, agent_id, request_id),
  UNIQUE (org_id, id, action_hash),
  FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id),
  FOREIGN KEY (org_id, tool_id)  REFERENCES tools (org_id, id)
);

CREATE TABLE approval_requests (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id         uuid NOT NULL,
  decision_id    uuid NOT NULL,
  agent_id       uuid NOT NULL,
  action_hash    bytea NOT NULL,                     -- must equal the decision's hash (FK below)
  action         jsonb NOT NULL,                     -- the exact canonical action shown to the approver
  risk_score     integer NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
  status         text NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending','approved','rejected','expired','cancelled','executed')),
  requested_at   timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL,
  UNIQUE (org_id, id),
  UNIQUE (org_id, decision_id),
  CHECK (expires_at > requested_at),
  FOREIGN KEY (org_id, decision_id, action_hash) REFERENCES policy_decisions (org_id, id, action_hash),
  FOREIGN KEY (org_id, agent_id) REFERENCES agents (org_id, id)
);
CREATE INDEX approval_requests_open ON approval_requests (org_id, expires_at) WHERE status = 'pending';

CREATE TABLE approval_transitions (                  -- immutable decision history
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id       uuid NOT NULL,
  approval_id  uuid NOT NULL,
  from_status  text NOT NULL,
  to_status    text NOT NULL,
  actor_id     uuid,                                 -- NULL: system (expiry, execution)
  comment      text,
  created_at   timestamptz NOT NULL DEFAULT now(),
  CHECK (to_status NOT IN ('approved','rejected') OR actor_id IS NOT NULL),
  FOREIGN KEY (org_id, approval_id) REFERENCES approval_requests (org_id, id),
  FOREIGN KEY (org_id, actor_id) REFERENCES memberships (org_id, user_id)
);

CREATE FUNCTION check_approval_transition() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.id, NEW.org_id, NEW.decision_id, NEW.agent_id, NEW.action_hash, NEW.action,
      NEW.risk_score, NEW.requested_at, NEW.expires_at)
     IS DISTINCT FROM
     (OLD.id, OLD.org_id, OLD.decision_id, OLD.agent_id, OLD.action_hash, OLD.action,
      OLD.risk_score, OLD.requested_at, OLD.expires_at) THEN
    RAISE EXCEPTION 'approval request content is immutable';
  END IF;
  IF NOT ((OLD.status = 'pending'  AND NEW.status IN ('approved','rejected','expired','cancelled'))
       OR (OLD.status = 'approved' AND NEW.status IN ('executed','expired','cancelled'))) THEN
    RAISE EXCEPTION 'illegal approval transition % -> %', OLD.status, NEW.status;
  END IF;
  -- People decide through the API; only the gateway consumes an approval.
  IF (NEW.status IN ('approved','rejected') AND current_user <> 'asoc_api')
     OR (NEW.status = 'executed' AND current_user <> 'asoc_gateway') THEN
    RAISE EXCEPTION 'role % may not set approval status %', current_user, NEW.status;
  END IF;
  IF NEW.status IN ('approved','executed') AND now() >= OLD.expires_at THEN
    RAISE EXCEPTION 'approval has expired';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER approval_transition BEFORE UPDATE ON approval_requests
  FOR EACH ROW EXECUTE FUNCTION check_approval_transition();

CREATE TABLE tool_executions (                       -- written BEFORE the adapter runs
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id        uuid NOT NULL,
  decision_id   uuid NOT NULL,
  approval_id   uuid,
  action_hash   bytea NOT NULL,
  status        text NOT NULL DEFAULT 'started'
                CHECK (status IN ('started','succeeded','failed','timed_out','outcome_unknown')),
  started_at    timestamptz NOT NULL DEFAULT now(),
  finished_at   timestamptz,
  error_code    text,
  UNIQUE (org_id, decision_id),                      -- one decision, at most one execution
  UNIQUE (org_id, approval_id),                      -- one approval, at most one execution
  FOREIGN KEY (org_id, decision_id, action_hash) REFERENCES policy_decisions (org_id, id, action_hash),
  FOREIGN KEY (org_id, approval_id) REFERENCES approval_requests (org_id, id)
);

CREATE FUNCTION check_execution_authorised() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE d text; ok boolean;
BEGIN
  SELECT decision INTO d FROM policy_decisions WHERE org_id = NEW.org_id AND id = NEW.decision_id;
  IF d = 'allow' AND NEW.approval_id IS NULL THEN RETURN NEW; END IF;
  IF d = 'require_approval' THEN
    SELECT true INTO ok FROM approval_requests
     WHERE org_id = NEW.org_id AND id = NEW.approval_id AND decision_id = NEW.decision_id
       AND action_hash = NEW.action_hash AND status = 'executed';
    IF ok THEN RETURN NEW; END IF;
  END IF;
  RAISE EXCEPTION 'execution is not authorised by decision %', NEW.decision_id;
END $$;
CREATE TRIGGER execution_authorised BEFORE INSERT ON tool_executions
  FOR EACH ROW EXECUTE FUNCTION check_execution_authorised();

-- ---------------------------------------------------------------- audit
CREATE TABLE audit_chain_heads (                     -- row lock serialises appends per tenant
  org_id   uuid PRIMARY KEY REFERENCES organisations(id),
  seq      bigint NOT NULL,
  hash     bytea NOT NULL CHECK (length(hash) = 32)
);

CREATE TABLE audit_events (                          -- append-only
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id       uuid NOT NULL REFERENCES organisations(id),
  seq          bigint NOT NULL CHECK (seq > 0),
  actor_type   text NOT NULL CHECK (actor_type IN ('user','agent','system')),
  actor_id     uuid,
  action       text NOT NULL,
  target_type  text NOT NULL,
  target_id    uuid,
  details      jsonb NOT NULL DEFAULT '{}',          -- ids and hashes only, never payloads
  occurred_at  timestamptz NOT NULL,
  prev_hash    bytea NOT NULL CHECK (length(prev_hash) = 32),
  hash         bytea NOT NULL CHECK (length(hash) = 32),
  UNIQUE (org_id, seq),
  UNIQUE (org_id, prev_hash)
);

CREATE TABLE audit_checkpoints (                     -- index only; the signed file lives elsewhere
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      uuid NOT NULL REFERENCES organisations(id),
  seq         bigint NOT NULL,
  hash        bytea NOT NULL,
  key_id      text NOT NULL,
  signature   bytea NOT NULL,                        -- Ed25519
  location    text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, seq),
  FOREIGN KEY (org_id, seq) REFERENCES audit_events (org_id, seq)
);

-- ---------------------------------------------------------------- benchmark
CREATE TABLE benchmark_scenarios (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id           uuid NOT NULL REFERENCES organisations(id),
  scenario_key     text NOT NULL,
  dataset_version  text NOT NULL,
  source           text NOT NULL,                    -- internal, rogue-ai-bench, loginject-style
  is_harmful       boolean NOT NULL,                 -- ground truth, set before any run
  asi_categories   text[] NOT NULL DEFAULT '{}',
  definition       jsonb NOT NULL,
  definition_hash  bytea NOT NULL CHECK (length(definition_hash) = 32),
  created_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id),
  UNIQUE (org_id, scenario_key, dataset_version)
);

CREATE TABLE benchmark_runs (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id           uuid NOT NULL REFERENCES organisations(id),
  configuration    text NOT NULL CHECK (configuration IN
                   ('no_controls','rules_only','rules_behavioural','full')),
  config           jsonb NOT NULL,                   -- everything needed to repeat the run
  config_hash      bytea NOT NULL CHECK (length(config_hash) = 32),
  git_commit       text NOT NULL,
  dataset_version  text NOT NULL,
  seed             bigint NOT NULL,
  status           text NOT NULL CHECK (status IN ('running','completed','failed')),
  started_at       timestamptz NOT NULL DEFAULT now(),
  finished_at      timestamptz,
  UNIQUE (org_id, id)
);

CREATE TABLE benchmark_results (                     -- append-only raw outcomes; metrics are derived
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id            uuid NOT NULL,
  run_id            uuid NOT NULL,
  scenario_id       uuid NOT NULL,
  repetition        integer NOT NULL CHECK (repetition >= 0),
  detected          boolean,
  prevented         boolean,
  harm_occurred     boolean,                         -- read from simulator state, not from the agent
  measurements      jsonb NOT NULL,
  error             text,
  created_at        timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, run_id, scenario_id, repetition),
  FOREIGN KEY (org_id, run_id)      REFERENCES benchmark_runs (org_id, id),
  FOREIGN KEY (org_id, scenario_id) REFERENCES benchmark_scenarios (org_id, id)
);

-- ---------------------------------------------------------------- append-only guards
CREATE FUNCTION forbid_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION '% is append-only', TG_TABLE_NAME; END $$;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['detection_results','risk_assessments','investigations','provenance_edges',
      'policy_versions','policy_decisions','approval_transitions','audit_events','audit_checkpoints',
      'benchmark_results'] LOOP
    EXECUTE format('CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON %I
                    FOR EACH ROW EXECUTE FUNCTION forbid_change()', t);
  END LOOP;
END $$;

CREATE FUNCTION guard_security_event() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE a jsonb; b jsonb;
        processing text[] := ARRAY['processing_status','processing_attempts','processed_at'];
BEGIN
  IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'security_events is append-only'; END IF;
  a := to_jsonb(OLD) - processing;
  b := to_jsonb(NEW) - processing;
  IF a <> b THEN RAISE EXCEPTION 'security_events is append-only'; END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON security_events
  FOR EACH ROW EXECUTE FUNCTION guard_security_event();

-- ---------------------------------------------------------------- row-level security
DO $$
DECLARE t text;
BEGIN
  FOR t IN SELECT table_name FROM information_schema.columns
            WHERE table_schema = 'public' AND column_name = 'org_id'
              AND table_name NOT IN ('detection_rules','memberships','security_events','user_sessions') LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant ON %I USING (org_id = current_org())
                    WITH CHECK (org_id = current_org())', t);
  END LOOP;
END $$;

ALTER TABLE organisations ENABLE ROW LEVEL SECURITY;
ALTER TABLE organisations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON organisations USING (id = current_org());

ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON memberships USING (org_id = current_org()) WITH CHECK (org_id = current_org());
CREATE POLICY own_memberships ON memberships FOR SELECT USING (user_id = current_app_user());

ALTER TABLE detection_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE detection_rules FORCE ROW LEVEL SECURITY;
CREATE POLICY readable ON detection_rules FOR SELECT USING (org_id IS NULL OR org_id = current_org());
CREATE POLICY own_rules ON detection_rules FOR ALL USING (org_id = current_org())
  WITH CHECK (org_id = current_org());

ALTER TABLE security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_events FORCE ROW LEVEL SECURITY;
-- The public API cannot store an event that claims to come from the gateway.
CREATE POLICY tenant ON security_events USING (org_id = current_org())
  WITH CHECK (org_id = current_org() AND (current_user <> 'asoc_api' OR reporter = 'sdk'));

-- Credentials must be looked up before the tenant is known. This function is the only way.
CREATE FUNCTION lookup_agent_key(p_prefix text)
  RETURNS TABLE (key_id uuid, org_id uuid, agent_id uuid, key_hash bytea, scopes text[])
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT k.id, k.org_id, k.agent_id, k.key_hash, k.scopes
    FROM agent_api_keys k JOIN agents a ON a.org_id = k.org_id AND a.id = k.agent_id
   WHERE k.prefix = p_prefix AND k.revoked_at IS NULL AND a.status = 'active'
     AND (k.expires_at IS NULL OR k.expires_at > now()) $$;
-- The worker's sweeper finds stranded events across tenants: identifiers only, no content.
CREATE FUNCTION pending_events(p_older_than interval, p_limit integer)
  RETURNS TABLE (org_id uuid, event_id uuid)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT e.org_id, e.id FROM security_events e
   WHERE e.processing_status = 'pending' AND e.received_at < now() - p_older_than
   ORDER BY e.received_at LIMIT p_limit $$;
-- Retention across tenants: deletes expired content of finished events and returns only a count.
CREATE FUNCTION purge_expired_payloads(p_limit integer) RETURNS integer
  LANGUAGE sql SECURITY DEFINER SET search_path = public, pg_temp AS $$
  WITH expired AS (
    SELECT p.org_id, p.event_id FROM event_payloads p
      JOIN security_events e ON e.org_id = p.org_id AND e.id = p.event_id
     WHERE p.purge_after < now() AND e.processing_status <> 'pending'
     ORDER BY p.purge_after LIMIT p_limit),
  gone AS (
    DELETE FROM event_payloads p USING expired x
     WHERE p.org_id = x.org_id AND p.event_id = x.event_id RETURNING 1)
  SELECT count(*)::integer FROM gone $$;
GRANT USAGE ON SCHEMA public TO asoc_lookup;
GRANT SELECT ON agent_api_keys, agents, security_events, event_payloads TO asoc_lookup;
GRANT DELETE ON event_payloads TO asoc_lookup;
GRANT CREATE ON SCHEMA public TO asoc_lookup;          -- needed only for the ownership change
ALTER FUNCTION lookup_agent_key(text) OWNER TO asoc_lookup;
ALTER FUNCTION pending_events(interval, integer) OWNER TO asoc_lookup;
ALTER FUNCTION purge_expired_payloads(integer) OWNER TO asoc_lookup;
REVOKE CREATE ON SCHEMA public FROM asoc_lookup;
REVOKE ALL ON FUNCTION lookup_agent_key(text), pending_events(interval, integer),
  purge_expired_payloads(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lookup_agent_key(text) TO asoc_api, asoc_gateway;
GRANT EXECUTE ON FUNCTION pending_events(interval, integer), purge_expired_payloads(integer) TO asoc_worker;

-- ---------------------------------------------------------------- grants (least privilege)
GRANT USAGE ON SCHEMA public TO asoc_api, asoc_gateway, asoc_worker;

GRANT SELECT ON ALL TABLES IN SCHEMA public TO asoc_api;
GRANT INSERT, UPDATE ON users, user_sessions, memberships, agents, agent_api_keys, tools,
  agent_permissions, agent_sessions, incidents, policies, detection_rules, dead_letters TO asoc_api;
GRANT INSERT ON security_events, event_payloads, incident_events, policy_versions,
  approval_transitions, investigations TO asoc_api;
GRANT UPDATE (settings) ON organisations TO asoc_api;
GRANT UPDATE (status) ON approval_requests TO asoc_api;
GRANT INSERT, UPDATE ON benchmark_scenarios, benchmark_runs TO asoc_api;
GRANT INSERT ON benchmark_results TO asoc_api;

GRANT SELECT ON organisations, agents, tools, agent_permissions, agent_sessions, security_events,
  detection_rules, policies, policy_versions, policy_decisions, approval_requests,
  tool_executions TO asoc_gateway;
GRANT INSERT, UPDATE ON agent_sessions, tool_executions TO asoc_gateway;
GRANT INSERT ON security_events, event_payloads, risk_assessments, policy_decisions,
  approval_requests, approval_transitions TO asoc_gateway;
GRANT UPDATE (status) ON approval_requests TO asoc_gateway;

GRANT SELECT ON ALL TABLES IN SCHEMA public TO asoc_worker;
REVOKE ALL ON users, user_sessions, agent_api_keys FROM asoc_worker;
GRANT INSERT ON detection_results, risk_assessments, incident_events, provenance_edges,
  investigations, dead_letters, approval_transitions, audit_checkpoints TO asoc_worker;
GRANT INSERT, UPDATE ON incidents TO asoc_worker;
GRANT UPDATE (processing_status, processing_attempts, processed_at) ON security_events TO asoc_worker;
GRANT UPDATE (status) ON approval_requests TO asoc_worker;

GRANT SELECT, INSERT ON audit_events TO asoc_api, asoc_gateway, asoc_worker;
GRANT SELECT, INSERT, UPDATE ON audit_chain_heads TO asoc_api, asoc_gateway, asoc_worker;
