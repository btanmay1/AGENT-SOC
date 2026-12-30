"""Identity, registry, telemetry and audit tables, with roles and tenant isolation."""

from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

# Roles belong to the whole PostgreSQL cluster, so another database may use them already.
# They get their passwords from `python -m app.cli set-role-passwords`, never from a migration.
ROLES = """
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'asoc_api') THEN
    CREATE ROLE asoc_api LOGIN NOSUPERUSER NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'asoc_worker') THEN
    CREATE ROLE asoc_worker LOGIN NOSUPERUSER NOBYPASSRLS;
  END IF;
  -- Owns only the cross-tenant functions. FORCE ROW LEVEL SECURITY binds table owners too, so
  -- without BYPASSRLS those functions would return nothing.
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'asoc_lookup') THEN
    CREATE ROLE asoc_lookup NOLOGIN NOSUPERUSER BYPASSRLS;
  END IF;
END $$;
"""

TABLES = r"""
CREATE FUNCTION current_org() RETURNS uuid LANGUAGE sql STABLE
  AS $$ SELECT nullif(current_setting('app.org_id', true), '')::uuid $$;
CREATE FUNCTION current_app_user() RETURNS uuid LANGUAGE sql STABLE
  AS $$ SELECT nullif(current_setting('app.user_id', true), '')::uuid $$;

CREATE TABLE organisations (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name        text NOT NULL,
  slug        text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  settings    jsonb NOT NULL DEFAULT '{}',
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email          text NOT NULL,
  password_hash  text NOT NULL,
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
  org_id        uuid NOT NULL,
  token_hash    bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_seen_at  timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz NOT NULL,
  revoked_at    timestamptz,
  FOREIGN KEY (org_id, user_id) REFERENCES memberships (org_id, user_id) ON DELETE CASCADE
);
CREATE INDEX user_sessions_user ON user_sessions (org_id, user_id);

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

CREATE TABLE agent_api_keys (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id      uuid NOT NULL,
  agent_id    uuid NOT NULL,
  prefix      text NOT NULL UNIQUE,
  key_hash    bytea NOT NULL CHECK (length(key_hash) = 32),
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
  args_schema      jsonb NOT NULL,
  resource_arg     text,
  adapter          text,
  is_sensitive     boolean NOT NULL DEFAULT false,
  is_idempotent    boolean NOT NULL DEFAULT false,
  timeout_ms       integer NOT NULL DEFAULT 10000 CHECK (timeout_ms BETWEEN 1 AND 300000),
  created_at       timestamptz NOT NULL DEFAULT now(),
  UNIQUE (org_id, id),
  UNIQUE (org_id, name, version)
);

CREATE TABLE agent_permissions (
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

CREATE TABLE agent_sessions (
  id             uuid NOT NULL,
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

CREATE TABLE security_events (
  id                   uuid NOT NULL,
  org_id               uuid NOT NULL,
  ingest_seq           bigint GENERATED ALWAYS AS IDENTITY,
  agent_id             uuid NOT NULL,
  session_id           uuid NOT NULL,
  execution_id         uuid NOT NULL,
  parent_event_id      uuid,
  sequence             integer NOT NULL CHECK (sequence >= 0),
  event_type           text NOT NULL,
  schema_version       text NOT NULL,
  reporter             text NOT NULL CHECK (reporter IN ('sdk','gateway')),
  occurred_at          timestamptz NOT NULL,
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

  CHECK (reporter = 'gateway' OR enforcement_outcome = 'not_enforced'),
  FOREIGN KEY (org_id, agent_id, session_id) REFERENCES agent_sessions (org_id, agent_id, id)
);
CREATE INDEX security_events_session  ON security_events (org_id, session_id, ingest_seq);
CREATE INDEX security_events_recent   ON security_events (org_id, received_at DESC);
CREATE INDEX security_events_agent    ON security_events (org_id, agent_id, received_at DESC);
CREATE INDEX security_events_pending  ON security_events (org_id, received_at) WHERE processing_status = 'pending';

CREATE TABLE event_payloads (
  org_id       uuid NOT NULL,
  event_id     uuid NOT NULL,
  event        jsonb NOT NULL,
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
  error_detail text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  resolved_at  timestamptz
);

CREATE TABLE audit_chain_heads (
  org_id   uuid PRIMARY KEY REFERENCES organisations(id),
  seq      bigint NOT NULL,
  hash     bytea NOT NULL CHECK (length(hash) = 32)
);

CREATE TABLE audit_events (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id       uuid NOT NULL REFERENCES organisations(id),
  seq          bigint NOT NULL CHECK (seq > 0),
  actor_type   text NOT NULL CHECK (actor_type IN ('user','agent','system')),
  actor_id     uuid,
  action       text NOT NULL,
  target_type  text NOT NULL,
  target_id    uuid,
  details      jsonb NOT NULL DEFAULT '{}',
  occurred_at  timestamptz NOT NULL,
  prev_hash    bytea NOT NULL CHECK (length(prev_hash) = 32),
  hash         bytea NOT NULL CHECK (length(hash) = 32),
  UNIQUE (org_id, seq),
  UNIQUE (org_id, prev_hash)
);
"""

APPEND_ONLY = """
CREATE FUNCTION forbid_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION '% is append-only', TG_TABLE_NAME; END $$;
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION forbid_change();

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
"""

TENANT_TABLES = (
    "agents",
    "agent_api_keys",
    "tools",
    "agent_permissions",
    "agent_sessions",
    "event_payloads",
    "dead_letters",
    "audit_chain_heads",
    "audit_events",
)

OTHER_POLICIES = """
ALTER TABLE organisations ENABLE ROW LEVEL SECURITY;
ALTER TABLE organisations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON organisations USING (id = current_org());

ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant ON memberships USING (org_id = current_org()) WITH CHECK (org_id = current_org());
CREATE POLICY own_memberships ON memberships FOR SELECT USING (user_id = current_app_user());

ALTER TABLE security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_events FORCE ROW LEVEL SECURITY;
-- The public API cannot store an event that claims to come from the gateway.
CREATE POLICY tenant ON security_events USING (org_id = current_org())
  WITH CHECK (org_id = current_org() AND (current_user <> 'asoc_api' OR reporter = 'sdk'));
"""

FUNCTIONS = """
CREATE FUNCTION lookup_agent_key(p_prefix text)
  RETURNS TABLE (key_id uuid, org_id uuid, agent_id uuid, key_hash bytea, scopes text[])
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT k.id, k.org_id, k.agent_id, k.key_hash, k.scopes
    FROM agent_api_keys k JOIN agents a ON a.org_id = k.org_id AND a.id = k.agent_id
   WHERE k.prefix = p_prefix AND k.revoked_at IS NULL AND a.status = 'active'
     AND (k.expires_at IS NULL OR k.expires_at > now()) $$;

CREATE FUNCTION pending_events(p_older_than interval, p_limit integer)
  RETURNS TABLE (org_id uuid, event_id uuid)
  LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp AS $$
  SELECT e.org_id, e.id FROM security_events e
   WHERE e.processing_status = 'pending' AND e.received_at < now() - p_older_than
   ORDER BY e.received_at LIMIT p_limit $$;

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
GRANT CREATE ON SCHEMA public TO asoc_lookup;
ALTER FUNCTION lookup_agent_key(text) OWNER TO asoc_lookup;
ALTER FUNCTION pending_events(interval, integer) OWNER TO asoc_lookup;
ALTER FUNCTION purge_expired_payloads(integer) OWNER TO asoc_lookup;
REVOKE CREATE ON SCHEMA public FROM asoc_lookup;
REVOKE ALL ON FUNCTION lookup_agent_key(text), pending_events(interval, integer),
  purge_expired_payloads(integer) FROM PUBLIC;
"""

GRANTS = """
GRANT USAGE ON SCHEMA public TO asoc_api, asoc_worker;

GRANT SELECT ON organisations, users, memberships, user_sessions, agents, agent_api_keys, tools,
  agent_permissions, agent_sessions, security_events, event_payloads, dead_letters TO asoc_api;
GRANT INSERT, UPDATE ON user_sessions, agents, agent_api_keys, agent_permissions, agent_sessions TO asoc_api;
GRANT INSERT ON tools, security_events, event_payloads, dead_letters TO asoc_api;
GRANT UPDATE (settings) ON organisations TO asoc_api;
GRANT UPDATE (password_hash) ON users TO asoc_api;
GRANT EXECUTE ON FUNCTION lookup_agent_key(text) TO asoc_api;

GRANT SELECT ON organisations, agents, tools, agent_permissions, agent_sessions, security_events,
  event_payloads, dead_letters TO asoc_worker;
GRANT INSERT ON dead_letters TO asoc_worker;
GRANT UPDATE (processing_status, processing_attempts, processed_at) ON security_events TO asoc_worker;
GRANT EXECUTE ON FUNCTION pending_events(interval, integer), purge_expired_payloads(integer) TO asoc_worker;

GRANT SELECT, INSERT ON audit_events TO asoc_api, asoc_worker;
GRANT SELECT, INSERT, UPDATE ON audit_chain_heads TO asoc_api, asoc_worker;
"""


def upgrade() -> None:
    op.execute(ROLES)
    op.execute(TABLES)
    op.execute(APPEND_ONLY)
    for table in TENANT_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant ON {table} USING (org_id = current_org()) WITH CHECK (org_id = current_org())"
        )
    op.execute(OTHER_POLICIES)
    op.execute(FUNCTIONS)
    op.execute(GRANTS)


def downgrade() -> None:
    """Removes everything except the roles, which other databases in the cluster may use."""
    op.execute(
        "DROP FUNCTION lookup_agent_key(text), pending_events(interval, integer), purge_expired_payloads(integer)"
    )
    op.execute(
        "DROP TABLE "
        + ", ".join((*TENANT_TABLES, "security_events", "user_sessions", "memberships", "users", "organisations"))
        + " CASCADE"
    )
    op.execute("DROP FUNCTION current_org(), current_app_user(), forbid_change(), guard_security_event()")
    op.execute("REVOKE ALL ON SCHEMA public FROM asoc_api, asoc_worker, asoc_lookup")
