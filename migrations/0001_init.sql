-- Initial schema for sso-idp P0 (design §8).

CREATE TABLE users (
  id uuid PRIMARY KEY,
  organization_id text NOT NULL DEFAULT 'default',
  email text NOT NULL,
  email_normalized text NOT NULL,
  email_verified boolean NOT NULL DEFAULT false,
  display_name text NOT NULL,
  status text NOT NULL CHECK (status IN ('pending_activation', 'active', 'disabled', 'locked')),
  password_hash text,
  password_changed_at timestamptz,
  failed_login_count integer NOT NULL DEFAULT 0,
  locked_until timestamptz,
  last_login_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  deleted_at timestamptz
);

CREATE UNIQUE INDEX users_email_normalized_active_uidx
  ON users (email_normalized) WHERE deleted_at IS NULL;
CREATE INDEX users_status_idx ON users (status) WHERE deleted_at IS NULL;
CREATE INDEX users_organization_id_idx ON users (organization_id);

CREATE TABLE admin_users (
  id uuid PRIMARY KEY,
  organization_id text NOT NULL DEFAULT 'default',
  email text NOT NULL,
  email_normalized text NOT NULL UNIQUE,
  display_name text NOT NULL DEFAULT '',
  role text NOT NULL DEFAULT 'super_admin' CHECK (role IN ('super_admin')),
  password_hash text,
  status text NOT NULL CHECK (status IN ('pending_activation', 'active', 'disabled')),
  failed_login_count integer NOT NULL DEFAULT 0,
  locked_until timestamptz,
  last_login_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX admin_users_organization_id_idx ON admin_users (organization_id);

CREATE TABLE one_time_tokens (
  id uuid PRIMARY KEY,
  subject_type text NOT NULL CHECK (subject_type IN ('user', 'admin')),
  subject_id uuid NOT NULL,
  purpose text NOT NULL CHECK (
    purpose IN ('user_activation', 'user_password_reset', 'admin_activation', 'admin_password_reset')
  ),
  token_hash text NOT NULL UNIQUE,
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  created_by_admin_id uuid REFERENCES admin_users (id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX one_time_tokens_subject_idx
  ON one_time_tokens (subject_type, subject_id, purpose) WHERE consumed_at IS NULL;
CREATE INDEX one_time_tokens_expires_at_idx ON one_time_tokens (expires_at);

CREATE TABLE login_failures (
  id bigserial PRIMARY KEY,
  identifier_hash text NOT NULL,
  ip text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX login_failures_identifier_created_idx ON login_failures (identifier_hash, created_at);
CREATE INDEX login_failures_ip_created_idx ON login_failures (ip, created_at);
CREATE INDEX login_failures_created_at_idx ON login_failures (created_at);

CREATE TABLE user_sessions (
  id uuid PRIMARY KEY,
  organization_id text NOT NULL DEFAULT 'default',
  user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  provider_uid text NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  absolute_expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  revoke_reason text,
  ip text,
  user_agent text
);

CREATE INDEX user_sessions_user_idx ON user_sessions (user_id, revoked_at);
CREATE INDEX user_sessions_absolute_expires_idx ON user_sessions (absolute_expires_at);
CREATE INDEX user_sessions_organization_id_idx ON user_sessions (organization_id);

CREATE TABLE admin_sessions (
  id uuid PRIMARY KEY,
  organization_id text NOT NULL DEFAULT 'default',
  admin_id uuid NOT NULL REFERENCES admin_users (id) ON DELETE CASCADE,
  token_hash text NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  ip text,
  user_agent text
);

CREATE INDEX admin_sessions_admin_idx ON admin_sessions (admin_id, revoked_at);
CREATE INDEX admin_sessions_expires_idx ON admin_sessions (expires_at);
CREATE INDEX admin_sessions_organization_id_idx ON admin_sessions (organization_id);

CREATE TABLE portal_sessions (
  id uuid PRIMARY KEY,
  organization_id text NOT NULL DEFAULT 'default',
  user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  token_hash text NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  ip text,
  user_agent text
);

CREATE INDEX portal_sessions_user_idx ON portal_sessions (user_id, revoked_at);
CREATE INDEX portal_sessions_expires_idx ON portal_sessions (expires_at);
CREATE INDEX portal_sessions_organization_id_idx ON portal_sessions (organization_id);

CREATE TABLE groups (
  id uuid PRIMARY KEY,
  organization_id text NOT NULL DEFAULT 'default',
  name text NOT NULL UNIQUE,
  description text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX groups_organization_id_idx ON groups (organization_id);

CREATE TABLE group_members (
  group_id uuid NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (group_id, user_id)
);

CREATE INDEX group_members_user_idx ON group_members (user_id);

CREATE TABLE clients (
  id uuid PRIMARY KEY,
  organization_id text NOT NULL DEFAULT 'default',
  client_id text NOT NULL UNIQUE,
  name text NOT NULL,
  description text,
  client_type text NOT NULL CHECK (client_type IN ('web', 'spa', 'native')),
  token_endpoint_auth_method text NOT NULL CHECK (
    token_endpoint_auth_method IN ('client_secret_basic', 'client_secret_post', 'none')
  ),
  redirect_uris jsonb NOT NULL DEFAULT '[]'::jsonb,
  allowed_scopes jsonb NOT NULL DEFAULT '["openid"]'::jsonb CHECK (
    allowed_scopes <@ '["openid","profile","email"]'::jsonb AND allowed_scopes ? 'openid'
  ),
  access_token_ttl_seconds integer CHECK (
    access_token_ttl_seconds IS NULL OR access_token_ttl_seconds > 0
  ),
  id_token_ttl_seconds integer CHECK (id_token_ttl_seconds IS NULL OR id_token_ttl_seconds > 0),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
  created_by_admin_id uuid REFERENCES admin_users (id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX clients_status_idx ON clients (status);
CREATE INDEX clients_organization_id_idx ON clients (organization_id);

CREATE TABLE client_secrets (
  id uuid PRIMARY KEY,
  organization_id text NOT NULL DEFAULT 'default',
  client_id uuid NOT NULL REFERENCES clients (id) ON DELETE CASCADE,
  secret_ciphertext bytea NOT NULL,
  fingerprint text NOT NULL,
  status text NOT NULL CHECK (status IN ('active', 'revoked')),
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz
);

CREATE UNIQUE INDEX client_secrets_active_uidx ON client_secrets (client_id) WHERE status = 'active';
CREATE INDEX client_secrets_client_idx ON client_secrets (client_id);
CREATE INDEX client_secrets_organization_id_idx ON client_secrets (organization_id);

CREATE TABLE application_assignments (
  id uuid PRIMARY KEY,
  organization_id text NOT NULL DEFAULT 'default',
  client_id uuid NOT NULL REFERENCES clients (id) ON DELETE CASCADE,
  subject_type text NOT NULL CHECK (subject_type IN ('all', 'group', 'user')),
  subject_id text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  created_by_admin_id uuid REFERENCES admin_users (id) ON DELETE SET NULL,
  UNIQUE (client_id, subject_type, subject_id)
);

CREATE INDEX application_assignments_client_idx ON application_assignments (client_id);
CREATE INDEX application_assignments_organization_id_idx ON application_assignments (organization_id);

CREATE TABLE oidc_models (
  model text NOT NULL,
  id_hash text NOT NULL,
  payload jsonb NOT NULL,
  grant_id text,
  uid text,
  user_code text,
  account_id text,
  expires_at timestamptz,
  consumed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (model, id_hash)
);

CREATE INDEX oidc_models_model_grant_idx ON oidc_models (model, grant_id);
CREATE INDEX oidc_models_model_uid_idx ON oidc_models (model, uid);
CREATE INDEX oidc_models_model_user_code_idx ON oidc_models (model, user_code);
CREATE INDEX oidc_models_model_account_idx ON oidc_models (model, account_id);
CREATE INDEX oidc_models_expires_at_idx ON oidc_models (expires_at);

CREATE TABLE signing_keys (
  id uuid PRIMARY KEY,
  kid text NOT NULL UNIQUE,
  alg text NOT NULL DEFAULT 'RS256' CHECK (alg = 'RS256'),
  public_jwk jsonb NOT NULL,
  private_key_ciphertext bytea NOT NULL,
  status text NOT NULL CHECK (status IN ('active', 'next', 'retired', 'revoked')),
  created_at timestamptz NOT NULL DEFAULT now(),
  activated_at timestamptz,
  retired_at timestamptz,
  not_after timestamptz
);

CREATE UNIQUE INDEX signing_keys_active_uidx ON signing_keys (status) WHERE status = 'active';
CREATE UNIQUE INDEX signing_keys_next_uidx ON signing_keys (status) WHERE status = 'next';

CREATE TABLE system_settings (
  id smallint PRIMARY KEY CHECK (id = 1),
  value jsonb NOT NULL,
  updated_at timestamptz
);

INSERT INTO system_settings (id, value, updated_at)
VALUES (
  1,
  '{
    "passwordMinLength": 12,
    "passwordMaxLength": 128,
    "maxFailedAttempts": 5,
    "lockoutMinutes": 15,
    "ipFailureWindowMinutes": 15,
    "ipFailureLimit": 20,
    "sessionIdleSeconds": 1800,
    "sessionAbsoluteSeconds": 28800,
    "adminSessionIdleSeconds": 1800,
    "adminSessionAbsoluteSeconds": 28800,
    "portalSessionIdleSeconds": 1800,
    "portalSessionAbsoluteSeconds": 28800,
    "authorizationCodeTtlSeconds": 300,
    "accessTokenTtlSeconds": 3600,
    "idTokenTtlSeconds": 3600,
    "interactionTtlSeconds": 600,
    "signingKeyRetentionSeconds": 86400
  }'::jsonb,
  now()
);

CREATE TABLE audit_events (
  id bigserial PRIMARY KEY,
  organization_id text NOT NULL DEFAULT 'default',
  occurred_at timestamptz NOT NULL DEFAULT now(),
  event_type text NOT NULL,
  result text NOT NULL CHECK (result IN ('success', 'failure', 'denied')),
  actor_type text NOT NULL CHECK (actor_type IN ('user', 'admin', 'system', 'anonymous')),
  actor_id text,
  target_type text,
  target_id text,
  client_id text,
  ip text,
  user_agent text,
  request_id text,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX audit_events_occurred_at_idx ON audit_events (occurred_at DESC, id DESC);
CREATE INDEX audit_events_event_type_idx ON audit_events (event_type);
CREATE INDEX audit_events_actor_id_idx ON audit_events (actor_id);
CREATE INDEX audit_events_target_id_idx ON audit_events (target_id);
CREATE INDEX audit_events_client_id_idx ON audit_events (client_id);
CREATE INDEX audit_events_organization_id_idx ON audit_events (organization_id);
