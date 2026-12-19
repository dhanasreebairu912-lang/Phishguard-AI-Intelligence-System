-- Backward-compatible additive migration for PhishGuard.
-- Adds authentication hardening, encrypted PII columns, email/mobile verification state,
-- server-side session tracking, refresh-token rotation hashes, login/security events,
-- and key-rotation metadata without dropping or altering existing tables/relationships.

-- 1. Extend existing users table with additive nullable/defaulted columns
ALTER TABLE users
    ADD COLUMN IF NOT EXISTS mobile_enc BYTEA,
    ADD COLUMN IF NOT EXISTS mobile_masked TEXT,
    ADD COLUMN IF NOT EXISTS email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS mobile_verified BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS encryption_key_version SMALLINT NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS failed_login_attempts SMALLINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS locked_until TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS last_login_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS biometric_consent_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS biometric_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS password_updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

-- NOTE: No biometric templates or fingerprint images are EVER stored in PostgreSQL.
-- biometric_enabled only records that the user opted in to OS-local unlock on their device.

-- 2. Server-side Sessions (hashed tokens only; enables revocation, logout-all, rotation, and timeout)
CREATE TABLE IF NOT EXISTS user_sessions (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id                 UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    access_token_hash       CHAR(64) UNIQUE NOT NULL,  -- SHA-256 of opaque random token
    refresh_token_hash      CHAR(64) UNIQUE NOT NULL,  -- Rotated on each refresh
    previous_refresh_hash   CHAR(64),                  -- Detects refresh-token replay
    device_label            TEXT NOT NULL DEFAULT 'Unknown device',
    ip_address_masked       TEXT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_activity_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at              TIMESTAMPTZ NOT NULL,
    inactivity_timeout_sec  INTEGER NOT NULL DEFAULT 900,
    revoked_at              TIMESTAMPTZ,
    revocation_reason       TEXT
);

CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_user_sessions_active ON user_sessions(expires_at) WHERE revoked_at IS NULL;

-- 3. Verification Tokens (email verification, mobile OTP, password reset — hashed only)
CREATE TABLE IF NOT EXISTS verification_tokens (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose         TEXT NOT NULL CHECK (purpose IN ('email_verify', 'mobile_verify', 'password_reset')),
    token_hash      CHAR(64) NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    consumed_at     TIMESTAMPTZ,
    attempts        SMALLINT NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_verification_tokens_user ON verification_tokens(user_id, purpose);

-- 4. Security & Authentication Event Log (masked identifiers only; never stores passwords/tokens)
CREATE TABLE IF NOT EXISTS auth_security_events (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id         UUID REFERENCES users(id) ON DELETE SET NULL,
    masked_email    TEXT,
    event_type      TEXT NOT NULL CHECK (event_type IN (
                        'REGISTER_STARTED',
                        'EMAIL_VERIFIED',
                        'MOBILE_VERIFIED',
                        'LOGIN_SUCCESS',
                        'LOGIN_FAILED',
                        'LOGIN_LOCKED',
                        'RATE_LIMITED',
                        'PASSWORD_RESET_REQUESTED',
                        'PASSWORD_CHANGED',
                        'SESSION_CREATED',
                        'SESSION_REFRESHED',
                        'SESSION_REPLAY_DETECTED',
                        'SESSION_REVOKED',
                        'LOGOUT_ALL_DEVICES',
                        'SESSION_EXPIRED_INACTIVITY',
                        'VERIFICATION_TIMEOUT',
                        'BIOMETRIC_CONSENT_UPDATED',
                        'UNAUTHORIZED_ACCESS'
                    )),
    ip_masked       TEXT,
    detail          TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_auth_events_created_at ON auth_security_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_auth_events_user ON auth_security_events(user_id);

-- 5. Least-privilege application role example (run manually by DBA with strong secret)
-- CREATE ROLE phishguard_app LOGIN PASSWORD '<SET_VIA_VAULT>';
-- GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO phishguard_app;
-- REVOKE DELETE ON audit_logs, auth_security_events FROM phishguard_app;
