-- PhishGuard PostgreSQL Schema
-- Stores analysis reports, metadata, indicators, threat intel outcomes,
-- AI analysis JSON, Hindsight similarity matches, human reviews,
-- verified scam patterns (logically isolated), and immutable audit logs.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Users & Reviewers (never store plaintext passwords)
CREATE TABLE users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email           TEXT UNIQUE NOT NULL,
    display_name    TEXT NOT NULL,
    password_hash   TEXT NOT NULL, -- Argon2id or bcrypt hash
    role            TEXT NOT NULL CHECK (role IN ('user', 'reviewer', 'admin')),
    preferred_lang  TEXT NOT NULL DEFAULT 'en' CHECK (preferred_lang IN ('en', 'te')),
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Submitted Reports (separate from verified scam memory bank)
CREATE TABLE reports (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    reference_code          TEXT UNIQUE NOT NULL,
    submitted_by            UUID REFERENCES users(id) ON DELETE SET NULL,
    title                   TEXT NOT NULL,
    input_category          TEXT NOT NULL CHECK (input_category IN ('email', 'qr', 'message', 'document')),
    sanitized_content_enc   BYTEA, -- pgp_sym_encrypt or app-level AES-256-GCM ciphertext
    qr_decoded_payload      TEXT,
    consent_third_party_ai  BOOLEAN NOT NULL DEFAULT FALSE,
    risk_score              SMALLINT NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    verdict                 TEXT NOT NULL CHECK (verdict IN ('CONFIRMED_SCAM', 'UNVERIFIED_REPORT', 'NOT_CONFIRMED')),
    confidence              TEXT NOT NULL CHECK (confidence IN ('Low', 'Medium', 'High')),
    scam_category           TEXT NOT NULL DEFAULT 'Unclassified',
    supporting_evidence     JSONB NOT NULL DEFAULT '[]'::jsonb,
    conflicting_evidence    JSONB NOT NULL DEFAULT '[]'::jsonb,
    limitations             JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidence_weights        JSONB NOT NULL,
    evidence_contributions  JSONB NOT NULL,
    recommended_action      TEXT NOT NULL,
    requires_human_review   BOOLEAN NOT NULL DEFAULT TRUE,
    review_status           TEXT NOT NULL DEFAULT 'pending' CHECK (review_status IN ('pending', 'reviewed', 'not_required')),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_reports_verdict ON reports(verdict);
CREATE INDEX idx_reports_review_status ON reports(review_status);
CREATE INDEX idx_reports_created_at ON reports(created_at DESC);

-- 3. Uploaded File Metadata (files themselves are deleted immediately after processing)
CREATE TABLE uploaded_files (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    report_id               UUID NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    original_filename       TEXT NOT NULL,
    detected_extension      TEXT NOT NULL,
    declared_mime           TEXT NOT NULL,
    magic_mime              TEXT NOT NULL,
    size_bytes              BIGINT NOT NULL CHECK (size_bytes > 0),
    sha256_hash             CHAR(64) NOT NULL,
    extraction_method       TEXT NOT NULL,
    malware_scan_status     TEXT NOT NULL CHECK (malware_scan_status IN ('CLEAN', 'FLAGGED', 'UNAVAILABLE')),
    warnings                JSONB NOT NULL DEFAULT '[]'::jsonb,
    deleted_after_process   BOOLEAN NOT NULL DEFAULT TRUE,
    processed_at            TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_uploaded_files_report ON uploaded_files(report_id);
CREATE INDEX idx_uploaded_files_sha256 ON uploaded_files(sha256_hash);

-- 4. Extracted Indicators (URLs, domains, sender anomalies, redacted count)
CREATE TABLE extracted_indicators (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    report_id           UUID NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    indicator_type      TEXT NOT NULL CHECK (indicator_type IN ('url', 'domain', 'email', 'phone', 'urgency', 'credential', 'payment', 'sender_anomaly', 'domain_flag')),
    normalized_value    TEXT NOT NULL,
    metadata            JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_indicators_report ON extracted_indicators(report_id);
CREATE INDEX idx_indicators_value ON extracted_indicators(indicator_type, normalized_value);

-- 5. Threat Intelligence Results (explicit 7-state model)
CREATE TABLE intelligence_results (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    report_id           UUID NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    provider_name       TEXT NOT NULL CHECK (provider_name IN ('VirusTotal', 'Google Safe Browsing', 'Google Web Risk', 'URLhaus')),
    target_url          TEXT NOT NULL,
    result_state        TEXT NOT NULL CHECK (result_state IN (
                            'MALICIOUS',
                            'SUSPICIOUS',
                            'NO_KNOWN_THREAT',
                            'PROVIDER_UNAVAILABLE',
                            'RATE_LIMITED',
                            'AUTH_FAILURE',
                            'TIMEOUT'
                        )),
    summary             TEXT NOT NULL,
    evidence            JSONB NOT NULL DEFAULT '[]'::jsonb,
    http_status         SMALLINT,
    latency_ms          INTEGER,
    checked_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_intel_report ON intelligence_results(report_id);
CREATE INDEX idx_intel_provider_state ON intelligence_results(provider_name, result_state);

-- 6. AI Analysis Output (strictly validated JSON from Ollama / LLM)
CREATE TABLE ai_analyses (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    report_id               UUID NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    provider_name           TEXT NOT NULL,
    model_name              TEXT NOT NULL,
    is_available            BOOLEAN NOT NULL,
    risk_score              SMALLINT CHECK (risk_score BETWEEN 0 AND 100),
    category                TEXT,
    confidence              TEXT CHECK (confidence IN ('Low', 'Medium', 'High')),
    reasoning               JSONB NOT NULL DEFAULT '[]'::jsonb,
    supporting_evidence     JSONB NOT NULL DEFAULT '[]'::jsonb,
    conflicting_evidence    JSONB NOT NULL DEFAULT '[]'::jsonb,
    recommended_action      TEXT,
    raw_validation_error    TEXT,
    analyzed_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_ai_analyses_report ON ai_analyses(report_id);

-- 7. Verified Scam Patterns (strictly separated positive Hindsight memory bank)
CREATE TABLE verified_scam_patterns (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    pattern_code            TEXT UNIQUE NOT NULL,
    source_report_id        UUID REFERENCES reports(id) ON DELETE SET NULL,
    hindsight_memory_id     TEXT,
    category                TEXT NOT NULL,
    sanitized_excerpt       TEXT NOT NULL,
    domains                 TEXT[] NOT NULL DEFAULT '{}',
    keywords                TEXT[] NOT NULL DEFAULT '{}',
    tactics                 TEXT[] NOT NULL DEFAULT '{}',
    verification_source     TEXT NOT NULL,
    verified_by             UUID REFERENCES users(id) ON DELETE SET NULL,
    notes                   TEXT,
    verified_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_verified_patterns_category ON verified_scam_patterns(category);
CREATE INDEX idx_verified_patterns_domains ON verified_scam_patterns USING GIN (domains);

-- 8. Memory Matches (similarity recall stored strictly as supporting context)
CREATE TABLE memory_matches (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    report_id               UUID NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    verified_pattern_id     UUID NOT NULL REFERENCES verified_scam_patterns(id) ON DELETE RESTRICT,
    similarity_score        NUMERIC(4,3) NOT NULL CHECK (similarity_score BETWEEN 0 AND 1),
    matched_domains         TEXT[] NOT NULL DEFAULT '{}',
    matched_tokens          TEXT[] NOT NULL DEFAULT '{}',
    explanation             TEXT NOT NULL,
    recalled_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_memory_matches_report ON memory_matches(report_id);

-- 9. Human Reviews
CREATE TABLE human_reviews (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    report_id               UUID NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    reviewer_id             UUID REFERENCES users(id) ON DELETE SET NULL,
    reviewer_name           TEXT NOT NULL,
    decision                TEXT NOT NULL CHECK (decision IN ('CONFIRMED_SCAM', 'NOT_CONFIRMED')),
    notes                   TEXT NOT NULL DEFAULT '',
    retained_to_memory      BOOLEAN NOT NULL DEFAULT FALSE,
    verified_pattern_id     UUID REFERENCES verified_scam_patterns(id) ON DELETE SET NULL,
    reviewed_at             TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_human_reviews_report ON human_reviews(report_id);

-- 10. Immutable Audit Logs
CREATE TABLE audit_logs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    report_id       UUID REFERENCES reports(id) ON DELETE SET NULL,
    actor           TEXT NOT NULL,
    action          TEXT NOT NULL,
    details         JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_logs_report ON audit_logs(report_id);
CREATE INDEX idx_audit_logs_created_at ON audit_logs(created_at DESC);
