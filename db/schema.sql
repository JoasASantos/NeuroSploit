-- NeuroSploit PostgreSQL schema (single source of truth)
-- Idempotent: safe to run repeatedly (IF NOT EXISTS / OR REPLACE).

-- =====================================================================
-- 0. Common: updated_at trigger
-- =====================================================================
CREATE OR REPLACE FUNCTION set_updated_at() RETURNS trigger AS $$
BEGIN NEW.updated_at = now(); RETURN NEW; END;
$$ LANGUAGE plpgsql;

-- =====================================================================
-- A. Users & authentication
-- =====================================================================
CREATE TABLE IF NOT EXISTS users (
    id         BIGSERIAL PRIMARY KEY,
    username   TEXT NOT NULL UNIQUE,
    password   TEXT NOT NULL,  -- bcrypt hash
    role       TEXT NOT NULL DEFAULT 'operator'
                 CHECK (role IN ('admin','operator','viewer')),
    active     BOOLEAN NOT NULL DEFAULT TRUE,
    last_login TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_users_upd ON users;
CREATE TRIGGER trg_users_upd BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS sessions (
    id         TEXT PRIMARY KEY,  -- random token
    user_id    BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

-- =====================================================================
-- B. Targets & assets
-- =====================================================================
CREATE TABLE IF NOT EXISTS targets (
    id          BIGSERIAL PRIMARY KEY,
    url         TEXT NOT NULL,
    normalized  TEXT NOT NULL,
    label       TEXT,
    scope       JSONB NOT NULL DEFAULT '{}',
    tags        TEXT[] NOT NULL DEFAULT '{}',
    created_by  BIGINT REFERENCES users(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_targets_normalized ON targets(normalized);
CREATE INDEX IF NOT EXISTS idx_targets_tags ON targets USING GIN(tags);
DROP TRIGGER IF EXISTS trg_targets_upd ON targets;
CREATE TRIGGER trg_targets_upd BEFORE UPDATE ON targets
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS assets (
    id         BIGSERIAL PRIMARY KEY,
    target_id  BIGINT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    type       TEXT NOT NULL CHECK (type IN (
                   'domain','subdomain','ip','service','endpoint','technology'
               )),
    value      TEXT NOT NULL,
    port       INTEGER CHECK (port BETWEEN 1 AND 65535),
    extra      JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_assets_target ON assets(target_id);
CREATE INDEX IF NOT EXISTS idx_assets_type ON assets(type);
CREATE UNIQUE INDEX IF NOT EXISTS uq_assets_val ON assets(target_id, type, value);

-- =====================================================================
-- C. Runs (engagement executions)
-- =====================================================================
CREATE TABLE IF NOT EXISTS runs (
    id          BIGSERIAL PRIMARY KEY,
    run_id      TEXT NOT NULL UNIQUE,  -- ns-<ts>-<target>
    target_id   BIGINT REFERENCES targets(id),
    target_url  TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'running'
                  CHECK (status IN ('running','completed','failed','cancelled')),
    mode        TEXT NOT NULL DEFAULT 'exploit'
                  CHECK (mode IN ('exploit','recon','container','mobile','infra','chain','full')),
    config      JSONB NOT NULL DEFAULT '{}',
    recon       TEXT,
    transcript  TEXT,
    started_by  BIGINT REFERENCES users(id),
    started_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    duration_ms BIGINT,
    agents_ran  TEXT[] NOT NULL DEFAULT '{}',
    model_used  TEXT,
    tokens_in   BIGINT DEFAULT 0,
    tokens_out  BIGINT DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_runs_target ON runs(target_id);
CREATE INDEX IF NOT EXISTS idx_runs_status ON runs(status);
CREATE INDEX IF NOT EXISTS idx_runs_started ON runs(started_at DESC);
DROP TRIGGER IF EXISTS trg_runs_upd ON runs;
CREATE TRIGGER trg_runs_upd BEFORE UPDATE ON runs
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =====================================================================
-- D. Findings
-- =====================================================================
CREATE TABLE IF NOT EXISTS findings (
    id              BIGSERIAL PRIMARY KEY,
    run_id          BIGINT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    target_id       BIGINT REFERENCES targets(id),
    agent           TEXT NOT NULL,
    title           TEXT NOT NULL,
    severity        TEXT NOT NULL CHECK (severity IN ('Critical','High','Medium','Low','Info')),
    cwe             TEXT,
    endpoint        TEXT,
    payload         TEXT,
    evidence        TEXT,
    impact          TEXT,
    remediation     TEXT,
    confidence      REAL NOT NULL DEFAULT 0.5,
    validated       BOOLEAN NOT NULL DEFAULT FALSE,
    review_status   TEXT NOT NULL DEFAULT 'pending'
                      CHECK (review_status IN ('pending','confirmed','false_positive','duplicate','accepted_risk')),
    reviewed_by     BIGINT REFERENCES users(id),
    reviewed_at     TIMESTAMPTZ,
    votes           TEXT,
    evidence_data   JSONB,
    extra           JSONB NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
CREATE INDEX IF NOT EXISTS idx_findings_target ON findings(target_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_cwe ON findings(cwe) WHERE cwe IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(review_status);
DROP TRIGGER IF EXISTS trg_findings_upd ON findings;
CREATE TRIGGER trg_findings_upd BEFORE UPDATE ON findings
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- =====================================================================
-- E. Skill usage & gaps
-- =====================================================================
CREATE TABLE IF NOT EXISTS skill_usage (
    id         BIGSERIAL PRIMARY KEY,
    ts         TIMESTAMPTZ NOT NULL DEFAULT now(),
    skill      TEXT NOT NULL,
    agent_key  TEXT,
    run_id     BIGINT REFERENCES runs(id),
    args_len   INTEGER DEFAULT 0,
    found      BOOLEAN NOT NULL DEFAULT TRUE,
    duration_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_skill_usage_skill ON skill_usage(skill, ts DESC);
CREATE INDEX IF NOT EXISTS idx_skill_usage_run ON skill_usage(run_id);

-- =====================================================================
-- F. Credentials & secrets found during engagement
-- =====================================================================
CREATE TABLE IF NOT EXISTS credentials (
    id         BIGSERIAL PRIMARY KEY,
    run_id     BIGINT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    target_id  BIGINT REFERENCES targets(id),
    type       TEXT NOT NULL CHECK (type IN ('password','hash','token','key','certificate','cookie')),
    username   TEXT,
    value      TEXT NOT NULL,  -- encrypted at rest
    source     TEXT,
    agent      TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_creds_run ON credentials(run_id);
CREATE INDEX IF NOT EXISTS idx_creds_target ON credentials(target_id);

-- =====================================================================
-- G. Reports
-- =====================================================================
CREATE TABLE IF NOT EXISTS reports (
    id         BIGSERIAL PRIMARY KEY,
    run_id     BIGINT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    format     TEXT NOT NULL CHECK (format IN ('html','pdf','sarif','json','markdown')),
    content    TEXT,
    file_path  TEXT,
    created_by BIGINT REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_reports_run ON reports(run_id);

-- =====================================================================
-- H. Configuration store
-- =====================================================================
CREATE TABLE IF NOT EXISTS config (
    key        TEXT PRIMARY KEY,
    value      JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =====================================================================
-- I. Activity log (audit trail)
-- =====================================================================
CREATE TABLE IF NOT EXISTS activity_log (
    id         BIGSERIAL PRIMARY KEY,
    ts         TIMESTAMPTZ NOT NULL DEFAULT now(),
    user_id    BIGINT REFERENCES users(id),
    action     TEXT NOT NULL,
    entity     TEXT,
    entity_id  BIGINT,
    detail     JSONB,
    ip         TEXT
);
CREATE INDEX IF NOT EXISTS idx_activity_ts ON activity_log(ts DESC);
CREATE INDEX IF NOT EXISTS idx_activity_user ON activity_log(user_id);
