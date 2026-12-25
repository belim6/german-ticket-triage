-- Schema for a later move to Postgres. Not used by the running service, which writes to SQLite.
-- Generated from triage/store.py (POSTGRES_DDL); a test keeps both identical.
CREATE TABLE IF NOT EXISTS triage_audit (
    id TEXT PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL,
    ticket_id TEXT,
    thread_id TEXT NOT NULL,
    turn_index INTEGER NOT NULL,
    citizen_category TEXT,
    action TEXT NOT NULL CHECK (action IN ('route', 'escalate')),
    assigned_office TEXT,
    candidate_offices_json JSONB NOT NULL,
    confidence DOUBLE PRECISION NOT NULL,
    escalation_reason TEXT,
    safety_flag BOOLEAN NOT NULL,
    safety_quote_redacted TEXT,
    flag_source TEXT,
    injection_detected BOOLEAN NOT NULL,
    restricted BOOLEAN NOT NULL,
    redacted_text TEXT NOT NULL,
    pii_types_json JSONB NOT NULL,
    pii_count INTEGER NOT NULL,
    routing_source TEXT NOT NULL,
    classifier TEXT,
    latency_ms DOUBLE PRECISION NOT NULL,
    rollout_stage TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_triage_audit_created ON triage_audit (created_at);
CREATE TABLE IF NOT EXISTS thread_turns (
    thread_id TEXT NOT NULL,
    turn_index INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    citizen_category TEXT,
    redacted_text TEXT NOT NULL,
    action TEXT NOT NULL,
    assigned_office TEXT,
    escalation_reason TEXT,
    PRIMARY KEY (thread_id, turn_index)
);
