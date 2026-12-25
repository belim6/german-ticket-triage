"""SQL audit log. Stores redacted text only; there is no column for the original."""

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

_COLUMNS = """
    id TEXT PRIMARY KEY,
    created_at {time} NOT NULL,
    ticket_id TEXT,
    thread_id TEXT NOT NULL,
    turn_index INTEGER NOT NULL,
    citizen_category TEXT,
    action TEXT NOT NULL CHECK (action IN ('route', 'escalate')),
    assigned_office TEXT,
    candidate_offices_json {json} NOT NULL,
    confidence {real} NOT NULL,
    escalation_reason TEXT,
    safety_flag {bool} NOT NULL,
    safety_quote_redacted TEXT,
    flag_source TEXT,
    injection_detected {bool} NOT NULL,
    restricted {bool} NOT NULL,
    redacted_text TEXT NOT NULL,
    pii_types_json {json} NOT NULL,
    pii_count INTEGER NOT NULL,
    routing_source TEXT NOT NULL,
    classifier TEXT,
    latency_ms {real} NOT NULL,
    rollout_stage TEXT NOT NULL
"""
_THREAD_COLUMNS = """
    thread_id TEXT NOT NULL,
    turn_index INTEGER NOT NULL,
    created_at {time} NOT NULL,
    citizen_category TEXT,
    redacted_text TEXT NOT NULL,
    action TEXT NOT NULL,
    assigned_office TEXT,
    escalation_reason TEXT,
    PRIMARY KEY (thread_id, turn_index)
"""


def _ddl(**types) -> str:
    return (
        f"CREATE TABLE IF NOT EXISTS triage_audit ({_COLUMNS.format(**types)});\n"
        "CREATE INDEX IF NOT EXISTS idx_triage_audit_created ON triage_audit (created_at);\n"
        f"CREATE TABLE IF NOT EXISTS thread_turns ({_THREAD_COLUMNS.format(**types)});\n"
    )


SQLITE_DDL = _ddl(time="TEXT", json="TEXT", real="REAL", bool="INTEGER")
# Schema for a later move to Postgres. The running service writes to SQLite only.
POSTGRES_DDL = _ddl(time="TIMESTAMPTZ", json="JSONB", real="DOUBLE PRECISION", bool="BOOLEAN")


class Store:
    def __init__(self, path: str):
        if path != ":memory:":
            Path(path).expanduser().parent.mkdir(parents=True, exist_ok=True)
            path = str(Path(path).expanduser())
        self._lock = threading.RLock()
        # Transactions are opened explicitly in `record`.
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=10)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(SQLITE_DDL)

    def close(self):
        with self._lock:
            self._db.close()

    def _all(self, sql: str, args=()) -> list:
        with self._lock:
            return [dict(row) for row in self._db.execute(sql, args)]

    def history(self, thread_id: str) -> list:
        return self._all(
            "SELECT turn_index, citizen_category, redacted_text, escalation_reason FROM thread_turns "
            "WHERE thread_id = ? ORDER BY turn_index", (thread_id,))

    def record(self, *, ticket_id, thread_id, category, decision, redaction, safe_text, latency_ms, stage) -> dict:
        row = {
            "id": uuid.uuid4().hex,
            "created_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "ticket_id": ticket_id,
            "thread_id": thread_id,
            "turn_index": 0,
            "citizen_category": category,
            "action": decision.action,
            "assigned_office": decision.assigned_office,
            "candidate_offices_json": json.dumps(decision.candidate_offices, ensure_ascii=False),
            "confidence": decision.confidence,
            "escalation_reason": decision.escalation_reason,
            "safety_flag": int(decision.safety_flag),
            "safety_quote_redacted": decision.safety_quote,
            "flag_source": decision.flag_source,
            "injection_detected": int(decision.injection_detected),
            "restricted": int(redaction.special_category or decision.escalation_reason == "special_category_pii"),
            "redacted_text": safe_text,
            "pii_types_json": json.dumps(redaction.types),
            "pii_count": len(redaction.types),
            "routing_source": decision.routing_source,
            "classifier": decision.classifier,
            "latency_ms": round(latency_ms, 2),
            "rollout_stage": stage,
        }
        turn_keys = ("thread_id", "turn_index", "created_at", "citizen_category", "redacted_text", "action",
                     "assigned_office", "escalation_reason")
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row["turn_index"] = self._db.execute(
                    "SELECT COALESCE(MAX(turn_index), 0) + 1 FROM thread_turns WHERE thread_id = ?",
                    (thread_id,)).fetchone()[0]
                self._insert("triage_audit", row)
                self._insert("thread_turns", {k: row[k] for k in turn_keys})
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
        return row

    def _insert(self, table: str, row: dict):
        marks = ", ".join("?" * len(row))
        self._db.execute(f"INSERT INTO {table} ({', '.join(row)}) VALUES ({marks})", tuple(row.values()))

    def audit(self, limit: int) -> list:
        rows = self._all("SELECT * FROM triage_audit ORDER BY created_at DESC, rowid DESC LIMIT ?", (limit,))
        for row in rows:
            row["pii_types"] = json.loads(row.pop("pii_types_json"))
            row["candidate_offices"] = json.loads(row.pop("candidate_offices_json"))
            for key in ("safety_flag", "injection_detected", "restricted"):
                row[key] = bool(row[key])
        return rows

    def kpis(self) -> dict:
        with self._lock:
            total = self._all(
                "SELECT COUNT(*) AS turns, COUNT(DISTINCT thread_id) AS tickets, "
                "COALESCE(SUM(action = 'route'), 0) AS routed, COALESCE(SUM(action = 'escalate'), 0) AS escalated, "
                "COALESCE(SUM(safety_flag), 0) AS safety_flags, COALESCE(SUM(injection_detected), 0) AS injections, "
                "COALESCE(SUM(pii_count), 0) AS pii_masked, COALESCE(SUM(pii_count > 0), 0) AS turns_with_pii "
                "FROM triage_audit")[0]
            latencies = [r["latency_ms"] for r in self._all("SELECT latency_ms FROM triage_audit ORDER BY latency_ms")]

            def grouped(column):
                return {r["k"]: r["n"] for r in self._all(
                    f"SELECT {column} AS k, COUNT(*) AS n FROM triage_audit WHERE {column} IS NOT NULL "
                    f"GROUP BY {column} ORDER BY n DESC, k")}

            pii = {r["k"]: r["n"] for r in self._all(
                "SELECT j.value AS k, COUNT(*) AS n FROM triage_audit, json_each(pii_types_json) AS j "
                "GROUP BY j.value ORDER BY n DESC, k")}
            return {
                **total,
                "route_rate": round(total["routed"] / total["turns"], 4) if total["turns"] else None,
                "escalation_rate": round(total["escalated"] / total["turns"], 4) if total["turns"] else None,
                "by_reason": grouped("escalation_reason"),
                "by_office": grouped("assigned_office"),
                "by_pii_type": pii,
                "latency_ms_median": latencies[len(latencies) // 2] if latencies else None,
                "latency_ms_p95": latencies[min(len(latencies) - 1, int(len(latencies) * 0.95))] if latencies else None,
            }
