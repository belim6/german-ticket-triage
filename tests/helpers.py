"""Shared helpers for the test suite."""

import json
import os
import re
import unittest
from pathlib import Path

from triage.api import TriageService
from triage.config import Config
from triage.store import Store

KEY = "test-key-0123456789abcdef"
FIXTURE = Path(__file__).with_name("fixtures") / "golden-edge-cases.json"
# Optional upstream source of the vendored fixture (set TRIAGE_GOLDEN_SOURCE to verify parity).
SOURCE = Path(os.environ["TRIAGE_GOLDEN_SOURCE"]) if os.environ.get("TRIAGE_GOLDEN_SOURCE") else None


def service(**overrides) -> TriageService:
    config = Config(api_key=KEY, **overrides)
    store = Store(config.db_path)
    unittest.addModuleCleanup(store.close)
    return TriageService(config, store)


def send(svc: TriageService, text: str, category: str = "", thread_id: str | None = None) -> dict:
    payload = {"text": text, "citizen_category": category}
    if thread_id:
        payload["thread_id"] = thread_id
    status, body = svc.handle("POST", "/v1/triage", {}, KEY, json.dumps(payload).encode())
    assert status == 200, body
    return body


def load_golden() -> list:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))["cases"]


def fragments(kind: str, raw: str) -> set:
    """Pieces that would still identify someone after a partial redaction."""
    if kind in ("IBAN_DE", "PHONE_DE") and re.search(r"\d", raw):
        digits = re.sub(r"\D", "", raw)
        groups = [g for g in re.split(r"\D+", raw) if len(g) >= 4]
        return {g[i:i + 4] for g in groups for i in range(len(g) - 3)} | {digits, digits[-7:]}
    if kind == "PHONE_DE":  # spelled-out digits
        words = raw.split()
        return {" ".join(words[i:i + 3]) for i in range(len(words) - 2)}
    if kind == "EMAIL":
        compact = re.sub(r"\s", "", raw)
        return {compact, compact.split("@")[0], raw.split("@")[0].strip(), raw.split("@")[1].strip()}
    if kind == "PERSON_NAME":
        return set(raw.split())
    if kind == "LICENSE_PLATE_DE":
        return {raw.replace(" ", ""), raw.split()[0], raw.split()[-1]}
    if kind == "PRIVATE_ADDRESS":
        return {re.match(r".*?\d+", raw).group(), "3. OG links"} & {raw, *re.findall(r"^.*?\d+|3\. OG links", raw)}
    if kind == "HEALTH_CONTEXT":
        return {w for w in raw.split() if len(w) >= 9}
    raise AssertionError(f"no fragment rule for {kind}")


def stored_rows(store: Store) -> list:
    return [(table, row) for table in ("triage_audit", "thread_turns") for row in store._all(f"SELECT * FROM {table}")]
