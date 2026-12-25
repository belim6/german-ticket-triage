"""Request handling shared by the standard-library server and the FastAPI app.

Error messages never repeat submitted content.
"""

import hmac
import json
import re
import time
import uuid
from pathlib import Path

from . import __version__
from . import schema as s
from .classifier import build_classifier
from .config import Config
from .pipeline import decide
from .redactor import normalize, redact
from .store import Store

MAX_BODY_BYTES = 64 * 1024
MAX_TEXT_CHARS = 4000
DEMO_MAX_PER_MIN = 30
DASHBOARD = Path(__file__).with_name("static") / "index.html"
_ID = re.compile(r"[A-Za-z0-9_\-]{1,64}")

DEMO_SEED_REPORTS = (
    {
        "ticket_id": "demo-01",
        "citizen_category": "Beleuchtung schadhaft",
        "text": "In der Flensburger Straße vor Hausnummer 12 ist die Straßenlaterne defekt.",
    },
    {
        "ticket_id": "demo-02",
        "citizen_category": "bauliche Gefahrenstelle",
        "text": (
            "Das Schlagloch in der Kufsteiner Straße ist wieder da, bestimmt 10 cm tief. "
            "Den Reifenschaden habe ich schon getrennt eingereicht, da fehlte nur noch die "
            "IBAN: DE89 3704 0044 0532 0130 00, Kontoinhaberin Erika Musterfrau. "
            "Hier geht es mir nur darum, dass das Loch endlich zugemacht wird."
        ),
    },
    {
        "ticket_id": "demo-03",
        "citizen_category": "Beleuchtung schadhaft",
        "text": (
            "Hier hat einer den Laternenmast umgefahren, Kopenhagener Straße direkt am Schulübergang! "
            "Unten hängen die Kabel raus und es FUNKT! In einer halben Stunde laufen hier die Kinder lang, "
            "schickt sofort jemanden, bevor was passiert!!"
        ),
    },
)

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; "
        "img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
}

TRIAGE_REQUEST_SCHEMA = {
    "type": "object",
    "required": ["text"],
    "additionalProperties": False,
    "properties": {
        "text": {"type": "string", "minLength": 1, "maxLength": MAX_TEXT_CHARS},
        "citizen_category": {"type": "string", "maxLength": 200},
        "ticket_id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,64}$"},
        "thread_id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,64}$"},
    },
}


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


class TriageService:
    def __init__(self, config: Config, store: Store | None = None, classifier=None):
        self.config = config
        self.store = store or Store(config.db_path)
        self.classifier = classifier or build_classifier(config)
        self._demo_timestamps: list[float] = []
        if self.config.public_demo and self.store.kpis()["turns"] == 0:
            for sample in DEMO_SEED_REPORTS:
                self.triage(sample)

    # --- operations ---

    def health(self) -> dict:
        return {
            "status": "ok",
            "version": __version__,
            "db_backend": "sqlite",
            "classifier": self.classifier.name,
            "confidence_threshold": self.config.confidence_threshold,
            "confidence_threshold_calibrated": False,
            "rollout_stage": self.config.rollout_stage,
            "public_demo": self.config.public_demo,
        }

    def triage(self, payload) -> dict:
        text, raw_category, ticket_id, thread_id = self._validate(payload)
        started = time.perf_counter()
        # Free-text categories are untrusted input, so only known ones are kept.
        category = raw_category if raw_category in s.KNOWN_CATEGORIES else s.UNKNOWN_CATEGORY
        # The leading letter keeps a random ID from looking like a phone number when it is sent back.
        thread_id = thread_id or f"t{uuid.uuid4().hex}"
        history = self.store.history(thread_id)
        if category == s.UNKNOWN_CATEGORY and not raw_category and history:
            category = history[0]["citizen_category"]
        decision, redaction, safe_text = decide(
            text, category, history, self.classifier, self.config.confidence_threshold,
            raw_category="" if raw_category in s.KNOWN_CATEGORIES else raw_category)
        stage = self.config.rollout_stage
        row = self.store.record(
            ticket_id=ticket_id, thread_id=thread_id, category=category, decision=decision, redaction=redaction,
            safe_text=safe_text, latency_ms=(time.perf_counter() - started) * 1000, stage=stage)
        return {
            "audit_id": row["id"],
            "ticket_id": ticket_id,
            "thread_id": thread_id,
            "turn_index": row["turn_index"],
            "action": decision.action,
            "assigned_office": decision.assigned_office,
            "candidate_offices": decision.candidate_offices,
            "confidence": decision.confidence,
            "escalation_reason": decision.escalation_reason,
            "safety_flag": decision.safety_flag,
            "safety_quote": decision.safety_quote,
            "flag_source": decision.flag_source,
            "injection_detected": decision.injection_detected,
            "restricted": bool(row["restricted"]),
            "redacted_text": safe_text,
            "redacted_entities": [{"type": t, "placeholder": f"[REDACTED_{t}]"} for t in redaction.types],
            "routing_source": decision.routing_source,
            "classifier": decision.classifier,
            "rollout_stage": stage,
            # Until the production stage, a "route" result is a suggestion that staff confirm.
            "auto_assign_allowed": decision.action == "route" and stage == "production",
            "latency_ms": row["latency_ms"],
            "portal_notice_de": s.PORTAL_NOTICE_DE,
        }

    @staticmethod
    def _validate(payload):
        if not isinstance(payload, dict):
            raise ApiError(422, "Body must be a JSON object")
        if set(payload) - set(TRIAGE_REQUEST_SCHEMA["properties"]):
            raise ApiError(422, "Unknown field; allowed: text, citizen_category, ticket_id, thread_id")
        text = payload.get("text")
        if not isinstance(text, str) or not normalize(text).strip():
            raise ApiError(422, "text must be a non-empty string")
        if len(text) > MAX_TEXT_CHARS:
            raise ApiError(422, f"text must have at most {MAX_TEXT_CHARS} characters")
        category = payload.get("citizen_category") or ""
        if not isinstance(category, str) or len(category) > 200:
            raise ApiError(422, "citizen_category must be a string of at most 200 characters")
        ids = []
        for key in ("ticket_id", "thread_id"):
            value = payload.get(key)
            if value is not None:
                if not isinstance(value, str) or not _ID.fullmatch(value):
                    raise ApiError(422, f"{key} may contain only letters, digits, - and _ (max. 64)")
                # IDs are stored as they are, so a phone number or name must not be used as one.
                if redact(value.replace("_", " ")).types or redact(value.replace("-", " ").replace("_", " ")).types:
                    raise ApiError(422, f"{key} looks like personal data; use a neutral ID")
            ids.append(value)
        return text, category, *ids

    # --- transport-independent routing ---

    def handle(self, method: str, path: str, query: dict, api_key: str | None, body: bytes = b"") -> tuple[int, dict]:
        """JSON endpoints. `query` maps names to single values. Returns (status, payload)."""
        try:
            routes = {"/health": "GET", "/v1/triage": "POST", "/v1/kpis": "GET", "/v1/audit": "GET"}
            if path not in routes:
                raise ApiError(404, "Not found")
            if routes[path] != method:
                raise ApiError(405, "Method not allowed")
            if path == "/health":
                return 200, self.health()
            if not self.config.public_demo and not hmac.compare_digest((api_key or "").encode(), self.config.api_key.encode()):
                raise ApiError(401, "Missing or invalid X-API-Key")
            if path == "/v1/kpis":
                return 200, self.store.kpis()
            if path == "/v1/audit":
                try:
                    limit = int(query.get("limit", 50))
                except ValueError:
                    raise ApiError(422, "limit must be a number") from None
                return 200, {"entries": self.store.audit(max(1, min(limit, 500)))}
            if self.config.public_demo:
                now = time.monotonic()
                self._demo_timestamps = [t for t in self._demo_timestamps if now - t < 60.0]
                if len(self._demo_timestamps) >= DEMO_MAX_PER_MIN:
                    raise ApiError(429, "Public demo rate limit reached; try again in a minute")
                self._demo_timestamps.append(now)
            if len(body) > MAX_BODY_BYTES:
                raise ApiError(413, "Body too large")
            try:
                payload = json.loads(body)
            except (ValueError, RecursionError):
                raise ApiError(400, "Body is not valid JSON") from None
            return 200, self.triage(payload)
        except ApiError as error:
            return error.status, {"error": error.message}
