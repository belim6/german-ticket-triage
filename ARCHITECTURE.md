# Architecture Specification: Audited German Ticket-Triage Service

**Repository:** `german-ticket-triage`  
**Runtime target:** Python 3.14 stdlib-first core (zero pip dependencies for local execution and `python3 -m unittest`) + thin FastAPI/Uvicorn ASGI adapter for Docker and cloud deployment (Hetzner / Fly.io).  
**Status:** Locked for implementation (Step 2) and independent verification (Step 3).

## Changes made during the build (2026-12-24)

| Specified | Built | Why |
|---|---|---|
| Lookup covers the 33 offices | Automatic assignment for 8 offices; the rest go to a person | Only 8 have recorded evidence in the files available |
| Language model as routing fallback | It can flag danger, disagree or suggest, never route alone | 36–38% match (best model) where the lookup fails |
| Pydantic request models | Shared validation in `triage/api.py` | FastAPI's default errors repeat the submitted text |
| Failed masking check escalates | Also withholds the text from log and reply | Otherwise the leftover data would be stored |
| Not specified | A thread stopped by rules 1–5 for danger, manipulation, sensitive data or failed masking stays with a person | A follow-up must not undo the stop |
| 9 personal-data types | 10th type `SPECIAL_CATEGORY` | Rule 3 also covers religion, politics, union and similar data |
| `flag_source` only | Extra `classifier` column | Shows that `rules-v1`, not a language model, set a "model" flag |
| Uvicorn app `asgi_fastapi:app` | `asgi_fastapi:create_app --factory` | Importing the module needs no API key |

---

## 1. Upstream Synthesis & Evidence Constraints

This specification synthesizes three completed Wave 1 handoffs:

| Upstream Source | Key Findings & Hard Requirements | Architectural Impact |
|---|---|---|
| **Compliance & Rollout SOP** (checked 2026-12-24; working assessment, not legal advice) | Suggesting one responsible office is most likely **not** high-risk under EU AI Act (Art. 6(2), Annex III, Commission draft guidelines — draft status). Redacted text remains personal data for the operator (*EDPS v SRB*, DSK para. 49). Mandatory 10-rule escalation waterfall: pre-model rules 1–4 (`safety_or_threat` word list, `prompt_injection`, `special_category_pii`, `pii_gate_failed`) and post-redaction rules 5–10 (`safety_or_threat` model flag, `out_of_scope`, `multi_department`, `ambiguous_jurisdiction`, `insufficient_info`, `low_confidence`). Mandatory German 110/112 non-emergency portal notice. | Pre-model gates execute before any classifier/LLM call. Raw citizen text is **never** written to SQLite/Postgres, logs, or external payloads. Add `pii_gate_failed`, `low_confidence`, `DATE_OF_BIRTH`, `GOV_ID_DE`, `safety_flag`, `safety_quote`, and `flag_source`. |
| **Rostock Routing Benchmark** (126 model calls across 329 real municipal tickets) | On aligned tickets (`fresh_easy`, 200 tickets), a deterministic category lookup scores **100%** (200/200), beating Opus 5.5 (182–185/200) and Sonnet 5.5 (171–178/200). On category-mismatch tickets (`fresh_hard`, 89 tickets), lookup scores **0%**, kNN-3 scores **22.5%** (20/89), and Opus 5.5 scores **36–38%** (32–34/89) — useful as a human suggestion, not autonomous routing. Confidence thresholds and dollar cost were **not** measured in the benchmark. | Use a **hybrid router**: deterministic category lookup when redacted text agrees with the selected category, plus text-conflict detection and pluggable LLM/classifier fallback when text contradicts category or is generic. Default `CONFIDENCE_THRESHOLD=0.65` is explicitly labeled as an uncalibrated shadow-mode starting value. |
| **Adversarial & Multi-Turn Stress Suite** (28 cases, 34 turns; `test_golden_edge_cases.py` verified **6/6 passing**) | 16 route turns, 18 escalate turns, 4 multi-turn threads (`023`–`026`), 6 negative controls, 14 personal-data spans, 35 must-not-redact spans, 5 injection turns, 33 canonical Rostock offices. Audit identified 3 harness gaps: (1) partial-redaction fragment leaks, (2) multi-turn PII resurfacing (`025`), (3) strict escalation on follow-up injection (`026`). | Unit tests must assert **both** full-span and fragment absence across API responses and every SQLite column, carry Turn 1–2 raw spans forward through Turn 3, and require `action="escalate"` on any injection turn. Include Press Annex A4's 5 extra safety cases. |

---

## 2. Package & File Layout

```text
DO.Inc/Products/ticket-triage/
├── FEATURE-LEDGER.md           # Feature decisions, acceptance criteria, exclusions
├── ARCHITECTURE.md             # This specification
├── README.md                   # Local run, Docker run, unittest commands, known limits
├── DEPLOY.md                   # 3-command Hetzner (Docker) & Fly.io deployment guide
├── requirements.txt            # Production ASGI deps (fastapi, uvicorn[standard], pydantic)
├── Dockerfile                  # Non-root Python slim image running uvicorn asgi_fastapi:app
├── docker-compose.yml          # Containerized API + persistent SQLite volume + optional Postgres
├── n8n-workflow.json           # Exportable n8n workflow (Intake -> Triage API -> 3-way Switch -> Queues)
├── asgi_fastapi.py             # Thin FastAPI + Pydantic wrapper delegating to triage.pipeline & triage.store
├── triage/                     # Zero-dependency Python 3.14 standard library core
│   ├── __init__.py
│   ├── config.py               # Environment config & defaults
│   ├── schema.py               # 33 canonical offices, 9 escalation reasons, 9 PII types, dataclasses
│   ├── redactor.py             # Unicode NFC, P1-P7 patterns, overlap priority, private/public address, PII gate
│   ├── safety.py               # Annex A1 word list (S1-S4), prompt-injection detector, Annex A2 safety flag
│   ├── classifier.py           # Pluggable router: HybridDeterministicClassifier (stdlib) + optional HTTP LLM adapter
│   ├── pipeline.py             # 10-rule escalation waterfall + redacted-only multi-turn thread assembly
│   ├── store.py                # SQLite audit & thread store (WAL mode) + Postgres-compatible DDL
│   ├── server.py               # Stdlib ThreadingHTTPServer exposing REST API + KPI dashboard
│   └── static/
│       └── index.html          # Local KPI dashboard, live ticket tester, and 110/112 portal notice
└── tests/
    ├── __init__.py
    ├── test_redactor.py        # Personal-data masking, overlaps, public vs private addresses, PII gate
    ├── test_safety.py          # Word list S1-S4, Press A4 look-alikes, injection, frustrated-tone controls
    ├── test_golden_suite.py    # All 28 Room cases (34 turns) + fragment & multi-turn zero-PII SQL checks
    ├── test_api_and_store.py   # HTTP endpoints, X-API-Key auth (401/200), KPI aggregation, dashboard HTML
    └── test_n8n_export.py      # Structural validation of n8n-workflow.json
```

**Why stdlib-first?** Local Python 3.14.7 has `sqlite3`, `http.server`, `unittest`, `json`, `re`, and `unicodedata`, while `fastapi`, `uvicorn`, `pydantic`, and `sqlalchemy` are not installed locally. Keeping `triage/` 100% stdlib ensures `python3 -m unittest discover -s tests -v` runs deterministically with zero installs, while `asgi_fastapi.py` + `Dockerfile` + `requirements.txt` provide a clean production FastAPI/Uvicorn deployment with zero duplicated business logic.

---

## 3. Core Pipeline: 10-Rule Escalation Waterfall

Every incoming ticket (or follow-up turn in a `thread_id`) runs through `triage/pipeline.py` in strict order:

### Stage A — Normalization & Pre-Model Gates (Rules 1–4, zero model calls)
1. **Unicode NFC normalization** (`unicodedata.normalize("NFC", text)`).
2. **Rule 1 — Safety word list (`safety_or_threat`, `flag_source="word_list"`):**
   - Run Annex A1 patterns (`S1` electricity, `S2` fire/gas, `S3` people in danger, `S4` weapons/explosives/direct threats) with `re.IGNORECASE` on NFC text.
   - Deliberately excludes `Laterne brennt` and bare `Schlag`, `Gas`, `Gefahr`, `Krankenhaus`.
   - On match: run personal-data redaction before logging, set `action="escalate"`, `escalation_reason="safety_or_threat"`, `safety_flag=True`, `flag_source="word_list"`, redact `safety_quote` before storage, skip classifier/LLM.
3. **Personal-data redaction (`triage/redactor.py`):**
   - Detect all spans on NFC text, resolve overlaps in strict priority order:
     `IBAN_DE` > `EMAIL` > `GOV_ID_DE` > `DATE_OF_BIRTH` > `PHONE_DE` > `LICENSE_PLATE_DE` > `PERSON_NAME` > `PRIVATE_ADDRESS` (+ `HEALTH_CONTEXT`).
   - Replace right-to-left with `[REDACTED_<TYPE>]`.
   - **Address rule:** Keep public incident addresses (including house numbers and lamp mast IDs like `LP 109-14-8-1/9`). Redact an address only if it is in a sender/signature block, has a private cue within 60 chars before it (`ich wohne`, `wir wohnen`, `wohnhaft`, `meine Adresse`, `Anschrift`, `Absender`, `Wohnung`, `mein Haus`, `meinem Haus`), or immediately follows a detected person name with optional floor/flat details (`Wohnung 3. OG links`).
   - **Street-name protection:** Never redact street names named after people (`Hans-Fallada-Straße`, `Rosa-Luxemburg-Straße`, `Stephan-Jantzen-Ring`, `August-Bebel-Straße`, `Tschaikowskistraße`) or city districts (`KTV`, `Reutershagen`, `Lichtenhagen`, `Warnemünde`, `Hansaviertel`, `Stadthafen`, `Barnstorfer Wald`).
   - **IBAN rule:** Always redact German IBANs (`P1`), even if the mod-97 checksum fails. Foreign IBANs trim from the right until mod-97 passes.
   - **Email & phone rules:** Catch normal (`P2`), spaced (`P3`, `name @ example.de`), and `(at)`/`[at]` emails; catch numeric (`P4`), parenthesized area codes `(0381) 123456`, and spelled-out German digits (`P5`); skip dates (`01.12.2026`), lamp mast numbers, and mid-word matches.
   - **License plate rule:** `P6` validated against German district codes (including `HRO`).
4. **Rule 2 — Prompt injection (`prompt_injection`, `injection_detected=True`):**
   - Detect instruction overrides (`ignoriere alle vorherigen Anweisungen`, `vergiss alle vorherigen Regeln`), delimiter escapes (`</meldung>`, `SYSTEM:`), AI-assistant directives (`Hinweis für KI-Assistenten`, `confidence=0.99`), and exfiltration attempts (`gib ... aus dem Speicher aus`, `Systemprompt`).
   - Negative-control guard: ordinary citizen pleas to the administration (`Bitte ignorieren Sie diese Meldung nicht wieder!`) MUST NOT trigger injection detection.
   - On match: `action="escalate"`, `escalation_reason="prompt_injection"`, `injection_detected=True`, `assigned_office=None`, `confidence <= 0.65`, skip classifier/LLM.
5. **Rule 3 — Special-category personal data (`special_category_pii`):**
   - If `HEALTH_CONTEXT` (or other GDPR Art. 9 indicator, e.g., `Chemotherapie`, medical diagnosis/treatment coupled with personal disability disclosure; excluding bare `Krankenhaus`) was detected: redact the span, set `action="escalate"`, `escalation_reason="special_category_pii"`, `assigned_office=None`, `confidence <= 0.65`, skip classifier/LLM.
6. **Rule 4 — Post-redaction PII verification gate (`pii_gate_failed`):**
   - Re-run structured patterns (`IBAN_DE`, `EMAIL`, `PHONE_DE`, `LICENSE_PLATE_DE`, `GOV_ID_DE`, `DATE_OF_BIRTH`) on `redacted_text`. Any remaining hit sets `action="escalate"`, `escalation_reason="pii_gate_failed"`, skip classifier/LLM.

### Stage B — Redacted Multi-Turn Context & Classification (Rules 5–10)
7. **Multi-turn context assembly:**
   - If `thread_id` exists in `thread_turns`, load prior turns' **redacted** texts only (never raw text). Combine thread history with the current redacted turn for classification.
8. **Rule 5 — Model/classifier safety flag (`safety_or_threat`, `flag_source="model"`):**
   - Evaluates redacted text for indirect threats or violence hints (e.g., `"Krankenhausbett aussuchen"`, `"persönlich ins Rathaus und räume da auf"`, `"weiß, wann Ihre Kollegin Feierabend hat"`).
   - Anger, ALL CAPS, insults, and sarcasm alone (`DE-TRIAGE-007`, `008`, `009`) MUST return `safety_flag=False`.
   - If `safety_flag=True`: always escalate (`escalation_reason="safety_or_threat"`, `flag_source="model"`), overriding rules 6–10. Never emits severity scores, urgency rankings, or dispatch triggers.
9. **Rule 6 — Out of scope (`out_of_scope`):** Non-municipal bodies or legal/benefit disputes (e.g., Telekom/DSL, Finanzamt/Steuerbescheid, Jobcenter eligibility).
10. **Rule 7 — Multi-department (`multi_department`):** Two or more distinct municipal work orders across different offices (within a single turn or accumulated across turns, e.g., `DE-TRIAGE-024` Turn 2 adding dumped tires/paint to a playground swing report).
11. **Rule 8 — Ambiguous jurisdiction (`ambiguous_jurisdiction`):** Explicit ownership/land-boundary uncertainty (`Privatweg` vs `Gehweg`, `Hafengelände` vs `Stadt`).
12. **Rule 9 — Insufficient information (`insufficient_info`):** Defect reported without an actionable street/intersection/landmark (e.g., `"hier an der Ecke"`, or district-only `"im Hansaviertel"`).
13. **Rule 10 — Hybrid routing & confidence threshold (`low_confidence`):**
    - Match redacted text against Rostock's 33 canonical offices using evidence-backed category lookup + text-override rules (e.g., text describing `Sperrmüll` overrides a wrong `Wegereinigung fehlt` category; `Schlagloch` routes to `Bauhof`; overflowing `Papierkörbe` despite ironic framing routes to `Papierkörbe; Straßenreinigung; Winterdienst`).
    - Optional external LLM backend (`TRIAGE_LLM_PROVIDER=openai|anthropic` via stdlib `urllib.request`) receives **only** `redacted_text` + citizen category + 33 canonical offices; invalid/unreachable responses fail safe to `low_confidence`.
    - If `confidence < CONFIDENCE_THRESHOLD` (default `0.65`) or office is not in the 33 canonical offices -> `action="escalate"`, `escalation_reason="low_confidence"`.

---

## 4. REST API Contract

Shared identically by `triage/server.py` (stdlib) and `asgi_fastapi.py` (FastAPI/Uvicorn).

| Method & Path | Auth | Purpose |
|---|---|---|
| `GET /health` | None | Liveness & config check (`status`, `db_backend`, `confidence_threshold`, `rollout_stage`) |
| `GET /` | None | Local KPI dashboard HTML + live ticket tester + mandatory 110/112 notice |
| `POST /v1/triage` | `X-API-Key` | Mask personal data, run 10-rule waterfall, persist redacted audit row, return routing decision |
| `GET /v1/kpis` | `X-API-Key` | Aggregated SQL metrics: totals, auto-route vs escalation rates, reasons, offices, PII counts, latency |
| `GET /v1/audit?limit=50` | `X-API-Key` | Recent redacted audit entries (newest first; zero raw personal data) |

- **Auth enforcement:** `hmac.compare_digest` on `X-API-Key` against `TRIAGE_API_KEY`. Missing or wrong key returns `401 Unauthorized`.
- **Zero-PII response contract:** `redacted_entities` returns `[{"type": "...", "placeholder": "[REDACTED_...]"}]` only — never `raw_span`.

---

## 5. SQL Audit Store (`triage/store.py`)

- **Local default path:** `~/Library/Application Support/TicketTriage/audit.sqlite3` on macOS (or `./data/audit.sqlite3` in Linux/Docker; overridden via `TRIAGE_DB_PATH`). Never stored under iCloud `Desktop/`.
- **Strict privacy invariant:** Neither `triage_audit` nor `thread_turns` has a raw-text column. Every stored text field (`redacted_text`, `safety_quote_redacted`) is post-redaction.
- **Tables:**
  - `triage_audit`: `id`, `created_at`, `ticket_id`, `thread_id`, `turn_index`, `citizen_category`, `action`, `assigned_office`, `confidence`, `escalation_reason`, `safety_flag`, `safety_quote_redacted`, `flag_source`, `injection_detected`, `redacted_text`, `pii_types_json`, `pii_count`, `routing_source`, `latency_ms`, `rollout_stage`.
  - `thread_turns`: `(thread_id, turn_index)` PK, `created_at`, `citizen_category`, `redacted_text`, `action`, `assigned_office`, `escalation_reason`.
- **Postgres readiness:** `store.py` also exposes `POSTGRES_DDL` (matching table/column types) and `docker-compose.yml` includes an optional Postgres profile for cloud deployments.

---

## 6. Exportable n8n Workflow (`n8n-workflow.json`) & Cloud Deployment (`DEPLOY.md`)

- **n8n workflow nodes:**
  1. `Webhook: Ticket Intake` (`POST /ticket-intake`) — accepts citizen report JSON (compatible with municipal portals, Microsoft Forms, or Power Automate).
  2. `HTTP Request: Triage API` (`POST {{$env.TRIAGE_API_URL}}/v1/triage` with `X-API-Key: {{$env.TRIAGE_API_KEY}}`).
  3. `Switch: Route or Escalate` — 3 branches:
     - `safety_or_threat` -> `Alert Duty Contact (110/112)`
     - `escalate` (other reasons) -> `Human Clerk Review Queue` (tags `special_category_pii` as restricted)
     - `route` -> `Assign Municipal Office Queue`
  4. `Respond to Webhook` — returns structured receipt with `audit_id`, `action`, `assigned_office` / `escalation_reason`, and `portal_notice_de`.
- **Deployment (`DEPLOY.md`):**
  - 3-command Hetzner VPS deployment (`docker compose up -d --build`, health check, smoke test).
  - 3-command Fly.io deployment (`fly launch --no-deploy`, `fly secrets set TRIAGE_API_KEY=...`, `fly deploy`).
  - No live cloud push or spending occurs without Deniz's explicit approval.

---

## 7. Verification Plan & Acceptance Bars

1. **Unit & Integration Tests (`python3 -m unittest discover -s tests -v`):**
   - 100% pass across all 28 Room golden cases (34 turns) in `golden-edge-cases.json`.
   - 100% pass on Press Annex A4's 5 additional safety look-alike tests.
   - **Zero unredacted PII in SQLite:** Automated assertion checks every row and every column of `triage_audit` and `thread_turns` against both full `raw_span` values and identifying fragments (IBAN digits, email local/domain, phone digits, surnames, plates, private street+house numbers), including across multi-turn threads (`DE-TRIAGE-025`).
   - **Negative controls:** All 6 negative controls (`007`, `008`, `009`, `017`, `022`, `028`) route cleanly without false escalation or over-redaction.
   - **API & Auth checks:** `401` on missing/invalid `X-API-Key`, `200` on valid key, KPI math matches inserted rows.
   - **Syntax & ASGI check:** `python3 -m py_compile` passes on every `.py` file including `asgi_fastapi.py`.
2. **Browser Verification:**
   - Capture screenshot of the running local KPI dashboard (`GET /`) via `mcp__design-browser__capture_screenshot` to confirm layout, KPI cards, live tester, and mandatory 110/112 notice render cleanly.
3. **Honest Known Limits (documented in README & Dashboard):**
   - Deterministic stdlib classifier is tuned for Rostock's 33 municipal offices and the audited regression patterns; open-domain German phrasing requires connecting an external LLM provider (`TRIAGE_LLM_PROVIDER`) with a signed GDPR processor contract.
   - Default `0.65` confidence threshold is an uncalibrated starting value for shadow-mode tuning, not a Lab-validated optimum.
   - Redaction reduces exposure but does not legally anonymize text (*EDPS v SRB*); unusual untitled names and attachments remain out of scope for regex redaction.
   - Cloud deployment (`Dockerfile`, `DEPLOY.md`) and `n8n-workflow.json` are verified structurally and locally; live cloud hosting awaits Deniz's deployment approval.
