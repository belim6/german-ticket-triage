# Feature Ledger — German Ticket-Triage Service

Every feature enters this ledger before implementation, with explicit user value, status, acceptance criteria, and exclusions.

## F1 — Personal-Data Masking & Verification Gate (GDPR/DSGVO)
- **User value:** Masks names, emails, phone numbers, IBANs, license plates, private addresses, dates of birth, government IDs, and health disclosures before any AI call or SQL log write, while keeping public incident locations readable.
- **Status:** independently checked 2026-12-24. Suite criteria met (14 of 14 details masked, nothing in replies or SQLite). Outside the suite, 14 of 37 new hard sentences still leak a name, short phone number, plate, address or birth year; see README, Known limits
- **Acceptance criteria:**
  - Passes all 14 personal-data spans and 35 must-not-redact spans in the 28-case (34-turn) golden stress suite.
  - Zero full spans or identifying fragments appear in redacted API responses or any SQLite column, including across multi-turn threads.
  - Post-redaction verification pass triggers `pii_gate_failed` if any structured pattern survives.
- **Exclusions:** Image/PDF attachment OCR redaction; statistical NER models requiring third-party pip packages.

## F2 — Two-Layer Safety & Prompt-Injection Escalation
- **User value:** Catches acute physical dangers (live wires, fire, gas) and threats to staff via a deterministic word list plus a secondary safety flag, and blocks prompt-injection attempts before routing, without false alarms on angry or sarcastic citizens.
- **Status:** independently checked 2026-12-24. Suite and SOP examples pass, and the word list matches the approved one. Outside the suite it caught 1 of 14 new danger sentences and 0 of 8 new instruction attempts. The second flag is rule-based; no real language model has been run. Extending the word list needs a named person's approval
- **Acceptance criteria:**
  - Implements Press Annex A 10-rule escalation waterfall with `safety_flag`, `safety_quote`, and `flag_source` (`word_list` | `model`).
  - Escalates all safety (`010`, `011` + Press A4 triggers) and prompt-injection (`018`–`021`, `026`) turns while routing all 6 negative controls (`007`–`009`, `017`, `022`, `028`).
  - Displays the mandatory German 110/112 non-emergency portal notice.
- **Exclusions:** Automated emergency dispatch, urgency/severity scoring, or citizen risk profiling.

## F3 — Hybrid Municipal Ticket Router & Confidence Escalation
- **User value:** Routes clear municipal reports to one of 33 canonical Rostock offices using fast category lookup plus text-conflict detection, and hands ambiguous, multi-department, out-of-scope, incomplete, or low-confidence (`< 0.65`) tickets to human clerks.
- **Status:** independently checked 2026-12-24. 34 of 34 turns pass; the threshold escalates strictly below the set value. Automatic assignment covers 8 of 33 offices. The 0.65 value is not calibrated: every score is 0.80 or more, 0.70, 0.50 or 0, so it only separates those fixed levels
- **Acceptance criteria:**
  - 100% pass on all 28 golden cases (34 turns), including multi-turn state transitions (`023`–`026`) and category-text contradiction (`008`).
  - Pluggable optional LLM adapter (`urllib.request`, redacted-text-only) that fails safe to `low_confidence` on error.
  - Configurable `CONFIDENCE_THRESHOLD` (default `0.65`, documented as shadow-mode starting value).
- **Exclusions:** Training custom ML models; automatic citizen replies or ticket closure.

## F4 — Authenticated REST API, SQLite Audit Log & Local KPI Dashboard
- **User value:** Provides an API-key-protected HTTP service (`POST /v1/triage`, `GET /v1/kpis`, `GET /v1/audit`, `GET /health`) backed by a redacted-only SQLite audit store and a local browser dashboard for monitoring routing and escalation KPIs.
- **Status:** independently checked 2026-12-24. Local server tested and dashboard re-captured at 1440 and 390 px; the FastAPI app is still only syntax-checked, because FastAPI and Docker are not available on this machine
- **Acceptance criteria:**
  - Zero-dependency Python 3.14 stdlib server (`triage/server.py`) passes `python3 -m unittest` without pip installs.
  - Thin `asgi_fastapi.py` adapter mirrors the exact API contract for Uvicorn/Docker.
  - `X-API-Key` auth returns `401` on missing/invalid keys.
  - SQLite database defaults to `~/Library/Application Support/TicketTriage/audit.sqlite3` (never iCloud Desktop).
  - Local dashboard screenshot verified in headless browser.
- **Exclusions:** Multi-tenant RBAC, OAuth2/Entra ID live SSO integration (documented as future deployment extension).

## F5 — Exportable n8n Workflow & Cloud Deployment Package
- **User value:** Lets operations teams import a ready-made n8n automation workflow (intake -> mask & classify -> 3-way branch for office queue, human review, or safety alert) and deploy the containerized service to Hetzner or Fly.io in 3 commands.
- **Status:** files written and read line by line by the independent check; n8n structure tested. Docker build, n8n import and deployment not run, so no live endpoint has been smoke-checked
- **Acceptance criteria:**
  - Valid `n8n-workflow.json` verified by automated structural unit test.
  - `Dockerfile`, `docker-compose.yml`, `requirements.txt`, and 3-command `DEPLOY.md` included and reviewed by Critic.
- **Exclusions:** Executing live cloud deployment, spending money, or pushing to public registries without founder approval.
