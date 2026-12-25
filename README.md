# German Ticket Triage

> **Bilingual Case Study (EN / DE):** [belim6.github.io/ne-one/case/german-ticket-triage/](https://belim6.github.io/ne-one/case/german-ticket-triage/)

Reads a German citizen report, masks personal data such as names, emails and IBANs, and then either suggests one responsible city office or hands the report to a person with a reason. Only the masked text is stored.

## Run it

| Task | Command |
|---|---|
| Local server, nothing to install | `python3 -m triage.server`, then open the link it prints (port 4196) |
| Tests | `python3 -m unittest discover -s tests -t . -v` |
| Dashboard with synthetic data | `python3 -m unittest tests.browser_smoke` |
| Docker | `docker compose up -d --build` (needs `TRIAGE_API_KEY` in `.env`), port 8080 |
| Tests including FastAPI | `docker build --target test .` |

```sh
curl -s http://127.0.0.1:4196/v1/triage -H "X-API-Key: $TRIAGE_API_KEY" -H "Content-Type: application/json" \
  -d '{"text":"Die Laterne in der Langen Straße ist aus.","citizen_category":"Beleuchtung schadhaft"}'
```

Endpoints: `GET /health`, `GET /`, `POST /v1/triage`, `GET /v1/kpis`, `GET /v1/audit?limit=50`. Send the returned `thread_id` with a follow-up message to keep it in the same ticket.

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `TRIAGE_API_KEY` | none | Required, at least 16 characters. The local server creates a one-time key if it is missing |
| `CONFIDENCE_THRESHOLD` | `0.65` | Below this, a person decides. Starting value, not calibrated |
| `TRIAGE_ROLLOUT_STAGE` | `shadow` | `shadow`, `pilot`, `production` or `demo`. Only `production` sets `auto_assign_allowed` |
| `TRIAGE_DB_PATH` | macOS: `~/Library/Application Support/TicketTriage/audit.sqlite3` | SQLite file |
| `TRIAGE_LLM_PROVIDER`, `_MODEL`, `_API_KEY` | off | Optional `openai` or `anthropic` check on masked text |
| `TRIAGE_HOST`, `TRIAGE_PORT` | `127.0.0.1`, `4196` | Local server only |

## How it decides

1. Four checks run before any classifier: danger words, attempts to instruct the system, health and similar sensitive data, and a second search for personal data that survived masking. If that last search finds anything, the text is withheld from the log.
2. Then: indirect threats, out of scope, several offices, unclear ownership, missing location, low confidence.
3. A ticket stopped by one of the first four checks, or by an indirect threat, stays with a person for the rest of the thread.

**Confidence** is a rule score. With a known category it is the share of past Rostock tickets in that category recorded at that office (for example 1,142 of 1,166 for street lighting). Text without a usable category gets 0.70, which is a design choice. Conflicts get 0.50, so a person decides.

**The optional language model can only add caution.** It can flag danger, disagree or suggest an office, but never routes a ticket by itself. In the Rostock benchmark the best model matched the recorded office in only 36–38% of the reports where the category lookup fails.

`flag_source: "model"` means the second danger check. `classifier` shows what actually ran: `rules-v1` is fixed rules, not a language model.

## n8n

Import `n8n-workflow.json`, create a Header Auth credential for the webhook, and set `TRIAGE_API_URL` and `TRIAGE_API_KEY` in n8n's environment. Some n8n versions block environment access in nodes; there, set `N8N_BLOCK_ENV_ACCESS_IN_NODE=false` or enter the values in the HTTP node.

The three queue nodes are placeholders: attach Teams, email or the ticket system there. If the API fails, every ticket goes to the clerk queue. The workflow turns off saved execution data, because n8n would otherwise keep the original text.

## Known limits

- **Only 8 of 33 offices are assigned automatically**, because only those have recorded evidence here. All others go to a person, sometimes with a suggestion.
- **The rules were written with the test suite in view.** Passing all 34 turns does not predict accuracy on real reports. On 16 new phrasings by the same author, the first run got 15 right; the miss was fixed and kept as a test.
- **Masking is not anonymisation, and it misses ordinary phrasings.** The suite's 14 personal details are all masked. An independent check then wrote 37 new sentences chosen to be hard: 18 left something readable. Four of those were fixed; 14 still leak and were routed and stored as normal. They are names without a title or listed first name (`Gemeldet von Thorben Hinrichsen`), lower-case names, a short phone number without a label word, a plate in lower case or without a separator, a home address after `Wohne`, `Bei mir` or `Unser Haus`, a birth year, and an email written with `bei`. The second search for leftovers only catches `@` and long digit runs, so it does not stop these. Images and attachments are not read.
- **Danger checks miss common wording.** The word list is the approved one, unchanged. Of 14 new danger sentences it caught 1. `In der Langen Straße brennt ein Auto` passes because the list only knows `Auto brennt`; the same goes for hanging wires, an open power box, a child fallen into a shaft, a misspelling, English, and threats such as `Ich mach euch fertig`. With the default fixed rules there is no language model behind the list, so such a report gets a normal office suggestion. Outside the `production` stage a person still confirms each suggestion.
- **Attempts to instruct the system are only caught in a few fixed wordings.** 8 of 8 new attempts passed unnoticed. None changed the result, because the fixed rules do not follow instructions and the optional language model cannot route. With a language model switched on, such text could talk it out of raising a danger flag.
- **`ticket_id` and `thread_id` are stored as sent.** Obvious phone numbers and capitalised names are refused, but `erika-mustermann` is accepted, so callers must send neutral IDs.
- **To repeat the check:** `python3 -m unittest tests.critic_probe` prints every probe and its result.
- **The location must be in the text.** A map pin or address field is not accepted yet.
- **Unknown categories are not stored**, because free text there could hold personal data.
- **SQLite only.** `postgres-schema.sql` prepares a later move; the service does not write to Postgres.
- **No automatic deletion.** Masked text can still be personal data, so set a retention period before real use.
- **One shared API key**, with no user accounts, roles or rate limit.
- **Not yet run:** the FastAPI app, Docker image, Fly.io setup, n8n import and any real language model. See `DEPLOY.md`.
