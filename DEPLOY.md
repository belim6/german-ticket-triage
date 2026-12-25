# Deploy

Pick one route. Both cost money and put the service on the internet, so they need the owner's go-ahead. **Neither has been run yet.**

Before either route, run `docker build --target test .` once. It runs the full suite with FastAPI installed.

## Hetzner server

You need a server with Docker and Compose, SSH access, and a domain pointing to it. Set these first:

```sh
export SERVER=root@203.0.113.10 TRIAGE_DOMAIN=triage.example.org
```

```sh
rsync -az --exclude .env --exclude data --exclude __pycache__ ./ $SERVER:/opt/ticket-triage/
ssh $SERVER "cd /opt/ticket-triage && { test -f .env || (umask 077; printf 'TRIAGE_API_KEY=%s\nTRIAGE_DOMAIN=%s\n' \$(openssl rand -hex 32) $TRIAGE_DOMAIN > .env); } && docker compose --profile https up -d --build"
curl -fsS --retry 10 --retry-delay 3 --retry-all-errors https://$TRIAGE_DOMAIN/health
```

The API key is created on the server and kept on later deploys. Read it with `ssh $SERVER cat /opt/ticket-triage/.env`. Port 8080 is open on the server itself only; Caddy provides HTTPS on ports 80 and 443.

## Fly.io

You need `flyctl` and an account. Change `app` in `fly.toml` first, because names are global.

```sh
fly launch --no-deploy --copy-config
fly secrets set TRIAGE_API_KEY=$(openssl rand -hex 32)
fly deploy --ha=false
```

Fly.io never shows a secret again, so create the key yourself first if n8n needs it. Keep one machine: the SQLite file lives on a single volume.

## Smoke check

`BASE` is the public address and `KEY` the API key.

| Check | Command | Expected |
|---|---|---|
| Running | `curl -fsS $BASE/health` | `"status":"ok"` |
| Locked | `curl -s -o /dev/null -w '%{http_code}' $BASE/v1/kpis` | `401` |
| Routes | `curl -fsS $BASE/v1/triage -H "X-API-Key: $KEY" -H 'Content-Type: application/json' -d '{"text":"Die Laterne in der Langen Straße ist aus.","citizen_category":"Beleuchtung schadhaft"}'` | `"action":"route"` |

## Before real citizen data

Use synthetic text until the data protection officer is involved, a retention period is set, the hosting contract covers data processing, and a named duty contact receives the danger alerts. Keep the stage at `shadow`.

## Undo

- Hetzner: `docker compose --profile https down` stops the service and keeps the log. Adding `-v` deletes the log for good.
- Fly.io: `fly scale count 0` stops it. `fly apps destroy <app>` deletes it with its data.
