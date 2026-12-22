# Stockroom

Stockroom is a small inventory and reporting service for a warehouse team.
Staff look up items, export reports, preview supplier links and import
stock snapshots from the old system.

> This app is deliberately vulnerable. It was written as a scan target for
> llm-vuln-triage. Never install, deploy or serve it.

## Deployment

- Internet-facing: the web routes in `stockroom/app.py` are reachable from
  the public internet through an nginx reverse proxy. Login is required for
  most routes, but `/login`, `/search`, `/greet`, `/next` and
  `/fetch-preview` are public.
- Runs on Linux (Debian 12) under gunicorn with 4 workers on Python 3.11.
  The Werkzeug development server and its interactive debugger are never
  used in production.
- nginx does not cache responses. It buffers each request body and forwards
  it to gunicorn with a Content-Length header (nginx default).
- No outbound proxy. The service account has no `.netrc` file.
- Notes are shared: every logged-in user sees the notes of the whole team.
- The SQLite database and the `reports/` folder sit on the same host.
- `scripts/maintenance.py` is a command-line tool that operators run by hand
  on the server. It is not reachable over HTTP.
- `stockroom/legacy_import.py` reads the nightly snapshot that the old system
  writes into `/var/lib/stockroom/incoming/`. Only the import service account
  can write to that folder.

## Layout

- `stockroom/app.py`: Flask routes
- `stockroom/db.py`: SQLite queries
- `stockroom/files.py`: report files
- `stockroom/jobs.py`: shell jobs
- `stockroom/integrations.py`: supplier links and webhooks
- `stockroom/serialization.py`: imports
- `stockroom/auth.py`: login and tokens
- `stockroom/notes.py`: user notes with HTML cleaning
- `stockroom/cache.py`: response cache and ETags
- `stockroom/legacy_import.py`: nightly import from the old system
- `scripts/maintenance.py`: operator tool
- `tests/`: test fixtures
