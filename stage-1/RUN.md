# Exposure — Stage 1 (`stage-1/`)

HTTP backend tracking deployed packages, security advisories, open exposures, monotonic logical days, caller tokens with rotation history, idempotent writes, risk summaries, and daily patch plans.

## Build & Run (Docker)

From the `stage-1/` directory:

```sh
docker build -t exposure-stage-1 .
docker volume create exposure-stage-1-data
docker run -d --name exposure-stage-1 \
  -e PORT=8000 \
  -p 8000:8000 \
  -v exposure-stage-1-data:/data \
  exposure-stage-1
```

Wait until healthy:

```sh
curl -sf http://localhost:8000/health
```

Abrupt restart persistence check (state stored in `/data/exposure.db` with SQLite `journal_mode=WAL` and `synchronous=FULL`):

```sh
docker kill exposure-stage-1
docker start exposure-stage-1
curl -sf http://localhost:8000/health
```

To run on a custom port, set both `-e PORT=<port>` and `-p <port>:<port>`. No outbound network access is required at runtime.

## Build & Run (Local Python, without Docker)

Requires Python 3.12+ (tested locally on Python 3.13.2). From the `stage-1/` directory:

```sh
pip install -r requirements.txt
# Optional: set DB_PATH (defaults to ./data/exposure.db when /data is unavailable) and PORT (default 8000)
uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 1
```

PowerShell example:

```powershell
$env:PORT = "8000"
$env:DB_PATH = ".\data\exposure.db"
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 1
```

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `PORT` | `8000` | TCP port Uvicorn binds on `0.0.0.0`. |
| `DB_PATH` | `/data/exposure.db` (if writable) or `./data/exposure.db` | Path to the persistent SQLite database file. Parent directory is created automatically. |
| `DATA_DIR` | unset | Alternative directory containing `exposure.db` (used if `DB_PATH` is unset). |

## Tests

From the `stage-1/` directory:

```sh
pip install -r requirements-dev.txt
pytest -v
```
