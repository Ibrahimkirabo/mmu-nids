# MMU NIDS

Network Intrusion Detection System (NIDS) with:
- FastAPI backend
- React + Vite dashboard
- Hybrid detection workflow (signature-style logic + ML scoring)
- Live capture utilities and offline ingestion (Suricata `eve.json`, PCAP upload)

## What you need

Before you clone, have these installed:

| Need | Why |
|------|-----|
| **Git** | To clone the repository |
| **Python 3** | Backend (use `python3-venv` + `python3-pip` on Debian-based systems) |
| **Node.js + npm** | Frontend; `./start.sh` requires `npm` in your `PATH` |
| **Linux tools** (optional) | For live capture: the host may need extra permissions (see below) |

**Debian / Kali / Ubuntu** (one-liner for most dependencies):

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip nodejs npm
```

## Quick Start (Clone and Run)

### 1) Clone from GitHub

HTTPS:

```bash
git clone https://github.com/ibrahimkirabo/mmu-nids.git
cd mmu-nids
```

SSH (if you use SSH keys with GitHub):

```bash
git clone git@github.com:ibrahimkirabo/mmu-nids.git
cd mmu-nids
```

### 2) Set up the backend virtual environment

```bash
cd backend
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
cd ..
```

### 3) Start the full stack

```bash
./start.sh
```

When it starts successfully:

- **Frontend:** `http://localhost:5173`
- **Backend:** `http://localhost:8080`
- **API docs:** `http://localhost:8080/docs`

Press `Ctrl+C` to stop both services.

## What you can do after it runs

- **Use the web dashboard** — log in, browse alerts, metrics, and (with the right role) provide feedback, manage captures, and use reporting/export where enabled.
- **Call the API** — explore and test endpoints at `/docs` (OpenAPI). Routes are available under both `/api/*` and `/api/v1/*`.
- **Offline / lab workflows** — ingest Suricata `eve.json` events, upload PCAPs, and run analysis flows without a full production network tap.
- **Live capture (Linux)** — select an interface and use the dashboard’s capture permission flow if raw capture needs elevated capabilities.

**Default logins** (local dev only; change in production):

- `admin / admin123`
- `analyst / admin123`
- `viewer / admin123`

Change these passwords immediately in any real deployment.

## Common Issues

### `npm: command not found`
Install Node.js/npm and re-run `./start.sh`.

### Capture permission prompts
Live capture may require elevated capabilities on Linux interfaces.  
If auto-grant is skipped, use the dashboard permission flow in **Live Capture**.

### Modified `data/users.json` after running
This is runtime state (expected). If you do not want it in local `git status`, ignore it locally:
```bash
echo "data/users.json" >> .git/info/exclude
```

## Project Layout

```text
nids/
  backend/              # FastAPI services, detection core, API routes
  frontend/             # React dashboard (Vite)
  data/                 # Models, runtime state, captures/reports
  start.sh              # Launch backend + frontend together
  MILESTONES.md         # Implementation roadmap/progress
```

## Development Notes

- Backend serves both `/api/*` and `/api/v1/*` route families for compatibility.
- Frontend defaults to backend on `http://127.0.0.1:8080`.
- For frontend-specific usage, see `frontend/README.md`.

## License

Add your preferred license (MIT/Apache-2.0/etc.) in `LICENSE`.
