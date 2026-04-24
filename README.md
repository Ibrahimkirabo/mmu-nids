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

## Deployment: VM on a SPAN / mirror port (live network)

A common production-style setup is to run the sensor in a **virtual machine** whose virtual NIC receives traffic from a **switch SPAN (or RSPAN) session** that mirrors a live VLAN or uplink. The notes below apply to that model.

### What SPAN provides

- The switch **copies** frames from configured source ports/VLANs to a **monitor (destination) port**. The VM sees a **passive copy** of traffic, not inline traffic.
- **Detection is typically out-of-band** — SPAN alone does not block attacks; enforcement requires separate controls (firewall, NDR inline appliance, etc.) if you need blocking.
- You may see **VLAN tags**, **asymmetric flows** (only one direction if the session is mis-scoped), or **drops** if the mirror exceeds the monitor port capacity (**oversubscription**).

### VM and hypervisor networking

- The physical **monitor port** must feed the guest NIC (dedicated NIC on the host, or a vswitch port with **promiscuous mode** enabled so the VM receives frames not addressed to its MAC).
- Prefer a **dedicated NIC** for mirror traffic on the hypervisor host; avoid using the SPAN leg as the only path for **management** (SSH, API) so you do not lose access if SPAN is reconfigured or saturated.
- **NTP** on the sensor aligns timestamps with switch and SIEM logs for correlation.

### Sensor sizing and capture

- Busy mirrors can stress **CPU, RAM, and disk** (especially if you retain full **PCAP**). Plan **log rotation**, quotas, and whether you store summaries only vs full packets.
- Linux **raw capture** and **promiscuous** mode align with this stack; grant capture capabilities or use the dashboard **Live Capture** permission flow as documented in [Common Issues](#capture-permission-prompts).

### Governance (required for live networks)

- Obtain **written authorization** defining mirrored sources, data retention, and who may access captures.
- Mirrored traffic may contain **sensitive data** (credentials, regulated data). Apply **access control**, encryption at rest where appropriate, and **minimization**; involve legal/compliance where required.
- Document **SPAN changes** (sources, dates) so investigations remain traceable.

### Testing

- **Validate in a lab first** (synthetic traffic, recorded PCAPs, or a non-production mirror) before relying on production SPAN for coverage claims.
- On a new SPAN, verify visibility (expected broadcasts, known flows, VLAN tags) before tuning detection thresholds.

**Summary for documentation:** *The NIDS runs in an isolated VM whose NIC receives a unidirectional copy of production traffic from a switch mirror session; analysis and alerting are passive unless additional inline controls are deployed.*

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
