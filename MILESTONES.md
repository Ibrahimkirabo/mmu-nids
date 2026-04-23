# MMU NIDS Implementation Milestones

For how to run the backend and frontend locally, see **[README.md](README.md)** in the repository root.

This file maps the system design document sprint plan to the current state of the repository and the next concrete steps to move forward.

## Current state (as implemented in `backend/app/main.py`)
The repo currently contains a minimal FastAPI backend prototype that:
- Exposes REST endpoints for health, analysis, alerts listing, feedback, metrics, and simulation.
- Uses a `RandomForestClassifier` trained on small in-code seed samples.
- Applies a simple heuristic “signature score” and combines it with the RF score.
- Updates the RF model immediately when feedback is submitted (in-memory alerts + model persistence via `joblib`).
- Refactors the backend into layer-aligned modules (`backend/app/core/*`, `backend/app/api/*`) without changing the prototype behavior.
- Adds offline ingestion endpoints:
  - `POST /api/suricata/eve/ingest` (submit `eve.json` events)
  - `POST /api/pcap/upload` (upload a Wireshark PCAP and generate flow features + alerts)

It does not yet implement the multi-container layered architecture described in the design document (SPAN/pcap capture, Suricata IDS-only pipeline, Postgres persistence, JWT auth/roles, web/mobile UI).

## Sprint deliverables vs progress (design document “Development Plan” timeline)

1.1–1.2 (Sprints 1–2): Environment + capture foundation
- Target deliverables: Kali setup, Suricata install, Wireshark baseline capture, packet capture module (L1).
- Status: Not started.
- Next action: Add an L1 capture module interface (SPAN/pcap ingestion) and a local/offline ingest path for testing.

1.2–1.4 (Sprints 3–4): Suricata signature pipeline + alert storage
- Target deliverables: Suricata signature integration, Emerging Threats rules import, DB schema creation, alert storage pipeline (L2 + L4).
- Status: Not started.
- Next action: Implement “Suricata eve.json ingestion” to convert Suricata alerts into internal candidate alerts.

1.3–1.6 (Sprints 5–6): Anomaly baseline + ML model baseline
- Target deliverables: anomaly baseline engine, traffic flow feature extraction, ML environment, initial RF model (L2 + L3).
- Status: Partially started.
- Notes: RF + hybrid scoring exist, but feature engineering/baselines and NSL-KDD/CICIDS2017 training are not present yet.
- Next action: Replace hard-coded seed data with a feature pipeline and training scripts driven by real datasets.

1.6–1.8 (Sprints 7–8): Training + false positive filtering integration
- Target deliverables: ML training on NSL-KDD + cross-validation + threshold tuning, false positive filtering integration (L3).
- Status: Not started.
- Next action: Add dataset management + evaluation (precision/recall/F1) and persist versioned models.

1.8–2.0 (Sprints 9–10): Alert management + notifications + feedback loop
- Target deliverables: dedup/correlation, severity scoring, adaptive feedback loop queue, notification engine (L4).
- Status: Partially started.
- Notes: Feedback endpoint retrains immediately; there is no deduplication window, incident grouping, lifecycle states, or notification channels.
- Next action: Introduce alert lifecycle + dedup/correlation logic, and buffer feedback for scheduled retraining.

2.0–2.2 (Sprints 11–12): Secured REST API + core endpoints
- Target deliverables: Flask/Django REST API, JWT authentication, core endpoints, Swagger/OpenAPI (L5 backend).
- Status: In progress / partially implemented.
- Notes: Endpoints are now JWT-protected with role checks (admin/analyst/viewer) for alert/metrics/ingestion actions.
- Next action: Add richer endpoint contracts (alert status lifecycle, /api/alerts/{id}, rules/ML status endpoints) and then build the React dashboard on top.

2.2–2.4 (Sprints 13–14): Web dashboard
- Target deliverables: React dashboard (overview, alert feed, detail views, incident view, rules manager, reports) (L5 UI).
- Status: In progress (MVP started).
- Notes: Dashboard now includes login + secured alerts feed + metrics summary + an alert detail view with lifecycle status updates.
- Next action: Add incident grouping view, rules manager, and reports export.

2.4–2.5 (Sprints 15–16): Mobile application
- Target deliverables: React Native app + push notifications + offline cache (L5 UI).
- Status: Not started.
- Next action: Implement an alert list + “mark FP/TP” actions against the secured API.

2.5–2.6 (Sprints 17–18): Live deployment + integration testing
- Target deliverables: SPAN port integration, live monitoring, integration testing with authorization.
- Status: Not started.
- Next action: Provide a Docker Compose setup and validation scripts that confirm capture/detection health.

2.6–2.7 (Sprints 19–20): Performance evaluation + UAT
- Target deliverables: benchmark vs Snort baseline, controlled attack simulation, UAT (SUS >= 70).
- Status: Not started.
- Next action: Add benchmarking harness (same mirrored traffic stream) and export evaluation reports.

## Immediate implementation next milestone (recommended)
Start with the smallest “vertical slice” that matches the design:
1. Ingest Suricata alerts from `eve.json` files (offline/off-lab) and/or uploaded `pcap` captures.
2. Convert them into internal candidate alerts (flow-level features).
3. Run the existing RF + heuristic hybrid scoring to produce alerts.
4. Store alerts in a lightweight persistence layer (SQLite) and keep the REST endpoints stable.

This unlocks incremental progress while still working without SPAN/network dependencies during development.

