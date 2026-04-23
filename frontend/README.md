# MMU NIDS Web Dashboard (Web First)

This is a minimal React dashboard that talks to the secured backend API. For full-stack setup (backend + ports + Docker), see the **[root README.md](../README.md)**.

## Prerequisites
- Node.js + npm
- Backend running at `http://127.0.0.1:8080` (or set `VITE_API_BASE`)

## Configure API base URL (SDD: `http://<host>:8080/api/v1/`)

Create `.env` in this folder (optional):

```
VITE_API_BASE=http://127.0.0.1:8080
```

If you don't set it, it defaults to `http://127.0.0.1:8080`.

### API prefix (matches SDD Chapter 6)
Default is **`/api/v1`**. To use the legacy prefix only:

```
VITE_API_PREFIX=/api
```

If unset, `VITE_API_PREFIX` defaults to `/api/v1` (same routes are also mounted at `/api/*` on the backend).

## Install + run (development)
```
npm install
npm run dev -- --host 0.0.0.0 --port 5173
```

Open: `http://localhost:5173`

## Build
```
npm run build
```

## Authentication flow
1. Login screen calls `POST /api/auth/login` with `username` and `password` (form-urlencoded)
2. Backend returns `access_token` (JWT)
3. UI stores token in `localStorage` as `nids_token`
4. UI calls protected endpoints with `Authorization: Bearer <token>`

## What the UI includes right now (MVP)
- Login page
- Alerts feed table (secured)
  - viewer/analyst/admin can view alerts
  - analyst/admin can mark alerts as TP/FP (calls `POST /api/alerts/feedback`)
- Metrics summary (secured)

## Notes
- This is intentionally minimal so you can extend it toward the full design doc (alert detail view, incidents/correlation, rules manager, reports).

