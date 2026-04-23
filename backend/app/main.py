from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

# Import routes
from .api.routes import router
from .api.auth_routes import auth_api
from .api.enhanced_routes import router as enhanced_router
from .api.network_routes import router as network_router
from .api.alerts_routes import router as alerts_router
from .api.dashboard_routes import router as dashboard_router
from .api.real_network_routes import router as real_network_router
from .api.network_discovery_routes import router as discovery_router

# Core components
from .core.auth_store import ensure_default_users
from .core.memory_service import get_memory_service
from .core.network_interface import get_network_manager
from .core.enhanced_alerts import get_alert_manager
from .core.realtime_analyzer import get_real_time_analyzer

app = FastAPI(title="NIDS Backend", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# REST API: legacy `/api/*` and SDD-aligned `/api/v1/*` (same handlers)
app.include_router(router, prefix="/api")
app.include_router(router, prefix="/api/v1")
# Auth: `/api/auth/*` and `/api/v1/auth/*`
app.include_router(auth_api, prefix="/api/auth")
app.include_router(auth_api, prefix="/api/v1/auth")
app.include_router(enhanced_router)
app.include_router(network_router)
app.include_router(alerts_router)
app.include_router(dashboard_router)
app.include_router(real_network_router)
app.include_router(discovery_router)

@app.on_event("startup")
def _startup_seed_users() -> None:
    ensure_default_users()
    # Initialize singleton in-memory service
    get_memory_service()
