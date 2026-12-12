
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.health import router as health_router
from app.api.network_flows import router as network_flows_router
from app.api.threat_detection import router as threat_detection_router
from app.core.config import settings

app = FastAPI(
    title=settings.PROJECT_NAME,
    description=settings.PROJECT_DESCRIPTION,
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/")
def root():
    return {
        "project": settings.PROJECT_NAME,
        "message": settings.PROJECT_DESCRIPTION,
        "status": "running",
    }

# Health API
app.include_router(
    health_router,
    prefix=settings.API_V1_PREFIX,
)

# Network Flows API
app.include_router(
    network_flows_router,
    prefix=f"{settings.API_V1_PREFIX}/network-flows",
    tags=["Network Flows"],
)

# Threat Detection API
app.include_router(
    threat_detection_router,
    prefix=f"{settings.API_V1_PREFIX}/threat-detection",
    tags=["Threat Detection"],
)