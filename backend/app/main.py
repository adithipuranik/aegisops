
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.api.pcap_analysis import router as pcap_analysis_router
from app.api.health import router as health_router
from app.api.network_flows import router as network_flows_router
from app.api.threat_detection import router as threat_detection_router
from app.api.flow_ingestion import router as flow_ingestion_router
from app.core.config import settings
from app.api.anomaly_detection import router as anomaly_detection_router
from app.api.threat_investigation import router as threat_investigation_router
from app.api.ip_intelligence import router as ip_intelligence_router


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

app.include_router(
    health_router,
    prefix=settings.API_V1_PREFIX,
)

app.include_router(
    network_flows_router,
    prefix=f"{settings.API_V1_PREFIX}/network-flows",
    tags=["Network Flows"],
)

app.include_router(
    threat_detection_router,
    prefix=f"{settings.API_V1_PREFIX}/threat-detection",
    tags=["Threat Detection"],
)

app.include_router(
    flow_ingestion_router,
    prefix=f"{settings.API_V1_PREFIX}/flow-ingestion",
    tags=["Flow Ingestion"],
)
app.include_router(
    anomaly_detection_router,
    prefix=f"{settings.API_V1_PREFIX}/anomaly-detection",
    tags=["ML Anomaly Detection"],
)
app.include_router(
    pcap_analysis_router,
    prefix=f"{settings.API_V1_PREFIX}/pcap",
    tags=["PCAP Analysis"],
)
app.include_router(
    threat_investigation_router,
    prefix=f"{settings.API_V1_PREFIX}/investigation",
    tags=["Threat Investigation"],
)
app.include_router(
    ip_intelligence_router,
    prefix=f"{settings.API_V1_PREFIX}/ip-intelligence",
    tags=["IP Threat Intelligence"],
)