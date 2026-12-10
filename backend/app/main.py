from fastapi.middleware.cors import CORSMiddleware
from fastapi import FastAPI
from datetime import datetime, timezone

app = FastAPI(
    title="AegisOps API",
    description="AI-powered network threat detection and security intelligence platform",
    version="0.1.0"
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def root():
    return {
        "project": "AegisOps",
        "message": "AI-powered network threat detection platform",
        "status": "running"
    }


@app.get("/api/v1/health")
def health_check():
    return {
        "status": "healthy",
        "service": "AegisOps Backend",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }