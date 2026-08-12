from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.threat import router as threat_router
from app.api.url import router as url_router
from app.api.history import router as history_router

from app.database import Base, engine
from app.models.scan_history import ScanHistory


app = FastAPI(
    title="CyberShield AI",
    description="AI-powered Cybersecurity Assistant",
    version="1.0.0",
)


# Create database tables
Base.metadata.create_all(bind=engine)


# Allow frontend to communicate with backend
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5176",
        "http://127.0.0.1:5176",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# API Routes
app.include_router(threat_router)
app.include_router(url_router)
app.include_router(history_router)


@app.get("/")
def root():
    return {
        "message": "CyberShield AI Backend is running 🚀"
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy"
    }