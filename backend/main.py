
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.config import settings
from backend.database import Base, engine, get_db
from backend.models import ScanRecord
from backend.schemas import HistoryItem


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Create database tables when the application starts.
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title=settings.APP_NAME,
    description=(
        "AI-assisted phishing detection platform "
        "for URLs, emails and suspicious messages."
    ),
    version=settings.APP_VERSION,
    lifespan=lifespan
)


# Allow the React development server to communicate
# with the FastAPI backend.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.FRONTEND_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@app.get("/")
def root():
    return {
        "project": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "message": "Welcome to PhishGuard AI Backend",
        "status": "running"
    }


@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "application": settings.APP_NAME,
        "version": settings.APP_VERSION
    }


@app.get("/api/history", response_model=list[HistoryItem])
def get_scan_history(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db)
):
    records = (
        db.query(ScanRecord)
        .order_by(ScanRecord.created_at.desc())
        .limit(limit)
        .all()
    )

    return records


@app.get("/api/stats")
def get_statistics(db: Session = Depends(get_db)):

    total_scans = db.query(
        func.count(ScanRecord.id)
    ).scalar() or 0

    type_results = (
        db.query(
            ScanRecord.scan_type,
            func.count(ScanRecord.id)
        )
        .group_by(ScanRecord.scan_type)
        .all()
    )

    risk_results = (
        db.query(
            ScanRecord.risk_level,
            func.count(ScanRecord.id)
        )
        .group_by(ScanRecord.risk_level)
        .all()
    )

    return {
        "total_scans": total_scans,
        "scans_by_type": {
            scan_type: count
            for scan_type, count in type_results
        },
        "risk_distribution": {
            risk_level: count
            for risk_level, count in risk_results
        }
    }
