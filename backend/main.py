
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.config import settings
from backend.database import Base, engine, get_db
from backend.models import ScanRecord

from backend.schemas import (
    HistoryItem,
    ScanResult,
    URLScanRequest,
    EmailScanRequest,
    MessageScanRequest,
)

from backend.detection.url_detector import analyze_url
from backend.detection.email_detector import analyze_email
from backend.detection.message_detector import analyze_message
from backend.risk.risk_engine import assess_result

@asynccontextmanager
async def lifespan(app: FastAPI):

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


@app.post(
    "/api/scan/url",
    response_model=ScanResult
)
def scan_url(
    request: URLScanRequest,
    db: Session = Depends(get_db)
):

    try:

        result = assess_result(
    analyze_url(request.url)
)

    except ValueError as exc:

        raise HTTPException(
            status_code=422,
            detail=str(exc)
        ) from exc

    except FileNotFoundError as exc:

        raise HTTPException(
            status_code=503,
            detail="URL detection model is not trained yet."
        ) from exc

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail="URL analysis failed."
        ) from exc

    record = ScanRecord(
        scan_type="url",
        input_preview=request.url[:250],
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        verdict=result["verdict"]
    )

    db.add(record)
    db.commit()

    return result


@app.post(
    "/api/scan/email",
    response_model=ScanResult
)
def scan_email(
    request: EmailScanRequest,
    db: Session = Depends(get_db)
):

    try:

        result = assess_result(
    analyze_email(
        sender=request.sender,
        subject=request.subject,
        body=request.body
    )
)

    except ValueError as exc:

        raise HTTPException(
            status_code=422,
            detail=str(exc)
        ) from exc

    except FileNotFoundError as exc:

        raise HTTPException(
            status_code=503,
            detail="Email detection model is not trained yet."
        ) from exc

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail="Email analysis failed."
        ) from exc

    # Do not store the original email content.
    record = ScanRecord(
        scan_type="email",
        input_preview="[Email content not stored]",
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        verdict=result["verdict"]
    )

    db.add(record)
    db.commit()

    return result


@app.post(
    "/api/scan/message",
    response_model=ScanResult
)
def scan_message(
    request: MessageScanRequest,
    db: Session = Depends(get_db)
):

    try:

        result = assess_result(
    analyze_message(request.message)
)

    except ValueError as exc:

        raise HTTPException(
            status_code=422,
            detail=str(exc)
        ) from exc

    except FileNotFoundError as exc:

        raise HTTPException(
            status_code=503,
            detail="Message detection model is not trained yet."
        ) from exc

    except Exception as exc:

        raise HTTPException(
            status_code=500,
            detail="Message analysis failed."
        ) from exc

    # Do not store the original message.
    record = ScanRecord(
        scan_type="message",
        input_preview="[Message content not stored]",
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        verdict=result["verdict"]
    )

    db.add(record)

    db.commit()

    return result


@app.get(
    "/api/history",
    response_model=list[HistoryItem]
)
def get_scan_history(
    limit: int = Query(
        default=20,
        ge=1,
        le=100
    ),
    db: Session = Depends(get_db)
):

    return (
        db.query(ScanRecord)
        .order_by(ScanRecord.created_at.desc())
        .limit(limit)
        .all()
    )


@app.get("/api/stats")
def get_statistics(
    db: Session = Depends(get_db)
):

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
