from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.database import get_db
from app.models.scan_history import ScanHistory

router = APIRouter(
    prefix="/history",
    tags=["Scan History"]
)


@router.get("/")
def get_history(
    db: Session = Depends(get_db)
):
    history = (
        db.query(ScanHistory)
        .order_by(ScanHistory.created_at.desc())
        .all()
    )

    return history


@router.get("/stats")
def get_stats(
    db: Session = Depends(get_db)
):
    total_scans = (
        db.query(ScanHistory)
        .count()
    )

    safe_scans = (
        db.query(ScanHistory)
        .filter(ScanHistory.risk_level == "LOW")
        .count()
    )

    medium_scans = (
        db.query(ScanHistory)
        .filter(ScanHistory.risk_level == "MEDIUM")
        .count()
    )

    high_scans = (
        db.query(ScanHistory)
        .filter(ScanHistory.risk_level == "HIGH")
        .count()
    )

    message_scans = (
        db.query(ScanHistory)
        .filter(ScanHistory.scan_type.in_(["message", "THREAT"]))
        .count()
    )

    url_scans = (
        db.query(ScanHistory)
        .filter(ScanHistory.scan_type == "URL")
        .count()
    )

    return {
        "total_scans": total_scans,
        "safe_scans": safe_scans,
        "medium_scans": medium_scans,
        "high_scans": high_scans,
        "message_scans": message_scans,
        "url_scans": url_scans
    }


@router.get("/trend")
def get_scan_trend(
    db: Session = Depends(get_db)
):
    rows = (
        db.query(
            func.date(ScanHistory.created_at).label("date"),
            func.count(ScanHistory.id).label("scans")
        )
        .group_by(
            func.date(ScanHistory.created_at)
        )
        .order_by(
            func.date(ScanHistory.created_at)
        )
        .all()
    )

    return [
        {
            "date": str(row.date),
            "scans": row.scans
        }
        for row in rows
    ]