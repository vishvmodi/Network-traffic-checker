"""HTTP routes."""

from __future__ import annotations

import json
import logging
import os
import tempfile
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, UploadFile
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from .config import Settings
from .models import Analysis, purge_expired
from .schemas import AnalysisDetail, AnalysisList, AnalysisSummary
from .security import ensure_owner, read_owner
from .worker import AnalysisFailed, AnalysisRejected, AnalysisTimeout, run_analysis

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api")

# pcap (both byte orders, micro/nanosecond) and pcapng. The file EXTENSION is never trusted.
PCAP_MAGICS = {bytes.fromhex(h) for h in ("a1b2c3d4", "d4c3b2a1", "a1b23c4d", "4d3cb2a1", "0a0d0d0a")}
CHUNK = 1024 * 1024


def get_db(request: Request):
    with request.app.state.sessionmaker() as session:
        yield session


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def safe_filename(name: str | None) -> str:
    """Display name only (the real file on disk gets a random name). Drops any directory
    part, control characters and angle brackets, and caps the length."""
    base = (name or "").replace("\\", "/").rsplit("/", 1)[-1]
    base = "".join(ch for ch in base if ch.isprintable() and ch not in "<>").strip()
    return base[:255] or "capture.pcap"


def _save_upload(file: UploadFile, settings: Settings) -> Path:
    """Copy the upload to a randomly named private temp file, re-checking size and format."""
    fd, name = tempfile.mkstemp(dir=settings.upload_dir, suffix=".pcap")   # mode 0600
    path = Path(name)
    try:
        written = 0
        with os.fdopen(fd, "wb") as out:
            while chunk := file.file.read(CHUNK):
                written += len(chunk)
                if written > settings.max_upload_bytes:
                    raise HTTPException(413, "Upload is too large.")
                out.write(chunk)
        if written == 0:
            raise HTTPException(422, "The uploaded file is empty.")
        with path.open("rb") as f:
            if f.read(4) not in PCAP_MAGICS:
                raise HTTPException(422, "The file is not a PCAP or PCAPNG capture.")
        return path
    except BaseException:
        path.unlink(missing_ok=True)
        raise


@router.get("/health")
def health(request: Request):
    try:
        with request.app.state.sessionmaker() as session:
            session.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001
        logger.exception("health check: database unreachable")
        return Response(
            content=json.dumps({"status": "degraded", "database": "unreachable"}),
            status_code=503,
            media_type="application/json",
        )
    return {"status": "ok", "database": "ok"}


@router.post("/analyses", response_model=AnalysisSummary, status_code=201)
def create_analysis(
    request: Request,
    response: Response,
    file: UploadFile,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
):
    owner = ensure_owner(request, response, settings)
    purge_expired(db, settings.retention_days)

    existing = db.scalar(select(func.count()).select_from(Analysis).where(Analysis.owner_hash == owner))
    if existing >= settings.max_analyses_per_owner:
        raise HTTPException(409, "Analysis limit reached. Delete an old analysis first.")
    db.rollback()   # release the DB connection: the analysis below can take a while

    semaphore = request.app.state.analysis_slots
    if not semaphore.acquire(timeout=settings.busy_wait_seconds):
        raise HTTPException(503, "The analyzer is busy. Please try again shortly.", headers={"Retry-After": "10"})
    path = None
    try:
        path = _save_upload(file, settings)
        report = run_analysis(
            path,
            timeout=settings.analysis_timeout_seconds,
            memory_mb=settings.analysis_memory_mb,
            max_bytes=settings.max_upload_bytes,
        )
    except AnalysisRejected as exc:
        raise HTTPException(422, str(exc)) from exc
    except AnalysisTimeout as exc:
        raise HTTPException(422, "Analysis took too long and was stopped.") from exc
    except AnalysisFailed as exc:
        raise HTTPException(422, "This capture could not be analysed.") from exc
    finally:
        semaphore.release()
        if path is not None:
            path.unlink(missing_ok=True)   # raw captures can hold credentials: always delete

    findings = report["findings"]
    row = Analysis(
        owner_hash=owner,
        filename=safe_filename(file.filename),
        sha256=report["capture"]["sha256"],
        size_bytes=report["capture"]["size_bytes"],
        total_packets=report["summary"]["total_packets"],
        total_bytes=report["summary"]["total_bytes"],
        finding_count=len(findings),
        high_count=sum(1 for f in findings if f["severity"] == "high"),
        report=report,
    )
    db.add(row)
    db.commit()
    return row


def _owned(db: Session, analysis_id: uuid.UUID, owner: str | None) -> Analysis:
    """Fetch an analysis only if it belongs to the caller. 404 for everything else, so a
    stranger cannot tell 'exists but not yours' from 'does not exist'."""
    if owner is None:
        raise HTTPException(404, "Analysis not found.")
    row = db.scalar(select(Analysis).where(Analysis.id == analysis_id, Analysis.owner_hash == owner))
    if row is None:
        raise HTTPException(404, "Analysis not found.")
    return row


@router.get("/analyses", response_model=AnalysisList)
def list_analyses(
    request: Request,
    limit: int = Query(20, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    owner = read_owner(request)
    if owner is None:
        return AnalysisList(items=[], total=0)
    where = Analysis.owner_hash == owner
    total = db.scalar(select(func.count()).select_from(Analysis).where(where))
    rows = db.scalars(
        select(Analysis).where(where).order_by(Analysis.created_at.desc()).limit(limit).offset(offset)
    ).all()
    return AnalysisList(items=rows, total=total)


@router.get("/analyses/{analysis_id}", response_model=AnalysisDetail)
def get_analysis(analysis_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    return _owned(db, analysis_id, read_owner(request))


@router.get("/analyses/{analysis_id}/report")
def download_report(analysis_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    row = _owned(db, analysis_id, read_owner(request))
    return Response(
        content=json.dumps(row.report, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="report-{row.id}.json"'},
    )


@router.delete("/analyses/{analysis_id}", status_code=204)
def delete_analysis(analysis_id: uuid.UUID, request: Request, db: Session = Depends(get_db)):
    row = _owned(db, analysis_id, read_owner(request))
    db.delete(row)
    db.commit()
    return Response(status_code=204)
