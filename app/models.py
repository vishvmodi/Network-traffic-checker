"""Database tables.

Only analysis RESULTS are stored. The raw PCAP is deleted as soon as analysis finishes
because captures can contain credentials and private traffic.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import (
    JSON, BigInteger, CheckConstraint, DateTime, Index, Integer, String, Uuid, delete,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, Session, mapped_column

from .db import Base

# JSONB on PostgreSQL (indexable, binary), plain JSON elsewhere (SQLite in quick local tests)
ReportType = JSON().with_variant(JSONB(), "postgresql")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Analysis(Base):
    __tablename__ = "analyses"
    __table_args__ = (
        CheckConstraint("size_bytes >= 0", name="ck_analyses_size_nonneg"),
        CheckConstraint("total_packets >= 0", name="ck_analyses_packets_nonneg"),
        Index("ix_analyses_owner_created", "owner_hash", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    # SHA-256 of the owner's random cookie token. The token itself is never stored.
    owner_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False, index=True
    )
    total_packets: Mapped[int] = mapped_column(Integer, nullable=False)
    total_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    finding_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    high_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    report: Mapped[dict] = mapped_column(ReportType, nullable=False)


def purge_expired(db: Session, retention_days: int) -> int:
    """Delete analyses older than the retention period. Returns how many were removed."""
    cutoff = utcnow() - timedelta(days=retention_days)
    result = db.execute(delete(Analysis).where(Analysis.created_at < cutoff))
    db.commit()
    return result.rowcount or 0
