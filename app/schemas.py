"""Response models. Using explicit models means the API can never accidentally return
internal columns such as `owner_hash`."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class AnalysisSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    filename: str
    sha256: str
    size_bytes: int
    created_at: datetime
    total_packets: int
    total_bytes: int
    finding_count: int
    high_count: int


class AnalysisDetail(AnalysisSummary):
    report: dict


class AnalysisList(BaseModel):
    items: list[AnalysisSummary]
    total: int
