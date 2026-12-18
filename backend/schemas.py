
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class URLScanRequest(BaseModel):

    url: str = Field(
        min_length=1,
        max_length=2048
    )


class EmailScanRequest(BaseModel):

    sender: str = Field(
        default="",
        max_length=254
    )

    subject: str = Field(
        default="",
        max_length=300
    )

    body: str = Field(
        min_length=1,
        max_length=20000
    )


class MessageScanRequest(BaseModel):

    message: str = Field(
        min_length=1,
        max_length=10000
    )



class ScanResult(BaseModel):

    scan_type: Literal[
        "url",
        "email",
        "message"
    ]

    verdict: str

    risk_score: float = Field(
        ge=0,
        le=100
    )

    risk_level: Literal[
        "Low",
        "Medium",
        "High",
        "Critical"
    ]

    is_flagged: bool

    reasons: list[str] = Field(
        default_factory=list
    )

    recommendation: str

    assessment_version: str



class HistoryItem(BaseModel):

    id: int

    scan_type: str

    input_preview: str

    risk_score: float

    risk_level: str

    verdict: str

    created_at: datetime

    model_config = {
        "from_attributes": True
    }
