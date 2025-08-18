from typing import List

from pydantic import BaseModel


class MaliciousURLReport(BaseModel):
    original_url: str
    unshorten_url: str | None
    risk_level: str
    reasons: List[str]
    analysis_steps: List[str]
    decision: str
