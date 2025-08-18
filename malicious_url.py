from typing import List, Optional

from pydantic import BaseModel, Field


class MaliciousURLModel(BaseModel):
    id: Optional[str] = Field(alias="_id")
    url: str
    risk: str = "High"
    reasons: List[str] = []

    class Config:
        allow_population_by_field_name = True
        populate_by_name = True
        json_encoders = {
            str: lambda v: str(v)
        }
