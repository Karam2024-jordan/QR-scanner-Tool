from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, HttpUrl
from datetime import datetime
import uuid

from endpoints.endpoints_objects.malicious_url_req import MaliciousURLRequest
from models.malicious_url_report import MaliciousURLReport
from models.malicious_url import MaliciousURLModel
from repositories.malicious_repository import MaliciousRepository
from services.malicious_service import MaliciousService

router = APIRouter()
repo = MaliciousRepository()
service = MaliciousService()

# --- Models ---
class BlockRequest(BaseModel):
    url: HttpUrl

# --- Routes ---

@router.get("/", summary="List all analyzed URLs")
async def list_entries():
    return await repo.get_all()

@router.get("/{id}", summary="Get analysis entry by ID")
async def get_entry(id: str):
    entry = await repo.get_by_id(id)
    if not entry:
        raise HTTPException(status_code=404, detail="Not found")
    return entry

@router.post("/", response_model=MaliciousURLReport, summary="Analyze a scanned URL")
async def validate_url(payload: MaliciousURLRequest) -> MaliciousURLReport:
    """
    Analyzes the submitted URL, checking for risk factors,
    redirects, DB matches, and other threat indicators.
    """
    try:
        return await service.get_url_report(payload.url)
    except Exception as e:
        raise HTTPException(status_code=400, detail={
            "url": payload.url,
            "status": "failed",
            "error": str(e)
        })

@router.post("/block/", summary="Block and store a malicious URL")
async def block_url(payload: BlockRequest):
    """
    Adds a malicious URL to the database with a 'High' risk level
    if it hasn't been blocked already.
    """
    try:
        # Check if already blocked
        existing = await repo.get_by_url(payload.url)
        if existing and getattr(existing, "blocked", False):
            raise HTTPException(
                status_code=409,
                detail=f"URL '{payload.url}' is already blocked."
            )

        blocked_model = MaliciousURLModel(
            id=str(uuid.uuid4()),
            url=payload.url,
            risk="High",
            reasons=["[BLOCKED] Added manually by user"],
            blocked=True,
            blocked_at=datetime.utcnow()
        )

        insert_result = await repo.insert(blocked_model)

        return {
            "status": "success",
            "url": payload.url,
            "inserted_id": str(insert_result.inserted_id)
        }

    except HTTPException as he:
        raise he
    except Exception as e:
        raise HTTPException(
            status_code=500,
            detail=f"Failed to block URL: {str(e)}"
        )
