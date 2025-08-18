from datetime import datetime
from typing import List, Optional, Mapping, Any, Union

from bson import ObjectId
from motor.motor_asyncio import AsyncIOMotorClient

from models.malicious_url import MaliciousURLModel


def _map_doc(doc: Mapping[str, Any]) -> MaliciousURLModel:
    doc = dict(doc)  # Convert Mapping to dict
    doc["_id"] = str(doc["_id"])
    return MaliciousURLModel(**doc)


class MaliciousRepository:
    def __init__(self, mongo_uri: str = "mongodb://localhost:27018", db_name: str = "phish_urls"):
        self.client = AsyncIOMotorClient(mongo_uri)
        self.db = self.client[db_name]
        self.collection = self.db["malicious"]

    async def get_all(self, limit: int = 100) -> List[MaliciousURLModel]:
        cursor = self.collection.find().limit(limit)
        docs = await cursor.to_list(length=limit)
        return [_map_doc(doc) for doc in docs]

    async def get_by_id(self, url_id: str) -> Optional[MaliciousURLModel]:
        try:
            doc = await self.collection.find_one({"_id": ObjectId(url_id)})
            return _map_doc(doc) if doc else None
        except Exception:
            return None

    async def get_by_url(self, url: str) -> Optional[MaliciousURLModel]:
        doc = await self.collection.find_one({"url": url})
        return _map_doc(doc) if doc else None

    async def insert(self, data: Union[MaliciousURLModel, dict]) -> Any:
        """
        Accepts either a Pydantic model or raw dictionary, converts and inserts into MongoDB.
        Returns the raw insert result.
        """
        if isinstance(data, MaliciousURLModel):
            doc = data.dict(exclude={"id"})
        else:
            doc = dict(data)

        if "timestamp" not in doc:
            doc["timestamp"] = datetime.utcnow()

        result = await self.collection.insert_one(doc)
        return result

    async def update(self, url_id: str, updates: dict) -> bool:
        try:
            oid = ObjectId(url_id)
        except Exception:
            return False

        result = await self.collection.update_one(
            {"_id": oid},
            {"$set": updates}
        )

        if result.matched_count == 0:
            print(f"[WARN] No document found with _id: {url_id}")
        elif result.modified_count == 0:
            print(f"[INFO] Document matched but not modified: {url_id}")
        else:
            print(f"[SUCCESS] Document updated: {url_id}")

        return result.modified_count > 0

    async def delete(self, url_id: str) -> bool:
        try:
            oid = ObjectId(url_id)
        except Exception:
            return False
        result = await self.collection.delete_one({"_id": oid})
        return result.deleted_count > 0
