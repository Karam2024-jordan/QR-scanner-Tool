from pydantic import BaseModel


class MaliciousURLRequest(BaseModel):
    url: str
