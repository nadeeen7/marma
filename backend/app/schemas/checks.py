from pydantic import BaseModel


class CheckMetadata(BaseModel):
    id: str
    name: str
    owasp: str
    description: str
    intrusive: bool
    requires: list[str]
