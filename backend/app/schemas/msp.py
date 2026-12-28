from typing import Annotated, Literal

from pydantic import BaseModel, StringConstraints

Access = Literal["always", "ask", "off"]


class MspAccessRequest(BaseModel):
    access: Access


class StaffRoleRequest(BaseModel):
    role: Literal["engineer", "viewer"] | None


class VisitRequest(BaseModel):
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=300)]


class VisitDecision(BaseModel):
    approve: bool
