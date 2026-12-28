from typing import Literal

from pydantic import BaseModel


class MspAccessRequest(BaseModel):
    allowed: bool


class StaffRoleRequest(BaseModel):
    role: Literal["engineer", "viewer"] | None
