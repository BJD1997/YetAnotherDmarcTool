from pydantic import BaseModel, Field


class UnlockRequest(BaseModel):
    password: str = Field(max_length=1024)
    code: str = Field(max_length=16)


class SettingsChange(BaseModel):
    # None clears the saved value.
    values: dict[str, str | int | bool | None] = Field(max_length=40)
