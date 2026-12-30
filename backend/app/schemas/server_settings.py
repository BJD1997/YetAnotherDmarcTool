from pydantic import BaseModel, Field


class SettingsChange(BaseModel):
    # None clears the saved value.
    values: dict[str, str | int | bool | None] = Field(max_length=40)
