from pydantic import BaseModel, Field


class PasswordConfirmation(BaseModel):
    current_password: str = Field(max_length=1024)


class PasskeyRegistration(BaseModel):
    name: str = Field(default="", max_length=80)
    credential: dict


class PasskeySignIn(BaseModel):
    credential: dict
