from pydantic import BaseModel, Field


class VerificationRequest(BaseModel):
    contexts: dict[str, dict] = Field(default_factory=dict)
