from pydantic import BaseModel, Field, field_validator


class VerificationRequest(BaseModel):
    contexts: dict[str, dict] = Field(default_factory=dict)
    runtime_base_url: str | None = Field(default=None, max_length=255)

    @field_validator("runtime_base_url")
    @classmethod
    def validate_runtime_base_url(cls, value):
        if value is not None:
            value = value.strip()
            if not value:
                raise ValueError("Runtime target cannot be empty.")
        return value
