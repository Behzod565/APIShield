from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


PolicyType = Literal[
    "role_access",
    "tenant_isolation",
    "resource_ownership",
]


class PolicyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    policy_type: PolicyType
    enabled: bool = True
    config: dict[str, Any]


class PolicyResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    policy_uid: str
    project_id: int
    name: str
    policy_type: str
    enabled: bool
    config: dict[str, Any]


class PolicyEvaluationRequest(BaseModel):
    context: dict[str, Any]
