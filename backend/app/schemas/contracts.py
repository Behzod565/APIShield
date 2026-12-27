from pydantic import BaseModel, Field


class ContractAnalysisRequest(BaseModel):
    content: str = Field(min_length=1, max_length=1_000_000)


class ContractImportRequest(BaseModel):
    content: str = Field(min_length=1, max_length=1_000_000)
