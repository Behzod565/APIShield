from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.core.dependencies import get_current_user
from backend.app.models.contract_version import ContractVersion
from backend.app.models.membership import Membership
from backend.app.models.project import Project
from backend.app.models.security_policy import SecurityPolicy
from backend.app.schemas.contracts import (
    ContractAnalysisRequest,
    ContractImportRequest,
)
from backend.app.services.contract_comparator import (
    compare_contracts,
    hash_contract,
)
from backend.app.services.openapi_parser import parse_openapi, OpenAPIParseError
from backend.app.services.security_analyzer import analyze_security
from backend.app.services.openapi_policy_mapper import map_openapi_to_policy_suggestions
from backend.app.services.policy_regression import analyze_policy_regression

router = APIRouter(prefix="/projects", tags=["contracts"])


def _require_project_access(project_id, user, db):
    project = (
        db.query(Project)
        .join(Membership, Membership.organization_id == Project.organization_id)
        .filter(
            Project.id == project_id,
            Membership.user_id == user.id,
        )
        .first()
    )
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    return project


def _parse_and_analyze(content):
    try:
        contract = parse_openapi(content)
    except OpenAPIParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    analysis = analyze_security(contract)
    mapping = map_openapi_to_policy_suggestions(contract, analysis)
    return contract, analysis, mapping


def _contract_summary(record):
    return {
        "id": record.id,
        "project_id": record.project_id,
        "version": record.version,
        "title": record.title,
        "openapi_version": record.openapi_version,
        "content_hash": record.content_hash,
        "endpoint_count": record.parsed_contract.get("endpoint_count", 0),
        "issue_count": record.security_analysis.get("issue_count", 0),
        "created_at": record.created_at.isoformat() if record.created_at else None,
    }


@router.post("/{project_id}/contracts/analyze")
def analyze_project_contract(
    project_id: int,
    payload: ContractAnalysisRequest,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    _require_project_access(project_id, user, db)
    contract, analysis, mapping = _parse_and_analyze(payload.content)

    return {
        "project_id": project_id,
        "contract": {
            "title": contract.get("title"),
            "openapi_version": contract.get("openapi_version"),
            "endpoint_count": contract.get("endpoint_count", 0),
        },
        "security_analysis": analysis,
        "policy_mapping": mapping,
        "persisted": False,
    }


@router.post("/{project_id}/contracts", status_code=201)
def import_contract(
    project_id: int,
    payload: ContractImportRequest,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    _require_project_access(project_id, user, db)
    contract, analysis, _ = _parse_and_analyze(payload.content)
    digest = hash_contract(payload.content)

    existing = db.query(ContractVersion).filter(
        ContractVersion.project_id == project_id,
        ContractVersion.content_hash == digest,
    ).first()

    if existing:
        return {
            "created": False,
            "duplicate": True,
            "message": "This exact contract content is already imported.",
            "contract": _contract_summary(existing),
        }

    latest = db.query(func.max(ContractVersion.version)).filter(
        ContractVersion.project_id == project_id
    ).scalar() or 0

    record = ContractVersion(
        project_id=project_id,
        version=latest + 1,
        title=contract.get("title"),
        openapi_version=contract["openapi_version"],
        content_hash=digest,
        raw_content=payload.content,
        parsed_contract=contract,
        security_analysis=analysis,
    )

    db.add(record)
    db.commit()
    db.refresh(record)

    return {
        "created": True,
        "duplicate": False,
        "contract": _contract_summary(record),
    }


@router.get("/{project_id}/contracts")
def list_contract_versions(
    project_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    _require_project_access(project_id, user, db)
    records = db.query(ContractVersion).filter(
        ContractVersion.project_id == project_id
    ).order_by(ContractVersion.version.desc()).all()

    return {
        "project_id": project_id,
        "count": len(records),
        "versions": [_contract_summary(r) for r in records],
    }


@router.get("/{project_id}/contracts/compare")
def compare_latest_contract_versions(
    project_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    _require_project_access(project_id, user, db)
    records = db.query(ContractVersion).filter(
        ContractVersion.project_id == project_id
    ).order_by(ContractVersion.version.desc()).limit(2).all()

    if len(records) < 2:
        raise HTTPException(
            status_code=409,
            detail="At least two imported contract versions are required.",
        )

    current, previous = records
    result = compare_contracts(
        previous.parsed_contract,
        current.parsed_contract,
    )

    return {
        "project_id": project_id,
        "previous_version": previous.version,
        "current_version": current.version,
        **result,
    }


@router.get("/{project_id}/contracts/regression")
def policy_aware_regression(
    project_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    _require_project_access(project_id, user, db)

    versions = db.query(ContractVersion).filter(
        ContractVersion.project_id == project_id
    ).order_by(ContractVersion.version.desc()).limit(2).all()

    if len(versions) < 2:
        raise HTTPException(
            status_code=409,
            detail="At least two contract versions are required.",
        )

    current, previous = versions

    saved_policies = db.query(SecurityPolicy).filter(
        SecurityPolicy.project_id == project_id
    ).order_by(SecurityPolicy.id.asc()).all()

    policies = [
        {
            "id": p.policy_uid,
            "name": p.name,
            "policy_type": p.policy_type,
            "enabled": p.enabled,
            "config": p.config or {},
        }
        for p in saved_policies
    ]

    result = analyze_policy_regression(
        previous.parsed_contract,
        current.parsed_contract,
        policies,
    )

    return {
        "project_id": project_id,
        "previous_version": previous.version,
        "current_version": current.version,
        **result,
    }


@router.get("/{project_id}/contracts/{version}")
def get_contract_version(
    project_id: int,
    version: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    _require_project_access(project_id, user, db)

    record = db.query(ContractVersion).filter(
        ContractVersion.project_id == project_id,
        ContractVersion.version == version,
    ).first()

    if not record:
        raise HTTPException(status_code=404, detail="Contract version not found")

    return {
        **_contract_summary(record),
        "parsed_contract": record.parsed_contract,
        "security_analysis": record.security_analysis,
        "raw_content": record.raw_content,
    }
