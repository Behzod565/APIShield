from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.core.dependencies import get_current_user
from backend.app.models.contract_version import ContractVersion
from backend.app.models.membership import Membership
from backend.app.models.project import Project
from backend.app.models.security_policy import SecurityPolicy
from backend.app.models.verification_run import (
    VerificationRun,
    VerificationResult,
)
from backend.app.schemas.verifications import VerificationRequest
from backend.app.services.verification_engine import evaluate_verification_batch

router = APIRouter(prefix="/projects", tags=["verification"])


def _check_access(project_id, user, db):
    project = (
        db.query(Project)
        .join(Membership, Membership.organization_id == Project.organization_id)
        .filter(Project.id == project_id, Membership.user_id == user.id)
        .first()
    )
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")


@router.post("/{project_id}/verifications", status_code=201)
def create_verification(
    project_id: int,
    payload: VerificationRequest,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    _check_access(project_id, user, db)

    policies = db.query(SecurityPolicy).filter(
        SecurityPolicy.project_id == project_id
    ).order_by(SecurityPolicy.id.asc()).all()

    latest_contract = db.query(ContractVersion).filter(
        ContractVersion.project_id == project_id
    ).order_by(ContractVersion.version.desc()).first()

    result = evaluate_verification_batch(policies, payload.contexts)

    run = VerificationRun(
        project_id=project_id,
        contract_version_id=latest_contract.id if latest_contract else None,
        status=result["status"],
        total=result["total"],
        passed=result["passed"],
        failed=result["failed"],
        unverified=result["unverified"],
        summary={
            "execution_type": result["execution_type"],
            "live_api_test_performed": False,
        },
    )
    db.add(run)
    db.flush()

    for item in result["results"]:
        db.add(VerificationResult(
            run_id=run.id,
            policy_uid=item["policy_uid"],
            policy_name=item["policy_name"],
            policy_type=item["policy_type"],
            status=item["status"],
            reason=item["reason"],
            evidence=item["evidence"],
        ))

    db.commit()
    db.refresh(run)

    return {
        "run_id": run.id,
        "project_id": project_id,
        **result,
    }


@router.get("/{project_id}/verifications")
def list_verifications(
    project_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    _check_access(project_id, user, db)

    runs = db.query(VerificationRun).filter(
        VerificationRun.project_id == project_id
    ).order_by(VerificationRun.id.desc()).all()

    return {
        "project_id": project_id,
        "count": len(runs),
        "runs": [{
            "id": run.id,
            "status": run.status,
            "total": run.total,
            "passed": run.passed,
            "failed": run.failed,
            "unverified": run.unverified,
            "created_at": run.created_at.isoformat(),
        } for run in runs],
    }


@router.get("/{project_id}/verifications/{run_id}")
def get_verification(
    project_id: int,
    run_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    _check_access(project_id, user, db)

    run = db.query(VerificationRun).filter(
        VerificationRun.id == run_id,
        VerificationRun.project_id == project_id,
    ).first()

    if not run:
        raise HTTPException(status_code=404, detail="Verification run not found")

    results = db.query(VerificationResult).filter(
        VerificationResult.run_id == run.id
    ).order_by(VerificationResult.id.asc()).all()

    return {
        "run_id": run.id,
        "project_id": project_id,
        "status": run.status,
        "total": run.total,
        "passed": run.passed,
        "failed": run.failed,
        "unverified": run.unverified,
        "results": [{
            "policy_uid": item.policy_uid,
            "policy_name": item.policy_name,
            "policy_type": item.policy_type,
            "status": item.status,
            "reason": item.reason,
            "evidence": item.evidence,
        } for item in results],
        "live_api_test_performed": False,
    }
