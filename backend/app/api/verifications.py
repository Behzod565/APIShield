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
from backend.app.services.runtime_verifier import run_runtime_checks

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
    saved_results = list(result["results"])
    runtime_result = None

    if payload.runtime_base_url:
        endpoints = (
            (latest_contract.parsed_contract or {}).get("endpoints", [])
            if latest_contract else []
        )

        if not latest_contract or not endpoints:
            runtime_result = {
                "status": "UNVERIFIED",
                "execution_type": "local_runtime",
                "live_api_test_performed": False,
                "total": 0,
                "passed": 0,
                "failed": 0,
                "unverified": 0,
                "results": [],
                "error": "No imported OpenAPI endpoints are available.",
            }
        else:
            runtime_result = run_runtime_checks(
                endpoints,
                payload.runtime_base_url,
            )

        for item in runtime_result["results"]:
            saved_results.append({
                "policy_uid": None,
                "policy_name": f'{item.get("method", "GET")} {item.get("path", "Unknown endpoint")}',
                "policy_type": "runtime_endpoint",
                "status": item["status"],
                "reason": item.get("reason", "Runtime check completed."),
                "evidence": {
                    key: value
                    for key, value in item.items()
                    if key not in {"path", "method", "status", "reason"}
                },
            })

        if runtime_result.get("error") and not runtime_result["results"]:
            saved_results.append({
                "policy_uid": None,
                "policy_name": "Runtime target validation",
                "policy_type": "runtime_target",
                "status": "UNVERIFIED",
                "reason": runtime_result["error"],
                "evidence": {
                    "execution_type": "local_runtime",
                    "live_api_test_performed": False,
                },
            })

    counts = {
        status.lower(): sum(
            item["status"] == status for item in saved_results
        )
        for status in ("PASS", "FAIL", "UNVERIFIED")
    }

    overall = (
        "FAIL" if counts["fail"]
        else "UNVERIFIED" if counts["unverified"]
        else "PASS"
    )

    response = {
        "status": overall,
        "total": len(saved_results),
        "passed": counts["pass"],
        "failed": counts["fail"],
        "unverified": counts["unverified"],
        "results": saved_results,
        "execution_type": (
            "policy_simulation_and_local_runtime"
            if runtime_result else "context_simulation"
        ),
        "live_api_test_performed": (
            runtime_result["live_api_test_performed"]
            if runtime_result else False
        ),
    }

    run = VerificationRun(
        project_id=project_id,
        contract_version_id=latest_contract.id if latest_contract else None,
        status=response["status"],
        total=response["total"],
        passed=response["passed"],
        failed=response["failed"],
        unverified=response["unverified"],
        summary={
            "execution_type": response["execution_type"],
            "live_api_test_performed": response["live_api_test_performed"],
            "runtime": runtime_result,
        },
    )
    db.add(run)
    db.flush()

    for item in saved_results:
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
        **response,
        "runtime": runtime_result,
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


@router.get("/{project_id}/verifications/history")
def verification_history(
    project_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    _check_access(project_id, user, db)

    runs = (
        db.query(VerificationRun)
        .filter(VerificationRun.project_id == project_id)
        .order_by(VerificationRun.id.asc())
        .all()
    )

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


@router.get("/{project_id}/verifications/regression")
def verification_regression(
    project_id: int,
    db: Session = Depends(get_db),
    user=Depends(get_current_user),
):
    _check_access(project_id, user, db)

    runs = (
        db.query(VerificationRun)
        .filter(VerificationRun.project_id == project_id)
        .order_by(VerificationRun.id.desc())
        .limit(2)
        .all()
    )

    if len(runs) < 2:
        raise HTTPException(
            status_code=400,
            detail="At least two verification runs are required.",
        )

    current, previous = runs[0], runs[1]

    def policy_results(run_id):
        items = db.query(VerificationResult).filter(
            VerificationResult.run_id == run_id,
            VerificationResult.policy_uid.isnot(None),
        ).all()
        return {item.policy_uid: item for item in items}

    old = policy_results(previous.id)
    new = policy_results(current.id)

    regressions = []
    recoveries = []
    persistent_failures = []
    new_failures = []
    new_unverified = []

    for uid, item in new.items():
        prior = old.get(uid)
        entry = {
            "policy_uid": uid,
            "policy_name": item.policy_name,
            "policy_type": item.policy_type,
            "previous_status": prior.status if prior else None,
            "current_status": item.status,
            "reason": item.reason,
        }

        if prior is None:
            if item.status == "FAIL":
                new_failures.append(entry)
            elif item.status == "UNVERIFIED":
                new_unverified.append(entry)
        elif prior.status == "PASS" and item.status in ("FAIL", "UNVERIFIED"):
            regressions.append(entry)
        elif prior.status in ("FAIL", "UNVERIFIED") and item.status == "PASS":
            recoveries.append(entry)
        elif prior.status == "FAIL" and item.status == "FAIL":
            persistent_failures.append(entry)

    return {
        "project_id": project_id,
        "previous_run": {
            "id": previous.id,
            "status": previous.status,
            "created_at": previous.created_at.isoformat(),
        },
        "current_run": {
            "id": current.id,
            "status": current.status,
            "created_at": current.created_at.isoformat(),
        },
        "summary": {
            "regressions": len(regressions),
            "recoveries": len(recoveries),
            "persistent_failures": len(persistent_failures),
            "new_failures": len(new_failures),
            "new_unverified": len(new_unverified),
        },
        "regressions": regressions,
        "recoveries": recoveries,
        "persistent_failures": persistent_failures,
        "new_failures": new_failures,
        "new_unverified": new_unverified,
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
        "execution_type": (run.summary or {}).get("execution_type"),
        "live_api_test_performed": (
            (run.summary or {}).get("live_api_test_performed", False)
        ),
        "runtime": (run.summary or {}).get("runtime"),
    }
