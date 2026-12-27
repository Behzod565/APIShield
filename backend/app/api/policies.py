from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.core.dependencies import get_current_user
from backend.app.models import Membership, Project, SecurityPolicy, User
from backend.app.schemas.policies import (
    PolicyCreate,
    PolicyEvaluationRequest,
)
from backend.app.services.policy_engine import (
    PolicyValidationError,
    evaluate_policies,
    validate_policy,
)


router = APIRouter(prefix="/projects", tags=["Security Policies"])


def get_accessible_project(
    project_id: int,
    db: Session,
    user: User,
) -> Project:
    statement = (
        select(Project)
        .join(
            Membership,
            Membership.organization_id == Project.organization_id,
        )
        .where(
            Project.id == project_id,
            Membership.user_id == user.id,
        )
    )

    project = db.scalar(statement)

    if project is None:
        raise HTTPException(
            status_code=404,
            detail="Project not found",
        )

    return project


def serialize_policy(policy: SecurityPolicy) -> dict:
    return {
        "id": policy.id,
        "policy_uid": policy.policy_uid,
        "project_id": policy.project_id,
        "name": policy.name,
        "policy_type": policy.policy_type,
        "enabled": policy.enabled,
        "config": policy.config,
    }


def engine_policy(policy: SecurityPolicy) -> dict:
    return {
        **policy.config,
        "id": policy.policy_uid,
        "name": policy.name,
        "type": policy.policy_type,
        "enabled": policy.enabled,
    }


@router.post(
    "/{project_id}/policies",
    status_code=status.HTTP_201_CREATED,
)
def create_policy(
    project_id: int,
    payload: PolicyCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    get_accessible_project(project_id, db, current_user)

    policy_uid = str(uuid4())

    definition = {
        **payload.config,
        "id": policy_uid,
        "name": payload.name,
        "type": payload.policy_type,
        "enabled": payload.enabled,
    }

    try:
        validate_policy(definition)
    except PolicyValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    policy = SecurityPolicy(
        project_id=project_id,
        policy_uid=policy_uid,
        name=payload.name,
        policy_type=payload.policy_type,
        enabled=payload.enabled,
        config=payload.config,
    )

    db.add(policy)

    try:
        db.commit()
        db.refresh(policy)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="A policy with this name already exists in this project",
        )

    return serialize_policy(policy)


@router.get("/{project_id}/policies")
def list_policies(
    project_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    get_accessible_project(project_id, db, current_user)

    policies = db.scalars(
        select(SecurityPolicy)
        .where(SecurityPolicy.project_id == project_id)
        .order_by(SecurityPolicy.id)
    ).all()

    return {
        "project_id": project_id,
        "total": len(policies),
        "policies": [serialize_policy(policy) for policy in policies],
    }


@router.post("/{project_id}/policies/evaluate")
def evaluate_project_policies(
    project_id: int,
    payload: PolicyEvaluationRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    get_accessible_project(project_id, db, current_user)

    policies = db.scalars(
        select(SecurityPolicy)
        .where(SecurityPolicy.project_id == project_id)
        .order_by(SecurityPolicy.id)
    ).all()

    try:
        result = evaluate_policies(
            [engine_policy(policy) for policy in policies],
            payload.context,
        )
    except PolicyValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    return {
        "project_id": project_id,
        "evaluation_type": "context_simulation",
        "live_api_test_performed": False,
        **result,
    }
