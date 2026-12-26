from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.core.dependencies import get_current_user
from backend.app.models import Membership, Organization, Project, User

router = APIRouter(prefix="/organizations", tags=["Projects"])


@router.get("/{organization_id}/projects")
def list_projects(
    organization_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    organization = db.get(Organization, organization_id)

    if organization is None:
        raise HTTPException(
            status_code=404,
            detail="Organization not found",
        )

    membership = db.scalar(
        select(Membership).where(
            Membership.user_id == current_user.id,
            Membership.organization_id == organization_id,
        )
    )

    if membership is None:
        raise HTTPException(
            status_code=404,
            detail="Organization not found",
        )

    statement = select(Project).where(
        Project.organization_id == organization_id
    )

    projects = db.scalars(statement).all()

    return {
        "organization_id": organization_id,
        "projects": [
            {"id": project.id, "name": project.name}
            for project in projects
        ],
    }
