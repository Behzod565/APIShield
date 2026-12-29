from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.database import get_db
from backend.app.core.dependencies import get_current_user
from backend.app.models import Membership, Organization, Project, User

router = APIRouter(prefix="/organizations", tags=["Projects"])


class ProjectCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 2:
            raise ValueError("Project name must contain at least 2 characters")
        return value


def _require_membership(
    organization_id: int,
    user: User,
    db: Session,
) -> Membership:
    membership = db.scalar(
        select(Membership).where(
            Membership.user_id == user.id,
            Membership.organization_id == organization_id,
        )
    )
    if membership is None:
        raise HTTPException(status_code=404, detail="Organization not found")
    return membership


@router.get("/me")
def list_my_organizations(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rows = db.execute(
        select(Organization, Membership.role)
        .join(Membership, Membership.organization_id == Organization.id)
        .where(Membership.user_id == current_user.id)
        .order_by(Organization.name)
    ).all()

    organizations = []
    for organization, role in rows:
        projects = db.scalars(
            select(Project)
            .where(Project.organization_id == organization.id)
            .order_by(Project.created_at.desc())
        ).all()

        organizations.append({
            "id": organization.id,
            "name": organization.name,
            "slug": organization.slug,
            "role": role,
            "projects": [
                {
                    "id": project.id,
                    "name": project.name,
                    "created_at": project.created_at,
                }
                for project in projects
            ],
        })

    return {"organizations": organizations}


@router.get("/{organization_id}/projects")
def list_projects(
    organization_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    organization = db.get(Organization, organization_id)
    if organization is None:
        raise HTTPException(status_code=404, detail="Organization not found")

    _require_membership(organization_id, current_user, db)

    projects = db.scalars(
        select(Project)
        .where(Project.organization_id == organization_id)
        .order_by(Project.created_at.desc())
    ).all()

    return {
        "organization_id": organization_id,
        "projects": [
            {"id": project.id, "name": project.name}
            for project in projects
        ],
    }


@router.post("/{organization_id}/projects", status_code=status.HTTP_201_CREATED)
def create_project(
    organization_id: int,
    data: ProjectCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    organization = db.get(Organization, organization_id)
    if organization is None:
        raise HTTPException(status_code=404, detail="Organization not found")

    membership = _require_membership(organization_id, current_user, db)
    if membership.role != "owner":
        raise HTTPException(
            status_code=403,
            detail="Only organization owners can create projects",
        )

    project = Project(
        organization_id=organization_id,
        name=data.name,
    )
    db.add(project)
    db.commit()
    db.refresh(project)

    return {
        "id": project.id,
        "organization_id": project.organization_id,
        "name": project.name,
        "created_at": project.created_at,
    }
