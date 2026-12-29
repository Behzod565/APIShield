import asyncio

import httpx
import pytest

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.main import app
from backend.app.core.database import get_db
from backend.app.core.security import hash_password, create_access_token
from backend.app.models import Base, Organization, Project, User, Membership


@pytest.fixture
def tenant_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    TestingSessionLocal = sessionmaker(
        bind=engine,
        autoflush=False,
        expire_on_commit=False,
    )

    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()

    org_a = Organization(name="Tenant A", slug="tenant-a")
    org_b = Organization(name="Tenant B", slug="tenant-b")

    user_a = User(
        email="tenant-a@example.com",
        password_hash=hash_password("Tenant-A-Secure-Password-2026"),
    )
    user_b = User(
        email="tenant-b@example.com",
        password_hash=hash_password("Tenant-B-Secure-Password-2026"),
    )

    db.add_all([org_a, org_b, user_a, user_b])
    db.flush()

    db.add_all([
        Membership(
            user_id=user_a.id,
            organization_id=org_a.id,
            role="owner",
        ),
        Membership(
            user_id=user_b.id,
            organization_id=org_b.id,
            role="owner",
        ),
    ])

    project_a = Project(
        organization_id=org_a.id,
        name="Tenant A Project",
    )
    project_b = Project(
        organization_id=org_b.id,
        name="Tenant B Project",
    )

    db.add_all([project_a, project_b])
    db.commit()

    yield db, org_a, org_b, user_a, user_b, project_a, project_b

    db.close()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def make_request(method, url, db, user, json=None):
    def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db

    headers = {
        "Authorization": (
            f"Bearer {create_access_token(str(user.id))}"
        )
    }

    async def send():
        transport = httpx.ASGITransport(app=app)

        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://test",
        ) as client:
            return await client.request(
                method,
                url,
                headers=headers,
                json=json,
            )

    try:
        return asyncio.run(send())
    finally:
        app.dependency_overrides.clear()


def test_projects_are_isolated_by_organization(tenant_db):
    db, org_a, org_b, *_ = tenant_db

    projects_a = db.scalars(
        select(Project).where(Project.organization_id == org_a.id)
    ).all()

    projects_b = db.scalars(
        select(Project).where(Project.organization_id == org_b.id)
    ).all()

    assert len(projects_a) == 1
    assert len(projects_b) == 1
    assert projects_a[0].name == "Tenant A Project"
    assert projects_b[0].name == "Tenant B Project"


@pytest.mark.parametrize(
    ("method", "resource", "payload"),
    [
        ("GET", "/contracts", None),
        ("GET", "/policies", None),
        ("GET", "/verifications", None),
        ("GET", "/verifications/history", None),
        ("GET", "/verifications/regression", None),
        ("POST", "/verifications", {"contexts": {}}),
    ],
)
def test_tenant_cannot_access_another_tenants_project_resources(
    tenant_db,
    method,
    resource,
    payload,
):
    db, org_a, org_b, user_a, user_b, project_a, project_b = tenant_db

    # User B is authenticated and belongs to Tenant B.
    # The requested project belongs to Tenant A.
    response = make_request(
        method,
        f"/projects/{project_a.id}{resource}",
        db,
        user_b,
        payload,
    )

    assert response.status_code == 404
    assert response.json()["detail"] == "Project not found"


def test_tenant_can_access_its_own_project_resources(tenant_db):
    db, org_a, org_b, user_a, user_b, project_a, project_b = tenant_db

    response = make_request(
        "GET",
        f"/projects/{project_a.id}/verifications",
        db,
        user_a,
    )

    assert response.status_code == 200
