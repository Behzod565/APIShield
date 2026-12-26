import asyncio

import httpx
import pytest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.main import app
from backend.app.core.database import get_db
from backend.app.core.security import hash_password, create_access_token
from backend.app.models import Base, Organization, Project, User, Membership


@pytest.fixture
def test_db():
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

    org = Organization(name="Example", slug="example")
    user = User(
        email="owner@example.com",
        password_hash=hash_password("Example-Secure-Password-2026"),
    )
    db.add_all([org, user])
    db.flush()

    db.add(
        Membership(
            user_id=user.id,
            organization_id=org.id,
            role="owner",
        )
    )
    db.add(Project(organization_id=org.id, name="API Project"))
    db.commit()

    yield db, org, user

    db.close()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def make_request(method, url, db, token=None):
    def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db

    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    async def request():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://test",
        ) as client:
            return await client.request(
                method,
                url,
                headers=headers,
            )

    try:
        return asyncio.run(request())
    finally:
        app.dependency_overrides.clear()


def test_list_organization_projects(test_db):
    db, org, user = test_db
    token = create_access_token(str(user.id))

    response = make_request(
        "GET",
        f"/organizations/{org.id}/projects",
        db,
        token,
    )

    assert response.status_code == 200
    assert response.json()["organization_id"] == org.id
    assert response.json()["projects"][0]["name"] == "API Project"


def test_unauthenticated_request_is_rejected(test_db):
    db, org, user = test_db

    response = make_request(
        "GET",
        f"/organizations/{org.id}/projects",
        db,
    )

    assert response.status_code == 401


def test_invalid_token_is_rejected(test_db):
    db, org, user = test_db

    response = make_request(
        "GET",
        f"/organizations/{org.id}/projects",
        db,
        "invalid-token",
    )

    assert response.status_code == 401


def test_non_member_cannot_access_organization(test_db):
    db, org, user = test_db

    other_user = User(
        email="outsider@example.com",
        password_hash=hash_password("Another-Secure-Password-2026"),
    )
    db.add(other_user)
    db.commit()

    token = create_access_token(str(other_user.id))

    response = make_request(
        "GET",
        f"/organizations/{org.id}/projects",
        db,
        token,
    )

    assert response.status_code == 404


def test_unknown_organization_returns_404(test_db):
    db, org, user = test_db
    token = create_access_token(str(user.id))

    response = make_request(
        "GET",
        "/organizations/99999/projects",
        db,
        token,
    )

    assert response.status_code == 404
