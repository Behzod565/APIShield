import asyncio

import httpx
import pytest

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.main import app
from backend.app.core.database import get_db
from backend.app.core.security import hash_password, create_access_token
from backend.app.models import (
    Base,
    Organization,
    Project,
    User,
    Membership,
    SecurityPolicy,
)


@pytest.fixture
def policy_db():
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

    org = Organization(name="Policy Org", slug="policy-org")
    user = User(
        email="policy-owner@example.com",
        password_hash=hash_password("Policy-Secure-Password-2026"),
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
    project = Project(organization_id=org.id, name="Policy Project")
    db.add(project)
    db.commit()

    yield db, org, user, project

    db.close()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def request(method, url, db, user=None, json=None):
    def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db

    headers = {}
    if user:
        headers["Authorization"] = (
            f"Bearer {create_access_token(str(user.id))}"
        )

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


def role_policy(name="Admin access", roles=None):
    return {
        "name": name,
        "policy_type": "role_access",
        "enabled": True,
        "config": {"allowed_roles": roles or ["admin", "owner"]},
    }


def test_create_policy(policy_db):
    db, org, user, project = policy_db
    response = request(
        "POST",
        f"/projects/{project.id}/policies",
        db,
        user,
        role_policy(),
    )
    assert response.status_code == 201
    assert response.json()["name"] == "Admin access"
    assert response.json()["policy_type"] == "role_access"
    assert response.json()["project_id"] == project.id
    assert response.json()["policy_uid"]


def test_list_policies(policy_db):
    db, org, user, project = policy_db
    request(
        "POST",
        f"/projects/{project.id}/policies",
        db,
        user,
        role_policy(),
    )
    response = request(
        "GET",
        f"/projects/{project.id}/policies",
        db,
        user,
    )
    assert response.status_code == 200
    assert response.json()["total"] == 1


def test_policy_is_persisted(policy_db):
    db, org, user, project = policy_db
    response = request(
        "POST",
        f"/projects/{project.id}/policies",
        db,
        user,
        role_policy(),
    )
    assert response.status_code == 201
    stored = db.scalar(select(SecurityPolicy))
    assert stored is not None
    assert stored.name == "Admin access"


def test_invalid_policy_configuration_rejected(policy_db):
    db, org, user, project = policy_db
    payload = role_policy()
    payload["config"] = {"allowed_roles": "admin"}
    response = request(
        "POST",
        f"/projects/{project.id}/policies",
        db,
        user,
        payload,
    )
    assert response.status_code == 422


def test_duplicate_policy_name_rejected(policy_db):
    db, org, user, project = policy_db
    url = f"/projects/{project.id}/policies"
    assert request("POST", url, db, user, role_policy()).status_code == 201
    assert request("POST", url, db, user, role_policy()).status_code == 409


def test_non_member_cannot_create_policy(policy_db):
    db, org, user, project = policy_db
    outsider = User(
        email="policy-outsider@example.com",
        password_hash=hash_password("Another-Secure-Password-2026"),
    )
    db.add(outsider)
    db.commit()

    response = request(
        "POST",
        f"/projects/{project.id}/policies",
        db,
        outsider,
        role_policy(),
    )
    assert response.status_code == 404


def test_non_member_cannot_list_policies(policy_db):
    db, org, user, project = policy_db
    outsider = User(
        email="policy-outsider2@example.com",
        password_hash=hash_password("Another-Secure-Password-2026"),
    )
    db.add(outsider)
    db.commit()

    response = request(
        "GET",
        f"/projects/{project.id}/policies",
        db,
        outsider,
    )
    assert response.status_code == 404


def test_unauthenticated_policy_request_rejected(policy_db):
    db, org, user, project = policy_db
    response = request(
        "GET",
        f"/projects/{project.id}/policies",
        db,
    )
    assert response.status_code == 401


def test_evaluate_role_policy_passes(policy_db):
    db, org, user, project = policy_db
    request(
        "POST",
        f"/projects/{project.id}/policies",
        db,
        user,
        role_policy(),
    )
    response = request(
        "POST",
        f"/projects/{project.id}/policies/evaluate",
        db,
        user,
        {"context": {"user_role": "admin"}},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["overall_status"] == "PASS"
    assert body["passed"] == 1
    assert body["live_api_test_performed"] is False


def test_evaluate_role_policy_fails(policy_db):
    db, org, user, project = policy_db
    request(
        "POST",
        f"/projects/{project.id}/policies",
        db,
        user,
        role_policy(),
    )
    response = request(
        "POST",
        f"/projects/{project.id}/policies/evaluate",
        db,
        user,
        {"context": {"user_role": "guest"}},
    )
    assert response.status_code == 200
    assert response.json()["failed"] == 1
    assert response.json()["overall_status"] == "FAIL"


def test_evaluation_with_missing_context_is_unverified(policy_db):
    db, org, user, project = policy_db
    request(
        "POST",
        f"/projects/{project.id}/policies",
        db,
        user,
        role_policy(),
    )
    response = request(
        "POST",
        f"/projects/{project.id}/policies/evaluate",
        db,
        user,
        {"context": {}},
    )
    assert response.status_code == 200
    assert response.json()["unverified"] == 1
    assert response.json()["overall_status"] == "UNVERIFIED"


def test_evaluation_does_not_mix_projects(policy_db):
    db, org, user, project = policy_db
    request(
        "POST",
        f"/projects/{project.id}/policies",
        db,
        user,
        role_policy(),
    )

    other_project = Project(
        organization_id=org.id,
        name="Second Project",
    )
    db.add(other_project)
    db.commit()

    response = request(
        "GET",
        f"/projects/{other_project.id}/policies",
        db,
        user,
    )
    assert response.status_code == 200
    assert response.json()["total"] == 0


def test_unknown_project_returns_404(policy_db):
    db, org, user, project = policy_db
    response = request(
        "GET",
        "/projects/99999/policies",
        db,
        user,
    )
    assert response.status_code == 404
