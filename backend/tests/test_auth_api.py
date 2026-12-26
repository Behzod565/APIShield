import asyncio

import httpx
import pytest

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.main import app
from backend.app.core.database import get_db
from backend.app.models import Base, User, Organization, Membership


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

    yield db

    db.close()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def request(method, url, db, json=None):
    def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db

    async def make_request():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://test",
        ) as client:
            return await client.request(method, url, json=json)

    try:
        return asyncio.run(make_request())
    finally:
        app.dependency_overrides.clear()


def test_register_user(test_db):
    response = request(
        "POST",
        "/auth/register",
        test_db,
        {
            "email": "new@example.com",
            "password": "Example-Secure-Password-2026",
            "organization_name": "New Company",
            "organization_slug": "new-company",
        },
    )

    assert response.status_code == 201
    assert response.json()["email"] == "new@example.com"
    assert "password_hash" not in response.json()

    user = test_db.query(User).filter_by(email="new@example.com").one()
    organization = test_db.query(Organization).filter_by(
        slug="new-company"
    ).one()
    membership = test_db.query(Membership).filter_by(
        user_id=user.id,
        organization_id=organization.id,
    ).one()

    assert membership.role == "owner"


def test_duplicate_email_is_rejected(test_db):
    request(
        "POST",
        "/auth/register",
        test_db,
        {
            "email": "duplicate@example.com",
            "password": "Example-Secure-Password-2026",
            "organization_name": "Company One",
            "organization_slug": "company-one",
        },
    )

    response = request(
        "POST",
        "/auth/register",
        test_db,
        {
            "email": "duplicate@example.com",
            "password": "Another-Secure-Password-2026",
            "organization_name": "Company Two",
            "organization_slug": "company-two",
        },
    )

    assert response.status_code == 409


def test_login_returns_access_token(test_db):
    request(
        "POST",
        "/auth/register",
        test_db,
        {
            "email": "login@example.com",
            "password": "Example-Secure-Password-2026",
            "organization_name": "Login Company",
            "organization_slug": "login-company",
        },
    )

    response = request(
        "POST",
        "/auth/login",
        test_db,
        {
            "email": "login@example.com",
            "password": "Example-Secure-Password-2026",
        },
    )

    assert response.status_code == 200
    assert response.json()["token_type"] == "bearer"
    assert response.json()["access_token"]


def test_login_rejects_wrong_password(test_db):
    request(
        "POST",
        "/auth/register",
        test_db,
        {
            "email": "wrong@example.com",
            "password": "Example-Secure-Password-2026",
            "organization_name": "Wrong Company",
            "organization_slug": "wrong-company",
        },
    )

    response = request(
        "POST",
        "/auth/login",
        test_db,
        {
            "email": "wrong@example.com",
            "password": "Incorrect-Secure-Password-2026",
        },
    )

    assert response.status_code == 401
