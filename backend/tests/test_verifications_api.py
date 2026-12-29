import asyncio

import httpx
import pytest

from sqlalchemy import create_engine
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
    ContractVersion,
    VerificationRun,
    VerificationResult,
)


@pytest.fixture
def verification_db():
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

    org = Organization(name="Verification Org", slug="verification-org")
    user = User(
        email="verification-owner@example.com",
        password_hash=hash_password("Verification-Secure-Password-2026"),
    )
    db.add_all([org, user])
    db.flush()

    db.add(Membership(
        user_id=user.id,
        organization_id=org.id,
        role="owner",
    ))
    project = Project(organization_id=org.id, name="Verification Project")
    db.add(project)
    db.commit()

    yield db, user, project

    db.close()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def request(method, url, db, user, json=None):
    def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    headers = {
        "Authorization": f"Bearer {create_access_token(str(user.id))}"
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


def import_test_contract(db, project):
    contract = {
        "openapi_version": "3.0.3",
        "title": "Runtime Test API",
        "endpoint_count": 1,
        "endpoints": [
            {
                "path": "/health",
                "method": "GET",
                "operation_id": "healthCheck",
                "summary": "Health check",
                "parameters": [],
                "request_body": None,
                "security": [],
                "security_defined": False,
            }
        ],
        "security_schemes": {},
    }
    record = ContractVersion(
        project_id=project.id,
        version=1,
        title="Runtime Test API",
        openapi_version="3.0.3",
        content_hash="a" * 64,
        raw_content="test",
        parsed_contract=contract,
        security_analysis={},
    )
    db.add(record)
    db.commit()


def test_context_simulation_still_works(verification_db):
    db, user, project = verification_db

    response = request(
        "POST",
        f"/projects/{project.id}/verifications",
        db,
        user,
        {"contexts": {}},
    )

    assert response.status_code == 201
    body = response.json()
    assert body["execution_type"] == "context_simulation"
    assert body["live_api_test_performed"] is False


def test_runtime_verification_rejects_external_target(verification_db):
    db, user, project = verification_db
    import_test_contract(db, project)

    response = request(
        "POST",
        f"/projects/{project.id}/verifications",
        db,
        user,
        {"runtime_base_url": "http://example.com"},
    )

    assert response.status_code == 201
    body = response.json()
    assert body["status"] == "UNVERIFIED"
    assert body["live_api_test_performed"] is False
    assert body["runtime"]["error"]


def test_runtime_results_are_persisted(verification_db):
    db, user, project = verification_db
    import_test_contract(db, project)

    response = request(
        "POST",
        f"/projects/{project.id}/verifications",
        db,
        user,
        {"runtime_base_url": "http://example.com"},
    )

    run_id = response.json()["run_id"]
    run = db.query(VerificationRun).filter(
        VerificationRun.id == run_id
    ).one()

    assert run.summary["execution_type"] == "policy_simulation_and_local_runtime"
    assert run.summary["runtime"]["status"] == "UNVERIFIED"

    saved = db.query(VerificationResult).filter(
        VerificationResult.run_id == run_id
    ).all()
    assert len(saved) == 1
    assert saved[0].policy_type == "runtime_target"
    assert saved[0].status == "UNVERIFIED"


def test_runtime_without_contract_is_unverified(verification_db):
    db, user, project = verification_db

    response = request(
        "POST",
        f"/projects/{project.id}/verifications",
        db,
        user,
        {"runtime_base_url": "http://127.0.0.1:8000"},
    )

    assert response.status_code == 201
    assert response.json()["runtime"]["status"] == "UNVERIFIED"
    assert response.json()["runtime"]["total"] == 0


def test_verification_history_includes_runtime_metadata(verification_db):
    db, user, project = verification_db

    response = request(
        "POST",
        f"/projects/{project.id}/verifications",
        db,
        user,
        {"contexts": {}},
    )
    run_id = response.json()["run_id"]

    detail = request(
        "GET",
        f"/projects/{project.id}/verifications/{run_id}",
        db,
        user,
    )

    assert detail.status_code == 200
    assert detail.json()["execution_type"] == "context_simulation"
    assert detail.json()["live_api_test_performed"] is False



def test_verification_history_returns_runs_in_chronological_order(verification_db):
    db, user, project = verification_db

    first = VerificationRun(
        project_id=project.id,
        status="PASS",
        total=2,
        passed=2,
        failed=0,
        unverified=0,
    )
    second = VerificationRun(
        project_id=project.id,
        status="FAIL",
        total=2,
        passed=1,
        failed=1,
        unverified=0,
    )
    db.add_all([first, second])
    db.commit()

    response = request(
        "GET",
        f"/projects/{project.id}/verifications/history",
        db,
        user,
    )

    assert response.status_code == 200
    data = response.json()
    assert data["count"] == 2
    assert [run["id"] for run in data["runs"]] == [first.id, second.id]
    assert data["runs"][0]["passed"] == 2
    assert data["runs"][1]["failed"] == 1

def test_verification_regression_detects_status_transitions(verification_db):
    db, user, project = verification_db

    previous = VerificationRun(
        project_id=project.id,
        status="PASS",
        total=3,
        passed=3,
        failed=0,
        unverified=0,
        summary={},
    )
    db.add(previous)
    db.flush()

    db.add_all([
        VerificationResult(
            run_id=previous.id,
            policy_uid="policy-a",
            policy_name="Policy A",
            policy_type="authorization",
            status="PASS",
            reason="Passed previously.",
            evidence={},
        ),
        VerificationResult(
            run_id=previous.id,
            policy_uid="policy-b",
            policy_name="Policy B",
            policy_type="authorization",
            status="FAIL",
            reason="Failed previously.",
            evidence={},
        ),
        VerificationResult(
            run_id=previous.id,
            policy_uid="policy-c",
            policy_name="Policy C",
            policy_type="authorization",
            status="PASS",
            reason="Passed previously.",
            evidence={},
        ),
    ])

    current = VerificationRun(
        project_id=project.id,
        status="FAIL",
        total=4,
        passed=1,
        failed=2,
        unverified=1,
        summary={},
    )
    db.add(current)
    db.flush()

    db.add_all([
        VerificationResult(
            run_id=current.id,
            policy_uid="policy-a",
            policy_name="Policy A",
            policy_type="authorization",
            status="FAIL",
            reason="Regression detected.",
            evidence={},
        ),
        VerificationResult(
            run_id=current.id,
            policy_uid="policy-b",
            policy_name="Policy B",
            policy_type="authorization",
            status="PASS",
            reason="Recovered.",
            evidence={},
        ),
        VerificationResult(
            run_id=current.id,
            policy_uid="policy-c",
            policy_name="Policy C",
            policy_type="authorization",
            status="PASS",
            reason="Still passing.",
            evidence={},
        ),
        VerificationResult(
            run_id=current.id,
            policy_uid="policy-d",
            policy_name="Policy D",
            policy_type="authorization",
            status="FAIL",
            reason="New failure.",
            evidence={},
        ),
    ])
    db.commit()

    response = request(
        "GET",
        f"/projects/{project.id}/verifications/regression",
        db,
        user,
    )

    assert response.status_code == 200
    body = response.json()
    assert body["summary"] == {
        "regressions": 1,
        "recoveries": 1,
        "persistent_failures": 0,
        "new_failures": 1,
        "new_unverified": 0,
    }
    assert body["regressions"][0]["policy_uid"] == "policy-a"
    assert body["recoveries"][0]["policy_uid"] == "policy-b"
    assert body["new_failures"][0]["policy_uid"] == "policy-d"


def test_verification_regression_requires_two_runs(verification_db):
    db, user, project = verification_db

    response = request(
        "GET",
        f"/projects/{project.id}/verifications/regression",
        db,
        user,
    )

    assert response.status_code == 400
    assert "At least two verification runs" in response.json()["detail"]
