import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.app.models import Base, User, Organization, Membership


@pytest.fixture
def db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)

    TestingSession = sessionmaker(
        bind=engine,
        autoflush=False,
        expire_on_commit=False,
    )

    with TestingSession() as session:
        yield session

    Base.metadata.drop_all(engine)
    engine.dispose()


def test_user_organization_membership(db):
    user = User(
        email="test@example.com",
        password_hash="test-hash",
    )
    organization = Organization(
        name="Test Organization",
        slug="test-organization",
    )

    db.add_all([user, organization])
    db.flush()

    membership = Membership(
        user_id=user.id,
        organization_id=organization.id,
        role="owner",
    )
    db.add(membership)
    db.commit()

    assert len(user.memberships) == 1
    assert user.memberships[0].role == "owner"
    assert membership.organization.name == "Test Organization"


def test_duplicate_membership_is_rejected(db):
    user = User(email="duplicate@example.com", password_hash="test-hash")
    organization = Organization(name="Test Org", slug="test-org")

    db.add_all([user, organization])
    db.flush()

    db.add(
        Membership(
            user_id=user.id,
            organization_id=organization.id,
            role="owner",
        )
    )
    db.commit()

    db.add(
        Membership(
            user_id=user.id,
            organization_id=organization.id,
            role="member",
        )
    )

    with pytest.raises(IntegrityError):
        db.commit()
