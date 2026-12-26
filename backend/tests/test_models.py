from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from backend.app.models import Base, Organization, Project


def test_organization_project_relationship():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)

    with Session(engine) as session:
        organization = Organization(
            name="Test Organization",
            slug="test-organization",
        )

        project = Project(
            name="APIShield Demo",
            organization=organization,
        )

        session.add(project)
        session.commit()

        saved_project = session.query(Project).one()

        assert saved_project.organization.name == "Test Organization"
        assert saved_project.organization.slug == "test-organization"
        assert len(saved_project.organization.projects) == 1

    engine.dispose()
