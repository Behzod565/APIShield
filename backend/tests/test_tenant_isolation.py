from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from backend.app.models import Base, Organization, Project


def test_projects_are_isolated_by_organization():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)

    with Session(engine) as session:
        org_a = Organization(name="Organization A", slug="organization-a")
        org_b = Organization(name="Organization B", slug="organization-b")

        session.add_all([org_a, org_b])
        session.flush()

        session.add_all([
            Project(name="Project A", organization_id=org_a.id),
            Project(name="Project B", organization_id=org_b.id),
        ])
        session.commit()

        projects_a = session.scalars(
            select(Project).where(Project.organization_id == org_a.id)
        ).all()

        projects_b = session.scalars(
            select(Project).where(Project.organization_id == org_b.id)
        ).all()

        assert [p.name for p in projects_a] == ["Project A"]
        assert [p.name for p in projects_b] == ["Project B"]

    engine.dispose()
