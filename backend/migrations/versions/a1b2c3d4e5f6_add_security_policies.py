"""add persistent project security policies

Revision ID: a1b2c3d4e5f6
Revises: 8f89482af6dd
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "a1b2c3d4e5f6"
down_revision: Union[str, Sequence[str], None] = "8f89482af6dd"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "security_policies",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("project_id", sa.Integer(), nullable=False),
        sa.Column("policy_uid", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("policy_type", sa.String(length=40), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("config", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["project_id"],
            ["projects.id"],
            name="fk_security_policies_project_id_projects",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_security_policies"),
        sa.UniqueConstraint(
            "project_id",
            "name",
            name="uq_security_policies_project_name",
        ),
        sa.UniqueConstraint("policy_uid"),
    )
    op.create_index(
        "ix_security_policies_project_id",
        "security_policies",
        ["project_id"],
    )
    op.create_index(
        "ix_security_policies_policy_uid",
        "security_policies",
        ["policy_uid"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_security_policies_policy_uid",
        table_name="security_policies",
    )
    op.drop_index(
        "ix_security_policies_project_id",
        table_name="security_policies",
    )
    op.drop_table("security_policies")
