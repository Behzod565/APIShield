from alembic import op
import sqlalchemy as sa


revision = "b2c3d4e5f6a7"
down_revision = "a1b2c3d4e5f6"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "contract_versions",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id"), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=True),
        sa.Column("openapi_version", sa.String(length=32), nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column("raw_content", sa.Text(), nullable=False),
        sa.Column("parsed_contract", sa.JSON(), nullable=False),
        sa.Column("security_analysis", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("project_id", "version", name="uq_contract_project_version"),
        sa.UniqueConstraint("project_id", "content_hash", name="uq_contract_project_hash"),
    )
    op.create_index("ix_contract_versions_id", "contract_versions", ["id"])
    op.create_index("ix_contract_versions_project_id", "contract_versions", ["project_id"])
    op.create_index(
        "ix_contract_project_created",
        "contract_versions",
        ["project_id", "created_at"],
    )


def downgrade():
    op.drop_index("ix_contract_project_created", table_name="contract_versions")
    op.drop_index("ix_contract_versions_project_id", table_name="contract_versions")
    op.drop_index("ix_contract_versions_id", table_name="contract_versions")
    op.drop_table("contract_versions")
