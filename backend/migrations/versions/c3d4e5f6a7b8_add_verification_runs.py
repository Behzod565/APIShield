from alembic import op
import sqlalchemy as sa

revision = "c3d4e5f6a7b8"
down_revision = "b2c3d4e5f6a7"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "verification_runs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.Integer(), sa.ForeignKey("projects.id"), nullable=False),
        sa.Column("contract_version_id", sa.Integer(), sa.ForeignKey("contract_versions.id")),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("total", sa.Integer(), nullable=False),
        sa.Column("passed", sa.Integer(), nullable=False),
        sa.Column("failed", sa.Integer(), nullable=False),
        sa.Column("unverified", sa.Integer(), nullable=False),
        sa.Column("summary", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_verification_runs_project_id", "verification_runs", ["project_id"])
    op.create_index("ix_verification_project_created", "verification_runs", ["project_id", "created_at"])

    op.create_table(
        "verification_results",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("run_id", sa.Integer(), sa.ForeignKey("verification_runs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("policy_uid", sa.String(36)),
        sa.Column("policy_name", sa.String(255), nullable=False),
        sa.Column("policy_type", sa.String(64), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_verification_results_run_id", "verification_results", ["run_id"])


def downgrade():
    op.drop_index("ix_verification_results_run_id", table_name="verification_results")
    op.drop_table("verification_results")
    op.drop_index("ix_verification_project_created", table_name="verification_runs")
    op.drop_index("ix_verification_runs_project_id", table_name="verification_runs")
    op.drop_table("verification_runs")
