"""v4.1.0 — Pipeline support

Adds:
  - ScanTask.mode (discovery/assessment/penetration)
  - ScanTask.environment_type
  - ScanStage table (pipeline stage tracking)
  - VULN_STATUS_ENUM extended (pending_fix, pending_verify, failed_verify)
"""
import sqlalchemy as sa
from alembic import op

revision = "v4_1_0_pipeline"
down_revision = "v4_0_3_drop_credential_cols"


def upgrade():
    # 1. Add columns to scan_tasks
    op.add_column("scan_tasks", sa.Column("mode", sa.String(16), nullable=False, server_default="discovery"))
    op.add_column("scan_tasks", sa.Column("environment_type", sa.String(32), server_default=""))

    # 2. Create scan_stages table
    op.create_table(
        "scan_stages",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("task_id", sa.String(36), sa.ForeignKey("scan_tasks.id"), nullable=False, index=True),
        sa.Column("order", sa.Integer(), nullable=False, default=0),
        sa.Column("name", sa.String(64), nullable=False),
        sa.Column("engine", sa.String(32), nullable=False),
        sa.Column("config", sa.JSON(), default=dict),
        sa.Column("status", sa.String(16), default="pending"),
        sa.Column("progress", sa.Integer(), default=0),
        sa.Column("started_at", sa.DateTime(), nullable=True),
        sa.Column("completed_at", sa.DateTime(), nullable=True),
        sa.Column("result_summary", sa.JSON(), default=dict),
        sa.Column("error", sa.Text(), default=""),
        sa.Column("created_at", sa.DateTime(), server_default=sa.func.now()),
    )

    # 3. Alter vulnerabilities.status enum to include new states
    # MySQL doesn't support ALTER TYPE, so we just ensure the column accepts the new values
    # Since it's a String column (not a strict ENUM type), no schema change needed
    # But we update any existing data consistency if needed
    pass


def downgrade():
    op.drop_table("scan_stages")
    op.drop_column("scan_tasks", "environment_type")
    op.drop_column("scan_tasks", "mode")
