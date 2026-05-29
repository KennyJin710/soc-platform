"""v4.0.3 remove plaintext credentials from scan_tasks

Remove db_password and db_username columns from scan_tasks table.
These were replaced by credential_id FK to auth_credentials table.

Revision ID: v4_0_3_drop_credential_cols
Revises: v4_0_3_init
Create Date: 2026-05-20
"""
import sqlalchemy as sa
from alembic import op

revision = "v4_0_3_drop_credential_cols"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Only drop columns if they exist (idempotent)
    conn = op.get_bind()
    # Check columns exist in scan_tasks
    cols = [row[0] for row in conn.execute(
        sa.text("SELECT column_name FROM information_schema.columns WHERE table_schema=DATABASE() AND table_name='scan_tasks'")
    ).fetchall()]
    if "db_password" in cols:
        op.drop_column("scan_tasks", "db_password")
    if "db_username" in cols:
        op.drop_column("scan_tasks", "db_username")


def downgrade() -> None:
    op.add_column("scan_tasks", op.Column("db_username", sa.String(64), server_default=""))
    op.add_column("scan_tasks", op.Column("db_password", sa.String(256), server_default=""))
