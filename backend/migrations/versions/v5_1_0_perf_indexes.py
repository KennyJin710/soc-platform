"""add performance indexes for slow queries

Revision ID: v5_1_0_perf_indexes
Revises: v5_0_0_vuln_status
Create Date: 2026-06-02
"""
from alembic import op

revision = "v5_1_0_perf_indexes"
down_revision = "v5_0_0_vuln_status"
branch_labels = None
depends_on = None

def upgrade():
    op.create_index("ix_vulnerabilities_created_at", "vulnerabilities", ["created_at"])
    op.create_index("ix_vulnerabilities_severity", "vulnerabilities", ["severity"])
    op.create_index("ix_vulnerabilities_status", "vulnerabilities", ["status"])
    op.create_index("ix_audit_logs_timestamp", "audit_logs", ["timestamp"])
    op.create_index("ix_scan_tasks_status", "scan_tasks", ["status"])
    op.create_index("ix_scan_tasks_created_at", "scan_tasks", ["created_at"])
    op.create_index("ix_scan_tasks_target", "scan_tasks", ["target"])

def downgrade():
    op.drop_index("ix_vulnerabilities_created_at", table_name="vulnerabilities")
    op.drop_index("ix_vulnerabilities_severity", table_name="vulnerabilities")
    op.drop_index("ix_vulnerabilities_status", table_name="vulnerabilities")
    op.drop_index("ix_audit_logs_timestamp", table_name="audit_logs")
    op.drop_index("ix_scan_tasks_status", table_name="scan_tasks")
    op.drop_index("ix_scan_tasks_created_at", table_name="scan_tasks")
    op.drop_index("ix_scan_tasks_target", table_name="scan_tasks")
