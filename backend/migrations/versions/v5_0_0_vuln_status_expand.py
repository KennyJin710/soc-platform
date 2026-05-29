"""vulnerability status enum expansion

Revision ID: v5_0_0_vuln_status
Revises: v4_1_0_pipeline
Create Date: 2026-05-26

Expand vulnerabilities.status ENUM to support the full v5 workflow:
  discovered → confirmed → pending_fix → fixing → pending_verify → verified
                                              ↘ failed_verify → fixing (retry)
                                              ↘ closed / false_positive
"""
from alembic import op

revision = "v5_0_0_vuln_status"
down_revision = "v4_1_0_pipeline"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # MySQL 不支持 ALTER ENUM 直接，需要 MODIFY 重建
    op.execute(
        "ALTER TABLE vulnerabilities MODIFY COLUMN status "
        "ENUM('discovered','confirmed','pending_fix','fixing','pending_verify',"
        "'verified','failed_verify','closed','false_positive') "
        "NOT NULL DEFAULT 'discovered'"
    )


def downgrade() -> None:
    # 回滚前需确保无数据使用新状态值
    op.execute(
        "UPDATE vulnerabilities SET status='fixing' WHERE status IN ('pending_fix','pending_verify','failed_verify')"
    )
    op.execute(
        "ALTER TABLE vulnerabilities MODIFY COLUMN status "
        "ENUM('discovered','confirmed','fixing','verified','closed','false_positive') "
        "NOT NULL DEFAULT 'discovered'"
    )
