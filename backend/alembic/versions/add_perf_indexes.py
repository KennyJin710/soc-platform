"""add performance indexes for slow queries

Revision ID: add_perf_indexes
Revises:
Create Date: 2026-06-01
"""
from alembic import op
import sqlalchemy as sa

def upgrade():
    # vulnerabilities.created_at 索引 — 加速 DATE(created_at) = ? 和 ORDER BY created_at
    op.create_index('ix_vulnerabilities_created_at', 'vulnerabilities', ['created_at'], if_not_exists=True)
    # vulnerabilities.severity 索引 — 加速按严重程度过滤
    op.create_index('ix_vulnerabilities_severity', 'vulnerabilities', ['severity'], if_not_exists=True)
    # vulnerabilities.status 索引 — 加速按状态过滤
    op.create_index('ix_vulnerabilities_status', 'vulnerabilities', ['status'], if_not_exists=True)
    # audit_logs.timestamp 索引
    op.create_index('ix_audit_logs_timestamp', 'audit_logs', ['timestamp'], if_not_exists=True)
    # scan_tasks.status 索引 — 加速状态过滤
    op.create_index('ix_scan_tasks_status', 'scan_tasks', ['status'], if_not_exists=True)
    # scan_tasks.created_at 索引
    op.create_index('ix_scan_tasks_created_at', 'scan_tasks', ['created_at'], if_not_exists=True)
    # scan_tasks.target 索引 — 加速目标搜索
    op.create_index('ix_scan_tasks_target', 'scan_tasks', ['target'], if_not_exists=True)

def downgrade():
    op.drop_index('ix_vulnerabilities_created_at', table_name='vulnerabilities')
    op.drop_index('ix_vulnerabilities_severity', table_name='vulnerabilities')
    op.drop_index('ix_vulnerabilities_status', table_name='vulnerabilities')
    op.drop_index('ix_audit_logs_timestamp', table_name='audit_logs')
    op.drop_index('ix_scan_tasks_status', table_name='scan_tasks')
    op.drop_index('ix_scan_tasks_created_at', table_name='scan_tasks')
    op.drop_index('ix_scan_tasks_target', table_name='scan_tasks')
