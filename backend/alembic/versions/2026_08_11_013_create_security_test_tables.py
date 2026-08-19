"""create_security_test_tables

Revision ID: 20260811_013
Revises: 20260811_012
Create Date: 2026-08-11 19:40:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = '20260811_013'
down_revision: Union[str, None] = '20260811_012'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'security_test_runs',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('environment', sa.String(length=50), nullable=False, server_default='test'),
        sa.Column('total_tests', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('passed_tests', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('failed_tests', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('skipped_tests', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('critical_failures', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('score', sa.Float(), nullable=False, server_default='100.0'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_security_test_runs_id'), 'security_test_runs', ['id'], unique=False)

    op.create_table(
        'security_findings',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('test_run_id', sa.Integer(), nullable=False),
        sa.Column('title', sa.String(length=200), nullable=False),
        sa.Column('severity', sa.String(length=20), nullable=False),
        sa.Column('category', sa.String(length=50), nullable=False),
        sa.Column('description', sa.String(length=1000), nullable=False),
        sa.Column('endpoint', sa.String(length=200), nullable=True),
        sa.Column('status', sa.String(length=30), nullable=False, server_default='open'),
        sa.Column('evidence', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('resolved_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['test_run_id'], ['security_test_runs.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_security_findings_category'), 'security_findings', ['category'], unique=False)
    op.create_index(op.f('ix_security_findings_id'), 'security_findings', ['id'], unique=False)
    op.create_index(op.f('ix_security_findings_severity'), 'security_findings', ['severity'], unique=False)
    op.create_index(op.f('ix_security_findings_status'), 'security_findings', ['status'], unique=False)
    op.create_index(op.f('ix_security_findings_test_run_id'), 'security_findings', ['test_run_id'], unique=False)


def downgrade() -> None:
    op.drop_table('security_findings')
    op.drop_table('security_test_runs')
