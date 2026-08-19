"""create_dashboard_reports_table

Revision ID: 20260811_011
Revises: 20260811_010
Create Date: 2026-08-11 19:29:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = '20260811_011'
down_revision: Union[str, None] = '20260811_010'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'dashboard_reports',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('title', sa.String(length=200), nullable=False),
        sa.Column('start_time', sa.DateTime(timezone=True), nullable=False),
        sa.Column('end_time', sa.DateTime(timezone=True), nullable=False),
        sa.Column('generated_by', sa.String(length=100), nullable=False, server_default='analyst_001'),
        sa.Column('report_data', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_dashboard_reports_id'), 'dashboard_reports', ['id'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_dashboard_reports_id'), table_name='dashboard_reports')
    op.drop_table('dashboard_reports')
