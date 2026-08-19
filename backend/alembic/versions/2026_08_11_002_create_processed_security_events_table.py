"""create_processed_security_events_table

Revision ID: 20260811_002
Revises: 20260809_001
Create Date: 2026-08-11 18:13:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = '20260811_002'
down_revision: Union[str, None] = '20260809_001'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'processed_security_events',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('security_log_id', sa.Integer(), nullable=False),
        sa.Column('timestamp', sa.DateTime(timezone=True), nullable=True),
        sa.Column('event_category', sa.String(length=50), nullable=False, server_default='unknown'),
        sa.Column('event_subcategory', sa.String(length=50), nullable=True),
        sa.Column('normalized_action', sa.String(length=100), nullable=True),
        sa.Column('normalized_status', sa.String(length=50), nullable=True),
        sa.Column('username', sa.String(length=150), nullable=True),
        sa.Column('source_ip', sa.String(length=45), nullable=True),
        sa.Column('destination_ip', sa.String(length=45), nullable=True),
        sa.Column('hostname', sa.String(length=255), nullable=True),
        sa.Column('device', sa.String(length=255), nullable=True),
        sa.Column('source', sa.String(length=100), nullable=True),
        sa.Column('is_duplicate', sa.Boolean(), nullable=False, server_default='0'),
        sa.Column('duplicate_of', sa.Integer(), nullable=True),
        sa.Column('processing_status', sa.String(length=50), nullable=False, server_default='processed'),
        sa.Column('processing_errors', sa.JSON(), nullable=True),
        sa.Column('features', sa.JSON(), nullable=True),
        sa.Column('processed_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['security_log_id'], ['security_logs.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['duplicate_of'], ['processed_security_events.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_processed_security_events_id'), 'processed_security_events', ['id'], unique=False)
    op.create_index(op.f('ix_processed_security_events_security_log_id'), 'processed_security_events', ['security_log_id'], unique=False)
    op.create_index(op.f('ix_processed_security_events_timestamp'), 'processed_security_events', ['timestamp'], unique=False)
    op.create_index(op.f('ix_processed_security_events_event_category'), 'processed_security_events', ['event_category'], unique=False)
    op.create_index(op.f('ix_processed_security_events_event_subcategory'), 'processed_security_events', ['event_subcategory'], unique=False)
    op.create_index(op.f('ix_processed_security_events_username'), 'processed_security_events', ['username'], unique=False)
    op.create_index(op.f('ix_processed_security_events_source_ip'), 'processed_security_events', ['source_ip'], unique=False)
    op.create_index(op.f('ix_processed_security_events_is_duplicate'), 'processed_security_events', ['is_duplicate'], unique=False)
    op.create_index(op.f('ix_processed_security_events_processing_status'), 'processed_security_events', ['processing_status'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_processed_security_events_processing_status'), table_name='processed_security_events')
    op.drop_index(op.f('ix_processed_security_events_is_duplicate'), table_name='processed_security_events')
    op.drop_index(op.f('ix_processed_security_events_source_ip'), table_name='processed_security_events')
    op.drop_index(op.f('ix_processed_security_events_username'), table_name='processed_security_events')
    op.drop_index(op.f('ix_processed_security_events_event_subcategory'), table_name='processed_security_events')
    op.drop_index(op.f('ix_processed_security_events_event_category'), table_name='processed_security_events')
    op.drop_index(op.f('ix_processed_security_events_timestamp'), table_name='processed_security_events')
    op.drop_index(op.f('ix_processed_security_events_security_log_id'), table_name='processed_security_events')
    op.drop_index(op.f('ix_processed_security_events_id'), table_name='processed_security_events')
    op.drop_table('processed_security_events')
