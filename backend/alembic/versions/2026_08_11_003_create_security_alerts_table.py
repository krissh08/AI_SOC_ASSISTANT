"""create_security_alerts_table

Revision ID: 20260811_003
Revises: 20260811_002
Create Date: 2026-08-11 18:20:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = '20260811_003'
down_revision: Union[str, None] = '20260811_002'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. Create security_alerts table
    op.create_table(
        'security_alerts',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('rule_id', sa.String(length=50), nullable=False),
        sa.Column('rule_name', sa.String(length=255), nullable=False),
        sa.Column('alert_type', sa.String(length=100), nullable=False),
        sa.Column('severity', sa.String(length=20), nullable=False),
        sa.Column('priority', sa.Integer(), nullable=False, server_default='2'),
        sa.Column('status', sa.String(length=30), nullable=False, server_default='new'),
        sa.Column('title', sa.String(length=255), nullable=False),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('username', sa.String(length=150), nullable=True),
        sa.Column('source_ip', sa.String(length=45), nullable=True),
        sa.Column('hostname', sa.String(length=255), nullable=True),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False),
        sa.Column('event_count', sa.Integer(), nullable=False, server_default='1'),
        sa.Column('confidence', sa.Float(), nullable=False, server_default='0.9'),
        sa.Column('evidence', sa.JSON(), nullable=False),
        sa.Column('metadata', sa.JSON(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_security_alerts_id'), 'security_alerts', ['id'], unique=False)
    op.create_index(op.f('ix_security_alerts_rule_id'), 'security_alerts', ['rule_id'], unique=False)
    op.create_index(op.f('ix_security_alerts_alert_type'), 'security_alerts', ['alert_type'], unique=False)
    op.create_index(op.f('ix_security_alerts_severity'), 'security_alerts', ['severity'], unique=False)
    op.create_index(op.f('ix_security_alerts_status'), 'security_alerts', ['status'], unique=False)
    op.create_index(op.f('ix_security_alerts_username'), 'security_alerts', ['username'], unique=False)
    op.create_index(op.f('ix_security_alerts_source_ip'), 'security_alerts', ['source_ip'], unique=False)

    # 2. Create security_alert_events junction table
    op.create_table(
        'security_alert_events',
        sa.Column('alert_id', sa.Integer(), nullable=False),
        sa.Column('processed_event_id', sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(['alert_id'], ['security_alerts.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['processed_event_id'], ['processed_security_events.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('alert_id', 'processed_event_id')
    )


def downgrade() -> None:
    op.drop_table('security_alert_events')
    op.drop_index(op.f('ix_security_alerts_source_ip'), table_name='security_alerts')
    op.drop_index(op.f('ix_security_alerts_username'), table_name='security_alerts')
    op.drop_index(op.f('ix_security_alerts_status'), table_name='security_alerts')
    op.drop_index(op.f('ix_security_alerts_severity'), table_name='security_alerts')
    op.drop_index(op.f('ix_security_alerts_alert_type'), table_name='security_alerts')
    op.drop_index(op.f('ix_security_alerts_rule_id'), table_name='security_alerts')
    op.drop_index(op.f('ix_security_alerts_id'), table_name='security_alerts')
    op.drop_table('security_alerts')
