"""create_security_incidents_tables

Revision ID: 20260811_005
Revises: 20260811_004
Create Date: 2026-08-11 18:35:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = '20260811_005'
down_revision: Union[str, None] = '20260811_004'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. Create security_incidents table
    op.create_table(
        'security_incidents',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('incident_type', sa.String(length=100), nullable=False),
        sa.Column('title', sa.String(length=255), nullable=False),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('severity', sa.String(length=20), nullable=False),
        sa.Column('status', sa.String(length=30), nullable=False, server_default='new'),
        sa.Column('confidence', sa.Float(), nullable=False, server_default='0.8'),
        sa.Column('username', sa.String(length=150), nullable=True),
        sa.Column('source_ip', sa.String(length=45), nullable=True),
        sa.Column('hostname', sa.String(length=255), nullable=True),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False),
        sa.Column('event_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('alert_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('anomaly_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('evidence', sa.JSON(), nullable=False),
        sa.Column('correlation_rule_id', sa.String(length=50), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_security_incidents_id'), 'security_incidents', ['id'], unique=False)
    op.create_index(op.f('ix_security_incidents_incident_type'), 'security_incidents', ['incident_type'], unique=False)
    op.create_index(op.f('ix_security_incidents_severity'), 'security_incidents', ['severity'], unique=False)
    op.create_index(op.f('ix_security_incidents_status'), 'security_incidents', ['status'], unique=False)
    op.create_index(op.f('ix_security_incidents_username'), 'security_incidents', ['username'], unique=False)
    op.create_index(op.f('ix_security_incidents_source_ip'), 'security_incidents', ['source_ip'], unique=False)
    op.create_index(op.f('ix_security_incidents_correlation_rule_id'), 'security_incidents', ['correlation_rule_id'], unique=False)

    # 2. Create security_incident_events table
    op.create_table(
        'security_incident_events',
        sa.Column('incident_id', sa.Integer(), nullable=False),
        sa.Column('processed_event_id', sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(['incident_id'], ['security_incidents.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['processed_event_id'], ['processed_security_events.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('incident_id', 'processed_event_id')
    )

    # 3. Create security_incident_alerts table
    op.create_table(
        'security_incident_alerts',
        sa.Column('incident_id', sa.Integer(), nullable=False),
        sa.Column('alert_id', sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(['incident_id'], ['security_incidents.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['alert_id'], ['security_alerts.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('incident_id', 'alert_id')
    )

    # 4. Create security_incident_anomalies table
    op.create_table(
        'security_incident_anomalies',
        sa.Column('incident_id', sa.Integer(), nullable=False),
        sa.Column('anomaly_result_id', sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(['incident_id'], ['security_incidents.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['anomaly_result_id'], ['ml_anomaly_results.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('incident_id', 'anomaly_result_id')
    )


def downgrade() -> None:
    op.drop_table('security_incident_anomalies')
    op.drop_table('security_incident_alerts')
    op.drop_table('security_incident_events')

    op.drop_index(op.f('ix_security_incidents_correlation_rule_id'), table_name='security_incidents')
    op.drop_index(op.f('ix_security_incidents_source_ip'), table_name='security_incidents')
    op.drop_index(op.f('ix_security_incidents_username'), table_name='security_incidents')
    op.drop_index(op.f('ix_security_incidents_status'), table_name='security_incidents')
    op.drop_index(op.f('ix_security_incidents_severity'), table_name='security_incidents')
    op.drop_index(op.f('ix_security_incidents_incident_type'), table_name='security_incidents')
    op.drop_index(op.f('ix_security_incidents_id'), table_name='security_incidents')
    op.drop_table('security_incidents')
