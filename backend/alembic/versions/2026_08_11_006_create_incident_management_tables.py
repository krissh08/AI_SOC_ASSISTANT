"""create_incident_management_tables

Revision ID: 20260811_006
Revises: 20260811_005
Create Date: 2026-08-11 18:41:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = '20260811_006'
down_revision: Union[str, None] = '20260811_005'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. Modify security_incidents table: add assigned_to, priority, resolution_type, resolution_summary, resolved_at
    op.add_column('security_incidents', sa.Column('assigned_to', sa.String(length=100), nullable=True))
    op.add_column('security_incidents', sa.Column('priority', sa.String(length=20), nullable=False, server_default='medium'))
    op.add_column('security_incidents', sa.Column('resolution_type', sa.String(length=50), nullable=True))
    op.add_column('security_incidents', sa.Column('resolution_summary', sa.Text(), nullable=True))
    op.add_column('security_incidents', sa.Column('resolved_at', sa.DateTime(timezone=True), nullable=True))

    op.create_index(op.f('ix_security_incidents_assigned_to'), 'security_incidents', ['assigned_to'], unique=False)
    op.create_index(op.f('ix_security_incidents_priority'), 'security_incidents', ['priority'], unique=False)

    # 2. Create incident_cases table
    op.create_table(
        'incident_cases',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('incident_id', sa.Integer(), nullable=False),
        sa.Column('case_number', sa.String(length=50), nullable=False),
        sa.Column('opened_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('opened_by', sa.String(length=100), nullable=False, server_default='analyst_001'),
        sa.Column('assigned_to', sa.String(length=100), nullable=True),
        sa.Column('priority', sa.String(length=20), nullable=False, server_default='medium'),
        sa.Column('status', sa.String(length=30), nullable=False, server_default='open'),
        sa.Column('summary', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['incident_id'], ['security_incidents.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('incident_id'),
        sa.UniqueConstraint('case_number')
    )
    op.create_index(op.f('ix_incident_cases_id'), 'incident_cases', ['id'], unique=False)
    op.create_index(op.f('ix_incident_cases_case_number'), 'incident_cases', ['case_number'], unique=True)
    op.create_index(op.f('ix_incident_cases_assigned_to'), 'incident_cases', ['assigned_to'], unique=False)
    op.create_index(op.f('ix_incident_cases_status'), 'incident_cases', ['status'], unique=False)

    # 3. Create incident_notes table
    op.create_table(
        'incident_notes',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('incident_id', sa.Integer(), nullable=False),
        sa.Column('author', sa.String(length=100), nullable=False, server_default='analyst_001'),
        sa.Column('note_type', sa.String(length=30), nullable=False, server_default='analysis'),
        sa.Column('content', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['incident_id'], ['security_incidents.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_incident_notes_id'), 'incident_notes', ['id'], unique=False)
    op.create_index(op.f('ix_incident_notes_incident_id'), 'incident_notes', ['incident_id'], unique=False)

    # 4. Create investigation_actions table
    op.create_table(
        'investigation_actions',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('incident_id', sa.Integer(), nullable=False),
        sa.Column('performed_by', sa.String(length=100), nullable=False, server_default='analyst_001'),
        sa.Column('action_type', sa.String(length=50), nullable=False),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('result', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['incident_id'], ['security_incidents.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_investigation_actions_id'), 'investigation_actions', ['id'], unique=False)
    op.create_index(op.f('ix_investigation_actions_incident_id'), 'investigation_actions', ['incident_id'], unique=False)

    # 5. Create incident_evidence table
    op.create_table(
        'incident_evidence',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('incident_id', sa.Integer(), nullable=False),
        sa.Column('evidence_type', sa.String(length=50), nullable=False),
        sa.Column('reference_id', sa.Integer(), nullable=True),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('importance', sa.String(length=20), nullable=False, server_default='supporting'),
        sa.Column('added_by', sa.String(length=100), nullable=False, server_default='analyst_001'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['incident_id'], ['security_incidents.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_incident_evidence_id'), 'incident_evidence', ['id'], unique=False)
    op.create_index(op.f('ix_incident_evidence_incident_id'), 'incident_evidence', ['incident_id'], unique=False)

    # 6. Create incident_audit_logs table
    op.create_table(
        'incident_audit_logs',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('incident_id', sa.Integer(), nullable=False),
        sa.Column('actor', sa.String(length=100), nullable=False, server_default='analyst_001'),
        sa.Column('action', sa.String(length=50), nullable=False),
        sa.Column('old_value', sa.Text(), nullable=True),
        sa.Column('new_value', sa.Text(), nullable=True),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['incident_id'], ['security_incidents.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_incident_audit_logs_id'), 'incident_audit_logs', ['id'], unique=False)
    op.create_index(op.f('ix_incident_audit_logs_incident_id'), 'incident_audit_logs', ['incident_id'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_incident_audit_logs_incident_id'), table_name='incident_audit_logs')
    op.drop_index(op.f('ix_incident_audit_logs_id'), table_name='incident_audit_logs')
    op.drop_table('incident_audit_logs')

    op.drop_index(op.f('ix_incident_evidence_incident_id'), table_name='incident_evidence')
    op.drop_index(op.f('ix_incident_evidence_id'), table_name='incident_evidence')
    op.drop_table('incident_evidence')

    op.drop_index(op.f('ix_investigation_actions_incident_id'), table_name='investigation_actions')
    op.drop_index(op.f('ix_investigation_actions_id'), table_name='investigation_actions')
    op.drop_table('investigation_actions')

    op.drop_index(op.f('ix_incident_notes_incident_id'), table_name='incident_notes')
    op.drop_index(op.f('ix_incident_notes_id'), table_name='incident_notes')
    op.drop_table('incident_notes')

    op.drop_index(op.f('ix_incident_cases_status'), table_name='incident_cases')
    op.drop_index(op.f('ix_incident_cases_assigned_to'), table_name='incident_cases')
    op.drop_index(op.f('ix_incident_cases_case_number'), table_name='incident_cases')
    op.drop_index(op.f('ix_incident_cases_id'), table_name='incident_cases')
    op.drop_table('incident_cases')

    op.drop_index(op.f('ix_security_incidents_priority'), table_name='security_incidents')
    op.drop_index(op.f('ix_security_incidents_assigned_to'), table_name='security_incidents')
    op.drop_column('security_incidents', 'resolved_at')
    op.drop_column('security_incidents', 'resolution_summary')
    op.drop_column('security_incidents', 'resolution_type')
    op.drop_column('security_incidents', 'priority')
    op.drop_column('security_incidents', 'assigned_to')
