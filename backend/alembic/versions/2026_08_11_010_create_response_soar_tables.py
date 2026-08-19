"""create_response_soar_tables

Revision ID: 20260811_010
Revises: 20260811_009
Create Date: 2026-08-11 19:21:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = '20260811_010'
down_revision: Union[str, None] = '20260811_009'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. Create response_actions table
    op.create_table(
        'response_actions',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('name', sa.String(length=100), nullable=False),
        sa.Column('description', sa.String(length=500), nullable=True),
        sa.Column('action_type', sa.String(length=50), nullable=False),
        sa.Column('risk_level', sa.String(length=20), nullable=False, server_default='low'),
        sa.Column('enabled', sa.Boolean(), nullable=False, server_default='1'),
        sa.Column('requires_approval', sa.Boolean(), nullable=False, server_default='1'),
        sa.Column('configuration', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('action_type')
    )
    op.create_index(op.f('ix_response_actions_id'), 'response_actions', ['id'], unique=False)
    op.create_index(op.f('ix_response_actions_action_type'), 'response_actions', ['action_type'], unique=True)
    op.create_index(op.f('ix_response_actions_risk_level'), 'response_actions', ['risk_level'], unique=False)
    op.create_index(op.f('ix_response_actions_enabled'), 'response_actions', ['enabled'], unique=False)

    # 2. Create response_plans table
    op.create_table(
        'response_plans',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('incident_id', sa.Integer(), nullable=False),
        sa.Column('created_by', sa.String(length=100), nullable=False, server_default='analyst_001'),
        sa.Column('source', sa.String(length=30), nullable=False, server_default='llm'),
        sa.Column('status', sa.String(length=30), nullable=False, server_default='pending_approval'),
        sa.Column('reason', sa.Text(), nullable=True),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('approved_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('approved_by', sa.String(length=100), nullable=True),
        sa.Column('executed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('rejected_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['incident_id'], ['security_incidents.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_response_plans_id'), 'response_plans', ['id'], unique=False)
    op.create_index(op.f('ix_response_plans_incident_id'), 'response_plans', ['incident_id'], unique=False)
    op.create_index(op.f('ix_response_plans_source'), 'response_plans', ['source'], unique=False)
    op.create_index(op.f('ix_response_plans_status'), 'response_plans', ['status'], unique=False)

    # 3. Create response_plan_items table
    op.create_table(
        'response_plan_items',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('plan_id', sa.Integer(), nullable=False),
        sa.Column('action_id', sa.Integer(), nullable=False),
        sa.Column('sequence', sa.Integer(), nullable=False, server_default='1'),
        sa.Column('parameters', sa.JSON(), nullable=False),
        sa.Column('reason', sa.Text(), nullable=False),
        sa.Column('risk_level', sa.String(length=20), nullable=False, server_default='low'),
        sa.Column('status', sa.String(length=30), nullable=False, server_default='pending'),
        sa.Column('result', sa.JSON(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['plan_id'], ['response_plans.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['action_id'], ['response_actions.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_response_plan_items_id'), 'response_plan_items', ['id'], unique=False)
    op.create_index(op.f('ix_response_plan_items_plan_id'), 'response_plan_items', ['plan_id'], unique=False)
    op.create_index(op.f('ix_response_plan_items_action_id'), 'response_plan_items', ['action_id'], unique=False)
    op.create_index(op.f('ix_response_plan_items_status'), 'response_plan_items', ['status'], unique=False)

    # 4. Create response_executions table
    op.create_table(
        'response_executions',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('plan_id', sa.Integer(), nullable=False),
        sa.Column('plan_item_id', sa.Integer(), nullable=False),
        sa.Column('executor', sa.String(length=100), nullable=False, server_default='analyst_001'),
        sa.Column('status', sa.String(length=30), nullable=False, server_default='pending'),
        sa.Column('result', sa.JSON(), nullable=True),
        sa.Column('error', sa.Text(), nullable=True),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['plan_id'], ['response_plans.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['plan_item_id'], ['response_plan_items.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_response_executions_id'), 'response_executions', ['id'], unique=False)
    op.create_index(op.f('ix_response_executions_plan_id'), 'response_executions', ['plan_id'], unique=False)
    op.create_index(op.f('ix_response_executions_plan_item_id'), 'response_executions', ['plan_item_id'], unique=False)
    op.create_index(op.f('ix_response_executions_status'), 'response_executions', ['status'], unique=False)

    # 5. Create response_audit_logs table
    op.create_table(
        'response_audit_logs',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('incident_id', sa.Integer(), nullable=False),
        sa.Column('plan_id', sa.Integer(), nullable=True),
        sa.Column('actor', sa.String(length=100), nullable=False),
        sa.Column('action', sa.String(length=100), nullable=False),
        sa.Column('description', sa.Text(), nullable=False),
        sa.Column('old_value', sa.Text(), nullable=True),
        sa.Column('new_value', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['incident_id'], ['security_incidents.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['plan_id'], ['response_plans.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_response_audit_logs_id'), 'response_audit_logs', ['id'], unique=False)
    op.create_index(op.f('ix_response_audit_logs_incident_id'), 'response_audit_logs', ['incident_id'], unique=False)
    op.create_index(op.f('ix_response_audit_logs_plan_id'), 'response_audit_logs', ['plan_id'], unique=False)

    # 6. Create response_watchlist table
    op.create_table(
        'response_watchlist',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('indicator_type', sa.String(length=30), nullable=False),
        sa.Column('indicator_value', sa.String(length=500), nullable=False),
        sa.Column('reason', sa.Text(), nullable=False),
        sa.Column('created_by', sa.String(length=100), nullable=False, server_default='analyst_001'),
        sa.Column('incident_id', sa.Integer(), nullable=True),
        sa.Column('active', sa.Boolean(), nullable=False, server_default='1'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['incident_id'], ['security_incidents.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_response_watchlist_id'), 'response_watchlist', ['id'], unique=False)
    op.create_index(op.f('ix_response_watchlist_indicator_type'), 'response_watchlist', ['indicator_type'], unique=False)
    op.create_index(op.f('ix_response_watchlist_indicator_value'), 'response_watchlist', ['indicator_value'], unique=False)
    op.create_index(op.f('ix_response_watchlist_incident_id'), 'response_watchlist', ['incident_id'], unique=False)
    op.create_index(op.f('ix_response_watchlist_active'), 'response_watchlist', ['active'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_response_watchlist_active'), table_name='response_watchlist')
    op.drop_index(op.f('ix_response_watchlist_incident_id'), table_name='response_watchlist')
    op.drop_index(op.f('ix_response_watchlist_indicator_value'), table_name='response_watchlist')
    op.drop_index(op.f('ix_response_watchlist_indicator_type'), table_name='response_watchlist')
    op.drop_index(op.f('ix_response_watchlist_id'), table_name='response_watchlist')
    op.drop_table('response_watchlist')

    op.drop_index(op.f('ix_response_audit_logs_plan_id'), table_name='response_audit_logs')
    op.drop_index(op.f('ix_response_audit_logs_incident_id'), table_name='response_audit_logs')
    op.drop_index(op.f('ix_response_audit_logs_id'), table_name='response_audit_logs')
    op.drop_table('response_audit_logs')

    op.drop_index(op.f('ix_response_executions_status'), table_name='response_executions')
    op.drop_index(op.f('ix_response_executions_plan_item_id'), table_name='response_executions')
    op.drop_index(op.f('ix_response_executions_plan_id'), table_name='response_executions')
    op.drop_index(op.f('ix_response_executions_id'), table_name='response_executions')
    op.drop_table('response_executions')

    op.drop_index(op.f('ix_response_plan_items_status'), table_name='response_plan_items')
    op.drop_index(op.f('ix_response_plan_items_action_id'), table_name='response_plan_items')
    op.drop_index(op.f('ix_response_plan_items_plan_id'), table_name='response_plan_items')
    op.drop_index(op.f('ix_response_plan_items_id'), table_name='response_plan_items')
    op.drop_table('response_plan_items')

    op.drop_index(op.f('ix_response_plans_status'), table_name='response_plans')
    op.drop_index(op.f('ix_response_plans_source'), table_name='response_plans')
    op.drop_index(op.f('ix_response_plans_incident_id'), table_name='response_plans')
    op.drop_index(op.f('ix_response_plans_id'), table_name='response_plans')
    op.drop_table('response_plans')

    op.drop_index(op.f('ix_response_actions_enabled'), table_name='response_actions')
    op.drop_index(op.f('ix_response_actions_risk_level'), table_name='response_actions')
    op.drop_index(op.f('ix_response_actions_action_type'), table_name='response_actions')
    op.drop_index(op.f('ix_response_actions_id'), table_name='response_actions')
    op.drop_table('response_actions')
