"""create_threat_hunting_tables

Revision ID: 20260811_014
Revises: 20260811_013
Create Date: 2026-08-11 20:10:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = '20260811_014'
down_revision: Union[str, None] = '20260811_013'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'saved_hunts',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('name', sa.String(length=150), nullable=False),
        sa.Column('description', sa.String(length=500), nullable=True),
        sa.Column('query_definition', sa.JSON(), nullable=False),
        sa.Column('created_by_user_id', sa.Integer(), nullable=True),
        sa.Column('is_public', sa.Boolean(), nullable=False, server_default='1'),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['created_by_user_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_saved_hunts_created_by_user_id'), 'saved_hunts', ['created_by_user_id'], unique=False)
    op.create_index(op.f('ix_saved_hunts_id'), 'saved_hunts', ['id'], unique=False)
    op.create_index(op.f('ix_saved_hunts_name'), 'saved_hunts', ['name'], unique=False)

    op.create_table(
        'investigation_sessions',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('title', sa.String(length=200), nullable=False),
        sa.Column('description', sa.String(length=1000), nullable=True),
        sa.Column('created_by_user_id', sa.Integer(), nullable=True),
        sa.Column('status', sa.String(length=30), nullable=False, server_default='active'),
        sa.Column('query_definition', sa.JSON(), nullable=False),
        sa.Column('notes', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['created_by_user_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_investigation_sessions_created_by_user_id'), 'investigation_sessions', ['created_by_user_id'], unique=False)
    op.create_index(op.f('ix_investigation_sessions_id'), 'investigation_sessions', ['id'], unique=False)
    op.create_index(op.f('ix_investigation_sessions_status'), 'investigation_sessions', ['status'], unique=False)
    op.create_index(op.f('ix_investigation_sessions_title'), 'investigation_sessions', ['title'], unique=False)

    op.create_table(
        'investigation_evidence',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('investigation_id', sa.Integer(), nullable=False),
        sa.Column('evidence_type', sa.String(length=50), nullable=False),
        sa.Column('reference_id', sa.String(length=100), nullable=False),
        sa.Column('description', sa.String(length=500), nullable=True),
        sa.Column('created_by_user_id', sa.Integer(), nullable=True),
        sa.Column('evidence_metadata', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['created_by_user_id'], ['users.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['investigation_id'], ['investigation_sessions.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_investigation_evidence_evidence_type'), 'investigation_evidence', ['evidence_type'], unique=False)
    op.create_index(op.f('ix_investigation_evidence_id'), 'investigation_evidence', ['id'], unique=False)
    op.create_index(op.f('ix_investigation_evidence_investigation_id'), 'investigation_evidence', ['investigation_id'], unique=False)
    op.create_index(op.f('ix_investigation_evidence_reference_id'), 'investigation_evidence', ['reference_id'], unique=False)


def downgrade() -> None:
    op.drop_table('investigation_evidence')
    op.drop_table('investigation_sessions')
    op.drop_table('saved_hunts')
