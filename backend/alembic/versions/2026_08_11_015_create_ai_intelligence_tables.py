"""create_ai_intelligence_tables

Revision ID: 20260811_015
Revises: 20260811_014
Create Date: 2026-08-11 21:00:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = '20260811_015'
down_revision: Union[str, None] = '20260811_014'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'ai_analysis_records',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('analysis_type', sa.String(length=50), nullable=False),
        sa.Column('target_type', sa.String(length=50), nullable=False),
        sa.Column('target_id', sa.Integer(), nullable=False),
        sa.Column('model_provider', sa.String(length=50), nullable=False, server_default='mock'),
        sa.Column('model_name', sa.String(length=100), nullable=False, server_default='mock-llm-v1'),
        sa.Column('model_version', sa.String(length=50), nullable=False, server_default='1.0.0'),
        sa.Column('prompt_version', sa.String(length=50), nullable=False, server_default='1.0.0'),
        sa.Column('result', sa.JSON(), nullable=False),
        sa.Column('confidence', sa.Float(), nullable=False, server_default='0.85'),
        sa.Column('created_by_user_id', sa.Integer(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['created_by_user_id'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_ai_analysis_records_id'), 'ai_analysis_records', ['id'], unique=False)
    op.create_index(op.f('ix_ai_analysis_records_analysis_type'), 'ai_analysis_records', ['analysis_type'], unique=False)
    op.create_index(op.f('ix_ai_analysis_records_target_type'), 'ai_analysis_records', ['target_type'], unique=False)
    op.create_index(op.f('ix_ai_analysis_records_target_id'), 'ai_analysis_records', ['target_id'], unique=False)
    op.create_index(op.f('ix_ai_analysis_records_created_at'), 'ai_analysis_records', ['created_at'], unique=False)

    op.create_table(
        'ai_analysis_feedback',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('analysis_id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('rating', sa.String(length=30), nullable=False),
        sa.Column('comment', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['analysis_id'], ['ai_analysis_records.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_ai_analysis_feedback_id'), 'ai_analysis_feedback', ['id'], unique=False)
    op.create_index(op.f('ix_ai_analysis_feedback_analysis_id'), 'ai_analysis_feedback', ['analysis_id'], unique=False)
    op.create_index(op.f('ix_ai_analysis_feedback_user_id'), 'ai_analysis_feedback', ['user_id'], unique=False)
    op.create_index(op.f('ix_ai_analysis_feedback_rating'), 'ai_analysis_feedback', ['rating'], unique=False)
    op.create_index(op.f('ix_ai_analysis_feedback_created_at'), 'ai_analysis_feedback', ['created_at'], unique=False)


def downgrade() -> None:
    op.drop_table('ai_analysis_feedback')
    op.drop_table('ai_analysis_records')
