"""create_llm_analyses_table

Revision ID: 20260811_007
Revises: 20260811_006
Create Date: 2026-08-11 18:48:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = '20260811_007'
down_revision: Union[str, None] = '20260811_006'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'llm_analyses',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('incident_id', sa.Integer(), nullable=False),
        sa.Column('analysis_type', sa.String(length=50), nullable=False, server_default='security_analysis'),
        sa.Column('model_provider', sa.String(length=50), nullable=False),
        sa.Column('model_name', sa.String(length=100), nullable=False),
        sa.Column('prompt_version', sa.String(length=30), nullable=False, server_default='SOC_ANALYST_V1'),
        sa.Column('status', sa.String(length=20), nullable=False, server_default='pending'),
        sa.Column('summary', sa.Text(), nullable=True),
        sa.Column('incident_assessment', sa.Text(), nullable=True),
        sa.Column('attack_sequence', sa.JSON(), nullable=True),
        sa.Column('key_evidence', sa.JSON(), nullable=True),
        sa.Column('uncertainties', sa.JSON(), nullable=True),
        sa.Column('recommended_investigation', sa.JSON(), nullable=True),
        sa.Column('confidence', sa.Float(), nullable=True),
        sa.Column('raw_response', sa.Text(), nullable=True),
        sa.Column('error_message', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['incident_id'], ['security_incidents.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_llm_analyses_id'), 'llm_analyses', ['id'], unique=False)
    op.create_index(op.f('ix_llm_analyses_incident_id'), 'llm_analyses', ['incident_id'], unique=False)
    op.create_index(op.f('ix_llm_analyses_analysis_type'), 'llm_analyses', ['analysis_type'], unique=False)
    op.create_index(op.f('ix_llm_analyses_status'), 'llm_analyses', ['status'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_llm_analyses_status'), table_name='llm_analyses')
    op.drop_index(op.f('ix_llm_analyses_analysis_type'), table_name='llm_analyses')
    op.drop_index(op.f('ix_llm_analyses_incident_id'), table_name='llm_analyses')
    op.drop_index(op.f('ix_llm_analyses_id'), table_name='llm_analyses')
    op.drop_table('llm_analyses')
