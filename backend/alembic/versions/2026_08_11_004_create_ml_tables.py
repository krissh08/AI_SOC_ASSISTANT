"""create_ml_tables

Revision ID: 20260811_004
Revises: 20260811_003
Create Date: 2026-08-11 18:31:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = '20260811_004'
down_revision: Union[str, None] = '20260811_003'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. Create ml_models table
    op.create_table(
        'ml_models',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('model_name', sa.String(length=100), nullable=False, server_default='security_event_anomaly_detector'),
        sa.Column('model_type', sa.String(length=50), nullable=False, server_default='IsolationForest'),
        sa.Column('version', sa.String(length=30), nullable=False),
        sa.Column('status', sa.String(length=20), nullable=False, server_default='active'),
        sa.Column('feature_schema', sa.JSON(), nullable=False),
        sa.Column('training_samples', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('contamination', sa.Float(), nullable=False, server_default='0.05'),
        sa.Column('model_path', sa.String(length=255), nullable=False),
        sa.Column('metrics', sa.JSON(), nullable=True),
        sa.Column('trained_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_ml_models_id'), 'ml_models', ['id'], unique=False)
    op.create_index(op.f('ix_ml_models_version'), 'ml_models', ['version'], unique=False)
    op.create_index(op.f('ix_ml_models_status'), 'ml_models', ['status'], unique=False)

    # 2. Create ml_anomaly_results table
    op.create_table(
        'ml_anomaly_results',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('processed_event_id', sa.Integer(), nullable=False),
        sa.Column('model_id', sa.Integer(), nullable=False),
        sa.Column('anomaly_score', sa.Float(), nullable=False),
        sa.Column('prediction', sa.String(length=20), nullable=False),
        sa.Column('severity', sa.String(length=20), nullable=False),
        sa.Column('explanation', sa.JSON(), nullable=False),
        sa.Column('features_used', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['processed_event_id'], ['processed_security_events.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['model_id'], ['ml_models.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_ml_anomaly_results_id'), 'ml_anomaly_results', ['id'], unique=False)
    op.create_index(op.f('ix_ml_anomaly_results_processed_event_id'), 'ml_anomaly_results', ['processed_event_id'], unique=False)
    op.create_index(op.f('ix_ml_anomaly_results_model_id'), 'ml_anomaly_results', ['model_id'], unique=False)
    op.create_index(op.f('ix_ml_anomaly_results_anomaly_score'), 'ml_anomaly_results', ['anomaly_score'], unique=False)
    op.create_index(op.f('ix_ml_anomaly_results_prediction'), 'ml_anomaly_results', ['prediction'], unique=False)
    op.create_index(op.f('ix_ml_anomaly_results_severity'), 'ml_anomaly_results', ['severity'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_ml_anomaly_results_severity'), table_name='ml_anomaly_results')
    op.drop_index(op.f('ix_ml_anomaly_results_prediction'), table_name='ml_anomaly_results')
    op.drop_index(op.f('ix_ml_anomaly_results_anomaly_score'), table_name='ml_anomaly_results')
    op.drop_index(op.f('ix_ml_anomaly_results_model_id'), table_name='ml_anomaly_results')
    op.drop_index(op.f('ix_ml_anomaly_results_processed_event_id'), table_name='ml_anomaly_results')
    op.drop_index(op.f('ix_ml_anomaly_results_id'), table_name='ml_anomaly_results')
    op.drop_table('ml_anomaly_results')

    op.drop_index(op.f('ix_ml_models_status'), table_name='ml_models')
    op.drop_index(op.f('ix_ml_models_version'), table_name='ml_models')
    op.drop_index(op.f('ix_ml_models_id'), table_name='ml_models')
    op.drop_table('ml_models')
