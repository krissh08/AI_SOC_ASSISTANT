"""create_threat_intel_tables

Revision ID: 20260811_009
Revises: 20260811_008
Create Date: 2026-08-11 18:59:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = '20260811_009'
down_revision: Union[str, None] = '20260811_008'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # 1. Create threat_intel_sources table
    op.create_table(
        'threat_intel_sources',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('name', sa.String(length=100), nullable=False),
        sa.Column('provider_type', sa.String(length=50), nullable=False),
        sa.Column('base_url', sa.String(length=500), nullable=True),
        sa.Column('enabled', sa.Boolean(), nullable=False, server_default='1'),
        sa.Column('priority', sa.Integer(), nullable=False, server_default='10'),
        sa.Column('configuration', sa.JSON(), nullable=False),
        sa.Column('last_sync_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('name')
    )
    op.create_index(op.f('ix_threat_intel_sources_id'), 'threat_intel_sources', ['id'], unique=False)
    op.create_index(op.f('ix_threat_intel_sources_name'), 'threat_intel_sources', ['name'], unique=True)
    op.create_index(op.f('ix_threat_intel_sources_provider_type'), 'threat_intel_sources', ['provider_type'], unique=False)
    op.create_index(op.f('ix_threat_intel_sources_enabled'), 'threat_intel_sources', ['enabled'], unique=False)

    # 2. Create threat_indicators table
    op.create_table(
        'threat_indicators',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('indicator_type', sa.String(length=30), nullable=False),
        sa.Column('indicator_value', sa.String(length=500), nullable=False),
        sa.Column('normalized_value', sa.String(length=500), nullable=False),
        sa.Column('first_seen', sa.DateTime(timezone=True), nullable=False),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=False),
        sa.Column('source_count', sa.Integer(), nullable=False, server_default='0'),
        sa.Column('confidence', sa.Float(), nullable=False, server_default='0.0'),
        sa.Column('reputation', sa.String(length=30), nullable=False, server_default='unknown'),
        sa.Column('status', sa.String(length=30), nullable=False, server_default='active'),
        sa.Column('tags', sa.JSON(), nullable=False),
        sa.Column('metadata', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('normalized_value')
    )
    op.create_index(op.f('ix_threat_indicators_id'), 'threat_indicators', ['id'], unique=False)
    op.create_index(op.f('ix_threat_indicators_indicator_type'), 'threat_indicators', ['indicator_type'], unique=False)
    op.create_index(op.f('ix_threat_indicators_normalized_value'), 'threat_indicators', ['normalized_value'], unique=True)
    op.create_index(op.f('ix_threat_indicators_reputation'), 'threat_indicators', ['reputation'], unique=False)
    op.create_index(op.f('ix_threat_indicators_status'), 'threat_indicators', ['status'], unique=False)

    # 3. Create threat_intel_observations table
    op.create_table(
        'threat_intel_observations',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('indicator_id', sa.Integer(), nullable=False),
        sa.Column('source_id', sa.Integer(), nullable=False),
        sa.Column('external_reference', sa.String(length=500), nullable=True),
        sa.Column('source_confidence', sa.Float(), nullable=False, server_default='0.0'),
        sa.Column('source_reputation', sa.String(length=30), nullable=False, server_default='unknown'),
        sa.Column('raw_metadata', sa.JSON(), nullable=False),
        sa.Column('observed_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['indicator_id'], ['threat_indicators.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['source_id'], ['threat_intel_sources.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_threat_intel_observations_id'), 'threat_intel_observations', ['id'], unique=False)
    op.create_index(op.f('ix_threat_intel_observations_indicator_id'), 'threat_intel_observations', ['indicator_id'], unique=False)
    op.create_index(op.f('ix_threat_intel_observations_source_id'), 'threat_intel_observations', ['source_id'], unique=False)
    op.create_index(op.f('ix_threat_intel_observations_source_reputation'), 'threat_intel_observations', ['source_reputation'], unique=False)

    # 4. Create threat_intel_enrichments table
    op.create_table(
        'threat_intel_enrichments',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('incident_id', sa.Integer(), nullable=False),
        sa.Column('processed_event_id', sa.Integer(), nullable=True),
        sa.Column('indicator_id', sa.Integer(), nullable=False),
        sa.Column('observation_id', sa.Integer(), nullable=True),
        sa.Column('relevance', sa.String(length=30), nullable=False, server_default='contextual'),
        sa.Column('matched_field', sa.String(length=100), nullable=False),
        sa.Column('summary', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['incident_id'], ['security_incidents.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['processed_event_id'], ['processed_security_events.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['indicator_id'], ['threat_indicators.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['observation_id'], ['threat_intel_observations.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_threat_intel_enrichments_id'), 'threat_intel_enrichments', ['id'], unique=False)
    op.create_index(op.f('ix_threat_intel_enrichments_incident_id'), 'threat_intel_enrichments', ['incident_id'], unique=False)
    op.create_index(op.f('ix_threat_intel_enrichments_processed_event_id'), 'threat_intel_enrichments', ['processed_event_id'], unique=False)
    op.create_index(op.f('ix_threat_intel_enrichments_indicator_id'), 'threat_intel_enrichments', ['indicator_id'], unique=False)
    op.create_index(op.f('ix_threat_intel_enrichments_relevance'), 'threat_intel_enrichments', ['relevance'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_threat_intel_enrichments_relevance'), table_name='threat_intel_enrichments')
    op.drop_index(op.f('ix_threat_intel_enrichments_indicator_id'), table_name='threat_intel_enrichments')
    op.drop_index(op.f('ix_threat_intel_enrichments_processed_event_id'), table_name='threat_intel_enrichments')
    op.drop_index(op.f('ix_threat_intel_enrichments_incident_id'), table_name='threat_intel_enrichments')
    op.drop_index(op.f('ix_threat_intel_enrichments_id'), table_name='threat_intel_enrichments')
    op.drop_table('threat_intel_enrichments')

    op.drop_index(op.f('ix_threat_intel_observations_source_reputation'), table_name='threat_intel_observations')
    op.drop_index(op.f('ix_threat_intel_observations_source_id'), table_name='threat_intel_observations')
    op.drop_index(op.f('ix_threat_intel_observations_indicator_id'), table_name='threat_intel_observations')
    op.drop_index(op.f('ix_threat_intel_observations_id'), table_name='threat_intel_observations')
    op.drop_table('threat_intel_observations')

    op.drop_index(op.f('ix_threat_indicators_status'), table_name='threat_indicators')
    op.drop_index(op.f('ix_threat_indicators_reputation'), table_name='threat_indicators')
    op.drop_index(op.f('ix_threat_indicators_normalized_value'), table_name='threat_indicators')
    op.drop_index(op.f('ix_threat_indicators_indicator_type'), table_name='threat_indicators')
    op.drop_index(op.f('ix_threat_indicators_id'), table_name='threat_indicators')
    op.drop_table('threat_indicators')

    op.drop_index(op.f('ix_threat_intel_sources_enabled'), table_name='threat_intel_sources')
    op.drop_index(op.f('ix_threat_intel_sources_provider_type'), table_name='threat_intel_sources')
    op.drop_index(op.f('ix_threat_intel_sources_name'), table_name='threat_intel_sources')
    op.drop_index(op.f('ix_threat_intel_sources_id'), table_name='threat_intel_sources')
    op.drop_table('threat_intel_sources')
