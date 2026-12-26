"""add_finding_ai_explanation

Revision ID: 9d4f2a1b8e33
Revises: 7c91e5a2b810
Create Date: 2026-12-24 11:35:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "9d4f2a1b8e33"
down_revision: str | None = "7c91e5a2b810"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "findings",
        sa.Column("ai_explanation", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )
    op.add_column(
        "findings",
        sa.Column("ai_explanation_helpful", sa.Boolean(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("findings", "ai_explanation_helpful")
    op.drop_column("findings", "ai_explanation")
