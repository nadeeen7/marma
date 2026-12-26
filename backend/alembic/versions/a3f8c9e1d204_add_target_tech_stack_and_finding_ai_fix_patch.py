"""add_target_tech_stack_and_finding_ai_fix_patch

Revision ID: a3f8c9e1d204
Revises: 9d4f2a1b8e33
Create Date: 2026-12-24 12:50:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "a3f8c9e1d204"
down_revision: str | None = "9d4f2a1b8e33"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "targets",
        sa.Column("tech_stack", sa.String(length=200), nullable=True),
    )
    op.add_column(
        "findings",
        sa.Column("ai_fix_patch", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("findings", "ai_fix_patch")
    op.drop_column("targets", "tech_stack")
