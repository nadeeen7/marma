"""add_endpoint_protocol

Revision ID: 7c91e5a2b810
Revises: 42e723500b42
Create Date: 2026-12-23 14:35:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "7c91e5a2b810"
down_revision: str | None = "42e723500b42"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "endpoints",
        sa.Column(
            "protocol",
            sa.String(length=32),
            server_default=sa.text("'rest'"),
            nullable=False,
        ),
    )


def downgrade() -> None:
    op.drop_column("endpoints", "protocol")
