"""add_auth_profile_refresh_token

Revision ID: b4e9d1c2f305
Revises: a3f8c9e1d204
Create Date: 2026-12-24 13:10:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "b4e9d1c2f305"
down_revision: str | None = "a3f8c9e1d204"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "auth_profiles",
        sa.Column("refresh_token_encrypted", sa.Text(), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("auth_profiles", "refresh_token_encrypted")
