"""signed operator grants

Revision ID: 0004_operator_grants
Revises: 0003_kev
Create Date: 2027-01-02
"""

from alembic import op
import sqlalchemy as sa


revision = "0004_operator_grants"
down_revision = "0003_kev"
branch_labels = None
depends_on = None


def _timestamp(name: str, nullable: bool = False) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def upgrade() -> None:
    op.create_table(
        "operator_grants",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("host_group", sa.String(length=100), nullable=False),
        _timestamp("issued_at"),
        _timestamp("expires_at"),
        sa.Column("payload", sa.Text(), nullable=False),
        sa.Column("signature", sa.Text(), nullable=False),
        sa.Column("created_by", sa.String(length=255), nullable=False),
        _timestamp("created_at"),
        _timestamp("expiry_alerted_at", nullable=True),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("host_group", "issued_at"),
    )
    op.add_column("hosts", sa.Column("grant_group", sa.String(length=100), nullable=True))


def downgrade() -> None:
    op.drop_column("hosts", "grant_group")
    op.drop_table("operator_grants")
