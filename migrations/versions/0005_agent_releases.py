"""agent self-updates

Revision ID: 0005_agent_releases
Revises: 0004_operator_grants
Create Date: 2027-01-02
"""

from alembic import op
import sqlalchemy as sa


revision = "0005_agent_releases"
down_revision = "0004_operator_grants"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "agent_releases",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("version", sa.String(length=20), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("size", sa.Integer(), nullable=False),
        sa.Column("payload", sa.Text(), nullable=False),
        sa.Column("signature", sa.Text(), nullable=False),
        sa.Column("content", sa.LargeBinary(), nullable=False),
        sa.Column("created_by", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("version"),
    )
    for table, column in (("hosts", "self_update"), ("patch_policies", "update_agent")):
        op.add_column(
            table, sa.Column(column, sa.Boolean(), nullable=False, server_default=sa.false())
        )


def downgrade() -> None:
    op.drop_column("patch_policies", "update_agent")
    op.drop_column("hosts", "self_update")
    op.drop_table("agent_releases")
