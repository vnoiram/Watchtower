"""known exploited vulnerability prioritisation

Revision ID: 0003_kev
Revises: 0002_fleet
Create Date: 2027-01-01
"""

from alembic import op
import sqlalchemy as sa


revision = "0003_kev"
down_revision = "0002_fleet"
branch_labels = None
depends_on = None


def _timestamp(name: str, nullable: bool = True) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def upgrade() -> None:
    op.create_table(
        "kev_entries",
        sa.Column("cve", sa.String(length=32), nullable=False),
        sa.Column("vendor", sa.String(length=255), nullable=False),
        sa.Column("product", sa.String(length=255), nullable=False),
        sa.Column("name", sa.String(length=500), nullable=False),
        sa.Column("date_added", sa.Date(), nullable=False),
        sa.Column("due_date", sa.Date(), nullable=True),
        sa.Column("ransomware", sa.Boolean(), nullable=False),
        _timestamp("updated_at", nullable=False),
        sa.PrimaryKeyConstraint("cve"),
    )
    op.create_table(
        "advisory_fixes",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("cve", sa.String(length=32), nullable=False),
        sa.Column("platform", sa.String(length=64), nullable=False),
        sa.Column("package", sa.String(length=255), nullable=False),
        sa.Column("fixed_version", sa.String(length=255), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("cve", "platform", "package", "fixed_version"),
    )
    op.create_index(op.f("ix_advisory_fixes_cve"), "advisory_fixes", ["cve"])
    op.create_index("ix_advisory_fixes_platform_package", "advisory_fixes", ["platform", "package"])
    op.create_table(
        "intel_fetches",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("source", sa.String(length=50), nullable=False),
        sa.Column("key", sa.String(length=100), nullable=False),
        _timestamp("fetched_at", nullable=False),
        sa.Column("status", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("source", "key"),
    )
    op.create_table(
        "host_exposures",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("host_id", sa.UUID(), nullable=False),
        sa.Column("cve", sa.String(length=32), nullable=False),
        sa.Column("package", sa.String(length=255), nullable=False),
        _timestamp("first_seen_at", nullable=False),
        _timestamp("notified_at"),
        sa.ForeignKeyConstraint(["host_id"], ["hosts.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("host_id", "cve"),
    )
    op.add_column("hosts", sa.Column("kev_count", sa.Integer(), server_default="0", nullable=False))
    op.add_column("hosts", _timestamp("exposures_at"))
    op.add_column(
        "patch_policies",
        sa.Column("kev_action", sa.String(length=20), server_default="notify", nullable=False),
    )
    op.add_column("patch_policies", _timestamp("urgent_started_at"))
    op.add_column("patch_policies", _timestamp("urgent_until"))


def downgrade() -> None:
    op.drop_column("patch_policies", "urgent_until")
    op.drop_column("patch_policies", "urgent_started_at")
    op.drop_column("patch_policies", "kev_action")
    op.drop_column("hosts", "exposures_at")
    op.drop_column("hosts", "kev_count")
    op.drop_table("host_exposures")
    op.drop_table("intel_fetches")
    op.drop_table("advisory_fixes")
    op.drop_table("kev_entries")
