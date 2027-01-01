"""host fleet management

Revision ID: 0002_fleet
Revises: 0001_initial_schema
Create Date: 2027-01-01
"""

from alembic import op
import sqlalchemy as sa


revision = "0002_fleet"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None

ACTIVE_TASK = sa.text("status IN ('queued', 'dispatched')")


def _timestamp(name: str, nullable: bool = True) -> sa.Column:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def upgrade() -> None:
    op.create_table(
        "hosts",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("machine_id", sa.String(length=64), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=False),
        sa.Column("host_group", sa.String(length=100), nullable=False),
        sa.Column("ring", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("credential_hash", sa.String(length=64), nullable=False),
        sa.Column("os_id", sa.String(length=100), nullable=True),
        sa.Column("os_name", sa.String(length=255), nullable=True),
        sa.Column("os_version", sa.String(length=100), nullable=True),
        sa.Column("kernel", sa.String(length=255), nullable=True),
        sa.Column("arch", sa.String(length=100), nullable=True),
        sa.Column("agent_version", sa.String(length=100), nullable=True),
        sa.Column("boot_id", sa.String(length=100), nullable=True),
        _timestamp("last_seen_at"),
        _timestamp("inventory_at"),
        sa.Column("pending_updates", sa.Integer(), nullable=False),
        sa.Column("security_updates", sa.Integer(), nullable=False),
        sa.Column("reboot_required", sa.Boolean(), nullable=False),
        sa.Column("inventory", sa.JSON(), nullable=False),
        _timestamp("offline_alerted_at"),
        _timestamp("inventory_alerted_at"),
        _timestamp("created_at", nullable=False),
        _timestamp("updated_at", nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("machine_id"),
        sa.UniqueConstraint("credential_hash"),
    )
    op.create_index(op.f("ix_hosts_host_group"), "hosts", ["host_group"])
    op.create_index(op.f("ix_hosts_last_seen_at"), "hosts", ["last_seen_at"])

    op.create_table(
        "host_enrollment_tokens",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("label", sa.String(length=100), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("host_group", sa.String(length=100), nullable=False),
        sa.Column("ring", sa.Integer(), nullable=False),
        _timestamp("expires_at", nullable=False),
        _timestamp("used_at"),
        sa.Column("host_id", sa.UUID(), nullable=True),
        sa.Column("created_by", sa.String(length=255), nullable=False),
        _timestamp("created_at", nullable=False),
        sa.ForeignKeyConstraint(["host_id"], ["hosts.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("token_hash"),
    )

    op.create_table(
        "patch_policies",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("host_group", sa.String(length=100), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("scope", sa.String(length=20), nullable=False),
        sa.Column("window_days", sa.JSON(), nullable=False),
        sa.Column("window_start_minute", sa.Integer(), nullable=False),
        sa.Column("window_duration_minutes", sa.Integer(), nullable=False),
        sa.Column("restart_services", sa.Boolean(), nullable=False),
        sa.Column("reboot", sa.String(length=20), nullable=False),
        sa.Column("max_concurrent", sa.Integer(), nullable=False),
        sa.Column("max_failures", sa.Integer(), nullable=False),
        sa.Column("soak_minutes", sa.Integer(), nullable=False),
        _timestamp("override_started_at"),
        _timestamp("override_until"),
        _timestamp("halted_at"),
        sa.Column("halt_reason", sa.Text(), nullable=True),
        _timestamp("resumed_at"),
        _timestamp("created_at", nullable=False),
        _timestamp("updated_at", nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("name"),
        sa.UniqueConstraint("host_group"),
    )

    op.create_table(
        "host_tasks",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("host_id", sa.UUID(), nullable=False),
        sa.Column("policy_id", sa.UUID(), nullable=True),
        sa.Column("task_type", sa.String(length=50), nullable=False),
        sa.Column("parameters", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        _timestamp("expires_at", nullable=False),
        _timestamp("dispatched_at"),
        _timestamp("completed_at"),
        sa.Column("result", sa.JSON(), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("created_by", sa.String(length=255), nullable=False),
        _timestamp("created_at", nullable=False),
        sa.ForeignKeyConstraint(["host_id"], ["hosts.id"]),
        sa.ForeignKeyConstraint(["policy_id"], ["patch_policies.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_host_tasks_host_id"), "host_tasks", ["host_id"])
    op.create_index(op.f("ix_host_tasks_policy_id"), "host_tasks", ["policy_id"])
    op.create_index(op.f("ix_host_tasks_created_at"), "host_tasks", ["created_at"])
    op.create_index(
        "uq_host_tasks_active",
        "host_tasks",
        ["host_id"],
        unique=True,
        postgresql_where=ACTIVE_TASK,
        sqlite_where=ACTIVE_TASK,
    )


def downgrade() -> None:
    op.drop_table("host_tasks")
    op.drop_table("patch_policies")
    op.drop_table("host_enrollment_tokens")
    op.drop_table("hosts")
