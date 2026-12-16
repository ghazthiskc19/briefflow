"""Immutable design versions and audited review references for Gate 2."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "0002_gate2"
down_revision = "0001_gate1"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "design_versions",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "request_id",
            UUID(as_uuid=True),
            sa.ForeignKey("requests.id", name="fk_design_versions_request_id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("number", sa.Integer, nullable=False),
        sa.Column(
            "designer_id",
            UUID(as_uuid=True),
            sa.ForeignKey(
                "accounts.id", name="fk_design_versions_designer_id", ondelete="RESTRICT"
            ),
            nullable=False,
        ),
        sa.Column("result_urls", JSONB, nullable=False),
        sa.Column("notes", sa.Text, nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("clock_timestamp()"),
        ),
        sa.UniqueConstraint("request_id", "number", name="uq_design_versions_number"),
        sa.CheckConstraint("number > 0", name=op.f("ck_design_versions_number")),
        sa.CheckConstraint(
            "CASE WHEN public.briefflow_valid_references(result_urls) "
            "THEN jsonb_array_length(result_urls) >= 1 ELSE false END",
            name=op.f("ck_design_versions_result_urls"),
        ),
        sa.CheckConstraint(
            "char_length(notes) BETWEEN 1 AND 2000 AND char_length(btrim(notes)) > 0",
            name=op.f("ck_design_versions_notes"),
        ),
    )
    # The request FK is already the prefix of the unique numbering index.
    op.create_index("ix_design_versions_designer_id", "design_versions", ["designer_id"])
    op.create_foreign_key(
        "fk_request_audit_design_version_id",
        "request_audit",
        "design_versions",
        ["design_version_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_check_constraint(
        op.f("ck_request_audit_design_version"),
        "request_audit",
        "command NOT IN ('deliver','request_revision','approve') OR design_version_id IS NOT NULL",
    )
    op.execute("REVOKE ALL ON design_versions FROM PUBLIC, briefflow_api, briefflow_worker")
    op.execute("GRANT SELECT, INSERT ON design_versions TO briefflow_api")


def downgrade():
    op.drop_constraint(op.f("ck_request_audit_design_version"), "request_audit", type_="check")
    op.drop_constraint("fk_request_audit_design_version_id", "request_audit", type_="foreignkey")
    op.drop_table("design_versions")
