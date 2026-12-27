"""Record how each assessment got its evidence.

Every existing assessment used the simulated transport, because no other existed.

The columns are added in place. Alembic's batch mode would rebuild the table, and
dropping the old one deletes all findings through ON DELETE CASCADE, because the
application keeps SQLite foreign keys on.

SQLite commits each statement on its own here. Columns that already exist (or are
already gone) are skipped, so an interrupted migration can simply be repeated.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0004_execution_mode"
down_revision: Union[str, None] = "0003_vulnerability_findings"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


_COLUMNS = {
    "execution_mode": (
        "VARCHAR(16) DEFAULT 'simulated' NOT NULL "
        "CONSTRAINT ck_assessments_execution_mode "
        "CHECK (execution_mode IN ('simulated', 'local_lab'))"
    ),
    "lab_profile": "VARCHAR(64)",
    "target_version": "VARCHAR(32)",
}


def _existing_columns() -> set[str]:
    return {c["name"] for c in sa.inspect(op.get_bind()).get_columns("assessments")}


def upgrade() -> None:
    existing = _existing_columns()
    for name, definition in _COLUMNS.items():
        if name not in existing:
            op.execute(f"ALTER TABLE assessments ADD COLUMN {name} {definition}")


def downgrade() -> None:
    existing = _existing_columns()
    # Without the mode, lab results would look like simulated ones.
    if "execution_mode" in existing and op.get_bind().exec_driver_sql(
        "SELECT count(*) FROM assessments WHERE execution_mode <> 'simulated'"
    ).scalar():
        raise RuntimeError(
            "The downgrade was stopped: local lab assessments exist and would lose "
            "their label. Nothing was changed."
        )
    for name in reversed(_COLUMNS):
        if name in existing:
            op.execute(f"ALTER TABLE assessments DROP COLUMN {name}")
