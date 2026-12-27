"""Migration 0004 on temporary databases that already hold data."""

from __future__ import annotations

import os
from pathlib import Path
import sqlite3
import subprocess
import sys

import pytest

BACKEND = Path(__file__).resolve().parents[1]


class Database:
    def __init__(self, path: Path) -> None:
        self.path = path

    def alembic(self, *args: str, ok: bool = True) -> str:
        done = subprocess.run(
            [sys.executable, "-m", "alembic", *args],
            cwd=BACKEND,
            env={**os.environ, "DATABASE_URL": f"sqlite:///{self.path.as_posix()}"},
            capture_output=True,
            text=True,
            timeout=60,
        )
        output = done.stdout + done.stderr
        assert (done.returncode == 0) is ok, output
        return output

    def query(self, sql: str, *values):
        connection = sqlite3.connect(self.path)
        try:
            rows = connection.execute(sql, values).fetchall()
            connection.commit()
            return rows
        finally:
            connection.close()


OLD_COLUMNS = "id, target_application_id, status, created_at, outcome, error_code"


@pytest.fixture
def database(tmp_path):
    database = Database(tmp_path / "migration.db")
    database.alembic("upgrade", "0003_vulnerability_findings")
    now = "2025-01-01 00:00:00.000000"
    database.query("INSERT INTO target_applications VALUES (1, 'Old', 'https://a.test/', ?)", now)
    for number, status in enumerate(("pending", "running", "completed", "failed"), 1):
        database.query(
            f"INSERT INTO assessments ({OLD_COLUMNS}) VALUES (?, 1, ?, ?, NULL, NULL)",
            number, status, now,
        )
    database.query(
        "INSERT INTO vulnerability_findings (id, assessment_id, finding_id, rule_id, "
        "target_path, affected_component, status, confidence, title, category, "
        "remediation_reference, created_at) "
        "VALUES (1, 3, 'f', 'r', '/', 'c', 's', 'high', 't', 'c', 'x', ?)",
        now,
    )
    return database


def snapshot(database):
    return (
        database.query(f"SELECT {OLD_COLUMNS} FROM assessments ORDER BY id"),
        database.query("SELECT * FROM vulnerability_findings"),
        database.query("SELECT * FROM target_applications"),
    )


def test_upgrade_and_downgrade_keep_every_record(database):
    before = snapshot(database)
    database.alembic("upgrade", "head")
    assert snapshot(database) == before
    assert database.query(
        "SELECT DISTINCT execution_mode, lab_profile, target_version FROM assessments"
    ) == [("simulated", None, None)]
    assert database.query("PRAGMA foreign_key_check") == []
    assert database.query("PRAGMA integrity_check") == [("ok",)]

    database.alembic("downgrade", "0003_vulnerability_findings")
    assert snapshot(database) == before
    columns = {row[1] for row in database.query("PRAGMA table_info(assessments)")}
    assert not {"execution_mode", "lab_profile", "target_version"} & columns


def test_an_interrupted_migration_can_be_repeated(database):
    before = snapshot(database)
    database.query("ALTER TABLE assessments ADD COLUMN lab_profile VARCHAR(64)")
    database.alembic("upgrade", "head")
    assert "No new upgrade operations detected" in database.alembic("check")
    database.query("ALTER TABLE assessments DROP COLUMN execution_mode")
    database.alembic("downgrade", "0003_vulnerability_findings")
    assert snapshot(database) == before
    database.alembic("upgrade", "head")
    assert snapshot(database) == before


def test_the_database_refuses_unknown_modes(database):
    database.alembic("upgrade", "head")
    with pytest.raises(sqlite3.IntegrityError):
        database.query("UPDATE assessments SET execution_mode = 'live' WHERE id = 1")
    with pytest.raises(sqlite3.IntegrityError):
        database.query("UPDATE assessments SET execution_mode = NULL WHERE id = 1")


def test_a_downgrade_does_not_unlabel_lab_results(database):
    database.alembic("upgrade", "head")
    database.query("UPDATE assessments SET execution_mode = 'local_lab' WHERE id = 3")
    output = database.alembic("downgrade", "0003_vulnerability_findings", ok=False)
    assert "would lose their label" in output
    assert database.query("SELECT execution_mode FROM assessments WHERE id = 3") == [
        ("local_lab",)
    ]


def test_the_models_match_the_migrated_schema(database):
    database.alembic("upgrade", "head")
    assert "No new upgrade operations detected" in database.alembic("check")
