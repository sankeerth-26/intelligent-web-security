"""Isolate the application's default database before any app module is imported.

Application startup marks interrupted assessments as failed, so a test that
runs the real lifespan must never open a developer's database.
"""

import os
import tempfile
from pathlib import Path

_DATABASE = Path(tempfile.mkdtemp(prefix="sentinel-tests-")) / "default.db"
os.environ["DATABASE_URL"] = f"sqlite:///{_DATABASE.as_posix()}"
os.environ.pop("SIMULATION_MODE", None)
os.environ.pop("LAB_TARGET_ORIGIN", None)
