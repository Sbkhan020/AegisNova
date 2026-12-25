"""Test environment: must be set before app.config is imported.

Uses a throwaway SQLite file and disables rate limiting (one dedicated test
re-enables it). The secret below is a test-only placeholder, never a real key.
"""

import os
import tempfile

os.environ.setdefault("SECRET_KEY", "test-only-secret-key-for-pytest-0123456789abcdef")
os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("RATE_LIMIT_ENABLED", "false")
if "DATABASE_URL" not in os.environ:
    _tmpdir = tempfile.mkdtemp(prefix="aegisnova-tests-")
    os.environ["DATABASE_URL"] = f"sqlite:///{_tmpdir}/test.db"
