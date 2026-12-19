"""Shared test setup: every test gets a fresh app with its own temporary database.

Seeded data (from seed.py):
  users:    alice=1, bob=2, carol=3
  group 1:  "Web Project", owner alice, members bob and carol, sections 1 (General) and 2 (Frontend)
  group 2:  "Report Team", owner bob, member carol, section 3 (General)
  one encrypted DM from alice to bob
"""
import os
import re
import sys

import pytest
from cryptography.fernet import Fernet

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app  # noqa: E402
from seed import seed  # noqa: E402

PASSWORDS = {"alice": "Alice-Pass-123", "bob": "Bob-Pass-123", "carol": "Carol-Pass-123"}


@pytest.fixture
def make_app(tmp_path):
    """Return a function that builds a seeded app; switches can be passed in, e.g. RBAC_ENABLED=False."""
    def _make(**overrides):
        config = {
            "TESTING": True,
            "SECRET_KEY": "test-secret-key",
            "FERNET_KEY": Fernet.generate_key(),
            "DATABASE": str(tmp_path / "test.db"),
            # two folders deep, so the path traversal test can show a file landing outside uploads/
            "UPLOAD_FOLDER": str(tmp_path / "server" / "uploads"),
            "LOG_FILE": str(tmp_path / "app.log"),
        }
        config.update(overrides)
        app = create_app(config)
        seed(config["DATABASE"], config["FERNET_KEY"])
        return app
    return _make


@pytest.fixture
def app(make_app):
    """An app with every security switch ON (the default)."""
    return make_app()


@pytest.fixture
def client(app):
    return app.test_client()


def csrf_token(client, url="/login"):
    """Read the hidden CSRF token from a page, as a real browser form would send it."""
    html = client.get(url).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def login(client, username, password=None):
    return client.post("/login", data={
        "username": username,
        "password": password if password is not None else PASSWORDS[username],
        "csrf_token": csrf_token(client),
    })


def query(app, sql, params=()):
    """Read the test database directly, to check what really changed."""
    import sqlite3
    conn = sqlite3.connect(app.config["DATABASE"])
    rows = conn.execute(sql, params).fetchall()
    conn.close()
    return rows
