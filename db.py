"""Database helpers using plain sqlite3 (no ORM)."""
import os
import sqlite3

import click
from flask import current_app, g

SCHEMA_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "schema.sql")


def connect(path):
    """Open a connection to the database file at path."""
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row  # rows can be read by column name: row["username"]
    # SECURITY: SQLite ignores foreign keys unless this is on for each connection (STRIDE: T)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def get_db():
    """Return this request's connection, opening it the first time it is needed."""
    if "db" not in g:
        g.db = connect(current_app.config["DATABASE"])
    return g.db


def close_db(exc=None):
    """Close this request's connection, if one was opened."""
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db(path):
    """Create empty tables from schema.sql (deletes any existing data)."""
    with open(SCHEMA_PATH, encoding="utf-8") as f:
        schema = f.read()
    conn = connect(path)
    # executescript runs a fixed file from the project, never user input
    conn.executescript(schema)
    conn.commit()
    conn.close()


@click.command("init-db")
def init_db_command():
    """flask init-db: create empty tables."""
    init_db(current_app.config["DATABASE"])
    click.echo("Database created.")


def init_app(app):
    """Connect these helpers to the Flask app (called from create_app in Phase 1)."""
    app.teardown_appcontext(close_db)
    app.cli.add_command(init_db_command)
