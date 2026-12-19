# ProjectGrouper

A secure-coding coursework app built with Flask, Jinja2, sqlite3 and pytest. Students form groups, split the work into sections, chat, share files and send encrypted direct messages. It runs on localhost only and uses invented data only.

## Setup (macOS / Linux)

```bash
python3.11 -m venv venv   # needs Python 3.10+; the macOS system Python 3.9 lacks hashlib.scrypt
source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env
python -c "import secrets; print(secrets.token_hex(32))"                              # paste as SECRET_KEY
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"  # paste as FERNET_KEY
```

## Create and seed the database

```bash
python seed.py        # deletes and recreates projectgrouper.db with demo data
```

The demo accounts are invented and for local use only:

| Username | Password |
|---|---|
| alice | Alice-Pass-123 |
| bob | Bob-Pass-123 |
| carol | Carol-Pass-123 |

Groups: alice owns "Web Project" (bob and carol are members), and bob owns "Report Team" (carol is a member). `seed.py` prints the invite codes.

## Run the app and the tests

```bash
flask --app app run   # http://127.0.0.1:5000
pytest -v             # 36 tests
```

The security switches are in `config.py` and are all ON by default. `docs/DEMO_SCRIPT.md` shows how to turn each one OFF to demo the attack.

## Project layout

```
app.py          create_app(), all routes, access checks, logging
validation.py   allowlist validation (400 on bad input)
config.py       settings, secrets from .env, security switches
schema.sql      database tables
db.py           sqlite3 connection helpers
seed.py         invented demo data
templates/      Jinja2 HTML
static/         CSS
uploads/        uploaded files, outside static/ and never served directly
logs/           app.log
tests/          pytest tests
docs/           threat model, concept write-ups, demo script, evidence/
demo/           evil.html (CSRF demo) and xss.html (upload demo)
```
