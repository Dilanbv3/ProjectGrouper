"""Fill the database with invented demo data. Run: python seed.py

WARNING: this deletes all existing data first.
"""
import secrets
import string

from cryptography.fernet import Fernet
from werkzeug.security import generate_password_hash

from config import Config, check_secrets
from db import connect, init_db

# Invented demo accounts only. These passwords are listed in the README on purpose.
USERS = [
    ("alice", "Alice-Pass-123"),
    ("bob", "Bob-Pass-123"),
    ("carol", "Carol-Pass-123"),
]


def new_invite_code():
    """8 random characters from A-Z and 0-9, matching ^[A-Z0-9]{8}$."""
    alphabet = string.ascii_uppercase + string.digits
    # SECURITY: secrets (not random) gives codes that cannot be predicted (STRIDE: S)
    return "".join(secrets.choice(alphabet) for _ in range(8))


def seed(db_path, fernet_key):
    init_db(db_path)
    conn = connect(db_path)

    # --- Users ---
    ids = {}
    for username, password in USERS:
        # SECURITY: store only a salted hash, never the password itself (STRIDE: I)
        cur = conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, generate_password_hash(password)),
        )
        ids[username] = cur.lastrowid

    # --- Groups: (name, owner, other members, extra sections) ---
    groups = [
        ("Web Project", "alice", ["bob", "carol"], ["Frontend"]),
        ("Report Team", "bob", ["carol"], []),
    ]
    sections = {}
    codes = {}
    for name, owner, members, extra_sections in groups:
        code = new_invite_code()
        # SECURITY: ? placeholders keep data separate from SQL, stopping SQL injection (STRIDE: T)
        cur = conn.execute(
            'INSERT INTO "groups" (name, invite_code, owner_id) VALUES (?, ?, ?)',
            (name, code, ids[owner]),
        )
        gid = cur.lastrowid
        codes[name] = code

        conn.execute(
            "INSERT INTO memberships (user_id, group_id, role) VALUES (?, ?, 'owner')",
            (ids[owner], gid),
        )
        for member in members:
            conn.execute(
                "INSERT INTO memberships (user_id, group_id, role) VALUES (?, ?, 'member')",
                (ids[member], gid),
            )

        # Every group gets a "General" section
        for section_name in ["General"] + extra_sections:
            cur = conn.execute(
                "INSERT INTO sections (group_id, name) VALUES (?, ?)",
                (gid, section_name),
            )
            sections[(name, section_name)] = cur.lastrowid

    # --- Group chat messages ---
    chat = [
        (("Web Project", "General"), "alice", "Welcome to the Web Project group!"),
        (("Web Project", "General"), "bob", "Thanks, happy to be here."),
        (("Web Project", "Frontend"), "alice", "I will start on the login page."),
        (("Report Team", "General"), "carol", "Shall we split the report by chapter?"),
    ]
    for section_key, sender, body in chat:
        conn.execute(
            "INSERT INTO messages (section_id, sender_id, body) VALUES (?, ?, ?)",
            (sections[section_key], ids[sender], body),
        )

    # --- One direct message, stored encrypted ---
    fernet = Fernet(fernet_key)
    # SECURITY: DM body is encrypted before it reaches the database (STRIDE: I)
    token = fernet.encrypt("Hi Bob, can you review my pull request?".encode("utf-8"))
    conn.execute(
        "INSERT INTO direct_messages (sender_id, recipient_id, body_encrypted) VALUES (?, ?, ?)",
        (ids["alice"], ids["bob"], token),
    )

    conn.commit()
    conn.close()
    return codes


if __name__ == "__main__":
    cfg = {k: getattr(Config, k) for k in dir(Config) if k.isupper()}
    check_secrets(cfg)
    codes = seed(Config.DATABASE, Config.FERNET_KEY)
    print("Database seeded with users alice, bob, carol.")
    for name, code in codes.items():
        print(f"  Invite code for {name}: {code}")
