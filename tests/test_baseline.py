"""Tests for the baseline controls (brief section 4)."""
import io

import pytest
from cryptography.fernet import Fernet

from app import create_app
from conftest import csrf_token, login, query


# ---------------------------------------------------------------- login and logout

def test_register_login_logout(client):
    token = csrf_token(client, "/register")
    r = client.post("/register", data={"username": "dave", "password": "Dave-Pass-123", "csrf_token": token})
    assert r.status_code == 302

    r = login(client, "dave", "Dave-Pass-123")
    assert r.status_code == 302 and r.headers["Location"] == "/"
    assert client.get("/").status_code == 200

    r = client.post("/logout", data={"csrf_token": csrf_token(client, "/")})
    assert r.status_code == 302
    # logged out: the dashboard now sends us to the login page
    assert client.get("/").headers["Location"] == "/login"


def test_wrong_password(client):
    r = login(client, "alice", "Wrong-Password-1")
    assert r.status_code == 401
    assert b"Invalid username or password." in r.data
    assert client.get("/").status_code == 302  # still not logged in


def test_sql_injection_in_login_gets_no_access(client):
    r = login(client, "' OR 1=1 --", "anything-at-all")
    assert r.status_code == 400  # rejected by the username allowlist
    assert client.get("/").status_code == 302
    with client.session_transaction() as sess:
        assert "user_id" not in sess


def test_password_is_stored_hashed(app):
    (password_hash,) = query(app, "SELECT password_hash FROM users WHERE username = 'alice'")[0]
    assert "Alice-Pass-123" not in password_hash


# ---------------------------------------------------------------- validation

@pytest.mark.parametrize("bad_name", ["", "x" * 41, "<script>", "Name\n", "drop;table"])
def test_bad_group_name_rejected(client, app, bad_name):
    login(client, "alice")
    before = query(app, 'SELECT COUNT(*) FROM "groups"')[0][0]
    r = client.post("/groups/new", data={"name": bad_name, "csrf_token": csrf_token(client, "/")})
    assert r.status_code == 400
    assert query(app, 'SELECT COUNT(*) FROM "groups"')[0][0] == before


def test_message_too_long_rejected(client):
    login(client, "alice")
    r = client.post("/sections/1", data={"body": "a" * 1001, "csrf_token": csrf_token(client, "/")})
    assert r.status_code == 400


def test_chat_message_is_escaped(client):
    login(client, "alice")
    client.post("/sections/1", data={"body": "<script>alert(1)</script>",
                                     "csrf_token": csrf_token(client, "/")})
    html = client.get("/sections/1").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


# ---------------------------------------------------------------- users see only their own data (IDOR)

def test_non_member_gets_404_on_other_group_and_section(client):
    login(client, "alice")  # alice is not in group 2 ("Report Team"), whose section is 3
    assert client.get("/groups/2").status_code == 404
    assert client.get("/sections/3").status_code == 404
    # same answer as for a group that does not exist, so nothing is revealed
    assert client.get("/groups/999").status_code == 404


def test_non_member_gets_404_on_other_groups_file(make_app):
    app = make_app()
    bob = app.test_client()
    login(bob, "bob")
    bob.post("/sections/3/files", data={"file": (io.BytesIO(b"secret notes"), "notes.txt"),
                                        "csrf_token": csrf_token(bob, "/")})
    (fid,) = query(app, "SELECT id FROM files")[0]

    alice = app.test_client()
    login(alice, "alice")
    assert alice.get(f"/files/{fid}").status_code == 404
    r = alice.post(f"/files/{fid}/delete", data={"csrf_token": csrf_token(alice, "/")})
    assert r.status_code == 404
    assert query(app, "SELECT COUNT(*) FROM files")[0][0] == 1


def test_removed_member_loses_access(client, app):
    login(client, "alice")
    client.post("/groups/1/members/2/remove", data={"csrf_token": csrf_token(client, "/")})
    bob = app.test_client()
    login(bob, "bob")
    assert bob.get("/groups/1").status_code == 404


def test_dm_only_with_someone_you_share_a_group_with(client):
    token = csrf_token(client, "/register")
    client.post("/register", data={"username": "dave", "password": "Dave-Pass-123", "csrf_token": token})
    login(client, "dave", "Dave-Pass-123")
    assert client.get("/dm/1").status_code == 404  # dave shares no group with alice


# ---------------------------------------------------------------- encrypted field

def test_dm_is_stored_encrypted(client, app):
    login(client, "alice")
    secret = "Meet at the library at 3pm"
    client.post("/dm/2", data={"body": secret, "csrf_token": csrf_token(client, "/")})

    (raw,) = query(app, "SELECT body_encrypted FROM direct_messages ORDER BY id DESC LIMIT 1")[0]
    assert secret.encode() not in raw  # the database only holds ciphertext
    assert Fernet(app.config["FERNET_KEY"]).decrypt(raw).decode() == secret

    bob = app.test_client()
    login(bob, "bob")
    assert secret in bob.get("/dm/1").get_data(as_text=True)  # the recipient can read it


def test_dm_body_is_not_logged(client, app):
    login(client, "alice")
    client.post("/dm/2", data={"body": "my-private-text", "csrf_token": csrf_token(client, "/")})
    log_text = open(app.config["LOG_FILE"]).read()
    assert "dm_sent" in log_text
    assert "my-private-text" not in log_text


# ---------------------------------------------------------------- error page and debug

def test_debug_is_off(app):
    assert app.debug is False


def test_404_page_is_generic(client):
    r = client.get("/no-such-page")
    assert r.status_code == 404
    assert b"Page not found." in r.data


def test_500_page_shows_no_stack_trace(make_app, tmp_path):
    # Point the app at a database that cannot be opened, so the login query crashes
    app = make_app(PROPAGATE_EXCEPTIONS=False)
    app.config["DATABASE"] = str(tmp_path / "missing-folder" / "x.db")
    client = app.test_client()
    r = login(client, "alice")
    assert r.status_code == 500
    assert b"Something went wrong on our side." in r.data
    assert b"Traceback" not in r.data
    assert b"sqlite3" not in r.data


# ---------------------------------------------------------------- secrets, session, logging

def test_app_refuses_to_start_without_secrets(tmp_path):
    with pytest.raises(RuntimeError):
        create_app({"SECRET_KEY": "x", "FERNET_KEY": "", "LOG_FILE": str(tmp_path / "a.log"),
                    "UPLOAD_FOLDER": str(tmp_path / "u")})


def test_session_cookie_flags(client):
    r = login(client, "alice")
    cookie = r.headers["Set-Cookie"]
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie
    assert "Expires=" in cookie  # permanent session with a 30 minute lifetime


def test_session_is_cleared_on_login(client):
    with client.session_transaction() as sess:
        sess["planted_by_attacker"] = "yes"
    login(client, "alice")
    with client.session_transaction() as sess:
        assert "planted_by_attacker" not in sess
        assert sess["user_id"] == 1


def test_login_events_logged_without_password(client, app):
    login(client, "alice", "Wrong-Password-1")
    login(client, "alice")
    log_text = open(app.config["LOG_FILE"]).read()
    assert "login_failed" in log_text and "login_ok" in log_text
    assert "ip=127.0.0.1" in log_text
    assert "Wrong-Password-1" not in log_text and "Alice-Pass-123" not in log_text


def test_log_injection_is_stripped(client, app):
    login(client, "bob\nINFO login_ok user_id=1", "whatever-123")
    lines = open(app.config["LOG_FILE"]).read().splitlines()
    # the fake event did not start its own line
    assert not any(line.startswith("INFO login_ok") for line in lines)
