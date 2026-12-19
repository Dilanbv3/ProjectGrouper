"""Concept C: safe file upload. Attacks: path traversal, an HTML file with a script, and a 3 MB file."""
import io

from conftest import csrf_token, login, query

XSS = b"<script>alert(document.cookie)</script>"
THREE_MB = b"a" * (3 * 1024 * 1024)


def upload(client, data, filename):
    return client.post("/sections/1/files", data={
        "file": (io.BytesIO(data), filename), "csrf_token": csrf_token(client, "/"),
    })


def logged_in(app):
    client = app.test_client()
    login(client, "bob")
    return client


def file_count(app):
    return query(app, "SELECT COUNT(*) FROM files")[0][0]


def test_upload_OFF_attack_works(make_app, tmp_path):
    app = make_app(SAFE_UPLOAD_ENABLED=False)
    client = logged_in(app)

    # 1. path traversal: the file is written OUTSIDE the uploads folder
    upload(client, b"owned", "../../evil.html")
    assert (tmp_path / "evil.html").exists()

    # 2. stored XSS: the HTML file is accepted and served inline as a web page
    upload(client, XSS, "xss.html")
    (fid,) = query(app, "SELECT id FROM files WHERE original_name = 'xss.html'")[0]
    r = client.get(f"/files/{fid}")
    assert r.mimetype == "text/html"
    assert "attachment" not in r.headers.get("Content-Disposition", "")
    assert XSS in r.data

    # 3. no size limit: a 3 MB file is accepted
    r = upload(client, THREE_MB, "big.txt")
    assert r.status_code == 302
    assert file_count(app) == 3


def test_upload_ON_attack_blocked(make_app, tmp_path):
    app = make_app(SAFE_UPLOAD_ENABLED=True)
    client = logged_in(app)

    r = upload(client, b"owned", "../../evil.html")
    assert r.status_code == 400
    assert not (tmp_path / "evil.html").exists()

    assert upload(client, XSS, "xss.html").status_code == 400
    assert upload(client, THREE_MB, "big.txt").status_code == 413

    assert file_count(app) == 0
    assert list((tmp_path / "server" / "uploads").iterdir()) == []


def test_upload_ON_allowed_file_works(make_app):
    app = make_app(SAFE_UPLOAD_ENABLED=True)
    client = logged_in(app)
    assert upload(client, b"meeting notes", "notes.txt").status_code == 302

    original_name, stored_name = query(app, "SELECT original_name, stored_name FROM files")[0]
    assert original_name == "notes.txt"
    assert stored_name != "notes.txt" and len(stored_name) == 32  # random UUID on disk

    r = client.get("/files/1")
    assert r.data == b"meeting notes"
    assert r.headers["Content-Disposition"].startswith("attachment")


def test_member_cannot_delete_someone_elses_file(make_app):
    app = make_app()
    bob = logged_in(app)
    upload(bob, b"bob's work", "bob.txt")
    carol = app.test_client()
    login(carol, "carol")
    r = carol.post("/files/1/delete", data={"csrf_token": csrf_token(carol, "/")})
    assert r.status_code == 403
    assert file_count(app) == 1
