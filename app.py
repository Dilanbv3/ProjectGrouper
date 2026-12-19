"""ProjectGrouper: the Flask app. Run: flask --app app run"""
import functools
import logging
import os
import secrets
import string
import sys
import uuid

from cryptography.fernet import Fernet, InvalidToken
from flask import (Flask, abort, current_app, flash, g, redirect, render_template,
                   request, send_from_directory, session, url_for)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

import db
from config import Config, check_secrets
from validation import (check_invite_code, check_message, check_name,
                        check_password, check_username)

log = logging.getLogger("projectgrouper")


# ---------------------------------------------------------------- logging

def clean(value):
    """Make user input safe to put in one log line."""
    # SECURITY: removing \r and \n stops log injection (fake log lines) (STRIDE: R)
    return str(value).replace("\r", " ").replace("\n", " ")[:100]


def log_event(event, **details):
    """Write one event with the user id and IP. Never pass passwords, message bodies or keys."""
    user_id = g.user["id"] if g.get("user") else None
    extra = " ".join(f"{key}={clean(val)}" for key, val in details.items())
    log.info("%s user_id=%s ip=%s %s", event, user_id, request.remote_addr, extra)


def setup_logging(app):
    os.makedirs(os.path.dirname(app.config["LOG_FILE"]), exist_ok=True)
    handler = logging.FileHandler(app.config["LOG_FILE"])
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.handlers.clear()  # stops duplicate lines when the tests create many apps
    log.addHandler(handler)
    log.setLevel(logging.INFO)


# ---------------------------------------------------------------- access checks

def login_required(view):
    @functools.wraps(view)
    def wrapped(**kwargs):
        if g.user is None:
            return redirect(url_for("login"))
        return view(**kwargs)
    return wrapped


def require_member(gid):
    """Return the current user's role in group gid, or stop with 404."""
    row = db.get_db().execute(
        "SELECT role FROM memberships WHERE user_id = ? AND group_id = ?",
        (g.user["id"], gid),
    ).fetchone()
    if row is None:
        log_event("access_denied", reason="not_member", group_id=gid)
        # SECURITY: 404 (not 403) so a non-member cannot even tell the group exists (STRIDE: I, E)
        abort(404)
    return row["role"]


def is_owner(role):
    # SECURITY: Concept A switch. With RBAC OFF every member counts as owner (demo only) (STRIDE: E)
    if not current_app.config["RBAC_ENABLED"]:
        return True
    return role == "owner"


def require_owner(gid):
    """Stop with 404 for non-members and 403 for members who are not the owner."""
    role = require_member(gid)
    if not is_owner(role):
        log_event("access_denied", reason="not_owner", group_id=gid)
        # SECURITY: RBAC - only the owner may do this (STRIDE: E)
        abort(403)
    return role


def get_section(sid):
    """Return the section row (with its group) if the user is a member, else 404."""
    section = db.get_db().execute(
        'SELECT s.id, s.name, s.group_id, gr.name AS group_name '
        'FROM sections s JOIN "groups" gr ON gr.id = s.group_id WHERE s.id = ?',
        (sid,),
    ).fetchone()
    if section is None:
        abort(404)
    require_member(section["group_id"])  # SECURITY: membership checked on every section route (STRIDE: E)
    return section


def get_file(fid):
    """Return the file row if the user is a member of its group, else 404."""
    row = db.get_db().execute(
        "SELECT f.*, s.group_id FROM files f JOIN sections s ON s.id = f.section_id WHERE f.id = ?",
        (fid,),
    ).fetchone()
    if row is None:
        abort(404)
    require_member(row["group_id"])  # SECURITY: stops IDOR, guessing another group's file id (STRIDE: I)
    return row


def shares_group(uid_a, uid_b):
    row = db.get_db().execute(
        "SELECT 1 FROM memberships a JOIN memberships b ON a.group_id = b.group_id "
        "WHERE a.user_id = ? AND b.user_id = ?",
        (uid_a, uid_b),
    ).fetchone()
    return row is not None


def new_invite_code():
    alphabet = string.ascii_uppercase + string.digits
    # SECURITY: secrets (not random) makes invite codes unpredictable (STRIDE: S)
    return "".join(secrets.choice(alphabet) for _ in range(8))


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in current_app.config["ALLOWED_EXTENSIONS"]


# ---------------------------------------------------------------- app factory

def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)
    check_secrets(app.config)  # SECURITY: refuse to start without SECRET_KEY and FERNET_KEY (STRIDE: S, I)

    # SECURITY: Concept C switch. With safe upload OFF there is no size limit either (demo only) (STRIDE: D)
    if not app.config["SAFE_UPLOAD_ENABLED"]:
        app.config["MAX_CONTENT_LENGTH"] = None

    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    setup_logging(app)
    db.init_app(app)

    # SECURITY: Concept B. Every POST must carry a valid CSRF token, or it gets 400 (STRIDE: T, S)
    CSRFProtect(app)
    # SECURITY: Concept D. Counts requests per IP address; the limit is set on /login below (STRIDE: S)
    limiter = Limiter(get_remote_address, app=app)
    app.limiter = limiter  # keep a reference: Flask-Limiter only holds a weak one

    fernet = Fernet(app.config["FERNET_KEY"])

    for switch in ("RBAC_ENABLED", "WTF_CSRF_ENABLED", "SAFE_UPLOAD_ENABLED", "RATELIMIT_ENABLED"):
        if not app.config[switch]:
            print(f"!!! WARNING: {switch} is OFF. This app is deliberately insecure (demo only) !!!",
                  file=sys.stderr)
            log.warning("startup %s=False", switch)

    @app.before_request
    def load_user():
        g.user = None
        user_id = session.get("user_id")
        if user_id is not None:
            g.user = db.get_db().execute(
                "SELECT id, username FROM users WHERE id = ?", (user_id,)
            ).fetchone()

    # ------------------------------------------------------------ errors

    messages = {
        400: "The request was not valid.",
        403: "You are not allowed to do that.",
        404: "Page not found.",
        413: "The upload is too large (2 MB maximum).",
        429: "Too many attempts. Please wait a minute and try again.",
        500: "Something went wrong on our side.",
    }

    def error_page(error):
        code = getattr(error, "code", 500)
        if code not in messages:
            code = 500
        # SECURITY: one generic page, never a stack trace or error details (STRIDE: I)
        return render_template("error.html", code=code, message=messages[code]), code

    for code in messages:
        app.register_error_handler(code, error_page)

    # ------------------------------------------------------------ accounts

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            username = check_username(request.form.get("username"))
            password = check_password(request.form.get("password"))
            conn = db.get_db()
            exists = conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone()
            if exists:
                flash("That username is taken.")
                return render_template("register.html"), 400
            # SECURITY: store a salted hash only, never the password (STRIDE: I)
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, generate_password_hash(password)),
            )
            conn.commit()
            log_event("register", username=username)
            flash("Account created. Please log in.")
            return redirect(url_for("login"))
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    # SECURITY: Concept D. At most 5 login POSTs per minute per IP, then 429 (STRIDE: S)
    @limiter.limit("5 per minute", methods=["POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            try:
                check_username(username)
                check_password(password)
            except Exception:
                log_event("login_rejected", reason="invalid_input", username=username)
                raise
            # SECURITY: ? placeholder, so "' OR 1=1 --" is just a strange username (STRIDE: T)
            user = db.get_db().execute(
                "SELECT id, password_hash FROM users WHERE username = ?", (username,)
            ).fetchone()
            if user is None or not check_password_hash(user["password_hash"], password):
                log_event("login_failed", username=username)
                # Same message either way, so it does not reveal which usernames exist
                flash("Invalid username or password.")
                return render_template("login.html"), 401
            # SECURITY: clear the old session first, which stops session fixation (STRIDE: S)
            session.clear()
            session["user_id"] = user["id"]
            session.permanent = True  # SECURITY: expires after PERMANENT_SESSION_LIFETIME (30 min)
            g.user = user
            log_event("login_ok")
            return redirect(url_for("dashboard"))
        return render_template("login.html")

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        log_event("logout")
        session.clear()  # SECURITY: the session cookie no longer identifies the user (STRIDE: S)
        return redirect(url_for("login"))

    # ------------------------------------------------------------ groups

    @app.route("/")
    @login_required
    def dashboard():
        groups = db.get_db().execute(
            'SELECT gr.id, gr.name, m.role FROM memberships m '
            'JOIN "groups" gr ON gr.id = m.group_id WHERE m.user_id = ? ORDER BY gr.name',
            (g.user["id"],),
        ).fetchall()
        return render_template("dashboard.html", groups=groups)

    @app.route("/groups/new", methods=["POST"])
    @login_required
    def new_group():
        name = check_name(request.form.get("name"))
        conn = db.get_db()
        cur = conn.execute(
            'INSERT INTO "groups" (name, invite_code, owner_id) VALUES (?, ?, ?)',
            (name, new_invite_code(), g.user["id"]),
        )
        gid = cur.lastrowid
        conn.execute(
            "INSERT INTO memberships (user_id, group_id, role) VALUES (?, ?, 'owner')",
            (g.user["id"], gid),
        )
        conn.execute("INSERT INTO sections (group_id, name) VALUES (?, 'General')", (gid,))
        conn.commit()
        log_event("group_created", group_id=gid)
        return redirect(url_for("group", gid=gid))

    @app.route("/groups/join", methods=["POST"])
    @login_required
    def join_group():
        code = check_invite_code(request.form.get("invite_code", "").strip().upper())
        conn = db.get_db()
        group_row = conn.execute('SELECT id FROM "groups" WHERE invite_code = ?', (code,)).fetchone()
        if group_row is None:
            log_event("join_failed")
            flash("That invite code is not valid.")
            return redirect(url_for("dashboard"))
        conn.execute(
            "INSERT OR IGNORE INTO memberships (user_id, group_id, role) VALUES (?, ?, 'member')",
            (g.user["id"], group_row["id"]),
        )
        conn.commit()
        log_event("group_joined", group_id=group_row["id"])
        return redirect(url_for("group", gid=group_row["id"]))

    @app.route("/groups/<int:gid>")
    @login_required
    def group(gid):
        role = require_member(gid)
        conn = db.get_db()
        group_row = conn.execute('SELECT * FROM "groups" WHERE id = ?', (gid,)).fetchone()
        sections = conn.execute(
            "SELECT id, name FROM sections WHERE group_id = ? ORDER BY id", (gid,)
        ).fetchall()
        members = conn.execute(
            "SELECT u.id, u.username, m.role FROM memberships m JOIN users u ON u.id = m.user_id "
            "WHERE m.group_id = ? ORDER BY m.role DESC, u.username",
            (gid,),
        ).fetchall()
        return render_template("group.html", group=group_row, sections=sections,
                               members=members, can_manage=is_owner(role))

    @app.route("/groups/<int:gid>/sections/new", methods=["POST"])
    @login_required
    def new_section(gid):
        require_owner(gid)  # SECURITY: RBAC, owner only (STRIDE: E)
        name = check_name(request.form.get("name"))
        conn = db.get_db()
        conn.execute("INSERT INTO sections (group_id, name) VALUES (?, ?)", (gid, name))
        conn.commit()
        log_event("section_created", group_id=gid)
        return redirect(url_for("group", gid=gid))

    @app.route("/groups/<int:gid>/members/<int:uid>/remove", methods=["POST"])
    @login_required
    def remove_member(gid, uid):
        require_owner(gid)  # SECURITY: RBAC, owner only (STRIDE: E)
        conn = db.get_db()
        target = conn.execute(
            "SELECT role FROM memberships WHERE user_id = ? AND group_id = ?", (uid, gid)
        ).fetchone()
        if target is None:
            abort(404)
        if target["role"] == "owner":
            abort(400)  # the owner cannot be removed, or the group would have no owner
        conn.execute("DELETE FROM memberships WHERE user_id = ? AND group_id = ?", (uid, gid))
        conn.commit()
        log_event("member_removed", group_id=gid, removed_user_id=uid)
        return redirect(url_for("group", gid=gid))

    # ------------------------------------------------------------ sections and chat

    @app.route("/sections/<int:sid>", methods=["GET", "POST"])
    @login_required
    def section(sid):
        sec = get_section(sid)
        conn = db.get_db()
        if request.method == "POST":
            body = check_message(request.form.get("body"))
            conn.execute(
                "INSERT INTO messages (section_id, sender_id, body) VALUES (?, ?, ?)",
                (sid, g.user["id"], body),
            )
            conn.commit()
            return redirect(url_for("section", sid=sid))
        role = require_member(sec["group_id"])
        chat = conn.execute(
            "SELECT m.body, m.created_at, u.username FROM messages m JOIN users u ON u.id = m.sender_id "
            "WHERE m.section_id = ? ORDER BY m.id",
            (sid,),
        ).fetchall()
        files = conn.execute(
            "SELECT f.id, f.original_name, f.size_bytes, f.uploader_id, u.username "
            "FROM files f JOIN users u ON u.id = f.uploader_id WHERE f.section_id = ? ORDER BY f.id",
            (sid,),
        ).fetchall()
        return render_template("section.html", section=sec, chat=chat, files=files,
                               can_manage=is_owner(role))

    # ------------------------------------------------------------ files

    @app.route("/sections/<int:sid>/files", methods=["POST"])
    @login_required
    def upload(sid):
        get_section(sid)  # SECURITY: members only (STRIDE: E)
        file = request.files.get("file")
        if file is None or file.filename == "":
            flash("Choose a file to upload.")
            return redirect(url_for("section", sid=sid))

        if current_app.config["SAFE_UPLOAD_ENABLED"]:
            # SECURITY: secure_filename removes paths such as ../../ (STRIDE: T)
            original_name = secure_filename(file.filename)
            # SECURITY: extension allowlist, so no .html or .svg that could run script (STRIDE: T, E)
            if not allowed_file(original_name):
                log_event("upload_rejected", reason="file_type", filename=file.filename)
                abort(400)
            # SECURITY: stored under a random name, so users never choose the path on disk (STRIDE: T)
            stored_name = uuid.uuid4().hex
        else:
            # INSECURE (Concept C OFF, demo only): the raw filename becomes the path on disk
            original_name = file.filename
            stored_name = file.filename

        path = os.path.join(current_app.config["UPLOAD_FOLDER"], stored_name)
        file.save(path)
        size = os.path.getsize(path)
        conn = db.get_db()
        cur = conn.execute(
            "INSERT INTO files (section_id, uploader_id, original_name, stored_name, size_bytes) "
            "VALUES (?, ?, ?, ?, ?)",
            (sid, g.user["id"], original_name, stored_name, size),
        )
        conn.commit()
        log_event("upload", file_id=cur.lastrowid, section_id=sid, filename=original_name, size=size)
        return redirect(url_for("section", sid=sid))

    @app.route("/files/<int:fid>")
    @login_required
    def download(fid):
        row = get_file(fid)
        log_event("download", file_id=fid)
        # SECURITY: send_from_directory refuses paths outside the upload folder (STRIDE: I)
        return send_from_directory(
            current_app.config["UPLOAD_FOLDER"], row["stored_name"],
            # SECURITY: as_attachment makes the browser download the file, never run it
            # as a page, so an uploaded script cannot run on our site (STRIDE: E)
            as_attachment=current_app.config["SAFE_UPLOAD_ENABLED"],
            download_name=row["original_name"],
        )

    @app.route("/files/<int:fid>/delete", methods=["POST"])
    @login_required
    def delete_file(fid):
        row = get_file(fid)
        role = require_member(row["group_id"])
        # SECURITY: RBAC, the owner may delete any file, a member only their own (STRIDE: E)
        if row["uploader_id"] != g.user["id"] and not is_owner(role):
            log_event("access_denied", reason="not_uploader", file_id=fid)
            abort(403)
        path = os.path.join(current_app.config["UPLOAD_FOLDER"], row["stored_name"])
        if os.path.exists(path):
            os.remove(path)
        conn = db.get_db()
        conn.execute("DELETE FROM files WHERE id = ?", (fid,))
        conn.commit()
        log_event("file_deleted", file_id=fid)
        return redirect(url_for("section", sid=row["section_id"]))

    # ------------------------------------------------------------ direct messages

    @app.route("/dm/<int:uid>", methods=["GET", "POST"])
    @login_required
    def dm(uid):
        me = g.user["id"]
        # SECURITY: you may only message people you share a group with; others get 404 (STRIDE: I)
        if uid == me or not shares_group(me, uid):
            log_event("access_denied", reason="no_shared_group", other_user_id=uid)
            abort(404)
        conn = db.get_db()
        if request.method == "POST":
            body = check_message(request.form.get("body"))
            # SECURITY: encrypted before it is stored, so the DB file alone does not reveal it (STRIDE: I)
            token = fernet.encrypt(body.encode("utf-8"))
            conn.execute(
                "INSERT INTO direct_messages (sender_id, recipient_id, body_encrypted) VALUES (?, ?, ?)",
                (me, uid, token),
            )
            conn.commit()
            log_event("dm_sent", recipient_id=uid)  # SECURITY: the body is never logged (STRIDE: I)
            return redirect(url_for("dm", uid=uid))

        other = conn.execute("SELECT id, username FROM users WHERE id = ?", (uid,)).fetchone()
        # SECURITY: only messages where I am the sender or the recipient are read and decrypted (STRIDE: I)
        rows = conn.execute(
            "SELECT d.sender_id, d.body_encrypted, d.created_at, u.username FROM direct_messages d "
            "JOIN users u ON u.id = d.sender_id "
            "WHERE (d.sender_id = ? AND d.recipient_id = ?) OR (d.sender_id = ? AND d.recipient_id = ?) "
            "ORDER BY d.id",
            (me, uid, uid, me),
        ).fetchall()
        conversation = []
        for row in rows:
            try:
                body = fernet.decrypt(row["body_encrypted"]).decode("utf-8")
            except InvalidToken:
                body = "[this message could not be decrypted]"
            conversation.append({"username": row["username"], "body": body,
                                 "created_at": row["created_at"]})
        return render_template("dm.html", other=other, conversation=conversation)

    return app
