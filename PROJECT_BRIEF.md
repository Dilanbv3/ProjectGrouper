# ProjectGrouper — Brief for Claude Code

> **How to use this file:** put it in the root of an empty project folder and tell Claude Code:
> *"Read PROJECT_BRIEF.md and do Phase 0 only. Stop when it's done."*
> After that, ask for one phase at a time.

---

## 0. Who I am and how you must work (read first)

I'm a student. This is a secure-coding coursework project done in a pair. **I'm marked on understanding, not features.** Any part I can't explain scores 0, even if it works. More complex or fancier work earns **no** extra marks. So:

1. **Keep it simple.** Use plain Python, Flask, Jinja2, `sqlite3` (no ORM) and pytest, the same stack as our labs. Use no JavaScript frameworks, no WebSockets, no AI features, no Docker and no blueprints unless I ask. Use plain HTML with a small amount of CSS.
2. **Work one phase at a time** (section 6). At the end of every phase, **stop** and give me:
   - a summary of what you built, in 5 to 10 lines, with file names and line ranges
   - **3 to 5 questions an examiner could ask me** about that phase, with short model answers
   - the commands to run it and test it
3. **Comment security-relevant lines** with a short `# SECURITY:` comment that says *why* the line is there (for example `# SECURITY: parameterised query stops SQL injection (STRIDE: T)`).
4. **Don't add features** I haven't listed. If something seems missing, ask me.

5. Use **invented data only**. Everything runs on **localhost** only.

---

## 1. The app idea

**ProjectGrouper** lets students form groups to work on projects. Inside a group:
- **Sections** split the project into parts (for example "General", "Frontend", "Report"). Every group gets a "General" section when it is created.
- Each section has a **group chat** (a simple message list; you post a form and the page reloads) and **shared files** (upload and download).
- Members can also send **private direct messages (DMs)** to anyone they share a group with.
- **Roles:** the group's creator is the **owner**, and everyone else is a **member**. Only the owner can create or delete sections, remove members and delete any file. Members can delete only their own files.
- People join a group with an **invite code** that the owner shares.

---

## 2. Data model (`schema.sql`)

```
users(id PK, username UNIQUE, password_hash, created_at)
groups(id PK, name, invite_code UNIQUE, owner_id FK users, created_at)
memberships(user_id FK, group_id FK, role CHECK(role IN ('owner','member')), PRIMARY KEY(user_id, group_id))
sections(id PK, group_id FK, name)
messages(id PK, section_id FK, sender_id FK, body, created_at)        -- group chat (plain text)
direct_messages(id PK, sender_id FK, recipient_id FK, body_encrypted BLOB, created_at)  -- ENCRYPTED FIELD
files(id PK, section_id FK, uploader_id FK, original_name, stored_name UNIQUE, size_bytes, created_at)
```

---

## 3. Routes (well over the required 5)

| # | Method | Route | Who can use it |
|---|---|---|---|
| 1 | GET/POST | `/register` | anyone |
| 2 | GET/POST | `/login` | anyone (**rate limited**) |
| 3 | POST | `/logout` | logged in |
| 4 | GET | `/` (dashboard: my groups) | logged in |
| 5 | POST | `/groups/new` | logged in |
| 6 | POST | `/groups/join` (invite code) | logged in |
| 7 | GET | `/groups/<gid>` (sections and members) | **member of that group** |
| 8 | POST | `/groups/<gid>/sections/new` | **owner** |
| 9 | POST | `/groups/<gid>/members/<uid>/remove` | **owner** |
| 10 | GET/POST | `/sections/<sid>` (chat: view and post) | member |
| 11 | POST | `/sections/<sid>/files` (upload) | member (**safe upload**) |
| 12 | GET | `/files/<fid>` (download) | member |
| 13 | POST | `/files/<fid>/delete` | owner, or the uploader |
| 14 | GET/POST | `/dm/<uid>` | logged in, and you must share a group with `<uid>` |

Every state change uses POST, never GET.

---

## 4. Required baseline controls (from our weeks)

Put each one in the place named and mark it with a `# SECURITY:` comment.

| Control | Implementation |
|---|---|
| **Server-side allowlist validation** | `validation.py`: regex allowlists such as username `^[A-Za-z0-9_]{3,20}$`, group and section name `^[A-Za-z0-9 _-]{1,40}$`, invite code `^[A-Z0-9]{8}$`, message length 1 to 1000 characters, IDs as `int` only. Reject anything else with 400. |
| **Parameterised queries** | Every query uses `?` placeholders. **No** f-strings or `+` in SQL anywhere. |
| **Debug off** | `debug=False` always, read from config, never hard-coded True. |
| **One error page** | A single `error.html` used by `@app.errorhandler` for 400, 403, 404, 413, 429 and 500. It shows a generic message with no stack trace. |
| **Safe logging** | Python `logging` writes to `logs/app.log`. Log events (login ok or failed, upload, access denied) with user id and IP. **Never** log passwords, message bodies, keys or session cookies. Strip `\r\n` from logged user input to stop log injection. |
| **Secrets in `.env`** | `python-dotenv` loads `SECRET_KEY` and `FERNET_KEY`. Commit `.env.example`. Keep `.env` in `.gitignore`. The app refuses to start if a secret is missing. |
| **One encrypted field** | `direct_messages.body_encrypted`, encrypted with `cryptography.fernet.Fernet` using `FERNET_KEY`. It is decrypted only when the sender or the recipient views it. |
| **Hashed passwords** | `werkzeug.security.generate_password_hash` and `check_password_hash` (or whatever the labs used). |
| **Secure session** | `SESSION_COOKIE_HTTPONLY=True`, `SESSION_COOKIE_SAMESITE='Lax'`, `SESSION_COOKIE_SECURE` set by config (False on http localhost, with a comment explaining why), `PERMANENT_SESSION_LIFETIME=30 min`, `session.clear()` on login (stops session fixation) and on logout. |
| **Users see only their own data** | `require_member(gid)` and `require_owner(gid)` helpers check the `memberships` table on **every** group, section or file route. DMs are visible only to the sender and recipient. Non-members get **404** rather than 403, so they can't tell a group exists. |

---

## 5. New concepts (not in our slides): 3 required, plus 1 backup

Each concept has an **ON/OFF switch in `config.py`** so I can demo the attack working and then being blocked. Every switch **defaults to ON**. If a switch is OFF, the app prints a loud warning at startup.

| # | Concept | Switch | STRIDE |
|---|---|---|---|
| A | **Role-based access control** (owner vs member) | `RBAC_ENABLED` | **E** (Elevation of privilege) |
| B | **CSRF protection on every form** (Flask-WTF `CSRFProtect`, `{{ csrf_token() }}` in every POST form) | `WTF_CSRF_ENABLED` (built into Flask-WTF) | **T** (Tampering) and **S** (Spoofing): actions done as the victim |
| C | **Safe file upload**: extension allowlist (`pdf png jpg txt md`), `MAX_CONTENT_LENGTH = 2 MB`, `secure_filename`, files stored under a random UUID name in `uploads/` (outside `static/`), served only through `/files/<fid>` after a membership check with `as_attachment=True` | `SAFE_UPLOAD_ENABLED` | **T**, **E** (stored XSS or script via `.html`/`.svg`, path traversal) and **D** (huge files) |
| D (backup) | **Login rate limiting** (Flask-Limiter, `5 per minute` per IP on POST `/login`, `memory://` storage) | `RATELIMIT_ENABLED` (built into Flask-Limiter) | **S** (brute force or password guessing) |

When a switch is OFF, the defence is skipped. For example, with `SAFE_UPLOAD_ENABLED=False` the raw filename is saved with no type or size check, and with `RBAC_ENABLED=False` the owner checks pass for any member.

### Tests that prove each concept (`tests/test_concept_<name>.py`)
There are two tests per concept, named so the marker can read them:
- `test_<concept>_OFF_attack_works`: creates the app with the switch False, runs the attack and asserts it **succeeds**
- `test_<concept>_ON_attack_blocked`: same attack with the switch True, asserts it is **blocked** (403/404/400/413/429, and nothing changed in the DB)

The attacks:
- **A (RBAC):** a logged-in *member* POSTs to `/groups/<gid>/members/<uid>/remove` and `/groups/<gid>/sections/new`.
- **B (CSRF):** a logged-in user's session POSTs to `/groups/<gid>/members/.../remove` or `/dm/<uid>` **without** a CSRF token, as a forged request from `evil.html` would. Also create `demo/evil.html`: a local page with a hidden auto-submit form for the live demo.
- **C (Upload):** upload `../../evil.html`, upload `xss.html` containing `<script>`, and upload a 3 MB file.
- **D (Rate limit):** 6 wrong logins in a row; the 6th returns 429.

Also include normal tests for the baseline controls: login and logout, wrong password, SQL injection string in login gets no access, a non-member gets 404 on another group's section and file (IDOR), DMs are stored encrypted (read the raw DB column and assert the plaintext is **not** in it), the error page shows no stack trace, and the session cookie flags are set.

Use an app factory `create_app(test_config=None)` and a temporary DB per test (pytest `tmp_path` fixture).

---

## 6. Phases (do ONE at a time, then stop)

**Phase 0: Setup.** Folder structure, `requirements.txt` (flask, python-dotenv, cryptography, flask-wtf, flask-limiter, pytest), `.env.example`, `.gitignore`, `config.py`, `schema.sql`, `db.py`, and `seed.py` with invented users (alice, bob, carol), 2 groups and a few messages. README with run commands.

**Phase 1: Core app with NO new concepts yet.** Register, login, logout, dashboard, create and join group, sections, chat, DMs (encrypted), membership checks, validation, error page, logging. Templates with `base.html`. Baseline tests.

**Phase 2: Concept A (RBAC)** with its switch and two tests.
**Phase 3: Concept B (CSRF)** with its switch, two tests and `demo/evil.html`.
**Phase 4: Concept C (Safe upload)**: file upload, download and delete with its switch and tests.
**Phase 5: Concept D (Rate limiting)** with its switch and tests (backup concept).

**Phase 6: Threat model** (`docs/threat_model.md`):
- **Data-flow diagram** in Mermaid: Browser → Flask app → SQLite DB, Flask → `uploads/` folder, Flask → `.env` secrets, Flask → `logs/`. Draw **trust boundaries** as dashed boxes: Internet/Browser | Server process | Filesystem/DB.
- **STRIDE table** with at least 8 threats. Columns: ID, threat, STRIDE letter, asset, likelihood (1–3), impact (1–3), risk = L×I, decision, control and code location. Use all four decisions at least once:
  - **Mitigate**: for example SQL injection, IDOR, CSRF, brute force, malicious upload, privilege escalation
  - **Remove**: for example "user search page" dropped from the design to stop username enumeration and harvesting
  - **Transfer**: for example HTTPS/TLS and malware scanning of uploads handed to the hosting provider or reverse proxy in a real deployment
  - **Accept**: for example chat spam or flooding by a legitimate member (low impact for a student app), and no HTTPS on localhost
- The table is sorted by risk, highest first.

**Phase 7: Concept write-ups** (`docs/concepts/A_rbac.md` and so on). Each has exactly these 5 headings:
1. What threat does it stop (STRIDE letter)?
2. How does it work? (Write a draft in plain words; **I will rewrite it in my own words.**)
3. Where is it in the code? (file:line)
4. How was it tested? (test names and manual demo steps with the switch OFF, then ON)
5. What can it NOT stop?

Use these honest limits:
- **RBAC:** a malicious or compromised owner account; a new route where someone forgets the check.
- **CSRF:** XSS on our own site (a script can read the token); state changes done over GET.
- **Upload:** malicious content inside an allowed type (a PDF with an exploit, a renamed file without magic-byte checks); disk filling up through many small files.
- **Rate limit:** attacks spread across many IPs; slow guessing under the limit; it can lock out real users behind a shared IP.

**Phase 8: Evidence and final check.** `docs/DEMO_SCRIPT.md` gives step-by-step manual demos (switch OFF → attack works → switch ON → blocked) for each concept, so we can take screenshots into `docs/evidence/`. Then run the full test suite, `grep` for f-strings in SQL, confirm debug is off, and confirm `.env` is not committed. Report the results.

---

## 7. Definition of done
- [ ] At least 5 routes, Flask, Jinja, SQLite and pytest; all tests pass with `pytest -v`
- [ ] Every baseline control in section 4 is present and commented
- [ ] At least 3 new concepts, each with an ON/OFF switch, an OFF test (attack works) and an ON test (blocked)
- [ ] DFD with trust boundaries and a STRIDE table of at least 6 threats with L×I and decisions
- [ ] A 5-question write-up per concept
- [ ] Invented data only, localhost only, no secrets in the repo
