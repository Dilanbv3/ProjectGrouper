# Study notes: likely examiner questions, phase by phase

Short model answers. Practise saying them in your own words, with the code open.

## Phase 0: Setup

1. **Why are the secrets in `.env` and not in `config.py`?**
   So they never end up in git. `.env` is in `.gitignore`, and only `.env.example` (with empty values) is committed. `check_secrets` (`config.py:51`) stops the app from starting if a secret is missing, so it never runs with a weak default.
2. **Why is `SESSION_COOKIE_SECURE` False?**
   `Secure` cookies are only sent over HTTPS. Localhost runs on plain http, so with True the browser would never send the cookie back and login would break. In a real deployment behind HTTPS it should be True.
3. **Why `PRAGMA foreign_keys = ON` in `db.py`?**
   SQLite ignores foreign keys unless this is turned on for every connection. Without it, rows could point to users or groups that don't exist, and `ON DELETE CASCADE` would not run.
4. **Why `secrets` and not `random` for invite codes?**
   `random` is predictable if you see enough output. `secrets` uses the operating system's secure random generator.

## Phase 1: Core app

1. **How do you stop SQL injection?**
   Every query uses `?` placeholders (for example `app.py:233-236`). The database receives the SQL and the data separately, so input like `' OR 1=1 --` is treated as a username, never as SQL. There is also allowlist validation before the query. Test: `test_sql_injection_in_login_gets_no_access`.
2. **Why does a non-member get 404 and not 403?**
   403 would tell an attacker "this group exists, you just can't see it". 404 gives the same answer as a group that doesn't exist, so nothing leaks (`app.py:62-72`).
3. **Why `fullmatch` and not `re.match(... $)`?**
   `$` also matches just before a trailing newline, so `"alice\n"` would pass. `fullmatch` requires the whole string to match (`validation.py:15-20`).
4. **What is session fixation and how do you stop it?**
   An attacker plants a session ID on the victim before login, then uses it after the victim logs in. `session.clear()` on login (`app.py:243`) throws the old session away. Test: `test_session_is_cleared_on_login`.
5. **What does Fernet give you, and where is the key?**
   Authenticated encryption (AES plus HMAC), so the ciphertext can't be read *or changed* without the key. The key is in `.env`, separate from the DB, so a stolen DB file shows only ciphertext. Test: `test_dm_is_stored_encrypted`.

## Phase 2: RBAC

1. **The Remove button is hidden from members. Isn't that enough?**
   No. Anyone can send a POST directly (curl, devtools, an old page). The real check is `require_owner` on the server (`app.py:82-89`). The demo proves it with an old page and a 403.
2. **Where does the role come from?**
   The `memberships.role` column, read from the database on every request. It never comes from the browser.
3. **What can't RBAC stop?**
   A malicious or compromised owner, and a new route where someone forgets `require_owner`.

## Phase 3: CSRF

1. **Why can't the attacker just copy the token?**
   The same-origin policy stops their page from reading our HTML, and the token is tied to the victim's session.
2. **If SameSite=Lax exists, why do we still need tokens?**
   SameSite works per *site*, not per origin: another port or subdomain counts as the same site. Older browsers may not support it, and `Lax` still allows top-level GET navigations. Tokens are the main defence and SameSite is a second layer. `demo/evil.html` on port 8000 shows this.
3. **What does CSRF protection not cover?**
   XSS on our site (a script can read the token), and any state change done over GET.

## Phase 4: Safe upload

1. **Which checks run on an upload, in order?**
   Size (413, before the view runs), `secure_filename`, extension allowlist (400), random UUID stored name, saved outside `static/`, and downloaded only after a membership check with `as_attachment=True`.
2. **Why is `.svg` not allowed?**
   SVG is XML that can contain `<script>`, so opened in the browser it is stored XSS.
3. **Why a random stored name if `secure_filename` already cleans it?**
   Defence in depth: the user never controls the path, two users can't overwrite each other's `notes.txt`, and names can't be guessed.
4. **What can it not stop?**
   A malicious file of an allowed type (we don't check magic bytes and don't run antivirus), and the disk filling up with many small files.

## Phase 5: Rate limiting

1. **What is the limit keyed on, and what is the weakness?**
   The client's IP address (`get_remote_address`). Attackers with many IPs get around it, and users behind one shared IP can lock each other out.
2. **Why 429 and not 401?**
   429 means "too many requests". The password isn't even checked, so the attacker learns nothing from those attempts.
3. **Why `memory://`?**
   It's simple and fine for one local process. It resets on restart and isn't shared between several servers, which would need Redis or similar.

## Phase 6: Threat model

1. **What is a trust boundary?**
   A place where data passes from less-trusted to more-trusted code. Here that is the browser to Flask, and Flask to the filesystem and DB. Input must be checked on the receiving side.
2. **How did you score risk?**
   Likelihood × impact, each from 1 to 3. For example, IDOR is 3 × 3 = 9: it's easy (change a number in the URL) and exposes private data.
3. **Give an example of each decision.**
   Mitigate: SQL injection, with placeholders. Remove: the user-search page was dropped to stop username harvesting. Transfer: TLS and antivirus are handed to the hosting provider. Accept: no HTTPS on localhost, and chat spam.

## Phase 8: Final check

1. **How do you know there is no SQL built from strings?**
   A grep for `execute(f"`, `+` and `%` inside `execute` calls, and for f-strings containing SQL keywords, finds nothing.
2. **How do you know debug is off?**
   `DEBUG = False` in `config.py:19`, there is no `debug=True` anywhere, and `test_debug_is_off` checks it. `flask run` prints "Debug mode: off".
