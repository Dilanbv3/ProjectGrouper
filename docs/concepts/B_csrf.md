# Concept B: CSRF protection on every form

## 1. What threat does it stop (STRIDE letter)?

**T, Tampering** and **S, Spoofing.** A malicious web page makes the victim's browser send a POST to our app. The browser adds the victim's session cookie automatically, so the app would carry out the action *as the victim* (for example removing a member or sending a DM) without the victim knowing.

## 2. How does it work?

*(Draft. Rewrite this in your own words.)*

When the server shows a form, it puts a secret random token in a hidden field (`csrf_token`). The token is tied to the user's session and signed with `SECRET_KEY`. When the form is submitted, Flask-WTF checks the token before the view runs. If the token is missing or wrong, the request is rejected with 400 and nothing changes. An attacker's page can make the browser *send* a request, but the browser's same-origin policy stops it from *reading* our pages, so it cannot learn the token to include it. Every state change in the app is a POST (never a GET), so every state change is protected. As a second layer, the session cookie is `SameSite=Lax`, so browsers don't send it with POSTs from *other sites*.

## 3. Where is it in the code?

- `app.py:153-154`: `CSRFProtect(app)` checks every POST, PUT, PATCH and DELETE
- `templates/*.html`: `<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">` in every POST form (login, register, logout, create and join group, new section, remove member, chat, upload, delete file, DM)
- `app.py:187-193`: a failed check (`CSRFError`, a 400) shows the generic error page
- `config.py:25`: `SESSION_COOKIE_SAMESITE = "Lax"` (extra layer)
- `config.py:45`: `WTF_CSRF_ENABLED` switch, read by Flask-WTF
- `demo/evil.html`: the attacker page for the live demo

## 4. How was it tested?

**Automated** (`tests/test_concept_csrf.py`):
- `test_csrf_OFF_attack_works`: with `WTF_CSRF_ENABLED=False`, alice's logged-in session sends a DM and removes bob **without** a token. Both succeed (302), and the DB shows the forged DM and that bob is gone.
- `test_csrf_ON_attack_blocked`: the same requests get 400, and bob is still a member and there is no new DM.

**Manual demo** (`docs/DEMO_SCRIPT.md`, Concept B): log in as alice, then open `http://127.0.0.1:8000/evil.html`, served with `python -m http.server`. With the switch OFF, bob disappears from "Web Project". With it ON, the browser shows "Error 400" and bob is still there.

The page has to be served from `127.0.0.1:8000`, not opened as a file. SameSite treats a `file://` page or another domain as a different *site* and would block the cookie on its own. Port 8000 is the *same site* as port 5000 (only the port differs), so the demo shows that the CSRF token is what stops the attack.

## 5. What can it NOT stop?

- **XSS on our own site.** A script running on our pages can read the token from the form and send it. CSRF protection depends on our site having no XSS, which is why chat is autoescaped and HTML uploads are blocked.
- **State changes done over GET.** Flask-WTF only checks POST-style methods. A route that changes data on GET (for example `/files/5/delete` as a link) would have no protection. We use POST for every change for this reason.
