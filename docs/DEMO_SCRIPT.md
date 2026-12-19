# Demo script: switch OFF, attack works, switch ON, blocked

Use this for the live demo and to take screenshots. Save the screenshots in `docs/evidence/` with names like `A1_rbac_off_removed.png`.

## Before you start

```bash
source venv/bin/activate
python seed.py                 # fresh data; note the invite codes it prints
flask --app app run            # http://127.0.0.1:5000
```

Accounts: `alice / Alice-Pass-123` (owner of "Web Project"), `bob / Bob-Pass-123`, `carol / Carol-Pass-123`.

**To flip a switch:** stop the app (Ctrl+C), edit the line in `config.py`, then start it again. Run `python seed.py` again between demos to reset the data.

| Concept | Line in `config.py` |
|---|---|
| A, RBAC | `RBAC_ENABLED = True` |
| B, CSRF | `WTF_CSRF_ENABLED = True` |
| C, Upload | `SAFE_UPLOAD_ENABLED = True` |
| D, Rate limit | `RATELIMIT_ENABLED = True` |

When a switch is `False`, the terminal shows `!!! WARNING: ... is OFF ...` at startup. Take a screenshot of that too.

Use a private or incognito window to be logged in as two people at once.

---

## Concept A: RBAC

**Switch OFF** (`RBAC_ENABLED = False`)
1. Log in as **bob**, who is a *member* of "Web Project".
2. Open "Web Project". bob now sees the invite code, the **Add section** form and a **Remove** button next to carol.
3. Click **Remove** next to carol. She disappears from the list. 📸 `A1_rbac_off_member_removed.png`
4. Add a section called `Hijacked`. It appears. 📸 `A2_rbac_off_section_added.png`

**Switch ON** (`RBAC_ENABLED = True`)
5. Run `python seed.py` to reset. Turn the switch **OFF** again, log in as bob and open "Web Project", so the Remove buttons are on screen. **Leave this tab open.**
6. Stop the app, set `RBAC_ENABLED = True` and start it again.
7. In the open tab, click **Remove** next to carol. You get **Error 403**. 📸 `A3_rbac_on_403.png`
   This shows that the server checks the role, not just that the page hides the button.
8. Reload "Web Project" as bob. The buttons have gone and carol is still a member. Log in as alice in another window. As the owner she can still remove members.

## Concept B: CSRF

You need a second terminal to serve the attacker page:
```bash
python -m http.server 8000 --directory demo
```

**Switch OFF** (`WTF_CSRF_ENABLED = False`)
1. Log in as **alice** (owner) and open "Web Project". bob is listed. 📸 `B1_before.png`
2. In the **same browser** open `http://127.0.0.1:8000/evil.html` ("You won a prize!").
3. The page submits itself and you land back on "Web Project". **bob has been removed**, and alice never clicked anything. 📸 `B2_csrf_off_bob_removed.png`

**Switch ON** (`WTF_CSRF_ENABLED = True`)
4. Run `python seed.py`, restart the app, log in as alice again and check that bob is listed.
5. Open `http://127.0.0.1:8000/evil.html` again. You get **Error 400** ("The request was not valid."). 📸 `B3_csrf_on_400.png`
6. Go back to "Web Project". bob is still there. 📸 `B4_bob_still_member.png`

> Why port 8000 and not double-clicking the file? The cookie is `SameSite=Lax`, so a page from a different *site* (`file://` or another domain) never gets alice's cookie sent. Port 8000 is the same site as port 5000, so this demo shows the **CSRF token** doing the blocking. Opening the file directly is also worth showing: it fails even with the switch OFF, because SameSite is a second layer of defence.

## Concept C: Safe upload

Make a 3 MB test file first:
```bash
python -c "open('big.txt','wb').write(b'a' * 3 * 1024 * 1024)"
```

**Switch OFF** (`SAFE_UPLOAD_ENABLED = False`)
1. Log in as **bob** and open "Web Project", then **General**.
2. Upload `demo/xss.html`. It is listed. 📸 `C1_upload_off_html_accepted.png`
3. Click it. The browser **opens it as a page** and shows the alert "XSS: this uploaded script is running on http://127.0.0.1:5000...". 📸 `C2_upload_off_xss_runs.png`
4. Upload `big.txt` (3 MB). It is accepted. 📸 `C3_upload_off_3mb_accepted.png`
5. Look in `uploads/`: the file is saved as `xss.html`, under the name the user chose.

**Switch ON** (`SAFE_UPLOAD_ENABLED = True`)
6. Run `python seed.py` and restart. Log in as bob and open **General**.
7. Upload `demo/xss.html`: **Error 400**. 📸 `C4_upload_on_html_400.png`
8. Upload `big.txt`: **Error 413** ("The upload is too large"). 📸 `C5_upload_on_413.png`
9. Upload a normal `.txt` or `.pdf`. It works. Clicking it **downloads** the file instead of opening it, and `uploads/` holds it under a random 32-character name. 📸 `C6_upload_on_uuid_name.png`

**Path traversal** (`../../evil.html`): browsers strip folders from file names, so this one is shown by the automated test:
```bash
pytest -v tests/test_concept_upload.py
```
📸 `C7_upload_tests.png`. With the switch OFF the test finds `evil.html` written two folders *above* `uploads/`. With it ON the upload gets 400.

## Concept D: Rate limiting

**Switch OFF** (`RATELIMIT_ENABLED = False`)
1. Log out. Try to log in as `alice` with a wrong password **6 times**. Every attempt says "Invalid username or password." 📸 `D1_ratelimit_off_6th_attempt.png`

**Switch ON** (`RATELIMIT_ENABLED = True`)
2. Restart the app. Try a wrong password 6 times. The 6th attempt shows **Error 429** ("Too many attempts..."). 📸 `D2_ratelimit_on_429.png`
3. Even the *correct* password gets 429 until a minute has passed.

## Logs

After the demos, open `logs/app.log`. 📸 `E1_log.png` You can see `login_failed`, `login_ok`, `upload`, `upload_rejected` and `access_denied` events with `user_id` and `ip`, and no passwords or message text.

## Full test run

```bash
pytest -v
```
📸 `E2_pytest_all_passed.png`
