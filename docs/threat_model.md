# ProjectGrouper: threat model

## 1. Data-flow diagram

Dashed boxes are **trust boundaries**. Data that crosses a boundary must be checked on the side that receives it.

```mermaid
flowchart LR
    subgraph B1["Trust boundary 1: Internet / Browser (untrusted)"]
        user(["Student in a browser"])
        attacker(["Attacker page, e.g. demo/evil.html"])
    end

    subgraph B2["Trust boundary 2: Server process (trusted)"]
        app["Flask app (app.py)<br/>validation, CSRF, RBAC,<br/>rate limit, encryption"]
    end

    subgraph B3["Trust boundary 3: Filesystem and database (trusted, local)"]
        db[("SQLite DB<br/>projectgrouper.db")]
        uploads[["uploads/ folder"]]
        env[[".env secrets<br/>SECRET_KEY, FERNET_KEY"]]
        logs[["logs/app.log"]]
    end

    user -- "HTTP requests: forms, files, session cookie" --> app
    app -- "HTML pages, file downloads" --> user
    attacker -. "forged POST (CSRF)" .-> app
    app -- "parameterised SQL" --> db
    app -- "save / read files under random names" --> uploads
    env -- "secrets read once at startup" --> app
    app -- "security events (no passwords or message bodies)" --> logs

    style B1 stroke-dasharray: 6 4
    style B2 stroke-dasharray: 6 4
    style B3 stroke-dasharray: 6 4
```

**Where the boundaries are:**
- **Browser to Flask (boundary 1 to 2):** everything from the browser is untrusted: form fields, file names, file contents, IDs in URLs and the request's origin. Validation, CSRF, login, RBAC and the rate limit all happen here.
- **Flask to filesystem and DB (boundary 2 to 3):** the app is the only thing that talks to the DB and the folders. Parameterised queries, random file names and encrypting DMs protect this side. They also limit the damage if someone copies the DB file.

## 2. STRIDE table

Likelihood (L) and impact (I) run from 1 (low) to 3 (high). Risk = L × I. Rows are sorted by risk, highest first.

| ID | Threat | STRIDE | Asset | L | I | Risk | Decision | Control and code location |
|---|---|---|---|---|---|---|---|---|
| T1 | IDOR: a user changes the number in `/groups/2`, `/sections/3` or `/files/5` to see another group's chat or files | I | Group chat and files | 3 | 3 | 9 | Mitigate | `require_member` on every group, section and file route, returning 404 to non-members (`app.py:62-72`, `get_section` `app.py:92`, `get_file` `app.py:105`) |
| T2 | Privilege escalation: a member removes people, creates sections or deletes others' files | E | Group membership, sections, files | 3 | 3 | 9 | Mitigate | Concept A, RBAC: `require_owner` (`app.py:82-89`) on routes `app.py:327` and `app.py:338`; file delete check `app.py:439`; switch `config.py:44` |
| T3 | CSRF: a malicious page makes a logged-in victim's browser remove a member or send a DM | T, S | Membership, DMs | 2 | 3 | 6 | Mitigate | Concept B: `CSRFProtect` (`app.py:154`), a token in every form (`templates/*.html`), `SameSite=Lax` (`config.py:25`); switch `config.py:45` |
| T4 | Malicious upload: `.html`/`.svg` with a script (stored XSS), `../../` path traversal | T, E | Other users' sessions, server files | 2 | 3 | 6 | Mitigate | Concept C: `secure_filename`, extension allowlist and UUID name (`app.py:393-400`), `as_attachment` download (`app.py:425-430`), `uploads/` outside `static/`; switch `config.py:46` |
| T5 | SQL injection through login or form fields | T, I | Whole database | 2 | 3 | 6 | Mitigate | `?` placeholders in every query (for example `app.py:233-236`) and allowlist validation (`validation.py`) |
| T6 | Brute-force password guessing on `/login` | S | User accounts | 3 | 2 | 6 | Mitigate | Concept D: `5 per minute` per IP (`app.py:222`); switch `config.py:47`; slow salted hashes (`app.py:209`) |
| T7 | Malware inside an allowed file type (for example a PDF exploit) | T | Other members' computers | 2 | 3 | 6 | Transfer | In a real deployment, antivirus scanning of uploads is handed to the hosting provider or a scanning service. We only check extension and size (`app.py:393-400`) |
| T8 | Session cookie or password sniffed on the network in a real deployment | I, S | Sessions, passwords | 2 | 3 | 6 | Transfer | HTTPS/TLS is handed to the reverse proxy or hosting provider; then `SESSION_COOKIE_SECURE=True` (`config.py:26-28`) |
| T9 | Huge uploads fill memory or disk (denial of service) | D | Server availability | 2 | 2 | 4 | Mitigate | `MAX_CONTENT_LENGTH = 2 MB` gives 413 (`config.py:39`) |
| T10 | Username enumeration and harvesting through a "find users" page | I | List of usernames | 2 | 2 | 4 | Remove | Feature dropped from the design: you can only see members of groups you belong to, and you can only DM someone you share a group with (`app.py:457-460`) |
| T11 | Error pages leak stack traces, file paths or SQL | I | Internal details | 2 | 2 | 4 | Mitigate | `DEBUG = False` (`config.py:19`); one generic `error.html` for 400/403/404/413/429/500 (`app.py:187-196`) |
| T12 | Stolen DB file reveals private messages | I | DM contents | 1 | 3 | 3 | Mitigate | DM bodies encrypted with Fernet (`app.py:464-465`); the key is in `.env`, not in the DB (`config.py:9`) |
| T13 | Session fixation or a stolen session used forever | S | User accounts | 1 | 3 | 3 | Mitigate | `session.clear()` on login and logout (`app.py:243`, `app.py:255`); `HttpOnly` cookie (`config.py:23`); 30-minute lifetime (`config.py:30`) |
| T14 | No HTTPS on localhost | I | Traffic on this machine | 1 | 2 | 2 | Accept | Traffic never leaves the computer (127.0.0.1). The cookie is not `Secure`, which the comment at `config.py:26-28` explains |
| T15 | Log injection: fake log lines written through `\r\n` in a username or file name | R | Audit log | 2 | 1 | 2 | Mitigate | `clean()` strips `\r\n` (`app.py:29-32`); passwords and message bodies are never logged |
| T16 | Chat spam or flooding by a legitimate member | D | Chat usability | 2 | 1 | 2 | Accept | Low impact for a student app; the owner can remove the member (`app.py:335`). Messages are capped at 1000 characters (`validation.py:42`) |

## 3. Residual risks (known and accepted)

- **The registration form shows "That username is taken"**, so someone could check whether a username exists one at a time. We accept this, because a sign-up form has to say so. Harvesting all usernames at once was removed (T10).
- **Rate-limit counters live in memory** (`memory://`). They reset when the app restarts and do not work across several server processes. That is fine for one local process.
- **Anyone with the invite code can join a group.** Codes are 8 random characters (36⁸, about 2.8 × 10¹² possibilities), made with `secrets` (`app.py:126-129`). It is up to the owner to share the code only with their team.
