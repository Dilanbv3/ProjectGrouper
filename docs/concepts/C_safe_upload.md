# Concept C: Safe file upload

## 1. What threat does it stop (STRIDE letter)?

- **T, Tampering:** path traversal (`../../evil.html`) writing files outside the upload folder, possibly over the app's own files
- **E, Elevation of privilege:** an uploaded `.html` or `.svg` with a `<script>` runs on our site when someone opens it (stored XSS). It then acts as that user.
- **D, Denial of service:** huge files filling memory or disk

## 2. How does it work?

*(Draft. Rewrite this in your own words.)*

Several checks work together:
1. **Size limit:** Flask rejects any request over 2 MB with 413, before the file is saved.
2. **Clean filename:** `secure_filename` strips path parts such as `../` and odd characters from the name the browser sent.
3. **Extension allowlist:** only `pdf`, `png`, `jpg`, `txt` and `md` are accepted, so HTML and SVG, which can contain script, are rejected with 400.
4. **Random stored name:** the file is saved on disk under a random UUID, so the user never chooses the path. The original name is kept in the DB for display only.
5. **Stored outside `static/`:** files can't be fetched by URL directly. They are only served through `/files/<fid>`, which checks that you are a member of the group.
6. **Download as attachment:** `as_attachment=True` makes the browser save the file instead of opening it as a page on our site, so even a script that got through would not run.

## 3. Where is it in the code?

- `config.py:38-41`: `MAX_CONTENT_LENGTH = 2 MB` and `ALLOWED_EXTENSIONS`
- `config.py:33-35`: `UPLOAD_FOLDER` is `uploads/`, outside `static/`
- `app.py:132-133`: `allowed_file()`
- `app.py:383-417`: the upload route, with the safe branch at `app.py:392-400` and the insecure demo branch at `app.py:401-404`
- `app.py:419-431`: download: membership check, `send_from_directory`, `as_attachment`
- `app.py:145-147`: with the switch OFF the size limit is removed
- `config.py:46`: `SAFE_UPLOAD_ENABLED` switch

## 4. How was it tested?

**Automated** (`tests/test_concept_upload.py`):
- `test_upload_OFF_attack_works`: with `SAFE_UPLOAD_ENABLED=False`:
  - `../../evil.html` is written **outside** `uploads/`
  - `xss.html` is accepted and served inline as `text/html` with the script in it
  - a 3 MB file is accepted
- `test_upload_ON_attack_blocked`: the same three uploads get 400, 400 and 413. No DB rows are added, the uploads folder stays empty and no file appears outside it.
- `test_upload_ON_allowed_file_works`: a normal `.txt` is stored under a 32-character random name and downloaded with `Content-Disposition: attachment`.

**Manual demo** (`docs/DEMO_SCRIPT.md`, Concept C): upload `demo/xss.html` and a 3 MB file in the browser, with the switch OFF and then ON.

## 5. What can it NOT stop?

- **Malicious content inside an allowed type,** such as a PDF with an exploit for a PDF reader, or a renamed file (`virus.exe` renamed to `notes.pdf`). We check only the extension, not the file's real content (its "magic bytes"), and we don't run antivirus.
- **The disk filling up through many small files.** Each file is under 2 MB, but there is no limit on how many a member can upload.
