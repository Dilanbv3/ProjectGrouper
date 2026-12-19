"""App settings. Secrets come from .env; everything else is set here."""
import os
from datetime import timedelta

from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# SECURITY: secrets are loaded from .env (git-ignored), never written in code (STRIDE: I)
load_dotenv(os.path.join(BASE_DIR, ".env"))


class Config:
    # --- Secrets (from .env) ---
    SECRET_KEY = os.environ.get("SECRET_KEY")  # signs the session cookie
    FERNET_KEY = os.environ.get("FERNET_KEY")  # encrypts direct_messages.body_encrypted

    # SECURITY: debug off always; the debugger shows stack traces and can run code (STRIDE: I, E)
    DEBUG = False

    # --- Session cookie ---
    # SECURITY: JavaScript cannot read the cookie, so XSS cannot steal it (STRIDE: S)
    SESSION_COOKIE_HTTPONLY = True
    # SECURITY: cookie not sent on cross-site POSTs, an extra layer against CSRF (STRIDE: T)
    SESSION_COOKIE_SAMESITE = "Lax"
    # SECURITY: False only because localhost runs on plain http. With True the browser
    # would never send the cookie over http and login would break. Set True behind HTTPS.
    SESSION_COOKIE_SECURE = False
    # SECURITY: sessions expire after 30 minutes, limiting a stolen session (STRIDE: S)
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)

    # --- Storage ---
    DATABASE = os.path.join(BASE_DIR, "projectgrouper.db")
    # SECURITY: uploads live outside static/, so they are only served through a checked route (STRIDE: E)
    UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
    LOG_FILE = os.path.join(BASE_DIR, "logs", "app.log")

    # SECURITY: requests over 2 MB are rejected with 413 (STRIDE: D)
    MAX_CONTENT_LENGTH = 2 * 1024 * 1024
    # SECURITY: allowlist of upload types; no .html or .svg that could run script (STRIDE: T, E)
    ALLOWED_EXTENSIONS = {"pdf", "png", "jpg", "txt", "md"}

    # --- New-concept switches (all default ON; tests and demos turn them OFF) ---
    RBAC_ENABLED = True          # Concept A: owner-only actions
    WTF_CSRF_ENABLED = True      # Concept B: read by Flask-WTF itself
    SAFE_UPLOAD_ENABLED = True   # Concept C: upload checks
    RATELIMIT_ENABLED = True     # Concept D: read by Flask-Limiter itself
    RATELIMIT_STORAGE_URI = "memory://"  # counters kept in memory (fine for one local process)


def check_secrets(cfg):
    """Stop the app from starting if a secret is missing.

    cfg is any dict-like config (Flask's app.config, or a plain dict).
    """
    # SECURITY: refuse to start without secrets, instead of running with a weak default key (STRIDE: S, I)
    for name in ("SECRET_KEY", "FERNET_KEY"):
        if not cfg.get(name):
            raise RuntimeError(
                f"{name} is missing. Copy .env.example to .env and fill it in."
            )
