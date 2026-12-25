"""
SECURE registration form — a Flask application following OWASP ASVS 5.0.0.
=========================================================================

The same form as vulnerable_app, but with the ASVS 5.0.0 controls applied:
  V1.2.4 parameterised queries · V1.2.1 autoescape (Jinja2) · V2.2.1 input validation
  V3.5.1 CSRF token · V3.4 security headers · V3.3 secure cookies
  V6.3.8 no enumeration · V2.4.1 rate limiting · V13.4.6 no server version
  V11.4.2 hashing (argon2id, otherwise scrypt N=2^17, r=8, p=1)
  V16.5.1 generic errors (debug off)

Password policy (V6.2):
  6.2.1 length 12–128 characters (ASVS: at least 8) · 6.2.4 top 3,000 common passwords
  6.2.5 no composition rules · 6.2.6 type=password · 6.2.7 paste and password
  managers allowed (autocomplete="new-password") · 6.2.9 at least 64 characters allowed
  6.2.11 documented list of context-specific words (context_words.txt + username, email)
  6.2.12 check against a list of breached passwords (breached_passwords.txt)
"""
import os
import re
import time
import hmac
import secrets
import sqlite3
import tempfile
from collections import defaultdict

from flask import Flask, request, session, render_template, abort
from werkzeug.security import generate_password_hash
from werkzeug.serving import WSGIRequestHandler

# [ASVS V13.4.6] do not reveal the server version in the Server header (the development
# server would otherwise send "Werkzeug/x Python/y"). Use a generic value.
WSGIRequestHandler.server_version = "server"
WSGIRequestHandler.sys_version = ""

APP_DIR = os.path.dirname(os.path.abspath(__file__))


def _resolve_db(preferred):
    env = os.environ.get("ASVS_DB")
    if env:
        return env
    try:
        c = sqlite3.connect(preferred)
        c.execute("CREATE TABLE IF NOT EXISTS _probe(x)")
        c.execute("DROP TABLE _probe")
        c.commit()
        c.close()
        return preferred
    except sqlite3.OperationalError:
        return os.path.join(tempfile.gettempdir(), "asvs_" + os.path.basename(preferred))


DB_PATH = _resolve_db(os.path.join(APP_DIR, "secure.db"))
PORT = 5002

app = Flask(__name__)
# [ASVS V13.3] random secret key (not hard-coded); in production from the environment
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
# [ASVS V3.3] secure attributes of the session cookie
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,     # 3.3.4
    SESSION_COOKIE_SAMESITE="Lax",    # 3.3.2
)
# [ASVS V3.3.1] when running over HTTPS (ASVS_HTTPS=1): the Secure attribute and the __Host- prefix.
# They cannot be set locally over HTTP — the browser would not accept such a cookie.
if os.environ.get("ASVS_HTTPS") == "1":
    app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_NAME="__Host-session",
                      SESSION_COOKIE_PATH="/", SESSION_COOKIE_DOMAIN=None)

# ----------------------- [ASVS V11.4.2] password hashing ------------------
# Stored in a standard format that includes the algorithm and its parameters:
#   argon2id  → $argon2id$v=19$m=65536,t=3,p=4$...   (argon2-cffi library)
#   scrypt    → scrypt:131072:8:1$salt$hash           (Werkzeug, parameters per OWASP)
try:
    from argon2 import PasswordHasher
    _ph = PasswordHasher()
    HASH_ALGO = "argon2id"

    def hash_password(p):
        return _ph.hash(p)
except ImportError:
    HASH_ALGO = "scrypt"

    def hash_password(p):
        # OWASP Password Storage Cheat Sheet: N=2^17, r=8, p=1
        return generate_password_hash(p, method="scrypt:131072:8:1")

# ----------------------- [ASVS V6.2] password policy ----------------------
PW_MIN, PW_MAX = 12, 128          # 6.2.1 (at least 8), 6.2.9 (at least 64 must be accepted)


def _load_list(name):
    path = os.path.join(APP_DIR, name)
    try:
        with open(path, encoding="utf-8") as f:
            return {line.rstrip("\r\n").lower() for line in f
                    if line.strip() and not line.startswith("#")}
    except OSError:
        return set()


# 6.2.4  common_passwords.txt: the 3,000 most common passwords of at least 12 characters
#        (matching this form's policy), from the Pwdb_top-10000000 list.
# 6.2.12 breached_passwords.txt: another ~27,000 passwords of at least 12 characters from
#        the breached-password list Pwdb_top-1000000. Both lists: the SecLists project,
#        MIT License, https://github.com/danielmiessler/SecLists
# 6.2.11 context_words.txt: documented list of this application's context-specific words;
#        the user's username and email are added to them at every registration.
COMMON_PASSWORDS = _load_list("common_passwords.txt")
BREACHED_PASSWORDS = _load_list("breached_passwords.txt")
CONTEXT_WORDS = _load_list("context_words.txt")


def password_problem(password, username, email):
    """Return the reason for rejecting the password, or None. No composition rules (6.2.5)."""
    low = password.lower()
    if len(password) < PW_MIN:
        return "The password must be at least %d characters long." % PW_MIN
    if len(password) > PW_MAX:
        return "The password can be at most %d characters long." % PW_MAX
    if low in COMMON_PASSWORDS:
        return "This password is one of the most commonly used. Choose another one."
    if low in BREACHED_PASSWORDS:
        return "This password has appeared in a known data breach. Choose another one."
    words = set(CONTEXT_WORDS)
    words.update(w for w in (username.lower(), email.lower().split("@")[0]) if len(w) >= 3)
    if any(w in low for w in words):
        return "The password must not contain your username, email or the application name."
    return None


USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# ----------------------- [ASVS V2.4.1] rate limiter -----------------------
RL_WINDOW, RL_MAX = 60, 15
_rl_hits = defaultdict(list)


def rate_limited(ip):
    now = time.time()
    hits = [t for t in _rl_hits[ip] if now - t < RL_WINDOW]
    hits.append(now)
    _rl_hits[ip] = hits
    return len(hits) > RL_MAX


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE, email TEXT UNIQUE, password_hash TEXT)""")
    conn.commit()
    conn.close()


# ----------------------- [ASVS V3.5.1] CSRF -------------------------------
def get_csrf():
    t = session.get("csrf_token")
    if not t:
        t = secrets.token_urlsafe(32)
        session["csrf_token"] = t
    return t


def csrf_ok():
    # The token must be both in the session and in the form. Without this condition a request
    # without a cookie (empty session) and without a token would pass: "" == "".
    expected = session.get("csrf_token") or ""
    sent = request.form.get("csrf_token") or ""
    return bool(expected) and bool(sent) and hmac.compare_digest(sent, expected)


# ----------------------- [ASVS V3.4] security headers ---------------------
@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; object-src 'none'; style-src 'self' 'unsafe-inline'; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    resp.headers.pop("Server", None)
    return resp


# ----------------------- [ASVS V16.5.1] generic errors --------------------
def _page(code, msg):
    return render_template("register.html", csrf_token=get_csrf(),
                           errors=[msg], message="", username="", email=""), code


@app.errorhandler(400)
def e400(_e):
    return _page(400, "Invalid request.")


@app.errorhandler(403)
def e403(_e):
    return _page(403, "The security check failed. Reload the page and try again.")


@app.errorhandler(429)
def e429(_e):
    resp = render_template("register.html", csrf_token=get_csrf(),
                           errors=["Too many attempts. Try again later."],
                           message="", username="", email="")
    return resp, 429


@app.errorhandler(500)
def e500(e):
    app.logger.error("Internal error: %s", e)   # details only in the server log
    return _page(500, "Something went wrong. Try again later.")


# ----------------------- [ASVS V2.2.1] validation -------------------------
def validate(username, email, password):
    errors = []
    if not USERNAME_RE.match(username):
        errors.append("The username must have 3–32 characters (letters, digits, . _ -).")
    if len(email) > 254 or not EMAIL_RE.match(email):
        errors.append("Enter a valid email address.")
    problem = password_problem(password, username, email)
    if problem:
        errors.append(problem)
    return errors


GENERIC_RESULT = "Your registration has been processed. If the details are valid, the account has been created."


@app.route("/", methods=["GET"])
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html", csrf_token=get_csrf(),
                               errors=[], message="", username="", email="")

    # [ASVS V2.4.1] rate limiting
    # IP from the real connection; the X-Forwarded-For header is not trusted (it can be forged).
    # Behind a reverse proxy use e.g. werkzeug ProxyFix with a trusted proxy.
    ip = request.remote_addr or "?"
    if rate_limited(ip):
        abort(429)
    # [ASVS V3.5.1] CSRF
    if not csrf_ok():
        abort(403)

    username = request.form.get("username", "").strip()
    email = request.form.get("email", "").strip()
    password = request.form.get("password", "")

    # [ASVS V2.2.1] validation (username/email are returned on error — Jinja escapes them)
    errors = validate(username, email, password)
    if errors:
        return render_template("register.html", csrf_token=get_csrf(),
                               errors=errors, message="",
                               username=username, email=email), 400

    # [ASVS V1.2.4] parameterised query
    conn = sqlite3.connect(DB_PATH)
    try:
        exists = conn.execute("SELECT 1 FROM users WHERE username = ? OR email = ?",
                              (username, email)).fetchone() is not None
        if exists:
            # [ASVS V6.3.8] anti-enumeration: equally expensive operation + uniform response
            hash_password("dummy-to-equalize-timing")
        else:
            conn.execute("INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                         (username, email, hash_password(password)))   # [V11.4.2]
            conn.commit()
            app.logger.info("New registration: username=%s", username)  # [V16.2] no password
    finally:
        conn.close()

    # the same response for a new and an existing account
    return render_template("register.html", csrf_token=get_csrf(),
                           errors=[], message=GENERIC_RESULT, username="", email="")


if __name__ == "__main__":
    init_db()
    print("SECURE (Flask) form running at http://127.0.0.1:%d  (hashing: %s)" % (PORT, HASH_ALGO))
    print("DB: %s" % DB_PATH)
    # [ASVS V16.5.1] debug OFF
    app.run(host="127.0.0.1", port=PORT, debug=False)
