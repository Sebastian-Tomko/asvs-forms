"""
ODOLNÝ registračný formulár — Flask aplikácia podľa OWASP ASVS 5.0.0.
=====================================================================

Rovnaký formulár ako vulnerable_app, ale s uplatnenými kontrolami ASVS 5.0.0:
  V1.2.4 parametrizované dotazy · V1.2.1 autoescape (Jinja2) · V2.2.1 validácia vstupov
  V3.5.1 CSRF token · V3.4 bezpečnostné hlavičky · V3.3 bezpečné cookies
  V6.2.1/6.2.4/6.2.6 politika hesiel · V6.3.8 bez enumerácie · V2.4.1 rate limiting
  V11.4.2 hashovanie (argon2id/scrypt) · V13.4.6 bez verzie servera
  V16.5.1 generické chyby (debug vypnutý)
"""
import os
import re
import time
import hmac
import base64
import hashlib
import secrets
import sqlite3
import tempfile
from collections import defaultdict

from flask import Flask, request, session, render_template, abort
from werkzeug.serving import WSGIRequestHandler

# [ASVS V13.4.6] neprezrádzať verziu servera v hlavičke Server (vývojový server ju
# inak posiela ako "Werkzeug/x Python/y"). Nastavíme generickú hodnotu.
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
# [ASVS V13.3] náhodný tajný kľúč (nie hardkódovaný); v produkcii z prostredia
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
# [ASVS V3.3] bezpečné atribúty session cookie
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,     # 3.3.4
    SESSION_COOKIE_SAMESITE="Lax",    # 3.3.2
)
# [ASVS V3.3.1] pri behu cez HTTPS (ASVS_HTTPS=1): atribút Secure a prefix __Host-.
# Lokálne cez HTTP ich nastaviť nemožno — prehliadač by takú cookie neprijal.
if os.environ.get("ASVS_HTTPS") == "1":
    app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_NAME="__Host-session",
                      SESSION_COOKIE_PATH="/", SESSION_COOKIE_DOMAIN=None)

# ----------------------- [ASVS V11.4.2] hashovanie hesiel -----------------
try:
    from argon2 import PasswordHasher
    from argon2.exceptions import VerifyMismatchError
    _ph = PasswordHasher()
    HASH_ALGO = "argon2id"

    def hash_password(p):
        return _ph.hash(p)
except ImportError:
    HASH_ALGO = "scrypt"

    def hash_password(p):
        salt = os.urandom(16)
        # parametre podľa OWASP Password Storage Cheat Sheet: N=2^17, r=8, p=1
        dk = hashlib.scrypt(p.encode(), salt=salt, n=2 ** 17, r=8, p=1, dklen=32,
                            maxmem=256 * 1024 * 1024)
        return "scrypt${}${}".format(base64.b64encode(salt).decode(),
                                     base64.b64encode(dk).decode())

# ----------------------- [ASVS V6.2.4] bežné heslá ------------------------
# common_passwords.txt: 3 000 najčastejších hesiel s dĺžkou aspoň 12 znakov
# (zodpovedajú politike hesiel tohto formulára), zo zoznamu Pwdb_top-10000000
# projektu SecLists (licencia MIT, https://github.com/danielmiessler/SecLists).
def _load_common_passwords():
    path = os.path.join(APP_DIR, "common_passwords.txt")
    try:
        with open(path, encoding="utf-8") as f:
            return {line.rstrip("\r\n").lower() for line in f if line.strip()}
    except OSError:
        return set()


COMMON_PASSWORDS = _load_common_passwords()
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
    return hmac.compare_digest(request.form.get("csrf_token", ""),
                               session.get("csrf_token", ""))


# ----------------------- [ASVS V3.4] bezpečnostné hlavičky ----------------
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


# ----------------------- [ASVS V16.5.1] generické chyby -------------------
def _page(code, msg):
    return render_template("register.html", csrf_token=get_csrf(),
                           errors=[msg], message="", username="", email=""), code


@app.errorhandler(400)
def e400(_e):
    return _page(400, "Neplatná požiadavka.")


@app.errorhandler(403)
def e403(_e):
    return _page(403, "Bezpečnostná kontrola zlyhala. Obnovte stránku a skúste znova.")


@app.errorhandler(429)
def e429(_e):
    resp = render_template("register.html", csrf_token=get_csrf(),
                           errors=["Priveľa pokusov. Skúste to neskôr."],
                           message="", username="", email="")
    return resp, 429


@app.errorhandler(500)
def e500(e):
    app.logger.error("Interná chyba: %s", e)   # detail len do servera
    return _page(500, "Nastala chyba. Skúste to neskôr.")


# ----------------------- [ASVS V2.2.1] validácia --------------------------
def validate(username, email, password):
    errors = []
    if not USERNAME_RE.match(username):
        errors.append("Používateľské meno musí mať 3–32 znakov (písmená, číslice, . _ -).")
    if len(email) > 254 or not EMAIL_RE.match(email):
        errors.append("Zadajte platný e-mail.")
    if len(password) < 12:
        errors.append("Heslo musí mať aspoň 12 znakov.")
    elif len(password) > 128:
        errors.append("Heslo môže mať najviac 128 znakov.")
    elif password.lower() in COMMON_PASSWORDS:
        errors.append("Toto heslo je príliš bežné. Zvoľte silnejšie.")
    elif password.lower() in (username.lower(), email.lower()):
        errors.append("Heslo nesmie byť totožné s menom alebo e-mailom.")
    return errors


GENERIC_RESULT = "Registrácia bola spracovaná. Ak sú údaje v poriadku, účet je vytvorený."


@app.route("/", methods=["GET"])
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html", csrf_token=get_csrf(),
                               errors=[], message="", username="", email="")

    # [ASVS V2.4.1] rate limiting
    # IP z reálneho spojenia; hlavičke X-Forwarded-For sa neverí (dá sa podvrhnúť).
    # Za reverznou proxy treba použiť napr. werkzeug ProxyFix s dôveryhodnou proxy.
    ip = request.remote_addr or "?"
    if rate_limited(ip):
        abort(429)
    # [ASVS V3.5.1] CSRF
    if not csrf_ok():
        abort(403)

    username = request.form.get("username", "").strip()
    email = request.form.get("email", "").strip()
    password = request.form.get("password", "")

    # [ASVS V2.2.1] validácia (meno/e-mail sa pri chybe vracajú — Jinja ich escapuje)
    errors = validate(username, email, password)
    if errors:
        return render_template("register.html", csrf_token=get_csrf(),
                               errors=errors, message="",
                               username=username, email=email), 400

    # [ASVS V1.2.4] parametrizovaný dotaz
    conn = sqlite3.connect(DB_PATH)
    try:
        exists = conn.execute("SELECT 1 FROM users WHERE username = ? OR email = ?",
                              (username, email)).fetchone() is not None
        if exists:
            # [ASVS V6.3.8] anti-enumeration: rovnako drahá operácia + jednotná odpoveď
            hash_password("dummy-to-equalize-timing")
        else:
            conn.execute("INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                         (username, email, hash_password(password)))   # [V11.4.2]
            conn.commit()
            app.logger.info("Nová registrácia: username=%s", username)  # [V16.2] bez hesla
    finally:
        conn.close()

    # rovnaká odpoveď pre nový aj existujúci účet
    return render_template("register.html", csrf_token=get_csrf(),
                           errors=[], message=GENERIC_RESULT, username="", email="")


if __name__ == "__main__":
    init_db()
    print("ODOLNY (Flask) formular bezi na http://127.0.0.1:%d  (hashovanie: %s)" % (PORT, HASH_ALGO))
    print("DB: %s" % DB_PATH)
    # [ASVS V16.5.1] debug VYPNUTÝ
    app.run(host="127.0.0.1", port=PORT, debug=False)
