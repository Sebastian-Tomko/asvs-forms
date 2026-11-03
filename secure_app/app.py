"""
ODOLNÝ registračný formulár — zabezpečený podľa OWASP ASVS 5.0.0.
===========================================================================
Verzia BEZ externých knižníc — používa iba štandardný Python (http.server).

Uplatnené kontroly ASVS 5.0.0:
  V1.2 parametrizované dotazy · V1.1 escapovanie výstupu · V2 validácia vstupov
  V3 CSRF token + bezpečnostné hlavičky · V6.2 politika hesiel · V6 bez enumerácie
  V6.3 rate limiting · V11 hashovanie (scrypt) · V7 bezpečné cookies · V16 generické chyby
"""
import os
import re
import time
import hmac
import html
import base64
import hashlib
import secrets
import sqlite3
import tempfile
from collections import defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
from http.cookies import SimpleCookie

APP_DIR = os.path.dirname(os.path.abspath(__file__))
PORT = 5002
HASH_ALGO = "scrypt"


def _resolve_db(preferred):
    """SQLite nefunguje na niektorých sieťových/zdieľaných priečinkoch
    (chyba 'disk I/O error'). Záloha do lokálneho temp; prepíše ASVS_DB."""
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

# [ASVS V6.2.5] bežné/úniknuté heslá (v praxi doplniť kontrolu cez Have I Been Pwned)
COMMON_PASSWORDS = {
    "123456", "123456789", "password", "qwerty", "111111", "12345678", "abc123",
    "password1", "1234567890", "iloveyou", "admin", "welcome", "letmein",
    "qwerty123", "heslo123", "slovensko", "password123", "qwertyuiop",
    "aaaaaaaaaaaa", "000000000000",
}
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# [ASVS V6.3] rate limiter v pamäti (kĺzavé okno podľa IP)
RL_WINDOW, RL_MAX = 60, 15
_rl_hits = defaultdict(list)

# server-side sessions: sid -> csrf token
SESSIONS = {}

GENERIC_RESULT = "Registrácia bola spracovaná. Ak sú údaje v poriadku, účet je vytvorený."


# --------------------------- hashovanie hesiel [V11] ----------------------
def hash_password(plain):
    salt = os.urandom(16)
    dk = hashlib.scrypt(plain.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return "scrypt${}${}".format(base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


# --------------------------------- DB -------------------------------------
def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE, email TEXT UNIQUE, password_hash TEXT)""")
    conn.commit()
    conn.close()


# --------------------------- validácia [V2] -------------------------------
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
        errors.append("Toto heslo je príliš bežné. Zvoľte silnějšie.")
    elif password.lower() in (username.lower(), email.lower()):
        errors.append("Heslo nesmie byť totožné s menom alebo e-mailom.")
    return errors


# --------------------------- vykreslenie stránky --------------------------
def render(csrf, username="", email="", errors=None, message=""):
    errs_html = ""
    if errors:
        items = "".join("<li>%s</li>" % html.escape(e) for e in errors)
        errs_html = "<ul class='errors'>%s</ul>" % items
    msg_html = "<div class='msg'>%s</div>" % html.escape(message) if message else ""
    # [V1.1] všetky dynamické hodnoty escapované cez html.escape -> ochrana proti XSS
    return """<!doctype html>
<html lang="sk"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Odolný formulár</title>
<style>
 body{font-family:system-ui,sans-serif;max-width:460px;margin:40px auto}
 .banner{background:#e3f6e3;border:1px solid #2a7;padding:10px;border-radius:6px}
 label{display:block;margin-top:12px;font-weight:600}
 input{width:100%%;padding:8px;box-sizing:border-box}
 button{margin-top:16px;padding:10px 16px;cursor:pointer}
 .msg{margin-top:16px;padding:10px;background:#eef;border-radius:6px}
 .errors{margin-top:16px;color:#900}
</style></head><body>
<div class="banner">🛡️ ODOLNÝ formulár — podľa OWASP ASVS 5.0.0</div>
<h1>Registrácia</h1>
<form method="POST" action="/register">
 <input type="hidden" name="csrf_token" value="%s">
 <label>Používateľské meno<input name="username" value="%s" maxlength="32" autocomplete="username" required></label>
 <label>E-mail<input name="email" type="email" value="%s" maxlength="254" autocomplete="email" required></label>
 <label>Heslo (min. 12 znakov)<input name="password" type="password" maxlength="128" autocomplete="new-password" required></label>
 <button type="submit">Zaregistrovať sa</button>
</form>
%s
%s
</body></html>""" % (html.escape(csrf), html.escape(username), html.escape(email), errs_html, msg_html)


# --------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    # [V13] bezpečnostné hlavičky na každej odpovedi
    def _send(self, body, status=200, set_sid=None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                         "form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        self.send_header("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
        if set_sid:
            # [V7] cookie: HttpOnly + SameSite (Secure sa pridá pri HTTPS)
            self.send_header("Set-Cookie",
                             "sid=%s; Path=/; HttpOnly; SameSite=Lax" % set_sid)
        self.end_headers()
        try:
            self.wfile.write(data)
        except Exception:
            pass

    def _session(self):
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        sid = cookie["sid"].value if "sid" in cookie else None
        new = False
        if not sid or sid not in SESSIONS:
            sid = secrets.token_urlsafe(16)
            SESSIONS[sid] = secrets.token_urlsafe(32)
            new = True
        return sid, SESSIONS[sid], new

    def do_GET(self):
        if urlparse(self.path).path in ("/", "/register"):
            sid, csrf, _ = self._session()
            self._send(render(csrf), set_sid=sid)
        else:
            self._send("Not found", 404)

    def do_POST(self):
        if urlparse(self.path).path != "/register":
            self._send("Not found", 404)
            return
        sid, csrf, new = self._session()

        # [V6.3] rate limiting podľa IP
        ip = self.client_address[0]
        now = time.time()
        _rl_hits[ip] = [t for t in _rl_hits[ip] if now - t < RL_WINDOW] + [now]
        if len(_rl_hits[ip]) > RL_MAX:
            self._send(render(csrf, errors=["Priveľa pokusov. Skúste to neskôr."]),
                       status=429, set_sid=sid if new else None)
            return

        length = int(self.headers.get("Content-Length", 0) or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"), keep_blank_values=True)
        username = form.get("username", [""])[0].strip()
        email = form.get("email", [""])[0].strip()
        password = form.get("password", [""])[0]
        sent_csrf = form.get("csrf_token", [""])[0]

        # [V3] CSRF kontrola (konštantný čas)
        if not hmac.compare_digest(sent_csrf, csrf):
            self._send(render(csrf, errors=["Bezpečnostná kontrola zlyhala. Obnovte stránku a skúste znova."]),
                       status=403, set_sid=sid if new else None)
            return

        # [V2] validácia (meno/e-mail sa pri chybe vracajú escapované)
        errors = validate(username, email, password)
        if errors:
            self._send(render(csrf, username=username, email=email, errors=errors),
                       status=400, set_sid=sid if new else None)
            return

        # [V1.2] parametrizované dotazy
        conn = sqlite3.connect(DB_PATH)
        try:
            exists = conn.execute(
                "SELECT 1 FROM users WHERE username = ? OR email = ?",
                (username, email)).fetchone() is not None
            if exists:
                # [V6] anti-enumeration: rovnako drahá operácia + JEDNOTNÁ odpoveď
                hash_password("dummy-to-equalize-timing")
            else:
                conn.execute(
                    "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                    (username, email, hash_password(password)))  # [V11]
                conn.commit()
        finally:
            conn.close()

        # rovnaká odpoveď pre nový aj existujúci účet
        self._send(render(csrf, message=GENERIC_RESULT), set_sid=sid if new else None)


if __name__ == "__main__":
    init_db()
    print("ODOLNY formular bezi na http://127.0.0.1:%d (hashovanie: %s)" % (PORT, HASH_ALGO))
    print("DB: %s" % DB_PATH)
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
