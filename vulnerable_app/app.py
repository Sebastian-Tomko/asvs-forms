"""
NEODOLNÝ registračný formulár — zámerne zraniteľná aplikácia.
================================================================
Verzia BEZ externých knižníc — používa iba štandardný Python (http.server).

   !!!  V A R O V A N I E  !!!
Táto aplikácia je ÚMYSELNE nezabezpečená. Slúži VÝHRADNE na vzdelávacie účely
a na testovanie v LOKÁLNOM prostredí (127.0.0.1). Nenasadzujte ju na server.

Zraniteľnosti (porušenia OWASP ASVS 5.0.0):
  V1.2 SQLi · V1.1 XSS · V2 bez validácie · V3 bez CSRF · V6.2 bez politiky hesiel
  V6 user enumeration · V6.3 bez rate-limitingu · V11 plaintext heslá
  V13 bez bezpečnostných hlavičiek · V16 únik chýb (stack trace v odpovedi)
"""
import os
import sqlite3
import tempfile
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

APP_DIR = os.path.dirname(os.path.abspath(__file__))
PORT = 5001


def _resolve_db(preferred):
    """SQLite nefunguje na niektorých sieťových/zdieľaných priečinkoch
    (chyba 'disk I/O error'). Ak sa do preferovanej cesty nedá zapísať,
    použijeme lokálny dočasný priečinok. Prepíše sa premennou ASVS_DB."""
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


DB_PATH = _resolve_db(os.path.join(APP_DIR, "vulnerable.db"))

PAGE = """<!doctype html>
<html lang="sk"><head><meta charset="utf-8"><title>Neodolný formulár</title>
<style>
 body{{font-family:system-ui,sans-serif;max-width:460px;margin:40px auto}}
 .banner{{background:#ffe0e0;border:1px solid #c00;padding:10px;border-radius:6px}}
 label{{display:block;margin-top:12px;font-weight:600}}
 input{{width:100%;padding:8px;box-sizing:border-box}}
 button{{margin-top:16px;padding:10px 16px;cursor:pointer}}
 .msg{{margin-top:16px;padding:10px;background:#f0f0f0;border-radius:6px}}
</style></head><body>
<div class="banner">⚠️ NEODOLNÝ formulár — zámerne zraniteľný (len lokálne!)</div>
<h1>Registrácia</h1>
<form method="POST" action="/register">
 <label>Používateľské meno<input name="username" autocomplete="off"></label>
 <label>E-mail<input name="email" autocomplete="off"></label>
 <label>Heslo<input name="password" type="password" autocomplete="off"></label>
 <button type="submit">Zaregistrovať sa</button>
</form>
{message}
</body></html>"""


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT, email TEXT, password TEXT)""")
    conn.commit()
    conn.close()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # ticho

    def _send(self, body, status=200, headers=None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or []):
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(data)
        except Exception:
            pass

    def do_GET(self):
        if urlparse(self.path).path in ("/", "/register"):
            self._send(PAGE.format(message=""))
        else:
            self._send("Not found", 404)

    def do_POST(self):
        if urlparse(self.path).path != "/register":
            self._send("Not found", 404)
            return
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        form = parse_qs(raw, keep_blank_values=True)
        username = form.get("username", [""])[0]
        email = form.get("email", [""])[0]
        password = form.get("password", [""])[0]

        try:
            conn = sqlite3.connect(DB_PATH)
            # [V1.2] SQL Injection — vstup priamo v dotaze (neuzavretá úvodzovka = chyba)
            existing = conn.execute(
                "SELECT id FROM users WHERE username = '%s'" % username).fetchall()
            # [V6] User enumeration + [V1.1] XSS (neescapované meno)
            if existing:
                conn.close()
                msg = "<div class='msg'>Používateľ <b>%s</b> už existuje.</div>" % username
                self._send(PAGE.format(message=msg))
                return
            # [V6.2] bez politiky hesiel · [V11] plaintext uloženie
            conn.execute("INSERT INTO users (username, email, password) VALUES ('%s','%s','%s')"
                         % (username, email, password))
            conn.commit()
            conn.close()
            # [V1.1] Reflected XSS — meno vrátené bez escapovania
            msg = "<div class='msg'>✅ Registrácia úspešná. Vitaj, %s!</div>" % username
            # [V7/V3] cookie bez HttpOnly/SameSite/Secure · [V13] bez bezpečnostných hlavičiek
            self._send(PAGE.format(message=msg),
                       headers=[("Set-Cookie", "reg_user=%s; Path=/" % username)])
        except Exception:
            # [V16] Verbose chyba — stack trace priamo do prehliadača (ako debug režim)
            self._send("<pre>%s</pre>" % traceback.format_exc(), status=500)


if __name__ == "__main__":
    init_db()
    print("NEODOLNY formular bezi na http://127.0.0.1:%d (len lokalne!)" % PORT)
    print("DB: %s" % DB_PATH)
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
