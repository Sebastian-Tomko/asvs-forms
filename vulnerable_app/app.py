"""
NEODOLNÝ registračný formulár — Flask aplikácia (zámerne zraniteľná).
=====================================================================

   !!!  V A R O V A N I E  !!!
Táto aplikácia je ÚMYSELNE nezabezpečená. Slúži VÝHRADNE na vzdelávanie a na
testovanie v LOKÁLNOM prostredí (127.0.0.1). Nenasadzujte ju na server.

Zraniteľnosti (porušenia OWASP ASVS 5.0.0):
  V1.2.4 SQLi · V1.2.1 XSS · V2.2.1 bez validácie · V3.5.1 bez CSRF
  V6.2.1/6.2.4 bez politiky hesiel · V6.3.8 user enumeration · V2.4.1 bez rate-limitingu
  V11.4.2 plaintext heslá · V3.3 cookies bez atribútov · V3.4 bez bezpečnostných hlavičiek
  V16.5.1 debug=True (stack trace v prehliadači)
"""
import os
import sqlite3
import tempfile

from flask import Flask, request, render_template, make_response

APP_DIR = os.path.dirname(os.path.abspath(__file__))
PORT = 5001


def _resolve_db(preferred):
    """SQLite nefunguje na niektorých sieťových/zdieľaných priečinkoch.
    Ak sa nedá zapísať, použije sa lokálny temp. Prepíše premenná ASVS_DB."""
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

app = Flask(__name__)
# [ASVS V13.3] ZRANITEĽNOSŤ: hardkódovaný, slabý a verejný "secret"
app.secret_key = "supersecret123"


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT, email TEXT, password TEXT)""")
    conn.commit()
    conn.close()


@app.route("/", methods=["GET"])
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html", message="")

    username = request.form.get("username", "")
    email = request.form.get("email", "")
    password = request.form.get("password", "")

    conn = sqlite3.connect(DB_PATH)
    # [ASVS V1.2.4] SQL Injection — vstup vložený priamo do dotazu.
    # username = x' OR '1'='1  zmení logiku; username = x'  vyvolá chybu (debug=True ju ukáže).
    check = "SELECT id FROM users WHERE username = '%s'" % username
    existing = conn.execute(check).fetchall()

    # [ASVS V6.3.8] User enumeration + [V1.2.1] XSS: meno sa vráti ako |safe (bez escapovania)
    if existing:
        conn.close()
        msg = "Používateľ <b>%s</b> už existuje. Skúste iné meno." % username
        return render_template("register.html", message=msg)

    # [ASVS V6.2.1, V6.2.4] žiadna politika hesla · [V11.4.2] heslo v otvorenom texte
    conn.execute("INSERT INTO users (username, email, password) VALUES ('%s','%s','%s')"
                 % (username, email, password))
    conn.commit()
    conn.close()

    # [ASVS V1.2.1] Reflected XSS — meno vrátené neescapované
    msg = "✅ Registrácia úspešná. Vitaj, %s!" % username
    resp = make_response(render_template("register.html", message=msg))
    # [ASVS V3.3] cookie bez HttpOnly/SameSite/Secure
    resp.set_cookie("reg_user", username)
    # [ASVS V3.4] žiadne bezpečnostné hlavičky sa nepridávajú
    return resp


if __name__ == "__main__":
    init_db()
    print("NEODOLNY (Flask) formular bezi na http://127.0.0.1:%d  (len lokalne!)" % PORT)
    print("DB: %s" % DB_PATH)
    # [ASVS V16.5.1, V13.4.6] ZRANITEĽNOSŤ: debug=True → stack trace a debugger v prehliadači
    app.run(host="127.0.0.1", port=PORT, debug=True, use_reloader=False)
