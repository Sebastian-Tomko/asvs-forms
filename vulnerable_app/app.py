"""
VULNERABLE registration form — a Flask application (intentionally insecure).
===========================================================================

   !!!  W A R N I N G  !!!
This application is INTENTIONALLY insecure. It is meant SOLELY for education and
for testing in a LOCAL environment (127.0.0.1). Do not deploy it on a server.

Vulnerabilities (violations of OWASP ASVS 5.0.0):
  V1.2.4 SQLi · V1.2.1 XSS · V2.2.1 no validation · V3.5.1 no CSRF protection
  V6.3.8 account enumeration · V2.4.1 no rate limiting
  V11.4.2 plaintext passwords · V3.3 cookies without attributes · V3.4 no security headers
  V16.5.1 debug=True (stack trace in the browser)

Password policy — a typical BAD policy (violates V6.2):
  6.2.1 6 characters are enough · 6.2.4 no common-password check · 6.2.5 requires a digit
  6.2.7 blocks paste and password managers · 6.2.9 at most 16 characters
  6.2.11 the password may contain the username · 6.2.12 no breached-password check
"""
import os
import sqlite3
import tempfile

from flask import Flask, request, render_template, make_response

APP_DIR = os.path.dirname(os.path.abspath(__file__))
PORT = 5001


def _resolve_db(preferred):
    """SQLite does not work on some network/shared folders. If the folder is not
    writable, a local temp directory is used. The ASVS_DB variable overrides it."""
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
# [ASVS V13.3] VULNERABILITY: hard-coded, weak and public "secret"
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
    # [ASVS V1.2.4] SQL injection — input inserted directly into the query.
    # username = x' OR '1'='1  changes the logic; username = x'  causes an error (debug=True shows it).
    check = "SELECT id FROM users WHERE username = '%s'" % username
    existing = conn.execute(check).fetchall()

    # [ASVS V6.3.8] account enumeration + [V1.2.1] XSS: the username is returned as |safe (unescaped)
    if existing:
        conn.close()
        msg = "User <b>%s</b> already exists. Try another username." % username
        return render_template("register.html", message=msg)

    # [ASVS V6.2] BAD password policy: 6–16 characters and at least one digit.
    # Violates 6.2.1 (at least 8), 6.2.5 (composition rules) and 6.2.9 (at least 64 characters).
    # Common, breached and context-specific passwords (6.2.4, 6.2.12, 6.2.11) are not checked.
    if not (6 <= len(password) <= 16) or not any(ch.isdigit() for ch in password):
        conn.close()
        # [ASVS V1.2.1] the username is returned unescaped in the error message too
        msg = ("The password for <b>%s</b> must have 6 to 16 characters and contain a digit." % username)
        return render_template("register.html", message=msg)

    # [ASVS V11.4.2] password in clear text
    conn.execute("INSERT INTO users (username, email, password) VALUES ('%s','%s','%s')"
                 % (username, email, password))
    conn.commit()
    conn.close()

    # [ASVS V1.2.1] reflected XSS — the username is returned unescaped
    msg = "✅ Registration successful. Welcome, %s!" % username
    resp = make_response(render_template("register.html", message=msg))
    # [ASVS V3.3] cookie without HttpOnly/SameSite/Secure
    resp.set_cookie("reg_user", username)
    # [ASVS V3.4] no security headers are added
    return resp


if __name__ == "__main__":
    init_db()
    print("VULNERABLE (Flask) form running at http://127.0.0.1:%d  (local only!)" % PORT)
    print("DB: %s" % DB_PATH)
    # [ASVS V16.5.1, V13.4.6] VULNERABILITY: debug=True → stack trace and debugger in the browser
    app.run(host="127.0.0.1", port=PORT, debug=True, use_reloader=False)
