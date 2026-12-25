#!/usr/bin/env python3
"""Start both Flask registration forms at once (locally).

    python run_forms.py        (on Windows:  py run_forms.py)

  VULNERABLE form -> http://127.0.0.1:5001
  SECURE     form -> http://127.0.0.1:5002

Open the forms in a browser. Test them with the tool from the asvs-pentester
repository (the database paths for --db are printed after start-up):
    py pentester.py http://127.0.0.1:5001 --db <path to vulnerable.db>
    py pentester.py http://127.0.0.1:5002 --db <path to secure.db>
"""
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
# DB outside a possibly shared folder (because of SQLite)
DB_DIR = os.path.join(tempfile.gettempdir(), "asvs_forms_db")
os.makedirs(DB_DIR, exist_ok=True)

APPS = [("VULNERABLE", os.path.join("vulnerable_app", "app.py"), 5001, "vulnerable.db"),
        ("SECURE", os.path.join("secure_app", "app.py"), 5002, "secure.db")]

procs = []
try:
    for name, rel, port, db in APPS:
        script = os.path.join(ROOT, rel)
        env = dict(os.environ, ASVS_DB=os.path.join(DB_DIR, db))
        procs.append(subprocess.Popen([PY, script], cwd=os.path.dirname(script), env=env))
        print("%s form -> http://127.0.0.1:%d" % (name, port))
    print("\nDatabases (for --db in the tester):")
    for name, rel, port, db in APPS:
        print("  %-11s py pentester.py http://127.0.0.1:%d --db \"%s\"" % (name, port, os.path.join(DB_DIR, db)))
    print("\nOpen the addresses in a browser. Stop with Ctrl+C.")
    for p in procs:
        p.wait()
except KeyboardInterrupt:
    print("\nstopping...")
finally:
    for p in procs:
        p.terminate()
