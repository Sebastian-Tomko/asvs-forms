#!/usr/bin/env python3
"""Spustí oba Flask registračné formuláre naraz (lokálne).

    python run_forms.py        (na Windowse:  py run_forms.py)

  NEODOLNÝ formulár -> http://127.0.0.1:5001
  ODOLNÝ   formulár -> http://127.0.0.1:5002

Formuláre si otvor v prehliadači. Otestuješ ich nástrojom z repozitára
asvs-pentester:
    py pentester.py http://127.0.0.1:5001
    py pentester.py http://127.0.0.1:5002
"""
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
# DB mimo prípadného zdieľaného priečinka (kvôli SQLite)
DB_DIR = os.path.join(tempfile.gettempdir(), "asvs_forms_db")
os.makedirs(DB_DIR, exist_ok=True)

APPS = [("NEODOLNÝ", os.path.join("vulnerable_app", "app.py"), 5001, "vulnerable.db"),
        ("ODOLNÝ", os.path.join("secure_app", "app.py"), 5002, "secure.db")]

procs = []
try:
    for name, rel, port, db in APPS:
        script = os.path.join(ROOT, rel)
        env = dict(os.environ, ASVS_DB=os.path.join(DB_DIR, db))
        procs.append(subprocess.Popen([PY, script], cwd=os.path.dirname(script), env=env))
        print("%s formulár -> http://127.0.0.1:%d" % (name, port))
    print("\nOtvor adresy v prehliadači. Ukončenie: Ctrl+C.")
    for p in procs:
        p.wait()
except KeyboardInterrupt:
    print("\nukončujem...")
finally:
    for p in procs:
        p.terminate()
