#!/usr/bin/env python3
"""Spustí oba registračné formuláre naraz (lokálne).

    python run_forms.py

  NEODOLNÝ formulár -> http://127.0.0.1:5001
  ODOLNÝ   formulár -> http://127.0.0.1:5002

Formuláre potom otestuješ nástrojom z repozitára asvs-pentester:
    python pentester.py http://127.0.0.1:5001
    python pentester.py http://127.0.0.1:5002
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable
APPS = [("NEODOLNÝ", os.path.join("vulnerable_app", "app.py"), 5001),
        ("ODOLNÝ", os.path.join("secure_app", "app.py"), 5002)]

procs = []
try:
    for name, rel, port in APPS:
        script = os.path.join(ROOT, rel)
        p = subprocess.Popen([PY, script], cwd=os.path.dirname(script))
        procs.append(p)
        print("%s formulár beží na http://127.0.0.1:%d" % (name, port))
    print("\nStlač Ctrl+C na ukončenie oboch formulárov.")
    for p in procs:
        p.wait()
except KeyboardInterrupt:
    print("\nukončujem...")
finally:
    for p in procs:
        p.terminate()
