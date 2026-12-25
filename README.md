# asvs-forms — registration forms (Flask, OWASP ASVS 5.0.0)

Two almost identical registration forms in **Flask** for demonstrating security
according to OWASP ASVS 5.0.0 — one **vulnerable** (intentionally insecure) and
one **secure**. The forms are fully visible in a browser. They serve as the
"application under test" for the tool in the **asvs-pentester** repository.

> ⚠️ The vulnerable application contains real vulnerabilities. Run it only
> locally (127.0.0.1), never on a public server.

## Installation
**Python 3.8+** and **Flask** are required.
```
py -m pip install -r requirements.txt      # Windows
pip install -r requirements.txt            # Linux/macOS
```
`requirements.txt` contains Flask and, optionally, `argon2-cffi` (argon2id
hashing); without it the secure form uses scrypt from the standard library.

## Running
```
py run_forms.py                  # starts both forms at once
```
or separately:
```
py vulnerable_app/app.py         # http://127.0.0.1:5001
py secure_app/app.py             # http://127.0.0.1:5002
```
Then open **http://127.0.0.1:5001** and **http://127.0.0.1:5002** in a browser.

`run_forms.py` stores the databases in the system's temporary directory, in the
folder `asvs_forms_db` (Windows: `%TEMP%\asvs_forms_db\`, Linux: `/tmp/asvs_forms_db/`).
The white-box password storage check (11.4.2) in the tester needs the database path:
```
py pentester.py http://127.0.0.1:5001 --db %TEMP%\asvs_forms_db\vulnerable.db      (cmd)
py pentester.py http://127.0.0.1:5002 --db $env:TEMP\asvs_forms_db\secure.db       (PowerShell)
```
After `run_forms.py` starts, the database paths are also printed in the terminal.

### What to try in the browser
- Vulnerable: enter `<script>alert(1)</script>` as the username (the XSS runs), or
  `x' OR '1'='1` / `x'` (SQL injection; on error a stack trace is shown).
- Secure: the same inputs are rejected or safely escaped.
- Password policy: the vulnerable form accepts `abc123` (6 characters) and
  `123456789`, but rejects a long password without a digit; the secure form rejects
  a short, common or breached password and one containing the username, and accepts
  a long phrase of lowercase letters.

## Structure
```
vulnerable_app/app.py              VULNERABLE form (Flask)
vulnerable_app/templates/          template (XSS via |safe)
secure_app/app.py                  SECURE form (Flask)
secure_app/templates/              template (Jinja2 autoescape)
secure_app/common_passwords.txt    3,000 common passwords of at least 12 characters (ASVS 6.2.4)
secure_app/breached_passwords.txt  ~27,000 further breached passwords (ASVS 6.2.12)
secure_app/context_words.txt       documented list of context-specific words (ASVS 6.2.11)
run_forms.py                       starts both at once
```

## ASVS 5.0.0 controls applied / violated
| Area | ASVS | Vulnerable | Secure |
|---|---|---|---|
| Injection (SQLi) | V1.2.4 | string-built SQL | parameterised queries |
| XSS | V1.2.1 | `|safe` (no escaping) | Jinja2 autoescape |
| Input validation | V2.2.1 | none | length/format/regex |
| CSRF + headers | V3.5.1 / V3.4 | missing | token + CSP/nosniff/... |
| Password policy | V6.2 | bad policy (see below) | following V6.2 (see below) |
| Account enumeration | V6.3.8 | reveals the account | uniform response |
| Rate limiting | V2.4.1 | none | limit per IP |
| Session / cookies | V3.3 | no attributes | HttpOnly + SameSite; over HTTPS also Secure and the `__Host-` prefix |
| Password cryptography | V11.4.2 | clear text | argon2id, otherwise scrypt N=2^17, r=8, p=1 (Werkzeug format `scrypt:131072:8:1$…`) |
| Errors / logs | V16.5.1 | debug=True (stack trace) | generic errors |

### Password policy (V6.2)
| ASVS | Requirement | Vulnerable | Secure |
|---|---|---|---|
| 6.2.1 | at least 8 characters | ✗ 6 characters are enough | ✓ at least 12 characters |
| 6.2.4 | top 3,000 passwords matching the policy | ✗ not checked | ✓ `common_passwords.txt` |
| 6.2.5 | no composition rules | ✗ requires a digit | ✓ any characters |
| 6.2.6 | field `type=password` | ✓ | ✓ |
| 6.2.7 | paste and password managers allowed | ✗ `onpaste="return false"`, `autocomplete="off"` | ✓ `autocomplete="new-password"` |
| 6.2.9 | at least 64 characters allowed | ✗ at most 16 | ✓ up to 128 |
| 6.2.11 | list of context-specific words | ✗ not checked | ✓ `context_words.txt` + username and email |
| 6.2.12 | breached-password check | ✗ not checked | ✓ `breached_passwords.txt` (offline) |

The requirement numbers match the official release of OWASP ASVS 5.0.0 (May 2025).

Testing: see the **asvs-pentester** repository.

## Production mode (HTTPS)
Locally over HTTP the session cookie cannot have the `Secure` attribute or the
`__Host-` prefix (the browser would not accept it). When deploying behind HTTPS,
set the environment variable `ASVS_HTTPS=1` — the secure form then uses the cookie
`__Host-session` with the `Secure` attribute (ASVS 3.3.1).

## Third-party sources
`secure_app/common_passwords.txt` contains the 3,000 most common passwords of at
least 12 characters (ASVS 6.2.4) from the list `Pwdb_top-10000000.txt`, and
`secure_app/breached_passwords.txt` further passwords of at least 12 characters
from the breached-password list `Pwdb_top-1000000.txt` (ASVS 6.2.12, lowercased,
without duplicates). Both come from the
[SecLists](https://github.com/danielmiessler/SecLists) project — MIT License,
Copyright (c) 2018 Daniel Miessler.

The offline list is a sample; in production 6.2.12 is commonly implemented with
the [Have I Been Pwned](https://haveibeenpwned.com/API/v3#PwnedPasswords) service
using k-anonymity (only the beginning of the password's SHA-1 hash is sent).

## Windows: the `py` command
On Windows, Python is usually available as **`py`** (the `python` command may be
redirected to the Microsoft Store). If `python ...` does not work, use `py ...`.
