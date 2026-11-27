# asvs-forms — registračné formuláre (Flask, OWASP ASVS 5.0.0)

Dva takmer identické registračné formuláre vo **Flasku** pre demonštráciu
bezpečnosti podľa OWASP ASVS 5.0.0 — jeden **neodolný** (zámerne zraniteľný)
a jeden **odolný** (zabezpečený). Formuláre sú plne viditeľné v prehliadači.
Slúžia ako „aplikácia pod testom" pre nástroj z repozitára **asvs-pentester**.

> ⚠️ Neodolná aplikácia obsahuje reálne zraniteľnosti. Spúšťaj ju iba lokálne
> (127.0.0.1), nikdy nie na verejnom serveri.

## Inštalácia
Potrebný je **Python 3.8+** a **Flask**.
```
py -m pip install flask          # Windows
pip install flask                # Linux/macOS
```
(voliteľne `py -m pip install argon2-cffi` pre hashovanie argon2id; inak sa použije scrypt)

## Spustenie
```
py run_forms.py                  # spustí oba formuláre naraz
```
alebo samostatne:
```
py vulnerable_app/app.py         # http://127.0.0.1:5001
py secure_app/app.py             # http://127.0.0.1:5002
```
Potom otvor **http://127.0.0.1:5001** a **http://127.0.0.1:5002** v prehliadači.

### Čo vyskúšať v prehliadači
- Neodolný: do mena zadaj `<script>alert(1)</script>` (XSS sa vykoná), alebo
  `x' OR '1'='1` / `x'` (SQL injection, pri chybe sa ukáže stack trace).
- Odolný: tie isté vstupy sú odmietnuté alebo bezpečne escapované.

## Štruktúra
```
vulnerable_app/app.py            NEODOLNÝ formulár (Flask)
vulnerable_app/templates/        šablóna (XSS cez |safe)
secure_app/app.py                ODOLNÝ formulár (Flask)
secure_app/templates/            šablóna (Jinja2 autoescape)
run_forms.py                     spustí oba naraz
```

## Uplatnené / porušené kontroly ASVS 5.0.0
| Oblasť | ASVS | Neodolný | Odolný |
|---|---|---|---|
| Injection (SQLi) | V1.2.4 | reťazcové SQL | parametrizované dotazy |
| XSS | V1.2.1 | `|safe` (bez escapu) | Jinja2 autoescape |
| Validácia vstupov | V2.2.1 | žiadna | dĺžka/formát/regex |
| CSRF + hlavičky | V3.5.1 / V3.4 | chýba | token + CSP/nosniff/... |
| Politika hesiel | V6.2.1, V6.2.4 | akceptuje slabé | min. 12 + blocklist |
| User enumeration | V6.3.8 | prezrádza účet | jednotná odpoveď |
| Rate limiting | V2.4.1 | žiadne | limit podľa IP |
| Session / cookies | V3.3 | bez atribútov | HttpOnly + SameSite |
| Kryptografia hesiel | V11.4.2 | otvorený text | argon2id / scrypt |
| Chyby / logy | V16.5.1 | debug=True (stack trace) | generické chyby |

Čísla požiadaviek zodpovedajú oficiálnemu vydaniu OWASP ASVS 5.0.0 (máj 2025).

Testovanie: pozri repozitár **asvs-pentester**.

## Windows: príkaz `py`
Na Windowse býva Python dostupný ako **`py`** (príkaz `python` môže byť presmerovaný
na Microsoft Store). Ak `python ...` nefunguje, použi `py ...`.
