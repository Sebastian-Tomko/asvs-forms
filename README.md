# asvs-forms — registračné formuláre (OWASP ASVS 5.0.0)

Dva takmer identické registračné formuláre pre demonštráciu bezpečnosti podľa
OWASP ASVS 5.0.0 — jeden **neodolný** (zámerne zraniteľný) a jeden **odolný**
(zabezpečený). Slúžia ako „aplikácia pod testom" pre nástroj z repozitára
**asvs-pentester**.

> ⚠️ Neodolná aplikácia obsahuje reálne zraniteľnosti. Spúšťaj ju iba lokálne
> (127.0.0.1), nikdy nie na verejnom serveri.

## Požiadavky
Iba **Python 3.8+**. Žiadne externé závislosti (všetko je zo štandardnej knižnice).

## Spustenie
```bash
python run_forms.py          # spustí oba formuláre naraz
```
alebo samostatne:
```bash
python vulnerable_app/app.py   # http://127.0.0.1:5001
python secure_app/app.py       # http://127.0.0.1:5002
```

## Štruktúra
```
vulnerable_app/app.py   NEODOLNÝ formulár (SQLi, XSS, plaintext heslá, bez CSRF, ...)
secure_app/app.py       ODOLNÝ formulár (parametrizované dotazy, hashovanie, CSRF, ...)
run_forms.py            spustí oba naraz
```

## Uplatnené / porušené kontroly ASVS 5.0.0
| Oblasť | ASVS | Neodolný | Odolný |
|---|---|---|---|
| Injection (SQLi) | V1.2 | reťazcové SQL | parametrizované dotazy |
| XSS | V1.1 | bez escapovania | html.escape |
| Validácia vstupov | V2 | žiadna | dĺžka/formát/regex |
| CSRF + hlavičky | V3 / V13 | chýba | token + CSP/nosniff/... |
| Politika hesiel | V6.2 | akceptuje slabé | min. 12 + blocklist |
| User enumeration | V6 | prezrádza účet | jednotná odpoveď |
| Rate limiting | V6.3 | žiadne | limit podľa IP |
| Session / cookies | V7 | bez atribútov | HttpOnly + SameSite |
| Kryptografia hesiel | V11 | otvorený text | scrypt hash |
| Chyby / logy | V16 | stack trace | generické chyby |

Testovanie: pozri repozitár **asvs-pentester**.

## Windows: príkaz `py`
Na Windowse býva Python dostupný ako **`py`** (príkaz `python` môže byť presmerovaný
na Microsoft Store). Ak `python ...` nefunguje, použi `py ...`:
```
py run_forms.py
```
