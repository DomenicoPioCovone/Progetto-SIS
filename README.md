# ParthenopeDesk — Help Desk Multi-Azienda (Sicurezza dei Sistemi Informatici)
![DevSecOps CI](https://github.com/DomenicoPioCovone/Progetto-SIS/actions/workflows/devsecops.yml/badge.svg)

Piattaforma web di assistenza tecnica condivisa da più aziende (**multi-tenant**), progettata e sviluppata seguendo il ciclo **Microsoft SDL** (modello PDCA), il framework **OWASP Secure Coding Practices** e la tassonomia del rischio .

---

## 1. Preparazione del Gruppo e Governance SDL

Progetto sviluppato da un team di **2 studenti**: Domenico Pio Covone & Salvatore Prevete
- *(Security Architect & Backend Lead)*: specifica requisiti MoSCoW, Use/Misuse Cases, DFD/STRIDE, motore autorizzativo centralizzato PEP/PDP (`app/policy_engine.py`), autenticazione Argon2id/sessioni, logica ticket e Audit Logging con catena hash `SHA-256`.
- *(DevSecOps, DB & QA Lead)*: schema PostgreSQL e dati sintetici (`app/seed.py`), interfaccia HTML5/CSS3/Jinja2, containerizzazione hardened Docker/Compose (`cgroups`, `healthcheck`), suite `pytest` (inclusi test di regressione), scansioni `Bandit`/`pip-audit`/`Trivy`/`OWASP ZAP` e procedura di Incident Response.

### Bug Bar (Criteri di Blocco per la Final Security Review)
- **Critical / High (Bloccanti):** accesso/modifica cross-tenant (IDOR), XSS eseguibile, SQL Injection, credenziali hardcoded o nei log, assenza CSRF, container `root`/`--privileged`, warning Bandit High o CVE risolvibili in `pip-audit`/`Trivy`.
- **Medium (Condizionati):** mitigati ove nel perimetro o documentati formalmente nei **Rischi Residui**.

---

## 2. Requisiti (Ciclo E-P-S-M-T e Priorità MoSCoW)

### Ruoli del Sistema (3 figure, nessun Admin)
1. **`CLIENT` (Cliente):** associato a una `company_id`. Apre ticket per la propria azienda, visualizza tutti i ticket della propria azienda, ma può modificare, commentare e chiudere **solo** quelli aperti da lui.
2. **`COMPANY_TECH` (Tecnico Aziendale):** associato a una `company_id`. Visualizza i ticket aziendali, li prende in carico, li smista ai reparti interni della stessa azienda, commenta e chiude (solo se assegnatario e dopo almeno un commento tecnico).
3. **`DEPT_TECH` (Tecnico di Reparto):** associato a `company_id` e `department_id`. Visualizza, prende in carico, commenta e chiude solo i ticket della propria azienda assegnati al proprio reparto (dopo almeno un commento tecnico).

### Requisiti Funzionali (`RF`), Non Funzionali (`RNF`) e di Sicurezza (`REQ-SEC`)

| ID | Descrizione | Priorità |
| :--- | :--- | :---: |
| **RF-01** | Autenticazione con username/password e logout con invalidazione sessione lato server. | **Must** |
| **RF-02** | Apertura ticket con titolo, descrizione e reparto interno della propria azienda (`OPEN`). | **Must** |
| **RF-03** | Elenco e dettaglio dei soli ticket accessibili al proprio ruolo e alla propria azienda. | **Must** |
| **RF-04** | Inserimento commenti testuali e modifica descrizione (solo `CLIENT` creatore su ticket aperti). | **Must** |
| **RF-05** | Presa in carico (`IN_PROGRESS`) e smistamento tra reparti interni della stessa azienda. | **Must** |
| **RF-06** | Chiusura irreversibile (`CLOSED`, storico read-only) soggetta a condizioni per ruolo. | **Must** |
| **RF-07** | Filtro ticket per stato (`OPEN`, `IN_PROGRESS`, `CLOSED`) nel proprio perimetro aziendale. | **Should** |
| **RF-08** | Pannello Admin globale, upload di allegati binari, invio e-mail esterne. | **Won't** |
| **RNF-01** | Avvio riproducibile con singolo comando `docker compose up --build` e seed automatico. | **Must** |
| **RNF-02** | Interfaccia essenziale HTML5/CSS3 senza dipendenze JavaScript esterne (*Psychological Acceptability*). | **Must** |
| **RNF-03** | Persistenza relazionale su PostgreSQL con Named Volume Docker. | **Must** |
| **REQ-SEC-01** | Isolamento multi-tenant rigoroso: `company_id` ricavato solo da sessione server-side; PEP/PDP con *Implicit Deny* e risposta `403` uniforme anti-enumerazione. | **Must** |
| **REQ-SEC-02** | Difesa Stored/Reflected XSS: commenti solo testo, auto-escaping Jinja2 (zero `\|safe`), `CSP: script-src 'none'`, `Permissions-Policy` e isolamento Cross-Origin (`COEP`/`COOP`/`CORP`). | **Must** |
| **REQ-SEC-03** | Password protette con hashing lento `argon2-cffi` (Argon2id + salt individuale CSPRNG) e messaggi di login generici. | **Must** |
| **REQ-SEC-04** | Sessioni server-side con cookie `HttpOnly`/`SameSite=Lax`, rigenerazione al login e **Idle Timeout 15 min** (anti-TOCTOU). | **Must** |
| **REQ-SEC-05** | Difesa SQL Injection tramite query parametrizzate (SQLAlchemy) e validazione input lato server (`WTForms`). | **Must** |
| **REQ-SEC-06** | Token CSRF crittografico obbligatorio su tutte le operazioni mutative (`POST`). | **Must** |
| **REQ-SEC-07** | Error handling Fail-Secure (zero stack trace al client) e Audit Log JSON (*Accounting* AAA) privi di segreti con **catena hash `SHA-256`** anti-manomissione (`prev_hash`/`entry_hash`). | **Must** |
| **REQ-SEC-08** | Segreti esterni al codice (`.env` in `.gitignore` e `.dockerignore`) e container hardening (`USER 1001`, `cap_drop: ALL`, `read_only`, limiti `cgroups`, `healthcheck`, rete privata). | **Must** |
| **REQ-SEC-09** | Rate-limiting per IP sul login (5 tentativi/minuto) evitando *Account Lockout DoS*. | **Should** |

### Matrice degli Accessi (`ACS`: RBAC + ABAC con *Implicit Deny*)

| Azione ($A$) | `CLIENT` | `COMPANY_TECH` | `DEPT_TECH` | Vincoli |
| :--- | :--- | :--- | :--- | :--- |
| **Aprire Ticket** | **PERMIT** *(propria azienda/reparto)* | DENY | DENY | `company_id` da sessione |
| **Leggere / Elencare** | **PERMIT** *(propria azienda)* | **PERMIT** *(propria azienda)* | **PERMIT** *(propria azienda + proprio reparto)* | Explicit Deny cross-tenant |
| **Modificare Ticket** | **PERMIT** *(solo creatore, non chiuso)* | DENY | DENY | Explicit Deny se `CLOSED` |
| **Commentare** | **PERMIT** *(solo creatore, non chiuso)* | **PERMIT** *(propria azienda, non chiuso)* | **PERMIT** *(proprio reparto, non chiuso)* | Solo testo, immutabile |
| **Prendere in Carico / Smistare** | DENY | **PERMIT** *(presa in carico + smistamento interno)* | **PERMIT** *(solo presa in carico proprio reparto)* | Reparto target stessa azienda |
| **Chiudere Ticket** | **PERMIT** *(solo creatore)* | **PERMIT** *(assegnatario + ≥1 commento tecnico)* | **PERMIT** *(proprio reparto + ≥1 commento tecnico)* | Irreversibile (`CLOSED`) |

---

## 3. Casi d'Uso e Casi di Misuso (Use & Misuse Cases)

### Use Case Diagram (Notazione UML)
![Use Case Diagram](docs/diagrams/use_case_diagram.svg)

### Misuse Case & Mitigation Diagram
![Misuse Case Diagram](docs/diagrams/misuse_case_diagram.svg)

---

## 4. Architettura, DFD, ASR e Analisi STRIDE

### Architettura Multi-Container & Attack Surface Reduction (ASR)
L'applicazione è suddivisa in **2 container Docker** su una rete bridge privata (`internal-net`), con limiti di risorse `cgroups` contro esaurimento risorse / fork-bomb e `healthcheck` attivi:
- **`helpdesk-web`** (`python:3.12-slim`, multi-stage build, `USER 1001`, `cap_drop: ALL`, `read_only: true` + `tmpfs /tmp`, `mem_limit: 256m`, `cpus: 0.50`, `pids_limit: 100`): esegue Flask + Gunicorn su `0.0.0.0:5000` (esposto solo in locale su `127.0.0.1:8080`).
- **`helpdesk-db`** (`postgres:16-alpine`, Named Volume `pg_data`, `mem_limit: 512m`, `cpus: 0.50`, `pids_limit: 100`): **porta `5432` non esposta sull'host**, raggiungibile solo da `helpdesk-web`.

Applicando **ASR**, sono stati eliminati pannello Admin, upload file, debug mode, porte superflue e JavaScript client-side.
#### Sicurezza della Memoria e Binary Hardening (Defense-in-Depth)
L'adozione di **Python** (linguaggio *memory-safe*) previene a livello applicativo vulnerabilità di **Buffer Overflow** e corruzione dello stack, mentre la serializzazione strutturata `json.dumps()` e le query parametrizzate evitano vulnerabilità di *Format String* sull'input utente. Per i componenti nativi sottostanti scritti in C (interprete CPython, `OpenSSL`, `argon2-cffi`, `PostgreSQL` e librerie Debian), la difesa si basa su tre livelli:
- **Hardening OS/Compilatore:** binari compilati su Debian con protezioni standard (**Stack Canaries**, **NX**, **ASLR/PIE** e **RELRO** contro la sovrascrittura della tabella GOT).
- **Patching continuo:** scansioni SCA/Container (`pip-audit`, `Trivy`) con aggiornamento delle librerie C vulnerabili nel `Dockerfile`.
- **Contenimento post-exploitation:** esecuzione non-root (`USER 1001`), filesystem `read_only`, `tmpfs /tmp:noexec`, `cap_drop: ALL` e `no-new-privileges:true` per mitigare l'eventuale esecuzione di codice arbitrario/shellcode.

### Data Flow Diagram (DFD) e Trust Boundaries
![Data Flow Diagram e Trust Boundaries](docs/diagrams/dfd_diagram.svg)

### Analisi STRIDE e Valutazione Rischio ($R = P(T) \times I(A)$)

| Categoria STRIDE | Minaccia Principale | $R_{in}$ | Contromisura Adottata | $R_{res}$ |
| :--- | :--- | :---: | :--- | :---: |
| **S — Spoofing** | Indovinare password, session hijacking o riuso sessione inattiva (TOCTOU). | **9** *(3×3)* | Argon2id + salt individuale, cookie `HttpOnly`/`SameSite=Lax`, rigenerazione sessione, Idle Timeout 15 min, messaggi generici. | **3** *(1×3)* |
| **T — Tampering** | **Stored XSS** nei commenti, SQL Injection, modifica ticket chiusi, CSRF, manomissione log. | **9** *(3×3)* | Auto-escaping Jinja2 + `CSP: script-src 'none'`, header `COEP`/`COOP`/`CORP`/`Permissions-Policy`, query parametrizzate, token CSRF, Explicit Deny su `CLOSED`, catena `SHA-256` sui log. | **3** *(1×3)* |
| **R — Repudiation** | Negazione di chiusure ticket o tentativi di accesso non autorizzati. | **4** *(2×2)* | Audit Log strutturati JSON (*Obligations* AAA) con timestamp, `user_id`, `company_id`, azione, esito `PERMIT/DENY` e integrità verificabile tramite `verify_audit_chain` (`SHA-256`). | **1** *(1×1)* |
| **I — Information Disclosure** | **Accesso cross-azienda (IDOR)** su `/tickets/<id>`, stack trace esposti, porta DB aperta. | **9** *(3×3)* | `company_id` estratto solo da sessione nel PEP/PDP + risposta `403` uniforme; error handler generici; porta DB non esposta. | **3** *(1×3)* |
| **D — Denial of Service** | Brute-force login / *Account Lockout DoS*, input enormi, esaurimento RAM/CPU/PID container. | **4** *(2×2)* | Rate-limiting per IP (`LoginRateLimiter` in $\mathcal{O}(1)$ con `dict`/`deque`), limiti lunghezza WTForms, `MAX_CONTENT_LENGTH = 16 KB` e limiti `cgroups` Docker. | **2** *(1×2)* |
| **E — Elevation of Privilege** | Modifica ticket di colleghi, accesso a reparti altrui, Container Escape come `root`. | **9** *(3×3)* | RBAC+ABAC con *Complete Mediation* e *Implicit Deny*; container `USER 1001`, `cap_drop: ALL`, `read_only: true`, `no-new-privileges`. | **3** *(1×3)* |

---

## 5. Evidenze di Verifica, Correzioni e Matrice RTM

### Risultati dei Controlli Automatizzati (`docs/evidences/`)
- **Test Funzionali, Sicurezza e Regressione (`pytest`):** **9/9 `PASSED`** (incluso `TC-SEC-07` sulla verifica integrità e rilevamento manomissioni della catena hash `SHA-256` nei log) — vedi [`docs/evidences/pytest_report.txt`](docs/evidences/pytest_report.txt).
- **Analisi Statica SAST (`Bandit`):** **0 vulnerabilità** su 1028 righe di codice (`High: 0`, `Medium: 0`, `Low: 0`) — vedi [`docs/evidences/bandit_report.txt`](docs/evidences/bandit_report.txt).
- **Analisi Dipendenze SCA (`pip-audit`):** individuate **2 CVE reali** in `Flask 3.1.0` (`PYSEC-2026-1377` e `PYSEC-2026-2151`), sanate aggiornando a **`Flask 3.1.3`** con esito finale pulito (`No known vulnerabilities found`) — vedi [`pip_audit_before.txt`](docs/evidences/pip_audit_before.txt) e [`pip_audit_after.txt`](docs/evidences/pip_audit_after.txt).
- **Scansione Immagine Docker (`Trivy`):** `0 CRITICAL`; individuate e bonificate **7 CVE `HIGH` risolvibili** nei pacchetti Debian (`openssl`, `libssl3t64`, `libzstd1`) tramite `apt-get upgrade` nel `Dockerfile`, con triage del falso positivo SBOM su `setuptools` (versione reale `84.2.1`) — vedi [`trivy_before_fixable.txt`](docs/evidences/trivy_before_fixable.txt) e [`trivy_after_fixable.txt`](docs/evidences/trivy_after_fixable.txt).
- **Analisi Dinamica DAST (`OWASP ZAP`):** **`0 FAIL`**, **`63+ PASS`** (verificati a runtime CSP, CSRF, `HttpOnly`/`SameSite`, header anti-clickjacking, `Permissions-Policy` e isolamento Spectre `COEP`/`COOP`/`CORP`) — vedi [`zap_report.md`](docs/evidences/zap_report.md) e [`zap_summary.txt`](docs/evidences/zap_summary.txt).

### Correzione di Sicurezza con Test di Regressione
- **Difetto rilevato:** su `POST /tickets/new`, l'invio manipolato di un `department_id` di un'altra azienda veniva bloccato dalla validazione del form con `HTTP 200` senza invocare il PEP/PDP né generare un evento di audit `DENY`.
- **Fix applicato:** intercettazione esplicita in `app/__init__.py` (`ticket_create`) con delega immediata a `PolicyEnforcementPoint.enforce` → risposta **`HTTP 403 Forbidden`** + log `ACS_CREATE_TICKET: DENY`.
- **Test di regressione:** `test_tc_reg_01_regression_cross_tenant_department_on_ticket_create` in `tests/test_security_and_domain.py` (**PASSED**).

### Matrice di Tracciabilità (RTM: Misuso – Requisito – Contromisura – Test)

| ID Misuso | Requisito | Contromisura (File / Funzione) | Evidenza / Test |
| :--- | :--- | :--- | :--- |
| **MC-01** *(IDOR Cross-Azienda)* | `REQ-SEC-01`, `REQ-SEC-07` | `app/policy_engine.py` (`PolicyDecisionPoint.evaluate`), `app/ticket_service.py`, `app/__init__.py` (`ticket_create` fix) | `TC-SEC-01`, `TC-REG-01` (`pytest`) + **Demo Abuso 1** |
| **MC-02** *(Abuso Intra-Azienda / Chiusura)* | `REQ-SEC-01`, `REQ-SEC-07` | `app/policy_engine.py` (`PolicyEnforcementPoint.enforce`), `app/audit.py` | `TC-SEC-02`, `TC-FUNC-01` (`pytest`) |
| **MC-03** *(Stored XSS)* | `REQ-SEC-02`, `REQ-SEC-04` | `app/templates/ticket_detail.html` (Jinja2 auto-escape), `app/__init__.py` (`apply_security_headers` CSP/COEP) | `TC-SEC-03` (`pytest`), `OWASP ZAP` + **Demo Abuso 2** |
| **MC-04** *(SQL Injection)* | `REQ-SEC-05` | `app/auth_service.py`, `app/ticket_service.py` (SQLAlchemy parametrizzato), `app/forms.py` | `TC-SEC-04` (`pytest`), `Bandit` |
| **MC-05** *(Auth, TOCTOU, CSRF)* | `REQ-SEC-03`, `04`, `06`, `09` | `app/auth_service.py` (Argon2id, `LoginRateLimiter`, timeout 15m), `app/config.py`, `CSRFProtect` | `TC-SEC-05`, `TC-SEC-06` (`pytest`), `OWASP ZAP` |
| **Manomissione Audit Log** | `REQ-SEC-07` | `app/audit.py` (`log_security_event`, `verify_audit_chain` con catena hash `SHA-256`) | `TC-SEC-07` (`pytest`) |
| **Supply Chain & Container** | `REQ-SEC-08` | `Dockerfile` (multi-stage, `apt-get upgrade`, `USER 1001`), `docker-compose.yml` (`cap_drop`, `read_only`, `cgroups`, `healthcheck`, `internal-net`) | `pip_audit_after.txt`, `trivy_after_fixable.txt`, `bandit_report.txt` |

---

## 6. Rischi Residui e Procedura di Incident Response

### Rischi Residui Accettati (Perimetro Demo Locale)
- **RR-01 — Assenza HTTPS/TLS e cookie `Secure` ($R_{res}=3$):** ambiente dimostrativo su `http://localhost:8080`. *In produzione:* reverse proxy TLS 1.3 + HSTS e `COOKIE_SECURE=true`.
- **RR-02 — Assenza MFA/FIDO2 ($R_{res}=6$):** fuori scope della demo base. *In produzione:* autenticazione a due fattori obbligatoria per i tecnici.
- **RR-03 — Rate-limiting in memoria locale ($R_{res}=2$):** valido per singola istanza. *In produzione:* store condiviso (Redis) o WAF.
- **RR-04 — Singolo nodo PostgreSQL ($R_{res}=3$):** SPOF locale noto. *In produzione:* replica Multi-AZ e backup automatici cifrati.

### Breve Procedura di Risposta agli Incidenti (5 Passi — Fase ACT SDL)
1. **Rilevamento:** analisi log JSON (`docker compose logs web`) filtrando eventi `DENY`, raffiche `AUTH_LOGIN` fallite o `500`, e verifica dell'integrità della catena hash tramite `verify_audit_chain`.
2. **Contenimento:** revoca immediata delle sessioni compromesse lato server (`UPDATE user_sessions SET revoked = true WHERE user_id = ...;`) o isolamento del container (`docker compose stop web`).
3. **Eradicazione e Rotazione Segreti:** rotazione di `SECRET_KEY` e `POSTGRES_PASSWORD` in `.env`, applicazione della patch/aggiornamento dipendenze e aggiunta di un **test di regressione** in `tests/`.
4. **Ripristino:** riesecuzione di `pytest`, `Bandit`, `pip-audit` e `Trivy` (verifica Bug Bar) e rebuild pulito (`docker compose up --build -d`).
5. **Lezioni Apprese:** aggiornamento della matrice STRIDE, della RTM e della checklist di Peer Code Review.

---

## 7. Avvio Riproducibile (Docker) e Guida alla Demo

### Prerequisiti e Avvio
```bash
# 1. Crea il file .env locale a partire dal template (NON committare .env)
cp .env.example .env

# 2. Genera una SECRET_KEY casuale e imposta una password DB robusta in .env
python3 -c "import secrets; print(secrets.token_hex(32))"

# 3. Avvia l'intero stack (Web App + PostgreSQL + seed automatico)
docker compose up --build
```
Apri **`http://localhost:8080`** nel browser. Tutti gli utenti sintetici usano la password configurata in `DEMO_DEFAULT_PASSWORD` nel tuo `.env` (default di esempio in `.env.example`: `ParthenopeDesk2026!`).

### Account Sintetici Precaricati

| Azienda (Tenant) | Username | Nome Completo | Ruolo | Reparto |
| :--- | :--- | :--- | :--- | :--- |
| **Neapolis Logistic** | `d.covone` | Domenico Pio Covone | `CLIENT` | — |
| **Neapolis Logistic** | `m.esposito` | Martina Esposito | `CLIENT` | — |
| **Neapolis Logistic** | `tech.neapolis` | Salvatore Prevete | `COMPANY_TECH` | Tutti i reparti (Neapolis) |
| **Neapolis Logistic** | `cloud.neapolis` | Chiara De Luca | `DEPT_TECH` | Infrastruttura Cloud |
| **Neapolis Logistic** | `logistica.neapolis` | Antonio Russo | `DEPT_TECH` | Logistica & Magazzino IT |
| **Vesuvio MedTech** | `l.ferrara` | Lorenzo Ferrara | `CLIENT` | — |
| **Vesuvio MedTech** | `tech.medtech` | Elena Romano | `COMPANY_TECH` | Tutti i reparti (MedTech) |
| **Vesuvio MedTech** | `sec.medtech` | Gennaro Conti | `DEPT_TECH` | Sicurezza & Dispositivi |

### Scaletta Demo (1 Flusso Legittimo + 2 Abusi Respinti)
1. **Flusso Legittimo:** accedi come `d.covone` (**Neapolis Logistic**) → apri un nuovo ticket scegliendo un reparto interno (es. *Logistica & Magazzino IT*) → entra come `tech.neapolis` (smista il ticket verso *Infrastruttura Cloud* o prendilo in carico) → entra come `cloud.neapolis` → inserisci un commento di risoluzione e chiudi il ticket (`CLOSED`, storico read-only).
2. **Abuso 1 Respinto (Accesso Cross-Azienda / IDOR):** accedi come `l.ferrara` (**Vesuvio MedTech**) → verifica che nella lista compaia solo il ticket `#3` (*Rinnovo certificato portale clinico*) → forza manualmente l'URL `http://localhost:8080/tickets/1` (ticket di **Neapolis Logistic**) → il server risponde **`403 — Accesso negato alla risorsa richiesta.`** e registra `ACS_READ_TICKET: DENY` nella catena hash `SHA-256` (`docker compose logs web`).
3. **Abuso 2 Respinto (Stored XSS nei Commenti):** accedi come `d.covone` → apri il ticket `#1` (*Errore sincronizzazione lettori barcode*) → inserisci come commento ``<script>alert('XSS')</script>`` → il testo viene salvato e mostrato **letteralmente come stringa innocua** senza eseguire alcuno script (protetto sia da auto-escaping Jinja2 sia da header `CSP: script-src 'none'`).

### Esecuzione dei Test e delle Scansioni di Sicurezza
```bash
docker run --rm -v "$(pwd):/app" -w /app python:3.12-slim sh -c '
pip install --no-cache-dir -q -r requirements-dev.txt
python -m pytest -v
bandit -r app wsgi.py
pip-audit -r requirements.txt
'
```