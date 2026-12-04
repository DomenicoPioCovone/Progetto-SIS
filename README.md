# Help Desk Multi-Azienda — Progetto di Sicurezza dei Sistemi Informatici
![DevSecOps CI](https://github.com/DomenicoPioCovone/Progetto-SIS/actions/workflows/devsecops.yml/badge.svg)
Piattaforma web di assistenza tecnica condivisa da più aziende (**multi-tenant**), progettata e sviluppata seguendo il ciclo **Microsoft SDL** (modello PDCA), il framework **OWASP Secure Coding Practices** e la tassonomia del rischio **FITNESS**.

---

## 1. Preparazione del Gruppo e Governance SDL

Progetto sviluppato da un team di **2 studenti** applicando il principio di *Separation of Duties* (nessuna modifica di sicurezza arriva sul branch principale senza *Peer Code Review* incrociata):

* **Studente 1 (Security Architect & Backend Lead):** Specifica requisiti MoSCoW, Use/Misuse Cases, DFD/STRIDE, motore autorizzativo centralizzato PEP/PDP (`app/policy_engine.py`), autenticazione Argon2id/sessioni, logica ticket e Audit Logging.
* **Studente 2 (DevSecOps, DB & QA Lead):** Schema PostgreSQL e dati sintetici (`app/seed.py`), interfaccia HTML5/CSS3/Jinja2, containerizzazione hardened Docker/Compose, suite `pytest` (inclusi test di regressione), scansioni `Bandit`/`pip-audit` e procedura di Incident Response.

### Bug Bar (Criteri di Blocco per la Final Security Review)
* **Critical / High (Bloccanti):** accesso/modifica cross-tenant (IDOR), XSS eseguibile, SQL Injection, credenziali hardcoded o nei log, assenza CSRF, container `root`/`--privileged`, warning Bandit High o CVE note in `pip-audit`.
* **Medium (Condizionati):** mitigati ove nel perimetro o documentati formalmente nei **Rischi Residui**.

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
| **REQ-SEC-02** | Difesa Stored/Reflected XSS: commenti solo testo, auto-escaping Jinja2 (zero `\|safe`) e header `CSP: script-src 'none'`. | **Must** |
| **REQ-SEC-03** | Password protette con hashing lento `argon2-cffi` (Argon2id + salt individuale CSPRNG) e messaggi di login generici. | **Must** |
| **REQ-SEC-04** | Sessioni server-side con cookie `HttpOnly`/`SameSite=Lax`, rigenerazione al login e **Idle Timeout 15 min** (anti-TOCTOU). | **Must** |
| **REQ-SEC-05** | Difesa SQL Injection tramite query parametrizzate (SQLAlchemy) e validazione input lato server (`WTForms`). | **Must** |
| **REQ-SEC-06** | Token CSRF crittografico obbligatorio su tutte le operazioni mutative (`POST`). | **Must** |
| **REQ-SEC-07** | Error handling Fail-Secure (zero stack trace al client) e Audit Log JSON (*Accounting* AAA) privi di password o cookie. | **Must** |
| **REQ-SEC-08** | Segreti esterni al codice (`.env` in `.gitignore` e `.dockerignore`) e container hardening (`USER 1001`, `cap_drop: ALL`, `read_only`, rete privata). | **Must** |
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

```mermaid
flowchart LR
    CL(["👤 Cliente"])
    CT(["👤 Tecnico Aziendale"])
    DT(["👤 Tecnico di Reparto"])
    TA1(["🔴 Threat Actor 1<br/>Utente Altra Azienda / Ruolo"])
    TA2(["🔴 Threat Actor 2<br/>Attaccante XSS"])
    TA3(["🔴 Threat Actor 3<br/>Attaccante SQLi / Brute-Force"])

    subgraph SYS["Help Desk Multi-Azienda"]
        UC1(("UC1: Login & Logout"))
        UC2(("UC2: Aprire Ticket"))
        UC3(("UC3: Elencare / Leggere"))
        UC4(("UC4: Modificare & Commentare"))
        UC5(("UC5: Smistare / Prendere in Carico"))
        UC6(("UC6: Chiudere Ticket"))

        MC1(("MC1: Accesso / Modifica<br/>Cross-Azienda (IDOR)"))
        MC2(("MC2: Abuso Permessi<br/>Intra-Azienda / Ticket Chiuso"))
        MC3(("MC3: Iniezione Script<br/>nei Commenti (Stored XSS)"))
        MC4(("MC4: SQL Injection"))
        MC5(("MC5: Brute-Force, TOCTOU & CSRF"))

        SUC1(("SUC1: PEP/PDP con company_id<br/>da Sessione (Complete Mediation)"))
        SUC2(("SUC2: Auto-Escaping Jinja2<br/>& Header CSP"))
        SUC3(("SUC3: Query Parametrizzate<br/>& Validazione WTForms"))
        SUC4(("SUC4: Argon2id, Cookie Sicuri,<br/>Timeout 15m, CSRF & Audit"))
    end

    CL --> UC1 & UC2 & UC3 & UC4 & UC6
    CT --> UC1 & UC3 & UC4 & UC5 & UC6
    DT --> UC1 & UC3 & UC4 & UC5 & UC6

    UC1 -. "«include»" .-> SUC4
    UC1 -. "«include»" .-> SUC3
    UC2 -. "«include»" .-> SUC1
    UC3 -. "«include»" .-> SUC1 & SUC3
    UC4 -. "«include»" .-> SUC1 & SUC2
    UC5 -. "«include»" .-> SUC1
    UC6 -. "«include»" .-> SUC1

    TA1 --> MC1 & MC2
    TA2 --> MC3
    TA3 --> MC4 & MC5

    MC1 -. "«threat»" .-> UC3 & UC4 & UC6
    MC2 -. "«threat»" .-> UC4 & UC6
    MC3 -. "«threat»" .-> UC4
    MC4 -. "«threat»" .-> UC1 & UC3
    MC5 -. "«threat»" .-> UC1

    SUC1 -. "«mitigate»" .-> MC1 & MC2
    SUC2 -. "«mitigate»" .-> MC3
    SUC3 -. "«mitigate»" .-> MC4
    SUC4 -. "«mitigate»" .-> MC5
```

---

## 4. Architettura, DFD, ASR e Analisi STRIDE

### Architettura Multi-Container & Attack Surface Reduction (ASR)
L'applicazione è suddivisa in **2 container Docker** su una rete bridge privata (`internal-net`):
* **`helpdesk-web`** (`python:3.12-slim`, multi-stage build, `USER 1001`, `cap_drop: ALL`, `read_only: true` + `tmpfs /tmp`): esegue Flask + Gunicorn su `0.0.0.0:5000` (mappato su `8080`).
* **`helpdesk-db`** (`postgres:16-alpine`, Named Volume `pg_data`): **porta `5432` non esposta sull'host**, raggiungibile solo da `helpdesk-web`.

Applicando **ASR**, sono stati eliminati pannello Admin, upload file, debug mode, porte superflue e JavaScript client-side.

### Data Flow Diagram (DFD) e Trust Boundaries

```mermaid
flowchart LR
    EE["🖥️ Browser Utente<br/>(STRIDE: S, R)"]

    subgraph TB1["🚧 Trust Boundary 1: Client Non Fidato → Container Web"]
        P1(("⚙️ Auth & Session Manager<br/>(STRIDE: S, T, R, I, D, E)"))
        P2(("⚙️ Ticket Manager + PEP/PDP<br/>(STRIDE: S, T, R, I, D, E)"))
    end

    subgraph TB2["🚧 Trust Boundary 2: Rete Privata Docker (internal-net)"]
        DS1[("🗄️ PostgreSQL<br/>(STRIDE: T, R, I, D)")]
        DS2[("📜 Audit Log STDOUT<br/>(STRIDE: T, R, I)")]
    end

    EE -->|"DF1: Login / Cookie / Form + CSRF"| P1
    EE <-->|"DF2: Richieste Ticket / HTML Escaped + CSP"| P2
    P1 -->|"Identità verificata (user_id, company_id, role)"| P2
    P1 <-->|"DF3: Verifica Hash Argon2id (SQL Param.)"| DS1
    P2 <-->|"DF4: Query filtrate per company_id (SQL Param.)"| DS1
    P1 -.->|"DF5: Log Login/Logout/Timeout"| DS2
    P2 -.->|"DF6: Log Permit/Deny (403)"| DS2
```

### Analisi STRIDE e Valutazione Rischio ($R = P(T) \times I(A)$)

| Categoria STRIDE | Minaccia Principale | $R_{in}$ | Contromisura Adottata | $R_{res}$ |
| :--- | :--- | :---: | :--- | :---: |
| **S — Spoofing** | Indovinare password, session hijacking o riuso sessione inattiva (TOCTOU). | **9** *(3×3)* | Argon2id + salt individuale, cookie `HttpOnly`/`SameSite=Lax`, rigenerazione sessione, Idle Timeout 15 min, messaggi generici. | **3** *(1×3)* |
| **T — Tampering** | **Stored XSS** nei commenti, SQL Injection, modifica ticket chiusi, CSRF. | **9** *(3×3)* | Auto-escaping Jinja2 + `CSP: script-src 'none'`, query parametrizzate, token CSRF, Explicit Deny su `CLOSED`. | **3** *(1×3)* |
| **R — Repudiation** | Negazione di chiusure ticket o tentativi di accesso non autorizzati. | **4** *(2×2)* | Audit Log strutturati JSON (*Obligations* AAA) con timestamp, `user_id`, `company_id`, azione ed esito `PERMIT/DENY`. | **2** *(1×2)* |
| **I — Information Disclosure** | **Accesso cross-azienda (IDOR)** su `/tickets/<id>`, stack trace esposti, porta DB aperta. | **9** *(3×3)* | `company_id` estratto solo da sessione nel PEP/PDP + risposta `403` uniforme; error handler generici; porta DB non esposta. | **3** *(1×3)* |
| **D — Denial of Service** | Brute-force login / *Account Lockout DoS*, input enormi. | **4** *(2×2)* | Rate-limiting per IP (`LoginRateLimiter` in $\mathcal{O}(1)$ con `dict`/`deque`), limiti lunghezza WTForms e `MAX_CONTENT_LENGTH = 16 KB`. | **2** *(1×2)* |
| **E — Elevation of Privilege** | Modifica ticket di colleghi, accesso a reparti altrui, Container Escape come `root`. | **9** *(3×3)* | RBAC+ABAC con *Complete Mediation* e *Implicit Deny*; container `USER 1001`, `cap_drop: ALL`, `read_only: true`, `no-new-privileges`. | **3** *(1×3)* |

---

## 5. Evidenze di Verifica, Correzioni e Matrice RTM

### Risultati dei Controlli Automatizzati (`docs/evidences/`)
* **Test Funzionali, Sicurezza e Regressione (`pytest`):** **8/8 `PASSED`** — vedi [`docs/evidences/pytest_report.txt`](docs/evidences/pytest_report.txt).
* **Analisi Statica SAST (`Bandit`):** **0 vulnerabilità** su 982 righe di codice (`High: 0`, `Medium: 0`, `Low: 0`) — vedi [`docs/evidences/bandit_report.txt`](docs/evidences/bandit_report.txt).
* **Analisi Dipendenze SCA (`pip-audit`):** individuate **2 CVE reali** in `Flask 3.1.0` (`PYSEC-2026-1377` e `PYSEC-2026-2151`), sanate aggiornando a **`Flask 3.1.3`** con esito finale pulito (`No known vulnerabilities found`) — vedi [`pip_audit_before.txt`](docs/evidences/pip_audit_before.txt) e [`pip_audit_after.txt`](docs/evidences/pip_audit_after.txt).
* **Scansione Immagine Docker (`Trivy`):** `0 CRITICAL`; individuate e bonificate **7 CVE `HIGH` risolvibili** nei pacchetti Debian (`openssl`, `libssl3t64`, `libzstd1`) tramite `apt-get upgrade` nel `Dockerfile`, con triage del falso positivo SBOM su `setuptools` (versione reale `84.2.1`) — vedi [`trivy_before_fixable.txt`](docs/evidences/trivy_before_fixable.txt) e [`trivy_after_fixable.txt`](docs/evidences/trivy_after_fixable.txt).
* **Analisi Dinamica DAST (`OWASP ZAP`):** **`0 FAIL`**, **`63+ PASS`** (verificati a runtime CSP, CSRF, `HttpOnly`/`SameSite`, header anti-clickjacking e isolamento Spectre) — vedi [`zap_report.md`](docs/evidences/zap_report.md) e [`zap_summary.txt`](docs/evidences/zap_summary.txt).
### Correzione di Sicurezza con Test di Regressione
* **Difetto rilevato:** su `POST /tickets/new`, l'invio manipolato di un `department_id` di un'altra azienda veniva bloccato dalla validazione del form con `HTTP 200` senza invocare il PEP/PDP né generare un evento di audit `DENY`.
* **Fix applicato:** intercettazione esplicita in `app/__init__.py` (`ticket_create`) con delega immediata a `PolicyEnforcementPoint.enforce` → risposta **`HTTP 403 Forbidden`** + log `ACS_CREATE_TICKET: DENY`.
* **Test di regressione:** `test_tc_reg_01_regression_cross_tenant_department_on_ticket_create` in `tests/test_security_and_domain.py` (**PASSED**).

### Matrice di Tracciabilità (RTM: Misuso – Requisito – Contromisura – Test)

| ID Misuso | Requisito | Contromisura (File / Funzione) | Evidenza / Test |
| :--- | :--- | :--- | :--- |
| **MC-01** *(IDOR Cross-Azienda)* | `REQ-SEC-01`, `REQ-SEC-07` | `app/policy_engine.py` (`PolicyDecisionPoint.evaluate`), `app/ticket_service.py`, `app/__init__.py` (`ticket_create` fix) | `TC-SEC-01`, `TC-REG-01` (`pytest`) + **Demo Abuso 1** |
| **MC-02** *(Abuso Intra-Azienda / Chiusura)* | `REQ-SEC-01`, `REQ-SEC-07` | `app/policy_engine.py` (`PolicyEnforcementPoint.enforce`), `app/audit.py` | `TC-SEC-02`, `TC-FUNC-01` (`pytest`) |
| **MC-03** *(Stored XSS)* | `REQ-SEC-02`, `REQ-SEC-04` | `app/templates/ticket_detail.html` (Jinja2 auto-escape), `app/__init__.py` (`apply_security_headers` CSP) | `TC-SEC-03` (`pytest`) + **Demo Abuso 2** |
| **MC-04** *(SQL Injection)* | `REQ-SEC-05` | `app/auth_service.py`, `app/ticket_service.py` (SQLAlchemy parametrizzato), `app/forms.py` | `TC-SEC-04` (`pytest`), `Bandit` |
| **MC-05** *(Auth, TOCTOU, CSRF)* | `REQ-SEC-03`, `04`, `06`, `09` | `app/auth_service.py` (Argon2id, `LoginRateLimiter`, timeout 15m), `app/config.py`, `CSRFProtect` | `TC-SEC-05`, `TC-SEC-06` (`pytest`), `Bandit` |
| **Supply Chain & Container** | `REQ-SEC-08` | `Dockerfile` (multi-stage, `USER 1001`), `docker-compose.yml` (`cap_drop`, `read_only`, `internal-net`), `.dockerignore` | `pip_audit_after.txt`, `bandit_report.txt` |

---

## 6. Rischi Residui e Procedura di Incident Response

### Rischi Residui Accettati (Perimetro Demo Locale)
* **RR-01 — Assenza HTTPS/TLS e cookie `Secure` ($R_{res}=3$):** ambiente dimostrativo su `http://localhost:8080`. *In produzione:* reverse proxy TLS 1.3 + HSTS e `COOKIE_SECURE=true`.
* **RR-02 — Assenza MFA/FIDO2 ($R_{res}=6$):** fuori scope della demo base. *In produzione:* autenticazione a due fattori obbligatoria per i tecnici.
* **RR-03 — Rate-limiting in memoria locale ($R_{res}=2$):** valido per singola istanza. *In produzione:* store condiviso (Redis) o WAF.
* **RR-04 — Singolo nodo PostgreSQL ($R_{res}=3$):** SPOF locale noto. *In produzione:* replica Multi-AZ e backup automatici cifrati.

### Breve Procedura di Risposta agli Incidenti (5 Passi — Fase ACT SDL)
1. **Rilevamento:** analisi log JSON (`docker compose logs web`) filtrando eventi `DENY`, raffiche `AUTH_LOGIN` fallite o `500`.
2. **Contenimento:** revoca immediata delle sessioni compromesse lato server (`UPDATE user_sessions SET revoked = true WHERE user_id = ...;`) o isolamento del container (`docker compose stop web`).
3. **Eradicazione e Rotazione Segreti:** rotazione di `SECRET_KEY` e `POSTGRES_PASSWORD` in `.env`, applicazione della patch/aggiornamento dipendenze e aggiunta di un **test di regressione** in `tests/`.
4. **Ripristino:** riesecuzione di `pytest`, `Bandit` e `pip-audit` (verifica Bug Bar) e rebuild pulito (`docker compose up --build -d`).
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
Apri **`http://localhost:8080`** nel browser. Tutti gli utenti sintetici usano la password configurata in `DEMO_DEFAULT_PASSWORD` nel tuo `.env` (default di esempio: `DemoSicura2026!`).

### Account Sintetici Precaricati

| Username | Azienda | Ruolo | Reparto |
| :--- | :--- | :--- | :--- |
| `cliente_alpha1` / `cliente_alpha2` | Azienda Alpha | `CLIENT` | — |
| `tecnico_alpha` | Azienda Alpha | `COMPANY_TECH` | Tutti (Alpha) |
| `reparto_alpha_reti` / `reparto_alpha_app` | Azienda Alpha | `DEPT_TECH` | Reti / Applicativi |
| `cliente_beta1` / `tecnico_beta` | Azienda Beta | `CLIENT` / `COMPANY_TECH` | — / Tutti (Beta) |

### Scaletta Demo (1 Flusso Legittimo + 2 Abusi Respinti)
1. **Flusso Legittimo:** accedi come `cliente_alpha1` → apri un nuovo ticket scegliendo un reparto di Alpha → entra come `tecnico_alpha` (smista reparto o prendi in carico) → entra come `reparto_alpha_reti` → inserisci un commento di risoluzione e chiudi il ticket (`CLOSED`, storico read-only).
2. **Abuso 1 Respinto (Accesso Cross-Azienda / IDOR):** accedi come `cliente_beta1` (Azienda Beta) → verifica che nella lista compaia solo il ticket `#3` di Beta → forza manualmente l'URL `http://localhost:8080/tickets/1` (ticket di Alpha) → il server risponde **`403 — Accesso negato alla risorsa richiesta.`** e registra `ACS_READ_TICKET: DENY` nei log (`docker compose logs web`).
3. **Abuso 2 Respinto (Stored XSS nei Commenti):** accedi come `cliente_alpha1` → apri il ticket `#1` → inserisci come commento ``<script>alert('XSS')</script>`` → il testo viene salvato e mostrato **letteralmente come stringa innocua** senza eseguire alcuno script (protetto sia da auto-escaping Jinja2 sia da header `CSP: script-src 'none'`).

### Esecuzione dei Test e delle Scansioni di Sicurezza
```bash
docker run --rm -v "$(pwd):/app" -w /app python:3.12-slim sh -c '
pip install --no-cache-dir -q -r requirements-dev.txt
python -m pytest -v
bandit -r app wsgi.py
pip-audit -r requirements.txt
'
```