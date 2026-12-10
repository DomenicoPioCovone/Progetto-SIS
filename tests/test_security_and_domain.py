from datetime import timedelta
from sqlalchemy import select

from app.auth_service import hash_password
from app.models import Department, STATUS_CLOSED, Ticket, User, UserSession, db, utc_now
from tests.conftest import extract_csrf, login_as


def test_tc_func_01_legitimate_ticket_lifecycle(app, client):
    """TC-FUNC-01: Flusso legittimo completo (apertura -> presa in carico -> smistamento -> commento -> chiusura)."""
    # 1. Cliente Alpha apre un nuovo ticket
    resp = login_as(client, "cliente_alpha1")
    assert resp.status_code == 200
    assert "Azienda Alpha" in resp.get_data(as_text=True)

    page = client.get("/tickets/new").get_data(as_text=True)
    csrf = extract_csrf(page)
    with app.app_context():
        dept_app = db.session.execute(
            select(Department).where(Department.name == "Applicativi Gestionali")
        ).scalar_one()
        dept_app_id = dept_app.id
        dept_reti_id = db.session.execute(
            select(Department).where(Department.name == "Reti & Infrastruttura")
        ).scalar_one().id

    resp_create = client.post(
        "/tickets/new",
        data={
            "title": "Stampante rete ufficio bloccata",
            "department_id": dept_app_id,
            "description": "La stampante al piano 2 non risponde ai ping interni.",
            "csrf_token": csrf,
        },
        follow_redirects=True,
    )
    assert resp_create.status_code == 200
    assert "Ticket aperto correttamente." in resp_create.get_data(as_text=True)

    with app.app_context():
        ticket = db.session.execute(
            select(Ticket).where(Ticket.title == "Stampante rete ufficio bloccata")
        ).scalar_one()
        ticket_id = ticket.id

    # 2. Tecnico Aziendale Alpha smista al reparto Reti
    login_as(client, "tecnico_alpha")
    detail_html = client.get(f"/tickets/{ticket_id}").get_data(as_text=True)
    csrf = extract_csrf(detail_html)
    resp_route = client.post(
        f"/tickets/{ticket_id}/route",
        data={"department_id": dept_reti_id, "csrf_token": csrf},
        follow_redirects=True,
    )
    assert resp_route.status_code == 200
    assert "Reti &amp; Infrastruttura" in resp_route.get_data(as_text=True)

    # 3. Tecnico di Reparto Reti commenta e chiude il ticket
    login_as(client, "reparto_alpha_reti")
    detail_html = client.get(f"/tickets/{ticket_id}").get_data(as_text=True)
    csrf = extract_csrf(detail_html)
    resp_comment = client.post(
        f"/tickets/{ticket_id}/comments",
        data={"body": "Riavviato print spooler, stampante ripristinata.", "csrf_token": csrf},
        follow_redirects=True,
    )
    assert resp_comment.status_code == 200

    csrf = extract_csrf(resp_comment.get_data(as_text=True))
    resp_close = client.post(
        f"/tickets/{ticket_id}/close",
        data={"csrf_token": csrf},
        follow_redirects=True,
    )
    assert resp_close.status_code == 200
    assert "Ticket chiuso definitivamente." in resp_close.get_data(as_text=True)

    # 4. Dopo la chiusura, qualsiasi nuovo commento è bloccato (Explicit Deny -> 403)
    with app.app_context():
        assert db.session.get(Ticket, ticket_id).status == STATUS_CLOSED
    resp_after_close = client.post(
        f"/tickets/{ticket_id}/comments",
        data={"body": "Tentativo modifica dopo chiusura", "csrf_token": csrf},
    )
    assert resp_after_close.status_code == 403


def test_tc_sec_01_cross_tenant_access_denied(client):
    """TC-SEC-01 (Abuso Demo 1): Utente Azienda Beta non può leggere né modificare ticket Azienda Alpha."""
    login_as(client, "cliente_beta1")

    # Elenco: non deve mai apparire il titolo del ticket #1 di Alpha
    list_html = client.get("/tickets").get_data(as_text=True)
    assert "VPN aziendale lenta" not in list_html
    assert "Aggiornamento certificato server Beta" in list_html

    # Accesso diretto via URL (IDOR) -> 403 uniforme senza rivelare dettagli
    resp_get = client.get("/tickets/1")
    assert resp_get.status_code == 403
    assert "VPN aziendale lenta" not in resp_get.get_data(as_text=True)

    # Tentativo commento e chiusura cross-tenant -> 403
    csrf = extract_csrf(client.get("/tickets/3").get_data(as_text=True))
    resp_comment = client.post(
        "/tickets/1/comments",
        data={"body": "Commento cross-azienda illegale", "csrf_token": csrf},
    )
    assert resp_comment.status_code == 403

    resp_close = client.post("/tickets/1/close", data={"csrf_token": csrf})
    assert resp_close.status_code == 403


def test_tc_sec_02_intra_company_privilege_boundaries(client):
    """TC-SEC-02: Rispetto confini interni (Cliente su ticket altrui, Reparto errato, chiusura senza commento)."""
    # Cliente Alpha 1 vede ticket #2 (di Cliente Alpha 2), ma NON può modificarlo/commentarlo/chiuderlo
    login_as(client, "cliente_alpha1")
    resp_read = client.get("/tickets/2")
    assert resp_read.status_code == 200
    csrf = extract_csrf(resp_read.get_data(as_text=True))

    assert client.post(
        "/tickets/2/comments",
        data={"body": "Non dovrei poter commentare", "csrf_token": csrf},
    ).status_code == 403
    assert client.post("/tickets/2/close", data={"csrf_token": csrf}).status_code == 403

    # Tecnico Reparto Applicativi NON può vedere il ticket #1 (assegnato al reparto Reti)
    login_as(client, "reparto_alpha_app")
    assert client.get("/tickets/1").status_code == 403

    # Tecnico Aziendale NON può chiudere il ticket #1 senza prima prenderlo in carico e commentare
    login_as(client, "tecnico_alpha")
    csrf = extract_csrf(client.get("/tickets/1").get_data(as_text=True))
    assert client.post("/tickets/1/close", data={"csrf_token": csrf}).status_code == 403


def test_tc_sec_03_stored_xss_neutralized_and_csp_present(client):
    """TC-SEC-03 (Abuso Demo 2): Payload <script> in un commento salvato e reso come testo innocuo + CSP."""
    login_as(client, "cliente_alpha1")
    csrf = extract_csrf(client.get("/tickets/1").get_data(as_text=True))

    xss_payload = "<script>alert('XSS')</script>"
    resp = client.post(
        "/tickets/1/comments",
        data={"body": xss_payload, "csrf_token": csrf},
        follow_redirects=True,
    )
    html = resp.get_data(as_text=True)

    assert resp.status_code == 200
    # Lo script grezzo NON deve comparire come tag eseguibile, ma codificato come entità HTML
    assert xss_payload not in html
    assert "&lt;script&gt;alert(&#39;XSS&#39;)&lt;/script&gt;" in html
    # Header difensivi Defense-in-Depth
    assert "script-src 'none'" in resp.headers.get("Content-Security-Policy", "")
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"


def test_tc_sec_04_sql_injection_blocked(client):
    """TC-SEC-04: Query parametrizzate neutralizzano SQL Injection su login e filtri."""
    resp = login_as(client, "' OR 1=1 --", "qualsiasi_password")
    assert "Credenziali non valide." in resp.get_data(as_text=True)
    assert "Azienda Alpha" not in resp.get_data(as_text=True)

    # Filtro stato manipolato
    login_as(client, "cliente_alpha1")
    resp_filter = client.get("/tickets?status=OPEN' OR '1'='1")
    assert resp_filter.status_code == 200
    assert "Aggiornamento certificato server Beta" not in resp_filter.get_data(as_text=True)


def test_tc_sec_05_auth_hashing_session_timeout_and_ratelimit(app, client):
    """TC-SEC-05: Salt individuale Argon2id, cookie HttpOnly/SameSite, Idle Timeout TOCTOU e rate-limit."""
    # 1. Stessa password -> due hash Argon2id diversi (salt individuale CSPRNG)
    h1 = hash_password("PasswordUguale2026!")
    h2 = hash_password("PasswordUguale2026!")
    assert h1.startswith("$argon2id$")
    assert h1 != h2

    # 2. Cookie di sessione con HttpOnly e SameSite=Lax
    resp_login = login_as(client, "cliente_alpha1")
    set_cookie = resp_login.headers.get("Set-Cookie", "")
    # Verifichiamo sul cookie della risposta precedente o tramite configurazione app
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["SESSION_COOKIE_SAMESITE"] == "Lax"

    # 3. Simulazione inattività > 15 minuti (TOCTOU) -> sessione revocata
    with app.app_context():
        active_sess = db.session.execute(select(UserSession)).scalar_one()
        active_sess.last_seen_at = utc_now() - timedelta(minutes=20)
        db.session.commit()
        sid = active_sess.id

    resp_expired = client.get("/tickets", follow_redirects=True)
    assert "Sessione scaduta per inattività" in resp_expired.get_data(as_text=True)
    with app.app_context():
        assert db.session.get(UserSession, sid).revoked is True

    # 4. Rate-limiting dopo 5 errori -> 429 senza bloccare definitivamente l'account
    for _ in range(5):
        login_as(client, "cliente_alpha1", "PasswordSbagliata!")
    resp_6 = login_as(client, "cliente_alpha1", "PasswordSbagliata!")
    assert resp_6.status_code == 429


def test_tc_sec_06_csrf_protection_enforced(client):
    """TC-SEC-06: Qualsiasi richiesta POST senza token CSRF viene respinta con HTTP 400."""
    login_as(client, "cliente_alpha1")
    resp = client.post("/tickets/1/comments", data={"body": "Tentativo senza token CSRF"})
    assert resp.status_code == 400


def test_tc_reg_01_regression_cross_tenant_department_on_ticket_create(app, client):
    """TC-REG-01 (Regression Test): Forzare un reparto di Azienda Beta in POST /tickets/new deve dare 403."""
    login_as(client, "cliente_alpha1")
    csrf = extract_csrf(client.get("/tickets/new").get_data(as_text=True))

    with app.app_context():
        beta_dept = db.session.execute(
            select(Department).where(Department.name == "Sistemi & Server")
        ).scalar_one()
        beta_dept_id = beta_dept.id

    resp = client.post(
        "/tickets/new",
        data={
            "title": "Ticket manipolato verso reparto Beta",
            "department_id": beta_dept_id,
            "description": "Tentativo di associare un ticket Alpha a un reparto di Beta.",
            "csrf_token": csrf,
        },
    )
    assert resp.status_code == 403

    assert resp.status_code == 403
def test_tc_sec_07_audit_log_sha256_hash_chain_tamper_detection():
    """Verifica integrità della catena SHA-256 dei log e rilevamento manomissioni."""
    import copy
    from app.audit import log_security_event, verify_audit_chain

    e1 = log_security_event("AUTH_LOGIN", "PERMIT", user_id=1, company_id=1, role="CLIENT")
    e2 = log_security_event("ACS_READ_TICKET", "DENY", user_id=1, company_id=1, resource="ticket:99")
    e3 = log_security_event("ACS_CLOSE_TICKET", "PERMIT", user_id=1, company_id=1, resource="ticket:1")

    chain = [e1, e2, e3]
    assert len(e1["entry_hash"]) == 64
    assert e2["prev_hash"] == e1["entry_hash"]
    assert e3["prev_hash"] == e2["entry_hash"]
    assert verify_audit_chain(chain) is True

    # Manomissione di un campo (es. un attaccante prova a cambiare DENY in PERMIT)
    tampered = copy.deepcopy(chain)
    tampered[1]["decision"] = "PERMIT"
    assert verify_audit_chain(tampered) is False

    # Cancellazione della riga centrale dalla sequenza
    assert verify_audit_chain([e1, e3]) is False