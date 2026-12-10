import os
import time
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from app import create_app
from app.auth_service import hash_password
from app.models import (
    Comment,
    Company,
    Department,
    ROLE_CLIENT,
    ROLE_COMPANY_TECH,
    ROLE_DEPT_TECH,
    STATUS_OPEN,
    Ticket,
    User,
    db,
)


def seed_database() -> None:
    """Crea tabelle e popola dati sintetici in modo idempotente (nessun duplicato al riavvio)."""
    demo_password = os.environ.get("DEMO_DEFAULT_PASSWORD")
    if not demo_password:
        raise RuntimeError("DEMO_DEFAULT_PASSWORD mancante nel file .env")

    # Attesa breve se PostgreSQL sta completando il boot
    for _ in range(10):
        try:
            db.create_all()
            break
        except OperationalError:
            time.sleep(2)
    else:
        raise RuntimeError("Impossibile connettersi a PostgreSQL.")

    if db.session.execute(select(Company)).first() is not None:
        return

    # 1. Aziende (Tenant isolati)
    neapolis = Company(name="Neapolis Logistic")
    medtech = Company(name="Vesuvio MedTech")
    db.session.add_all([neapolis, medtech])
    db.session.flush()

    # 2. Reparti interni per azienda
    neapolis_cloud = Department(company_id=neapolis.id, name="Infrastruttura Cloud")
    neapolis_log = Department(company_id=neapolis.id, name="Logistica & Magazzino IT")
    medtech_sec = Department(company_id=medtech.id, name="Sicurezza & Dispositivi")
    medtech_sup = Department(company_id=medtech.id, name="Supporto Clinico IT")
    db.session.add_all([neapolis_cloud, neapolis_log, medtech_sec, medtech_sup])
    db.session.flush()

    # 3. Utenti sintetici (ogni password riceve un salt individuale da Argon2id)
    users = [
        User(
            company_id=neapolis.id,
            username="d.covone",
            display_name="Domenico Pio Covone",
            password_hash=hash_password(demo_password),
            role=ROLE_CLIENT,
        ),
        User(
            company_id=neapolis.id,
            username="m.esposito",
            display_name="Martina Esposito",
            password_hash=hash_password(demo_password),
            role=ROLE_CLIENT,
        ),
        User(
            company_id=neapolis.id,
            username="tech.neapolis",
            display_name="Salvatore Prevete",
            password_hash=hash_password(demo_password),
            role=ROLE_COMPANY_TECH,
        ),
        User(
            company_id=neapolis.id,
            department_id=neapolis_cloud.id,
            username="cloud.neapolis",
            display_name="Chiara De Luca",
            password_hash=hash_password(demo_password),
            role=ROLE_DEPT_TECH,
        ),
        User(
            company_id=neapolis.id,
            department_id=neapolis_log.id,
            username="logistica.neapolis",
            display_name="Antonio Russo",
            password_hash=hash_password(demo_password),
            role=ROLE_DEPT_TECH,
        ),
        User(
            company_id=medtech.id,
            username="l.ferrara",
            display_name="Lorenzo Ferrara",
            password_hash=hash_password(demo_password),
            role=ROLE_CLIENT,
        ),
        User(
            company_id=medtech.id,
            username="tech.medtech",
            display_name="Elena Romano",
            password_hash=hash_password(demo_password),
            role=ROLE_COMPANY_TECH,
        ),
        User(
            company_id=medtech.id,
            department_id=medtech_sec.id,
            username="sec.medtech",
            display_name="Gennaro Conti",
            password_hash=hash_password(demo_password),
            role=ROLE_DEPT_TECH,
        ),
    ]
    db.session.add_all(users)
    db.session.flush()

    by_name = {u.username: u for u in users}

    # 4. Ticket iniziali realistici per test e demo
    t1 = Ticket(
        company_id=neapolis.id,
        creator_id=by_name["d.covone"].id,
        department_id=neapolis_cloud.id,
        title="Errore sincronizzazione lettori barcode",
        description="Da questa mattina i terminali portatili del magazzino centrale perdono la sincronizzazione con il gateway cloud ogni 10 minuti.",
        status=STATUS_OPEN,
    )
    t2 = Ticket(
        company_id=neapolis.id,
        creator_id=by_name["m.esposito"].id,
        department_id=neapolis_log.id,
        title="Timeout generazione bolle di spedizione",
        description="Il portale logistico restituisce timeout durante l'esportazione massiva delle bolle di consegna giornaliere.",
        status=STATUS_OPEN,
    )
    t3 = Ticket(
        company_id=medtech.id,
        creator_id=by_name["l.ferrara"].id,
        department_id=medtech_sec.id,
        title="Rinnovo certificato portale clinico",
        description="Richiesta verifica e rinnovo del certificato TLS interno sul portale diagnostico Vesuvio MedTech.",
        status=STATUS_OPEN,
    )
    db.session.add_all([t1, t2, t3])
    db.session.flush()

    db.session.add(
        Comment(
            ticket_id=t1.id,
            author_id=by_name["d.covone"].id,
            body="Allego nota operativa: il problema si verifica sia sulla rete Wi-Fi di magazzino sia in 5G.",
        )
    )
    db.session.commit()


if __name__ == "__main__":
    app = create_app()
    with app.app_context():
        seed_database()