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

    # 1. Aziende
    alpha = Company(name="Azienda Alpha")
    beta = Company(name="Azienda Beta")
    db.session.add_all([alpha, beta])
    db.session.flush()

    # 2. Reparti interni per azienda
    alpha_reti = Department(company_id=alpha.id, name="Reti & Infrastruttura")
    alpha_app = Department(company_id=alpha.id, name="Applicativi Gestionali")
    beta_sys = Department(company_id=beta.id, name="Sistemi & Server")
    beta_sup = Department(company_id=beta.id, name="Supporto Postazioni")
    db.session.add_all([alpha_reti, alpha_app, beta_sys, beta_sup])
    db.session.flush()

    # 3. Utenti sintetici (ogni password riceve un salt individuale da Argon2id)
    users = [
        User(
            company_id=alpha.id,
            username="cliente_alpha1",
            display_name="Mario Rossi",
            password_hash=hash_password(demo_password),
            role=ROLE_CLIENT,
        ),
        User(
            company_id=alpha.id,
            username="cliente_alpha2",
            display_name="Giulia Bianchi",
            password_hash=hash_password(demo_password),
            role=ROLE_CLIENT,
        ),
        User(
            company_id=alpha.id,
            username="tecnico_alpha",
            display_name="Luca Verdi",
            password_hash=hash_password(demo_password),
            role=ROLE_COMPANY_TECH,
        ),
        User(
            company_id=alpha.id,
            department_id=alpha_reti.id,
            username="reparto_alpha_reti",
            display_name="Sara Neri",
            password_hash=hash_password(demo_password),
            role=ROLE_DEPT_TECH,
        ),
        User(
            company_id=alpha.id,
            department_id=alpha_app.id,
            username="reparto_alpha_app",
            display_name="Paolo Gialli",
            password_hash=hash_password(demo_password),
            role=ROLE_DEPT_TECH,
        ),
        User(
            company_id=beta.id,
            username="cliente_beta1",
            display_name="Marco Blu",
            password_hash=hash_password(demo_password),
            role=ROLE_CLIENT,
        ),
        User(
            company_id=beta.id,
            username="tecnico_beta",
            display_name="Anna Viola",
            password_hash=hash_password(demo_password),
            role=ROLE_COMPANY_TECH,
        ),
        User(
            company_id=beta.id,
            department_id=beta_sys.id,
            username="reparto_beta_sys",
            display_name="Franco Grigio",
            password_hash=hash_password(demo_password),
            role=ROLE_DEPT_TECH,
        ),
    ]
    db.session.add_all(users)
    db.session.flush()

    by_name = {u.username: u for u in users}

    # 4. Ticket iniziali per test immediati e demo
    t1 = Ticket(
        company_id=alpha.id,
        creator_id=by_name["cliente_alpha1"].id,
        department_id=alpha_reti.id,
        title="VPN aziendale lenta da sede remota",
        description="Da questa mattina la connessione VPN verso il server interno cade ogni 10 minuti.",
        status=STATUS_OPEN,
    )
    t2 = Ticket(
        company_id=alpha.id,
        creator_id=by_name["cliente_alpha2"].id,
        department_id=alpha_app.id,
        title="Errore esportazione fatture mensili",
        description="Il gestionale restituisce timeout quando esporto il riepilogo del trimestre.",
        status=STATUS_OPEN,
    )
    t3 = Ticket(
        company_id=beta.id,
        creator_id=by_name["cliente_beta1"].id,
        department_id=beta_sys.id,
        title="Aggiornamento certificato server Beta",
        description="Richiesta verifica scadenza certificato interno sul server di staging Beta.",
        status=STATUS_OPEN,
    )
    db.session.add_all([t1, t2, t3])
    db.session.flush()

    db.session.add(
        Comment(
            ticket_id=t1.id,
            author_id=by_name["cliente_alpha1"].id,
            body="Allego nota: il problema si verifica sia da fibra sia da hotspot.",
        )
    )
    db.session.commit()


if __name__ == "__main__":
    app = create_app()
    with app.app_context():
        seed_database()