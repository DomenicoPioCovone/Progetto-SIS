from sqlalchemy import func, select

from app.models import (
    ALLOWED_STATUSES,
    Comment,
    Department,
    ROLE_DEPT_TECH,
    STATUS_CLOSED,
    STATUS_IN_PROGRESS,
    STATUS_OPEN,
    TECH_ROLES,
    Ticket,
    User,
    db,
    utc_now,
)
from app.policy_engine import Action, PolicyContext, PolicyDecisionPoint, PolicyEnforcementPoint


# ---------- QUERY PURE (CQS: Answer - nessun effetto collaterale) ----------

def list_company_departments(user: User) -> list[Department]:
    """Restituisce esclusivamente i reparti dell'azienda dell'utente autenticato."""
    stmt = (
        select(Department)
        .where(Department.company_id == user.company_id)
        .order_by(Department.name.asc())
    )
    return list(db.session.execute(stmt).scalars().all())


def list_accessible_tickets(user: User, status_filter: str | None = None) -> list[Ticket]:
    """Elenca solo i ticket accessibili al ruolo e all'azienda dell'utente."""
    stmt = select(Ticket).where(Ticket.company_id == user.company_id)

    if user.role == ROLE_DEPT_TECH:
        stmt = stmt.where(Ticket.department_id == user.department_id)

    if status_filter and status_filter in ALLOWED_STATUSES:
        stmt = stmt.where(Ticket.status == status_filter)

    stmt = stmt.order_by(Ticket.created_at.desc())
    return list(db.session.execute(stmt).scalars().all())


def count_tech_comments(ticket_id: int) -> int:
    stmt = (
        select(func.count(Comment.id))
        .join(User, Comment.author_id == User.id)
        .where(Comment.ticket_id == ticket_id, User.role.in_(TECH_ROLES))
    )
    return int(db.session.execute(stmt).scalar_one())


def get_ticket_detail(user: User, ticket_id: int, client_ip: str) -> Ticket:
    """Recupera il ticket passando obbligatoriamente dal PEP/PDP (Complete Mediation)."""
    ticket = db.session.get(Ticket, ticket_id)
    PolicyEnforcementPoint.enforce(
        subject=user,
        action=Action.READ_TICKET,
        ctx=PolicyContext(ticket=ticket),
        client_ip=client_ip,
    )
    return ticket


def get_ui_permissions(user: User, ticket: Ticket) -> dict[str, bool]:
    """Calcola in sola lettura quali pulsanti mostrare nella UI (il server ri-verifica sempre)."""
    tech_count = count_tech_comments(ticket.id)
    ctx = PolicyContext(ticket=ticket, tech_comment_count=tech_count)
    return {
        "can_edit": PolicyDecisionPoint.evaluate(user, Action.EDIT_TICKET, ctx)[0],
        "can_comment": PolicyDecisionPoint.evaluate(user, Action.COMMENT_TICKET, ctx)[0],
        "can_take_charge": PolicyDecisionPoint.evaluate(user, Action.TAKE_CHARGE, ctx)[0],
        "can_route": (
            ticket.status != STATUS_CLOSED
            and ticket.company_id == user.company_id
            and user.role == "COMPANY_TECH"
        ),
        "can_close": PolicyDecisionPoint.evaluate(user, Action.CLOSE_TICKET, ctx)[0],
        "tech_comment_count": tech_count,
    }


# ---------- COMANDI (CQS: Do - modificano lo stato dopo verifica PEP/PDP) ----------

def create_ticket(
    user: User,
    title: str,
    description: str,
    department_id: int,
    client_ip: str,
) -> int:
    target_dept = db.session.get(Department, department_id)
    PolicyEnforcementPoint.enforce(
        subject=user,
        action=Action.CREATE_TICKET,
        ctx=PolicyContext(target_department=target_dept),
        client_ip=client_ip,
    )

    # company_id e creator_id derivati SOLO dall'identità autenticata lato server
    ticket = Ticket(
        company_id=user.company_id,
        creator_id=user.id,
        department_id=target_dept.id,
        title=title.strip(),
        description=description.strip(),
        status=STATUS_OPEN,
    )
    db.session.add(ticket)
    db.session.commit()
    return ticket.id


def edit_ticket_description(
    user: User,
    ticket_id: int,
    title: str,
    description: str,
    client_ip: str,
) -> None:
    ticket = db.session.get(Ticket, ticket_id)
    PolicyEnforcementPoint.enforce(
        subject=user,
        action=Action.EDIT_TICKET,
        ctx=PolicyContext(ticket=ticket),
        client_ip=client_ip,
    )
    ticket.title = title.strip()
    ticket.description = description.strip()
    db.session.commit()


def add_comment(user: User, ticket_id: int, body: str, client_ip: str) -> None:
    ticket = db.session.get(Ticket, ticket_id)
    PolicyEnforcementPoint.enforce(
        subject=user,
        action=Action.COMMENT_TICKET,
        ctx=PolicyContext(ticket=ticket),
        client_ip=client_ip,
    )
    comment = Comment(
        ticket_id=ticket.id,
        author_id=user.id,
        body=body.strip(),
    )
    db.session.add(comment)
    db.session.commit()


def take_charge_ticket(user: User, ticket_id: int, client_ip: str) -> None:
    ticket = db.session.get(Ticket, ticket_id)
    PolicyEnforcementPoint.enforce(
        subject=user,
        action=Action.TAKE_CHARGE,
        ctx=PolicyContext(ticket=ticket),
        client_ip=client_ip,
    )
    ticket.assigned_tech_id = user.id
    ticket.status = STATUS_IN_PROGRESS
    db.session.commit()


def route_ticket_to_department(
    user: User,
    ticket_id: int,
    department_id: int,
    client_ip: str,
) -> None:
    ticket = db.session.get(Ticket, ticket_id)
    target_dept = db.session.get(Department, department_id)
    PolicyEnforcementPoint.enforce(
        subject=user,
        action=Action.ROUTE_DEPARTMENT,
        ctx=PolicyContext(ticket=ticket, target_department=target_dept),
        client_ip=client_ip,
    )
    ticket.department_id = target_dept.id
    ticket.assigned_tech_id = None
    ticket.status = STATUS_IN_PROGRESS
    db.session.commit()


def close_ticket(user: User, ticket_id: int, client_ip: str) -> None:
    ticket = db.session.get(Ticket, ticket_id)
    tech_count = count_tech_comments(ticket.id) if ticket is not None else 0
    PolicyEnforcementPoint.enforce(
        subject=user,
        action=Action.CLOSE_TICKET,
        ctx=PolicyContext(ticket=ticket, tech_comment_count=tech_count),
        client_ip=client_ip,
    )
    ticket.status = STATUS_CLOSED
    ticket.closed_at = utc_now()
    db.session.commit()