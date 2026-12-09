from dataclasses import dataclass
from enum import Enum

from app.audit import log_security_event
from app.exceptions import AuthorizationError
from app.models import (
    Department,
    ROLE_CLIENT,
    ROLE_COMPANY_TECH,
    ROLE_DEPT_TECH,
    STATUS_CLOSED,
    Ticket,
    User,
)


class Action(str, Enum):
    CREATE_TICKET = "CREATE_TICKET"
    READ_TICKET = "READ_TICKET"
    EDIT_TICKET = "EDIT_TICKET"
    COMMENT_TICKET = "COMMENT_TICKET"
    TAKE_CHARGE = "TAKE_CHARGE"
    ROUTE_DEPARTMENT = "ROUTE_DEPARTMENT"
    CLOSE_TICKET = "CLOSE_TICKET"


@dataclass(frozen=True)
class PolicyContext:
    """Attributi di contesto per la valutazione ABAC/RBAC (senza flag booleani)."""

    ticket: Ticket | None = None
    target_department: Department | None = None
    tech_comment_count: int = 0


class PolicyDecisionPoint:
    """PDP: valuta Request(Subject, Object, Action) con postura Implicit Deny."""

    @staticmethod
    def evaluate(subject: User, action: Action, ctx: PolicyContext) -> tuple[bool, str]:
        # 1. Azione di creazione ticket (nessun ticket preesistente)
        if action == Action.CREATE_TICKET:
            if subject.role != ROLE_CLIENT:
                return False, "Solo il ruolo CLIENT può aprire nuovi ticket."
            if ctx.target_department is None:
                return False, "Reparto di destinazione inesistente."
            if ctx.target_department.company_id != subject.company_id:
                return False, "Explicit Deny: reparto appartenente a un'altra azienda."
            return True, "Creazione ticket autorizzata."

        # 2. Tutte le altre azioni richiedono un ticket esistente
        ticket = ctx.ticket
        if ticket is None:
            return False, "Risorsa non trovata o non accessibile."

        # EXPLICIT DENY prioritario: isolamento rigoroso multi-tenant
        if ticket.company_id != subject.company_id:
            return False, "Explicit Deny: tentativo di accesso cross-azienda."

        # Lettura ticket
        if action == Action.READ_TICKET:
            if subject.role in (ROLE_CLIENT, ROLE_COMPANY_TECH):
                return True, "Lettura autorizzata nell'azienda."
            if subject.role == ROLE_DEPT_TECH and ticket.department_id == subject.department_id:
                return True, "Lettura autorizzata nel reparto."
            return False, "Implicit Deny: ticket fuori dal reparto del tecnico."

        # EXPLICIT DENY su qualsiasi operazione mutativa di un ticket già chiuso
        if ticket.status == STATUS_CLOSED:
            return False, "Explicit Deny: il ticket chiuso è immutabile."

        # Modifica titolo/descrizione (solo il CLIENT creatore)
        if action == Action.EDIT_TICKET:
            if subject.role == ROLE_CLIENT and ticket.creator_id == subject.id:
                return True, "Modifica consentita al creatore."
            return False, "Implicit Deny: solo il cliente creatore può modificare il ticket."

        # Inserimento commento
        if action == Action.COMMENT_TICKET:
            if subject.role == ROLE_CLIENT and ticket.creator_id == subject.id:
                return True, "Commento consentito al cliente creatore."
            if subject.role == ROLE_COMPANY_TECH:
                return True, "Commento consentito al tecnico aziendale."
            if subject.role == ROLE_DEPT_TECH and ticket.department_id == subject.department_id:
                return True, "Commento consentito al tecnico di reparto."
            return False, "Implicit Deny: commento non autorizzato per questo utente."

        # Presa in carico
        if action == Action.TAKE_CHARGE:
            if subject.role == ROLE_COMPANY_TECH:
                return True, "Presa in carico consentita al tecnico aziendale."
            if subject.role == ROLE_DEPT_TECH and ticket.department_id == subject.department_id:
                return True, "Presa in carico consentita al tecnico di reparto."
            return False, "Implicit Deny: presa in carico riservata ai tecnici abilitati."

        # Smistamento a un reparto della stessa azienda
        if action == Action.ROUTE_DEPARTMENT:
            if subject.role != ROLE_COMPANY_TECH:
                return False, "Implicit Deny: solo il tecnico aziendale può smistare reparti."
            if ctx.target_department is None or ctx.target_department.company_id != subject.company_id:
                return False, "Explicit Deny: reparto target non appartenente all'azienda."
            return True, "Smistamento reparto autorizzato."

        # Chiusura ticket con condizioni di dominio
        if action == Action.CLOSE_TICKET:
            if subject.role == ROLE_CLIENT and ticket.creator_id == subject.id:
                return True, "Chiusura consentita al cliente creatore."
            if subject.role == ROLE_COMPANY_TECH:
                if ticket.assigned_tech_id == subject.id and ctx.tech_comment_count >= 1:
                    return True, "Chiusura consentita al tecnico aziendale assegnatario."
                return False, "Serve presa in carico e almeno un commento tecnico prima di chiudere."
            if subject.role == ROLE_DEPT_TECH:
                if ticket.department_id == subject.department_id and ctx.tech_comment_count >= 1:
                    return True, "Chiusura consentita al tecnico di reparto."
                return False, "Serve appartenenza al reparto e almeno un commento tecnico."

        # Postura predefinita: Implicit Deny
        return False, "Implicit Deny: azione non riconosciuta."


class PolicyEnforcementPoint:
    """PEP: applica il verdetto del PDP (Complete Mediation) ed esegue l'Obligation di Audit."""

    @staticmethod
    def enforce(
        subject: User,
        action: Action,
        ctx: PolicyContext,
        client_ip: str | None = None,
    ) -> None:
        permitted, reason = PolicyDecisionPoint.evaluate(subject, action, ctx)
        resource_label = f"ticket:{ctx.ticket.id}" if ctx.ticket else "ticket:new_or_unknown"

        log_security_event(
            event=f"ACS_{action.value}",
            decision="PERMIT" if permitted else "DENY",
            user_id=subject.id,
            company_id=subject.company_id,
            role=subject.role,
            resource=resource_label,
            detail=reason,
            client_ip=client_ip,
        )

        if not permitted:
            # Messaggio uniforme anti-enumerazione verso il client
            raise AuthorizationError("Accesso negato alla risorsa richiesta.")