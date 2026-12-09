from functools import wraps
from flask import Flask, flash, g, redirect, render_template, request, session, url_for
from flask_wtf.csrf import CSRFError, CSRFProtect

from app.audit import log_security_event
from app.auth_service import authenticate_user, resolve_active_user, revoke_session
from app.config import Config
from app.exceptions import AuthenticationError, AuthorizationError, RateLimitError
from app.forms import (
    CommentForm,
    EmptyActionForm,
    LoginForm,
    RouteDepartmentForm,
    TicketCreateForm,
    TicketEditForm,
)
from app.models import ALLOWED_STATUSES, ROLE_CLIENT, db
from app.ticket_service import (
    add_comment,
    close_ticket,
    create_ticket,
    edit_ticket_description,
    get_ticket_detail,
    get_ui_permissions,
    list_accessible_tickets,
    list_company_departments,
    route_ticket_to_department,
    take_charge_ticket,
)

csrf = CSRFProtect()


def _client_ip() -> str:
    return request.remote_addr or "unknown"


def login_required(view_func):
    """PEP di autenticazione: verifica sessione server-side e timeout ad ogni richiesta."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        try:
            g.current_user = resolve_active_user(
                session_id=session.get("sid"),
                idle_timeout=Config.SESSION_IDLE_TIMEOUT,
                client_ip=_client_ip(),
            )
        except AuthenticationError as err:
            session.clear()
            flash(str(err), "error")
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)

    return wrapped


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    if test_config:
        app.config.from_mapping(test_config)
    else:
        app.config.from_object(Config)

    db.init_app(app)
    csrf.init_app(app)

    # Header di sicurezza HTTP (Defense in Depth contro XSS, clickjacking e cache dati)
    @app.after_request
    def apply_security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'none'; style-src 'self'; "
            "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=(), payment=()"
        response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        return response

    @app.context_processor
    def inject_globals():
        return {
            "current_user": getattr(g, "current_user", None),
            "logout_form": EmptyActionForm(),
        }

    # --- Gestori errori sicuri (zero stack trace o dettagli DB esposti al client) ---
    @app.errorhandler(AuthorizationError)
    def handle_authz_error(err):
        return render_template("error.html", code=403, message=str(err)), 403

    @app.errorhandler(RateLimitError)
    def handle_rate_limit(err):
        return render_template("error.html", code=429, message=str(err)), 429

    @app.errorhandler(CSRFError)
    def handle_csrf_error(_err):
        log_security_event(
            event="CSRF_VIOLATION",
            decision="DENY",
            detail="Token CSRF mancante o non valido",
            client_ip=_client_ip(),
        )
        return render_template("error.html", code=400, message="Richiesta non valida o scaduta."), 400

    @app.errorhandler(404)
    def handle_not_found(_err):
        return render_template("error.html", code=404, message="Pagina non trovata."), 404

    @app.errorhandler(500)
    def handle_internal_error(_err):
        log_security_event(
            event="INTERNAL_ERROR",
            decision="DENY",
            detail="Errore interno gestito in modalità Fail-Secure",
            client_ip=_client_ip(),
        )
        return render_template("error.html", code=500, message="Errore interno del servizio."), 500

    # --- Rotte Autenticazione ---
    @app.route("/")
    def index():
        if session.get("sid"):
            return redirect(url_for("tickets_list"))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        form = LoginForm()
        if form.validate_on_submit():
            try:
                _user, sid = authenticate_user(
                    username=form.username.data,
                    plain_password=form.password.data,
                    client_ip=_client_ip(),
                )
                session.clear()
                session["sid"] = sid
                flash("Accesso effettuato con successo.", "success")
                return redirect(url_for("tickets_list"))
            except AuthenticationError as err:
                flash(str(err), "error")
        return render_template("login.html", form=form)

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        form = EmptyActionForm()
        if form.validate_on_submit():
            revoke_session(session.get("sid"), client_ip=_client_ip())
            session.clear()
            flash("Disconnessione completata.", "success")
        return redirect(url_for("login"))

    # --- Rotte Funzioni di Dominio (Ticket) ---
    @app.route("/tickets")
    @login_required
    def tickets_list():
        status_filter = request.args.get("status", "").strip().upper()
        if status_filter not in ALLOWED_STATUSES:
            status_filter = None
        tickets = list_accessible_tickets(g.current_user, status_filter=status_filter)
        return render_template(
            "tickets_list.html",
            tickets=tickets,
            status_filter=status_filter,
            can_create=(g.current_user.role == ROLE_CLIENT),
        )

    @app.route("/tickets/new", methods=["GET", "POST"])
    @login_required
    def ticket_create():
        if g.current_user.role != ROLE_CLIENT:
            raise AuthorizationError("Accesso negato alla risorsa richiesta.")

        departments = list_company_departments(g.current_user)
        valid_dept_ids = {d.id for d in departments}
        form = TicketCreateForm()
        form.department_id.choices = [(d.id, d.name) for d in departments]

        # FIX SICUREZZA: se un client forza un reparto altrui via POST, delega al PEP/PDP (403 + Audit Log)
        if request.method == "POST":
            raw_dept_id = request.form.get("department_id", type=int)
            if raw_dept_id is not None and raw_dept_id not in valid_dept_ids:
                create_ticket(
                    user=g.current_user,
                    title=request.form.get("title", ""),
                    description=request.form.get("description", ""),
                    department_id=raw_dept_id,
                    client_ip=_client_ip(),
                )

        if form.validate_on_submit():
            ticket_id = create_ticket(
                user=g.current_user,
                title=form.title.data,
                description=form.description.data,
                department_id=form.department_id.data,
                client_ip=_client_ip(),
            )
            flash("Ticket aperto correttamente.", "success")
            return redirect(url_for("ticket_detail", ticket_id=ticket_id))

        return render_template("ticket_create.html", form=form)

    @app.route("/tickets/<int:ticket_id>")
    @login_required
    def ticket_detail(ticket_id: int):
        ticket = get_ticket_detail(g.current_user, ticket_id, client_ip=_client_ip())
        perms = get_ui_permissions(g.current_user, ticket)

        edit_form = TicketEditForm(title=ticket.title, description=ticket.description)
        comment_form = CommentForm()
        action_form = EmptyActionForm()

        route_form = RouteDepartmentForm(department_id=ticket.department_id)
        departments = list_company_departments(g.current_user)
        route_form.department_id.choices = [(d.id, d.name) for d in departments]

        return render_template(
            "ticket_detail.html",
            ticket=ticket,
            perms=perms,
            edit_form=edit_form,
            comment_form=comment_form,
            route_form=route_form,
            action_form=action_form,
        )

    @app.route("/tickets/<int:ticket_id>/edit", methods=["POST"])
    @login_required
    def ticket_edit(ticket_id: int):
        form = TicketEditForm()
        if not form.validate_on_submit():
            flash("Dati di modifica non validi.", "error")
            return redirect(url_for("ticket_detail", ticket_id=ticket_id))

        edit_ticket_description(
            user=g.current_user,
            ticket_id=ticket_id,
            title=form.title.data,
            description=form.description.data,
            client_ip=_client_ip(),
        )
        flash("Ticket aggiornato.", "success")
        return redirect(url_for("ticket_detail", ticket_id=ticket_id))

    @app.route("/tickets/<int:ticket_id>/comments", methods=["POST"])
    @login_required
    def ticket_comment(ticket_id: int):
        form = CommentForm()
        if not form.validate_on_submit():
            flash("Il commento deve contenere tra 2 e 2000 caratteri.", "error")
            return redirect(url_for("ticket_detail", ticket_id=ticket_id))

        add_comment(
            user=g.current_user,
            ticket_id=ticket_id,
            body=form.body.data,
            client_ip=_client_ip(),
        )
        flash("Commento aggiunto allo storico.", "success")
        return redirect(url_for("ticket_detail", ticket_id=ticket_id))

    @app.route("/tickets/<int:ticket_id>/take-charge", methods=["POST"])
    @login_required
    def ticket_take_charge(ticket_id: int):
        form = EmptyActionForm()
        if form.validate_on_submit():
            take_charge_ticket(g.current_user, ticket_id, client_ip=_client_ip())
            flash("Ticket preso in carico.", "success")
        return redirect(url_for("ticket_detail", ticket_id=ticket_id))

    @app.route("/tickets/<int:ticket_id>/route", methods=["POST"])
    @login_required
    def ticket_route(ticket_id: int):
        departments = list_company_departments(g.current_user)
        form = RouteDepartmentForm()
        form.department_id.choices = [(d.id, d.name) for d in departments]

        # Validiamo anche se qualcuno invia un department_id di un'altra azienda via POST diretto
        raw_dept_id = request.form.get("department_id", type=int)
        if raw_dept_id is None:
            flash("Reparto non valido.", "error")
            return redirect(url_for("ticket_detail", ticket_id=ticket_id))

        route_ticket_to_department(
            user=g.current_user,
            ticket_id=ticket_id,
            department_id=raw_dept_id,
            client_ip=_client_ip(),
        )
        flash("Ticket smistato al nuovo reparto interno.", "success")
        return redirect(url_for("ticket_detail", ticket_id=ticket_id))

    @app.route("/tickets/<int:ticket_id>/close", methods=["POST"])
    @login_required
    def ticket_close(ticket_id: int):
        form = EmptyActionForm()
        if form.validate_on_submit():
            close_ticket(g.current_user, ticket_id, client_ip=_client_ip())
            flash("Ticket chiuso definitivamente.", "success")
        return redirect(url_for("ticket_detail", ticket_id=ticket_id))

    return app