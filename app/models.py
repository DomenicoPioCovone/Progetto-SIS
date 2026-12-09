from datetime import datetime, timezone
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()

ROLE_CLIENT = "CLIENT"
ROLE_COMPANY_TECH = "COMPANY_TECH"
ROLE_DEPT_TECH = "DEPT_TECH"
TECH_ROLES = frozenset({ROLE_COMPANY_TECH, ROLE_DEPT_TECH})

STATUS_OPEN = "OPEN"
STATUS_IN_PROGRESS = "IN_PROGRESS"
STATUS_CLOSED = "CLOSED"
ALLOWED_STATUSES = frozenset({STATUS_OPEN, STATUS_IN_PROGRESS, STATUS_CLOSED})


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Company(db.Model):
    __tablename__ = "companies"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), unique=True, nullable=False)


class Department(db.Model):
    __tablename__ = "departments"

    id = db.Column(db.Integer, primary_key=True)
    company_id = db.Column(db.Integer, db.ForeignKey("companies.id"), nullable=False, index=True)
    name = db.Column(db.String(100), nullable=False)

    company = db.relationship("Company", backref="departments")
    __table_args__ = (
        db.UniqueConstraint("company_id", "name", name="uq_dept_company_name"),
    )


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    company_id = db.Column(db.Integer, db.ForeignKey("companies.id"), nullable=False, index=True)
    department_id = db.Column(db.Integer, db.ForeignKey("departments.id"), nullable=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    display_name = db.Column(db.String(100), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False)

    company = db.relationship("Company")
    department = db.relationship("Department")


class UserSession(db.Model):
    """Sessione persistita lato server per revoca immediata al logout e Idle Timeout."""

    __tablename__ = "user_sessions"

    id = db.Column(db.String(64), primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)
    last_seen_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)
    revoked = db.Column(db.Boolean, default=False, nullable=False)

    user = db.relationship("User")


class Ticket(db.Model):
    __tablename__ = "tickets"

    id = db.Column(db.Integer, primary_key=True)
    company_id = db.Column(db.Integer, db.ForeignKey("companies.id"), nullable=False, index=True)
    creator_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    department_id = db.Column(db.Integer, db.ForeignKey("departments.id"), nullable=False, index=True)
    assigned_tech_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    title = db.Column(db.String(150), nullable=False)
    description = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(20), default=STATUS_OPEN, nullable=False, index=True)
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)
    closed_at = db.Column(db.DateTime(timezone=True), nullable=True)

    company = db.relationship("Company")
    creator = db.relationship("User", foreign_keys=[creator_id])
    department = db.relationship("Department")
    assigned_tech = db.relationship("User", foreign_keys=[assigned_tech_id])
    comments = db.relationship(
        "Comment",
        backref="ticket",
        order_by="Comment.created_at.asc()",
        cascade="all, delete-orphan",
    )


class Comment(db.Model):
    __tablename__ = "comments"

    id = db.Column(db.Integer, primary_key=True)
    ticket_id = db.Column(db.Integer, db.ForeignKey("tickets.id"), nullable=False, index=True)
    author_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    body = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), default=utc_now, nullable=False)

    author = db.relationship("User")