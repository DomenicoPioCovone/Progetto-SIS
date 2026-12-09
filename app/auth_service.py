import secrets
from collections import deque
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from sqlalchemy import select

from app.audit import log_security_event
from app.exceptions import AuthenticationError, RateLimitError
from app.models import User, UserSession, db, utc_now

_password_hasher = PasswordHasher()
# Hash fittizio per eseguire la verifica a tempo costante anche quando l'utente non esiste
_DUMMY_HASH = _password_hasher.hash("dummy-timing-shield-value")


class LoginRateLimiter:
    """Rate limiter per IP in O(1) (dict + deque): evita brute-force senza Account Lockout DoS."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 60) -> None:
        self._max_attempts = max_attempts
        self._window = timedelta(seconds=window_seconds)
        self._attempts: dict[str, deque[datetime]] = {}

    def _prune(self, key: str, now: datetime) -> deque[datetime]:
        bucket = self._attempts.setdefault(key, deque())
        cutoff = now - self._window
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        return bucket

    def check_allowed(self, client_ip: str) -> None:
        now = utc_now()
        bucket = self._prune(client_ip, now)
        if len(bucket) >= self._max_attempts:
            raise RateLimitError("Troppi tentativi falliti. Riprova tra un minuto.")

    def record_failure(self, client_ip: str) -> None:
        now = utc_now()
        bucket = self._prune(client_ip, now)
        bucket.append(now)

    def reset(self, client_ip: str) -> None:
        self._attempts.pop(client_ip, None)


login_rate_limiter = LoginRateLimiter()


def hash_password(plain_password: str) -> str:
    return _password_hasher.hash(plain_password)


def verify_password(stored_hash: str, plain_password: str) -> bool:
    try:
        return _password_hasher.verify(stored_hash, plain_password)
    except (VerificationError, InvalidHashError):
        return False


def authenticate_user(username: str, plain_password: str, client_ip: str) -> tuple[User, str]:
    """Verifica credenziali e crea una nuova sessione server-side (anti Session Fixation)."""
    login_rate_limiter.check_allowed(client_ip)

    normalized_username = username.strip()
    user = db.session.execute(
        select(User).where(User.username == normalized_username)
    ).scalar_one_or_none()

    if user is None:
        verify_password(_DUMMY_HASH, plain_password)
        login_rate_limiter.record_failure(client_ip)
        log_security_event(
            event="AUTH_LOGIN",
            decision="DENY",
            detail="Utente inesistente o password errata",
            client_ip=client_ip,
        )
        raise AuthenticationError("Credenziali non valide.")

    if not verify_password(user.password_hash, plain_password):
        login_rate_limiter.record_failure(client_ip)
        log_security_event(
            event="AUTH_LOGIN",
            decision="DENY",
            user_id=user.id,
            company_id=user.company_id,
            role=user.role,
            detail="Password non valida",
            client_ip=client_ip,
        )
        raise AuthenticationError("Credenziali non valide.")

    login_rate_limiter.reset(client_ip)

    # Rigenerazione sessione con token CSPRNG ad alta entropia
    session_id = secrets.token_urlsafe(32)
    now = utc_now()
    new_session = UserSession(
        id=session_id,
        user_id=user.id,
        created_at=now,
        last_seen_at=now,
        revoked=False,
    )
    db.session.add(new_session)
    db.session.commit()

    log_security_event(
        event="AUTH_LOGIN",
        decision="PERMIT",
        user_id=user.id,
        company_id=user.company_id,
        role=user.role,
        detail="Login completato",
        client_ip=client_ip,
    )
    return user, session_id


def resolve_active_user(session_id: str | None, idle_timeout: timedelta, client_ip: str) -> User:
    """Query di validazione sessione con controllo Idle Timeout (difesa TOCTOU)."""
    if not session_id:
        raise AuthenticationError("Autenticazione richiesta.")

    user_session = db.session.get(UserSession, session_id)
    if user_session is None or user_session.revoked:
        raise AuthenticationError("Sessione non valida o revocata.")

    now = utc_now()
    last_seen = user_session.last_seen_at
    if last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=timezone.utc)

    if now - last_seen > idle_timeout:
        user_session.revoked = True
        db.session.commit()
        log_security_event(
            event="AUTH_SESSION_TIMEOUT",
            decision="DENY",
            user_id=user_session.user_id,
            detail="Sessione scaduta per inattività (TOCTOU)",
            client_ip=client_ip,
        )
        raise AuthenticationError("Sessione scaduta per inattività. Effettua nuovamente il login.")

    user_session.last_seen_at = now
    db.session.commit()
    return user_session.user


def revoke_session(session_id: str | None, client_ip: str) -> None:
    """Comando di logout: invalida la sessione lato server."""
    if not session_id:
        return
    user_session = db.session.get(UserSession, session_id)
    if user_session and not user_session.revoked:
        user_session.revoked = True
        db.session.commit()
        log_security_event(
            event="AUTH_LOGOUT",
            decision="PERMIT",
            user_id=user_session.user_id,
            company_id=user_session.user.company_id,
            role=user_session.user.role,
            detail="Logout e revoca sessione lato server",
            client_ip=client_ip,
        )