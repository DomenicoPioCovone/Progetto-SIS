import os
from datetime import timedelta


class Config:
    """Configurazione centralizzata: legge i segreti solo da variabili d'ambiente."""

    SECRET_KEY = os.environ.get("SECRET_KEY")
    if not SECRET_KEY:
        raise RuntimeError("SECRET_KEY mancante: configurala nel file .env")

    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL")
    if not SQLALCHEMY_DATABASE_URI:
        raise RuntimeError("DATABASE_URL mancante: configurala nel file .env")

    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Protezione cookie di sessione (OWASP SCP)
    SESSION_COOKIE_NAME = "hd_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "false").lower() == "true"

    # Limite massimo payload HTTP (16 KB) contro DoS
    MAX_CONTENT_LENGTH = 16 * 1024

    # Difesa TOCTOU: scadenza sessione dopo 15 minuti di inattività
    SESSION_IDLE_TIMEOUT = timedelta(minutes=15)

    # Protezione CSRF attiva su tutti i form POST
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600