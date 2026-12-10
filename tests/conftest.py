import os
import re

import pytest

# Variabili fittizie impostate prima di importare app (così i test non dipendono dal file .env reale)
os.environ.setdefault("SECRET_KEY", "test-only-secret-key-not-for-production-0123456789abcdef")
os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")
os.environ.setdefault("DEMO_DEFAULT_PASSWORD", "ParthenopeTest2026!")

from app import create_app  # noqa: E402
from app.auth_service import login_rate_limiter  # noqa: E402
from app.models import db  # noqa: E402
from app.seed import seed_database  # noqa: E402


@pytest.fixture()
def app():
    login_rate_limiter._attempts.clear()
    flask_app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": os.environ["SECRET_KEY"],
            "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
            "SQLALCHEMY_TRACK_MODIFICATIONS": False,
            "WTF_CSRF_ENABLED": True,
            "SESSION_COOKIE_HTTPONLY": True,
            "SESSION_COOKIE_SAMESITE": "Lax",
            "SESSION_COOKIE_SECURE": False,
        }
    )
    with flask_app.app_context():
        seed_database()
    yield flask_app
    with flask_app.app_context():
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


def extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', html)
    assert match is not None, "Token CSRF non trovato nell'HTML della pagina"
    return match.group(1)


def login_as(client, username: str, password: str = "ParthenopeTest2026!"):
    resp_get = client.get("/login")
    token = extract_csrf(resp_get.get_data(as_text=True))
    return client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": token},
        follow_redirects=True,
    )