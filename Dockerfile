# --- STADIO 1: Builder (installa le dipendenze in un virtualenv isolato) ---
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

# --- STADIO 2: Runtime Hardened (immagine finale minimale e non-root) ---
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH"
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && /usr/local/bin/pip install --no-cache-dir --upgrade "setuptools>=78.1.1"
# Crea utente di sistema non privilegiato (UID 1001) senza shell interattiva
RUN groupadd --gid 1001 appgroup \
    && useradd --uid 1001 --gid 1001 --shell /usr/sbin/nologin --create-home appuser

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY --chown=appuser:appgroup wsgi.py ./
COPY --chown=appuser:appgroup app/ ./app/

# Passa definitivamente all'utente non-root
USER 1001:1001

EXPOSE 5000

# Inizializza DB/dati sintetici (idempotente) e avvia server WSGI Gunicorn su 0.0.0.0:5000
CMD ["sh", "-c", "python -m app.seed && exec gunicorn --bind 0.0.0.0:5000 --workers 2 --worker-tmp-dir /tmp wsgi:app"]