import json
import logging
import sys
from datetime import datetime, timezone

_logger = logging.getLogger("helpdesk.audit")
_logger.setLevel(logging.INFO)
if not _logger.handlers:
    _handler = logging.StreamHandler(sys.stdout)
    _handler.setFormatter(logging.Formatter("%(message)s"))
    _logger.addHandler(_handler)
_logger.propagate = False


def log_security_event(
    event: str,
    decision: str,
    *,
    user_id: int | None = None,
    company_id: int | None = None,
    role: str | None = None,
    resource: str | None = None,
    detail: str | None = None,
    client_ip: str | None = None,
) -> None:
    """Registra eventi di sicurezza in JSON su STDOUT senza mai includere segreti."""
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event,
        "decision": decision,
        "user_id": user_id,
        "company_id": company_id,
        "role": role,
        "resource": resource,
        "detail": detail,
        "client_ip": client_ip,
    }
    _logger.info(json.dumps(record, ensure_ascii=False))