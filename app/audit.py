import hashlib
import json
import logging
import sys
import threading
from datetime import datetime, timezone
from typing import Any

GENESIS_HASH = "0" * 64

_logger = logging.getLogger("helpdesk.audit")
_logger.setLevel(logging.INFO)
if not _logger.handlers:
    _handler = logging.StreamHandler(sys.stdout)
    _handler.setFormatter(logging.Formatter("%(message)s"))
    _logger.addHandler(_handler)
_logger.propagate = False

_chain_lock = threading.Lock()
_last_hash = GENESIS_HASH


def _compute_entry_hash(payload: dict[str, Any]) -> str:
    """Calcola SHA-256 deterministico del record di audit."""
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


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
) -> dict[str, Any]:
    """Registra eventi di sicurezza in JSON su STDOUT con catena hash SHA-256."""
    global _last_hash

    with _chain_lock:
        record: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "decision": decision,
            "user_id": user_id,
            "company_id": company_id,
            "role": role,
            "resource": resource,
            "detail": detail,
            "client_ip": client_ip,
            "prev_hash": _last_hash,
        }
        entry_hash = _compute_entry_hash(record)
        record["entry_hash"] = entry_hash
        _last_hash = entry_hash

    _logger.info(json.dumps(record, ensure_ascii=False))
    return record


def verify_audit_chain(
    records: list[dict[str, Any]],
    *,
    expected_prev_hash: str | None = None,
) -> bool:
    """Verifica integrità e concatenazione SHA-256 di una sequenza di log di audit."""
    if not records:
        return True

    prev = expected_prev_hash
    for idx, rec in enumerate(records):
        if "prev_hash" not in rec or "entry_hash" not in rec:
            return False
        if idx > 0 or prev is not None:
            if rec["prev_hash"] != prev:
                return False

        payload = {k: v for k, v in rec.items() if k != "entry_hash"}
        if _compute_entry_hash(payload) != rec["entry_hash"]:
            return False
        prev = rec["entry_hash"]

    return True