class SecurityError(Exception):
    """Eccezione base per tutte le violazioni di sicurezza."""


class AuthenticationError(SecurityError):
    """Credenziali errate o sessione scaduta/revocata."""


class AuthorizationError(SecurityError):
    """Accesso negato dal motore PEP/PDP (HTTP 403)."""


class RateLimitError(SecurityError):
    """Troppi tentativi di login falliti dall'IP (HTTP 429)."""


class BusinessRuleError(Exception):
    """Violazione di una regola di dominio o input non valido."""