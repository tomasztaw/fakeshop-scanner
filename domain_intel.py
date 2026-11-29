from datetime import datetime, timezone
import whois

import socket
import ssl

def _normalize_dt(value: datetime) -> datetime:
    """Sprowadza datę do strefy czasowej UTC, aby uniknąć błędów przy odejmowaniu."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def get_domain_age_days(domain: str) -> int | None:
    """Zwraca wiek domeny w dniach lub None, jeśli nie udało się go ustalić."""
    try:
        data = whois.whois(domain)
    except Exception:
        return None

    creation_date = data.creation_date
    if isinstance(creation_date, list):
        creation_date = creation_date[0] if creation_date else None

    if not isinstance(creation_date, datetime):
        return None

    created_utc = _normalize_dt(creation_date)
    now_utc = datetime.now(timezone.utc)
    age_days = (now_utc - created_utc).days

    return max(age_days, 0)


def get_ssl_info(domain: str, port: int = 443, timeout: float = 5.0) -> dict:
    """Pobiera podstawowe informacje o certyfikacie SSL/TLS serwera."""
    context = ssl.create_default_context()

    try:
        with socket.create_connection((domain, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                tls_version = ssock.version()
    except ssl.SSLCertVerificationError as exc:
        return {
            "reachable": True,
            "valid": False,
            "error": f"Błąd weryfikacji certyfikatu: {exc.reason}",
        }
    except (socket.timeout, TimeoutError):
        return {
            "reachable": False,
            "valid": False,
            "error": "Przekroczono limit czasu połączenia (timeout)",
        }
    except OSError as exc:
        return {
            "reachable": False,
            "valid": False,
            "error": f"Błąd połączenia na porcie {port}: {exc}",
        }

    issuer_parts = []
    for item in cert.get("issuer", ()):
        for key, val in item:
            if key in ("organizationName", "commonName"):
                issuer_parts.append(f"{key}={val}")

    return {
        "reachable": True,
        "valid": True,
        "tls_version": tls_version,
        "issuer": ", ".join(issuer_parts) if issuer_parts else "nieznany",
        "not_before": cert.get("notBefore"),
        "not_after": cert.get("notAfter"),
    }