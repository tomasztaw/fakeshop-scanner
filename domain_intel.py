from datetime import datetime, timezone
import whois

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