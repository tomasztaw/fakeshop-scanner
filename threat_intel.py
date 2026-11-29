import os
import requests


def check_urlhaus(target_url: str, timeout: float = 8.0) -> dict:
    """Sprawdza podany URL w bazie URLhaus (abuse.ch)."""
    auth_key = os.getenv("URLHAUS_AUTH_KEY", "").strip()
    if not auth_key:
        return {
            "status": "skipped",
            "error": "Brak ustawionej zmiennej środowiskowej URLHAUS_AUTH_KEY",
        }

    api_url = "https://urlhaus-api.abuse.ch/v1/url/"
    headers = {"Auth-Key": auth_key}
    payload = {"url": target_url}

    try:
        response = requests.post(api_url, headers=headers, data=payload, timeout=timeout)
        response.raise_for_status()
        data = response.json()
    except requests.RequestException as exc:
        return {
            "status": "error",
            "error": f"Błąd połączenia z URLhaus API: {exc}",
        }
    except ValueError:
        return {
            "status": "error",
            "error": "Niepoprawna odpowiedź JSON z URLhaus API",
        }

    query_status = data.get("query_status")

    if query_status == "ok":
        return {
            "status": "found",
            "url_status": data.get("url_status"),
            "threat": data.get("threat"),
            "tags": data.get("tags") or [],
            "reference": data.get("urlhaus_reference"),
        }

    if query_status == "no_results":
        return {
            "status": "clean",
            "url_status": None,
            "threat": None,
            "tags": [],
            "reference": None,
        }

    return {
        "status": "error",
        "error": f"Nieoczekiwany query_status z URLhaus: {query_status}",
    }