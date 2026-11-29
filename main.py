import argparse
from urllib.parse import urlparse

from domain_intel import get_domain_age_days, get_ssl_info


def extract_domain(raw_target: str) -> str:
    """Wyciąga czystą nazwę domeny z podanego URL lub tekstu."""
    cleaned = raw_target.strip()
    if not cleaned.startswith(("http://", "https://")):
        cleaned = f"https://{cleaned}"

    parsed = urlparse(cleaned)
    return (parsed.hostname or "").lower().removeprefix("www.")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Skaner podejrzanych sklepów internetowych (OSINT / Threat Intel)."
    )
    parser.add_argument(
        "target",
        help="Adres URL lub domena do sprawdzenia (np. example.com)",
    )
    args = parser.parse_args()

    domain = extract_domain(args.target)
    if not domain:
        raise SystemExit("Błąd: podaj poprawną domenę lub adres URL.")

    print(f"[*] Sprawdzanie domeny: {domain}")

    age_days = get_domain_age_days(domain)
    if age_days is not None:
        print(f"[+] Wiek domeny: {age_days} dni")
        if age_days < 30:
            print("[!] UWAGA: Bardzo młoda domena (mniej niż 30 dni) — podwyższone ryzyko!")
    else:
        print("[-] Wiek domeny: nie udało się pobrać (brak danych WHOIS lub blokada rejestru)")

    ssl_info = get_ssl_info(domain)
    if ssl_info.get("valid"):
        print(f"[+] SSL/TLS: ważny ({ssl_info.get('tls_version')})")
        print(f"    Wystawca: {ssl_info.get('issuer')}")
        print(f"    Ważny od: {ssl_info.get('not_before')} | do: {ssl_info.get('not_after')}")
    elif ssl_info.get("reachable"):
        print(f"[!] SSL/TLS: problem z certyfikatem — {ssl_info.get('error')}")
    else:
        print(f"[-] SSL/TLS: brak połączenia HTTPS — {ssl_info.get('error')}")


if __name__ == "__main__":
    main()