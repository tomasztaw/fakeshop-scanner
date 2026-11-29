import argparse
from urllib.parse import urlparse

from domain_intel import get_domain_age_days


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


if __name__ == "__main__":
    main()